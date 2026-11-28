use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use antropic_contract::{Capability, DesktopHostErrorReason};
use antropic_storage::{
    GrantRecord, GrantScopeState, RegistryDb, capability_to_str, parse_capability_str,
};
use serde::{Deserialize, Serialize};

use crate::error::BrokerError;

#[derive(Debug, Clone)]
pub struct GrantCheckToken {
    pub install_id: String,
    pub publisher_key_id: String,
    pub digest: String,
    pub capability: String,
    pub scope: String,
    pub captured_epoch: u64,
    pub cancel_flag: Arc<AtomicBool>,
}

type InstallCancelMap = Mutex<HashMap<String, Vec<(u64, Arc<AtomicBool>)>>>;
type WindowCancelMap = Mutex<HashMap<String, Vec<Arc<AtomicBool>>>>;

#[derive(Debug, Default)]
pub struct CancellationRegistry {
    by_install: InstallCancelMap,
    by_window: WindowCancelMap,
}

impl CancellationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        install_id: &str,
        epoch: u64,
        window_label: Option<&str>,
    ) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut map) = self.by_install.lock() {
            map.entry(install_id.to_owned())
                .or_default()
                .push((epoch, Arc::clone(&flag)));
        }
        if let Some(label) = window_label
            && let Ok(mut wmap) = self.by_window.lock()
        {
            wmap.entry(label.to_owned())
                .or_default()
                .push(Arc::clone(&flag));
        }
        flag
    }

    pub fn cancel_install(&self, install_id: &str) {
        if let Ok(mut map) = self.by_install.lock()
            && let Some(flags) = map.remove(install_id)
        {
            for (_, flag) in flags {
                flag.store(true, Ordering::Release);
            }
        }
    }

    pub fn cancel_window(&self, window_label: &str) {
        if let Ok(mut wmap) = self.by_window.lock()
            && let Some(flags) = wmap.remove(window_label)
        {
            for flag in flags {
                flag.store(true, Ordering::Release);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeReport {
    pub install_id: String,
    pub capability: String,
    pub state: String,
    pub grant_epoch: u64,
    pub prior_transmissions_not_recallable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantInheritanceReport {
    pub install_id: String,
    pub mode: String,
    pub grant_epoch: u64,
    pub grants: Vec<GrantRecord>,
}

pub fn authorize_command(
    registry: &RegistryDb,
    cancel_reg: &CancellationRegistry,
    install_id: &str,
    capability: Capability,
    scope: &str,
    expected_epoch: Option<u64>,
    window_label: Option<&str>,
) -> Result<GrantCheckToken, BrokerError> {
    let install =
        registry
            .get_install(install_id)?
            .ok_or_else(|| BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: format!("install '{install_id}' is not registered"),
            })?;

    if install.install_state == "UNINSTALLED" {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!("install '{install_id}' has been uninstalled"),
        });
    }

    if !install.capabilities.contains(&capability) {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: format!(
                "capability '{}' is not declared by install '{install_id}'",
                capability_to_str(capability)
            ),
        });
    }

    let active_digest =
        install
            .active_digest
            .as_deref()
            .ok_or_else(|| BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: format!("install '{install_id}' has no active digest"),
            })?;

    let cap_str = capability_to_str(capability);
    let grants = registry.list_grants(install_id)?;
    let matching = grants
        .iter()
        .find(|g| {
            g.publisher_key_id == install.publisher_key_id
                && g.digest == active_digest
                && g.capability == cap_str
                && (g.constrained_scope == scope || g.constrained_scope == "*")
        })
        .or_else(|| {
            grants
                .iter()
                .find(|g| g.capability == cap_str && g.digest == active_digest)
        });

    match matching {
        Some(g) if g.state == GrantScopeState::Granted => {}
        Some(g) if g.state == GrantScopeState::Revoked => {
            return Err(BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::CapabilityRevoked,
                message: format!("capability '{cap_str}' was revoked for '{install_id}'"),
            });
        }
        Some(_) | None => {
            return Err(BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: format!("capability '{cap_str}' is pending or not granted"),
            });
        }
    }

    let current_epoch = registry.get_grant_epoch(install_id)?;
    if let Some(exp) = expected_epoch
        && exp != current_epoch
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!("stale grant epoch: expected {exp}, current is {current_epoch}"),
        });
    }

    let cancel_flag = cancel_reg.register(install_id, current_epoch, window_label);
    Ok(GrantCheckToken {
        install_id: install_id.to_owned(),
        publisher_key_id: install.publisher_key_id,
        digest: active_digest.to_owned(),
        capability: cap_str.to_owned(),
        scope: scope.to_owned(),
        captured_epoch: current_epoch,
        cancel_flag,
    })
}

pub fn recheck_at_irreversible_boundary(
    registry: &RegistryDb,
    token: &GrantCheckToken,
) -> Result<(), BrokerError> {
    if token.cancel_flag.load(Ordering::Acquire) {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!(
                "operation canceled: capability '{}' or window was revoked",
                token.capability
            ),
        });
    }

    let current_epoch = registry.get_grant_epoch(&token.install_id)?;
    if current_epoch != token.captured_epoch {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!(
                "grant epoch changed mid-flight ({} -> {current_epoch}); capability '{}' revoked",
                token.captured_epoch, token.capability
            ),
        });
    }

    let grants = registry.list_grants(&token.install_id)?;
    let still_granted = grants.iter().any(|g| {
        g.publisher_key_id == token.publisher_key_id
            && g.digest == token.digest
            && g.capability == token.capability
            && (g.constrained_scope == token.scope || g.constrained_scope == "*")
            && g.state == GrantScopeState::Granted
    });
    if !still_granted {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!(
                "capability '{}' is no longer granted at execution boundary",
                token.capability
            ),
        });
    }

    Ok(())
}

pub fn revoke_grant(
    registry: &RegistryDb,
    cancel_reg: &CancellationRegistry,
    install_id: &str,
    capability: &str,
    scope: Option<&str>,
    note_prior_tx: bool,
) -> Result<RevokeReport, BrokerError> {
    let cap = parse_capability_str(capability)?;
    let cap_str = capability_to_str(cap);
    let new_epoch = registry.revoke_grant(install_id, cap_str, scope)?;
    cancel_reg.cancel_install(install_id);

    Ok(RevokeReport {
        install_id: install_id.to_owned(),
        capability: cap_str.to_owned(),
        state: "revoked".to_owned(),
        grant_epoch: new_epoch,
        prior_transmissions_not_recallable: note_prior_tx,
        notice: if note_prior_tx {
            Some("Previously transmitted bytes cannot be recalled.".to_owned())
        } else {
            None
        },
    })
}

pub fn set_grant(
    registry: &RegistryDb,
    cancel_reg: &CancellationRegistry,
    install_id: &str,
    capability: &str,
    scope: &str,
    state: GrantScopeState,
) -> Result<u64, BrokerError> {
    let cap = parse_capability_str(capability)?;
    let cap_str = capability_to_str(cap);
    let install = registry.get_install(install_id)?.ok_or_else(|| {
        BrokerError::invalid_data(format!("install '{install_id}' is not registered"))
    })?;
    let active_digest = install
        .active_digest
        .ok_or_else(|| BrokerError::invalid_data("install has no active digest"))?;
    let epoch = registry.set_grant(
        install_id,
        &install.publisher_key_id,
        &active_digest,
        cap_str,
        scope,
        state,
    )?;
    if state == GrantScopeState::Revoked {
        cancel_reg.cancel_install(install_id);
    }
    Ok(epoch)
}

pub fn inherit_on_update(
    registry: &RegistryDb,
    install_id: &str,
    publisher_key_id: Option<&str>,
    old_digest: &str,
    new_digest: &str,
    requested: &[(String, String)],
) -> Result<GrantInheritanceReport, BrokerError> {
    let install = registry.get_install(install_id)?.ok_or_else(|| {
        BrokerError::invalid_data(format!("install '{install_id}' is not registered"))
    })?;
    let pub_id = publisher_key_id.unwrap_or(&install.publisher_key_id);
    if pub_id != install.publisher_key_id {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: "cross-publisher update cannot inherit prior grants".to_owned(),
        });
    }

    let existing = registry.list_grants(install_id)?;
    let mut old_states: BTreeMap<(String, String), GrantScopeState> = BTreeMap::new();
    for g in &existing {
        if g.digest == old_digest && g.publisher_key_id == pub_id {
            old_states.insert((g.capability.clone(), g.constrained_scope.clone()), g.state);
        }
    }

    let mut owned_entries: Vec<(String, String, GrantScopeState)> = Vec::new();
    for (cap, scope) in requested {
        let _ = parse_capability_str(cap)?;
        let inherited = match old_states.get(&(cap.clone(), scope.clone())) {
            Some(GrantScopeState::Granted) => GrantScopeState::Granted,
            Some(GrantScopeState::Revoked) => GrantScopeState::Revoked,
            Some(GrantScopeState::Pending) | None => GrantScopeState::Pending,
        };
        owned_entries.push((cap.clone(), scope.clone(), inherited));
    }

    let refs: Vec<(&str, &str, &str, &str, GrantScopeState)> = owned_entries
        .iter()
        .map(|(c, s, st)| (pub_id, new_digest, c.as_str(), s.as_str(), *st))
        .collect();
    let (epoch, grants) = registry.upsert_grants_and_bump_epoch(install_id, &refs)?;

    Ok(GrantInheritanceReport {
        install_id: install_id.to_owned(),
        mode: "update".to_owned(),
        grant_epoch: epoch,
        grants,
    })
}

pub fn inherit_on_rollback(
    registry: &RegistryDb,
    install_id: &str,
    publisher_key_id: Option<&str>,
    current_digest: &str,
    target_old_digest: &str,
    target_requested: &[(String, String)],
) -> Result<GrantInheritanceReport, BrokerError> {
    let install = registry.get_install(install_id)?.ok_or_else(|| {
        BrokerError::invalid_data(format!("install '{install_id}' is not registered"))
    })?;
    let pub_id = publisher_key_id.unwrap_or(&install.publisher_key_id);
    if pub_id != install.publisher_key_id {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: "publisher mismatch during rollback grant intersection".to_owned(),
        });
    }

    let existing = registry.list_grants(install_id)?;
    let mut any_revoked: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut any_cap_revoked: BTreeMap<String, bool> = BTreeMap::new();
    let mut current_granted: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut old_granted: BTreeMap<(String, String), bool> = BTreeMap::new();

    for g in &existing {
        if g.state == GrantScopeState::Revoked {
            any_revoked.insert((g.capability.clone(), g.constrained_scope.clone()), true);
            if g.constrained_scope == "*" {
                any_cap_revoked.insert(g.capability.clone(), true);
            }
        }
        if g.digest == current_digest && g.state == GrantScopeState::Granted {
            current_granted.insert((g.capability.clone(), g.constrained_scope.clone()), true);
        }
        if g.digest == target_old_digest && g.state == GrantScopeState::Granted {
            old_granted.insert((g.capability.clone(), g.constrained_scope.clone()), true);
        }
    }

    let mut owned_entries: Vec<(String, String, GrantScopeState)> = Vec::new();
    for (cap, scope) in target_requested {
        let _ = parse_capability_str(cap)?;
        let is_revoked = any_revoked
            .get(&(cap.clone(), scope.clone()))
            .copied()
            .unwrap_or(false)
            || any_cap_revoked.get(cap).copied().unwrap_or(false);

        let result_state = if is_revoked {
            // Never resurrect revoked grants from a checkpoint / older digest!
            GrantScopeState::Revoked
        } else if current_granted
            .get(&(cap.clone(), scope.clone()))
            .copied()
            .unwrap_or(false)
            && old_granted
                .get(&(cap.clone(), scope.clone()))
                .copied()
                .unwrap_or(false)
        {
            GrantScopeState::Granted
        } else {
            GrantScopeState::Pending
        };
        owned_entries.push((cap.clone(), scope.clone(), result_state));
    }

    let refs: Vec<(&str, &str, &str, &str, GrantScopeState)> = owned_entries
        .iter()
        .map(|(c, s, st)| (pub_id, target_old_digest, c.as_str(), s.as_str(), *st))
        .collect();
    let (epoch, grants) = registry.upsert_grants_and_bump_epoch(install_id, &refs)?;

    Ok(GrantInheritanceReport {
        install_id: install_id.to_owned(),
        mode: "rollback".to_owned(),
        grant_epoch: epoch,
        grants,
    })
}
