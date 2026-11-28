use std::collections::HashSet;
use std::fs;
use std::path::Path;

use antropic_contract::{PackageManifest, parse_and_validate_manifest};
use antropic_storage::{DataRoot, LockMode, TxJournalEntry, TxState, try_acquire_lock};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::db::{InstallerRegistry, compute_grant_entries_for_rollback, utc_now_rfc3339};
use crate::error::InstallerError;
use crate::preflight::{DEFAULT_HOST_VERSION, check_host_compatibility};

pub const HEALTH_WINDOW_MS: u64 = 3_000;
pub const CRASH_WINDOW_MS: u64 = 60_000;
pub const MAX_EARLY_CRASHES: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchdogCrashReport {
    pub ok: bool,
    pub install_id: String,
    pub digest: String,
    pub uptime_ms: u64,
    pub crash_count: i64,
    pub fallback_triggered: bool,
    pub active_version: String,
    pub active_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupHealthVerdict {
    pub healthy: bool,
    pub timed_out: bool,
    pub observed_ms: u64,
}

pub fn evaluate_startup_health(
    observed_ms: u64,
    ready_seen: bool,
    crashed: bool,
) -> StartupHealthVerdict {
    if !crashed && ready_seen && observed_ms <= HEALTH_WINDOW_MS {
        StartupHealthVerdict {
            healthy: true,
            timed_out: false,
            observed_ms,
        }
    } else if !crashed && !ready_seen && observed_ms > HEALTH_WINDOW_MS {
        StartupHealthVerdict {
            healthy: false,
            timed_out: true,
            observed_ms,
        }
    } else {
        StartupHealthVerdict {
            healthy: false,
            timed_out: false,
            observed_ms,
        }
    }
}

pub fn record_watchdog_crash(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    digest: &str,
    uptime_ms: u64,
) -> Result<WatchdogCrashReport, InstallerError> {
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = record_watchdog_crash_under_lock(data_root, reg, install_id, digest, uptime_ms);
    let _ = lock.release();
    res
}

fn record_watchdog_crash_under_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    digest: &str,
    uptime_ms: u64,
) -> Result<WatchdogCrashReport, InstallerError> {
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

    let current_active = install.active_digest.clone().unwrap_or_default();
    let current_ver = install
        .active_version
        .clone()
        .unwrap_or_else(|| "0.0.0".to_owned());

    // Crashes at or beyond the 60s post-activation window are mature crashes -> no auto-fallback
    if uptime_ms >= CRASH_WINDOW_MS {
        return Ok(WatchdogCrashReport {
            ok: true,
            install_id: install_id.to_owned(),
            digest: digest.to_owned(),
            uptime_ms,
            crash_count: 0,
            fallback_triggered: false,
            active_version: current_ver,
            active_digest: current_active,
            blocked_digest: None,
        });
    }

    let now_dt = OffsetDateTime::now_utc();
    let now_str = now_dt
        .format(&Rfc3339)
        .unwrap_or_else(|_| utc_now_rfc3339());

    let conn = reg.open_conn()?;
    let existing: Option<(i64, Option<String>, String)> = conn
        .query_row(
            "SELECT crash_count, first_crash_at, reason FROM blocked_digests WHERE install_id = ?1 AND digest = ?2",
            params![install_id, digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let (new_count, first_crash_str, within_window) = match existing {
        Some((prev_cnt, Some(first_str), _)) => {
            let parsed_first = OffsetDateTime::parse(&first_str, &Rfc3339).ok();
            let in_60s = parsed_first
                .map(|t| (now_dt - t).whole_seconds() <= 60)
                .unwrap_or(true);
            if in_60s {
                (prev_cnt + 1, first_str, true)
            } else {
                (1, now_str.clone(), true)
            }
        }
        _ => (1, now_str.clone(), true),
    };

    if !(within_window && new_count >= MAX_EARLY_CRASHES) {
        conn.execute(
            "INSERT INTO blocked_digests (install_id, digest, reason, crash_count, first_crash_at, blocked_at)
             VALUES (?1, ?2, 'WATCHDOG_TRACKING', ?3, ?4, '')
             ON CONFLICT(install_id, digest) DO UPDATE SET
                reason = 'WATCHDOG_TRACKING',
                crash_count = excluded.crash_count,
                first_crash_at = excluded.first_crash_at,
                blocked_at = ''",
            params![install_id, digest, new_count, first_crash_str],
        )?;
        return Ok(WatchdogCrashReport {
            ok: true,
            install_id: install_id.to_owned(),
            digest: digest.to_owned(),
            uptime_ms,
            crash_count: new_count,
            fallback_triggered: false,
            active_version: current_ver,
            active_digest: current_active,
            blocked_digest: None,
        });
    }

    // 2nd crash within 60s -> persist blocked_digests + PINNED_BLOCKED journal BEFORE fallback
    conn.execute(
        "INSERT INTO blocked_digests (install_id, digest, reason, crash_count, first_crash_at, blocked_at)
         VALUES (?1, ?2, 'WATCHDOG_2_CRASHES_60S', ?3, ?4, ?5)
         ON CONFLICT(install_id, digest) DO UPDATE SET
            reason = 'WATCHDOG_2_CRASHES_60S',
            crash_count = excluded.crash_count,
            first_crash_at = excluded.first_crash_at,
            blocked_at = excluded.blocked_at",
        params![install_id, digest, new_count, first_crash_str, now_str],
    )?;
    drop(conn);

    let tx_id = format!("wd-{}", Uuid::new_v4());
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: tx_id,
        install_id: install_id.to_owned(),
        state: TxState::PinnedBlocked,
        old_digest: install.previous_digest.clone(),
        new_digest: digest.to_owned(),
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: None,
        migration_id: None,
        error_detail: Some(format!("2 crashes within 60s (uptime {uptime_ms}ms)")),
        created_at: now_str.clone(),
        updated_at: now_str.clone(),
    })?;

    let fallback = find_compatible_prior_digest(data_root, reg, &install, digest)?;
    let Some((prior_digest, prior_manifest)) = fallback else {
        reg.registry()
            .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
        return Err(InstallerError::ReadOnlyRecovery(format!(
            "READ_ONLY_RECOVERY: faulty digest '{digest}' blocked after {new_count} crashes in 60s and no compatible non-blocked prior version exists"
        )));
    };

    // Pin fallback digest so retention protects it, and perform code-only rollback keeping post-update app.sqlite
    let _ = reg.pin_digest(
        install_id,
        &prior_digest,
        &prior_manifest.version,
        "watchdog-auto-fallback",
    );

    let existing_grants = reg.list_grants(install_id)?;
    let grant_entries = compute_grant_entries_for_rollback(
        &existing_grants,
        &install.publisher_key_id,
        digest,
        &prior_digest,
        &prior_manifest.capabilities,
    );
    let prior_spec = fs::read_to_string(
        data_root
            .app_version_dir(install_id, &prior_digest)?
            .join("app")
            .join("spec.json"),
    )
    .ok();

    reg.update_install_digest_and_grants(
        install_id,
        &prior_digest,
        Some(digest),
        &prior_manifest.version,
        &prior_manifest.capabilities,
        prior_spec.as_deref(),
        &grant_entries,
    )?;

    Ok(WatchdogCrashReport {
        ok: true,
        install_id: install_id.to_owned(),
        digest: digest.to_owned(),
        uptime_ms,
        crash_count: new_count,
        fallback_triggered: true,
        active_version: prior_manifest.version,
        active_digest: prior_digest,
        blocked_digest: Some(digest.to_owned()),
    })
}

pub fn find_compatible_prior_digest(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install: &antropic_storage::InstallRecord,
    exclude_digest: &str,
) -> Result<Option<(String, PackageManifest)>, InstallerError> {
    let blocked: HashSet<String> = reg
        .list_blocked_digests(&install.install_id)?
        .into_iter()
        .map(|b| b.digest)
        .collect();

    let mut ordered_candidates = Vec::new();
    if let Some(ref prev) = install.previous_digest
        && prev != exclude_digest
        && !blocked.contains(prev)
    {
        ordered_candidates.push(prev.clone());
    }

    let versions_dir = data_root.app_versions_dir(&install.install_id)?;
    if versions_dir.is_dir() {
        for entry_res in fs::read_dir(&versions_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(dig) = path.file_name().and_then(|n| n.to_str())
                && dig != exclude_digest
                && !blocked.contains(dig)
                && !ordered_candidates.iter().any(|c| c == dig)
            {
                ordered_candidates.push(dig.to_owned());
            }
        }
    }

    for dig in ordered_candidates {
        let vdir = data_root.app_version_dir(&install.install_id, &dig)?;
        if let Some(manifest) = load_version_manifest_if_compatible(&vdir, install) {
            return Ok(Some((dig, manifest)));
        }
    }

    Ok(None)
}

fn load_version_manifest_if_compatible(
    version_dir: &Path,
    install: &antropic_storage::InstallRecord,
) -> Option<PackageManifest> {
    let mpath = version_dir.join("manifest.json");
    let raw = fs::read_to_string(&mpath).ok()?;
    let (manifest, _) = parse_and_validate_manifest(&raw).ok()?;
    if manifest.data.family != install.data_family {
        return None;
    }
    if manifest.data.min_read > install.schema_write_version {
        return None;
    }
    if check_host_compatibility(&manifest, DEFAULT_HOST_VERSION).is_err() {
        return None;
    }
    Some(manifest)
}
