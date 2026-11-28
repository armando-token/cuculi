use antropic_contract::desktop_host::parse_strict_host_payload;
use antropic_contract::{Capability, DesktopHostErrorReason};
use antropic_storage::{RegistryDb, WindowSessionRecord, validate_safe_id};
use serde::{Deserialize, Serialize};

use crate::error::BrokerError;
use crate::grants::CancellationRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowRole {
    Studio,
    Guest,
    Preview,
}

impl WindowRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Studio => "studio",
            Self::Guest => "guest",
            Self::Preview => "preview",
        }
    }

    pub fn parse(s: &str) -> Result<Self, BrokerError> {
        match s.to_ascii_lowercase().as_str() {
            "studio" => Ok(Self::Studio),
            "guest" => Ok(Self::Guest),
            "preview" => Ok(Self::Preview),
            other => Err(BrokerError::invalid_data(format!(
                "invalid window role '{other}' (expected studio|guest|preview)"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerCommand {
    RecordsList,
    RecordsUpdate,
    FilesImportTable,
    FilesExportView,
    AiSuggest,
    LifecycleReady,
    Admin(String),
}

impl BrokerCommand {
    pub fn parse(cmd: &str) -> Result<Self, BrokerError> {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Err(BrokerError::invalid_data("command name cannot be empty"));
        }
        Ok(match trimmed {
            "records.list" => Self::RecordsList,
            "records.update" => Self::RecordsUpdate,
            "files.importTable" => Self::FilesImportTable,
            "files.exportView" => Self::FilesExportView,
            "ai.suggest" => Self::AiSuggest,
            "lifecycle.ready" => Self::LifecycleReady,
            other => Self::Admin(other.to_owned()),
        })
    }

    pub fn required_capability(&self) -> Option<Capability> {
        match self {
            Self::RecordsList => Some(Capability::RecordsRead),
            Self::RecordsUpdate => Some(Capability::RecordsWrite),
            Self::FilesImportTable => Some(Capability::FileImport),
            Self::FilesExportView => Some(Capability::FileExport),
            Self::AiSuggest => Some(Capability::AiSuggest),
            Self::LifecycleReady | Self::Admin(_) => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::RecordsList => "records.list",
            Self::RecordsUpdate => "records.update",
            Self::FilesImportTable => "files.importTable",
            Self::FilesExportView => "files.exportView",
            Self::AiSuggest => "ai.suggest",
            Self::LifecycleReady => "lifecycle.ready",
            Self::Admin(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    pub window_label: String,
    pub role: WindowRole,
    pub install_id: Option<String>,
    pub registered_origin: String,
    pub window_epoch: u64,
}

pub fn canonical_app_origin(install_id: &str) -> String {
    format!("antropic-app://{install_id}.localhost")
}

pub fn canonical_studio_origin() -> &'static str {
    "antropic-studio://localhost"
}

pub fn is_allowed_studio_origin(origin: &str) -> bool {
    matches!(
        origin.trim(),
        "antropic-studio://localhost"
            | "tauri://localhost"
            | "https://tauri.localhost"
            | "http://tauri.localhost"
    )
}

pub fn open_window(
    registry: &RegistryDb,
    window_label: &str,
    role: Option<WindowRole>,
    install_id: Option<&str>,
    origin_override: Option<&str>,
) -> Result<WindowSessionRecord, BrokerError> {
    if window_label.is_empty()
        || window_label.len() > 128
        || window_label.chars().any(char::is_control)
    {
        return Err(BrokerError::invalid_data(
            "window_label must be 1..=128 non-control characters",
        ));
    }

    let resolved_role = match role {
        Some(r) => r,
        None => {
            if install_id.is_some() {
                WindowRole::Guest
            } else {
                WindowRole::Studio
            }
        }
    };

    let resolved_origin = match (resolved_role, install_id, origin_override) {
        (WindowRole::Guest | WindowRole::Preview, None, _) => {
            return Err(BrokerError::invalid_data(
                "guest/preview window requires --install-id",
            ));
        }
        (WindowRole::Guest | WindowRole::Preview, Some(id), Some(orig)) => {
            validate_safe_id(id, "install_id")?;
            validate_window_origin(orig, true)?;
            orig.to_owned()
        }
        (WindowRole::Guest | WindowRole::Preview, Some(id), None) => {
            validate_safe_id(id, "install_id")?;
            canonical_app_origin(id)
        }
        (WindowRole::Studio, Some(id), orig_opt) => {
            validate_safe_id(id, "install_id")?;
            if let Some(orig) = orig_opt {
                validate_window_origin(orig, false)?;
                orig.to_owned()
            } else {
                canonical_studio_origin().to_owned()
            }
        }
        (WindowRole::Studio, None, Some(orig)) => {
            validate_window_origin(orig, false)?;
            orig.to_owned()
        }
        (WindowRole::Studio, None, None) => canonical_studio_origin().to_owned(),
    };

    let rec = registry.open_window(
        window_label,
        resolved_role.as_str(),
        install_id,
        &resolved_origin,
    )?;
    Ok(rec)
}

pub fn close_window(
    registry: &RegistryDb,
    cancel_reg: &CancellationRegistry,
    window_label: &str,
) -> Result<bool, BrokerError> {
    cancel_reg.cancel_window(window_label);
    let closed = registry.close_window(window_label)?;
    Ok(closed)
}

pub fn is_window_open(registry: &RegistryDb, window_label: &str) -> Result<bool, BrokerError> {
    let session = registry.get_window(window_label)?;
    Ok(session.is_some_and(|s| s.is_open))
}

pub fn authenticate_caller(
    registry: &RegistryDb,
    window_label: &str,
    target_install_id: &str,
    claimed_origin: Option<&str>,
    command: &BrokerCommand,
) -> Result<CallerContext, BrokerError> {
    let session =
        registry
            .get_window(window_label)?
            .ok_or_else(|| BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::CapabilityRevoked,
                message: format!("window '{window_label}' is not registered"),
            })?;

    if !session.is_open {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!("window '{window_label}' is closed and its binding was revoked"),
        });
    }

    let role = WindowRole::parse(&session.role)?;

    if matches!(command, BrokerCommand::Admin(_)) && role != WindowRole::Studio {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: format!(
                "{} window '{}' cannot invoke host management command '{}'",
                role.as_str(),
                window_label,
                command.as_str()
            ),
        });
    }

    // Derive caller identity from authenticated window binding; reject cross-app target mismatch.
    match session.install_id.as_deref() {
        Some(bound_id) if bound_id == target_install_id => {}
        Some(bound_id) => {
            return Err(BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: format!(
                    "window '{window_label}' is bound to '{bound_id}', cannot access '{target_install_id}'"
                ),
            });
        }
        None => {
            // Studio window unbound to an install cannot invoke guest app commands unless admin.
            if !matches!(command, BrokerCommand::Admin(_)) {
                return Err(BrokerError::CapabilityUnavailable {
                    reason: DesktopHostErrorReason::UserDenied,
                    message: format!(
                        "window '{window_label}' is not bound to install '{target_install_id}'"
                    ),
                });
            }
        }
    }

    if let Some(claimed) = claimed_origin
        && claimed != session.registered_origin
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: format!(
                "origin mismatch for window '{window_label}': expected '{}', got '{claimed}'",
                session.registered_origin
            ),
        });
    }

    Ok(CallerContext {
        window_label: session.window_label,
        role,
        install_id: session.install_id,
        registered_origin: session.registered_origin,
        window_epoch: session.window_epoch,
    })
}

pub fn parse_guest_payload<T: for<'de> Deserialize<'de>>(raw_json: &str) -> Result<T, BrokerError> {
    parse_strict_host_payload::<T>(raw_json).map_err(BrokerError::from)
}

fn validate_window_origin(origin: &str, guest_mode: bool) -> Result<(), BrokerError> {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "*" {
        return Err(BrokerError::invalid_data(
            "window origin cannot be empty, 'null', or '*'",
        ));
    }
    if guest_mode {
        if trimmed.starts_with("file://")
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            return Err(BrokerError::invalid_data(format!(
                "untrusted origin scheme '{trimmed}'"
            )));
        }
        let valid_scheme = trimmed
            .strip_prefix("antropic-app://")
            .or_else(|| trimmed.strip_prefix("app://"));
        match valid_scheme {
            Some(rest) if !rest.is_empty() => {}
            _ => {
                return Err(BrokerError::invalid_data(format!(
                    "guest origin '{trimmed}' must use antropic-app:// or app:// scheme"
                )));
            }
        }
    } else if !is_allowed_studio_origin(trimmed) {
        return Err(BrokerError::invalid_data(format!(
            "untrusted studio origin '{trimmed}'"
        )));
    }
    Ok(())
}
