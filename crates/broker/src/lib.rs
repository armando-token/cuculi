#![deny(unsafe_code)]

pub mod ai_gate;
pub mod auth;
pub mod diagnostics;
pub mod error;
pub mod events;
pub mod grants;
pub mod picker;
pub mod service;
pub mod vault;

pub use ai_gate::{AiSuggestOptions, execute_ai_suggest};
pub use auth::{
    BrokerCommand, CallerContext, WindowRole, authenticate_caller, canonical_app_origin,
    close_window, is_allowed_studio_origin, is_window_open, open_window, parse_guest_payload,
};
pub use diagnostics::{
    CanaryGuard, CanaryScanReport, DEFAULT_RETENTION_DAYS, DiagExportReport, DiagnosticEvent,
    DiagnosticLogger, PruneReport, Redactor, export_diagnostics, prune_diagnostics,
    scan_file_for_canaries,
};
pub use error::BrokerError;
pub use events::{BroadcastHub, RecordsChangedEvent, events_since};
pub use grants::{
    CancellationRegistry, GrantCheckToken, GrantInheritanceReport, RevokeReport, authorize_command,
    inherit_on_rollback, inherit_on_update, recheck_at_irreversible_boundary, revoke_grant,
    set_grant,
};
pub use picker::{
    PickerHandle, PickerOp, is_sensitive_path, issue_export_handle, issue_import_handle,
    open_export_handle, open_import_handle, validate_export_destination,
};
pub use service::{BrokerService, GrantStatusReport, InitAppReport, UninstallReport};
pub use vault::{
    DEFAULT_ACCOUNT, IsolatedFileVault, KeychainVault, MacOsSecurityVault, resolve_default_vault,
};

pub const CRATE_NAME: &str = "antropic-broker";

pub fn milestone_status() -> &'static str {
    "M2-implemented"
}
