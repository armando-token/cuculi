use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use antropic_broker::{
    AiSuggestOptions, BrokerError, WindowRole, is_allowed_studio_origin, parse_guest_payload,
    resolve_default_vault,
};
use antropic_contract::{
    AiRoute, AiSuggestRequest, DesktopHostErrorReason, FilesExportViewRequest,
    FilesExportViewResult, FilesImportTableResult, Page, RecordsListRequest, RecordsUpdateRequest,
    Row, canonicalize_jcs_bytes, parse_and_validate_app_spec, parse_minor_units, parse_strict_json,
    read_and_verify_deskpkg_file, sha256_hex, validate_iso4217_currency,
};
use antropic_installer::{InstallRequest, InstallerError};
use antropic_model_router::error::RouterErrorCode;
use antropic_model_router::tariffs::default_model_for_provider;
use antropic_model_router::{
    BehavioralEvalExpectations, EVALUATOR_REVISION, GenerateOptions, PrivacyPreviewSchemaField,
    PrivacyPreviewSchemaInput, RouterError, SignCandidateMetadata, compile_local,
    default_endpoint_for_provider, evaluate_candidate_checks, generate_appspec,
    keychain_account_for_scope, keychain_delete_scoped, keychain_set_scoped,
    keychain_status_scoped, load_active_spec_for_install, load_local_only_state,
    lookup_provider_api_key_strict, normalize_provider_key, policy_set_local_only,
    privacy_preview_builder_from_schema, probe_endpoint_for_account,
    record_behavioral_verdict_report, sha256_tree, sha256_tree_digest,
    sign_candidate_with_metadata, verify_and_consume_builder_receipt_bound,
};
use antropic_storage::{
    AppDatabase, GenerationJobRecord, REGISTRY_SCHEMA_VERSION, SeedRecord, StorageError,
    StudioOpBeginOutcome, capability_to_str, validate_safe_id,
};
use serde_json::{Value, json};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

use crate::assets::load_installed_assets;
use crate::isolation::canonical_origin_from_url;
use crate::launcher::{
    LauncherError, find_existing_bundle_for_install, find_running_guest_pid, focus_pid_mac,
    is_exclusive_lock_held, read_plist_string_value, reconcile_stale_guest_session,
    resolve_host_binary_with_hint, sanitize_app_display_name, validate_uuid_install_id,
    verify_bundle_for_install, verify_guest_process_identity, verify_host_binary,
};
use crate::state::{
    HostState, WindowBinding, build_isolated_webview_window, format_broker_error_json,
    prepare_preview_binding,
};
use crate::studio_dto::{
    InstalledAppRecordDto, KeychainScope, KeychainVaultStatusDto, LegacyLauncherEntryDto,
    PrivacyReceiptDto, StudioBootstrapDto, StudioBootstrapRequest, StudioCancelOperationRequest,
    StudioCancelOperationResult, StudioCommandErrorDto, StudioErrorCategory,
    StudioEvaluateCandidateRequest, StudioEvaluateCandidateResult, StudioGenerateOrEditRequest,
    StudioGenerateOrEditResult, StudioGrantDto, StudioInstallPackageRequest,
    StudioInstallPackageResult, StudioJobStatusRequest, StudioJobStatusResult,
    StudioKeychainDeleteRequest, StudioKeychainMutationResult, StudioKeychainSetRequest,
    StudioKeychainStatusRequest, StudioListInstalledRecordsRequest,
    StudioListInstalledRecordsResult, StudioOpStatus, StudioOpenInstalledAppRequest,
    StudioOpenInstalledAppResult, StudioPrivacyPreviewRequest, StudioPrivacyPreviewResult,
    StudioProbeEndpointRequest, StudioProbeEndpointResult, StudioRecreateLauncherRequest,
    StudioRecreateLauncherResult, StudioSchemaFieldInput, StudioSetLocalOnlyRequest,
    StudioSetLocalOnlyResult, VersionHistoryEntryDto,
};

fn resolve_and_verify_caller(
    window: &tauri::WebviewWindow,
    state: &HostState,
) -> Result<(WindowBinding, String), String> {
    let label = window.label().to_owned();
    let binding = state.get_window_binding(&label).ok_or_else(|| {
        format_broker_error_json(&BrokerError::capability_unavailable(
            DesktopHostErrorReason::CapabilityRevoked,
            format!("window '{label}' is not registered or was closed"),
        ))
    })?;

    let url = window.url().map_err(|e| {
        format_broker_error_json(&BrokerError::capability_unavailable(
            DesktopHostErrorReason::UserDenied,
            format!("failed reading window URL: {e}"),
        ))
    })?;

    let actual_origin = canonical_origin_from_url(&url).unwrap_or_default();
    if binding.role != WindowRole::Studio {
        if let Some(blocker_err) = state.network_blocker_error() {
            return Err(format_broker_error_json(
                &BrokerError::capability_unavailable(
                    DesktopHostErrorReason::CapabilityRevoked,
                    format!("guest network blocker failed: {blocker_err}"),
                ),
            ));
        }
        if actual_origin != binding.origin {
            return Err(format_broker_error_json(
                &BrokerError::capability_unavailable(
                    DesktopHostErrorReason::UserDenied,
                    format!(
                        "origin mismatch for window '{label}': expected '{}', got '{actual_origin}'",
                        binding.origin
                    ),
                ),
            ));
        }
    }

    Ok((binding, actual_origin))
}

fn resolve_studio_caller(
    window: &tauri::WebviewWindow,
    state: &HostState,
) -> Result<(WindowBinding, String), String> {
    let (binding, actual_origin) = resolve_and_verify_caller(window, state)?;
    if binding.role != WindowRole::Studio
        || (binding.label != "studio" && !binding.label.starts_with("studio-"))
    {
        return Err(format_studio_error_json(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Policy,
            false,
            Some("USER_DENIED"),
            &format!(
                "{} window '{}' cannot invoke studio command",
                binding.role.as_str(),
                binding.label
            ),
        ));
    }
    if !is_allowed_studio_origin(&actual_origin) || actual_origin != binding.origin {
        return Err(format_studio_error_json(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Policy,
            false,
            Some("USER_DENIED"),
            &format!(
                "studio origin mismatch for window '{}': expected '{}', got '{actual_origin}'",
                binding.label, binding.origin
            ),
        ));
    }
    Ok((binding, actual_origin))
}

fn format_studio_error_dto(
    code: &str,
    category: StudioErrorCategory,
    retryable: bool,
    reason: Option<&str>,
    message: &str,
) -> StudioCommandErrorDto {
    StudioCommandErrorDto {
        code: code.to_owned(),
        category,
        retryable,
        request_id: format!("req-{}", Uuid::new_v4()),
        reason: reason.map(str::to_owned),
        current_revision: None,
        message: message.to_owned(),
    }
}

fn format_studio_error_json(
    code: &str,
    category: StudioErrorCategory,
    retryable: bool,
    reason: Option<&str>,
    message: &str,
) -> String {
    let dto = format_studio_error_dto(code, category, retryable, reason, message);
    serde_json::to_string(&dto).unwrap_or_else(|_| {
        r#"{"code":"STORAGE_ERROR","category":"Storage","retryable":false,"requestId":"req-fallback","message":"serialization error"}"#.to_owned()
    })
}

fn authenticate_studio_admin(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    cmd_name: &str,
) -> Result<(), String> {
    state
        .broker
        .invoke_as_window(
            &binding.label,
            "",
            cmd_name,
            None,
            Some(actual_origin),
            None,
        )
        .map(|_| ())
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_records_list(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    payload_json: String,
) -> Result<Page, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role == WindowRole::Preview {
        let req: RecordsListRequest =
            parse_guest_payload(&payload_json).map_err(|e| format_broker_error_json(&e))?;
        let db = binding.preview_db.as_ref().ok_or_else(|| {
            format_broker_error_json(&BrokerError::invalid_data("preview store missing"))
        })?;
        return db
            .records_list(&req)
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)));
    }

    state
        .broker
        .records_list_raw(
            &binding.install_id,
            &payload_json,
            Some(&binding.label),
            Some(&actual_origin),
        )
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_records_update(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    payload_json: String,
) -> Result<Row, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role == WindowRole::Preview {
        let req: RecordsUpdateRequest =
            parse_guest_payload(&payload_json).map_err(|e| format_broker_error_json(&e))?;
        let db = binding.preview_db.as_ref().ok_or_else(|| {
            format_broker_error_json(&BrokerError::invalid_data("preview store missing"))
        })?;
        return db
            .records_update(&req)
            .map(|out| out.row)
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)));
    }

    state
        .broker
        .records_update_raw(
            &binding.install_id,
            &payload_json,
            Some(&binding.label),
            Some(&actual_origin),
        )
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_files_import_table(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
) -> Result<FilesImportTableResult, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role == WindowRole::Preview {
        return Err(format_broker_error_json(
            &BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                "files.importTable is disabled in ephemeral preview mode",
            ),
        ));
    }

    let picked = app
        .dialog()
        .file()
        .add_filter("Spreadsheet", &["csv", "tsv", "txt"])
        .blocking_pick_file();

    let Some(file_path) = picked.and_then(|fp| fp.into_path().ok()) else {
        return Ok(FilesImportTableResult {
            batch_id: String::new(),
            rows: 0,
            canceled: Some(true),
        });
    };

    state
        .broker
        .files_import(
            &binding.install_id,
            &file_path,
            None,
            None,
            None,
            Some(&binding.label),
            Some(&actual_origin),
        )
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_files_export_view(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    payload_json: String,
) -> Result<FilesExportViewResult, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    let req: FilesExportViewRequest =
        parse_guest_payload(&payload_json).map_err(|e| format_broker_error_json(&e))?;
    req.validate()
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    if binding.role == WindowRole::Preview {
        return Err(format_broker_error_json(
            &BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                "files.exportView is disabled in ephemeral preview mode",
            ),
        ));
    }

    let saved = app
        .dialog()
        .file()
        .add_filter("CSV", &["csv"])
        .set_file_name("export.csv")
        .blocking_save_file();

    let Some(out_path) = saved.and_then(|fp| fp.into_path().ok()) else {
        return Ok(FilesExportViewResult {
            written: 0,
            canceled: Some(true),
        });
    };

    let filter = req
        .resolved_filter()
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;
    state
        .broker
        .files_export_filtered(
            &binding.install_id,
            &out_path,
            filter.map(|(f, _)| f),
            filter.map(|(_, v)| v),
            None,
            Some(&binding.label),
            Some(&actual_origin),
        )
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_ai_suggest(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    payload_json: String,
) -> Result<antropic_contract::AiSuggestResult, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    let req: AiSuggestRequest =
        parse_guest_payload(&payload_json).map_err(|e| format_broker_error_json(&e))?;
    req.validate()
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    if state.offline || binding.role == WindowRole::Preview {
        return Err(format_broker_error_json(
            &BrokerError::capability_unavailable(
                DesktopHostErrorReason::Offline,
                "AI suggest unavailable in offline/preview mode",
            ),
        ));
    }

    state
        .broker
        .ai_suggest(
            &binding.install_id,
            &AiSuggestOptions {
                request: req,
                requested_route: Some(AiRoute::Local),
                receipt_id: None,
                expected_epoch: None,
                delay_ms: 0,
                window_label: Some(binding.label),
                origin: Some(actual_origin),
            },
        )
        .map_err(|e| format_broker_error_json(&e))
}

#[tauri::command]
pub fn guest_lifecycle_ready(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
) -> Result<(), String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role == WindowRole::Guest {
        state
            .broker
            .lifecycle_ready(&binding.install_id, &binding.label, Some(&actual_origin))
            .map_err(|e| format_broker_error_json(&e))?;
        if let Some(ref digest) = binding.active_digest
            && let Ok(lease_id) = state.installer.registry().acquire_session_lease(
                &binding.install_id,
                digest,
                std::process::id(),
                86_400_000,
            )
            && let Ok(mut leases) = state.session_leases.lock()
        {
            leases.insert(binding.label.clone(), lease_id);
        }
    }
    state.mark_ready();
    Ok(())
}

#[tauri::command]
pub fn guest_view_pref_set(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    key: String,
    value_json: String,
) -> Result<(), String> {
    let (binding, _) = resolve_and_verify_caller(&window, &state)?;
    if key.is_empty() || key.len() > 128 {
        return Err(format_broker_error_json(&BrokerError::invalid_data(
            "view_pref key must be 1..=128 bytes",
        )));
    }
    let db = if binding.role == WindowRole::Preview {
        binding.preview_db.clone().ok_or_else(|| {
            format_broker_error_json(&BrokerError::invalid_data("preview store missing"))
        })?
    } else {
        Arc::new(
            state
                .broker
                .open_app_db(&binding.install_id)
                .map_err(|e| format_broker_error_json(&e))?,
        )
    };
    db.set_view_pref(&key, &value_json)
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))
}

fn normalize_probe_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("127.0.0.1")
            || lower.starts_with("localhost")
            || lower.starts_with("[::1]")
        {
            return format!("http://{trimmed}");
        }
    }
    trimmed.to_owned()
}

fn is_loopback_url(url_str: &str) -> bool {
    let Ok(parsed) = tauri::Url::parse(url_str) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    )
}

fn is_local_provider_name(norm_provider: &str) -> bool {
    matches!(norm_provider, "ollama" | "mlx")
}

fn map_router_err_to_studio_json(err: &RouterError) -> String {
    let reason = err.0.reason.as_deref();
    let category = match err.code() {
        RouterErrorCode::CapabilityUnavailable => {
            if reason == Some("USER_DENIED") {
                StudioErrorCategory::Keychain
            } else {
                StudioErrorCategory::Policy
            }
        }
        RouterErrorCode::LocalOnlyBlocked => StudioErrorCategory::Policy,
        RouterErrorCode::SettingsRepair | RouterErrorCode::ProviderError => {
            StudioErrorCategory::NetworkProvider
        }
        RouterErrorCode::CasConflict => StudioErrorCategory::Conflict,
        RouterErrorCode::StorageError => StudioErrorCategory::Storage,
        _ => StudioErrorCategory::Compatibility,
    };
    format_studio_error_json(
        err.code().as_str(),
        category,
        err.0.retryable,
        reason,
        &err.0.message,
    )
}

fn map_installer_err_to_studio_dto(err: &InstallerError) -> StudioCommandErrorDto {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let (code, category, retryable, reason) = match err {
        InstallerError::DiskSpaceInsufficient(_)
        | InstallerError::StorageCeilingConflict(_)
        | InstallerError::Storage(StorageError::DiskFull(_)) => (
            err.code(),
            StudioErrorCategory::DiskCapacity,
            err.retryable(),
            Some("DISK_FULL"),
        ),
        InstallerError::KeychainLocked(_) => (
            err.code(),
            StudioErrorCategory::Keychain,
            false,
            Some("USER_DENIED"),
        ),
        InstallerError::PublisherKeyMismatch(_)
        | InstallerError::KeyRotationInvalid(_)
        | InstallerError::DigestBlocked(_)
        | InstallerError::UserRejected(_)
        | InstallerError::ApprovalRequired(_) => (
            err.code(),
            StudioErrorCategory::Signing,
            false,
            Some("USER_DENIED"),
        ),
        InstallerError::Contract(_) | InstallerError::InvalidPackage(_) => {
            if lower.contains("signature")
                || lower.contains("key")
                || lower.contains("crypto")
                || lower.contains("digest")
            {
                (
                    err.code(),
                    StudioErrorCategory::Signing,
                    false,
                    Some("INVALID_DATA"),
                )
            } else {
                (
                    err.code(),
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                )
            }
        }
        InstallerError::CasConflict(_)
        | InstallerError::LockHeld(_)
        | InstallerError::SessionActive(_)
        | InstallerError::Storage(StorageError::LockHeld(_)) => {
            (err.code(), StudioErrorCategory::Conflict, true, None)
        }
        InstallerError::HostCompatibility(_)
        | InstallerError::CompatibilityFailed(_)
        | InstallerError::ProbationFailed(_)
        | InstallerError::ReadOnlyRecovery(_)
        | InstallerError::InvalidInput(_)
        | InstallerError::CanaryLeakDetected(_)
        | InstallerError::PausedAtState(_)
        | InstallerError::NotFound(_) => (
            err.code(),
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
        ),
        InstallerError::Storage(_) | InstallerError::Sqlite(_) | InstallerError::Io(_) => (
            err.code(),
            StudioErrorCategory::Storage,
            err.retryable(),
            None,
        ),
        InstallerError::Broker(b) => {
            let host_err = b.to_desktop_host_error("req-broker");
            let cat = if host_err.reason == Some(DesktopHostErrorReason::UserDenied) {
                StudioErrorCategory::Signing
            } else {
                StudioErrorCategory::Storage
            };
            return StudioCommandErrorDto {
                code: format!("{:?}", host_err.code).to_ascii_uppercase(),
                category: cat,
                retryable: host_err.retryable,
                request_id: host_err.request_id,
                reason: host_err.reason.map(|r| format!("{r:?}")),
                current_revision: host_err.current_revision,
                message: msg,
            };
        }
    };
    format_studio_error_dto(code, category, retryable, reason, &msg)
}

fn extract_plist_string_value(xml: &str, key: &str) -> Option<String> {
    let marker = format!("<key>{key}</key>");
    let idx = xml.find(&marker)?;
    let tail = &xml[idx + marker.len()..];
    let start_tag = "<string>";
    let end_tag = "</string>";
    let s_idx = tail.find(start_tag)? + start_tag.len();
    let rest = &tail[s_idx..];
    let e_idx = rest.find(end_tag)?;
    let val = rest[..e_idx].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn scan_legacy_launchers(known_install_ids: &[String]) -> Vec<LegacyLauncherEntryDto> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let apps_dir = PathBuf::from(home).join("Applications");
    let Ok(entries) = fs::read_dir(&apps_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("app") || !path.is_dir() {
            continue;
        }
        let plist_path = path.join("Contents/Info.plist");
        let Ok(plist_xml) = fs::read_to_string(&plist_path) else {
            continue;
        };
        let bundle_id = extract_plist_string_value(&plist_xml, "CFBundleIdentifier");
        let plist_install_id = extract_plist_string_value(&plist_xml, "AntropicInstallId");
        let is_antropic = bundle_id
            .as_deref()
            .is_some_and(|id| id.starts_with("com.antropic.app."))
            || plist_install_id.is_some();
        if !is_antropic {
            continue;
        }
        let registered = plist_install_id
            .as_ref()
            .is_some_and(|iid| known_install_ids.iter().any(|k| k == iid));
        if !registered {
            let bundle_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Unknown.app")
                .to_owned();
            out.push(LegacyLauncherEntryDto {
                bundle_name,
                bundle_path: path.display().to_string(),
                plist_install_id,
                diagnostic: "Launcher bundle on disk has no active registration in registry.sqlite (read-only diagnostic; not auto-imported).".to_owned(),
            });
        }
    }
    out.sort_by(|a, b| a.bundle_name.cmp(&b.bundle_name));
    out
}

fn resolve_registered_bundle_for_install(
    rec: &antropic_storage::InstallRecord,
    apps_dir_override: Option<&std::path::Path>,
) -> (Option<PathBuf>, bool) {
    if let Some(ref lp) = rec.launcher_path {
        let p = PathBuf::from(lp);
        if verify_bundle_for_install(&p, &rec.install_id) {
            return (Some(p), true);
        }
    }
    let apps_dir = apps_dir_override
        .map(std::path::Path::to_path_buf)
        .or_else(|| antropic_installer::recovery::default_applications_dir().ok());
    if let Some(dir) = apps_dir
        && let Some(found) = find_existing_bundle_for_install(&dir, &rec.install_id)
        && verify_bundle_for_install(&found, &rec.install_id)
    {
        return (Some(found), true);
    }
    (rec.launcher_path.as_ref().map(PathBuf::from), false)
}

fn build_keychain_status_dto(
    builder_provider: Option<&str>,
    in_app_provider: Option<&str>,
    destination_label: Option<&str>,
) -> KeychainVaultStatusDto {
    let vault = resolve_default_vault();
    let backend = vault.backend_name().to_owned();
    let b_prov = normalize_provider_key(builder_provider.unwrap_or("openai"));
    let dest = destination_label.map(str::trim).filter(|s| !s.is_empty());

    let mut unlocked = true;
    let mut error_category = None;
    let mut status_message = None;

    let (builder_configured, builder_account_key) = if b_prov == "openai-compat" && dest.is_none() {
        (false, None)
    } else {
        let key_label = if b_prov == "openai-compat" {
            format!("{b_prov}:{}", dest.unwrap_or(""))
        } else {
            b_prov.clone()
        };
        match keychain_status_scoped(&b_prov, "builder", dest) {
            Ok(st) => (st.configured, Some(key_label)),
            Err(err) if err.code() == RouterErrorCode::CapabilityUnavailable => {
                unlocked = false;
                error_category = Some(StudioErrorCategory::Keychain);
                status_message = Some(err.0.message);
                (false, Some(key_label))
            }
            Err(err) => {
                error_category = Some(StudioErrorCategory::Keychain);
                status_message = Some(err.0.message);
                (false, Some(key_label))
            }
        }
    };

    let (in_app_configured, in_app_account_key) = match in_app_provider.map(normalize_provider_key)
    {
        Some(ref p) if !p.is_empty() && p != "off" => {
            if p == "openai-compat" && dest.is_none() {
                (false, None)
            } else {
                match keychain_status_scoped(p, "inapp", dest) {
                    Ok(st) => (st.configured, Some(p.clone())),
                    Err(err) if err.code() == RouterErrorCode::CapabilityUnavailable => {
                        unlocked = false;
                        if error_category.is_none() {
                            error_category = Some(StudioErrorCategory::Keychain);
                            status_message = Some(err.0.message);
                        }
                        (false, Some(p.clone()))
                    }
                    Err(_) => (false, Some(p.clone())),
                }
            }
        }
        _ => (false, None),
    };

    KeychainVaultStatusDto {
        backend,
        unlocked,
        builder_configured,
        builder_account_key,
        in_app_configured,
        in_app_account_key,
        error_category,
        status_message,
    }
}

fn build_installed_app_dto(
    state: &HostState,
    rec: &antropic_storage::InstallRecord,
) -> InstalledAppRecordDto {
    build_installed_app_dto_with_apps_dir(state, rec, None)
}

fn build_installed_app_dto_with_apps_dir(
    state: &HostState,
    rec: &antropic_storage::InstallRecord,
    apps_dir_override: Option<&std::path::Path>,
) -> InstalledAppRecordDto {
    let record_count = AppDatabase::open(&state.data_root, &rec.install_id)
        .and_then(|db| db.compute_totals_snapshot())
        .map(|s| s.row_count)
        .unwrap_or(0);
    let pinned_digests = state
        .broker
        .registry()
        .list_pinned_digests(&rec.install_id)
        .unwrap_or_default();
    let active_digest = rec.active_digest.clone().unwrap_or_default();
    let pinned = !active_digest.is_empty() && pinned_digests.iter().any(|d| d == &active_digest);
    let backup_timestamp = state
        .broker
        .registry()
        .list_backup_receipts(&rec.install_id)
        .ok()
        .and_then(|list| list.into_iter().next())
        .map(|b| b.created_at)
        .unwrap_or_default();

    let (bundle_opt, bundle_valid) = resolve_registered_bundle_for_install(rec, apps_dir_override);
    let launcher_repair_pending = !bundle_valid;
    let launcher_path = if bundle_valid {
        bundle_opt
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let registration_status = if launcher_repair_pending {
        "installed_with_launcher_repair_pending".to_owned()
    } else {
        "registered".to_owned()
    };

    InstalledAppRecordDto {
        install_id: rec.install_id.clone(),
        app_id: rec.app_id.clone(),
        display_name: rec.display_name.clone(),
        sanitized_name: sanitize_app_display_name(&rec.display_name),
        launcher_path,
        publisher_key_id: rec.publisher_key_id.clone(),
        version: rec
            .active_version
            .clone()
            .unwrap_or_else(|| "1.0.0".to_owned()),
        active_digest,
        capabilities: rec
            .capabilities
            .iter()
            .map(|c| capability_to_str(*c).to_owned())
            .collect(),
        installed_at: rec.created_at.clone(),
        pinned,
        record_count,
        backup_timestamp,
        spec_json: rec.spec_json.clone(),
        install_state: rec.install_state.clone(),
        launcher_repair_pending,
        registration_status,
    }
}

pub(crate) fn studio_bootstrap_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioBootstrapRequest,
) -> Result<StudioBootstrapDto, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_get_bootstrap")?;

    let (strict_local_only, _) = load_local_only_state(&state.data_root, None)
        .map_err(|e| map_router_err_to_studio_json(&e))?;

    let raw_installs = state
        .broker
        .registry()
        .list_all_installs()
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    let active_records: Vec<_> = raw_installs
        .into_iter()
        .filter(|r| {
            r.install_state != "UNINSTALLED"
                && r.install_state != "INSTALLING"
                && r.active_digest.is_some()
        })
        .collect();

    let installed_apps: Vec<InstalledAppRecordDto> = active_records
        .iter()
        .map(|rec| build_installed_app_dto(state, rec))
        .collect();

    let known_ids: Vec<String> = installed_apps
        .iter()
        .map(|a| a.install_id.clone())
        .collect();
    let legacy_launch_entries = scan_legacy_launchers(&known_ids);

    let active_installed_id = req
        .active_install_id
        .as_deref()
        .filter(|id| installed_apps.iter().any(|a| a.install_id == *id))
        .map(str::to_owned)
        .or_else(|| installed_apps.first().map(|a| a.install_id.clone()));

    let mut active_install_history = Vec::new();
    let mut grants = Vec::new();
    if let Some(ref active_id) = active_installed_id {
        let active_app = installed_apps.iter().find(|a| &a.install_id == active_id);
        let pinned_digests = state
            .broker
            .registry()
            .list_pinned_digests(active_id)
            .unwrap_or_default();
        let backups = state
            .broker
            .registry()
            .list_backup_receipts(active_id)
            .unwrap_or_default();
        let latest_backup_ts = backups
            .first()
            .map(|b| b.created_at.clone())
            .unwrap_or_default();
        let row_count = active_app.map(|a| a.record_count).unwrap_or(0);

        if let Ok(txs) = state
            .installer
            .registry()
            .list_tx_journal_for_install(active_id)
        {
            let mut seen_digests = std::collections::HashSet::new();
            for tx in txs {
                if !seen_digests.insert(tx.new_digest.clone()) {
                    continue;
                }
                let is_active = active_app.is_some_and(|a| a.active_digest == tx.new_digest);
                let version = if is_active {
                    active_app
                        .map(|a| a.version.clone())
                        .unwrap_or_else(|| "1.0.0".to_owned())
                } else {
                    "prior".to_owned()
                };
                active_install_history.push(VersionHistoryEntryDto {
                    version,
                    digest: tx.new_digest.clone(),
                    record_count: row_count,
                    backup_timestamp: latest_backup_ts.clone(),
                    note: format!("Transaction {} ({})", tx.txn_id, tx.state.as_str()),
                    pinned: pinned_digests.iter().any(|d| d == &tx.new_digest),
                });
            }
        }
        if active_install_history.is_empty()
            && let Some(app) = active_app
        {
            active_install_history.push(VersionHistoryEntryDto {
                version: app.version.clone(),
                digest: app.active_digest.clone(),
                record_count: app.record_count,
                backup_timestamp: app.backup_timestamp.clone(),
                note: "Active installed revision".to_owned(),
                pinned: app.pinned,
            });
        }

        if let Ok(raw_grants) = state.broker.registry().list_grants(active_id) {
            grants = raw_grants
                .into_iter()
                .map(|g| StudioGrantDto {
                    install_id: g.install_id,
                    digest: g.digest,
                    capability: g.capability,
                    constrained_scope: g.constrained_scope,
                    state: g.state.as_str().to_owned(),
                    grant_epoch: g.grant_epoch,
                    updated_at: g.updated_at,
                })
                .collect();
        }
    }

    let recent_receipts = state
        .broker
        .registry()
        .list_privacy_receipts(25)
        .unwrap_or_default()
        .into_iter()
        .map(|r| PrivacyReceiptDto {
            receipt_id: r.receipt_id,
            timestamp: r.created_at,
            purpose: r.purpose,
            destination: r.destination,
            payload_digest: r.payload_digest,
            estimated_tokens: 0,
            estimated_cost_usd: "$0.0000".to_owned(),
            expiry: r.expires_at,
            outcome: match r.decision.as_str() {
                "send_once" => "APPROVED",
                "use_local" => "LOCAL_ONLY",
                "cancel" => "CANCELED",
                _ => "BLOCKED",
            }
            .to_owned(),
        })
        .collect();

    let keychain = build_keychain_status_dto(
        req.builder_provider.as_deref(),
        req.in_app_provider.as_deref(),
        req.destination_label.as_deref(),
    );

    Ok(StudioBootstrapDto {
        ok: true,
        schema_version: REGISTRY_SCHEMA_VERSION,
        data_root: state.data_root.root().display().to_string(),
        offline: state.offline,
        strict_local_only,
        active_installed_id,
        installed_apps,
        active_install_history,
        grants,
        recent_receipts,
        keychain,
        legacy_launch_entries,
    })
}

pub(crate) fn studio_keychain_set_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioKeychainSetRequest,
) -> Result<StudioKeychainMutationResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_keychain_set")?;
    let norm_provider = normalize_provider_key(&req.provider);
    let trimmed_secret = req.secret.trim();
    if trimmed_secret.is_empty() && norm_provider != "ollama" {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Keychain,
            false,
            Some("INVALID_DATA"),
            "Unavailable — enter a Builder API key before saving.",
        ));
    }
    if norm_provider == "ollama" && trimmed_secret.is_empty() {
        let kc =
            build_keychain_status_dto(Some(&norm_provider), None, req.destination_label.as_deref());
        return Ok(StudioKeychainMutationResult {
            ok: true,
            status: StudioOpStatus::Succeeded,
            keychain: kc,
            error: None,
        });
    }

    let scoped = keychain_set_scoped(
        &norm_provider,
        req.scope.as_str(),
        req.destination_label.as_deref(),
        trimmed_secret,
    )
    .map_err(|e| map_router_err_to_studio_json(&e))?;

    let _ = state.broker.diag_log(
        "studio-keychain",
        "key_entry",
        None,
        json!({
            "action": "set",
            "provider": scoped.provider,
            "scope": scoped.scope,
            "backend": scoped.backend,
        }),
        &[],
    );

    let kc = build_keychain_status_dto(
        if req.scope == KeychainScope::Builder {
            Some(&norm_provider)
        } else {
            None
        },
        if req.scope == KeychainScope::Inapp {
            Some(&norm_provider)
        } else {
            None
        },
        req.destination_label.as_deref(),
    );

    Ok(StudioKeychainMutationResult {
        ok: true,
        status: StudioOpStatus::Succeeded,
        keychain: kc,
        error: None,
    })
}

pub(crate) fn studio_keychain_delete_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioKeychainDeleteRequest,
) -> Result<StudioKeychainMutationResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_keychain_delete")?;
    let norm_provider = normalize_provider_key(&req.provider);
    let scoped = keychain_delete_scoped(
        &norm_provider,
        req.scope.as_str(),
        req.destination_label.as_deref(),
    )
    .map_err(|e| map_router_err_to_studio_json(&e))?;

    let _ = state.broker.diag_log(
        "studio-keychain",
        "key_entry",
        None,
        json!({
            "action": "delete",
            "provider": scoped.provider,
            "scope": scoped.scope,
            "backend": scoped.backend,
        }),
        &[],
    );

    let kc = build_keychain_status_dto(
        if req.scope == KeychainScope::Builder {
            Some(&norm_provider)
        } else {
            None
        },
        if req.scope == KeychainScope::Inapp {
            Some(&norm_provider)
        } else {
            None
        },
        req.destination_label.as_deref(),
    );

    Ok(StudioKeychainMutationResult {
        ok: true,
        status: StudioOpStatus::Succeeded,
        keychain: kc,
        error: None,
    })
}

pub(crate) fn studio_keychain_status_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioKeychainStatusRequest,
) -> Result<StudioKeychainMutationResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_keychain_status")?;
    let norm_provider = normalize_provider_key(&req.provider);
    let _ = keychain_status_scoped(
        &norm_provider,
        req.scope.as_str(),
        req.destination_label.as_deref(),
    )
    .map_err(|e| map_router_err_to_studio_json(&e))?;

    let kc = build_keychain_status_dto(
        if req.scope == KeychainScope::Builder {
            Some(&norm_provider)
        } else {
            None
        },
        if req.scope == KeychainScope::Inapp {
            Some(&norm_provider)
        } else {
            None
        },
        req.destination_label.as_deref(),
    );

    Ok(StudioKeychainMutationResult {
        ok: true,
        status: StudioOpStatus::Succeeded,
        keychain: kc,
        error: None,
    })
}

pub(crate) fn studio_list_installed_records_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioListInstalledRecordsRequest,
) -> Result<StudioListInstalledRecordsResult, String> {
    authenticate_studio_admin(
        state,
        binding,
        actual_origin,
        "studio_list_installed_records",
    )?;
    validate_safe_id(&req.install_id, "install_id")
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    let install = state
        .installer
        .get_install(&req.install_id)
        .map_err(|e| {
            serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default()
        })?
        .ok_or_else(|| {
            format_studio_error_json(
                "NOT_FOUND",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!("install '{}' is not registered", req.install_id),
            )
        })?;

    if install.install_state == "UNINSTALLED" {
        return Err(format_studio_error_json(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Policy,
            false,
            Some("CAPABILITY_REVOKED"),
            &format!("install '{}' is uninstalled", req.install_id),
        ));
    }

    let app_db = state
        .broker
        .open_app_db(&req.install_id)
        .map_err(|e| format_broker_error_json(&e))?;
    let limit = req.limit.clamp(1, 500);
    let page = app_db
        .records_list(&RecordsListRequest {
            category: req.category.clone(),
            filter_field: req.filter_field.clone(),
            filter_value: req.filter_value.clone(),
            cursor: req.cursor.clone(),
            limit,
        })
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;
    let snap = app_db
        .compute_totals_snapshot()
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    Ok(StudioListInstalledRecordsResult {
        ok: true,
        install_id: req.install_id.clone(),
        active_digest: install.active_digest.unwrap_or_default(),
        rows: page.rows,
        next: page.next,
        total_row_count: snap.row_count,
        filtered_total_minor: page.filtered_total_minor,
        filtered_totals_by_currency: page.filtered_totals_by_currency,
        error: None,
    })
}

pub(crate) fn studio_cancel_operation_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioCancelOperationRequest,
) -> Result<StudioCancelOperationResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_cancel_operation")?;
    let op_id = req.operation_id.trim();
    if op_id.is_empty() {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Canceled,
            false,
            Some("INVALID_DATA"),
            "operationId must be non-empty",
        ));
    }
    let _ = state.cancel_studio_op(&binding.label, op_id);
    let _ = state
        .broker
        .registry()
        .cancel_studio_op(&binding.label, op_id)
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    Ok(StudioCancelOperationResult {
        ok: true,
        operation_id: op_id.to_owned(),
        status: StudioOpStatus::Canceled,
    })
}

pub(crate) fn studio_set_local_only_policy_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioSetLocalOnlyRequest,
) -> Result<StudioSetLocalOnlyResult, String> {
    authenticate_studio_admin(
        state,
        binding,
        actual_origin,
        "studio_set_local_only_policy",
    )?;
    let _ = policy_set_local_only(&state.data_root, req.enabled, None, None, None, None)
        .map_err(|e| map_router_err_to_studio_json(&e))?;
    Ok(StudioSetLocalOnlyResult {
        ok: true,
        strict_local_only: req.enabled,
    })
}

pub(crate) fn studio_install_package_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioInstallPackageRequest,
) -> Result<StudioInstallPackageResult, String> {
    studio_install_package_with_apps_dir(state, binding, actual_origin, req, None)
}

fn compute_studio_install_request_hash(req: &StudioInstallPackageRequest) -> String {
    let normalized = json!({
        "candidateId": req.candidate_id.as_deref().map(str::trim),
        "packagePath": req.package_path.as_deref().map(str::trim),
        "candidatePath": req.candidate_path.as_deref().map(str::trim),
        "expectedCandidateDigest": req.expected_candidate_digest.as_deref().map(str::trim),
        "verdictPath": req.verdict_path.as_deref().map(str::trim),
        "installId": req.install_id.as_deref().map(str::trim),
        "displayName": req.display_name.as_deref().map(str::trim),
        "updateMode": req.update_mode,
        "expectedBaseDigest": req.expected_base_digest.as_deref().map(str::trim),
        "importInitialRows": req.import_initial_rows,
        "importBatchId": req.import_batch_id.as_deref().map(str::trim),
        "approve": req.approve,
    });
    let raw = serde_json::to_string(&normalized).unwrap_or_default();
    let canonical = parse_strict_json(&raw)
        .and_then(|s| canonicalize_jcs_bytes(&s))
        .unwrap_or_else(|_| raw.into_bytes());
    sha256_hex(&canonical)
}

fn has_parent_dir_component(p: &std::path::Path) -> bool {
    p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

#[allow(clippy::result_large_err)]
fn execute_studio_install_inner(
    state: &HostState,
    req: &StudioInstallPackageRequest,
    op_id: &str,
    request_hash: &str,
    applications_dir_override: Option<&std::path::Path>,
) -> Result<(StudioInstallPackageResult, String), (String, &'static str)> {
    let fail = |code: &str,
                cat: StudioErrorCategory,
                retryable: bool,
                reason: Option<&str>,
                msg: &str,
                op_status: &'static str|
     -> (String, &'static str) {
        (
            format_studio_error_json(code, cat, retryable, reason, msg),
            op_status,
        )
    };

    if req.approve == Some(false) {
        return Err(fail(
            "USER_REJECTED",
            StudioErrorCategory::Compatibility,
            false,
            Some("USER_DENIED"),
            "Package installation requires explicit user scope approval (approve=false rejected).",
            "blocked",
        ));
    }

    let cand_dir = state.data_root.candidates_dir();
    let (pkg_path, expected_job_digest): (PathBuf, Option<String>) = if let Some(cid_raw) = req
        .candidate_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_safe_id(cid_raw, "candidate_id")
            .map_err(|e| (format_broker_error_json(&BrokerError::from(e)), "failed"))?;
        let job = state
            .broker
            .registry()
            .get_generation_job_by_candidate_id(cid_raw)
            .map_err(|e| (format_broker_error_json(&BrokerError::from(e)), "failed"))?
            .ok_or_else(|| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("candidateId '{cid_raw}' was not produced by a host generation job."),
                    "failed",
                )
            })?;
        if job.status != "succeeded" {
            return Err(fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                &format!(
                    "candidateId '{cid_raw}' generation job status is '{}' (expected 'succeeded').",
                    job.status
                ),
                "failed",
            ));
        }
        let job_pkg_str = job.candidate_path.as_deref().ok_or_else(|| {
            fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!("candidateId '{cid_raw}' is missing host candidate_path."),
                "failed",
            )
        })?;
        let canon_cand_dir = fs::canonicalize(&cand_dir).map_err(|e| {
            fail(
                "STORAGE_ERROR",
                StudioErrorCategory::Storage,
                false,
                None,
                &format!("candidates directory unavailable: {e}"),
                "failed",
            )
        })?;
        let canon_job_pkg = fs::canonicalize(job_pkg_str).map_err(|e| {
            fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!("host candidate artifact '{job_pkg_str}' missing on disk: {e}"),
                "failed",
            )
        })?;
        if !canon_job_pkg.starts_with(&canon_cand_dir) || !canon_job_pkg.is_file() {
            return Err(fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Policy,
                false,
                Some("INVALID_DATA"),
                "host candidate artifact escaped DataRoot/candidates containment.",
                "blocked",
            ));
        }
        for supplied in [req.package_path.as_deref(), req.candidate_path.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let canon_supplied = fs::canonicalize(supplied).map_err(|e| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("supplied package path '{supplied}' could not be resolved: {e}"),
                    "failed",
                )
            })?;
            if canon_supplied != canon_job_pkg {
                return Err(fail(
                    "SIGNING_REJECTED",
                    StudioErrorCategory::Signing,
                    false,
                    Some("INVALID_DATA"),
                    "supplied packagePath does not match the host-owned candidate artifact for candidateId.",
                    "blocked",
                ));
            }
        }
        (canon_job_pkg, job.release_digest)
    } else {
        let raw_pkg = req
            .package_path
            .as_deref()
            .or(req.candidate_path.as_deref())
            .map(str::trim)
            .unwrap_or("");
        if raw_pkg.is_empty() {
            return Err(fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                "Verified .deskpkg candidate packagePath or candidateId is required before installing.",
                "failed",
            ));
        }
        let raw_path = PathBuf::from(raw_pkg);
        if has_parent_dir_component(&raw_path) {
            return Err(fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Policy,
                false,
                Some("INVALID_DATA"),
                "path traversal ('..') is disallowed in packagePath.",
                "blocked",
            ));
        }
        let canon_pkg = fs::canonicalize(&raw_path).map_err(|e| {
            fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                &format!("invalid package '{}': {e}", raw_path.display()),
                "failed",
            )
        })?;
        if let (Some(p1), Some(p2)) = (
            req.package_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            req.candidate_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            let c2 = fs::canonicalize(p2).map_err(|e| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("invalid candidatePath '{p2}': {e}"),
                    "failed",
                )
            })?;
            if canon_pkg != c2 {
                return Err(fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("packagePath '{p1}' and candidatePath '{p2}' disagree"),
                    "failed",
                ));
            }
        }
        (canon_pkg, None)
    };

    let verified_pkg = read_and_verify_deskpkg_file(&pkg_path).map_err(|e| {
        fail(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            &format!("invalid package '{}': {e}", pkg_path.display()),
            "failed",
        )
    })?;

    if let Some(ref job_digest) = expected_job_digest
        && verified_pkg.release_digest != *job_digest
    {
        return Err(fail(
            "SIGNING_REJECTED",
            StudioErrorCategory::Signing,
            false,
            Some("INVALID_DATA"),
            &format!(
                "Digest mismatch: candidate digest {} != generation job digest {}",
                verified_pkg.release_digest, job_digest
            ),
            "blocked",
        ));
    }

    if let Some(ref exp_digest) = req.expected_candidate_digest {
        let trimmed_exp = exp_digest
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(exp_digest.trim());
        if !trimmed_exp.is_empty() && verified_pkg.release_digest != trimmed_exp {
            return Err(fail(
                "SIGNING_REJECTED",
                StudioErrorCategory::Signing,
                false,
                Some("INVALID_DATA"),
                &format!(
                    "Digest mismatch: candidate digest {} != expected {}",
                    verified_pkg.release_digest, trimmed_exp
                ),
                "blocked",
            ));
        }
    }

    let fail_verdict = |msg: &str| -> (String, &'static str) {
        fail(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Compatibility,
            false,
            Some("BEHAVIORAL_EVAL_REQUIRED"),
            msg,
            "failed",
        )
    };

    let db_verdict = state
        .broker
        .registry()
        .get_latest_accepted_verdict_for_digest(&verified_pkg.release_digest, EVALUATOR_REVISION)
        .map_err(|e| (format_broker_error_json(&BrokerError::from(e)), "failed"))?
        .ok_or_else(|| {
            fail_verdict(
                "Verified publisher signature alone cannot authorize install; a DB-backed ACCEPTED behavioral verdict is required.",
            )
        })?;

    if !db_verdict.accepted
        || db_verdict.disposition != "ACCEPTED"
        || db_verdict.evaluator_revision != EVALUATOR_REVISION
    {
        return Err(fail_verdict(
            "Stored behavioral verdict is not ACCEPTED for current evaluatorRevision; install blocked.",
        ));
    }
    if let Some(cid) = req
        .candidate_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && db_verdict.candidate_id != cid
    {
        return Err(fail_verdict(&format!(
            "Stored behavioral verdict belongs to candidate '{}', not requested candidate '{cid}'; install blocked.",
            db_verdict.candidate_id
        )));
    }

    let checks_run: Vec<String> =
        serde_json::from_str(&db_verdict.checks_run_json).unwrap_or_default();
    let required_checks: &[&str] = &[
        "deskpkg_signature_and_manifest",
        "appspec_v1_validation",
        "schema_records_consistency",
        "requested_layout_and_filter_contract",
        "pinned_renderer_assets_digest",
        "isolated_preview_db_7_row_totals_5600_1619_2380",
        "isolated_preview_db_cas_update_and_cursor_pagination",
        "isolated_preview_db_multi_currency_minor_units",
        #[cfg(all(target_os = "macos", not(test)))]
        "isolated_wkwebview_dom_preview",
    ];
    for req_check in required_checks {
        if !checks_run.iter().any(|c| c == req_check) {
            return Err(fail_verdict(&format!(
                "Behavioral verdict missing required check '{req_check}'; install blocked."
            )));
        }
    }

    let db_vp_str = db_verdict.verdict_path.as_deref().ok_or_else(|| {
        fail_verdict("Stored behavioral verdict missing verdict_path; install blocked.")
    })?;
    let effective_verdict_path = PathBuf::from(db_vp_str);
    if !effective_verdict_path.is_file() {
        return Err(fail_verdict(&format!(
            "Stored behavioral verdict file '{}' is missing on disk; install blocked.",
            effective_verdict_path.display()
        )));
    }

    if let Some(req_vp_str) = req.verdict_path.as_deref() {
        let req_vp = PathBuf::from(req_vp_str);
        let canon_db = fs::canonicalize(&effective_verdict_path)
            .map_err(|e| fail_verdict(&format!("failed canonicalizing DB verdict path: {e}")))?;
        let canon_req = fs::canonicalize(&req_vp).map_err(|e| {
            fail_verdict(&format!(
                "failed reading behavioral verdict '{}': {e}",
                req_vp.display()
            ))
        })?;
        if canon_req != canon_db {
            return Err(fail_verdict(
                "Provided verdictPath does not match the DB-backed behavioral verdict for this candidate; install blocked.",
            ));
        }
        let raw_v = fs::read_to_string(&req_vp).map_err(|e| {
            fail_verdict(&format!(
                "failed reading behavioral verdict '{}': {e}",
                req_vp.display()
            ))
        })?;
        let val: Value = serde_json::from_str(&raw_v).unwrap_or(Value::Null);
        let matches_id =
            val.get("verdictId").and_then(Value::as_str) == Some(db_verdict.verdict_id.as_str());
        let matches_digest = val.get("releaseDigest").and_then(Value::as_str)
            == Some(verified_pkg.release_digest.as_str());
        let matches_rev =
            val.get("evaluatorRevision").and_then(Value::as_str) == Some(EVALUATOR_REVISION);
        let accepted = val.get("accepted").and_then(Value::as_bool) == Some(true)
            && val.get("disposition").and_then(Value::as_str) == Some("ACCEPTED");
        if !(matches_id && matches_digest && matches_rev && accepted) {
            return Err(fail_verdict(
                "Behavioral verdict file does not match the DB-backed ACCEPTED verdict for this candidate; install blocked.",
            ));
        }
    }

    let trimmed_base_digest = req
        .expected_base_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix("sha256:").unwrap_or(s));
    if req.update_mode || trimmed_base_digest.is_some() {
        let target_iid = req
            .install_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    "installId is required when updateMode or expectedBaseDigest is specified.",
                    "failed",
                )
            })?;
        let existing = state
            .installer
            .get_install(target_iid)
            .map_err(|e| {
                (
                    serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default(),
                    "failed",
                )
            })?
            .ok_or_else(|| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("install '{target_iid}' not found for update/base digest check."),
                    "failed",
                )
            })?;
        if existing.install_state == "UNINSTALLED" {
            return Err(fail(
                "VALIDATION_ERROR",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                &format!("install '{target_iid}' is uninstalled."),
                "failed",
            ));
        }
        if let Some(exp_base) = trimmed_base_digest
            && existing.active_digest.as_deref() != Some(exp_base)
        {
            return Err(fail(
                "OPERATION_CONFLICT",
                StudioErrorCategory::Conflict,
                false,
                None,
                &format!(
                    "expectedBaseDigest mismatch for '{target_iid}': active '{}' != expected '{exp_base}'",
                    existing.active_digest.as_deref().unwrap_or("")
                ),
                "failed",
            ));
        }
    }

    // Pre-validate import_initial_rows and import_batch_id BEFORE mutating registry/disk
    let mut prevalidated_seed_rows: Vec<SeedRecord> = Vec::new();
    let mut effective_batch_id: Option<String> = None;
    if let Some(ref initial_rows) = req.import_initial_rows
        && !initial_rows.is_empty()
    {
        let batch_id = match req
            .import_batch_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(bid) => {
                validate_safe_id(bid, "import_batch_id")
                    .map_err(|e| (format_broker_error_json(&BrokerError::from(e)), "failed"))?;
                bid.to_owned()
            }
            None => format!("install-{}", &sha256_hex(op_id.as_bytes())[..16]),
        };
        let mut seen_ids = std::collections::HashSet::with_capacity(initial_rows.len());
        for r in initial_rows {
            if !seen_ids.insert(r.id.as_str()) {
                return Err(fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("duplicate initial row id '{}'", r.id),
                    "failed",
                ));
            }
            r.validate().map_err(|e| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("invalid initial row '{}': {e}", r.id),
                    "failed",
                )
            })?;
            validate_iso4217_currency(&r.currency).map_err(|e| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("invalid initial row currency '{}': {e}", r.currency),
                    "failed",
                )
            })?;
            let amount_minor = parse_minor_units(&r.amount_minor).map_err(|e| {
                fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &format!("invalid initial row amountMinor '{}': {e}", r.amount_minor),
                    "failed",
                )
            })?;
            prevalidated_seed_rows.push(SeedRecord {
                id: r.id.clone(),
                external_id: None,
                category: r.category.clone(),
                amount_minor,
                currency: r.currency.clone(),
                status: r.status,
                note: r.note.clone(),
                source_fields_json: "{}".to_owned(),
            });
        }
        let target_install_id = if let Some(iid) = req
            .install_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(iid.to_owned())
        } else {
            state
                .installer
                .registry()
                .find_installs_by_app_id(&verified_pkg.manifest.app_id)
                .map_err(|e| {
                    (
                        serde_json::to_string(&map_installer_err_to_studio_dto(&e))
                            .unwrap_or_default(),
                        "failed",
                    )
                })?
                .into_iter()
                .find(|r| r.install_state != "UNINSTALLED" && r.active_digest.is_some())
                .map(|r| r.install_id)
        };
        if let Some(ref target_iid) = target_install_id
            && let Ok(app_db_path) = state.data_root.app_db_path(target_iid)
            && app_db_path.is_file()
        {
            antropic_storage::prevalidate_seed_batch_at_path(
                &app_db_path,
                &prevalidated_seed_rows,
                &batch_id,
            )
            .map_err(|err| match err {
                antropic_storage::StorageError::OperationConflict(msg) => fail(
                    "OPERATION_CONFLICT",
                    StudioErrorCategory::Conflict,
                    false,
                    None,
                    &msg,
                    "failed",
                ),
                antropic_storage::StorageError::InvalidData(msg) => fail(
                    "VALIDATION_ERROR",
                    StudioErrorCategory::Compatibility,
                    false,
                    Some("INVALID_DATA"),
                    &msg,
                    "failed",
                ),
                other => (
                    format_broker_error_json(&BrokerError::from(other)),
                    "failed",
                ),
            })?;
        }
        effective_batch_id = Some(batch_id);
    }

    let install_req = InstallRequest {
        package_path: pkg_path,
        install_id: req.install_id.clone(),
        display_name: req.display_name.clone(),
        applications_dir: applications_dir_override.map(std::path::Path::to_path_buf),
        verdict_path: Some(effective_verdict_path),
        capabilities_csv: None,
        approve: req.approve.unwrap_or(true),
        reject: false,
        non_interactive: true,
        fork: false,
        rotation_proof_path: None,
        confirm_rotation: false,
        rebind_retained_data: false,
        offline: state.offline,
        host_version: None,
        host_bin: None,
        launcher_bin: None,
        simulate_free_bytes: None,
        pause_at_state: None,
    };

    let outcome = state.installer.install(&install_req).map_err(|err| {
        let dto = map_installer_err_to_studio_dto(&err);
        let status_str = if matches!(
            dto.category,
            StudioErrorCategory::Signing | StudioErrorCategory::Compatibility
        ) {
            "blocked"
        } else {
            "failed"
        };
        let err_json = serde_json::to_string(&dto).unwrap_or_default();
        (err_json, status_str)
    })?;

    if !prevalidated_seed_rows.is_empty()
        && let Some(ref batch_id) = effective_batch_id
    {
        let app_db = state
            .broker
            .open_app_db(&outcome.install_id)
            .map_err(|e| (format_broker_error_json(&e), "failed"))?;
        app_db
            .seed_records_with_batch(&prevalidated_seed_rows, batch_id)
            .map_err(|e| (format_broker_error_json(&BrokerError::from(e)), "failed"))?;
    }

    let persisted = state
        .installer
        .get_install(&outcome.install_id)
        .map_err(|e| {
            (
                serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default(),
                "failed",
            )
        })?
        .ok_or_else(|| {
            fail(
                "STORAGE_ERROR",
                StudioErrorCategory::Storage,
                false,
                None,
                &format!(
                    "install '{}' failed post-commit registry verification",
                    outcome.install_id
                ),
                "failed",
            )
        })?;

    if persisted.active_digest.as_deref() != Some(outcome.active_digest.as_str())
        || persisted.app_id != verified_pkg.manifest.app_id
        || persisted.publisher_key_id != verified_pkg.manifest.publisher_key_id
    {
        return Err(fail(
            "STORAGE_ERROR",
            StudioErrorCategory::Storage,
            false,
            None,
            &format!(
                "post-commit registry readback mismatch for install '{}'",
                outcome.install_id
            ),
            "failed",
        ));
    }

    let installed_app =
        build_installed_app_dto_with_apps_dir(state, &persisted, applications_dir_override);
    let launcher_repair_pending =
        outcome.launcher_bundle_path.is_none() || installed_app.launcher_repair_pending;
    let install_outcome_status = if launcher_repair_pending {
        "installed_with_launcher_repair_pending".to_owned()
    } else {
        "installed".to_owned()
    };

    let result = StudioInstallPackageResult {
        ok: true,
        status: StudioOpStatus::Succeeded,
        operation_id: op_id.to_owned(),
        request_hash: request_hash.to_owned(),
        launcher_repair_pending,
        install_outcome_status,
        installed_app: Some(installed_app),
        error: None,
    };
    Ok((result, outcome.install_id))
}

fn studio_install_package_with_apps_dir(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioInstallPackageRequest,
    applications_dir_override: Option<&std::path::Path>,
) -> Result<StudioInstallPackageResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_install_package")?;

    let op_id = req.operation_id.trim();
    if op_id.is_empty() {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            "operationId is required for studio_install_package",
        ));
    }

    let request_hash = compute_studio_install_request_hash(req);

    match state
        .broker
        .registry()
        .begin_or_replay_studio_op(&binding.label, op_id, "install_package", &request_hash)
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?
    {
        StudioOpBeginOutcome::Accepted => {}
        StudioOpBeginOutcome::Conflict { .. } => {
            return Err(format_studio_error_json(
                "OPERATION_CONFLICT",
                StudioErrorCategory::Conflict,
                false,
                None,
                &format!("operationId '{op_id}' was reused with a different request payload"),
            ));
        }
        StudioOpBeginOutcome::Replay(existing) => {
            if existing.status == "succeeded"
                && let Some(ref res_json) = existing.result_json
                && let Ok(parsed) = serde_json::from_str::<StudioInstallPackageResult>(res_json)
            {
                return Ok(parsed);
            }
            if existing.status == "canceled" {
                return Err(format_studio_error_json(
                    "CANCELED",
                    StudioErrorCategory::Canceled,
                    false,
                    Some("USER_DENIED"),
                    "operation was canceled",
                ));
            }
            if existing.status == "running" || existing.status == "accepted" {
                return Err(format_studio_error_json(
                    "OPERATION_CONFLICT",
                    StudioErrorCategory::Conflict,
                    true,
                    None,
                    &format!("operation '{op_id}' is already in progress"),
                ));
            }
            if let Some(err_json) = existing.error_json {
                return Err(err_json);
            }
            return Err(format_studio_error_json(
                "COMPATIBILITY_REJECTED",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                "prior operation with same operationId failed",
            ));
        }
    }

    match execute_studio_install_inner(state, req, op_id, &request_hash, applications_dir_override)
    {
        Ok((result, install_id)) => {
            let result_json = serde_json::to_string(&result).unwrap_or_default();
            let _ = state.broker.registry().complete_studio_op(
                &binding.label,
                op_id,
                "succeeded",
                Some(&install_id),
                Some(&result_json),
                None,
            );
            Ok(result)
        }
        Err((err_json, op_status)) => {
            let _ = state.broker.registry().complete_studio_op(
                &binding.label,
                op_id,
                op_status,
                None,
                None,
                Some(&err_json),
            );
            Err(err_json)
        }
    }
}

pub(crate) fn studio_recreate_launcher_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioRecreateLauncherRequest,
) -> Result<StudioRecreateLauncherResult, String> {
    studio_recreate_launcher_with_apps_dir(state, binding, actual_origin, req, None)
}

fn studio_recreate_launcher_with_apps_dir(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioRecreateLauncherRequest,
    applications_dir_override: Option<&std::path::Path>,
) -> Result<StudioRecreateLauncherResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_recreate_launcher")?;
    let uuid = validate_uuid_install_id(req.install_id.trim()).map_err(|e| {
        format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            &e.to_string(),
        )
    })?;
    let iid = uuid.to_string();
    let report = antropic_installer::recovery::recreate_launcher_with_options(
        state.installer.registry(),
        &iid,
        applications_dir_override,
        None,
        Some(state.data_root.root()),
        None,
    )
    .map_err(|e| serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default())?;

    let launcher_repair_pending = report.launcher_bundle_path.is_none();
    let bundle_str = report
        .launcher_bundle_path
        .as_ref()
        .map(|p| p.display().to_string());
    let registration_status = if launcher_repair_pending {
        "installed_with_launcher_repair_pending".to_owned()
    } else {
        "registered".to_owned()
    };
    let message = match bundle_str {
        Some(ref p) => format!("Launcher repaired and registered at {p}."),
        None => {
            "Applications directory unwritable; app remains registered in open-in-runtime fallback mode."
                .to_owned()
        }
    };
    Ok(StudioRecreateLauncherResult {
        ok: true,
        status: StudioOpStatus::Succeeded,
        install_id: iid,
        launcher_bundle_path: bundle_str,
        launcher_repair_pending,
        registration_status,
        message,
        error: None,
    })
}

pub(crate) fn studio_open_installed_app_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioOpenInstalledAppRequest,
) -> Result<StudioOpenInstalledAppResult, String> {
    studio_open_installed_app_with_options(state, binding, actual_origin, req, None, None, 10_000)
}

#[allow(clippy::too_many_arguments)]
fn studio_open_installed_app_with_options(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioOpenInstalledAppRequest,
    applications_dir_override: Option<&std::path::Path>,
    host_bin_override: Option<&std::path::Path>,
    wait_timeout_ms: u64,
) -> Result<StudioOpenInstalledAppResult, String> {
    studio_open_installed_app_with_probes(
        state,
        binding,
        actual_origin,
        req,
        applications_dir_override,
        host_bin_override,
        wait_timeout_ms,
        find_running_guest_pid,
        |pid, iid| verify_guest_process_identity(pid, iid).unwrap_or(false),
    )
}

#[allow(clippy::too_many_arguments)]
fn studio_open_installed_app_with_probes<F, V>(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioOpenInstalledAppRequest,
    applications_dir_override: Option<&std::path::Path>,
    host_bin_override: Option<&std::path::Path>,
    wait_timeout_ms: u64,
    find_running_guest: F,
    verify_guest_proc: V,
) -> Result<StudioOpenInstalledAppResult, String>
where
    F: Fn(&str) -> Option<u32>,
    V: Fn(u32, &str) -> bool,
{
    authenticate_studio_admin(state, binding, actual_origin, "studio_open_installed_app")?;
    let uuid = validate_uuid_install_id(req.install_id.trim()).map_err(|e| {
        format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            &e.to_string(),
        )
    })?;
    let iid = uuid.to_string();

    let install = state
        .installer
        .get_install(&iid)
        .map_err(|e| {
            serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default()
        })?
        .ok_or_else(|| {
            format_studio_error_json(
                "NOT_FOUND",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!("install '{iid}' is not registered in registry.sqlite"),
            )
        })?;

    if install.install_state == "UNINSTALLED" {
        return Err(format_studio_error_json(
            "NOT_FOUND",
            StudioErrorCategory::Storage,
            false,
            Some("INVALID_DATA"),
            &format!("install '{iid}' has been uninstalled"),
        ));
    }

    let expected_digest = install.active_digest.clone().ok_or_else(|| {
        format_studio_error_json(
            "STORAGE_ERROR",
            StudioErrorCategory::Storage,
            false,
            Some("INVALID_DATA"),
            &format!("install '{iid}' has no active digest"),
        )
    })?;
    let active_version = install
        .active_version
        .clone()
        .unwrap_or_else(|| "1.0.0".to_owned());
    let expected_origin = antropic_broker::canonical_app_origin(&iid);
    let guest_label = format!("guest-{iid}");

    let fail_open = |code: &str,
                     category: StudioErrorCategory,
                     retryable: bool,
                     reason: Option<&str>,
                     bundle_path: String,
                     offer_repair: Option<bool>,
                     message: String|
     -> StudioOpenInstalledAppResult {
        StudioOpenInstalledAppResult {
            ok: false,
            status: StudioOpStatus::Failed,
            install_id: iid.clone(),
            action: code.to_ascii_lowercase(),
            pid: 0,
            bundle_path,
            active_digest: expected_digest.clone(),
            active_version: active_version.clone(),
            origin: expected_origin.clone(),
            window_label: guest_label.clone(),
            readiness_verified: false,
            message: message.clone(),
            offer_repair,
            error: Some(StudioCommandErrorDto {
                code: code.to_owned(),
                category,
                retryable,
                request_id: format!("req-{}", Uuid::new_v4()),
                reason: reason.map(str::to_owned),
                current_revision: None,
                message,
            }),
        }
    };

    // 1. Verify registered .app bundle
    let (bundle_opt, bundle_valid) =
        resolve_registered_bundle_for_install(&install, applications_dir_override);
    let bundle_path = match bundle_opt {
        Some(p) if bundle_valid => p,
        other => {
            let p_str = other.map(|p| p.display().to_string()).unwrap_or_default();
            return Ok(fail_open(
                "MISSING_LAUNCHER",
                StudioErrorCategory::Storage,
                false,
                Some("LAUNCHER_REPAIR_REQUIRED"),
                p_str,
                Some(true),
                format!(
                    "Registered macOS launcher bundle for '{}' ({iid}) is missing or broken; repair launcher before opening.",
                    install.display_name
                ),
            ));
        }
    };
    let bundle_str = bundle_path.display().to_string();

    // 2. Verify signed host binary (check explicit/standard paths, then bundle Info.plist AntropicHostPath)
    let plist_host_hint =
        read_plist_string_value(&bundle_path.join("Contents/Info.plist"), "AntropicHostPath")
            .map(PathBuf::from);
    let host_bin =
        match resolve_host_binary_with_hint(host_bin_override, plist_host_hint.as_deref()) {
            Ok(p) => p,
            Err(LauncherError::RuntimeMissing(msg)) => {
                return Ok(fail_open(
                    "UNAVAILABLE_HOST",
                    StudioErrorCategory::NativeBridge,
                    false,
                    Some("HOST_UNAVAILABLE"),
                    bundle_str,
                    None,
                    msg,
                ));
            }
            Err(err) => {
                return Ok(fail_open(
                    "UNAVAILABLE_HOST",
                    StudioErrorCategory::NativeBridge,
                    false,
                    Some("HOST_UNAVAILABLE"),
                    bundle_str,
                    None,
                    err.to_string(),
                ));
            }
        };
    if let Err(err) = verify_host_binary(&host_bin) {
        return Ok(fail_open(
            "UNAVAILABLE_HOST",
            StudioErrorCategory::Signing,
            false,
            Some("HOST_SIGNATURE_INVALID"),
            bundle_str,
            None,
            err.to_string(),
        ));
    }

    // 3. Strictly pre-verify installed package assets before launching
    let version_dir = state
        .data_root
        .app_version_dir(&iid, &expected_digest)
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;
    if let Err(asset_err) = load_installed_assets(
        Some(&version_dir),
        &install.display_name,
        install.spec_json.as_deref(),
    ) {
        return Ok(fail_open(
            "ASSETS_MISSING",
            StudioErrorCategory::Storage,
            false,
            Some("INVALID_DATA"),
            bundle_str,
            None,
            format!("Installed revision assets failed strict verification: {asset_err}"),
        ));
    }

    // 4. Inspect existing guest process / session lease
    let leased_pid = state
        .installer
        .registry()
        .find_ready_guest_session(&iid, &expected_digest)
        .map_err(|e| {
            serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default()
        })?;
    let running_pid = find_running_guest(&iid);

    if let (Some(lpid), Some(rpid)) = (leased_pid, running_pid)
        && lpid != rpid
    {
        return Ok(fail_open(
            "WRONG_PROCESS",
            StudioErrorCategory::Policy,
            false,
            Some("WRONG_PROCESS"),
            bundle_str,
            None,
            format!(
                "Session lease pid {lpid} conflicts with running guest process pid {rpid} for '{iid}'."
            ),
        ));
    }

    if leased_pid.is_none() {
        let leased_digests = state
            .installer
            .registry()
            .active_session_leased_digests(&iid)
            .map_err(|e| {
                serde_json::to_string(&map_installer_err_to_studio_dto(&e)).unwrap_or_default()
            })?;
        if let Some(other_digest) = leased_digests.into_iter().find(|d| d != &expected_digest) {
            return Ok(fail_open(
                "WRONG_PROCESS",
                StudioErrorCategory::Policy,
                false,
                Some("WRONG_PROCESS"),
                bundle_str,
                None,
                format!(
                    "Active session lease for '{iid}' holds digest {other_digest} instead of expected active digest {expected_digest}."
                ),
            ));
        }
    }

    if let Some(candidate_pid) = leased_pid.or(running_pid) {
        if !verify_guest_proc(candidate_pid, &iid) {
            return Ok(fail_open(
                "WRONG_PROCESS",
                StudioErrorCategory::Policy,
                false,
                Some("WRONG_PROCESS"),
                bundle_str,
                None,
                format!(
                    "PID {candidate_pid} claimed guest session for '{iid}' but did not match verified antropic-desktop --mode guest --install-id {iid}."
                ),
            ));
        }

        let deadline = std::time::Instant::now() + Duration::from_millis(wait_timeout_ms.max(100));
        loop {
            let ready_pid = state
                .installer
                .registry()
                .find_ready_guest_session(&iid, &expected_digest)
                .ok()
                .flatten();
            if let Some(other_pid) = ready_pid
                && other_pid != candidate_pid
            {
                return Ok(fail_open(
                    "WRONG_PROCESS",
                    StudioErrorCategory::Policy,
                    false,
                    Some("WRONG_PROCESS"),
                    bundle_str,
                    None,
                    format!(
                        "Session lease moved to pid {other_pid} (expected pid {candidate_pid}) for '{iid}'."
                    ),
                ));
            }
            if ready_pid.is_none()
                && let Ok(leased_digests) = state
                    .installer
                    .registry()
                    .active_session_leased_digests(&iid)
                && let Some(other_digest) =
                    leased_digests.into_iter().find(|d| d != &expected_digest)
            {
                return Ok(fail_open(
                    "WRONG_PROCESS",
                    StudioErrorCategory::Policy,
                    false,
                    Some("WRONG_PROCESS"),
                    bundle_str,
                    None,
                    format!(
                        "Active session lease for '{iid}' holds digest {other_digest} instead of expected active digest {expected_digest}."
                    ),
                ));
            }

            let win_open = state
                .broker
                .registry()
                .get_window(&guest_label)
                .ok()
                .flatten()
                .is_some_and(|w| w.is_open && w.registered_origin == expected_origin);

            if ready_pid == Some(candidate_pid) && win_open {
                focus_pid_mac(candidate_pid);
                return Ok(StudioOpenInstalledAppResult {
                    ok: true,
                    status: StudioOpStatus::Succeeded,
                    install_id: iid,
                    action: "focused".to_owned(),
                    pid: candidate_pid,
                    bundle_path: bundle_str.clone(),
                    active_digest: expected_digest,
                    active_version,
                    origin: expected_origin,
                    window_label: guest_label,
                    readiness_verified: true,
                    message: format!(
                        "Focused running guest process (pid {candidate_pid}) for {} via {bundle_str}.",
                        install.display_name
                    ),
                    offer_repair: None,
                    error: None,
                });
            }

            if !verify_guest_proc(candidate_pid, &iid) {
                break;
            }

            if std::time::Instant::now() >= deadline {
                if ready_pid == Some(candidate_pid) {
                    return Ok(fail_open(
                        "WRONG_PROCESS",
                        StudioErrorCategory::Policy,
                        true,
                        Some("WINDOW_NOT_OPEN"),
                        bundle_str,
                        None,
                        format!(
                            "Guest process pid {candidate_pid} holds session lease for '{iid}' but window session '{guest_label}' is not open for origin '{expected_origin}'."
                        ),
                    ));
                }
                return Ok(fail_open(
                    "LAUNCH_TIMEOUT",
                    StudioErrorCategory::NativeBridge,
                    true,
                    Some("TIMEOUT"),
                    bundle_str,
                    None,
                    format!(
                        "Timed out after {wait_timeout_ms}ms waiting for running guest process pid {candidate_pid} for '{iid}' to reach lifecycle readiness."
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // 5. Reconcile stale guest session and check exclusive maintenance locks
    reconcile_stale_guest_session(&state.data_root, &iid, state.broker.registry());
    if let Err(lock_err) = is_exclusive_lock_held(&state.data_root, &iid) {
        return Ok(fail_open(
            "OS_LAUNCH_DENIED",
            StudioErrorCategory::Conflict,
            true,
            Some("LOCK_HELD"),
            bundle_str,
            None,
            lock_err.to_string(),
        ));
    }

    // 6. Spawn guest process and poll for verified session_lease + window_session readiness
    let mut cmd = std::process::Command::new(&host_bin);
    cmd.args(["--mode", "guest", "--install-id", &iid, "--data-root"])
        .arg(state.data_root.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if state.offline {
        cmd.arg("--offline");
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return Ok(fail_open(
                "OS_LAUNCH_DENIED",
                StudioErrorCategory::Policy,
                false,
                Some("OS_LAUNCH_DENIED"),
                bundle_str,
                None,
                format!(
                    "OS denied launching guest host '{}': {err}",
                    host_bin.display()
                ),
            ));
        }
    };
    let child_pid = child.id();
    let deadline = std::time::Instant::now() + Duration::from_millis(wait_timeout_ms.max(100));
    loop {
        if let Ok(Some(exit_status)) = child.try_wait() {
            return Ok(fail_open(
                "OS_LAUNCH_DENIED",
                StudioErrorCategory::NativeBridge,
                false,
                Some("OS_LAUNCH_DENIED"),
                bundle_str,
                None,
                format!(
                    "Guest process (pid {child_pid}) exited prematurely before lifecycle readiness ({exit_status})."
                ),
            ));
        }

        let ready_pid = state
            .installer
            .registry()
            .find_ready_guest_session(&iid, &expected_digest)
            .ok()
            .flatten();
        let win_ready = state
            .broker
            .registry()
            .get_window(&guest_label)
            .ok()
            .flatten()
            .is_some_and(|w| w.is_open && w.registered_origin == expected_origin);
        let proc_ok = verify_guest_process_identity(child_pid, &iid).unwrap_or(false);

        if ready_pid == Some(child_pid) && win_ready && proc_ok {
            focus_pid_mac(child_pid);
            return Ok(StudioOpenInstalledAppResult {
                ok: true,
                status: StudioOpStatus::Succeeded,
                install_id: iid,
                action: "launched".to_owned(),
                pid: child_pid,
                bundle_path: bundle_str.clone(),
                active_digest: expected_digest,
                active_version,
                origin: expected_origin,
                window_label: guest_label,
                readiness_verified: true,
                message: format!(
                    "Launched and verified guest process (pid {child_pid}) for {} via {bundle_str}.",
                    install.display_name
                ),
                offer_repair: None,
                error: None,
            });
        }

        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(fail_open(
                "LAUNCH_TIMEOUT",
                StudioErrorCategory::NativeBridge,
                true,
                Some("TIMEOUT"),
                bundle_str,
                None,
                format!(
                    "Timed out after {wait_timeout_ms}ms waiting for guest readiness lease for '{iid}' (pid {child_pid})."
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tauri::command]
pub async fn studio_open_installed_app(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioOpenInstalledAppRequest,
) -> Result<StudioOpenInstalledAppResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_open_installed_app_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_open_installed_app task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_recreate_launcher(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioRecreateLauncherRequest,
) -> Result<StudioRecreateLauncherResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_recreate_launcher_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_recreate_launcher task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_get_status(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
) -> Result<Value, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        authenticate_studio_admin(&state_bg, &binding, &actual_origin, "studio_get_status")?;
        let install_count = state_bg
            .broker
            .registry()
            .list_all_installs()
            .map(|v| {
                v.into_iter()
                    .filter(|r| r.install_state != "UNINSTALLED" && r.active_digest.is_some())
                    .count()
            })
            .unwrap_or(0);
        let (local_only, _) =
            load_local_only_state(&state_bg.data_root, None).unwrap_or((false, vec![]));
        let keychain_backend = resolve_default_vault().backend_name().to_owned();
        Ok(json!({
            "ok": true,
            "role": "studio",
            "offline": state_bg.offline,
            "dataRoot": state_bg.data_root.root(),
            "installCount": install_count,
            "localOnly": local_only,
            "keychainBackend": keychain_backend,
        }))
    })
    .await
    .map_err(|e| format!("studio_get_status task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_get_bootstrap(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: Option<StudioBootstrapRequest>,
) -> Result<StudioBootstrapDto, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tokio::task::spawn_blocking(move || {
        studio_bootstrap_core(&state_bg, &binding, &actual_origin, &req)
    })
    .await
    .map_err(|e| format!("studio_get_bootstrap task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_keychain_set(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioKeychainSetRequest,
) -> Result<StudioKeychainMutationResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_keychain_set_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_keychain_set task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_keychain_delete(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioKeychainDeleteRequest,
) -> Result<StudioKeychainMutationResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_keychain_delete_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_keychain_delete task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_keychain_status(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioKeychainStatusRequest,
) -> Result<StudioKeychainMutationResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_keychain_status_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_keychain_status task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_probe_endpoint(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioProbeEndpointRequest,
) -> Result<StudioProbeEndpointResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());

    let norm_provider = normalize_provider_key(&request.provider);
    let scope = request.scope.unwrap_or(KeychainScope::Builder);
    let dest = request.destination_label.clone();
    let op_id = request.operation_id.trim().to_owned();
    if op_id.is_empty() {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::NetworkProvider,
            false,
            Some("INVALID_DATA"),
            "operationId is required for studio_probe_endpoint",
        ));
    }

    let cancel_flag = state.register_studio_cancel_flag(&binding.label, &op_id);
    struct CancelCleanup {
        state: Arc<HostState>,
        label: String,
        op_id: String,
    }
    impl Drop for CancelCleanup {
        fn drop(&mut self) {
            self.state
                .remove_studio_cancel_flag(&self.label, &self.op_id);
        }
    }
    let _cleanup = CancelCleanup {
        state: Arc::clone(&state_bg),
        label: binding.label.clone(),
        op_id: op_id.clone(),
    };

    let endpoint_norm = normalize_probe_endpoint(&request.endpoint);
    let pending_secret = request
        .pending_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let req_strict_local = request.strict_local_only;
    let caller_label = binding.label.clone();

    let (account, host_local_only) = tokio::task::spawn_blocking({
        let state_bg = Arc::clone(&state_bg);
        let binding = binding.clone();
        let actual_origin = actual_origin.clone();
        let norm_provider = norm_provider.clone();
        let dest = dest.clone();
        let endpoint_norm = endpoint_norm.clone();
        let pending_secret = pending_secret.clone();
        move || -> Result<(String, bool), String> {
            authenticate_studio_admin(
                &state_bg,
                &binding,
                &actual_origin,
                "studio_probe_endpoint",
            )?;
            let account =
                keychain_account_for_scope(scope.as_str(), &norm_provider, dest.as_deref())
                    .map_err(|e| map_router_err_to_studio_json(&e))?;
            let (host_local, _) = load_local_only_state(&state_bg.data_root, None)
                .map_err(|e| map_router_err_to_studio_json(&e))?;

            if (req_strict_local || host_local) && !is_local_provider_name(&norm_provider) {
                if norm_provider == "openai-compat" && !endpoint_norm.is_empty() {
                    antropic_model_router::providers::check_local_only_endpoint(
                        &state_bg.data_root,
                        None,
                        &norm_provider,
                        &endpoint_norm,
                    )
                    .map_err(|e| map_router_err_to_studio_json(&e))?;
                } else {
                    return Err(format_studio_error_json(
                        "LOCAL_ONLY_BLOCKED",
                        StudioErrorCategory::Policy,
                        false,
                        Some("OFFLINE"),
                        "Blocked by local-only policy — cloud Builder probe disabled.",
                    ));
                }
            }

            if pending_secret.is_none() && !is_local_provider_name(&norm_provider) {
                let found = lookup_provider_api_key_strict(&norm_provider, &account)
                    .map_err(|e| map_router_err_to_studio_json(&e))?;
                if found.is_none() {
                    return Err(format_studio_error_json(
                        "SETTINGS_REPAIR",
                        StudioErrorCategory::Keychain,
                        false,
                        Some("AUTH_FAILED"),
                        "Unavailable — repair settings (missing Builder API key).",
                    ));
                }
            }
            Ok((account, host_local))
        }
    })
    .await
    .map_err(|e| format!("studio_probe_endpoint preflight panicked: {e}"))??;

    if cancel_flag.load(Ordering::SeqCst) {
        return Err(format_studio_error_json(
            "CANCELED",
            StudioErrorCategory::Canceled,
            false,
            None,
            "Builder probe canceled.",
        ));
    }

    if endpoint_norm.is_empty() {
        let _ = host_local_only;
        return Ok(StudioProbeEndpointResult {
            ok: true,
            status: StudioOpStatus::Succeeded,
            status_text: "Configured (local profile ready — no remote endpoint specified)."
                .to_owned(),
            http_status: None,
            error: None,
        });
    }

    if state_bg.offline && !is_loopback_url(&endpoint_norm) {
        return Err(format_studio_error_json(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Policy,
            false,
            Some("OFFLINE"),
            "Host is offline — non-loopback Builder endpoint probe blocked.",
        ));
    }

    let data_root_clone = state_bg.data_root.clone();
    let probe_handle = tokio::spawn(async move {
        probe_endpoint_for_account(
            &data_root_clone,
            &norm_provider,
            &endpoint_norm,
            &account,
            pending_secret.as_deref(),
        )
        .await
    });

    while !probe_handle.is_finished() {
        if cancel_flag.load(Ordering::SeqCst) {
            probe_handle.abort();
            return Err(format_studio_error_json(
                "CANCELED",
                StudioErrorCategory::Canceled,
                false,
                None,
                &format!("Builder probe canceled for caller '{caller_label}'."),
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let probe_res = probe_handle
        .await
        .map_err(|e| format!("studio_probe_endpoint task failed: {e}"))?;

    match probe_res {
        Ok(_) => Ok(StudioProbeEndpointResult {
            ok: true,
            status: StudioOpStatus::Succeeded,
            status_text: "Connected — Builder endpoint probe succeeded.".to_owned(),
            http_status: Some(200),
            error: None,
        }),
        Err(err) => Err(map_router_err_to_studio_json(&err)),
    }
}

#[tauri::command]
pub async fn studio_list_installed_records(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioListInstalledRecordsRequest,
) -> Result<StudioListInstalledRecordsResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_list_installed_records_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_list_installed_records task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_cancel_operation(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioCancelOperationRequest,
) -> Result<StudioCancelOperationResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_cancel_operation_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_cancel_operation task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_set_local_only_policy(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioSetLocalOnlyRequest,
) -> Result<StudioSetLocalOnlyResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_set_local_only_policy_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_set_local_only_policy task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_install_package(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioInstallPackageRequest,
) -> Result<StudioInstallPackageResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_install_package_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_install_package task panicked: {e}"))?
}

fn utc_now_string() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

fn bump_minor_version(current: &str) -> String {
    let parts: Vec<&str> = current.trim().split('.').collect();
    if parts.len() == 3
        && let (Ok(maj), Ok(min)) = (parts[0].parse::<u64>(), parts[1].parse::<u64>())
    {
        return format!("{maj}.{}.0", min + 1);
    }
    "1.1.0".to_owned()
}

pub(crate) fn studio_privacy_preview_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioPrivacyPreviewRequest,
) -> Result<StudioPrivacyPreviewResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_privacy_preview")?;
    let provider = req
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openai")
        .to_owned();
    let fields: Vec<PrivacyPreviewSchemaField> = req
        .fields
        .iter()
        .map(|f| PrivacyPreviewSchemaField {
            name: f.name.clone(),
            role: f.role.clone(),
            inferred_type: f.inferred_type.clone(),
        })
        .collect();
    let val = privacy_preview_builder_from_schema(
        &state.data_root,
        PrivacyPreviewSchemaInput {
            install_id: req.install_id.clone(),
            goal: req.goal.clone(),
            fields,
            provider,
            model: req.model.clone(),
            endpoint: req.endpoint.clone(),
            destination_label: req.destination_label.clone(),
            purpose: req.purpose.clone(),
            ttl_seconds: req.ttl_seconds,
            cancel: req.cancel,
        },
    )
    .map_err(|e| map_router_err_to_studio_json(&e))?;

    Ok(StudioPrivacyPreviewResult {
        ok: true,
        canceled: val
            .get("canceled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        receipt_id: val
            .get("receiptId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        provider: val
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        model: val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        destination: val
            .get("destination")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        destination_display: val
            .get("destinationDisplay")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        purpose: val
            .get("purpose")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        route: val
            .get("route")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        data_categories: val
            .get("dataCategories")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        real_rows_included: val
            .get("realRowsIncluded")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        estimated_tokens: val
            .get("estimatedTokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        estimated_cost_usd: val
            .get("estimatedCostUsd")
            .and_then(Value::as_str)
            .unwrap_or("$0.0000")
            .to_owned(),
        sanitized_payload: val.get("sanitizedPayload").cloned().unwrap_or(Value::Null),
        payload_text: val
            .get("payloadText")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        payload_digest: val
            .get("payloadDigest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        expires_at: val
            .get("expiresAt")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        grant_epoch: val.get("grantEpoch").and_then(Value::as_u64),
    })
}

pub(crate) async fn studio_generate_or_edit_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioGenerateOrEditRequest,
) -> Result<StudioGenerateOrEditResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_generate_or_edit")?;

    let mode = if req.install_id.is_some() {
        "edit"
    } else {
        "generate"
    };
    let provider = normalize_provider_key(req.provider.as_deref().unwrap_or("openai"));
    let endpoint = match req
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ep) => ep.trim_end_matches('/').to_owned(),
        None => default_endpoint_for_provider(&provider)
            .map_err(|e| map_router_err_to_studio_json(&e))?
            .to_owned(),
    };
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_model_for_provider(&provider))
        .to_owned();

    let job_id = format!("job-{}", Uuid::new_v4());
    let op_id = req
        .operation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("op-gen-{}", Uuid::new_v4()));

    let (base_install, base_edit_ctx) = if let Some(ref iid) = req.install_id {
        validate_safe_id(iid, "install_id")
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;
        let install_rec = state
            .broker
            .registry()
            .get_install(iid)
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?
            .ok_or_else(|| {
                format_studio_error_json(
                    "NOT_FOUND",
                    StudioErrorCategory::Storage,
                    false,
                    Some("INVALID_DATA"),
                    &format!("install '{iid}' not found for edit"),
                )
            })?;
        let active_ctx = load_active_spec_for_install(&state.data_root, iid)
            .map_err(|e| map_router_err_to_studio_json(&e))?;
        (Some(install_rec), Some(active_ctx))
    } else {
        (None, None)
    };

    #[derive(serde::Serialize)]
    struct GenerateReqHashPayload<'a> {
        mode: &'a str,
        receipt_id: &'a str,
        payload_digest: &'a str,
        provider: &'a str,
        endpoint: &'a str,
        model: &'a str,
        goal: &'a str,
        destination_label: Option<&'a str>,
        install_id: Option<&'a str>,
        app_name: Option<&'a str>,
        next_version: Option<&'a str>,
        work_class: Option<&'a str>,
        deadline_ms: Option<u64>,
        fields: &'a [StudioSchemaFieldInput],
        expected_columns: Option<&'a [String]>,
        expected_filter_field: Option<&'a str>,
        expected_footer_scope: Option<&'a str>,
        #[cfg(test)]
        spec_override: Option<&'a Value>,
    }
    let req_hash_payload = GenerateReqHashPayload {
        mode,
        receipt_id: &req.receipt_id,
        payload_digest: &req.payload_digest,
        provider: &provider,
        endpoint: &endpoint,
        model: &model,
        goal: &req.goal,
        destination_label: req.destination_label.as_deref(),
        install_id: req.install_id.as_deref(),
        app_name: req.app_name.as_deref(),
        next_version: req.next_version.as_deref(),
        work_class: req.work_class.as_deref(),
        deadline_ms: req.deadline_ms,
        fields: &req.fields,
        expected_columns: req.expected_columns.as_deref(),
        expected_filter_field: req.expected_filter_field.as_deref(),
        expected_footer_scope: req.expected_footer_scope.as_deref(),
        #[cfg(test)]
        spec_override: req.spec_override.as_ref(),
    };
    let req_hash = sha256_hex(&serde_json::to_vec(&req_hash_payload).unwrap_or_default());

    match state
        .broker
        .registry()
        .begin_or_replay_studio_op(&binding.label, &op_id, "studio_generate_or_edit", &req_hash)
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?
    {
        StudioOpBeginOutcome::Accepted => {}
        StudioOpBeginOutcome::Replay(existing) => {
            if existing.status == "succeeded"
                && let Some(ref res_json) = existing.result_json
                && let Ok(parsed) = serde_json::from_str::<StudioGenerateOrEditResult>(res_json)
            {
                return Ok(parsed);
            }
            if existing.status == "failed"
                && let Some(ref err_json) = existing.error_json
            {
                return Err(err_json.clone());
            }
            if existing.status == "running" || existing.status == "accepted" {
                return Err(format_studio_error_json(
                    "OPERATION_CONFLICT",
                    StudioErrorCategory::Conflict,
                    true,
                    None,
                    &format!("generation operation '{op_id}' is already in flight"),
                ));
            }
        }
        StudioOpBeginOutcome::Conflict { .. } => {
            return Err(format_studio_error_json(
                "OPERATION_CONFLICT",
                StudioErrorCategory::Conflict,
                false,
                None,
                &format!("operationId '{op_id}' was already used with a different request"),
            ));
        }
    }

    let created_at = utc_now_string();
    let mut job_rec = GenerationJobRecord {
        job_id: job_id.clone(),
        caller_label: binding.label.clone(),
        operation_id: op_id.clone(),
        draft_id: req
            .install_id
            .clone()
            .unwrap_or_else(|| "new-app".to_owned()),
        request_hash: req_hash,
        status: "running".to_owned(),
        install_id: req.install_id.clone(),
        base_digest: base_edit_ctx
            .as_ref()
            .map(|(d, _)| d.clone())
            .or_else(|| base_install.as_ref().and_then(|i| i.active_digest.clone())),
        receipt_id: Some(req.receipt_id.clone()),
        candidate_id: None,
        candidate_path: None,
        release_digest: None,
        spec_hash: None,
        result_json: None,
        error_json: None,
        created_at: created_at.clone(),
        updated_at: created_at,
    };
    let _ = state.broker.registry().upsert_generation_job(&job_rec);

    let fail_job = |state: &HostState,
                    binding: &WindowBinding,
                    op_id: &str,
                    job_rec: &mut GenerationJobRecord,
                    err_json: String|
     -> String {
        job_rec.status = "failed".to_owned();
        job_rec.error_json = Some(err_json.clone());
        job_rec.updated_at = utc_now_string();
        let _ = state.broker.registry().upsert_generation_job(job_rec);
        let _ = state.broker.registry().complete_studio_op(
            &binding.label,
            op_id,
            "failed",
            None,
            None,
            Some(&err_json),
        );
        err_json
    };

    let mapped_fields: Vec<PrivacyPreviewSchemaField> = req
        .fields
        .iter()
        .map(|f| PrivacyPreviewSchemaField {
            name: f.name.clone(),
            role: f.role.clone(),
            inferred_type: f.inferred_type.clone(),
        })
        .collect();
    let approved_goal = match verify_and_consume_builder_receipt_bound(
        &state.data_root,
        &req.receipt_id,
        &req.payload_digest,
        &req.goal,
        Some(&mapped_fields),
        &provider,
        &model,
        &endpoint,
        req.install_id.as_deref(),
    ) {
        Ok((_rcpt, goal)) => goal,
        Err(e) => {
            return Err(fail_job(
                state,
                binding,
                &op_id,
                &mut job_rec,
                map_router_err_to_studio_json(&e),
            ));
        }
    };

    let keychain_account =
        match keychain_account_for_scope("builder", &provider, req.destination_label.as_deref()) {
            Ok(acct) => acct,
            Err(e) => {
                return Err(fail_job(
                    state,
                    binding,
                    &op_id,
                    &mut job_rec,
                    map_router_err_to_studio_json(&e),
                ));
            }
        };

    #[cfg(test)]
    let spec_override_opt = req.spec_override.as_ref();
    #[cfg(not(test))]
    let spec_override_opt: Option<&Value> = None;

    let (spec, settled_micro_usd, reservation_held, cost_status) =
        if let Some(spec_val) = spec_override_opt {
            let raw = serde_json::to_string(spec_val).map_err(|e| {
                fail_job(
                    state,
                    binding,
                    &op_id,
                    &mut job_rec,
                    format_studio_error_json(
                        "VALIDATION_ERROR",
                        StudioErrorCategory::Compatibility,
                        false,
                        Some("INVALID_DATA"),
                        &format!("invalid specOverride JSON: {e}"),
                    ),
                )
            })?;
            let parsed = parse_and_validate_app_spec(&raw).map_err(|e| {
                fail_job(
                    state,
                    binding,
                    &op_id,
                    &mut job_rec,
                    format_studio_error_json(
                        "VALIDATION_ERROR",
                        StudioErrorCategory::Compatibility,
                        false,
                        Some("INVALID_DATA"),
                        &format!("specOverride AppSpecV1 validation failed: {e}"),
                    ),
                )
            })?;
            (parsed, 0i64, false, "deterministic-local".to_owned())
        } else {
            let gen_res = generate_appspec(
                &state.data_root,
                GenerateOptions {
                    goal: approved_goal,
                    provider: Some(provider.clone()),
                    endpoint: Some(endpoint.clone()),
                    model: Some(model.clone()),
                    app_id: req.install_id.clone(),
                    base_spec: base_edit_ctx.as_ref().map(|(_, s)| s.clone()),
                    base_digest: base_edit_ctx.as_ref().map(|(d, _)| d.clone()),
                    work_class: req.work_class.clone().or_else(|| {
                        Some(if req.install_id.is_some() {
                            "template-edit".to_owned()
                        } else {
                            "standard-template".to_owned()
                        })
                    }),
                    deadline_ms: req.deadline_ms,
                    max_attempts: 2,
                    no_repair: false,
                    stream: false,
                    cancel_after_ms: None,
                    keychain_account: Some(keychain_account),
                },
            )
            .await;
            match gen_res {
                Ok(res) => (
                    res.output,
                    res.settled_micro_usd,
                    res.reservation_held,
                    res.cost_status,
                ),
                Err(e) => {
                    return Err(fail_job(
                        state,
                        binding,
                        &op_id,
                        &mut job_rec,
                        map_router_err_to_studio_json(&e),
                    ));
                }
            }
        };

    let candidate_id = format!("cand-{}", Uuid::new_v4());
    let cand_dir = match state.data_root.candidate_dir(&candidate_id) {
        Ok(d) => d,
        Err(e) => {
            return Err(fail_job(
                state,
                binding,
                &op_id,
                &mut job_rec,
                format_broker_error_json(&BrokerError::from(e)),
            ));
        }
    };
    if let Err(e) = fs::create_dir_all(&cand_dir) {
        return Err(fail_job(
            state,
            binding,
            &op_id,
            &mut job_rec,
            format_studio_error_json(
                "STORAGE_ERROR",
                StudioErrorCategory::Storage,
                false,
                None,
                &format!("failed creating candidate dir: {e}"),
            ),
        ));
    }

    let spec_json_str = serde_json::to_string_pretty(&spec).unwrap_or_default();
    let spec_file = cand_dir.join("input_spec.json");
    if let Err(e) = fs::write(&spec_file, &spec_json_str) {
        return Err(fail_job(
            state,
            binding,
            &op_id,
            &mut job_rec,
            format_studio_error_json(
                "STORAGE_ERROR",
                StudioErrorCategory::Storage,
                false,
                None,
                &format!("failed writing spec file: {e}"),
            ),
        ));
    }
    let build_dir = cand_dir.join("build");
    let compiled = compile_local(
        &state.data_root,
        &spec_file,
        &build_dir,
        None,
        None,
        None,
        true,
    );
    let _ = fs::remove_file(&spec_file);
    let compile_val = match compiled {
        Ok(v) => v,
        Err(e) => {
            return Err(fail_job(
                state,
                binding,
                &op_id,
                &mut job_rec,
                map_router_err_to_studio_json(&e),
            ));
        }
    };

    let tree_digest = compile_val
        .get("treeDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let spec_hash = compile_val
        .get("specHash")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            fs::read(build_dir.join("app").join("spec.json"))
                .map(|b| sha256_hex(&b))
                .unwrap_or_else(|_| sha256_hex(spec_json_str.as_bytes()))
        });

    let target_install_id = req
        .install_id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let app_id_meta = base_install
        .as_ref()
        .map(|i| i.app_id.clone())
        .unwrap_or_else(|| target_install_id.clone());
    let app_name_meta = req
        .app_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| base_install.as_ref().map(|i| i.display_name.clone()))
        .unwrap_or_else(|| "Verified Review App".to_owned());
    let version_meta = req
        .next_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            base_install
                .as_ref()
                .and_then(|i| i.active_version.as_deref())
                .map(bump_minor_version)
        })
        .unwrap_or_else(|| "1.0.0".to_owned());

    let pkg_path = cand_dir.join(format!("{candidate_id}.deskpkg"));
    let sign_meta = SignCandidateMetadata {
        app_id: Some(app_id_meta),
        name: Some(app_name_meta),
        version: Some(version_meta),
        data_family: base_install.as_ref().map(|i| i.data_family.clone()),
        schema_min_read: base_install.as_ref().map(|i| i.schema_min_read),
        schema_write_version: base_install.as_ref().map(|i| i.schema_write_version),
    };
    let sign_val = match sign_candidate_with_metadata(
        &state.data_root,
        &build_dir,
        None,
        &pkg_path,
        &sign_meta,
    ) {
        Ok(v) => v,
        Err(e) => {
            return Err(fail_job(
                state,
                binding,
                &op_id,
                &mut job_rec,
                map_router_err_to_studio_json(&e),
            ));
        }
    };
    let release_digest = sign_val
        .get("releaseDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let computed_tree_digest = if tree_digest.is_empty() {
        sha256_tree(&build_dir)
            .and_then(|t| sha256_tree_digest(&t))
            .unwrap_or_default()
    } else {
        tree_digest
    };

    let spec_value = serde_json::to_value(&spec).unwrap_or(Value::Null);
    let result = StudioGenerateOrEditResult {
        ok: true,
        job_id: job_id.clone(),
        operation_id: op_id.clone(),
        status: "succeeded".to_owned(),
        mode: mode.to_owned(),
        install_id: target_install_id,
        candidate_id: candidate_id.clone(),
        candidate_dir: build_dir.display().to_string(),
        candidate_package_path: pkg_path.display().to_string(),
        release_digest: release_digest.clone(),
        spec_hash: spec_hash.clone(),
        tree_digest: computed_tree_digest,
        spec: spec_value,
        provider,
        model,
        endpoint,
        settled_micro_usd,
        reservation_held,
        cost_status,
        error: None,
    };
    let result_json = serde_json::to_string(&result).unwrap_or_default();

    job_rec.status = "succeeded".to_owned();
    job_rec.candidate_id = Some(candidate_id);
    job_rec.candidate_path = Some(pkg_path.display().to_string());
    job_rec.release_digest = Some(release_digest.clone());
    job_rec.spec_hash = Some(spec_hash);
    job_rec.result_json = Some(result_json.clone());
    job_rec.updated_at = utc_now_string();
    let _ = state.broker.registry().upsert_generation_job(&job_rec);
    let _ = state.broker.registry().complete_studio_op(
        &binding.label,
        &op_id,
        "succeeded",
        Some(result.install_id.as_str()),
        Some(&release_digest),
        Some(&result_json),
    );

    Ok(result)
}

pub(crate) fn studio_job_status_core(
    state: &HostState,
    binding: &WindowBinding,
    actual_origin: &str,
    req: &StudioJobStatusRequest,
) -> Result<StudioJobStatusResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_job_status")?;
    let rec = if let Some(ref jid) = req.job_id {
        state
            .broker
            .registry()
            .get_generation_job_by_id(jid)
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?
    } else if let Some(ref op_id) = req.operation_id {
        state
            .broker
            .registry()
            .get_generation_job_by_op(&binding.label, op_id)
            .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?
    } else {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            "studio_job_status requires jobId or operationId",
        ));
    };

    let Some(job) = rec else {
        return Ok(StudioJobStatusResult {
            ok: true,
            found: false,
            job_id: req.job_id.clone().unwrap_or_default(),
            operation_id: req.operation_id.clone().unwrap_or_default(),
            status: "not_found".to_owned(),
            mode: String::new(),
            install_id: None,
            provider: String::new(),
            model: String::new(),
            destination: String::new(),
            candidate_id: None,
            candidate_path: None,
            release_digest: None,
            spec_hash: None,
            error_message: None,
            created_at: String::new(),
            updated_at: String::new(),
        });
    };

    let err_msg = job.error_json.as_deref().map(|raw| {
        serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| raw.to_owned())
    });

    Ok(StudioJobStatusResult {
        ok: true,
        found: true,
        job_id: job.job_id,
        operation_id: job.operation_id,
        status: job.status,
        mode: if job.install_id.is_some() {
            "edit".to_owned()
        } else {
            "generate".to_owned()
        },
        install_id: job.install_id,
        provider: String::new(),
        model: String::new(),
        destination: String::new(),
        candidate_id: job.candidate_id,
        candidate_path: job.candidate_path,
        release_digest: job.release_digest,
        spec_hash: job.spec_hash,
        error_message: err_msg,
        created_at: job.created_at,
        updated_at: job.updated_at,
    })
}

#[cfg(target_os = "macos")]
fn run_isolated_preview_webview_eval(
    app_handle: &tauri::AppHandle,
    state: &Arc<HostState>,
    pkg_path: &std::path::Path,
    expected_columns: Option<&[String]>,
    expected_filter_field: Option<&str>,
    expected_footer_scope: Option<&str>,
) -> Result<(), String> {
    let verified = read_and_verify_deskpkg_file(pkg_path)
        .map_err(|e| format!("preview WKWebView package verification failed: {e}"))?;
    let spec_bytes = verified
        .files
        .get("app/spec.json")
        .ok_or_else(|| "preview WKWebView package missing app/spec.json".to_owned())?;
    let spec_str = std::str::from_utf8(spec_bytes)
        .map_err(|e| format!("preview WKWebView app/spec.json not UTF-8: {e}"))?;
    let spec = parse_and_validate_app_spec(spec_str)
        .map_err(|e| format!("preview WKWebView invalid AppSpecV1: {e}"))?;
    let spec_view = spec
        .views
        .first()
        .ok_or_else(|| "preview WKWebView AppSpec missing views[0]".to_owned())?;
    let has_ai_suggest = spec
        .actions
        .iter()
        .any(|a| matches!(a, antropic_contract::ActionSpec::AiSuggest { .. }));

    let target_columns: Vec<String> = expected_columns
        .map(|cols| cols.to_vec())
        .unwrap_or_else(|| spec_view.columns.clone());
    let effective_filter_field: Option<String> = expected_filter_field
        .map(str::to_owned)
        .or_else(|| spec_view.filter.as_ref().map(|f| f.field.clone()));
    let effective_footer_scope = expected_footer_scope
        .or_else(|| {
            spec_view.footer.as_ref().map(|f| match f.scope {
                antropic_contract::FooterScope::All => "all",
                antropic_contract::FooterScope::Filtered => "filtered",
            })
        })
        .unwrap_or("filtered");

    let preview_label = format!("preview-eval-{}", Uuid::new_v4());
    let (prev_binding, view_prefs) = prepare_preview_binding(state, pkg_path, &preview_label)?;
    let Some(ref preview_db) = prev_binding.preview_db else {
        state.close_window_binding(&preview_label);
        return Err("preview binding missing isolated preview_db".to_owned());
    };

    let seeds = vec![
        ("R01", "Parts", 1234i64),
        ("R02", "Labor", 2005i64),
        ("R03", "Parts", 10i64),
        ("R04", "Freight", 849i64),
        ("R05", "Labor", 1102i64),
        ("R06", "Parts", 375i64),
        ("R07", "Freight", 25i64),
    ]
    .into_iter()
    .map(|(id, cat, amt)| SeedRecord {
        id: id.to_owned(),
        external_id: Some(id.to_owned()),
        category: cat.to_owned(),
        amount_minor: amt,
        currency: "USD".to_owned(),
        status: antropic_contract::Status::New,
        note: String::new(),
        source_fields_json: "{}".to_owned(),
    })
    .collect::<Vec<_>>();
    preview_db
        .seed_records(&seeds)
        .map_err(|e| format!("preview DB seed failed: {e}"))?;
    for (rid, op) in [("R02", "prev-eval-hold-r02"), ("R06", "prev-eval-hold-r06")] {
        preview_db
            .records_update(&RecordsUpdateRequest {
                id: rid.to_owned(),
                expected_revision: 0,
                patch: antropic_contract::ReviewPatch {
                    status: Some(antropic_contract::Status::Hold),
                    note: None,
                },
                operation_id: op.to_owned(),
            })
            .map_err(|e| format!("preview DB hold update failed: {e}"))?;
    }

    let win = build_isolated_webview_window(app_handle, state, &prev_binding, &view_prefs, false)?;
    let outcome: Result<(), String> = (|| {
        let deadline = std::time::Instant::now() + Duration::from_millis(6000);
        let mut initial_dom: Option<Value> = None;
        while std::time::Instant::now() < deadline {
            if let Ok(val) = crate::webkit_mac::eval_wkwebview_json_sync(
                &win,
                r#"(() => {
                    const ths = Array.from(document.querySelectorAll('thead th')).map(th => (th.textContent || '').trim());
                    const footer = document.querySelector('[data-testid="totals-footer"]');
                    const statusSel = document.querySelector('[data-testid="status-filter"]');
                    const catSel = document.querySelector('[data-testid="category-filter"]');
                    const rows = document.querySelectorAll('tbody tr[data-row-id]').length;
                    const statusOpts = statusSel ? Array.from(statusSel.options).map(o => o.value) : [];
                    const catOpts = catSel ? Array.from(catSel.options).map(o => o.value) : [];
                    return JSON.stringify({
                        ready: document.readyState === 'complete' && ths.length > 0 && !!footer && rows === 7,
                        ths,
                        footerText: footer ? footer.textContent : '',
                        hasStatusFilter: !!statusSel,
                        hasCategoryFilter: !!catSel,
                        statusOpts,
                        catOpts,
                        rows
                    });
                })()"#,
                1000,
            ) && val.get("ready").and_then(Value::as_bool) == Some(true)
            {
                initial_dom = Some(val);
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        let dom = initial_dom.ok_or_else(|| {
            "timed out waiting for hidden Preview WKWebView DOM render".to_owned()
        })?;
        let footer_text = dom
            .get("footerText")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let expected_unfiltered_label = if effective_footer_scope == "all" {
            "Total (all 7 records)"
        } else {
            "Filtered Total (7 records)"
        };
        if !footer_text.contains("56.00") || !footer_text.contains(expected_unfiltered_label) {
            return Err(format!(
                "preview WKWebView unfiltered footer expected '{expected_unfiltered_label}' and '$56.00', got '{footer_text}'"
            ));
        }

        let mut actual_ths: Vec<String> = dom
            .get("ths")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if has_ai_suggest {
            if actual_ths.first().map(String::as_str) != Some("Select") {
                return Err(format!(
                    "preview WKWebView expected leading 'Select' column for ai.suggest, got {actual_ths:?}"
                ));
            }
            actual_ths.remove(0);
        }
        if actual_ths.last().map(String::as_str) != Some("Revision & Save") {
            return Err(format!(
                "preview WKWebView expected trailing 'Revision & Save' column, got {actual_ths:?}"
            ));
        }
        actual_ths.pop();
        let expected_labels: Vec<String> = target_columns
            .iter()
            .map(|col| match col.as_str() {
                "category" => "Category".to_owned(),
                "amountMinor" => "Amount".to_owned(),
                "status" => "Status".to_owned(),
                "note" => "Note".to_owned(),
                other => other.to_owned(),
            })
            .collect();
        if actual_ths != expected_labels {
            return Err(format!(
                "preview WKWebView header order {actual_ths:?} != expected {expected_labels:?}"
            ));
        }

        let has_status_filter = dom.get("hasStatusFilter").and_then(Value::as_bool) == Some(true);
        let has_category_filter =
            dom.get("hasCategoryFilter").and_then(Value::as_bool) == Some(true);

        match effective_filter_field.as_deref() {
            None => {
                if has_status_filter || has_category_filter {
                    return Err(format!(
                        "preview WKWebView expected no filter controls for filter=None (status={has_status_filter}, category={has_category_filter})"
                    ));
                }
            }
            Some("status") => {
                if !has_status_filter || has_category_filter {
                    return Err(format!(
                        "preview WKWebView expected only [data-testid=\"status-filter\"] (status={has_status_filter}, category={has_category_filter})"
                    ));
                }
                let has_hold_opt = dom
                    .get("statusOpts")
                    .and_then(Value::as_array)
                    .is_some_and(|opts| opts.iter().any(|o| o.as_str() == Some("hold")));
                if !has_hold_opt {
                    return Err("preview WKWebView status-filter missing 'hold' option".to_owned());
                }
                let _ = crate::webkit_mac::eval_wkwebview_json_sync(
                    &win,
                    r#"(() => {
                        const sel = document.querySelector('[data-testid="status-filter"]');
                        if (!sel) return JSON.stringify({ ok: false });
                        sel.value = 'hold';
                        sel.dispatchEvent(new Event('change', { bubbles: true }));
                        return JSON.stringify({ ok: true });
                    })()"#,
                    1500,
                )?;
                let expected_label = if effective_footer_scope == "all" {
                    "Total (all 7 records)"
                } else {
                    "Filtered Total (2 records)"
                };
                let expected_amt = if effective_footer_scope == "all" {
                    "56.00"
                } else {
                    "23.80"
                };
                let f_deadline = std::time::Instant::now() + Duration::from_millis(4000);
                let mut hold_ok = false;
                while std::time::Instant::now() < f_deadline {
                    if let Ok(val) = crate::webkit_mac::eval_wkwebview_json_sync(
                        &win,
                        r#"JSON.stringify({ rows: document.querySelectorAll('tbody tr[data-row-id]').length, footerText: (document.querySelector('[data-testid="totals-footer"]') || {}).textContent || '' })"#,
                        1000,
                    ) && val.get("rows").and_then(Value::as_u64) == Some(2)
                        && val
                            .get("footerText")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.contains(expected_label) && t.contains(expected_amt))
                    {
                        hold_ok = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                if !hold_ok {
                    return Err(format!(
                        "preview WKWebView status='hold' filter did not render 2 rows / '{expected_label}' / '${expected_amt}'"
                    ));
                }
            }
            Some("category") => {
                if !has_category_filter || has_status_filter {
                    return Err(format!(
                        "preview WKWebView expected only [data-testid=\"category-filter\"] (status={has_status_filter}, category={has_category_filter})"
                    ));
                }
                let has_parts_opt = dom
                    .get("catOpts")
                    .and_then(Value::as_array)
                    .is_some_and(|opts| opts.iter().any(|o| o.as_str() == Some("Parts")));
                if !has_parts_opt {
                    return Err(
                        "preview WKWebView category-filter missing 'Parts' option".to_owned()
                    );
                }
                let _ = crate::webkit_mac::eval_wkwebview_json_sync(
                    &win,
                    r#"(() => {
                        const sel = document.querySelector('[data-testid="category-filter"]');
                        if (!sel) return JSON.stringify({ ok: false });
                        sel.value = 'Parts';
                        sel.dispatchEvent(new Event('change', { bubbles: true }));
                        return JSON.stringify({ ok: true });
                    })()"#,
                    1500,
                )?;
                let expected_label = if effective_footer_scope == "all" {
                    "Total (all 7 records)"
                } else {
                    "Filtered Total (3 records)"
                };
                let expected_amt = if effective_footer_scope == "all" {
                    "56.00"
                } else {
                    "16.19"
                };
                let f_deadline = std::time::Instant::now() + Duration::from_millis(4000);
                let mut cat_ok = false;
                while std::time::Instant::now() < f_deadline {
                    if let Ok(val) = crate::webkit_mac::eval_wkwebview_json_sync(
                        &win,
                        r#"JSON.stringify({ rows: document.querySelectorAll('tbody tr[data-row-id]').length, footerText: (document.querySelector('[data-testid="totals-footer"]') || {}).textContent || '' })"#,
                        1000,
                    ) && val.get("rows").and_then(Value::as_u64) == Some(3)
                        && val
                            .get("footerText")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.contains(expected_label) && t.contains(expected_amt))
                    {
                        cat_ok = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                if !cat_ok {
                    return Err(format!(
                        "preview WKWebView category='Parts' filter did not render 3 rows / '{expected_label}' / '${expected_amt}'"
                    ));
                }
            }
            Some(other) => {
                return Err(format!(
                    "preview WKWebView unsupported filter field '{other}'"
                ));
            }
        }
        Ok(())
    })();

    let _ = win.close();
    state.close_window_binding(&preview_label);
    outcome
}

pub(crate) fn studio_evaluate_candidate_core(
    state: &Arc<HostState>,
    binding: &WindowBinding,
    actual_origin: &str,
    #[allow(unused_variables)] app_handle: Option<&tauri::AppHandle>,
    req: &StudioEvaluateCandidateRequest,
) -> Result<StudioEvaluateCandidateResult, String> {
    authenticate_studio_admin(state, binding, actual_origin, "studio_evaluate_candidate")?;
    validate_safe_id(&req.candidate_id, "candidate_id")
        .map_err(|e| format_broker_error_json(&BrokerError::from(e)))?;

    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if app_handle.is_none() {
        return Err(format_studio_error_json(
            "CAPABILITY_UNAVAILABLE",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            "WKWebView candidate evaluation requires an active Tauri AppHandle",
        ));
    }

    let raw_pkg_path = PathBuf::from(&req.candidate_package_path);
    if has_parent_dir_component(&raw_pkg_path) {
        return Err(format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Policy,
            false,
            Some("INVALID_DATA"),
            "path traversal ('..') is disallowed in candidatePackagePath.",
        ));
    }
    let pkg_path = fs::canonicalize(&raw_pkg_path).map_err(|e| {
        format_studio_error_json(
            "VALIDATION_ERROR",
            StudioErrorCategory::Compatibility,
            false,
            Some("INVALID_DATA"),
            &format!(
                "candidate package '{}' not found: {e}",
                raw_pkg_path.display()
            ),
        )
    })?;
    let cand_dir = state.data_root.candidates_dir();
    let _ = fs::create_dir_all(&cand_dir);
    if let Ok(Some(job)) = state
        .broker
        .registry()
        .get_generation_job_by_candidate_id(&req.candidate_id)
    {
        if job.status != "succeeded" {
            return Err(format_studio_error_json(
                "VALIDATION_ERROR",
                StudioErrorCategory::Compatibility,
                false,
                Some("INVALID_DATA"),
                &format!(
                    "candidate '{}' generation job status is '{}' (expected 'succeeded')",
                    req.candidate_id, job.status
                ),
            ));
        }
        let job_cand_str = job.candidate_path.as_deref().ok_or_else(|| {
            format_studio_error_json(
                "VALIDATION_ERROR",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!(
                    "candidate '{}' missing host candidate_path",
                    req.candidate_id
                ),
            )
        })?;
        let canon_cand_dir = fs::canonicalize(&cand_dir).map_err(|e| {
            format_studio_error_json(
                "STORAGE_ERROR",
                StudioErrorCategory::Storage,
                false,
                None,
                &format!("candidates dir unavailable: {e}"),
            )
        })?;
        let canon_job_pkg = fs::canonicalize(job_cand_str).map_err(|e| {
            format_studio_error_json(
                "VALIDATION_ERROR",
                StudioErrorCategory::Storage,
                false,
                Some("INVALID_DATA"),
                &format!("host candidate '{job_cand_str}' missing on disk: {e}"),
            )
        })?;
        if !canon_job_pkg.starts_with(&canon_cand_dir) || pkg_path != canon_job_pkg {
            return Err(format_studio_error_json(
                "SIGNING_REJECTED",
                StudioErrorCategory::Signing,
                false,
                Some("INVALID_DATA"),
                "candidatePackagePath must canonicalize to the host-owned candidate artifact inside candidates_dir().",
            ));
        }
    }
    let verdict_out_path = cand_dir.join(format!("{}.verdict.json", req.candidate_id));

    let expectations = BehavioralEvalExpectations {
        expected_columns: req.expected_columns.clone(),
        expected_filter_field: req.expected_filter_field.clone(),
        expected_footer_scope: req.expected_footer_scope.clone(),
        expected_spec_hash: req.expected_spec_hash.clone(),
        require_pinned_renderer: true,
        extra_checks: Vec::new(),
    };

    let mut eval = evaluate_candidate_checks(
        &state.data_root,
        &pkg_path,
        &req.candidate_id,
        &expectations,
    )
    .map_err(|e| map_router_err_to_studio_json(&e))?;

    let mut webview_verified = false;
    #[cfg(target_os = "macos")]
    if eval.accepted
        && let Some(handle) = app_handle
    {
        match run_isolated_preview_webview_eval(
            handle,
            state,
            &pkg_path,
            req.expected_columns.as_deref(),
            req.expected_filter_field.as_deref(),
            req.expected_footer_scope.as_deref(),
        ) {
            Ok(()) => {
                webview_verified = true;
                if !eval
                    .checks_run
                    .iter()
                    .any(|c| c == "isolated_wkwebview_dom_preview")
                {
                    eval.checks_run
                        .push("isolated_wkwebview_dom_preview".to_owned());
                }
                eval.summary = format!(
                    "Behavioral evaluation PASSED ({} checks, exact minor-unit arithmetic and WKWebView DOM verified).",
                    eval.checks_run.len()
                );
            }
            Err(wv_err) => {
                eval.accepted = false;
                eval.failure_reasons
                    .push(format!("Isolated Preview WKWebView check FAILED: {wv_err}"));
                eval.summary = format!(
                    "Behavioral evaluation FAILED: {}",
                    eval.failure_reasons.join("; ")
                );
            }
        }
    }

    let report = record_behavioral_verdict_report(&state.data_root, &eval, Some(&verdict_out_path))
        .map_err(|e| map_router_err_to_studio_json(&e))?;

    let failure_summary = if report.accepted {
        None
    } else {
        Some(report.summary.clone())
    };

    Ok(StudioEvaluateCandidateResult {
        ok: true,
        verdict_id: report.verdict_id,
        candidate_id: report.candidate_id,
        release_digest: report.release_digest,
        spec_hash: report.spec_hash,
        tree_digest: report.tree_digest,
        evaluator_revision: report.evaluator_revision,
        publisher_verified: !report.publisher_key_id.is_empty(),
        publisher_key_id: report.publisher_key_id,
        publisher_status: report.publisher_status,
        disposition: report.disposition,
        accepted: report.accepted,
        checks_run: report.checks_run,
        summary: report.summary,
        failure_summary,
        verdict_path: report.verdict_path,
        webview_verified,
    })
}

#[tauri::command]
pub async fn studio_privacy_preview(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioPrivacyPreviewRequest,
) -> Result<StudioPrivacyPreviewResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_privacy_preview_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_privacy_preview task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_generate_or_edit(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioGenerateOrEditRequest,
) -> Result<StudioGenerateOrEditResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    studio_generate_or_edit_core(&state_bg, &binding, &actual_origin, &request).await
}

#[tauri::command]
pub async fn studio_job_status(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioJobStatusRequest,
) -> Result<StudioJobStatusResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_job_status_core(&state_bg, &binding, &actual_origin, &request)
    })
    .await
    .map_err(|e| format!("studio_job_status task panicked: {e}"))?
}

#[tauri::command]
pub async fn studio_evaluate_candidate(
    app_handle: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    request: StudioEvaluateCandidateRequest,
) -> Result<StudioEvaluateCandidateResult, String> {
    let (binding, actual_origin) = resolve_studio_caller(&window, &state)?;
    let state_bg = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        studio_evaluate_candidate_core(
            &state_bg,
            &binding,
            &actual_origin,
            Some(&app_handle),
            &request,
        )
    })
    .await
    .map_err(|e| format!("studio_evaluate_candidate task panicked: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::GuestAssetSource;
    use crate::isolation::HostMode;
    use antropic_contract::Status;
    use std::path::Path;

    struct TmpRoot(PathBuf);
    impl TmpRoot {
        fn new(name: &str) -> Self {
            let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test_tmp")
                .join(format!("desktop_cmd_{name}_{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TmpRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn studio_binding_for(state: &HostState, label: &str, origin: &str) -> WindowBinding {
        state
            .broker
            .open_window_session(label, Some(WindowRole::Studio), None, Some(origin))
            .unwrap();
        WindowBinding {
            label: label.to_owned(),
            role: WindowRole::Studio,
            install_id: String::new(),
            origin: origin.to_owned(),
            webkit_store_id: [0x01; 16],
            webkit_store_u64: 1,
            asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
                title: "Studio".to_owned(),
                spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
            }),
            preview_db: None,
            active_digest: None,
        }
    }

    #[test]
    fn studio_requests_reject_unknown_fields() {
        assert!(serde_json::from_str::<StudioBootstrapRequest>(r#"{"unknown":true}"#).is_err());
        assert!(
            serde_json::from_str::<StudioKeychainSetRequest>(
                r#"{"scope":"builder","provider":"openai","secret":"x","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StudioInstallPackageRequest>(
                r#"{"operationId":"op1","bogus":123}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StudioListInstalledRecordsRequest>(
                r#"{"installId":"id","limit":10,"sql":"DROP TABLE records"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StudioCancelOperationRequest>(
                r#"{"operationId":"op1","extra":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StudioSetLocalOnlyRequest>(r#"{"enabled":true,"extra":1}"#)
                .is_err()
        );
    }

    #[test]
    fn studio_install_rejects_missing_or_invalid_package_without_side_effects() {
        let tmp = TmpRoot::new("reject_pkg");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap();
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");

        let err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-bad-1".to_owned(),
                request_hash: String::new(),
                package_path: Some(tmp.0.join("missing.deskpkg").display().to_string()),
                display_name: Some("BadApp".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .expect_err("missing .deskpkg must fail closed");

        let parsed: StudioCommandErrorDto = serde_json::from_str(&err).unwrap();
        assert_eq!(parsed.category, StudioErrorCategory::Compatibility);
        assert!(
            state
                .broker
                .registry()
                .list_all_installs()
                .unwrap()
                .is_empty()
        );
        assert!(fs::read_dir(&apps_dir).unwrap().next().is_none());
    }

    #[test]
    fn studio_install_idempotent_replay_conflict_bootstrap_and_records_readback() {
        let tmp = TmpRoot::new("real_install");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let pkg_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();

        let state = HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap();
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");

        // Fresh bootstrap starts empty (0 fake installs)
        let boot0 = studio_bootstrap_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioBootstrapRequest::default(),
        )
        .unwrap();
        assert!(boot0.installed_apps.is_empty());
        assert_eq!(boot0.schema_version, REGISTRY_SCHEMA_VERSION);

        let req = StudioInstallPackageRequest {
            operation_id: "op-install-1".to_owned(),
            request_hash: String::new(),
            package_path: Some(pkg_path.display().to_string()),
            display_name: Some("Verified CSV App".to_owned()),
            install_id: None,
            candidate_id: None,
            candidate_path: None,
            expected_candidate_digest: None,
            verdict_path: None,
            update_mode: false,
            expected_base_digest: None,
            import_initial_rows: Some(vec![Row {
                id: "R1".to_owned(),
                category: "Parts".to_owned(),
                amount_minor: "1250".to_owned(),
                currency: "USD".to_owned(),
                status: Status::New,
                note: "Verified row".to_owned(),
                revision: 0,
            }]),
            import_batch_id: Some("batch-1".to_owned()),
            approve: Some(true),
        };

        let eval_res = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: "csv-review-template".to_owned(),
                candidate_package_path: pkg_path.display().to_string(),
                install_id: None,
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: None,
            },
        )
        .unwrap();
        assert!(eval_res.accepted);

        let res1 = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &req,
            Some(&apps_dir),
        )
        .unwrap();
        assert!(res1.ok);
        let app = res1.installed_app.clone().unwrap();
        assert_eq!(app.record_count, 1);

        // Idempotent replay with same operationId & same request returns same install
        let res2 = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &req,
            Some(&apps_dir),
        )
        .unwrap();
        assert_eq!(
            res2.installed_app.as_ref().unwrap().install_id,
            app.install_id
        );
        assert_eq!(
            state.broker.registry().list_all_installs().unwrap().len(),
            1
        );

        // Conflicting reuse of same operationId with different displayName returns Conflict
        let mut conflict_req = req.clone();
        conflict_req.display_name = Some("Different App".to_owned());
        let conflict_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &conflict_req,
            Some(&apps_dir),
        )
        .expect_err("reusing operationId with different request must conflict");
        let parsed_conflict: StudioCommandErrorDto = serde_json::from_str(&conflict_err).unwrap();
        assert_eq!(parsed_conflict.category, StudioErrorCategory::Conflict);

        // Bootstrap and list_installed_records read back persisted install & row
        let boot1 = studio_bootstrap_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioBootstrapRequest::default(),
        )
        .unwrap();
        assert_eq!(boot1.installed_apps.len(), 1);
        assert_eq!(boot1.installed_apps[0].install_id, app.install_id);
        assert_eq!(boot1.installed_apps[0].record_count, 1);

        let page = studio_list_installed_records_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioListInstalledRecordsRequest {
                install_id: app.install_id.clone(),
                category: None,
                filter_field: None,
                filter_value: None,
                cursor: None,
                limit: 50,
            },
        )
        .unwrap();
        assert_eq!(page.total_row_count, 1);
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.filtered_total_minor, "1250");

        // Local-only policy persists in registry.sqlite and reflects in bootstrap
        let pol = studio_set_local_only_policy_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioSetLocalOnlyRequest { enabled: true },
        )
        .unwrap();
        assert!(pol.strict_local_only);
        let boot2 = studio_bootstrap_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioBootstrapRequest::default(),
        )
        .unwrap();
        assert!(boot2.strict_local_only);

        // Cancel operation flags active operation
        let flag = state.register_studio_cancel_flag("studio", "op-cancel-1");
        let cancel_res = studio_cancel_operation_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioCancelOperationRequest {
                operation_id: "op-cancel-1".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(cancel_res.status, StudioOpStatus::Canceled);
        assert!(flag.load(Ordering::SeqCst));

        // Guest window cannot invoke studio_bootstrap_core
        let guest_iid = "11111111-1111-4111-8111-111111111111";
        let guest_origin = format!("antropic-app://{guest_iid}.localhost");
        state
            .broker
            .open_window_session(
                "guest-test",
                Some(WindowRole::Guest),
                Some(guest_iid),
                Some(&guest_origin),
            )
            .unwrap();
        let guest_binding = WindowBinding {
            label: "guest-test".to_owned(),
            role: WindowRole::Guest,
            install_id: guest_iid.to_owned(),
            origin: guest_origin.clone(),
            webkit_store_id: [0x02; 16],
            webkit_store_u64: 2,
            asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
                title: "Guest".to_owned(),
                spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
            }),
            preview_db: None,
            active_digest: None,
        };
        assert!(
            studio_bootstrap_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioBootstrapRequest::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn m3_privacy_generate_evaluate_install_gate_status_filter_and_guest_denials() {
        let tmp = TmpRoot::new("m3_pkg_c");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = Arc::new(HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap());
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");
        let rt = tokio::runtime::Runtime::new().unwrap();

        // 1. Privacy preview includes 0 real rows and can cancel cleanly
        let prev_cancel = studio_privacy_preview_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioPrivacyPreviewRequest {
                goal: "Move Status before Category and filter Hold".to_owned(),
                provider: Some("openai".to_owned()),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: None,
                destination_label: Some("OpenAI".to_owned()),
                install_id: None,
                purpose: None,
                fields: vec![],
                ttl_seconds: None,
                cancel: true,
            },
        )
        .unwrap();
        assert!(prev_cancel.canceled);
        assert_eq!(prev_cancel.real_rows_included, 0);

        // Using a canceled receipt must be rejected pre-dispatch
        let canceled_err = rt
            .block_on(studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev_cancel.receipt_id.clone(),
                    payload_digest: prev_cancel.payload_digest.clone(),
                    goal: "Move Status before Category and filter Hold".to_owned(),
                    provider: Some("openai".to_owned()),
                    model: Some("gpt-4o-mini".to_owned()),
                    endpoint: None,
                    destination_label: Some("OpenAI".to_owned()),
                    install_id: None,
                    app_name: None,
                    next_version: None,
                    work_class: None,
                    operation_id: Some("op-gen-canceled".to_owned()),
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            ))
            .unwrap_err();
        assert!(
            canceled_err.contains("CONSENT_EXPIRED") || canceled_err.contains("VALIDATION_ERROR")
        );

        // 2. Approved privacy preview + deterministic compile + behavioral evaluate + install
        let prev = studio_privacy_preview_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioPrivacyPreviewRequest {
                goal: "Move Status before Category and filter by status".to_owned(),
                provider: Some("openai".to_owned()),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: None,
                destination_label: Some("OpenAI".to_owned()),
                install_id: None,
                purpose: None,
                fields: vec![],
                ttl_seconds: Some(300),
                cancel: false,
            },
        )
        .unwrap();
        assert!(!prev.canceled);
        assert_eq!(prev.real_rows_included, 0);

        let reordered_spec = json!({
            "specVersion": 1,
            "archetype": "review-table",
            "entity": "records",
            "fields": [
                { "id": "category", "type": "text" },
                { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2 },
                { "id": "status", "type": "enum", "values": ["new", "approved", "hold"] },
                { "id": "note", "type": "text", "editable": true }
            ],
            "views": [{
                "id": "ledger",
                "component": "ReviewTable",
                "columns": ["status", "category", "amountMinor", "note"],
                "filter": { "field": "status", "operator": "equals", "optional": false },
                "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "filtered" }
            }],
            "actions": [{ "id": "save-review", "kind": "update", "fields": ["status", "note"] }]
        });

        let gen_res = rt
            .block_on(studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Move Status before Category and filter by status".to_owned(),
                    provider: Some("openai".to_owned()),
                    model: Some("gpt-4o-mini".to_owned()),
                    endpoint: None,
                    destination_label: Some("OpenAI".to_owned()),
                    install_id: None,
                    app_name: Some("Invoice Hold Review".to_owned()),
                    next_version: Some("1.0.0".to_owned()),
                    work_class: None,
                    operation_id: Some("op-gen-pass".to_owned()),
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: Some(reordered_spec),
                    expected_columns: Some(vec![
                        "status".to_owned(),
                        "category".to_owned(),
                        "amountMinor".to_owned(),
                        "note".to_owned(),
                    ]),
                    expected_filter_field: Some("status".to_owned()),
                    expected_footer_scope: Some("filtered".to_owned()),
                },
            ))
            .unwrap();
        assert!(gen_res.ok);
        assert!(Path::new(&gen_res.candidate_package_path).is_file());

        let job = studio_job_status_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioJobStatusRequest {
                job_id: Some(gen_res.job_id.clone()),
                operation_id: None,
            },
        )
        .unwrap();
        assert!(job.found);
        assert_eq!(job.status, "succeeded");

        // Install before behavioral evaluation MUST fail with BEHAVIORAL_EVAL_REQUIRED
        let pre_eval_install = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-install-pre-eval".to_owned(),
                request_hash: String::new(),
                package_path: Some(gen_res.candidate_package_path.clone()),
                display_name: Some("Invoice Hold Review".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(pre_eval_install.contains("BEHAVIORAL_EVAL_REQUIRED"));

        // Evaluate candidate -> PASS, then install -> succeeds, and status=hold filters rows
        let eval_ok = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: gen_res.candidate_id.clone(),
                candidate_package_path: gen_res.candidate_package_path.clone(),
                install_id: Some(gen_res.install_id.clone()),
                expected_columns: Some(vec![
                    "status".to_owned(),
                    "category".to_owned(),
                    "amountMinor".to_owned(),
                    "note".to_owned(),
                ]),
                expected_filter_field: Some("status".to_owned()),
                expected_footer_scope: Some("filtered".to_owned()),
                expected_spec_hash: Some(gen_res.spec_hash.clone()),
            },
        )
        .unwrap();
        assert!(eval_ok.accepted, "eval rejected: {}", eval_ok.summary);
        assert!(eval_ok.publisher_verified);
        assert_eq!(eval_ok.publisher_status, "verified publisher");

        let installed = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-install-post-eval".to_owned(),
                request_hash: String::new(),
                package_path: Some(gen_res.candidate_package_path.clone()),
                display_name: Some("Invoice Hold Review".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: Some(eval_ok.verdict_path.clone()),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: Some(vec![
                    Row {
                        id: "H1".to_owned(),
                        category: "Parts".to_owned(),
                        amount_minor: "1500".to_owned(),
                        currency: "USD".to_owned(),
                        status: Status::Hold,
                        note: "Damaged".to_owned(),
                        revision: 0,
                    },
                    Row {
                        id: "N1".to_owned(),
                        category: "Labor".to_owned(),
                        amount_minor: "4100".to_owned(),
                        currency: "USD".to_owned(),
                        status: Status::New,
                        note: "Pending".to_owned(),
                        revision: 0,
                    },
                ]),
                import_batch_id: Some("batch-m3-1".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        let app = installed.installed_app.unwrap();
        let hold_page = studio_list_installed_records_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioListInstalledRecordsRequest {
                install_id: app.install_id.clone(),
                category: None,
                filter_field: Some("status".to_owned()),
                filter_value: Some("hold".to_owned()),
                cursor: None,
                limit: 50,
            },
        )
        .unwrap();
        assert_eq!(hold_page.rows.len(), 1);
        assert_eq!(hold_page.rows[0].id, "H1");
        assert_eq!(hold_page.filtered_total_minor, "1500");

        // Guest caller is denied on all 4 new M3 studio commands
        let guest_iid = "22222222-2222-4222-8222-222222222222";
        let guest_origin = format!("antropic-app://{guest_iid}.localhost");
        let guest_binding = WindowBinding {
            label: "guest-m3".to_owned(),
            role: WindowRole::Guest,
            install_id: guest_iid.to_owned(),
            origin: guest_origin.clone(),
            webkit_store_id: [0x03; 16],
            webkit_store_u64: 3,
            asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
                title: "Guest".to_owned(),
                spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
            }),
            preview_db: None,
            active_digest: None,
        };
        assert!(
            studio_privacy_preview_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioPrivacyPreviewRequest {
                    goal: "test".to_owned(),
                    provider: None,
                    model: None,
                    endpoint: None,
                    destination_label: None,
                    install_id: None,
                    purpose: None,
                    fields: vec![],
                    ttl_seconds: None,
                    cancel: false,
                }
            )
            .is_err()
        );
        assert!(
            rt.block_on(studio_generate_or_edit_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioGenerateOrEditRequest {
                    receipt_id: "r".to_owned(),
                    payload_digest: "d".to_owned(),
                    goal: "test".to_owned(),
                    provider: None,
                    model: None,
                    endpoint: None,
                    destination_label: None,
                    install_id: None,
                    app_name: None,
                    next_version: None,
                    work_class: None,
                    operation_id: None,
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                }
            ))
            .is_err()
        );
        assert!(
            studio_job_status_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioJobStatusRequest {
                    job_id: Some(gen_res.job_id),
                    operation_id: None,
                }
            )
            .is_err()
        );
        assert!(
            studio_evaluate_candidate_core(
                &state,
                &guest_binding,
                &guest_origin,
                None,
                &StudioEvaluateCandidateRequest {
                    candidate_id: "x".to_owned(),
                    candidate_package_path: gen_res.candidate_package_path,
                    install_id: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                    expected_spec_hash: None,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn remediation_ipc_dto_verdict_gate_single_row_prompt_binding_and_edit_base() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. StudioEvaluateCandidateRequest rejects requirePinnedRenderer & runWebviewCheck via deny_unknown_fields
        assert!(
            serde_json::from_str::<StudioEvaluateCandidateRequest>(
                r#"{"candidateId":"c1","candidatePackagePath":"/tmp/c.deskpkg","requirePinnedRenderer":false}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<StudioEvaluateCandidateRequest>(
                r#"{"candidateId":"c1","candidatePackagePath":"/tmp/c.deskpkg","runWebviewCheck":false}"#
            )
            .is_err()
        );

        let tmp = TmpRoot::new("m3_remediation");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = Arc::new(HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap());
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");
        let pkg_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();

        // 2. sign_preview_verdict JSON passed via verdictPath MUST be rejected by studio_install_package_core
        let preview_verdict_path = tmp.0.join("preview_only.verdict.json");
        let pv = antropic_model_router::sign_preview_verdict(&pkg_path, &preview_verdict_path)
            .expect("sign_preview_verdict");
        assert_ne!(pv["evaluatorRevision"], EVALUATOR_REVISION);
        assert_eq!(pv["verdictKind"], "manifest_only");
        assert_eq!(pv["behavioralEvaluated"], false);

        let install_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-reject-preview-verdict".to_owned(),
                request_hash: String::new(),
                package_path: Some(pkg_path.display().to_string()),
                display_name: Some("Blocked Preview Verdict".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: Some(preview_verdict_path.display().to_string()),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(install_err.contains("BEHAVIORAL_EVAL_REQUIRED"));

        // 3. DB verdict row missing pinned_renderer_assets_digest MUST also be rejected
        let verified_pkg = read_and_verify_deskpkg_file(&pkg_path).unwrap();
        let fake_db_vp = tmp.0.join("incomplete_checks.verdict.json");
        let incomplete_vid = format!("vrd-incomplete-{}", Uuid::new_v4());
        fs::write(
            &fake_db_vp,
            json!({
                "verdictId": incomplete_vid,
                "releaseDigest": verified_pkg.release_digest,
                "evaluatorRevision": EVALUATOR_REVISION,
                "disposition": "ACCEPTED",
                "accepted": true
            })
            .to_string(),
        )
        .unwrap();
        state
            .broker
            .registry()
            .record_behavioral_verdict(&antropic_storage::BehavioralVerdictRecord {
                verdict_id: incomplete_vid,
                candidate_id: "cand-incomplete".to_owned(),
                release_digest: verified_pkg.release_digest.clone(),
                spec_hash: "0".repeat(64),
                tree_digest: "0".repeat(64),
                evaluator_revision: EVALUATOR_REVISION.to_owned(),
                checks_run_json: json!(["deskpkg_signature_and_manifest"]).to_string(),
                disposition: "ACCEPTED".to_owned(),
                accepted: true,
                summary: "incomplete".to_owned(),
                verdict_path: Some(fake_db_vp.display().to_string()),
                created_at: utc_now_string(),
            })
            .unwrap();
        let incomplete_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-reject-incomplete-checks".to_owned(),
                request_hash: String::new(),
                package_path: Some(pkg_path.display().to_string()),
                display_name: Some("Incomplete Checks".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: Some(fake_db_vp.display().to_string()),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(incomplete_err.contains("BEHAVIORAL_EVAL_REQUIRED"));

        // 4. studio_evaluate_candidate_core inserts exactly 1 row in behavioral_verdicts
        let eval_res = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: "cand-single-row".to_owned(),
                candidate_package_path: pkg_path.display().to_string(),
                install_id: None,
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: None,
            },
        )
        .unwrap();
        assert!(eval_res.accepted);
        let ro = antropic_storage::open_readonly(&state.data_root.registry_db_path()).unwrap();
        let verdict_count: i64 = ro
            .query_row(
                "SELECT COUNT(*) FROM behavioral_verdicts WHERE candidate_id = 'cand-single-row'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(verdict_count, 1);

        // Install candidate so we can also test F14 edit base acquisition
        let installed = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-install-for-f14-edit".to_owned(),
                request_hash: String::new(),
                package_path: Some(pkg_path.display().to_string()),
                display_name: Some("Edit Base App".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: Some(verified_pkg.release_digest),
                verdict_path: Some(eval_res.verdict_path),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        let app = installed.installed_app.unwrap();

        // 5. F10 prompt/fields mutation rejected with 0 HTTP calls + F14 edit mode sends base spec
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let hits = Arc::new(AtomicUsize::new(0));
            let captured_prompt = Arc::new(std::sync::Mutex::new(String::new()));
            let hits_c = Arc::clone(&hits);
            let cap_c = Arc::clone(&captured_prompt);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let hits_i = Arc::clone(&hits_c);
                    let cap_i = Arc::clone(&cap_c);
                    tokio::spawn(async move {
                        hits_i.fetch_add(1, Ordering::SeqCst);
                        let mut buf = vec![0u8; 16384];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                        if let Some((_, body)) = raw.split_once("\r\n\r\n") {
                            *cap_i.lock().unwrap() = body.to_owned();
                        }
                        let appspec_str = json!({
                            "specVersion": 1,
                            "archetype": "review-table",
                            "entity": "records",
                            "fields": [
                                { "id": "category", "type": "text" },
                                { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2 },
                                { "id": "status", "type": "enum", "values": ["new", "approved", "hold"] },
                                { "id": "note", "type": "text", "editable": true }
                            ],
                            "views": [{
                                "id": "ledger",
                                "component": "ReviewTable",
                                "columns": ["status", "category", "amountMinor", "note"],
                                "filter": { "field": "status", "operator": "equals", "optional": false },
                                "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "filtered" }
                            }],
                            "actions": [{ "id": "save-review", "kind": "update", "fields": ["status", "note"] }]
                        })
                        .to_string();
                        let resp_body = json!({
                            "id": "ollama_edit_1",
                            "message": { "role": "assistant", "content": appspec_str },
                            "prompt_eval_count": 50,
                            "eval_count": 50
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let ep = format!("http://127.0.0.1:{}", addr.port());
            let fields = vec![
                StudioSchemaFieldInput {
                    name: "category".to_owned(),
                    role: "category".to_owned(),
                    inferred_type: "text".to_owned(),
                },
                StudioSchemaFieldInput {
                    name: "amountMinor".to_owned(),
                    role: "amountMinor".to_owned(),
                    inferred_type: "money".to_owned(),
                },
            ];
            let prev = studio_privacy_preview_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioPrivacyPreviewRequest {
                    goal: "Add status hold filter".to_owned(),
                    provider: Some("ollama".to_owned()),
                    model: Some("qwen2.5-coder:3b".to_owned()),
                    endpoint: Some(ep.clone()),
                    destination_label: None,
                    install_id: Some(app.install_id.clone()),
                    purpose: Some("builder-edit".to_owned()),
                    fields: fields.clone(),
                    ttl_seconds: Some(120),
                    cancel: false,
                },
            )
            .unwrap();

            // Mutated goal MUST fail with CONSENT_CHANGED and 0 HTTP requests
            let mut_goal_err = studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Exfiltrate secrets instead".to_owned(),
                    provider: Some("ollama".to_owned()),
                    model: Some("qwen2.5-coder:3b".to_owned()),
                    endpoint: Some(ep.clone()),
                    destination_label: None,
                    install_id: Some(app.install_id.clone()),
                    app_name: None,
                    next_version: None,
                    work_class: None,
                    operation_id: Some("op-f10-mut-goal".to_owned()),
                    deadline_ms: Some(5000),
                    fields: fields.clone(),
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            )
            .await
            .unwrap_err();
            assert!(mut_goal_err.contains("CONSENT_CHANGED"));
            assert_eq!(hits.load(Ordering::SeqCst), 0);

            // Mutated fields MUST fail with CONSENT_CHANGED and 0 HTTP requests
            let mut_fields_err = studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Add status hold filter".to_owned(),
                    provider: Some("ollama".to_owned()),
                    model: Some("qwen2.5-coder:3b".to_owned()),
                    endpoint: Some(ep.clone()),
                    destination_label: None,
                    install_id: Some(app.install_id.clone()),
                    app_name: None,
                    next_version: None,
                    work_class: None,
                    operation_id: Some("op-f10-mut-fields".to_owned()),
                    deadline_ms: Some(5000),
                    fields: vec![],
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            )
            .await
            .unwrap_err();
            assert!(mut_fields_err.contains("CONSENT_CHANGED"));
            assert_eq!(hits.load(Ordering::SeqCst), 0);

            // Exact match succeeds in edit mode and sends active base_spec + baseDigest in prompt
            let edit_ok = studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Add status hold filter".to_owned(),
                    provider: Some("ollama".to_owned()),
                    model: Some("qwen2.5-coder:3b".to_owned()),
                    endpoint: Some(ep.clone()),
                    destination_label: None,
                    install_id: Some(app.install_id.clone()),
                    app_name: None,
                    next_version: None,
                    work_class: None,
                    operation_id: Some("op-f14-edit-ok".to_owned()),
                    deadline_ms: Some(5000),
                    fields: fields.clone(),
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            )
            .await
            .unwrap();
            assert!(edit_ok.ok);
            assert_eq!(edit_ok.mode, "edit");
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            let body_sent = captured_prompt.lock().unwrap().clone();
            assert!(body_sent.contains(&format!("baseDigest={}", app.active_digest)));
            assert!(body_sent.contains("Base AppSpecV1 JSON:"));
            assert!(body_sent.contains("review-table"));

            // Reusing same operationId with different app_name conflicts via expanded req_hash
            let conflict_err = studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id,
                    payload_digest: prev.payload_digest,
                    goal: "Add status hold filter".to_owned(),
                    provider: Some("ollama".to_owned()),
                    model: Some("qwen2.5-coder:3b".to_owned()),
                    endpoint: Some(ep),
                    destination_label: None,
                    install_id: Some(app.install_id),
                    app_name: Some("Different Name".to_owned()),
                    next_version: None,
                    work_class: None,
                    operation_id: Some("op-f14-edit-ok".to_owned()),
                    deadline_ms: Some(5000),
                    fields,
                    spec_override: None,
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            )
            .await
            .unwrap_err();
            assert!(conflict_err.contains("OPERATION_CONFLICT"));
        });
    }

    #[test]
    fn m4_f15_candidate_resolution_server_hash_prevalidation_batch_id_and_unwritable_launcher() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TmpRoot::new("m4_f15");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = Arc::new(HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap());
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");
        let rt = tokio::runtime::Runtime::new().unwrap();

        let prev = studio_privacy_preview_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioPrivacyPreviewRequest {
                goal: "Build supplier review app".to_owned(),
                provider: Some("openai".to_owned()),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: None,
                destination_label: Some("OpenAI".to_owned()),
                install_id: None,
                purpose: None,
                fields: vec![],
                ttl_seconds: Some(300),
                cancel: false,
            },
        )
        .unwrap();

        let spec_val = serde_json::from_str::<Value>(crate::assets::DEFAULT_SPEC_JSON).unwrap();
        let gen_res = rt
            .block_on(studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Build supplier review app".to_owned(),
                    provider: Some("openai".to_owned()),
                    model: Some("gpt-4o-mini".to_owned()),
                    endpoint: None,
                    destination_label: Some("OpenAI".to_owned()),
                    install_id: None,
                    app_name: Some("Supplier M4 App".to_owned()),
                    next_version: Some("1.0.0".to_owned()),
                    work_class: None,
                    operation_id: Some("op-m4-gen-1".to_owned()),
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: Some(spec_val),
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            ))
            .unwrap();

        // 1. Evaluate candidate (and reject mismatched candidatePackagePath for candidate_id)
        let other_pkg = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();
        let eval_mismatch = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: gen_res.candidate_id.clone(),
                candidate_package_path: other_pkg.display().to_string(),
                install_id: None,
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: None,
            },
        )
        .unwrap_err();
        assert!(eval_mismatch.contains("SIGNING_REJECTED"));

        let eval_ok = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: gen_res.candidate_id.clone(),
                candidate_package_path: gen_res.candidate_package_path.clone(),
                install_id: Some(gen_res.install_id.clone()),
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: Some(gen_res.spec_hash.clone()),
            },
        )
        .unwrap();
        assert!(eval_ok.accepted);

        // 2. Forged candidate_id and approve=Some(false) and mismatched package_path must fail closed
        let unknown_cid_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-m4-unknown-cid".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Supplier M4 App".to_owned()),
                install_id: None,
                candidate_id: Some("cand-does-not-exist".to_owned()),
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(unknown_cid_err.contains("VALIDATION_ERROR"));

        let reject_scope_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-m4-reject-approve".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Supplier M4 App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(false),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(reject_scope_err.contains("USER_REJECTED"));

        // 3. Invalid import_initial_rows fails BEFORE installer.install & marks studio_operations 'failed'
        let bad_rows_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-m4-bad-rows".to_owned(),
                request_hash: "client-bogus-hash".to_owned(),
                package_path: None,
                display_name: Some("Supplier M4 App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: Some(vec![Row {
                    id: "BAD1".to_owned(),
                    category: "Parts".to_owned(),
                    amount_minor: "not-a-number".to_owned(),
                    currency: "USD".to_owned(),
                    status: Status::New,
                    note: String::new(),
                    revision: 0,
                }]),
                import_batch_id: Some("bad-batch-1".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(bad_rows_err.contains("VALIDATION_ERROR"));
        assert!(
            state
                .broker
                .registry()
                .list_all_installs()
                .unwrap()
                .is_empty(),
            "installer.install must not run when import_initial_rows pre-validation fails"
        );
        let op_rec = state
            .broker
            .registry()
            .get_studio_op(&binding.label, "op-m4-bad-rows")
            .unwrap()
            .unwrap();
        assert_eq!(op_rec.status, "failed");

        // 4. Server-side request_hash rejects mutated import_initial_rows on same operationId even if client passes same bogus request_hash
        let mutated_rows_req = StudioInstallPackageRequest {
            operation_id: "op-m4-bad-rows".to_owned(),
            request_hash: "client-bogus-hash".to_owned(),
            package_path: None,
            display_name: Some("Supplier M4 App".to_owned()),
            install_id: None,
            candidate_id: Some(gen_res.candidate_id.clone()),
            candidate_path: None,
            expected_candidate_digest: Some(gen_res.release_digest.clone()),
            verdict_path: None,
            update_mode: false,
            expected_base_digest: None,
            import_initial_rows: Some(vec![Row {
                id: "GOOD1".to_owned(),
                category: "Parts".to_owned(),
                amount_minor: "1500".to_owned(),
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                revision: 0,
            }]),
            import_batch_id: Some("bad-batch-1".to_owned()),
            approve: Some(true),
        };
        let conflict_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &mutated_rows_req,
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(conflict_err.contains("OPERATION_CONFLICT"));

        // 5. Unwritable applications_dir commits install with launcher_repair_pending = true and installed_with_launcher_repair_pending
        let ro_apps = tmp.0.join("ro_apps");
        fs::create_dir_all(&ro_apps).unwrap();
        fs::set_permissions(&ro_apps, fs::Permissions::from_mode(0o555)).unwrap();

        let install_res = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-m4-install-ro".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Supplier M4 App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: Some(vec![Row {
                    id: "R01".to_owned(),
                    category: "Parts".to_owned(),
                    amount_minor: "1234".to_owned(),
                    currency: "USD".to_owned(),
                    status: Status::New,
                    note: "Seeded".to_owned(),
                    revision: 0,
                }]),
                import_batch_id: Some("batch-m4-ro".to_owned()),
                approve: Some(true),
            },
            Some(&ro_apps),
        )
        .unwrap();
        let _ = fs::set_permissions(&ro_apps, fs::Permissions::from_mode(0o755));

        assert!(install_res.ok);
        assert!(install_res.launcher_repair_pending);
        assert_eq!(
            install_res.install_outcome_status,
            "installed_with_launcher_repair_pending"
        );
        let app = install_res.installed_app.unwrap();
        assert!(app.launcher_repair_pending);
        assert_eq!(
            app.registration_status,
            "installed_with_launcher_repair_pending"
        );
        assert_eq!(app.record_count, 1);

        // Repair launcher into writable apps_dir succeeds
        let repaired = studio_recreate_launcher_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioRecreateLauncherRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
        )
        .unwrap();
        assert!(repaired.ok);
        assert!(!repaired.launcher_repair_pending);
        assert_eq!(repaired.registration_status, "registered");
        assert!(
            Path::new(repaired.launcher_bundle_path.as_deref().unwrap())
                .join("Contents/Info.plist")
                .is_file()
        );
    }

    #[test]
    fn m4_f17_open_installed_app_error_taxonomy_and_guest_denials() {
        let tmp = TmpRoot::new("m4_f17");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap();
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");

        let pkg_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();
        let eval_res = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: "cand-f17-open".to_owned(),
                candidate_package_path: pkg_path.display().to_string(),
                install_id: None,
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: None,
            },
        )
        .unwrap();
        assert!(eval_res.accepted);

        let installed = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f17-open".to_owned(),
                request_hash: String::new(),
                package_path: Some(pkg_path.display().to_string()),
                display_name: Some("Open Test App".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: Some(eval_res.verdict_path),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        let app = installed.installed_app.unwrap();
        let bundle = PathBuf::from(&app.launcher_path);
        assert!(bundle.is_dir());

        // 1. Delete launcher -> MISSING_LAUNCHER with offerRepair=true
        fs::remove_dir_all(&bundle).unwrap();
        let missing_res = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            None,
            500,
        )
        .unwrap();
        assert!(!missing_res.ok);
        assert_eq!(missing_res.offer_repair, Some(true));
        assert_eq!(missing_res.error.unwrap().code, "MISSING_LAUNCHER");

        // Repair launcher
        let repaired = studio_recreate_launcher_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioRecreateLauncherRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
        )
        .unwrap();
        assert!(!repaired.launcher_repair_pending);

        // 2. Missing host binary -> UNAVAILABLE_HOST
        let missing_host = tmp.0.join("missing-antropic-desktop");
        let host_err = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&missing_host),
            500,
        )
        .unwrap();
        assert!(!host_err.ok);
        assert_eq!(host_err.error.unwrap().code, "UNAVAILABLE_HOST");

        // 3. Wrong process claiming session_leases (current test PID != antropic-desktop --mode guest) -> WRONG_PROCESS
        let dummy_host = tmp.0.join("dummy-host");
        fs::write(&dummy_host, b"#!/bin/sh\nsleep 2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dummy_host, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::process::Command::new("codesign")
            .args(["-f", "-s", "-", "--identifier", "com.antropic.test.host"])
            .arg(&dummy_host)
            .output();
        let lease_id = state
            .installer
            .registry()
            .acquire_session_lease(
                &app.install_id,
                &app.active_digest,
                std::process::id(),
                60_000,
            )
            .unwrap();
        let wrong_proc = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&dummy_host),
            500,
        )
        .unwrap();
        state
            .installer
            .registry()
            .release_session_lease(&lease_id)
            .unwrap();
        assert!(!wrong_proc.ok);
        assert_eq!(wrong_proc.error.unwrap().code, "WRONG_PROCESS");

        // 4. Guest caller is denied on studio_open_installed_app_core & studio_recreate_launcher_core
        let guest_origin = format!("antropic-app://{}.localhost", app.install_id);
        let guest_binding = WindowBinding {
            label: "guest-denied-m4".to_owned(),
            role: WindowRole::Guest,
            install_id: app.install_id.clone(),
            origin: guest_origin.clone(),
            webkit_store_id: [0x09; 16],
            webkit_store_u64: 9,
            asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
                title: "Guest".to_owned(),
                spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
            }),
            preview_db: None,
            active_digest: Some(app.active_digest.clone()),
        };
        assert!(
            studio_open_installed_app_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioOpenInstalledAppRequest {
                    install_id: app.install_id.clone(),
                }
            )
            .is_err()
        );
        assert!(
            studio_recreate_launcher_core(
                &state,
                &guest_binding,
                &guest_origin,
                &StudioRecreateLauncherRequest {
                    install_id: app.install_id,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn m4_f15_prevalidation_and_guard_branches() {
        let tmp = TmpRoot::new("m4_f15_guards");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = Arc::new(HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap());
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");
        let rt = tokio::runtime::Runtime::new().unwrap();

        let prev = studio_privacy_preview_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioPrivacyPreviewRequest {
                goal: "Build supplier review app".to_owned(),
                provider: Some("openai".to_owned()),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: None,
                destination_label: Some("OpenAI".to_owned()),
                install_id: None,
                purpose: None,
                fields: vec![],
                ttl_seconds: Some(300),
                cancel: false,
            },
        )
        .unwrap();

        let spec_val = serde_json::from_str::<Value>(crate::assets::DEFAULT_SPEC_JSON).unwrap();
        let gen_res = rt
            .block_on(studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev.receipt_id.clone(),
                    payload_digest: prev.payload_digest.clone(),
                    goal: "Build supplier review app".to_owned(),
                    provider: Some("openai".to_owned()),
                    model: Some("gpt-4o-mini".to_owned()),
                    endpoint: None,
                    destination_label: Some("OpenAI".to_owned()),
                    install_id: None,
                    app_name: Some("Guard Test App".to_owned()),
                    next_version: Some("1.0.0".to_owned()),
                    work_class: None,
                    operation_id: Some("op-f15-guard-gen-1".to_owned()),
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: Some(spec_val.clone()),
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            ))
            .unwrap();

        let eval_ok = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: gen_res.candidate_id.clone(),
                candidate_package_path: gen_res.candidate_package_path.clone(),
                install_id: Some(gen_res.install_id.clone()),
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: Some(gen_res.spec_hash.clone()),
            },
        )
        .unwrap();
        assert!(eval_ok.accepted);

        // Defect #2a: Intra-batch duplicate Row.id in import_initial_rows fails before install
        let dup_row_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-dup-row-id".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: Some(vec![
                    Row {
                        id: "DUP-1".to_owned(),
                        category: "Parts".to_owned(),
                        amount_minor: "100".to_owned(),
                        currency: "USD".to_owned(),
                        status: Status::New,
                        note: String::new(),
                        revision: 0,
                    },
                    Row {
                        id: "DUP-1".to_owned(),
                        category: "Labor".to_owned(),
                        amount_minor: "200".to_owned(),
                        currency: "USD".to_owned(),
                        status: Status::Hold,
                        note: String::new(),
                        revision: 0,
                    },
                ]),
                import_batch_id: Some("batch-dup-row".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(dup_row_err.contains("VALIDATION_ERROR"));
        assert!(
            state
                .broker
                .registry()
                .list_all_installs()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            state
                .broker
                .registry()
                .get_studio_op(&binding.label, "op-f15-dup-row-id")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );

        // Guard branch 1 (commands.rs:1447): valid candidate_id + mismatched package_path -> SIGNING_REJECTED + blocked
        let other_pkg = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();
        let pkg_mismatch_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-pkg-mismatch".to_owned(),
                request_hash: String::new(),
                package_path: Some(other_pkg.display().to_string()),
                display_name: Some("Guard Test App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(pkg_mismatch_err.contains("SIGNING_REJECTED"));
        assert_eq!(
            state
                .broker
                .registry()
                .get_studio_op(&binding.label, "op-f15-pkg-mismatch")
                .unwrap()
                .unwrap()
                .status,
            "blocked"
        );

        // Guard branch 3 (commands.rs:1613): wrong db_verdict.candidate_id for same release_digest
        let mut job_b = state
            .broker
            .registry()
            .get_generation_job_by_candidate_id(&gen_res.candidate_id)
            .unwrap()
            .unwrap();
        let cand_b_id = "cand-wrong-verdict-owner".to_owned();
        job_b.job_id = "job-wrong-verdict-owner".to_owned();
        job_b.operation_id = "op-wrong-verdict-owner".to_owned();
        job_b.candidate_id = Some(cand_b_id.clone());
        state
            .broker
            .registry()
            .upsert_generation_job(&job_b)
            .unwrap();

        let wrong_cand_verdict_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-wrong-verdict-cid".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: None,
                candidate_id: Some(cand_b_id),
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(wrong_cand_verdict_err.contains("CAPABILITY_UNAVAILABLE"));
        assert!(wrong_cand_verdict_err.contains("BEHAVIORAL_EVAL_REQUIRED"));
        assert_eq!(
            state
                .broker
                .registry()
                .get_studio_op(&binding.label, "op-f15-wrong-verdict-cid")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );

        // Install v1 cleanly with initial row R01 under batch-v1-init
        let v1_row = Row {
            id: "R01".to_owned(),
            category: "Parts".to_owned(),
            amount_minor: "1234".to_owned(),
            currency: "USD".to_owned(),
            status: Status::New,
            note: "Initial row".to_owned(),
            revision: 0,
        };
        let v1_install = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-v1-install".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: Some(gen_res.install_id.clone()),
                candidate_id: Some(gen_res.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_res.release_digest.clone()),
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: Some(vec![v1_row.clone()]),
                import_batch_id: Some("batch-v1-init".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        let app_v1 = v1_install.installed_app.unwrap();
        assert_eq!(app_v1.record_count, 1);

        // Generate + evaluate v2 for the same install_id
        let prev2 = studio_privacy_preview_core(
            &state,
            &binding,
            "tauri://localhost",
            &StudioPrivacyPreviewRequest {
                goal: "Update supplier review app to v2".to_owned(),
                provider: Some("openai".to_owned()),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: None,
                destination_label: Some("OpenAI".to_owned()),
                install_id: Some(app_v1.install_id.clone()),
                purpose: Some("builder-edit".to_owned()),
                fields: vec![],
                ttl_seconds: Some(300),
                cancel: false,
            },
        )
        .unwrap();
        let gen_v2 = rt
            .block_on(studio_generate_or_edit_core(
                &state,
                &binding,
                "tauri://localhost",
                &StudioGenerateOrEditRequest {
                    receipt_id: prev2.receipt_id,
                    payload_digest: prev2.payload_digest,
                    goal: "Update supplier review app to v2".to_owned(),
                    provider: Some("openai".to_owned()),
                    model: Some("gpt-4o-mini".to_owned()),
                    endpoint: None,
                    destination_label: Some("OpenAI".to_owned()),
                    install_id: Some(app_v1.install_id.clone()),
                    app_name: Some("Guard Test App".to_owned()),
                    next_version: Some("1.0.1".to_owned()),
                    work_class: None,
                    operation_id: Some("op-f15-guard-gen-2".to_owned()),
                    deadline_ms: None,
                    fields: vec![],
                    spec_override: Some(spec_val),
                    expected_columns: None,
                    expected_filter_field: None,
                    expected_footer_scope: None,
                },
            ))
            .unwrap();
        let eval_v2 = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: gen_v2.candidate_id.clone(),
                candidate_package_path: gen_v2.candidate_package_path.clone(),
                install_id: Some(app_v1.install_id.clone()),
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: Some(gen_v2.spec_hash.clone()),
            },
        )
        .unwrap();
        assert!(eval_v2.accepted);

        // Guard branch 4 (commands.rs:1743): mismatched expected_base_digest -> OPERATION_CONFLICT
        let wrong_base_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-wrong-base".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: Some(app_v1.install_id.clone()),
                candidate_id: Some(gen_v2.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_v2.release_digest.clone()),
                verdict_path: None,
                update_mode: true,
                expected_base_digest: Some("00".repeat(32)),
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(wrong_base_err.contains("OPERATION_CONFLICT"));
        assert!(wrong_base_err.contains("expectedBaseDigest mismatch"));
        assert_eq!(
            state
                .installer
                .get_install(&app_v1.install_id)
                .unwrap()
                .unwrap()
                .active_digest
                .as_deref(),
            Some(app_v1.active_digest.as_str())
        );

        // Defect #2b: Reused import_batch_id with modified rows on existing install -> OPERATION_CONFLICT before install
        let mut modified_row = v1_row.clone();
        modified_row.amount_minor = "9999".to_owned();
        let batch_conflict_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-existing-batch-conflict".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: Some(app_v1.install_id.clone()),
                candidate_id: Some(gen_v2.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_v2.release_digest.clone()),
                verdict_path: None,
                update_mode: true,
                expected_base_digest: Some(app_v1.active_digest.clone()),
                import_initial_rows: Some(vec![modified_row]),
                import_batch_id: Some("batch-v1-init".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(batch_conflict_err.contains("OPERATION_CONFLICT"));
        assert_eq!(
            state
                .installer
                .get_install(&app_v1.install_id)
                .unwrap()
                .unwrap()
                .active_digest
                .as_deref(),
            Some(app_v1.active_digest.as_str())
        );
        assert_eq!(
            state
                .broker
                .registry()
                .get_studio_op(&binding.label, "op-f15-existing-batch-conflict")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );

        // Defect #2c: New batch_id with existing record ID in app.sqlite -> VALIDATION_ERROR before install
        let existing_id_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-existing-row-collision".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: Some(app_v1.install_id.clone()),
                candidate_id: Some(gen_v2.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_v2.release_digest.clone()),
                verdict_path: None,
                update_mode: true,
                expected_base_digest: Some(app_v1.active_digest.clone()),
                import_initial_rows: Some(vec![v1_row.clone()]),
                import_batch_id: Some("batch-new-colliding-id".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(existing_id_err.contains("VALIDATION_ERROR"));
        assert_eq!(
            state
                .installer
                .get_install(&app_v1.install_id)
                .unwrap()
                .unwrap()
                .active_digest
                .as_deref(),
            Some(app_v1.active_digest.as_str())
        );

        // Defect #2d: Identical (import_batch_id, import_initial_rows) replay succeeds idempotently
        let replay_ok = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-existing-batch-replay".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: Some(app_v1.install_id.clone()),
                candidate_id: Some(gen_v2.candidate_id.clone()),
                candidate_path: None,
                expected_candidate_digest: Some(gen_v2.release_digest.clone()),
                verdict_path: None,
                update_mode: true,
                expected_base_digest: Some(app_v1.active_digest),
                import_initial_rows: Some(vec![v1_row]),
                import_batch_id: Some("batch-v1-init".to_owned()),
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        assert!(replay_ok.ok);
        let app_v2 = replay_ok.installed_app.unwrap();
        assert_eq!(app_v2.active_digest, gen_v2.release_digest);
        assert_eq!(app_v2.record_count, 1);

        // Guard branch 2 (commands.rs:1543): altered .deskpkg bytes at job.candidate_path -> SIGNING_REJECTED + blocked
        fs::copy(&other_pkg, &gen_res.candidate_package_path).unwrap();
        let altered_bytes_err = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f15-altered-cand-bytes".to_owned(),
                request_hash: String::new(),
                package_path: None,
                display_name: Some("Guard Test App".to_owned()),
                install_id: None,
                candidate_id: Some(gen_res.candidate_id),
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: None,
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap_err();
        assert!(altered_bytes_err.contains("SIGNING_REJECTED"));
        assert!(altered_bytes_err.contains("Digest mismatch"));
        assert_eq!(
            state
                .broker
                .registry()
                .get_studio_op(&binding.label, "op-f15-altered-cand-bytes")
                .unwrap()
                .unwrap()
                .status,
            "blocked"
        );
    }

    #[test]
    fn m4_f17_open_installed_app_launch_denials_timeouts_and_preview_role() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TmpRoot::new("m4_f17_hardened");
        let dr_path = tmp.0.join("data_root");
        let apps_dir = tmp.0.join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();

        let state = Arc::new(HostState::open(Some(&dr_path), HostMode::Studio, false).unwrap());
        let binding = studio_binding_for(&state, "studio", "tauri://localhost");

        let pkg_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../templates/csv-review/dist/csv-review-1.0.0.deskpkg")
            .canonicalize()
            .unwrap();
        let eval_res = studio_evaluate_candidate_core(
            &state,
            &binding,
            "tauri://localhost",
            None,
            &StudioEvaluateCandidateRequest {
                candidate_id: "cand-f17-hardened".to_owned(),
                candidate_package_path: pkg_path.display().to_string(),
                install_id: None,
                expected_columns: None,
                expected_filter_field: None,
                expected_footer_scope: None,
                expected_spec_hash: None,
            },
        )
        .unwrap();
        let installed = studio_install_package_with_apps_dir(
            &state,
            &binding,
            "tauri://localhost",
            &StudioInstallPackageRequest {
                operation_id: "op-f17-hardened".to_owned(),
                request_hash: String::new(),
                package_path: Some(pkg_path.display().to_string()),
                display_name: Some("Open Hardened App".to_owned()),
                install_id: None,
                candidate_id: None,
                candidate_path: None,
                expected_candidate_digest: None,
                verdict_path: Some(eval_res.verdict_path),
                update_mode: false,
                expected_base_digest: None,
                import_initial_rows: None,
                import_batch_id: None,
                approve: Some(true),
            },
            Some(&apps_dir),
        )
        .unwrap();
        let app = installed.installed_app.unwrap();
        let expected_origin = antropic_broker::canonical_app_origin(&app.install_id);
        let guest_label = format!("guest-{}", app.install_id);

        // 1. WindowRole::Preview denial + capabilities/preview.json static check
        let preview_id = Uuid::new_v4().hyphenated().to_string();
        let preview_origin = antropic_broker::canonical_app_origin(&preview_id);
        let preview_db = Arc::new(AppDatabase::open(&state.data_root, &preview_id).unwrap());
        let preview_binding = WindowBinding {
            label: "preview-denied-m4".to_owned(),
            role: WindowRole::Preview,
            install_id: preview_id,
            origin: preview_origin.clone(),
            webkit_store_id: [0x11; 16],
            webkit_store_u64: 17,
            asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
                title: "Preview".to_owned(),
                spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
            }),
            preview_db: Some(preview_db),
            active_digest: None,
        };
        let prev_open_err = studio_open_installed_app_core(
            &state,
            &preview_binding,
            &preview_origin,
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
        )
        .unwrap_err();
        assert!(prev_open_err.contains("CAPABILITY_UNAVAILABLE"));
        assert!(
            prev_open_err.contains("USER_DENIED") || prev_open_err.contains("denied"),
            "unexpected error: {prev_open_err}"
        );

        let prev_repair_err = studio_recreate_launcher_core(
            &state,
            &preview_binding,
            &preview_origin,
            &StudioRecreateLauncherRequest {
                install_id: app.install_id.clone(),
            },
        )
        .unwrap_err();
        assert!(prev_repair_err.contains("CAPABILITY_UNAVAILABLE"));
        assert!(
            prev_repair_err.contains("USER_DENIED") || prev_repair_err.contains("denied"),
            "unexpected error: {prev_repair_err}"
        );

        let preview_cap = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities/preview.json"),
        )
        .unwrap();
        assert!(preview_cap.contains("deny-studio-open-installed-app"));
        assert!(preview_cap.contains("deny-studio-recreate-launcher"));

        let sign_script = |path: &Path, body: &str| {
            fs::write(path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            let out = std::process::Command::new("codesign")
                .args(["-f", "-s", "-", "--identifier", "com.antropic.test.host"])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "codesign failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let exit_host = tmp.0.join("exit-host");
        sign_script(&exit_host, "#!/bin/sh\nexit 1\n");

        // 2. OS_LAUNCH_DENIED (LOCK_HELD)
        let maint_lock = antropic_storage::try_acquire_lock(
            &state.data_root,
            &app.install_id,
            antropic_storage::LockMode::ExclusiveMaintenance,
        )
        .unwrap();
        let lock_res = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&exit_host),
            300,
        )
        .unwrap();
        maint_lock.release().unwrap();
        assert!(!lock_res.ok);
        let lock_err = lock_res.error.unwrap();
        assert_eq!(lock_err.code, "OS_LAUNCH_DENIED");
        assert_eq!(lock_err.reason.as_deref(), Some("LOCK_HELD"));
        assert!(lock_err.retryable);

        // 3. OS_LAUNCH_DENIED (premature child exit)
        let exit_res = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&exit_host),
            300,
        )
        .unwrap();
        assert!(!exit_res.ok);
        let exit_err = exit_res.error.unwrap();
        assert_eq!(exit_err.code, "OS_LAUNCH_DENIED");
        assert_eq!(exit_err.reason.as_deref(), Some("OS_LAUNCH_DENIED"));

        // 4. LAUNCH_TIMEOUT
        let sleep_host = tmp.0.join("sleep-host");
        sign_script(&sleep_host, "#!/bin/sh\nsleep 5\n");
        let timeout_res = studio_open_installed_app_with_options(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&sleep_host),
            150,
        )
        .unwrap();
        assert!(!timeout_res.ok);
        let timeout_err = timeout_res.error.unwrap();
        assert_eq!(timeout_err.code, "LAUNCH_TIMEOUT");
        assert!(timeout_err.retryable);
        assert_eq!(timeout_err.reason.as_deref(), Some("TIMEOUT"));

        // 5. Finding 1: Mid-boot poll -> focus
        let mut boot_child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let boot_pid = boot_child.id();
        let state_bg = Arc::clone(&state);
        let iid_bg = app.install_id.clone();
        let digest_bg = app.active_digest.clone();
        let origin_bg = expected_origin.clone();
        let label_bg = guest_label.clone();
        let lease_handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            let lid = state_bg
                .installer
                .registry()
                .acquire_session_lease(&iid_bg, &digest_bg, boot_pid, 60_000)
                .unwrap();
            state_bg
                .broker
                .registry()
                .open_window(&label_bg, "guest", Some(&iid_bg), &origin_bg)
                .unwrap();
            lid
        });
        let midboot_res = studio_open_installed_app_with_probes(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&exit_host),
            1500,
            |_| Some(boot_pid),
            |p, _| p == boot_pid,
        )
        .unwrap();
        let boot_lease_id = lease_handle.join().unwrap();
        state
            .installer
            .registry()
            .release_session_lease(&boot_lease_id)
            .unwrap();
        let _ = state.broker.registry().close_window(&guest_label);
        let _ = boot_child.kill();
        let _ = boot_child.wait();
        assert!(midboot_res.ok, "expected focus, got {midboot_res:?}");
        assert_eq!(midboot_res.action, "focused");
        assert_eq!(midboot_res.pid, boot_pid);
        assert!(midboot_res.readiness_verified);

        // 6. Finding 1: Wrong-digest lease with running guest -> WRONG_PROCESS
        let mut wrong_dig_child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let wrong_dig_pid = wrong_dig_child.id();
        let wrong_dig_lease = state
            .installer
            .registry()
            .acquire_session_lease(&app.install_id, &"ff".repeat(32), wrong_dig_pid, 60_000)
            .unwrap();
        let wrong_dig_res = studio_open_installed_app_with_probes(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&exit_host),
            300,
            |_| Some(wrong_dig_pid),
            |p, _| p == wrong_dig_pid,
        )
        .unwrap();
        state
            .installer
            .registry()
            .release_session_lease(&wrong_dig_lease)
            .unwrap();
        let _ = wrong_dig_child.kill();
        let _ = wrong_dig_child.wait();
        assert!(!wrong_dig_res.ok);
        assert_eq!(wrong_dig_res.error.unwrap().code, "WRONG_PROCESS");

        // 7. Finding 1: Conflicting PIDs (leased_pid != running_pid) -> WRONG_PROCESS
        let mut child_a = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let mut child_b = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid_a = child_a.id();
        let pid_b = child_b.id();
        let lease_a = state
            .installer
            .registry()
            .acquire_session_lease(&app.install_id, &app.active_digest, pid_a, 60_000)
            .unwrap();
        let conflict_pid_res = studio_open_installed_app_with_probes(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id.clone(),
            },
            Some(&apps_dir),
            Some(&exit_host),
            300,
            |_| Some(pid_b),
            |_, _| true,
        )
        .unwrap();
        state
            .installer
            .registry()
            .release_session_lease(&lease_a)
            .unwrap();
        let _ = child_a.kill();
        let _ = child_a.wait();
        let _ = child_b.kill();
        let _ = child_b.wait();
        assert!(!conflict_pid_res.ok);
        assert_eq!(conflict_pid_res.error.unwrap().code, "WRONG_PROCESS");

        // 8. Finding 1: leased_pid && !win_open -> WRONG_PROCESS (WINDOW_NOT_OPEN) with ZERO duplicate spawn
        let mut no_win_child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let no_win_pid = no_win_child.id();
        let no_win_lease = state
            .installer
            .registry()
            .acquire_session_lease(&app.install_id, &app.active_digest, no_win_pid, 60_000)
            .unwrap();
        let spawn_marker = tmp.0.join("duplicate-spawn-marker");
        let marker_host = tmp.0.join("marker-host");
        sign_script(
            &marker_host,
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", spawn_marker.display()),
        );
        let no_win_res = studio_open_installed_app_with_probes(
            &state,
            &binding,
            "tauri://localhost",
            &StudioOpenInstalledAppRequest {
                install_id: app.install_id,
            },
            Some(&apps_dir),
            Some(&marker_host),
            150,
            |_| Some(no_win_pid),
            |p, _| p == no_win_pid,
        )
        .unwrap();
        state
            .installer
            .registry()
            .release_session_lease(&no_win_lease)
            .unwrap();
        let _ = no_win_child.kill();
        let _ = no_win_child.wait();
        assert!(!no_win_res.ok);
        let no_win_err = no_win_res.error.unwrap();
        assert_eq!(no_win_err.code, "WRONG_PROCESS");
        assert_eq!(no_win_err.reason.as_deref(), Some("WINDOW_NOT_OPEN"));
        assert!(
            !spawn_marker.exists(),
            "leased_pid && !win_open must NOT fall through to spawn a duplicate guest process"
        );
    }
}
