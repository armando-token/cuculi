use std::sync::Arc;

use antropic_broker::{AiSuggestOptions, BrokerError, WindowRole, parse_guest_payload};
use antropic_contract::{
    AiRoute, AiSuggestRequest, DesktopHostErrorReason, FilesExportViewRequest,
    FilesExportViewResult, FilesImportTableResult, Page, RecordsListRequest, RecordsUpdateRequest,
    Row,
};
use serde_json::{Value, json};
use tauri_plugin_dialog::DialogExt;

use crate::isolation::canonical_origin_from_url;
use crate::state::{HostState, WindowBinding, format_broker_error_json};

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

    state
        .broker
        .files_export(
            &binding.install_id,
            &out_path,
            req.category.as_deref(),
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

#[tauri::command]
pub fn studio_get_status(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
) -> Result<Value, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role != WindowRole::Studio {
        return Err(format_broker_error_json(
            &BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                format!(
                    "{} window '{}' cannot invoke studio_get_status",
                    binding.role.as_str(),
                    binding.label
                ),
            ),
        ));
    }
    let _ = state
        .broker
        .invoke_as_window(
            &binding.label,
            "",
            "studio_get_status",
            None,
            Some(&actual_origin),
            None,
        )
        .map_err(|e| format_broker_error_json(&e))?;

    Ok(json!({
        "ok": true,
        "role": "studio",
        "offline": state.offline,
        "dataRoot": state.data_root.root(),
    }))
}

#[tauri::command]
pub fn studio_install_package(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<HostState>>,
    package_path: String,
) -> Result<Value, String> {
    let (binding, actual_origin) = resolve_and_verify_caller(&window, &state)?;
    if binding.role != WindowRole::Studio {
        return Err(format_broker_error_json(
            &BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                format!(
                    "{} window '{}' cannot invoke studio_install_package",
                    binding.role.as_str(),
                    binding.label
                ),
            ),
        ));
    }
    let _ = state
        .broker
        .invoke_as_window(
            &binding.label,
            "",
            "studio_install_package",
            None,
            Some(&actual_origin),
            None,
        )
        .map_err(|e| format_broker_error_json(&e))?;

    Ok(json!({
        "ok": true,
        "queuedPackage": package_path,
    }))
}
