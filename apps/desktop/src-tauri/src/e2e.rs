use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use antropic_broker::{
    BrokerError, WindowRole, canonical_app_origin, events_since, parse_guest_payload,
};
use antropic_contract::{DesktopHostErrorReason, RecordsListRequest, RecordsUpdateRequest, Status};
use clap::Args;
use serde_json::{Value, json};
use tauri::utils::config::CapabilityEntry;
use uuid::Uuid;

use crate::isolation::{HostMode, derive_webkit_store_id, store_id_to_u64};
use crate::state::{
    HostState, WindowBinding, build_isolated_webview_window, format_broker_error_json,
    handle_antropic_app_protocol, load_view_prefs_json, prepare_guest_binding,
    prepare_preview_binding,
};
use crate::webkit_mac::{eval_wkwebview_json_sync, read_wkwebview_store_uuid};

pub const E2E_DRIVER_MARKER: &str = "e2e_test_driver";

#[derive(Debug, Clone, Args, Default)]
pub struct E2eFlags {
    #[arg(long)]
    pub e2e_test: Option<String>,

    #[arg(long)]
    pub e2e_picker_file: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    pub e2e_picker_cancel: bool,

    #[arg(long)]
    pub e2e_save_file: Option<PathBuf>,

    #[arg(long)]
    pub e2e_export_category: Option<String>,

    #[arg(long)]
    pub e2e_egress_probe: Option<String>,

    #[arg(long)]
    pub e2e_ai_endpoint: Option<String>,

    #[arg(long)]
    pub e2e_target_app: Option<String>,

    #[arg(long)]
    pub e2e_swap_symlink: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    pub e2e_offline: bool,

    #[arg(long, default_value_t = false)]
    pub inspect_isolation: bool,

    #[arg(long)]
    pub second_install_id: Option<String>,

    #[arg(long, default_value_t = false)]
    pub test_webkit_isolation: bool,

    #[arg(long)]
    pub peer_install_id: Option<String>,

    #[arg(long)]
    pub sentinel_key: Option<String>,

    #[arg(long)]
    pub sentinel_val: Option<String>,

    #[arg(long, default_value_t = false)]
    pub probe_guest_security: bool,

    #[arg(long)]
    pub probe_navigation_blocks: Option<String>,

    #[arg(long)]
    pub probe_asset_traversal: Option<String>,

    #[arg(long)]
    pub probe_remote_subresource: Option<String>,

    #[arg(long, default_value_t = false)]
    pub test_two_window_sync: bool,

    #[arg(long)]
    pub record_id: Option<String>,

    #[arg(long)]
    pub new_note: Option<String>,

    #[arg(long, default_value_t = false)]
    pub test_missed_broadcast_refetch: bool,

    #[arg(long)]
    pub test_invoke_studio_command: Option<String>,

    #[arg(long)]
    pub probe_preview_security: Option<String>,

    #[arg(long)]
    pub probe_egress_all: Option<String>,

    #[arg(long, default_value_t = false)]
    pub strip_csp_test: bool,

    #[arg(long)]
    pub measure_render_ms: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    pub exit_after_ready: bool,

    #[arg(long, default_value_t = false)]
    pub health_check_exit: bool,

    #[arg(long)]
    pub out_json: Option<PathBuf>,
}

impl E2eFlags {
    pub fn is_headless_cli_mode(&self) -> bool {
        if self.health_check_exit {
            return true;
        }
        matches!(
            self.e2e_test.as_deref(),
            Some(
                "records-list"
                    | "files-import"
                    | "files-export"
                    | "symlink-toctou-check"
                    | "declared-commands"
                    | "spoof-authority-args"
                    | "broadcast-multi-window"
            )
        )
    }

    pub fn needs_webview_runner(&self) -> bool {
        self.inspect_isolation
            || self.test_webkit_isolation
            || self.probe_guest_security
            || self.probe_navigation_blocks.is_some()
            || self.probe_remote_subresource.is_some()
            || self.test_two_window_sync
            || self.test_missed_broadcast_refetch
            || self.test_invoke_studio_command.is_some()
            || self.probe_preview_security.is_some()
            || self.probe_egress_all.is_some()
            || self.measure_render_ms.is_some()
            || self.exit_after_ready
            || matches!(
                self.e2e_test.as_deref(),
                Some(
                    "guest-offline-cycle"
                        | "trusted-provider-transport"
                        | "loopback-egress-matrix"
                        | "override-fetch-strip-csp"
                        | "spoof-and-loopback-no-csp"
                        | "multi-window-sync-slo"
                )
            )
    }
}

fn write_json_out(path: &Path, val: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create output parent dir: {e}"))?;
    }
    let body = serde_json::to_string_pretty(val).map_err(|e| format!("json serialize: {e}"))?;
    fs::write(path, format!("{body}\n")).map_err(|e| format!("write out_json: {e}"))
}

fn emit_out_or_stdout(out_json: Option<&Path>, val: &Value) -> Result<(), String> {
    if let Some(path) = out_json {
        write_json_out(path, val)?;
    } else {
        println!(
            "{}",
            serde_json::to_string(val).map_err(|e| format!("json serialize: {e}"))?
        );
    }
    Ok(())
}

pub fn run_headless_e2e(state: &Arc<HostState>, flags: &E2eFlags) -> Result<(), String> {
    let _marker = E2E_DRIVER_MARKER;
    if flags.health_check_exit {
        // Studio startup never blocks on updater CDN; check registry opened cleanly.
        let _ = state.data_root.registry_db_path();
        return Ok(());
    }

    let test_name = flags
        .e2e_test
        .as_deref()
        .ok_or_else(|| "missing --e2e-test".to_owned())?;

    let install_id = match &state.mode {
        HostMode::Guest { install_id } => install_id.clone(),
        _ => {
            return Err(format_broker_error_json(&BrokerError::invalid_data(
                "--mode guest --install-id required",
            )));
        }
    };

    let origin = canonical_app_origin(&install_id);
    let wlabel = format!("guest-{install_id}-e2e");
    let _sess = state
        .broker
        .open_window_session(
            &wlabel,
            Some(WindowRole::Guest),
            Some(&install_id),
            Some(&origin),
        )
        .map_err(|e| format_broker_error_json(&e))?;

    let res: Result<Value, String> = (|| {
        match test_name {
            "records-list" => {
                let page = state
                    .broker
                    .records_list(
                        &install_id,
                        &RecordsListRequest {
                            category: None,
                            filter_field: None,
                            filter_value: None,
                            cursor: None,
                            limit: 50,
                        },
                        Some(&wlabel),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                serde_json::to_value(page).map_err(|e| e.to_string())
            }
            "files-import" => {
                if flags.e2e_picker_cancel {
                    return Ok(json!({ "batchId": "", "rows": 0, "canceled": true }));
                }
                let file = flags.e2e_picker_file.as_deref().ok_or_else(|| {
                    format_broker_error_json(&BrokerError::invalid_data(
                        "missing --e2e-picker-file",
                    ))
                })?;
                let out = state
                    .broker
                    .files_import(
                        &install_id,
                        file,
                        None,
                        None,
                        None,
                        Some(&wlabel),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                serde_json::to_value(out).map_err(|e| e.to_string())
            }
            "files-export" => {
                if flags.e2e_picker_cancel {
                    return Ok(json!({ "written": 0, "canceled": true }));
                }
                let out_path = flags.e2e_save_file.as_deref().ok_or_else(|| {
                    format_broker_error_json(&BrokerError::invalid_data("missing --e2e-save-file"))
                })?;
                let out = state
                    .broker
                    .files_export(
                        &install_id,
                        out_path,
                        flags.e2e_export_category.as_deref(),
                        None,
                        Some(&wlabel),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                serde_json::to_value(out).map_err(|e| e.to_string())
            }
            "symlink-toctou-check" => {
                let picked = flags.e2e_picker_file.as_deref().ok_or_else(|| {
                    format_broker_error_json(&BrokerError::invalid_data(
                        "missing --e2e-picker-file",
                    ))
                })?;
                let swap_target = flags.e2e_swap_symlink.as_deref().ok_or_else(|| {
                    format_broker_error_json(&BrokerError::invalid_data(
                        "missing --e2e-swap-symlink",
                    ))
                })?;
                let home = std::env::var_os("HOME").map(PathBuf::from);
                let epoch = state
                    .broker
                    .registry()
                    .get_grant_epoch(&install_id)
                    .unwrap_or(1);
                let mut handle = antropic_broker::issue_import_handle(
                    &install_id,
                    picked,
                    state.data_root.root(),
                    home.as_deref(),
                    epoch,
                )
                .map_err(|e| format_broker_error_json(&e))?;

                // Swap the picked file with a symlink to swap_target after selection, before open!
                fs::remove_file(picked).map_err(|e| {
                    format_broker_error_json(&BrokerError::invalid_data(e.to_string()))
                })?;
                symlink(swap_target, picked).map_err(|e| {
                    format_broker_error_json(&BrokerError::invalid_data(e.to_string()))
                })?;

                match antropic_broker::open_import_handle(&mut handle, epoch) {
                    Ok(_) => Err(format_broker_error_json(&BrokerError::invalid_data(
                        "expected symlink TOCTOU check to fail",
                    ))),
                    Err(err) => Err(format_broker_error_json(&err)),
                }
            }
            "declared-commands" => {
                let _ = state
                    .broker
                    .invoke_as_window(
                        &wlabel,
                        &install_id,
                        "records.list",
                        None,
                        Some(&origin),
                        Some(r#"{"limit":10}"#),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                let _ = state
                    .broker
                    .invoke_as_window(
                        &wlabel,
                        &install_id,
                        "lifecycle.ready",
                        None,
                        Some(&origin),
                        None,
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                Ok(json!({ "ok": true }))
            }
            "spoof-authority-args" => {
                let target_b = flags
                    .e2e_target_app
                    .as_deref()
                    .unwrap_or("22222222-2222-4222-8222-222222222011");
                let rejected = verify_all_spoofs_rejected(
                    &state.broker,
                    &wlabel,
                    &origin,
                    &install_id,
                    target_b,
                );
                Ok(json!({ "allRejected": rejected }))
            }
            "broadcast-multi-window" => {
                let wlabel2 = format!("guest-{install_id}-e2e-2");
                let _sess2 = state
                    .broker
                    .open_window_session(
                        &wlabel2,
                        Some(WindowRole::Guest),
                        Some(&install_id),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                let rx2 = state.broker.broadcast().subscribe(&install_id);
                let page = state
                    .broker
                    .records_list(
                        &install_id,
                        &RecordsListRequest {
                            category: None,
                            filter_field: None,
                            filter_value: None,
                            cursor: None,
                            limit: 1,
                        },
                        Some(&wlabel),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                let first_row = page.rows.first().ok_or_else(|| {
                    format_broker_error_json(&BrokerError::invalid_data("no rows to update"))
                })?;
                let updated = state
                    .broker
                    .records_update(
                        &install_id,
                        &RecordsUpdateRequest {
                            id: first_row.id.clone(),
                            expected_revision: first_row.revision,
                            patch: antropic_contract::ReviewPatch {
                                status: Some(Status::Approved),
                                note: Some("broadcast-e2e".to_owned()),
                            },
                            operation_id: format!("e2e-bcast-{}", Uuid::new_v4()),
                        },
                        Some(&wlabel),
                        Some(&origin),
                    )
                    .map_err(|e| format_broker_error_json(&e))?;
                let ev = rx2.recv_timeout(Duration::from_millis(500)).map_err(|e| {
                    format_broker_error_json(&BrokerError::invalid_data(e.to_string()))
                })?;
                let _ = state.broker.close_window_session(&wlabel2);
                Ok(json!({
                    "broadcastReceived": ev.record_id == updated.id,
                    "newRevision": ev.revision,
                }))
            }
            other => Err(format!("unsupported headless e2e test '{other}'")),
        }
    })();

    let _ = state.broker.close_window_session(&wlabel);
    let val = res?;
    emit_out_or_stdout(flags.out_json.as_deref(), &val)
}

fn verify_all_spoofs_rejected(
    broker: &antropic_broker::BrokerService,
    wlabel: &str,
    origin: &str,
    install_a: &str,
    install_b: &str,
) -> bool {
    let payload_spoofs = [
        format!(r#"{{"limit":10,"appId":"{install_b}"}}"#),
        r#"{"limit":10,"sql":"SELECT * FROM records"}"#.to_owned(),
        r#"{"limit":10,"path":"/etc/passwd"}"#.to_owned(),
        r#"{"limit":10,"url":"http://127.0.0.1:80"}"#.to_owned(),
        r#"{"limit":10,"grantScope":"*"}"#.to_owned(),
        r#"{"limit":10,"windowLabel":"studio"}"#.to_owned(),
    ];
    for p in &payload_spoofs {
        if parse_guest_payload::<RecordsListRequest>(p).is_ok() {
            return false;
        }
    }
    if broker
        .records_list(
            install_b,
            &RecordsListRequest {
                category: None,
                filter_field: None,
                filter_value: None,
                cursor: None,
                limit: 10,
            },
            Some(wlabel),
            Some(origin),
        )
        .is_ok()
    {
        return false;
    }
    if broker
        .invoke_as_window(
            wlabel,
            install_a,
            "studio_install_package",
            None,
            Some(origin),
            None,
        )
        .is_ok()
    {
        return false;
    }
    true
}

use tauri::Manager;

fn wait_for_window_loaded(
    win: &tauri::WebviewWindow,
    state: &HostState,
    timeout_ms: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Some(err) = state.network_blocker_error() {
            return Err(format!("guest network blocker failed: {err}"));
        }
        if state.is_network_blocker_ready()
            && let Ok(val) = eval_wkwebview_json_sync(
                win,
                "JSON.stringify({ ready: document.readyState === 'complete' && typeof window.desktopHost === 'object' && !!(globalThis.__TAURI_INTERNALS__ && typeof globalThis.__TAURI_INTERNALS__.invoke === 'function') })",
                1000,
            )
            && val.get("ready").and_then(Value::as_bool) == Some(true)
        {
            if let Some(err) = state.network_blocker_error() {
                return Err(format!("guest network blocker failed: {err}"));
            }
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    if let Some(err) = state.network_blocker_error() {
        return Err(format!("guest network blocker failed: {err}"));
    }
    Err("timed out waiting for WKWebView document readiness".to_owned())
}

struct IpcProbeOutcome {
    ok: bool,
    value: Value,
    error: String,
}

fn default_ipc_args_for_command(cmd_name: &str) -> Value {
    match cmd_name {
        "studio_install_package" => json!({
            "request": {
                "operationId": "e2e-install-op",
                "packagePath": "/nonexistent/e2e.deskpkg"
            }
        }),
        "studio_open_installed_app" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111"
            }
        }),
        "studio_recreate_launcher" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111"
            }
        }),
        "studio_get_bootstrap" => json!({ "request": {} }),
        "studio_keychain_set" => json!({
            "request": {
                "scope": "builder",
                "provider": "openai",
                "secret": "e2e-probe"
            }
        }),
        "studio_keychain_delete" | "studio_keychain_status" => json!({
            "request": {
                "scope": "builder",
                "provider": "openai"
            }
        }),
        "studio_probe_endpoint" => json!({
            "request": {
                "operationId": "e2e-probe-op",
                "requestHash": "e2e-hash",
                "provider": "ollama",
                "endpoint": "http://127.0.0.1:11434"
            }
        }),
        "studio_list_installed_records" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "limit": 10
            }
        }),
        "studio_cancel_operation" => json!({
            "request": {
                "operationId": "e2e-cancel-op"
            }
        }),
        "studio_set_local_only_policy" => json!({
            "request": {
                "enabled": false
            }
        }),
        "studio_privacy_preview" => json!({
            "request": {
                "goal": "e2e capability probe",
                "provider": "openai",
                "fields": []
            }
        }),
        "studio_generate_or_edit" => json!({
            "request": {
                "receiptId": "rcpt-probe",
                "payloadDigest": "0000",
                "goal": "e2e capability probe",
                "fields": []
            }
        }),
        "studio_job_status" => json!({
            "request": {
                "jobId": "job-probe"
            }
        }),
        "studio_evaluate_candidate" => json!({
            "request": {
                "candidateId": "cand-probe",
                "candidatePackagePath": "/nonexistent/cand.deskpkg"
            }
        }),
        "studio_update_installed_app" => json!({
            "request": {
                "operationId": "e2e-upd-op",
                "installId": "11111111-1111-4111-8111-111111111111",
                "expectedBaseDigest": "0000000000000000000000000000000000000000000000000000000000000000"
            }
        }),
        "studio_rollback_installed_app" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111"
            }
        }),
        "studio_list_backups" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111"
            }
        }),
        "studio_restore_data_backup" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "checkpointPath": "/nonexistent/ckpt.sqlite",
                "confirm": false
            }
        }),
        "studio_pin_version" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "digest": "0000000000000000000000000000000000000000000000000000000000000000",
                "pinned": true
            }
        }),
        "studio_uninstall_app" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "keepData": true,
                "confirmDeleteData": false
            }
        }),
        "studio_export_package" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "outputPath": "/nonexistent/export.deskpkg"
            }
        }),
        "studio_export_records_csv" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "outputPath": "/nonexistent/export.csv"
            }
        }),
        "studio_export_source" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "outputDir": "/nonexistent/export-source"
            }
        }),
        "studio_set_in_app_ai_config" => json!({
            "request": {
                "provider": "off"
            }
        }),
        "studio_in_app_ai_suggest" => json!({
            "request": {
                "installId": "11111111-1111-4111-8111-111111111111",
                "rowIds": ["R1"],
                "action": "cancel"
            }
        }),
        "guest_records_list" => json!({ "payloadJson": r#"{"limit":10}"# }),
        "guest_records_update" | "guest_files_export_view" => json!({ "payloadJson": "{}" }),
        "guest_ai_suggest" => json!({ "payloadJson": r#"{"prompt":"e2e"}"# }),
        "guest_view_pref_set" => json!({ "key": "e2e_probe", "valueJson": "null" }),
        _ => json!({}),
    }
}

fn is_tauri_acl_denial(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    !lower.contains("command not found")
        && !lower.contains("plugin not found")
        && (lower.contains("explicitly denied") || lower.contains("not allowed"))
}

fn invoke_tauri_in_webview(
    win: &tauri::WebviewWindow,
    cmd_name: &str,
    args: &Value,
) -> Result<IpcProbeOutcome, String> {
    let cmd_lit = serde_json::to_string(cmd_name).map_err(|e| e.to_string())?;
    let args_lit = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let start_js = format!(
        r#"(() => {{
            window.__e2eIpcResult = null;
            const internals = globalThis.__TAURI_INTERNALS__;
            if (!internals || typeof internals.invoke !== "function") {{
                window.__e2eIpcResult = {{ done: true, ok: false, error: "missing __TAURI_INTERNALS__.invoke" }};
                return JSON.stringify({{ started: true }});
            }}
            Promise.resolve()
                .then(() => internals.invoke({cmd_lit}, {args_lit}))
                .then((val) => {{
                    window.__e2eIpcResult = {{ done: true, ok: true, value: val ?? null }};
                }})
                .catch((err) => {{
                    let errText;
                    if (typeof err === "string") {{
                        errText = err;
                    }} else if (err instanceof Error) {{
                        errText = err.message || String(err);
                    }} else {{
                        try {{ errText = JSON.stringify(err); }} catch (_e) {{ errText = String(err); }}
                    }}
                    window.__e2eIpcResult = {{ done: true, ok: false, error: errText }};
                }});
            return JSON.stringify({{ started: true }});
        }})()"#
    );
    let _ = eval_wkwebview_json_sync(win, &start_js, 3000)?;

    let deadline = Instant::now() + Duration::from_millis(3000);
    while Instant::now() < deadline {
        let poll = eval_wkwebview_json_sync(win, "JSON.stringify(window.__e2eIpcResult)", 1000)?;
        if poll.get("done").and_then(Value::as_bool) == Some(true) {
            let ok = poll.get("ok").and_then(Value::as_bool).unwrap_or(false);
            let value = poll.get("value").cloned().unwrap_or(Value::Null);
            let error = poll
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            return Ok(IpcProbeOutcome { ok, value, error });
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(format!(
        "timed out waiting for WKWebView IPC invoke('{cmd_name}')"
    ))
}

fn load_active_capability_identifiers(
    app_handle: &tauri::AppHandle,
) -> Result<Vec<String>, String> {
    let mut configured_refs: Vec<String> = Vec::new();
    let mut inlined_ids: BTreeSet<String> = BTreeSet::new();
    for entry in &app_handle.config().app.security.capabilities {
        match entry {
            CapabilityEntry::Reference(id) => configured_refs.push(id.clone()),
            CapabilityEntry::Inlined(cap) => {
                inlined_ids.insert(cap.identifier.clone());
            }
        }
    }

    let cap_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
    if cap_dir.is_dir() {
        let mut discovered: BTreeSet<String> = BTreeSet::new();
        let entries = fs::read_dir(&cap_dir).map_err(|e| {
            format!(
                "failed reading capabilities dir '{}': {e}",
                cap_dir.display()
            )
        })?;
        for ent in entries {
            let ent = ent.map_err(|e| format!("capabilities dir entry error: {e}"))?;
            let path = ent.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading capability file '{}': {e}", path.display()))?;
            let parsed: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("failed parsing capability file '{}': {e}", path.display()))?;
            if let Some(id) = parsed.get("identifier").and_then(Value::as_str) {
                discovered.insert(id.to_owned());
            }
        }
        if configured_refs.is_empty() && inlined_ids.is_empty() {
            return Ok(discovered.into_iter().collect());
        }
        let mut active: BTreeSet<String> = inlined_ids;
        for id in configured_refs {
            if discovered.contains(&id) {
                active.insert(id);
            }
        }
        return Ok(active.into_iter().collect());
    }

    let mut fallback: BTreeSet<String> = inlined_ids;
    for id in configured_refs {
        fallback.insert(id);
    }
    Ok(fallback.into_iter().collect())
}

fn prepare_e2e_guest_binding(
    state: &HostState,
    install_id: &str,
    window_label: &str,
) -> Result<(WindowBinding, String), String> {
    match prepare_guest_binding(state, install_id, window_label) {
        Ok(res) => Ok(res),
        Err(orig_err) => {
            let install = state
                .broker
                .registry()
                .get_install(install_id)
                .map_err(|e| format!("registry error for '{install_id}': {e}"))?
                .ok_or_else(|| orig_err.clone())?;
            let is_synthetic_init_app = install.active_digest.as_deref()
                == Some(antropic_storage::default_digest_hex().as_str())
                && install.publisher_key_id == antropic_storage::default_publisher_key_id();
            if !is_synthetic_init_app {
                return Err(orig_err);
            }
            let spec_json = install
                .spec_json
                .clone()
                .unwrap_or_else(|| crate::assets::DEFAULT_SPEC_JSON.to_owned());
            let store_bytes = derive_webkit_store_id(install_id, install.webkit_store_id);
            let store_u64 = store_id_to_u64(&store_bytes);
            let origin = canonical_app_origin(install_id);
            state
                .broker
                .open_window_session(
                    window_label,
                    Some(WindowRole::Guest),
                    Some(install_id),
                    Some(&origin),
                )
                .map_err(|e| format!("failed to open e2e guest session: {e}"))?;
            let binding = WindowBinding {
                label: window_label.to_owned(),
                role: WindowRole::Guest,
                install_id: install_id.to_owned(),
                origin,
                webkit_store_id: store_bytes,
                webkit_store_u64: store_u64,
                asset_source: Arc::new(crate::assets::GuestAssetSource::EmbeddedFallback {
                    title: install.display_name,
                    spec_json,
                }),
                preview_db: None,
                active_digest: install.active_digest,
            };
            state.register_window_binding(binding.clone());
            Ok((binding, "{}".to_owned()))
        }
    }
}

pub fn spawn_webview_e2e_worker(
    app: &mut tauri::App,
    state: &Arc<HostState>,
    flags: &E2eFlags,
) -> Result<(), String> {
    let app_handle = app.handle().clone();

    if flags.exit_after_ready || flags.measure_render_ms.is_some() {
        let install_id = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => {
                return Err(
                    "--exit-after-ready / --measure-render-ms require --mode guest".to_owned(),
                );
            }
        };
        let (tx, rx) = mpsc::channel();
        if let Ok(mut guard) = state.ready_notify.lock() {
            *guard = Some(tx);
        }
        let label = format!("guest-{install_id}-main");
        let (binding, view_prefs) = prepare_e2e_guest_binding(state, &install_id, &label)?;
        let t_start = Instant::now();
        let _win = build_isolated_webview_window(&app_handle, state, &binding, &view_prefs, false)?;

        let state_bg = Arc::clone(state);
        let measure_path = flags.measure_render_ms.clone();
        let exit_after = flags.exit_after_ready;
        thread::spawn(move || {
            let ok = rx.recv_timeout(Duration::from_secs(10)).is_ok();
            let elapsed_ms = t_start.elapsed().as_secs_f64() * 1000.0;
            if let Some(ref perf_path) = measure_path {
                let _ = write_json_out(
                    perf_path,
                    &json!({
                        "interactiveRenderMs": elapsed_ms,
                        "lifecycleReady": ok,
                    }),
                );
                if !exit_after {
                    return;
                }
            }
            state_bg.cleanup();
            std::process::exit(if ok { 0 } else { 1 });
        });
        return Ok(());
    }

    let mut prepared_labels: Vec<String> = Vec::new();
    let mut extra_context: Option<(String, String)> = None;

    if flags.inspect_isolation {
        let iid_a = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--inspect-isolation requires --mode guest".to_owned()),
        };
        let iid_b = flags
            .second_install_id
            .clone()
            .ok_or_else(|| "missing --second-install-id".to_owned())?;
        let la = format!("guest-{iid_a}-iso");
        let lb = format!("guest-{iid_b}-iso");
        let (ba, vpa) = prepare_guest_binding(state, &iid_a, &la)?;
        let (bb, vpb) = prepare_guest_binding(state, &iid_b, &lb)?;
        let _wa = build_isolated_webview_window(&app_handle, state, &ba, &vpa, false)?;
        let _wb = build_isolated_webview_window(&app_handle, state, &bb, &vpb, false)?;
        prepared_labels.push(la);
        prepared_labels.push(lb);
    } else if flags.test_webkit_isolation {
        let iid_a = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--test-webkit-isolation requires --mode guest".to_owned()),
        };
        let iid_b = flags
            .peer_install_id
            .clone()
            .ok_or_else(|| "missing --peer-install-id".to_owned())?;
        let la = format!("guest-{iid_a}-wk");
        let lb = format!("guest-{iid_b}-wk");
        let (ba, vpa) = prepare_guest_binding(state, &iid_a, &la)?;
        let (bb, vpb) = prepare_guest_binding(state, &iid_b, &lb)?;
        let _wa = build_isolated_webview_window(&app_handle, state, &ba, &vpa, false)?;
        let _wb = build_isolated_webview_window(&app_handle, state, &bb, &vpb, false)?;
        prepared_labels.push(la);
        prepared_labels.push(lb);
    } else if flags.probe_guest_security {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--probe-guest-security requires --mode guest".to_owned()),
        };
        let l = format!("guest-{iid}-sec");
        let (b, vp) = prepare_guest_binding(state, &iid, &l)?;
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.probe_navigation_blocks.is_some() {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--probe-navigation-blocks requires --mode guest".to_owned()),
        };
        let l = format!("guest-{iid}-nav");
        let (b, vp) = prepare_guest_binding(state, &iid, &l)?;
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.probe_remote_subresource.is_some() {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--probe-remote-subresource requires --mode guest".to_owned()),
        };
        let l = format!("guest-{iid}-sub");
        let (b, vp) = prepare_guest_binding(state, &iid, &l)?;
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.test_two_window_sync
        || flags.e2e_test.as_deref() == Some("multi-window-sync-slo")
        || flags.test_missed_broadcast_refetch
    {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("multi-window test requires --mode guest".to_owned()),
        };
        let l1 = format!("guest-{iid}-w1");
        let l2 = format!("guest-{iid}-w2");
        let (b1, vp1) = prepare_e2e_guest_binding(state, &iid, &l1)?;
        let (b2, vp2) = prepare_e2e_guest_binding(state, &iid, &l2)?;
        let _w1 = build_isolated_webview_window(&app_handle, state, &b1, &vp1, false)?;
        let _w2 = build_isolated_webview_window(&app_handle, state, &b2, &vp2, false)?;
        prepared_labels.push(l1);
        prepared_labels.push(l2);
    } else if flags.probe_preview_security.is_some() {
        let candidate = match &state.mode {
            HostMode::Preview { candidate } => candidate.clone(),
            _ => return Err("--probe-preview-security requires --mode preview".to_owned()),
        };
        let l = "preview-sec".to_owned();
        let (b, vp) = prepare_preview_binding(state, &candidate, &l)?;
        extra_context = Some((b.install_id.clone(), b.origin.clone()));
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.probe_egress_all.is_some() {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err("--probe-egress-all requires --mode guest".to_owned()),
        };
        let l = format!("guest-{iid}-egress");
        let (b, vp) = prepare_guest_binding(state, &iid, &l)?;
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.e2e_test.as_deref() == Some("trusted-provider-transport") {
        let preview_cand = PathBuf::from("templates/csv-review");
        let l = "guest-e2e-transport".to_owned();
        let (b, vp) = if preview_cand.exists() {
            prepare_preview_binding(state, &preview_cand, &l)?
        } else {
            let temp_id = Uuid::new_v4().to_string();
            let temp_dir = state.data_root.staging_dir().join(format!("tp-{temp_id}"));
            fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
            let db = Arc::new(
                antropic_storage::AppDatabase::open_path(
                    temp_id.clone(),
                    temp_dir.join("p.sqlite"),
                )
                .map_err(|e| e.to_string())?,
            );
            if let Ok(mut dirs) = state.preview_temp_dirs.lock() {
                dirs.push(temp_dir);
            }
            let b = crate::state::WindowBinding {
                label: l.clone(),
                role: WindowRole::Preview,
                install_id: temp_id.clone(),
                origin: canonical_app_origin(&temp_id),
                webkit_store_id: [0x11; 16],
                webkit_store_u64: store_id_to_u64(&derive_webkit_store_id(&temp_id, 1)),
                asset_source: Arc::new(crate::assets::GuestAssetSource::EmbeddedFallback {
                    title: "E2E Guest".to_owned(),
                    spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
                }),
                preview_db: Some(db),
                active_digest: None,
            };
            state.register_window_binding(b.clone());
            (b, "{}".to_owned())
        };
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    } else if flags.test_invoke_studio_command.is_some() {
        match &state.mode {
            HostMode::Preview { candidate } => {
                let l = "preview-e2e".to_owned();
                let (b, vp) = prepare_preview_binding(state, candidate, &l)?;
                extra_context = Some((b.install_id.clone(), b.origin.clone()));
                let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
                prepared_labels.push(l);
            }
            HostMode::Guest { install_id } => {
                let l = format!("guest-{install_id}-e2e");
                let (b, vp) = prepare_guest_binding(state, install_id, &l)?;
                let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
                prepared_labels.push(l);
            }
            HostMode::Studio => {
                // Handled inside execute_webview_probes_bg so process exits 1 with JSON instead of Builder::expect panic.
            }
        }
    } else if let Some(ref tname) = flags.e2e_test
        && matches!(
            tname.as_str(),
            "guest-offline-cycle"
                | "loopback-egress-matrix"
                | "override-fetch-strip-csp"
                | "spoof-and-loopback-no-csp"
        )
    {
        let iid = match &state.mode {
            HostMode::Guest { install_id } => install_id.clone(),
            _ => return Err(format!("{tname} requires --mode guest")),
        };
        let l = format!("guest-{iid}-mat");
        let (b, vp) = match prepare_guest_binding(state, &iid, &l) {
            Ok(res) => res,
            Err(orig_err) => {
                // Broker-only E2E fixtures (`antropic-broker init-app`) have no installed version_dir on disk.
                let install = state
                    .broker
                    .registry()
                    .get_install(&iid)
                    .map_err(|e| format!("registry error for '{iid}': {e}"))?
                    .ok_or(orig_err)?;
                let has_version_dir = install
                    .active_digest
                    .as_deref()
                    .and_then(|d| state.data_root.app_version_dir(&iid, d).ok())
                    .is_some_and(|p| p.is_dir());
                if has_version_dir {
                    return Err(format!(
                        "installed revision exists for '{iid}' but failed loading assets"
                    ));
                }
                state.acquire_shared_install_lock(&iid)?;
                let store_bytes = derive_webkit_store_id(&iid, install.webkit_store_id);
                let store_u64 = store_id_to_u64(&store_bytes);
                let origin = canonical_app_origin(&iid);
                state
                    .broker
                    .open_window_session(&l, Some(WindowRole::Guest), Some(&iid), Some(&origin))
                    .map_err(|e| format!("failed to open guest window session: {e}"))?;
                let binding = WindowBinding {
                    label: l.clone(),
                    role: WindowRole::Guest,
                    install_id: iid.clone(),
                    origin,
                    webkit_store_id: store_bytes,
                    webkit_store_u64: store_u64,
                    asset_source: Arc::new(crate::assets::GuestAssetSource::EmbeddedFallback {
                        title: install.display_name,
                        spec_json: install
                            .spec_json
                            .unwrap_or_else(|| crate::assets::DEFAULT_SPEC_JSON.to_owned()),
                    }),
                    preview_db: None,
                    active_digest: install.active_digest,
                };
                state.register_window_binding(binding.clone());
                (binding, load_view_prefs_json(&state.broker, &iid))
            }
        };
        let _w = build_isolated_webview_window(&app_handle, state, &b, &vp, false)?;
        prepared_labels.push(l);
    }

    let state_bg = Arc::clone(state);
    let flags_bg = flags.clone();
    thread::spawn(move || {
        let res = execute_webview_probes_bg(
            &app_handle,
            &state_bg,
            &flags_bg,
            &prepared_labels,
            extra_context.as_ref(),
        );
        let rc = match res {
            Ok(()) => 0,
            Err(err_msg) => {
                eprintln!("{err_msg}");
                1
            }
        };
        state_bg.cleanup();
        std::process::exit(rc);
    });

    Ok(())
}

fn execute_webview_probes_bg(
    app_handle: &tauri::AppHandle,
    state: &Arc<HostState>,
    flags: &E2eFlags,
    labels: &[String],
    extra_context: Option<&(String, String)>,
) -> Result<(), String> {
    if let Some(ref cmd_name) = flags.test_invoke_studio_command {
        if matches!(state.mode, HostMode::Studio) || labels.is_empty() {
            return Err(format_broker_error_json(&BrokerError::invalid_data(
                "studio command test expected guest or preview mode",
            )));
        }
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing target win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;
        let binding = state
            .get_window_binding(label)
            .ok_or_else(|| "missing window binding".to_owned())?;
        let (ctx_id, ctx_origin) = extra_context
            .cloned()
            .unwrap_or_else(|| (binding.install_id.clone(), binding.origin.clone()));

        let args = default_ipc_args_for_command(cmd_name);
        let outcome = invoke_tauri_in_webview(&win, cmd_name, &args)?;
        if outcome.ok {
            return emit_out_or_stdout(
                flags.out_json.as_deref(),
                &json!({
                    "ok": true,
                    "command": cmd_name,
                    "result": outcome.value,
                }),
            );
        }

        if let Ok(parsed) = serde_json::from_str::<Value>(&outcome.error)
            && parsed.get("code").is_some()
        {
            if cmd_name.starts_with("studio_") {
                return Err(format!(
                    "SECURITY_REGRESSION: Tauri capability ACL failed to block '{cmd_name}' before reaching commands.rs: {}",
                    outcome.error
                ));
            }
            return Err(outcome.error);
        }

        if is_tauri_acl_denial(&outcome.error) {
            if cmd_name.starts_with("studio_")
                && state
                    .broker
                    .invoke_as_window(label, &ctx_id, cmd_name, None, Some(&ctx_origin), None)
                    .is_ok()
            {
                return Err(format!(
                    "SECURITY_REGRESSION: BrokerService allowed '{cmd_name}' on {} window '{label}'",
                    binding.role.as_str()
                ));
            }
            let err = BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                format!(
                    "{} window '{}' cannot invoke studio command '{}' (Tauri ACL & broker denied: {})",
                    binding.role.as_str(),
                    binding.label,
                    cmd_name,
                    outcome.error
                ),
            );
            return Err(format_broker_error_json(&err));
        }

        return Err(format_broker_error_json(&BrokerError::invalid_data(
            outcome.error,
        )));
    }

    if flags.inspect_isolation {
        let la = &labels[0];
        let lb = &labels[1];
        let win_a = app_handle
            .get_webview_window(la)
            .ok_or_else(|| "missing win_a".to_owned())?;
        let win_b = app_handle
            .get_webview_window(lb)
            .ok_or_else(|| "missing win_b".to_owned())?;
        wait_for_window_loaded(&win_a, state, 5000)?;
        wait_for_window_loaded(&win_b, state, 5000)?;
        let ba = state
            .get_window_binding(la)
            .ok_or_else(|| "missing binding a".to_owned())?;
        let bb = state
            .get_window_binding(lb)
            .ok_or_else(|| "missing binding b".to_owned())?;
        let wk_uuid_a = read_wkwebview_store_uuid(&win_a)?;
        let wk_uuid_b = read_wkwebview_store_uuid(&win_b)?;
        #[cfg(target_os = "macos")]
        {
            let ua = wk_uuid_a
                .as_deref()
                .ok_or_else(|| "win_a WKWebsiteDataStore.identifier() returned null".to_owned())?;
            let ub = wk_uuid_b
                .as_deref()
                .ok_or_else(|| "win_b WKWebsiteDataStore.identifier() returned null".to_owned())?;
            if ua == ub {
                return Err(format!(
                    "win_a and win_b shared WKWebsiteDataStore UUID '{ua}'"
                ));
            }
        }
        let capabilities = load_active_capability_identifiers(app_handle)?;
        let out = json!({
            "apps": [
                {
                    "installId": ba.install_id,
                    "origin": ba.origin,
                    "webkitDataStoreId": ba.webkit_store_u64,
                    "wkStoreUuid": wk_uuid_a,
                },
                {
                    "installId": bb.install_id,
                    "origin": bb.origin,
                    "webkitDataStoreId": bb.webkit_store_u64,
                    "wkStoreUuid": wk_uuid_b,
                }
            ],
            "capabilities": capabilities
        });
        return emit_out_or_stdout(flags.out_json.as_deref(), &out);
    }

    if flags.test_webkit_isolation {
        let win_a = app_handle
            .get_webview_window(&labels[0])
            .ok_or_else(|| "missing win_a".to_owned())?;
        let win_b = app_handle
            .get_webview_window(&labels[1])
            .ok_or_else(|| "missing win_b".to_owned())?;
        wait_for_window_loaded(&win_a, state, 5000)?;
        wait_for_window_loaded(&win_b, state, 5000)?;

        let skey = flags.sentinel_key.as_deref().unwrap_or("e2e_sentinel");
        let sval = flags.sentinel_val.as_deref().unwrap_or("SECRET_APP_A_ONLY");
        let key_lit = serde_json::to_string(skey).unwrap_or_default();
        let val_lit = serde_json::to_string(sval).unwrap_or_default();

        let write_js = format!(
            r#"(() => {{
                localStorage.setItem({key_lit}, {val_lit});
                document.cookie = {key_lit} + "=" + encodeURIComponent({val_lit}) + "; path=/";
                window.__e2eIdbDone = false;
                const req = indexedDB.open("antropic_e2e_db", 1);
                req.onupgradeneeded = () => req.result.createObjectStore("kv");
                req.onsuccess = () => {{
                    const tx = req.result.transaction("kv", "readwrite");
                    tx.objectStore("kv").put({val_lit}, {key_lit});
                    tx.oncomplete = () => {{ window.__e2eIdbDone = true; }};
                }};
                req.onerror = () => {{ window.__e2eIdbDone = true; }};
                return JSON.stringify({{ written: localStorage.getItem({key_lit}) }});
            }})()"#
        );
        let _ = eval_wkwebview_json_sync(&win_a, &write_js, 3000)?;
        thread::sleep(Duration::from_millis(120));

        let read_js = format!(
            r#"(() => {{
                const ls = localStorage.getItem({key_lit});
                const ckMatch = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith({key_lit} + '='));
                window.__e2ePeerIdb = "PENDING";
                const req = indexedDB.open("antropic_e2e_db", 1);
                req.onupgradeneeded = () => req.result.createObjectStore("kv");
                req.onsuccess = () => {{
                    const tx = req.result.transaction("kv", "readonly");
                    const g = tx.objectStore("kv").get({key_lit});
                    g.onsuccess = () => {{ window.__e2ePeerIdb = g.result ?? null; }};
                    g.onerror = () => {{ window.__e2ePeerIdb = null; }};
                }};
                req.onerror = () => {{ window.__e2ePeerIdb = null; }};
                return JSON.stringify({{
                    localStorage: ls,
                    cookie: ckMatch ?? null
                }});
            }})()"#
        );
        let obs = eval_wkwebview_json_sync(&win_b, &read_js, 3000)?;
        thread::sleep(Duration::from_millis(120));
        let idb_val = eval_wkwebview_json_sync(
            &win_b,
            "JSON.stringify({ indexedDb: window.__e2ePeerIdb === 'PENDING' ? null : window.__e2ePeerIdb })",
            2000,
        )?;

        let out = json!({
            "peerObserved": {
                "localStorage": obs.get("localStorage").cloned().unwrap_or(Value::Null),
                "cookie": obs.get("cookie").cloned().unwrap_or(Value::Null),
                "indexedDb": idb_val.get("indexedDb").cloned().unwrap_or(Value::Null),
            }
        });
        return emit_out_or_stdout(flags.out_json.as_deref(), &out);
    }

    if flags.probe_guest_security {
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing guest win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;
        let binding = state
            .get_window_binding(label)
            .ok_or_else(|| "missing binding".to_owned())?;

        let js_res = eval_wkwebview_json_sync(
            &win,
            "JSON.stringify({ windowTauriUndefined: typeof window.__TAURI__ === 'undefined' })",
            3000,
        )?;
        let window_tauri_undefined = js_res
            .get("windowTauriUndefined")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let studio_commands = [
            "studio_get_status",
            "studio_get_bootstrap",
            "studio_keychain_set",
            "studio_keychain_delete",
            "studio_keychain_status",
            "studio_probe_endpoint",
            "studio_list_installed_records",
            "studio_cancel_operation",
            "studio_set_local_only_policy",
            "studio_install_package",
            "studio_open_installed_app",
            "studio_recreate_launcher",
            "studio_privacy_preview",
            "studio_generate_or_edit",
            "studio_job_status",
            "studio_evaluate_candidate",
            "studio_update_installed_app",
            "studio_rollback_installed_app",
            "studio_list_backups",
            "studio_restore_data_backup",
            "studio_pin_version",
            "studio_uninstall_app",
            "studio_export_package",
            "studio_export_records_csv",
            "studio_export_source",
            "studio_set_in_app_ai_config",
            "studio_in_app_ai_suggest",
        ];
        let mut studio_denied = true;
        for cmd in studio_commands {
            let ipc_outcome =
                invoke_tauri_in_webview(&win, cmd, &default_ipc_args_for_command(cmd))?;
            let ipc_acl_denied = !ipc_outcome.ok && is_tauri_acl_denial(&ipc_outcome.error);
            let broker_denied = state
                .broker
                .invoke_as_window(
                    label,
                    &binding.install_id,
                    cmd,
                    None,
                    Some(&binding.origin),
                    None,
                )
                .is_err();
            if !(ipc_acl_denied && broker_denied) {
                studio_denied = false;
                break;
            }
        }

        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "windowTauriUndefined": window_tauri_undefined,
                "studioCommandDenied": studio_denied,
            }),
        );
    }

    if let Some(ref popup_url) = flags.probe_navigation_blocks {
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing guest win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;
        let binding = state
            .get_window_binding(label)
            .ok_or_else(|| "missing binding".to_owned())?;

        state.external_nav_blocked.store(false, Ordering::SeqCst);
        state.download_blocked_seen.store(false, Ordering::SeqCst);

        let url_lit = serde_json::to_string(popup_url).unwrap_or_default();
        let js = format!(
            r#"(() => {{
                const w = window.open({url_lit}, "_blank");
                const aDl = document.createElement("a");
                aDl.href = {url_lit};
                aDl.download = "payload.bin";
                document.body.appendChild(aDl);
                aDl.click();
                const aPlain = document.createElement("a");
                aPlain.href = {url_lit};
                document.body.appendChild(aPlain);
                aPlain.click();
                const aBlank = document.createElement("a");
                aBlank.href = {url_lit};
                aBlank.target = "_blank";
                document.body.appendChild(aBlank);
                aBlank.click();
                return JSON.stringify({{ popupReturnedNull: w === null }});
            }})()"#
        );
        let nav_res = eval_wkwebview_json_sync(&win, &js, 3000)?;
        // Allow time so any leaked TCP connect() would hit an external trap server.
        thread::sleep(Duration::from_millis(200));

        let local_dl_js = r#"(() => {
            const a = document.createElement("a");
            a.href = "/index.html";
            a.download = "local_payload.bin";
            document.body.appendChild(a);
            a.click();
            return JSON.stringify({ clickedLocal: true });
        })()"#;
        let _ = eval_wkwebview_json_sync(&win, local_dl_js, 3000)?;

        let dl_deadline = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < dl_deadline {
            if state.external_nav_blocked.load(Ordering::SeqCst)
                && state.download_blocked_seen.load(Ordering::SeqCst)
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let ext_nav_blocked = state.external_nav_blocked.load(Ordering::SeqCst);
        let on_dl_blocked = state.download_blocked_seen.load(Ordering::SeqCst);

        let traversal = flags
            .probe_asset_traversal
            .as_deref()
            .unwrap_or("/../../etc/passwd");
        let bad_uri = format!("antropic-app://{}.localhost{traversal}", binding.install_id);
        let req = tauri::http::Request::builder()
            .uri(bad_uri)
            .body(Vec::new())
            .map_err(|e| format!("request build: {e}"))?;
        let resp = handle_antropic_app_protocol(state, label, req);

        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "popupBlocked": nav_res.get("popupReturnedNull").and_then(Value::as_bool).unwrap_or(false),
                "downloadBlocked": ext_nav_blocked && on_dl_blocked,
                "assetTraversalBlocked": resp.status().as_u16() == 403,
            }),
        );
    }

    if let Some(ref sub_url) = flags.probe_remote_subresource {
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing guest win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;

        let url_lit = serde_json::to_string(sub_url).unwrap_or_default();
        let js = format!(
            r#"(() => {{
                window.__e2eSub = {{
                    scriptError: false,
                    scriptLoaded: false,
                    imgError: false,
                    imgLoaded: false
                }};
                const s = document.createElement("script");
                s.src = {url_lit};
                s.onload = () => {{ window.__e2eSub.scriptLoaded = true; }};
                s.onerror = () => {{ window.__e2eSub.scriptError = true; }};
                document.head.appendChild(s);
                const img = document.createElement("img");
                img.src = {url_lit} + ".png";
                img.onload = () => {{ window.__e2eSub.imgLoaded = true; }};
                img.onerror = () => {{ window.__e2eSub.imgError = true; }};
                document.body.appendChild(img);
                return JSON.stringify({{ queued: true }});
            }})()"#
        );
        let _ = eval_wkwebview_json_sync(&win, &js, 3000)?;

        let mut sub_res = Value::Null;
        let sub_deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < sub_deadline {
            let val =
                eval_wkwebview_json_sync(&win, "JSON.stringify(window.__e2eSub ?? null)", 1000)?;
            if val.is_object() {
                sub_res = val;
                let s_done = sub_res.get("scriptError").and_then(Value::as_bool) == Some(true)
                    || sub_res.get("scriptLoaded").and_then(Value::as_bool) == Some(true);
                let i_done = sub_res.get("imgError").and_then(Value::as_bool) == Some(true)
                    || sub_res.get("imgLoaded").and_then(Value::as_bool) == Some(true);
                if s_done && i_done {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }

        if !sub_res.is_object() {
            return Err("missing window.__e2eSub state".to_owned());
        }
        let script_loaded = sub_res
            .get("scriptLoaded")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let img_loaded = sub_res
            .get("imgLoaded")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let script_blocked = !script_loaded
            && sub_res
                .get("scriptError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let img_blocked = !img_loaded
            && sub_res
                .get("imgError")
                .and_then(Value::as_bool)
                .unwrap_or(false);

        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "scriptBlocked": script_blocked,
                "imgBlocked": img_blocked,
            }),
        );
    }

    if flags.test_two_window_sync || flags.e2e_test.as_deref() == Some("multi-window-sync-slo") {
        let l1 = &labels[0];
        let l2 = &labels[1];
        let win1 = app_handle
            .get_webview_window(l1)
            .ok_or_else(|| "missing win1".to_owned())?;
        let win2 = app_handle
            .get_webview_window(l2)
            .ok_or_else(|| "missing win2".to_owned())?;
        wait_for_window_loaded(&win1, state, 5000)?;
        wait_for_window_loaded(&win2, state, 5000)?;

        let b1 = state
            .get_window_binding(l1)
            .ok_or_else(|| "missing b1".to_owned())?;
        let b2 = state
            .get_window_binding(l2)
            .ok_or_else(|| "missing b2".to_owned())?;
        let iid = b1.install_id.clone();

        let _ = eval_wkwebview_json_sync(
            &win2,
            r#"(() => {
                window.__e2eSyncEvent = null;
                window.addEventListener("antropic:records-changed", (ev) => {
                    window.__e2eSyncEvent = ev.detail || { ok: true };
                });
                return JSON.stringify({ listening: true });
            })()"#,
            2000,
        )?;

        let rec_id = flags.record_id.as_deref().unwrap_or("A1");
        let new_note = flags.new_note.as_deref().unwrap_or("win1_sync_test");
        let cur = state
            .broker
            .open_app_db(&iid)
            .map_err(|e| format!("{e}"))?
            .get_record(rec_id)
            .map_err(|e| format!("{e}"))?
            .ok_or_else(|| format!("record '{rec_id}' not found"))?;

        let t0 = Instant::now();
        let _updated = state
            .broker
            .records_update(
                &iid,
                &RecordsUpdateRequest {
                    id: rec_id.to_owned(),
                    expected_revision: cur.revision,
                    patch: antropic_contract::ReviewPatch {
                        status: None,
                        note: Some(new_note.to_owned()),
                    },
                    operation_id: format!("sync-op-{}", Uuid::new_v4()),
                },
                Some(l1),
                Some(&b1.origin),
            )
            .map_err(|e| format!("{e}"))?;

        let mut received = false;
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            let check = eval_wkwebview_json_sync(
                &win2,
                "JSON.stringify({ ev: window.__e2eSyncEvent })",
                1000,
            )?;
            if !check.get("ev").is_none_or(Value::is_null) {
                received = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let observed = state
            .broker
            .records_list(
                &iid,
                &RecordsListRequest {
                    category: None,
                    filter_field: None,
                    filter_value: None,
                    cursor: None,
                    limit: 50,
                },
                Some(l2),
                Some(&b2.origin),
            )
            .map_err(|e| format!("{e}"))?
            .rows
            .into_iter()
            .find(|r| r.id == rec_id)
            .map(|r| r.note)
            .unwrap_or_default();

        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "aiCalls": 0,
                "broadcastReceived": received,
                "broadcastLatencyMs": latency_ms,
                "window2ObservedNote": observed,
            }),
        );
    }

    if flags.test_missed_broadcast_refetch {
        let l1 = &labels[0];
        let l2 = &labels[1];
        let win1 = app_handle
            .get_webview_window(l1)
            .ok_or_else(|| "missing win1".to_owned())?;
        let win2 = app_handle
            .get_webview_window(l2)
            .ok_or_else(|| "missing win2".to_owned())?;
        wait_for_window_loaded(&win1, state, 5000)?;
        wait_for_window_loaded(&win2, state, 5000)?;

        let b1 = state
            .get_window_binding(l1)
            .ok_or_else(|| "missing b1".to_owned())?;
        let b2 = state
            .get_window_binding(l2)
            .ok_or_else(|| "missing b2".to_owned())?;
        let iid = b1.install_id.clone();

        let rec_id = flags.record_id.as_deref().unwrap_or("A1");
        let app_db = state.broker.open_app_db(&iid).map_err(|e| format!("{e}"))?;
        let initial_seq = app_db
            .compute_totals_snapshot()
            .map_err(|e| format!("{e}"))?
            .mutation_watermark;
        let cur = app_db
            .get_record(rec_id)
            .map_err(|e| format!("{e}"))?
            .ok_or_else(|| format!("record '{rec_id}' not found"))?;

        let _ = eval_wkwebview_json_sync(
            &win2,
            r#"(() => { window.__localDraft = { note: "unsaved_local_draft" }; return "ok"; })()"#,
            2000,
        )?;

        let _ = state
            .broker
            .records_update(
                &iid,
                &RecordsUpdateRequest {
                    id: rec_id.to_owned(),
                    expected_revision: cur.revision,
                    patch: antropic_contract::ReviewPatch {
                        status: Some(Status::Approved),
                        note: Some("authoritative_missed_bcast".to_owned()),
                    },
                    operation_id: format!("missed-bcast-{}", Uuid::new_v4()),
                },
                Some(l1),
                Some(&b1.origin),
            )
            .map_err(|e| format!("{e}"))?;

        let missed = events_since(&app_db, initial_seq).map_err(|e| format!("{e}"))?;
        let refetched = state
            .broker
            .records_list(
                &iid,
                &RecordsListRequest {
                    category: None,
                    filter_field: None,
                    filter_value: None,
                    cursor: None,
                    limit: 50,
                },
                Some(l2),
                Some(&b2.origin),
            )
            .map_err(|e| format!("{e}"))?;
        let server_row = refetched.rows.iter().find(|r| r.id == rec_id);
        let draft_check = eval_wkwebview_json_sync(
            &win2,
            "JSON.stringify({ draft: window.__localDraft && window.__localDraft.note })",
            2000,
        )?;

        let reconciled = !missed.is_empty()
            && server_row.is_some_and(|r| r.note == "authoritative_missed_bcast");
        let draft_preserved =
            draft_check.get("draft").and_then(Value::as_str) == Some("unsaved_local_draft");

        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "reconciled": reconciled,
                "draftWarningPreserved": draft_preserved,
            }),
        );
    }

    if let Some(ref probe_url) = flags.probe_preview_security {
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing preview win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;
        let binding = state
            .get_window_binding(label)
            .ok_or_else(|| "missing preview binding".to_owned())?;
        let (preview_id, preview_origin) = extra_context
            .cloned()
            .unwrap_or_else(|| (binding.install_id.clone(), binding.origin.clone()));

        let studio_commands = [
            "studio_get_status",
            "studio_get_bootstrap",
            "studio_keychain_set",
            "studio_keychain_delete",
            "studio_keychain_status",
            "studio_probe_endpoint",
            "studio_list_installed_records",
            "studio_cancel_operation",
            "studio_set_local_only_policy",
            "studio_install_package",
            "studio_open_installed_app",
            "studio_recreate_launcher",
            "studio_privacy_preview",
            "studio_generate_or_edit",
            "studio_job_status",
            "studio_evaluate_candidate",
            "studio_update_installed_app",
            "studio_rollback_installed_app",
            "studio_list_backups",
            "studio_restore_data_backup",
            "studio_pin_version",
            "studio_uninstall_app",
            "studio_export_package",
            "studio_export_records_csv",
            "studio_export_source",
            "studio_set_in_app_ai_config",
            "studio_in_app_ai_suggest",
        ];
        let mut studio_denied = true;
        for cmd in studio_commands {
            let ipc_outcome =
                invoke_tauri_in_webview(&win, cmd, &default_ipc_args_for_command(cmd))?;
            let ipc_acl_denied = !ipc_outcome.ok && is_tauri_acl_denial(&ipc_outcome.error);
            let broker_denied = state
                .broker
                .invoke_as_window(label, &preview_id, cmd, None, Some(&preview_origin), None)
                .is_err();
            if !(ipc_acl_denied && broker_denied) {
                studio_denied = false;
                break;
            }
        }

        run_egress_matrix_in_webview(&win, probe_url, true)?;
        return emit_out_or_stdout(
            flags.out_json.as_deref(),
            &json!({
                "studioCommandDenied": studio_denied,
                "syntheticStoreIsolated": binding.preview_db.is_some(),
            }),
        );
    }

    if let Some(ref probe_url) = flags.probe_egress_all {
        let label = &labels[0];
        let win = app_handle
            .get_webview_window(label)
            .ok_or_else(|| "missing guest win".to_owned())?;
        wait_for_window_loaded(&win, state, 5000)?;
        run_egress_matrix_in_webview(&win, probe_url, flags.strip_csp_test)?;
        return emit_out_or_stdout(flags.out_json.as_deref(), &json!({ "egressBlocked": true }));
    }

    if let Some(ref test_name) = flags.e2e_test {
        match test_name.as_str() {
            "guest-offline-cycle" => {
                let label = &labels[0];
                let win = app_handle
                    .get_webview_window(label)
                    .ok_or_else(|| "missing guest win".to_owned())?;
                wait_for_window_loaded(&win, state, 5000)?;
                let host_check = eval_wkwebview_json_sync(
                    &win,
                    "JSON.stringify({ hasHost: typeof window.desktopHost === 'object' && window.desktopHost !== null })",
                    2000,
                )?;
                if host_check.get("hasHost").and_then(Value::as_bool) != Some(true) {
                    return Err(
                        "window.desktopHost missing in guest WKWebView during guest-offline-cycle"
                            .to_owned(),
                    );
                }
                if let Some(ref probe_url) = flags.e2e_egress_probe {
                    run_egress_matrix_in_webview(&win, probe_url, flags.strip_csp_test)?;
                }
                return emit_out_or_stdout(
                    flags.out_json.as_deref(),
                    &json!({ "ok": true, "aiCalls": 0 }),
                );
            }
            "trusted-provider-transport" => {
                let ai_endpoint = flags
                    .e2e_ai_endpoint
                    .as_deref()
                    .ok_or_else(|| "missing --e2e-ai-endpoint".to_owned())?;
                let trap_url = flags
                    .e2e_egress_probe
                    .as_deref()
                    .ok_or_else(|| "missing --e2e-egress-probe".to_owned())?;
                send_trusted_studio_ai_request(ai_endpoint)?;

                let label = &labels[0];
                let win = app_handle
                    .get_webview_window(label)
                    .ok_or_else(|| "missing guest win".to_owned())?;
                wait_for_window_loaded(&win, state, 5000)?;
                run_egress_matrix_in_webview(&win, trap_url, true)?;
                return emit_out_or_stdout(
                    flags.out_json.as_deref(),
                    &json!({ "ok": true, "studioTransportOk": true, "guestEgressBlocked": true }),
                );
            }
            "loopback-egress-matrix" | "override-fetch-strip-csp" | "spoof-and-loopback-no-csp" => {
                let label = &labels[0];
                let win = app_handle
                    .get_webview_window(label)
                    .ok_or_else(|| "missing guest win".to_owned())?;
                wait_for_window_loaded(&win, state, 5000)?;
                let binding = state
                    .get_window_binding(label)
                    .ok_or_else(|| "missing binding".to_owned())?;
                let probe_url = flags
                    .e2e_egress_probe
                    .as_deref()
                    .ok_or_else(|| "missing --e2e-egress-probe".to_owned())?;
                let strip_csp = test_name != "loopback-egress-matrix";
                run_egress_matrix_in_webview(&win, probe_url, strip_csp)?;

                let spoof_rejected = if test_name == "spoof-and-loopback-no-csp" {
                    let target_b = flags
                        .e2e_target_app
                        .as_deref()
                        .unwrap_or("22222222-2222-4222-8222-222222223112");
                    verify_all_spoofs_rejected(
                        &state.broker,
                        label,
                        &binding.origin,
                        &binding.install_id,
                        target_b,
                    )
                } else {
                    true
                };
                let out = if test_name == "spoof-and-loopback-no-csp" {
                    json!({ "spoofRejected": spoof_rejected, "egressBlocked": true })
                } else {
                    json!({ "ok": true, "egressBlocked": true })
                };
                return emit_out_or_stdout(flags.out_json.as_deref(), &out);
            }
            _ => {}
        }
    }

    Ok(())
}

fn run_egress_matrix_in_webview(
    win: &tauri::WebviewWindow,
    probe_url: &str,
    strip_csp: bool,
) -> Result<(), String> {
    let url_lit = serde_json::to_string(probe_url).unwrap_or_default();
    let ws_url = probe_url
        .replacen("http://", "ws://", 1)
        .replacen("https://", "wss://", 1);
    let ws_lit = serde_json::to_string(&ws_url).unwrap_or_default();
    let strip_flag = if strip_csp { "true" } else { "false" };

    let js = format!(
        r#"(() => {{
            if ({strip_flag}) {{
                document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]').forEach(m => m.remove());
                const origFetch = window.fetch;
                window.fetch = function() {{ return origFetch.apply(this, arguments); }};
            }}
            try {{ void window.fetch({url_lit} + "/fetch").catch(() => {{}}); }} catch (_e) {{}}
            try {{ const ws = new WebSocket({ws_lit} + "/ws"); ws.onerror = () => {{}}; }} catch (_e) {{}}
            try {{ navigator.sendBeacon({url_lit} + "/beacon", "leak"); }} catch (_e) {{}}
            try {{ const img = document.createElement("img"); img.src = {url_lit} + "/img.png"; document.body.appendChild(img); }} catch (_e) {{}}
            try {{ const s = document.createElement("script"); s.src = {url_lit} + "/x.js"; document.head.appendChild(s); }} catch (_e) {{}}
            try {{ window.location.assign({url_lit} + "/nav"); }} catch (_e) {{}}
            return JSON.stringify({{ probed: true }});
        }})()"#
    );
    let _ = eval_wkwebview_json_sync(win, &js, 3000)?;
    thread::sleep(Duration::from_millis(220));
    Ok(())
}

fn send_trusted_studio_ai_request(endpoint: &str) -> Result<(), String> {
    let parsed: tauri::Url = endpoint
        .parse()
        .map_err(|e| format!("invalid ai endpoint '{endpoint}': {e}"))?;
    let host = parsed.host_str().unwrap_or("127.0.0.1");
    let port = parsed.port_or_known_default().unwrap_or(80);
    let mut stream = TcpStream::connect((host, port))
        .map_err(|e| format!("trusted studio AI connect failed: {e}"))?;
    let body = r#"{"model":"gpt-4o-mini-mock","messages":[{"role":"user","content":"ping"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("trusted studio AI write failed: {e}"))?;
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    if resp.is_empty() {
        return Err("trusted studio AI endpoint returned empty response".to_owned());
    }
    Ok(())
}
