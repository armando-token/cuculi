use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use antropic_broker::{
    BrokerError, BrokerService, WindowRole, canonical_app_origin, is_allowed_studio_origin,
};
use antropic_installer::InstallerService;
use antropic_storage::{AppDatabase, DataRoot, InstallLockGuard, LockMode, try_acquire_lock};
use tauri::webview::NewWindowResponse;
use tauri::{Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use uuid::Uuid;

use crate::assets::{
    GUEST_CSP, GuestAssetSource, load_installed_assets, load_preview_candidate, resolve_guest_asset,
};
use crate::bridge::build_guest_init_script;
use crate::isolation::{
    HostMode, derive_webkit_store_id, is_allowed_navigation, random_nonzero_store_id,
    store_id_to_u64,
};
use crate::webkit_mac;

#[derive(Clone)]
pub struct WindowBinding {
    pub label: String,
    pub role: WindowRole,
    pub install_id: String,
    pub origin: String,
    pub webkit_store_id: [u8; 16],
    pub webkit_store_u64: u64,
    pub asset_source: Arc<GuestAssetSource>,
    pub preview_db: Option<Arc<AppDatabase>>,
    pub active_digest: Option<String>,
}

pub struct HostState {
    pub broker: Arc<BrokerService>,
    pub installer: Arc<InstallerService>,
    pub data_root: DataRoot,
    pub mode: HostMode,
    pub offline: bool,
    pub windows: Mutex<HashMap<String, WindowBinding>>,
    pub session_leases: Mutex<HashMap<String, String>>,
    pub locks: Mutex<Vec<InstallLockGuard>>,
    pub ready_notify: Mutex<Option<mpsc::Sender<()>>>,
    pub lifecycle_ready_seen: AtomicBool,
    pub download_blocked_seen: Arc<AtomicBool>,
    pub external_nav_blocked: Arc<AtomicBool>,
    pub network_blocker_ready: Arc<AtomicBool>,
    pub network_blocker_pending: Arc<AtomicUsize>,
    pub network_blocker_error: Arc<Mutex<Option<String>>>,
    pub preview_temp_dirs: Mutex<Vec<PathBuf>>,
    pub studio_ops_cancel: Mutex<HashMap<(String, String), Arc<AtomicBool>>>,
}

impl HostState {
    pub fn open(
        data_root_override: Option<&Path>,
        mode: HostMode,
        offline: bool,
    ) -> Result<Arc<Self>, String> {
        let broker = BrokerService::open(data_root_override)
            .map_err(|e| format!("failed to open BrokerService: {e}"))?;
        let data_root = broker.data_root().clone();
        let installer = InstallerService::from_data_root(data_root.clone())
            .map_err(|e| format!("failed to open InstallerService: {e}"))?;
        Ok(Arc::new(Self {
            broker: Arc::new(broker),
            installer: Arc::new(installer),
            data_root,
            mode,
            offline,
            windows: Mutex::new(HashMap::new()),
            session_leases: Mutex::new(HashMap::new()),
            locks: Mutex::new(Vec::new()),
            ready_notify: Mutex::new(None),
            lifecycle_ready_seen: AtomicBool::new(false),
            download_blocked_seen: Arc::new(AtomicBool::new(false)),
            external_nav_blocked: Arc::new(AtomicBool::new(false)),
            network_blocker_ready: Arc::new(AtomicBool::new(true)),
            network_blocker_pending: Arc::new(AtomicUsize::new(0)),
            network_blocker_error: Arc::new(Mutex::new(None)),
            preview_temp_dirs: Mutex::new(Vec::new()),
            studio_ops_cancel: Mutex::new(HashMap::new()),
        }))
    }

    pub fn register_studio_cancel_flag(
        &self,
        caller_label: &str,
        operation_id: &str,
    ) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut map) = self.studio_ops_cancel.lock() {
            map.insert(
                (caller_label.to_owned(), operation_id.to_owned()),
                Arc::clone(&flag),
            );
        }
        flag
    }

    pub fn cancel_studio_op(&self, caller_label: &str, operation_id: &str) -> bool {
        if let Ok(map) = self.studio_ops_cancel.lock()
            && let Some(flag) = map.get(&(caller_label.to_owned(), operation_id.to_owned()))
        {
            flag.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    pub fn remove_studio_cancel_flag(&self, caller_label: &str, operation_id: &str) {
        if let Ok(mut map) = self.studio_ops_cancel.lock() {
            map.remove(&(caller_label.to_owned(), operation_id.to_owned()));
        }
    }

    pub fn network_blocker_error(&self) -> Option<String> {
        self.network_blocker_error
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn is_network_blocker_ready(&self) -> bool {
        self.network_blocker_ready.load(Ordering::SeqCst)
            && self.network_blocker_pending.load(Ordering::SeqCst) == 0
    }

    pub fn register_window_binding(&self, binding: WindowBinding) {
        if let Ok(mut map) = self.windows.lock() {
            map.insert(binding.label.clone(), binding);
        }
    }

    pub fn get_window_binding(&self, label: &str) -> Option<WindowBinding> {
        self.windows
            .lock()
            .ok()
            .and_then(|map| map.get(label).cloned())
    }

    pub fn close_window_binding(&self, label: &str) {
        if let Ok(mut map) = self.windows.lock() {
            map.remove(label);
        }
        if let Ok(mut leases) = self.session_leases.lock()
            && let Some(lease_id) = leases.remove(label)
        {
            let _ = self.installer.registry().release_session_lease(&lease_id);
        }
        let _ = self.broker.close_window_session(label);
    }

    pub fn mark_ready(&self) {
        self.lifecycle_ready_seen.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.ready_notify.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }

    pub fn acquire_shared_install_lock(&self, install_id: &str) -> Result<(), String> {
        let guard = try_acquire_lock(&self.data_root, install_id, LockMode::SharedSession)
            .map_err(|e| {
                format!("failed to acquire shared session lock for '{install_id}': {e}")
            })?;
        if let Ok(mut locks) = self.locks.lock() {
            locks.push(guard);
        }
        Ok(())
    }

    pub fn cleanup(&self) {
        if let Ok(mut leases) = self.session_leases.lock() {
            for (_, lease_id) in leases.drain() {
                let _ = self.installer.registry().release_session_lease(&lease_id);
            }
        }
        let _ = self
            .installer
            .registry()
            .release_session_leases_for_pid(std::process::id());
        if let Ok(mut map) = self.windows.lock() {
            let labels: Vec<String> = map.keys().cloned().collect();
            map.clear();
            for lbl in labels {
                let _ = self.broker.close_window_session(&lbl);
            }
        }
        if let Ok(mut locks) = self.locks.lock() {
            locks.clear();
        }
        if let Ok(mut dirs) = self.preview_temp_dirs.lock() {
            for dir in dirs.drain(..) {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

impl Drop for HostState {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub fn handle_antropic_app_protocol(
    state: &HostState,
    window_label: &str,
    request: tauri::http::Request<Vec<u8>>,
) -> tauri::http::Response<Vec<u8>> {
    let uri = request.uri();
    let req_host = uri.host().unwrap_or("");
    let binding = match state.get_window_binding(window_label) {
        Some(b) => b,
        None => {
            return error_http_response(403, "window binding not found");
        }
    };

    let expected_host = format!("{}.localhost", binding.install_id);
    if req_host != expected_host {
        return error_http_response(403, "cross-origin asset request denied");
    }

    match resolve_guest_asset(&binding.asset_source, uri.path()) {
        Ok((bytes, mime)) => tauri::http::Response::builder()
            .status(200)
            .header("Content-Type", mime)
            .header("Content-Security-Policy", GUEST_CSP)
            .header("Cache-Control", "no-store")
            .body(bytes)
            .unwrap_or_else(|_| error_http_response(500, "response build error")),
        Err(err) => {
            let status = match err {
                crate::assets::AssetError::Forbidden(_) => 403,
                crate::assets::AssetError::NotFound(_) => 404,
                crate::assets::AssetError::Invalid(_) => 403,
            };
            error_http_response(status, &err.to_string())
        }
    }
}

fn error_http_response(status: u16, msg: &str) -> tauri::http::Response<Vec<u8>> {
    tauri::http::Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Content-Security-Policy", GUEST_CSP)
        .body(msg.as_bytes().to_vec())
        .unwrap_or_else(|_| tauri::http::Response::new(Vec::new()))
}

pub fn create_studio_window<R: tauri::Runtime, M: Manager<R>>(
    manager: &M,
    state: &HostState,
    label: &str,
    visible: bool,
) -> Result<WebviewWindow<R>, String> {
    let default_origin = if cfg!(target_os = "macos") {
        "tauri://localhost"
    } else {
        antropic_broker::auth::canonical_studio_origin()
    };
    let _session = state
        .broker
        .open_window_session(label, Some(WindowRole::Studio), None, Some(default_origin))
        .map_err(|e| format!("failed to open studio window session: {e}"))?;

    let mut binding = WindowBinding {
        label: label.to_owned(),
        role: WindowRole::Studio,
        install_id: String::new(),
        origin: default_origin.to_owned(),
        webkit_store_id: [0x01; 16],
        webkit_store_u64: 1,
        asset_source: Arc::new(GuestAssetSource::EmbeddedFallback {
            title: "Antropic Studio".to_owned(),
            spec_json: crate::assets::DEFAULT_SPEC_JSON.to_owned(),
        }),
        preview_db: None,
        active_digest: None,
    };
    state.register_window_binding(binding.clone());

    let nav_origin = default_origin.to_owned();
    let win = WebviewWindowBuilder::new(manager, label, WebviewUrl::App("index.html".into()))
        .title("Antropic Studio")
        .inner_size(1120.0, 760.0)
        .visible(visible)
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_navigation(move |url| is_allowed_navigation(WindowRole::Studio, &nav_origin, url))
        .build()
        .map_err(|e| format!("failed to build studio window: {e}"))?;

    if let Ok(actual_url) = win.url()
        && let Some(actual_origin) = crate::isolation::canonical_origin_from_url(&actual_url)
        && actual_origin != binding.origin
        && is_allowed_studio_origin(&actual_origin)
    {
        state
            .broker
            .open_window_session(label, Some(WindowRole::Studio), None, Some(&actual_origin))
            .map_err(|e| format!("failed to sync studio window origin: {e}"))?;
        binding.origin = actual_origin;
        state.register_window_binding(binding);
    }

    Ok(win)
}

pub fn prepare_guest_binding(
    state: &HostState,
    install_id: &str,
    window_label: &str,
) -> Result<(WindowBinding, String), String> {
    let install = state
        .broker
        .registry()
        .get_install(install_id)
        .map_err(|e| format!("registry error for '{install_id}': {e}"))?
        .ok_or_else(|| format!("install '{install_id}' is not registered in registry.sqlite"))?;

    state.acquire_shared_install_lock(install_id)?;

    let version_dir = install
        .active_digest
        .as_deref()
        .and_then(|d| state.data_root.app_version_dir(install_id, d).ok())
        .filter(|p| p.is_dir());

    let asset_source = Arc::new(
        load_installed_assets(
            version_dir.as_deref(),
            &install.display_name,
            install.spec_json.as_deref(),
        )
        .map_err(|e| format!("failed loading app assets: {e}"))?,
    );

    let view_prefs_json = load_view_prefs_json(&state.broker, install_id);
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
        .map_err(|e| format!("failed to open guest window session: {e}"))?;

    let binding = WindowBinding {
        label: window_label.to_owned(),
        role: WindowRole::Guest,
        install_id: install_id.to_owned(),
        origin,
        webkit_store_id: store_bytes,
        webkit_store_u64: store_u64,
        asset_source,
        preview_db: None,
        active_digest: install.active_digest.clone(),
    };

    state.register_window_binding(binding.clone());
    Ok((binding, view_prefs_json))
}

pub fn prepare_preview_binding(
    state: &HostState,
    candidate_path: &Path,
    window_label: &str,
) -> Result<(WindowBinding, String), String> {
    let preview_id = Uuid::new_v4().to_string();
    let asset_source = Arc::new(
        load_preview_candidate(candidate_path)
            .map_err(|e| format!("failed loading preview candidate: {e}"))?,
    );

    let temp_dir = state
        .data_root
        .staging_dir()
        .join(format!("preview-{preview_id}"));
    fs::create_dir_all(&temp_dir).map_err(|e| format!("failed creating preview temp dir: {e}"))?;
    let db_path = temp_dir.join("preview_app.sqlite");
    let preview_db = Arc::new(
        AppDatabase::open_path(preview_id.clone(), db_path)
            .map_err(|e| format!("failed opening ephemeral preview database: {e}"))?,
    );

    if let Ok(mut dirs) = state.preview_temp_dirs.lock() {
        dirs.push(temp_dir);
    }

    let store_bytes = random_nonzero_store_id();
    let store_u64 = store_id_to_u64(&store_bytes);
    let origin = canonical_app_origin(&preview_id);

    let binding = WindowBinding {
        label: window_label.to_owned(),
        role: WindowRole::Preview,
        install_id: preview_id,
        origin,
        webkit_store_id: store_bytes,
        webkit_store_u64: store_u64,
        asset_source,
        preview_db: Some(preview_db),
        active_digest: None,
    };

    state.register_window_binding(binding.clone());
    Ok((binding, "{}".to_owned()))
}

pub fn build_isolated_webview_window(
    app_handle: &tauri::AppHandle,
    state: &Arc<HostState>,
    binding: &WindowBinding,
    view_prefs_json: &str,
    visible: bool,
) -> Result<WebviewWindow, String> {
    let init_script = build_guest_init_script(
        binding.asset_source.title(),
        binding.asset_source.spec_json(),
        view_prefs_json,
    );

    let start_url_str = format!("{}/index.html", binding.origin);
    let parsed_url: tauri::Url = start_url_str
        .parse()
        .map_err(|e| format!("invalid custom origin URL '{start_url_str}': {e}"))?;

    let expected_origin = binding.origin.clone();
    let role = binding.role;
    let nav_origin = expected_origin.clone();
    let dl_flag = Arc::clone(&state.download_blocked_seen);

    let builder = WebviewWindowBuilder::new(
        app_handle,
        &binding.label,
        WebviewUrl::CustomProtocol(parsed_url),
    )
    .title(binding.asset_source.title())
    .inner_size(1024.0, 768.0)
    .visible(visible);

    #[cfg(target_os = "macos")]
    let builder = {
        let config = webkit_mac::build_isolated_webview_configuration(
            binding.webkit_store_id,
            &state.network_blocker_error,
        )?;
        builder.with_webview_configuration(config)
    };
    #[cfg(not(target_os = "macos"))]
    let builder = builder.data_store_identifier(binding.webkit_store_id);

    let window = builder
        .initialization_script(init_script)
        .on_navigation(move |url| is_allowed_navigation(role, &nav_origin, url))
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_download(move |_, _| {
            dl_flag.store(true, Ordering::SeqCst);
            false
        })
        .build()
        .map_err(|e| format!("failed to build isolated webview window: {e}"))?;

    webkit_mac::install_guest_network_blocker(
        &window,
        role,
        &expected_origin,
        Arc::clone(&state.external_nav_blocked),
        Arc::clone(&state.network_blocker_ready),
        Arc::clone(&state.network_blocker_pending),
        Arc::clone(&state.network_blocker_error),
    )?;

    if binding.role == WindowRole::Guest {
        spawn_broadcast_listener(
            app_handle.clone(),
            Arc::clone(&state.broker),
            binding.install_id.clone(),
            binding.label.clone(),
        );
    }

    Ok(window)
}

fn spawn_broadcast_listener(
    app_handle: tauri::AppHandle,
    broker: Arc<BrokerService>,
    install_id: String,
    window_label: String,
) {
    let rx = broker.broadcast().subscribe(&install_id);
    thread::spawn(move || {
        while let Ok(event) = rx.recv() {
            let Some(win) = app_handle.get_webview_window(&window_label) else {
                break;
            };
            let detail_json = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_owned());
            let js = format!(
                "window.dispatchEvent(new CustomEvent(\"antropic:records-changed\", {{ detail: {detail_json} }}));"
            );
            if win.eval(&js).is_err() {
                break;
            }
            let _ = win.emit("antropic:records-changed", &event);
        }
    });
}

pub fn load_view_prefs_json(broker: &BrokerService, install_id: &str) -> String {
    let Ok(app_db) = broker.open_app_db(install_id) else {
        return "{}".to_owned();
    };
    let mut map = serde_json::Map::new();
    for key in ["category_filter", "status_filter", "active_filter"] {
        if let Ok(Some(raw)) = app_db.get_view_pref(key)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            map.insert(key.to_owned(), val);
        }
    }
    serde_json::Value::Object(map).to_string()
}

pub fn format_broker_error_json(err: &BrokerError) -> String {
    let req_id = format!("req-{}", Uuid::new_v4());
    let host_err = err.to_desktop_host_error(&req_id);
    serde_json::to_string(&host_err).unwrap_or_else(|_| {
        r#"{"code":"STORAGE_ERROR","retryable":false,"requestId":"req-fallback"}"#.to_owned()
    })
}
