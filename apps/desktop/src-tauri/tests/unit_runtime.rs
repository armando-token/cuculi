use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use antropic_broker::WindowRole;
use antropic_desktop::assets::{
    AssetError, GuestAssetSource, load_installed_assets, load_preview_candidate,
    resolve_guest_asset,
};
use antropic_desktop::bridge::build_guest_init_script;
use antropic_desktop::isolation::{
    derive_webkit_store_id, is_allowed_navigation, random_nonzero_store_id, store_id_to_u64,
};
use antropic_desktop::launcher::{
    LauncherError, create_app_bundle, focus_pid_mac, has_open_session_in_registry,
    is_allowed_host_identifier, reconcile_stale_guest_session, resolve_host_binary_with_hint,
    resolve_host_binary_with_roots, sanitize_app_display_name, validate_uuid_install_id,
    verify_host_binary,
};
use antropic_storage::{
    DataRoot, InitAppParams, LockMode, RegistryDb, default_digest_hex, default_publisher_key_id,
    try_acquire_lock,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn launcher_rejects_injection_paths_urls_and_invalid_uuids() {
    for bad in [
        "; rm -rf /",
        "https://evil.com",
        "/etc/hosts",
        "not-a-uuid",
        "../escape",
        "",
        " 11111111-1111-4111-8111-111111111111",
    ] {
        assert!(
            validate_uuid_install_id(bad).is_err(),
            "expected invalid UUID rejection for '{bad}'"
        );
    }

    let valid = "4a8410cc-4132-47c7-8bbb-91a96b62863c";
    assert_eq!(validate_uuid_install_id(valid).unwrap().to_string(), valid);
}

#[test]
fn host_signing_identifier_policy_rejects_evil_tampered_and_missing() {
    assert!(is_allowed_host_identifier("com.antropic.apps.studio"));
    assert!(is_allowed_host_identifier("antropic-desktop"));
    assert!(is_allowed_host_identifier("antropic_desktop"));
    assert!(is_allowed_host_identifier("Studio"));
    assert!(!is_allowed_host_identifier("com.evil.tampered"));
    assert!(!is_allowed_host_identifier(""));

    let missing = PathBuf::from("/nonexistent/antropic-desktop-missing");
    let err = verify_host_binary(&missing).unwrap_err().to_string();
    assert!(err.contains("RUNTIME_MISSING"), "got {err}");
}

#[test]
fn launcher_bundle_generator_creates_plist_icns_and_sanitizes_name() {
    let tmp = std::env::temp_dir().join(format!("antropic_bundle_test_{}", uuid::Uuid::new_v4()));
    let apps_dir = tmp.join("Applications");
    let fake_launcher = tmp.join("antropic-launcher");
    fs::create_dir_all(&tmp).unwrap();
    fs::write(&fake_launcher, b"#!/bin/sh\necho ok\n").unwrap();

    let iid = "55555555-5555-4555-8555-55555555555e";
    let app_dir = create_app_bundle(&apps_dir, iid, "CSV Review", &fake_launcher, None).unwrap();
    assert!(app_dir.ends_with("CSV Review.app"));
    assert!(app_dir.join("Contents/MacOS/antropic-launcher").is_file());
    assert!(app_dir.join("Contents/Resources/icon.icns").is_file());
    let plist = fs::read_to_string(app_dir.join("Contents/Info.plist")).unwrap();
    assert!(plist.contains("com.antropic.app.55555555"));
    assert!(plist.contains(iid));

    assert_eq!(sanitize_app_display_name("../../Evil:App"), "EvilApp");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn webkit_store_ids_are_deterministic_nonzero_and_distinct() {
    let id_a = derive_webkit_store_id("11111111-1111-4111-8111-111111111111", 1);
    let id_a2 = derive_webkit_store_id("11111111-1111-4111-8111-111111111111", 1);
    let id_b = derive_webkit_store_id("22222222-2222-4222-8222-222222222222", 2);
    assert_eq!(id_a, id_a2);
    assert_ne!(id_a, id_b);
    assert_ne!(store_id_to_u64(&id_a), 0);
    assert_ne!(store_id_to_u64(&id_b), 0);
    assert_ne!(store_id_to_u64(&random_nonzero_store_id()), 0);
}

#[test]
fn asset_resolver_blocks_traversal_symlinks_and_loads_deskpkg_and_candidate_dir() {
    assert!(
        matches!(
            load_installed_assets(None, "CSV Review", None),
            Err(AssetError::NotFound(_))
        ),
        "installed asset loader must fail closed instead of falling back to EmbeddedFallback"
    );

    let missing_dir =
        std::env::temp_dir().join(format!("antropic_missing_vdir_{}", uuid::Uuid::new_v4()));
    assert!(matches!(
        load_installed_assets(Some(&missing_dir), "CSV Review", None),
        Err(AssetError::NotFound(_))
    ));

    let csv_dir = repo_root().join("templates/csv-review");
    let pkg_v1 = csv_dir.join("dist/csv-review-1.0.0.deskpkg");
    let verified = antropic_contract::read_and_verify_deskpkg_file(&pkg_v1).unwrap();
    let v_tmp = std::env::temp_dir().join(format!("antropic_vdir_strict_{}", uuid::Uuid::new_v4()));
    for (rel, bytes) in &verified.files {
        let dest = v_tmp.join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, bytes).unwrap();
    }
    // Missing manifest.json must fail closed
    assert!(matches!(
        load_installed_assets(Some(&v_tmp), "CSV Review", None),
        Err(AssetError::NotFound(_))
    ));
    fs::write(
        v_tmp.join("manifest.json"),
        &verified.canonical_manifest_bytes,
    )
    .unwrap();
    assert!(load_installed_assets(Some(&v_tmp), "CSV Review", None).is_ok());

    // Tampered file digest must fail closed
    fs::write(v_tmp.join("app/index.html"), b"<html>tampered</html>").unwrap();
    assert!(matches!(
        load_installed_assets(Some(&v_tmp), "CSV Review", None),
        Err(AssetError::Invalid(_))
    ));
    let _ = fs::remove_dir_all(&v_tmp);

    let fallback = GuestAssetSource::EmbeddedFallback {
        title: "CSV Review".to_owned(),
        spec_json: antropic_desktop::assets::DEFAULT_SPEC_JSON.to_owned(),
    };
    let (html, mime) = resolve_guest_asset(&fallback, "/index.html").unwrap();
    assert_eq!(mime, "text/html; charset=utf-8");
    assert!(String::from_utf8_lossy(&html).contains("assets/index.js"));

    for bad in [
        "/../../etc/passwd",
        "/%2e%2e/secret",
        "/..\\etc\\passwd",
        "/.hidden",
    ] {
        assert!(
            matches!(
                resolve_guest_asset(&fallback, bad),
                Err(AssetError::Forbidden(_))
            ),
            "expected Forbidden for {bad}"
        );
    }

    let tmp = std::env::temp_dir().join(format!("antropic_asset_sym_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(tmp.join("app")).unwrap();
    fs::write(tmp.join("app/index.html"), b"<html></html>").unwrap();
    let target = tmp.join("outside.txt");
    fs::write(&target, b"secret").unwrap();
    symlink(&target, tmp.join("app/leak.txt")).unwrap();
    let dir_src = GuestAssetSource::CandidateDir {
        root: tmp.clone(),
        title: "SymTest".to_owned(),
        spec_json: antropic_desktop::assets::DEFAULT_SPEC_JSON.to_owned(),
    };
    assert!(matches!(
        resolve_guest_asset(&dir_src, "/leak.txt"),
        Err(AssetError::Forbidden(_))
    ));
    let _ = fs::remove_dir_all(&tmp);

    // Real M3A template directory and .deskpkg
    let csv_dir = repo_root().join("templates/csv-review");
    let preview_dir = load_preview_candidate(&csv_dir).unwrap();
    let (dir_spec, _) = resolve_guest_asset(&preview_dir, "/spec.json").unwrap();
    assert!(String::from_utf8_lossy(&dir_spec).contains("filtered"));

    let pkg_v1 = csv_dir.join("dist/csv-review-1.0.0.deskpkg");
    let preview_pkg = load_preview_candidate(&pkg_v1).unwrap();
    let (pkg_html, _) = resolve_guest_asset(&preview_pkg, "/index.html").unwrap();
    assert!(!pkg_html.is_empty());

    // Unlisted file check on VersionDir
    let vdir = GuestAssetSource::VersionDir {
        root: csv_dir.join("v1.0.0"),
        title: "CSV".to_owned(),
        spec_json: antropic_desktop::assets::DEFAULT_SPEC_JSON.to_owned(),
        allowed_files: Some(["app/index.html".to_owned()].into_iter().collect()),
    };
    assert!(matches!(
        resolve_guest_asset(&vdir, "/unlisted.js"),
        Err(AssetError::Forbidden(_))
    ));
    let _ = BTreeMap::<String, Vec<u8>>::new();
}

#[test]
fn guest_bridge_and_navigation_isolation_invariants() {
    let script = build_guest_init_script(
        "CSV Review",
        antropic_desktop::assets::DEFAULT_SPEC_JSON,
        r#"{"category_filter":"Parts"}"#,
    );
    assert!(script.contains("__ANTROPIC_HOST_HANDSHAKE__"));
    assert!(script.contains("desktopHost"));
    assert!(script.contains("antropic:view-pref-changed"));
    assert!(!script.contains("window.__TAURI__ ="));

    let origin = "antropic-app://11111111-1111-4111-8111-111111111111.localhost";
    let ok_url: tauri::Url = format!("{origin}/index.html").parse().unwrap();
    assert!(is_allowed_navigation(WindowRole::Guest, origin, &ok_url));

    for evil in [
        "http://127.0.0.1:8080/leak",
        "https://example.com/",
        "ws://127.0.0.1:9000/",
        "file:///etc/passwd",
        "antropic-app://22222222-2222-4222-8222-222222222222.localhost/index.html",
    ] {
        let u: tauri::Url = evil.parse().unwrap();
        assert!(
            !is_allowed_navigation(WindowRole::Guest, origin, &u),
            "guest navigation should block '{evil}'"
        );
    }
}

#[test]
fn reconcile_stale_guest_session_closes_orphaned_row_only_when_unlocked() {
    let tmp = std::env::temp_dir().join(format!("antropic_reconcile_{}", uuid::Uuid::new_v4()));
    let dr = DataRoot::from_path(&tmp).unwrap();
    let reg = RegistryDb::open(&dr).unwrap();
    let iid = "66666666-6666-4666-8666-66666666666f";
    let origin = format!("antropic-app://{iid}.localhost");
    let pub_key_id = default_publisher_key_id();
    let digest = default_digest_hex();
    reg.init_app(&InitAppParams {
        install_id: iid,
        app_id: iid,
        display_name: "Reconcile App",
        publisher_key_id: &pub_key_id,
        publisher_pubkey_hex: &"00".repeat(32),
        active_digest: &digest,
        active_version: "1.0.0",
        data_family: "review",
        capabilities: &[],
        initial_epoch: 1,
        spec_json: None,
    })
    .unwrap();
    reg.open_window(&format!("guest-{iid}"), "guest", Some(iid), &origin)
        .unwrap();
    assert!(has_open_session_in_registry(&dr, iid));

    // While a SharedSession lock is held, reconcile MUST leave the open row intact.
    let lock_guard = try_acquire_lock(&dr, iid, LockMode::SharedSession).unwrap();
    reconcile_stale_guest_session(&dr, iid, &reg);
    assert!(has_open_session_in_registry(&dr, iid));
    lock_guard.release().unwrap();

    // Once the lock is released (e.g., SIGKILL), reconcile closes the stale guest row.
    reconcile_stale_guest_session(&dr, iid, &reg);
    assert!(!has_open_session_in_registry(&dr, iid));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "macos")]
#[test]
fn isolated_webview_configuration_fails_closed_off_main_thread() {
    use std::sync::{Arc, Mutex};

    let err_store = Arc::new(Mutex::new(None));
    let err_clone = Arc::clone(&err_store);
    let store_id = derive_webkit_store_id("77777777-7777-4777-8777-777777777777", 1);

    let res = std::thread::spawn(move || {
        antropic_desktop::webkit_mac::build_isolated_webview_configuration(store_id, &err_clone)
            .map(|_| ())
    })
    .join()
    .expect("worker thread panicked");

    assert!(res.is_err(), "expected off-main-thread call to fail closed");
    let recorded = err_store.lock().unwrap().clone();
    assert!(
        recorded
            .as_deref()
            .is_some_and(|m| m.contains("main thread")),
        "expected main-thread blocker_error, got {recorded:?}"
    );
}

#[test]
fn focus_pid_mac_handles_boundary_pids_without_osascript_and_studio_frontend_dist_is_sealed() {
    use std::time::{Duration, Instant};

    let started = Instant::now();
    focus_pid_mac(0);
    focus_pid_mac(u32::MAX);
    focus_pid_mac(std::process::id());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "focus_pid_mac should complete promptly without spawning osascript"
    );

    let tauri_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let conf_raw = fs::read_to_string(tauri_dir.join("tauri.conf.json")).unwrap();
    let conf: serde_json::Value = serde_json::from_str(&conf_raw).unwrap();
    let frontend_dist = conf["build"]["frontendDist"]
        .as_str()
        .expect("build.frontendDist must be configured");
    let resolved_dist = tauri_dir.join(frontend_dist).canonicalize().unwrap();
    assert_eq!(
        resolved_dist,
        repo_root().join("apps/studio/dist").canonicalize().unwrap()
    );

    let index_html = fs::read_to_string(resolved_dist.join("index.html")).unwrap();
    for forbidden in [
        "withGlobalTauri",
        "tauri_plugin_webdriver",
        "wdio",
        "WebDriverServer",
        "e2e_test_driver",
        "webdriver_server",
        "tauri_driver_e2e_port",
    ] {
        assert!(
            !index_html.contains(forbidden),
            "frontendDist index.html contains forbidden token {forbidden}"
        );
    }
}

#[test]
fn resolve_host_binary_with_hint_prefers_plist_over_applications_and_falls_back() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = repo_root()
        .join("target")
        .join("m4-test-tmp")
        .join(format!("host-hint-{}", uuid::Uuid::new_v4()));
    let exe_dir = tmp.join("bundle/Contents/MacOS");
    let fake_home = tmp.join("home");
    let home_host = fake_home.join("Applications/Studio.app/Contents/MacOS/antropic-desktop");
    let sys_host = tmp.join("sys/Applications/Studio.app/Contents/MacOS/antropic-desktop");
    let hinted_host = tmp.join("dev/Studio.app/Contents/MacOS/antropic-desktop");
    let explicit_host = tmp.join("explicit/antropic-desktop");

    for p in [
        &exe_dir,
        home_host.parent().unwrap(),
        sys_host.parent().unwrap(),
        hinted_host.parent().unwrap(),
        explicit_host.parent().unwrap(),
    ] {
        fs::create_dir_all(p).unwrap();
    }
    for bin in [&home_host, &sys_host, &hinted_host, &explicit_host] {
        fs::write(bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 1. plist_host_hint beats ~/Applications and /Applications when exe_dir has no antropic-desktop
    let resolved = resolve_host_binary_with_roots(
        None,
        Some(&hinted_host),
        Some(&exe_dir),
        Some(&fake_home),
        Some(&sys_host),
    )
    .unwrap();
    assert_eq!(resolved, hinted_host);

    // 2. When plist_host_hint is missing/deleted, falls back to ~/Applications then /Applications
    let missing_hint = tmp.join("deleted/Studio.app/Contents/MacOS/antropic-desktop");
    let fallback_home = resolve_host_binary_with_roots(
        None,
        Some(&missing_hint),
        Some(&exe_dir),
        Some(&fake_home),
        Some(&sys_host),
    )
    .unwrap();
    assert_eq!(fallback_home, home_host);

    fs::remove_file(&home_host).unwrap();
    let fallback_sys = resolve_host_binary_with_roots(
        None,
        Some(&missing_hint),
        Some(&exe_dir),
        Some(&fake_home),
        Some(&sys_host),
    )
    .unwrap();
    assert_eq!(fallback_sys, sys_host);

    // 3. explicit overrides everything and fails closed when missing
    let resolved_exp = resolve_host_binary_with_roots(
        Some(&explicit_host),
        Some(&hinted_host),
        Some(&exe_dir),
        Some(&fake_home),
        Some(&sys_host),
    )
    .unwrap();
    assert_eq!(resolved_exp, explicit_host);

    let missing_exp = tmp.join("missing-explicit");
    let err = resolve_host_binary_with_hint(Some(&missing_exp), Some(&hinted_host)).unwrap_err();
    assert!(matches!(err, LauncherError::RuntimeMissing(_)));

    // 4. exe_dir/antropic-desktop takes precedence over plist_host_hint
    let sibling_host = exe_dir.join("antropic-desktop");
    fs::write(&sibling_host, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&sibling_host, fs::Permissions::from_mode(0o755)).unwrap();
    let resolved_sibling = resolve_host_binary_with_roots(
        None,
        Some(&hinted_host),
        Some(&exe_dir),
        Some(&fake_home),
        Some(&sys_host),
    )
    .unwrap();
    assert_eq!(resolved_sibling, sibling_host);

    let _ = fs::remove_dir_all(&tmp);
}
