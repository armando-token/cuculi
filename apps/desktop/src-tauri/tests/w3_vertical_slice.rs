use std::fs;
use std::path::{Path, PathBuf};

use antropic_broker::{BrokerService, WindowRole, canonical_app_origin};
use antropic_contract::{
    RecordsListRequest, RecordsUpdateRequest, ReviewPatch, Status, read_and_verify_deskpkg_file,
};
use antropic_desktop::assets::{load_installed_assets, resolve_guest_asset};
use antropic_desktop::launcher::create_app_bundle;
use antropic_storage::InitAppParams;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn materialize_package_version(version_dir: &Path, pkg: &antropic_contract::VerifiedPackage) {
    for (rel, bytes) in &pkg.files {
        let dest = version_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dest, bytes).unwrap();
    }
    fs::write(
        version_dir.join("manifest.json"),
        &pkg.canonical_manifest_bytes,
    )
    .unwrap();
}

#[test]
fn w3_offline_vertical_slice_and_code_only_rollback() {
    let tmp = std::env::temp_dir().join(format!("antropic_w3_slice_{}", uuid::Uuid::new_v4()));
    let data_root_dir = tmp.join("data_root");
    let apps_dir = tmp.join("Applications");
    let csv_path = tmp.join("golden_3rows.csv");
    let fake_launcher = tmp.join("antropic-launcher");

    fs::create_dir_all(&tmp).unwrap();
    fs::write(&fake_launcher, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        &csv_path,
        "id,category,amount,currency,status,note\n\
         A1,Parts,10.50,USD,new,First part\n\
         A2,Labor,20.00,USD,new,Initial labor\n\
         A3,Parts,5.25,USD,new,Second part\n",
    )
    .unwrap();

    let tpl_dist = repo_root().join("templates/csv-review/dist");
    let pkg_v1 = read_and_verify_deskpkg_file(&tpl_dist.join("csv-review-1.0.0.deskpkg"))
        .expect("verify v1.0.0 deskpkg");
    let pkg_v11 = read_and_verify_deskpkg_file(&tpl_dist.join("csv-review-1.1.0.deskpkg"))
        .expect("verify v1.1.0 deskpkg");
    assert_eq!(pkg_v1.manifest.app_id, pkg_v11.manifest.app_id);

    let install_id = "4a8410cc-4132-47c7-8bbb-91a96b62863c";
    let broker = BrokerService::open(Some(&data_root_dir)).expect("open broker");

    let spec_v1 = std::str::from_utf8(pkg_v1.files.get("app/spec.json").unwrap()).unwrap();
    let pubkey_hex = hex::encode(pkg_v1.publisher_pubkey);
    broker
        .registry()
        .init_app(&InitAppParams {
            install_id,
            app_id: &pkg_v1.manifest.app_id,
            display_name: &pkg_v1.manifest.name,
            publisher_key_id: &pkg_v1.manifest.publisher_key_id,
            publisher_pubkey_hex: &pubkey_hex,
            active_digest: &pkg_v1.release_digest,
            active_version: &pkg_v1.manifest.version,
            data_family: &pkg_v1.manifest.data.family,
            capabilities: &pkg_v1.manifest.capabilities,
            initial_epoch: 1,
            spec_json: Some(spec_v1),
        })
        .expect("register v1 install");

    let v1_dir = broker
        .data_root()
        .app_version_dir(install_id, &pkg_v1.release_digest)
        .unwrap();
    materialize_package_version(&v1_dir, &pkg_v1);

    let bundle = create_app_bundle(
        &apps_dir,
        install_id,
        &pkg_v1.manifest.name,
        &fake_launcher,
        None,
    )
    .expect("create launcher bundle");
    assert!(bundle.join("Contents/Info.plist").is_file());

    // Open guest session & import 3 rows -> total 35.75 (3575 minor units)
    let origin = canonical_app_origin(install_id);
    let w1 = format!("guest-{install_id}-w3");
    broker
        .open_window_session(
            &w1,
            Some(WindowRole::Guest),
            Some(install_id),
            Some(&origin),
        )
        .unwrap();

    let imp = broker
        .files_import(
            install_id,
            &csv_path,
            None,
            None,
            None,
            Some(&w1),
            Some(&origin),
        )
        .expect("import 3 rows");
    assert_eq!(imp.rows, 3);

    // Offline check with Studio closed: verify 3 rows and 35.75 (3575 cents)
    let page_v1 = broker
        .records_list(
            install_id,
            &RecordsListRequest {
                category: None,
                filter_field: None,
                filter_value: None,
                cursor: None,
                limit: 50,
            },
            Some(&w1),
            Some(&origin),
        )
        .unwrap();
    assert_eq!(page_v1.rows.len(), 3);
    assert_eq!(page_v1.filtered_total_minor, "3575");

    // Take verified Online Backup checkpoint before updating to v1.1.0
    let backup_ckpt = broker.backup_app(install_id, None, true, false).unwrap();
    assert!(!backup_ckpt.sha256.is_empty());
    let ver = broker
        .verify_backup_file(install_id, &backup_ckpt.path)
        .unwrap();
    assert!(ver.integrity_ok);

    // Materialize v1.1.0 immutable dir & flip active digest in registry.sqlite
    let v11_dir = broker
        .data_root()
        .app_version_dir(install_id, &pkg_v11.release_digest)
        .unwrap();
    materialize_package_version(&v11_dir, &pkg_v11);
    broker
        .registry()
        .update_active_version(
            install_id,
            Some(&pkg_v1.release_digest),
            &pkg_v11.release_digest,
            &pkg_v11.manifest.version,
        )
        .unwrap();
    let v11_caps: Vec<(String, String)> = pkg_v11
        .manifest
        .capabilities
        .iter()
        .map(|c| {
            (
                antropic_storage::capability_to_str(*c).to_owned(),
                "*".to_owned(),
            )
        })
        .collect();
    broker
        .grant_inherit_update(
            install_id,
            &pkg_v1.release_digest,
            &pkg_v11.release_digest,
            &v11_caps,
        )
        .unwrap();

    // Verify guest asset resolver now serves v1.1.0 spec (with Parts filter + filtered footer)
    let rec_v11 = broker.registry().get_install(install_id).unwrap().unwrap();
    assert_eq!(
        rec_v11.active_digest.as_deref(),
        Some(pkg_v11.release_digest.as_str())
    );
    let assets_v11 = load_installed_assets(
        Some(&v11_dir),
        &rec_v11.display_name,
        rec_v11.spec_json.as_deref(),
    )
    .unwrap();
    let (served_spec_bytes, _) = resolve_guest_asset(&assets_v11, "/spec.json").unwrap();
    assert!(String::from_utf8_lossy(&served_spec_bytes).contains("\"scope\": \"filtered\""));

    // Filter Parts -> 2 rows, 15.75 (1575 cents), while 3 total stored
    let parts_page = broker
        .records_list(
            install_id,
            &RecordsListRequest {
                category: Some("Parts".to_owned()),
                filter_field: None,
                filter_value: None,
                cursor: None,
                limit: 50,
            },
            Some(&w1),
            Some(&origin),
        )
        .unwrap();
    assert_eq!(parts_page.rows.len(), 2);
    assert_eq!(parts_page.filtered_total_minor, "1575");

    // Edit note after update to v1.1.0
    let updated = broker
        .records_update(
            install_id,
            &RecordsUpdateRequest {
                id: "A2".to_owned(),
                expected_revision: 0,
                patch: ReviewPatch {
                    status: Some(Status::Approved),
                    note: Some("Post-update v1.1 note".to_owned()),
                },
                operation_id: "w3-post-update-note".to_owned(),
            },
            Some(&w1),
            Some(&origin),
        )
        .unwrap();
    assert_eq!(updated.revision, 1);

    // Code-only rollback back to v1.0.0 digest (app.sqlite untouched!)
    broker
        .registry()
        .update_active_version(
            install_id,
            Some(&pkg_v11.release_digest),
            &pkg_v1.release_digest,
            &pkg_v1.manifest.version,
        )
        .unwrap();
    let v1_caps: Vec<(String, String)> = pkg_v1
        .manifest
        .capabilities
        .iter()
        .map(|c| {
            (
                antropic_storage::capability_to_str(*c).to_owned(),
                "*".to_owned(),
            )
        })
        .collect();
    broker
        .grant_inherit_rollback(
            install_id,
            &pkg_v11.release_digest,
            &pkg_v1.release_digest,
            &v1_caps,
        )
        .unwrap();

    let rec_rolled_back = broker.registry().get_install(install_id).unwrap().unwrap();
    assert_eq!(
        rec_rolled_back.active_digest.as_deref(),
        Some(pkg_v1.release_digest.as_str())
    );

    let after_rb = broker
        .records_list(
            install_id,
            &RecordsListRequest {
                category: None,
                filter_field: None,
                filter_value: None,
                cursor: None,
                limit: 50,
            },
            Some(&w1),
            Some(&origin),
        )
        .unwrap();
    assert_eq!(after_rb.rows.len(), 3);
    assert_eq!(after_rb.filtered_total_minor, "3575");
    let a2 = after_rb.rows.iter().find(|r| r.id == "A2").unwrap();
    assert_eq!(a2.note, "Post-update v1.1 note");
    assert_eq!(a2.status, Status::Approved);

    let _ = broker.close_window_session(&w1);
    let _ = fs::remove_dir_all(&tmp);
}
