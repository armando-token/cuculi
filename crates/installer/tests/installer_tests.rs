#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use antropic_contract::{
    Capability, DataCompatibility, KEY_ROTATION_FORMAT_VERSION, KeyRotationStatement,
    PACKAGE_FORMAT_VERSION, PackageManifest, RecordsUpdateRequest, ReviewPatch, Status,
    build_deskpkg, publisher_key_id, read_and_verify_deskpkg_file, sign_key_rotation,
};
use antropic_installer::db::InstallerRegistry;
use antropic_installer::error::InstallerError;
use antropic_installer::export::{export_csv_direct_for_tests, export_package, export_source};
use antropic_installer::preflight::{check_free_space, compute_install_space_requirement};
use antropic_installer::reconcile::reconcile_installs;
use antropic_installer::recovery::{
    delete_app_data, recreate_launcher, reindex_runtime, restore_backup, restore_external_backup,
    rollback_code_only, selective_repair_inspect, uninstall_app,
};
use antropic_installer::retention::prune_install_artifacts;
use antropic_installer::tx::{
    InstallRequest, UpdateRequest, inspect_import, install_package, stage_package, update_package,
};
use antropic_installer::watchdog::{evaluate_startup_health, record_watchdog_crash};
use antropic_storage::{
    AppDatabase, DataRoot, GrantScopeState, LockMode, SeedRecord, TxJournalEntry, TxState,
    create_verified_backup, try_acquire_lock,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use uuid::Uuid;

struct TempHarness {
    root: PathBuf,
    data_root_path: PathBuf,
    apps_dir: PathBuf,
    pkgs_dir: PathBuf,
}

impl TempHarness {
    fn new(name: &str) -> Self {
        let base = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("target")
            .join("m4-test-tmp")
            .join(format!("{name}-{}", Uuid::new_v4()));
        let data_root_path = base.join("data_root");
        let apps_dir = base.join("Applications");
        let pkgs_dir = base.join("pkgs");
        fs::create_dir_all(&data_root_path).expect("create data_root");
        fs::create_dir_all(&apps_dir).expect("create apps_dir");
        fs::create_dir_all(&pkgs_dir).expect("create pkgs_dir");
        Self {
            root: base,
            data_root_path,
            apps_dir,
            pkgs_dir,
        }
    }

    fn data_root(&self) -> DataRoot {
        DataRoot::from_path(&self.data_root_path).expect("data_root")
    }

    fn registry(&self) -> InstallerRegistry {
        InstallerRegistry::open(&self.data_root()).expect("registry")
    }

    #[allow(clippy::too_many_arguments)]
    fn write_deskpkg(
        &self,
        filename: &str,
        signing_key: &SigningKey,
        app_id: &str,
        name: &str,
        version: &str,
        capabilities: Vec<Capability>,
        data_compat: DataCompatibility,
        host_range: &str,
        sdk_major: u32,
        extra_src: Option<(&str, &str)>,
    ) -> PathBuf {
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let key_id = publisher_key_id(&signing_key.verifying_key().to_bytes());
        let _ = pub_hex;
        let manifest = PackageManifest {
            format: PACKAGE_FORMAT_VERSION,
            app_id: app_id.to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            host_range: host_range.to_owned(),
            sdk_major,
            entry: "app/index.html".to_owned(),
            publisher_key_id: key_id,
            data: data_compat,
            capabilities: capabilities.clone(),
            files: Vec::new(),
        };
        let spec = json!({
            "specVersion": 1,
            "archetype": "review-table",
            "entity": "records",
            "fields": [
                { "id": "category", "type": "text" },
                { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2 },
                { "id": "status", "type": "enum", "values": ["new", "approved", "hold"] },
                { "id": "note", "type": "text", "editable": true }
            ],
            "views": [
                {
                    "id": "ledger",
                    "component": "ReviewTable",
                    "columns": ["category", "amountMinor", "status", "note"],
                    "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "all" }
                }
            ],
            "actions": [
                { "id": "save-review", "kind": "update", "fields": ["status", "note"] }
            ]
        });
        let records_schema = json!({
            "entity": "records",
            "version": manifest.data.write_version,
            "fields": ["id", "category", "amount_minor", "currency", "review_status", "reviewer_note", "revision"]
        });

        let mut payload = BTreeMap::new();
        payload.insert(
            "app/index.html".to_owned(),
            format!("<!doctype html><html><title>{name} v{version}</title><body>App {version}</body></html>")
                .into_bytes(),
        );
        payload.insert(
            "app/spec.json".to_owned(),
            serde_json::to_vec_pretty(&spec).expect("spec json"),
        );
        payload.insert(
            "schema/records.json".to_owned(),
            serde_json::to_vec_pretty(&records_schema).expect("records schema"),
        );
        payload.insert(
            "notices/THIRD_PARTY.txt".to_owned(),
            b"Apache-2.0 / MIT runtime notices\n".to_vec(),
        );
        if let Some((rel, content)) = extra_src {
            payload.insert(rel.to_owned(), content.as_bytes().to_vec());
        }

        let (zip_bytes, _) =
            build_deskpkg(&manifest, signing_key, &payload).expect("build deskpkg");
        let out = self.pkgs_dir.join(filename);
        let mut f = File::create(&out).expect("create pkg");
        f.write_all(&zip_bytes).expect("write pkg");
        out
    }
}

impl Drop for TempHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn deterministic_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn default_compat() -> DataCompatibility {
    DataCompatibility {
        family: "review".to_owned(),
        min_read: 1,
        write_version: 1,
    }
}

fn install_req(pkg: PathBuf, apps_dir: PathBuf) -> InstallRequest {
    InstallRequest {
        package_path: pkg,
        install_id: None,
        display_name: None,
        applications_dir: Some(apps_dir),
        verdict_path: None,
        expected_base_digest: None,
        capabilities_csv: None,
        approve: true,
        reject: false,
        non_interactive: false,
        fork: false,
        rotation_proof_path: None,
        confirm_rotation: false,
        rebind_retained_data: false,
        offline: true,
        host_version: None,
        host_bin: None,
        launcher_bin: None,
        simulate_free_bytes: None,
        pause_at_state: None,
    }
}

fn seed_sample_rows(data_root: &DataRoot, install_id: &str, count: usize) -> Vec<String> {
    let db = AppDatabase::open(data_root, install_id).expect("open app db");
    let seeds: Vec<SeedRecord> = (0..count)
        .map(|i| SeedRecord {
            id: format!("rec-{i:03}"),
            external_id: Some(format!("ext-{i:03}")),
            category: if i % 2 == 0 {
                "travel".to_owned()
            } else {
                "meals".to_owned()
            },
            amount_minor: 1000 + i64::try_from(i).unwrap_or(0) * 100,
            currency: "USD".to_owned(),
            status: Status::New,
            note: format!("original note {i}"),
            source_fields_json: "{}".to_owned(),
        })
        .collect();
    let rows = db.seed_records(&seeds).expect("seed records");
    rows.into_iter().map(|r| r.id).collect()
}

#[test]
fn test_7_state_install_update_and_coalescing() {
    let h = TempHarness::new("install-update");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(1);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "app-v1.deskpkg",
        &key,
        &app_id,
        "Invoice Review",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    // inspect-import must be read-only
    let inspected = inspect_import(&pkg_v1).expect("inspect_import");
    assert_eq!(inspected.version, "1.0.0");
    assert!(reg.list_all_installs().expect("list").is_empty());

    // stage-package extracts cleanly
    let staged = stage_package(&dr, &pkg_v1, "txn-stage-1").expect("stage");
    assert!(staged.staged_dir.join("manifest.json").is_file());
    fs::remove_dir_all(&staged.staged_dir).expect("clean manual stage");

    let out1 = install_package(&dr, &reg, &install_req(pkg_v1.clone(), h.apps_dir.clone()))
        .expect("install v1");
    assert_eq!(out1.active_version, "1.0.0");
    assert_eq!(out1.grant_epoch, 1);
    assert!(out1.committed_cas);
    assert!(out1.probation.writes_paused);
    assert!(out1.probation.external_actions_disabled);
    assert!(out1.probation.lifecycle_ready);
    assert!(
        out1.launcher_bundle_path
            .as_ref()
            .is_some_and(|p| p.is_dir())
    );

    // Verify CFBundleIdentifier has 8-char install_id prefix & icon.icns exists
    let bundle = out1.launcher_bundle_path.expect("bundle path");
    let plist = fs::read_to_string(bundle.join("Contents/Info.plist")).expect("Info.plist");
    assert!(plist.contains(&out1.install_id[..8]));
    assert!(bundle.join("Contents/Resources/icon.icns").is_file());

    let ids = seed_sample_rows(&dr, &out1.install_id, 4);
    assert_eq!(ids.len(), 4);

    // Same-digest update coalesces cleanly
    let coalesce = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v1,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("coalesce same digest");
    assert_eq!(coalesce.active_digest, out1.active_digest);
    assert_eq!(coalesce.grant_epoch, 1);

    // Same-publisher v1.1.0 update adding file.export capability
    let pkg_v2 = h.write_deskpkg(
        "app-v1_1.deskpkg",
        &key,
        &app_id,
        "Invoice Review",
        "1.1.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out2 = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v2,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("update v1.1");
    assert_eq!(out2.active_version, "1.1.0");
    assert_eq!(
        out2.previous_digest.as_deref(),
        Some(out1.active_digest.as_str())
    );
    assert_eq!(out2.grant_epoch, 2);
    assert!(
        out2.states_visited
            .contains(&"RECEIVED_VERIFIED".to_owned())
    );
    assert!(
        out2.states_visited
            .contains(&"WAITING_FOR_CLOSE".to_owned())
    );
    assert!(out2.states_visited.contains(&"CHECKPOINTED".to_owned()));
    assert!(
        out2.states_visited
            .contains(&"COMPATIBILITY_CHECKED".to_owned())
    );
    assert!(out2.states_visited.contains(&"PROBATION".to_owned()));
    assert!(out2.states_visited.contains(&"COMMITTED".to_owned()));

    // Check grant inheritance: records.read/write remain granted, new file.export is pending
    let grants = reg.list_grants(&out1.install_id).expect("grants");
    let map: BTreeMap<_, _> = grants
        .into_iter()
        .map(|g| (g.capability, g.state))
        .collect();
    assert_eq!(map.get("records.read"), Some(&GrantScopeState::Granted));
    assert_eq!(map.get("records.write"), Some(&GrantScopeState::Granted));
    assert_eq!(map.get("file.export"), Some(&GrantScopeState::Pending));

    // Pre-update checkpoint exists
    let backups: Vec<_> = fs::read_dir(dr.app_backups_dir(&out1.install_id).expect("backups dir"))
        .expect("read backups")
        .flatten()
        .collect();
    assert!(!backups.is_empty());
}

#[test]
fn test_key_pinning_fork_rotation_and_approval_policies() {
    let h = TempHarness::new("trust");
    let dr = h.data_root();
    let reg = h.registry();
    let key1 = deterministic_key(10);
    let key2 = deterministic_key(20);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "trust-v1.deskpkg",
        &key1,
        &app_id,
        "TrustApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    // --reject aborts cleanly with 0 pins and 0 installs
    let mut reject_req = install_req(pkg_v1.clone(), h.apps_dir.clone());
    reject_req.reject = true;
    reject_req.approve = false;
    assert!(matches!(
        install_package(&dr, &reg, &reject_req),
        Err(InstallerError::UserRejected(_))
    ));
    assert!(reg.list_all_installs().expect("list").is_empty());

    // --non-interactive without --approve returns APPROVAL_REQUIRED
    let mut non_int = install_req(pkg_v1.clone(), h.apps_dir.clone());
    non_int.non_interactive = true;
    non_int.approve = false;
    assert!(matches!(
        install_package(&dr, &reg, &non_int),
        Err(InstallerError::ApprovalRequired(_))
    ));

    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install v1");
    seed_sample_rows(&dr, &out1.install_id, 3);

    // Different key without fork/rotation -> PUBLISHER_KEY_MISMATCH
    let pkg_v2_other_key = h.write_deskpkg(
        "trust-v2-other.deskpkg",
        &key2,
        &app_id,
        "TrustApp",
        "2.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    assert!(matches!(
        install_package(
            &dr,
            &reg,
            &install_req(pkg_v2_other_key.clone(), h.apps_dir.clone())
        ),
        Err(InstallerError::PublisherKeyMismatch(_))
    ));

    // --fork creates a distinct install_id with empty DB & 0 granted capabilities
    let mut fork_req = install_req(pkg_v2_other_key.clone(), h.apps_dir.clone());
    fork_req.fork = true;
    let forked = install_package(&dr, &reg, &fork_req).expect("fork");
    assert_ne!(forked.install_id, out1.install_id);
    let forked_db = AppDatabase::open(&dr, &forked.install_id).expect("forked db");
    assert_eq!(
        forked_db.compute_totals_snapshot().expect("snap").row_count,
        0
    );
    let forked_grants = reg.list_grants(&forked.install_id).expect("forked grants");
    assert!(
        forked_grants
            .iter()
            .all(|g| g.state == GrantScopeState::Pending)
    );

    // Invalid rotation (signed by NEW key instead of OLD pinned key) -> rejected
    let bad_stmt = KeyRotationStatement {
        format: KEY_ROTATION_FORMAT_VERSION,
        app_id: app_id.clone(),
        sequence: 1,
        effective_release: "2.0.0".to_owned(),
        new_key: hex::encode(key2.verifying_key().to_bytes()),
    };
    let (_canon_bad, sig_bad) = sign_key_rotation(&bad_stmt, &key2).expect("sign");
    let bad_rot_path = h.pkgs_dir.join("bad_rot.json");
    fs::write(
        &bad_rot_path,
        serde_json::to_vec(&json!({
            "statement": bad_stmt,
            "signature_ed25519_hex": hex::encode(sig_bad),
        }))
        .expect("json"),
    )
    .expect("write bad rot");
    let mut bad_rot_req = install_req(pkg_v2_other_key.clone(), h.apps_dir.clone());
    bad_rot_req.install_id = Some(out1.install_id.clone());
    bad_rot_req.rotation_proof_path = Some(bad_rot_path);
    bad_rot_req.confirm_rotation = true;
    assert!(matches!(
        install_package(&dr, &reg, &bad_rot_req),
        Err(InstallerError::KeyRotationInvalid(_))
    ));

    // Valid old-key-signed KeyRotationStatement rotates pin cleanly & preserves rows
    let (_canon_good, sig_good) = sign_key_rotation(&bad_stmt, &key1).expect("sign");
    let good_rot_path = h.pkgs_dir.join("good_rot.json");
    fs::write(
        &good_rot_path,
        serde_json::to_vec(&json!({
            "statement": bad_stmt,
            "signature_ed25519_hex": hex::encode(sig_good),
        }))
        .expect("json"),
    )
    .expect("write good rot");
    let mut good_rot_req = install_req(pkg_v2_other_key, h.apps_dir.clone());
    good_rot_req.install_id = Some(out1.install_id.clone());
    good_rot_req.rotation_proof_path = Some(good_rot_path);
    good_rot_req.confirm_rotation = true;
    let rotated = install_package(&dr, &reg, &good_rot_req).expect("valid rotation");
    assert_eq!(rotated.install_id, out1.install_id);
    assert_eq!(rotated.active_version, "2.0.0");
    let orig_db = AppDatabase::open(&dr, &out1.install_id).expect("orig db");
    assert_eq!(
        orig_db.compute_totals_snapshot().expect("snap").row_count,
        3
    );
}

#[test]
fn test_watchdog_code_only_rollback_and_forward_schema_read_only_recovery() {
    let h = TempHarness::new("watchdog-rollback");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(30);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "rb-v1.deskpkg",
        &key,
        &app_id,
        "RollbackApp",
        "1.0.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2 = h.write_deskpkg(
        "rb-v2.deskpkg",
        &key,
        &app_id,
        "RollbackApp",
        "1.1.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let mut req1 = install_req(pkg_v1, h.apps_dir.clone());
    req1.capabilities_csv = Some("records.read,records.write,file.export".to_owned());
    let out1 = install_package(&dr, &reg, &req1).expect("install v1");
    let rec_ids = seed_sample_rows(&dr, &out1.install_id, 5);

    let out2 = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v2.clone(),
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("update v1.1");

    // Mutate app.sqlite AFTER updating to v1.1, AND revoke file.export
    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    db.records_update(&RecordsUpdateRequest {
        id: rec_ids[0].clone(),
        expected_revision: 0,
        operation_id: "op-post-update-1".to_owned(),
        patch: ReviewPatch {
            status: Some(Status::Approved),
            note: Some("post-update note".to_owned()),
        },
    })
    .expect("update row");
    reg.registry()
        .revoke_grant(&out1.install_id, "file.export", None)
        .expect("revoke");

    // Startup health helper checks 3000ms window
    assert!(evaluate_startup_health(1200, true, false).healthy);
    assert!(evaluate_startup_health(3500, false, false).timed_out);

    // Mature crash >= 60s does NOT trigger fallback
    let mature = record_watchdog_crash(&dr, &reg, &out1.install_id, &out2.active_digest, 65_000)
        .expect("mature crash");
    assert!(!mature.fallback_triggered);

    // Two early crashes < 60s trigger auto code-only fallback and block v1.1 digest
    let c1 = record_watchdog_crash(&dr, &reg, &out1.install_id, &out2.active_digest, 400)
        .expect("crash 1");
    assert!(!c1.fallback_triggered);
    let c2 = record_watchdog_crash(&dr, &reg, &out1.install_id, &out2.active_digest, 600)
        .expect("crash 2");
    assert!(c2.fallback_triggered);
    assert_eq!(c2.active_version, "1.0.0");
    assert_eq!(
        c2.blocked_digest.as_deref(),
        Some(out2.active_digest.as_str())
    );

    // Blocked digest cannot be re-installed/updated
    assert!(matches!(
        update_package(
            &dr,
            &reg,
            &UpdateRequest {
                install_id: out1.install_id.clone(),
                package_path: pkg_v2,
                expected_base_digest: None,
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: None,
                storage_ceiling_bytes: None,
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        ),
        Err(InstallerError::DigestBlocked(_))
    ));

    // Post-update DB mutation & grant revocation MUST still be intact!
    let snap = db.compute_totals_snapshot().expect("snap");
    assert_eq!(snap.row_count, 5);
    assert_eq!(snap.mutation_watermark, 1);
    let grants = reg.list_grants(&out1.install_id).expect("grants");
    assert!(
        grants
            .iter()
            .any(|g| g.capability == "file.export" && g.state == GrantScopeState::Revoked)
    );
    assert_eq!(
        grants
            .iter()
            .filter(|g| g.capability == "records.read" && g.state == GrantScopeState::Granted)
            .count(),
        1
    );

    // Manual rollback returns "keep all 5" summary & forward schema enters READ_ONLY_RECOVERY
    let pkg_v3 = h.write_deskpkg(
        "rb-v3.deskpkg",
        &key,
        &app_id,
        "RollbackApp",
        "1.2.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out3 = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v3,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("update v1.2");
    assert_eq!(out3.active_version, "1.2.0");

    let rb = rollback_code_only(&dr, &reg, &out1.install_id, None, true, Some("test"), None)
        .expect("manual rollback");
    assert_eq!(rb.active_version, "1.0.0");
    assert!(rb.summary.contains("keep all 5"));
    let grants_after_rb = reg.list_grants(&out1.install_id).expect("grants rb");
    assert!(
        grants_after_rb
            .iter()
            .any(|g| g.capability == "file.export" && g.state == GrantScopeState::Revoked)
    );

    assert!(matches!(
        rollback_code_only(&dr, &reg, &out1.install_id, None, true, None, Some(99)),
        Err(InstallerError::ReadOnlyRecovery(_))
    ));
}

#[test]
fn test_preflight_locks_reconcile_retention_backup_uninstall_and_repair() {
    let h = TempHarness::new("lifecycle");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(40);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "life-v1.deskpkg",
        &key,
        &app_id,
        "LifeApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    // Interrupted first install cleanup via reconcile
    let mut paused_req = install_req(pkg_v1.clone(), h.apps_dir.clone());
    paused_req.pause_at_state = Some("CHECKPOINTED".to_owned());
    assert!(matches!(
        install_package(&dr, &reg, &paused_req),
        Err(InstallerError::PausedAtState(_))
    ));
    let rec1 = reconcile_installs(&dr, &reg, None, false).expect("reconcile");
    assert_eq!(rec1.mode, "NORMAL");
    assert!(reg.list_all_installs().expect("list").is_empty());

    // Preflight disk formula check
    let required_bytes = compute_install_space_requirement(&dr, None, 1024, 0);
    assert!(required_bytes >= 64 * 1024 * 1024);
    assert!(matches!(
        check_free_space(&dr, None, 0, required_bytes, Some(1024), None),
        Err(InstallerError::DiskSpaceInsufficient(_))
    ));

    // Real install + sibling install
    let out1 = install_package(&dr, &reg, &install_req(pkg_v1.clone(), h.apps_dir.clone()))
        .expect("install 1");
    let sibling_pkg = h.write_deskpkg(
        "sibling.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "SiblingApp",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let sibling = install_package(&dr, &reg, &install_req(sibling_pkg, h.apps_dir.clone()))
        .expect("sibling install");

    let ids = seed_sample_rows(&dr, &out1.install_id, 6);
    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    let backup_path = dr
        .app_backup_path(&out1.install_id, "pre-edit")
        .expect("backup path");
    create_verified_backup(&db, &backup_path, "pre-edit", true).expect("backup");
    let external_backup_path = h.root.join("external-backup.sqlite");
    fs::copy(&backup_path, &external_backup_path).expect("copy external backup");

    // Mutate records so rescue snapshot & selective repair see changes
    for (idx, rid) in ids.iter().take(4).enumerate() {
        db.records_update(&RecordsUpdateRequest {
            id: rid.clone(),
            expected_revision: 0,
            operation_id: format!("op-edit-{idx}"),
            patch: ReviewPatch {
                status: Some(Status::Approved),
                note: Some(format!("edited {idx}")),
            },
        })
        .expect("mutate");
    }
    let repair = selective_repair_inspect(&dr, &reg, &out1.install_id, 1, 2).expect("repair");
    assert_eq!(repair.affected_count, 2);
    assert_eq!(repair.preserved_valid_later_count, 2);

    // Rescue-first restore-backup
    let restored =
        restore_backup(&dr, &reg, &out1.install_id, &backup_path, false).expect("restore");
    assert!(restored.rescue_backup_path.is_file());
    assert_eq!(restored.watermark_seq, 0);

    // Lock contention blocks update
    let lock =
        try_acquire_lock(&dr, &out1.install_id, LockMode::ExclusiveMaintenance).expect("lock");
    let pkg_v2 = h.write_deskpkg(
        "life-v2.deskpkg",
        &key,
        &app_id,
        "LifeApp",
        "1.1.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    assert!(matches!(
        update_package(
            &dr,
            &reg,
            &UpdateRequest {
                install_id: out1.install_id.clone(),
                package_path: pkg_v2.clone(),
                expected_base_digest: None,
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: None,
                storage_ceiling_bytes: None,
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        ),
        Err(InstallerError::LockHeld(_))
    ));
    drop(lock);

    // Pin v1.0, upgrade through v1.1 -> v1.2 -> v1.3, then test retention + lease + ceiling conflict
    reg.pin_digest(&out1.install_id, &out1.active_digest, "1.0.0", "keep-v1")
        .expect("pin v1");
    assert!(matches!(
        update_package(
            &dr,
            &reg,
            &UpdateRequest {
                install_id: out1.install_id.clone(),
                package_path: pkg_v2.clone(),
                expected_base_digest: None,
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: None,
                storage_ceiling_bytes: Some(1),
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        ),
        Err(InstallerError::StorageCeilingConflict(_))
    ));
    let out2 = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v2,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("v1.1");
    for (v, fname) in [
        ("1.2.0", "life-v3.deskpkg"),
        ("1.3.0", "life-v4.deskpkg"),
        ("1.4.0", "life-v5.deskpkg"),
    ] {
        let p = h.write_deskpkg(
            fname,
            &key,
            &app_id,
            "LifeApp",
            v,
            vec![Capability::RecordsRead, Capability::RecordsWrite],
            default_compat(),
            ">=0.1.0 <0.2.0",
            1,
            None,
        );
        update_package(
            &dr,
            &reg,
            &UpdateRequest {
                install_id: out1.install_id.clone(),
                package_path: p,
                expected_base_digest: None,
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: None,
                storage_ceiling_bytes: None,
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        )
        .expect("upgrade");
    }

    // Hold a session lease on v1.1 so retention skips deleting it
    let lease_id = reg
        .acquire_session_lease(
            &out1.install_id,
            &out2.active_digest,
            std::process::id(),
            10_000,
        )
        .expect("lease");
    let ret = prune_install_artifacts(&dr, &reg, &out1.install_id, 2, 5, None).expect("retain");
    assert!(ret.retained_versions.contains(&out1.active_digest));
    assert!(ret.retained_versions.contains(&out2.active_digest));
    assert!(matches!(
        prune_install_artifacts(&dr, &reg, &out1.install_id, 2, 5, Some(1)),
        Err(InstallerError::StorageCeilingConflict(_))
    ));
    reg.release_session_lease(&lease_id).expect("release lease");

    // Reconcile mismatch in tx_journal -> READ_ONLY_RECOVERY
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: "orphan-probation".to_owned(),
        install_id: out1.install_id.clone(),
        state: TxState::Probation,
        old_digest: Some(out1.active_digest.clone()),
        new_digest: "deadbeef".repeat(8),
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: None,
        migration_id: None,
        error_detail: None,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
    })
    .expect("inject probation mismatch");
    let rec2 = reconcile_installs(&dr, &reg, Some(&out1.install_id), false).expect("reconcile ro");
    assert_eq!(rec2.mode, "READ_ONLY_RECOVERY");

    // Launcher recreate + uninstall (retaining data) + rebind + delete-app-data (sibling safe)
    let launcher_rep = recreate_launcher(&reg, &out1.install_id, Some(&h.apps_dir), None)
        .expect("recreate launcher");
    assert!(launcher_rep.launcher_bundle_path.is_some());

    let uninst = uninstall_app(&dr, &reg, &out1.install_id, false, Some(&h.apps_dir))
        .expect("uninstall retain");
    assert!(uninst.data_retained);
    assert!(dr.app_db_path(&out1.install_id).expect("db").exists());

    let mut rebind_req = install_req(pkg_v1.clone(), h.apps_dir.clone());
    rebind_req.install_id = Some(out1.install_id.clone());
    rebind_req.rebind_retained_data = true;
    let rebound = install_package(&dr, &reg, &rebind_req).expect("rebind");
    assert_eq!(rebound.install_id, out1.install_id);
    assert_eq!(
        AppDatabase::open(&dr, &out1.install_id)
            .expect("db")
            .compute_totals_snapshot()
            .expect("snap")
            .row_count,
        6
    );

    let indexed = reindex_runtime(&dr, &reg).expect("reindex");
    assert!(indexed.contains(&out1.install_id));
    assert!(indexed.contains(&sibling.install_id));

    let deleted = delete_app_data(&dr, &reg, &out1.install_id, true, Some(&h.apps_dir))
        .expect("delete app data");
    assert!(deleted.data_deleted);
    assert!(!dr.app_root_dir(&out1.install_id).expect("root").exists());
    // Sibling completely untouched!
    assert!(
        dr.app_root_dir(&sibling.install_id)
            .expect("sib root")
            .exists()
    );

    // restore-external-backup into fresh data root
    let dr_b = DataRoot::from_path(h.root.join("data_root_b")).expect("dr_b");
    let reg_b = InstallerRegistry::open(&dr_b).expect("reg_b");
    let ext = restore_external_backup(
        &dr_b,
        &reg_b,
        &pkg_v1,
        &external_backup_path,
        true,
        None,
        Some(&h.apps_dir),
    )
    .expect("restore external");
    assert_eq!(
        AppDatabase::open(&dr_b, &ext.install_id)
            .expect("db_b")
            .compute_totals_snapshot()
            .expect("snap")
            .row_count,
        6
    );
}

#[test]
fn test_3way_export_canary_guard_and_offline_source_export() {
    let h = TempHarness::new("exports");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(55);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "exp-v1.deskpkg",
        &key,
        &app_id,
        "ExportApp",
        "1.0.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install");

    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    db.seed_records(&[SeedRecord {
        id: "rec-secret-1".to_owned(),
        external_id: Some("ext-1".to_owned()),
        category: "travel".to_owned(),
        amount_minor: 4200,
        currency: "USD".to_owned(),
        status: Status::Approved,
        note: "=SUM(1,1) CANARY_ROW_SECRET_XYZ".to_owned(),
        source_fields_json: "{}".to_owned(),
    }])
    .expect("seed");

    // 1. CSV export neutralizes spreadsheet formula injection
    let csv_path = h.root.join("records.csv");
    let written = export_csv_direct_for_tests(&dr, &out1.install_id, &csv_path, Some("travel"))
        .expect("csv export");
    assert_eq!(written, 1);
    let csv_body = fs::read_to_string(&csv_path).expect("read csv");
    assert!(csv_body.contains("'=SUM(1,1)"));

    // 2. Package export writes 0 DB rows, preserves signed envelope, blocks canary leaks
    let shared_pkg = h.root.join("shared.deskpkg");
    let preview_json = h.root.join("preview.json");
    let pkg_rep = export_package(
        &dr,
        &reg,
        &out1.install_id,
        &shared_pkg,
        Some(&preview_json),
        None,
        &[],
        None,
        false,
        false,
    )
    .expect("export package");
    assert_eq!(pkg_rep.selected_rows_count, 0);
    assert!(pkg_rep.canary_clean);
    let verified_shared = read_and_verify_deskpkg_file(&shared_pkg).expect("verify shared");
    assert_eq!(verified_shared.release_digest, out1.active_digest);

    // Extra source containing canary fails CANARY_LEAK_DETECTED and does not write output
    let leaky_src = h.root.join("leaky.js");
    fs::write(&leaky_src, "const s = 'CANARY_ROW_SECRET_XYZ';\n").expect("write leaky");
    let blocked_pkg = h.root.join("blocked.deskpkg");
    assert!(matches!(
        export_package(
            &dr,
            &reg,
            &out1.install_id,
            &blocked_pkg,
            None,
            Some(&leaky_src),
            &["CANARY_ROW_SECRET_XYZ".to_owned()],
            None,
            true,
            false,
        ),
        Err(InstallerError::CanaryLeakDetected(_))
    ));
    assert!(!blocked_pkg.exists());

    // 3. Source export materializes clean offline-buildable project (if template dir resolves)
    let src_dir = h.root.join("exported-source");
    let src_rep = export_source(
        &dr,
        &reg,
        &out1.install_id,
        &src_dir,
        &["CANARY_ROW_SECRET_XYZ".to_owned()],
    )
    .expect("export source");
    assert!(src_rep.canary_clean);
    assert!(src_dir.join("Cargo.toml").is_file());
    assert!(src_dir.join("Cargo.lock").is_file());
    assert!(src_dir.join("package.json").is_file());
    assert!(src_dir.join("app/spec.json").is_file());
    assert!(src_dir.join("manifest.template.json").is_file());

    // Verify offline cargo check & test inside the exported source dir!
    let cargo_status = Command::new("cargo")
        .args(["test", "--locked", "--offline"])
        .current_dir(&src_dir)
        .status()
        .expect("run cargo test offline");
    assert!(cargo_status.success());
}

#[test]
fn test_cli_subcommands_out_json_and_recovery_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_antropic-installer");
    let h = TempHarness::new("cli");
    let key = deterministic_key(77);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "cli-v1.deskpkg",
        &key,
        &app_id,
        "CliApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2 = h.write_deskpkg(
        "cli-v2.deskpkg",
        &key,
        &app_id,
        "CliApp",
        "1.1.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let out_install = h.root.join("install.json");
    let st = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "--out-json",
            out_install.to_str().expect("str"),
            "install",
            "--package",
            pkg_v1.to_str().expect("str"),
            "--applications-dir",
            h.apps_dir.to_str().expect("str"),
            "--approve",
        ])
        .status()
        .expect("run install");
    assert!(st.success());
    let install_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_install).expect("read json")).expect("json");
    let iid = install_json["installId"].as_str().expect("installId");

    let out_upd = h.root.join("update.json");
    let st_upd = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "--out-json",
            out_upd.to_str().expect("str"),
            "update",
            "--install-id",
            iid,
            "--package",
            pkg_v2.to_str().expect("str"),
            "--approve",
        ])
        .status()
        .expect("run update");
    assert!(st_upd.success());

    let out_status = h.root.join("status.json");
    let st_status = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "--out-json",
            out_status.to_str().expect("str"),
            "status",
            "--install-id",
            iid,
        ])
        .status()
        .expect("run status");
    assert!(st_status.success());
    let status_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_status).expect("read status")).expect("json");
    assert_eq!(status_json["activeVersion"], "1.1.0");
    assert_eq!(status_json["mode"], "NORMAL");
    assert_eq!(status_json["grants"].as_array().expect("grants").len(), 2);

    // Non-zero recovery failure STILL writes --out-json with READ_ONLY_RECOVERY
    let out_rb_fail = h.root.join("rb_fail.json");
    let st_rb_fail = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "--out-json",
            out_rb_fail.to_str().expect("str"),
            "rollback",
            "--install-id",
            iid,
            "--simulate-forward-schema-version",
            "99",
        ])
        .status()
        .expect("run rollback fail");
    assert!(!st_rb_fail.success());
    let rb_fail_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_rb_fail).expect("read rb fail"))
            .expect("json");
    assert_eq!(rb_fail_json["mode"], "READ_ONLY_RECOVERY");

    // share-disclosure, uninstall-studio, and sign-and-install --keychain-locked
    let st_share = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "share-disclosure",
        ])
        .output()
        .expect("share-disclosure");
    assert!(st_share.status.success());
    let share_json: serde_json::Value = serde_json::from_slice(&st_share.stdout).expect("json");
    assert_eq!(share_json["requiresCompatibleRuntime"], true);
    assert_eq!(share_json["recipientChoosesOwnModel"], true);

    let st_studio = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "uninstall-studio",
        ])
        .output()
        .expect("uninstall-studio");
    assert!(st_studio.status.success());
    let studio_json: serde_json::Value = serde_json::from_slice(&st_studio.stdout).expect("json");
    assert_eq!(studio_json["userStoresPreserved"], true);

    let locked_out = Command::new(bin)
        .args([
            "--data-root",
            h.data_root_path.to_str().expect("str"),
            "sign-and-install",
            "--dir",
            h.root.to_str().expect("str"),
            "--keychain-locked",
        ])
        .output()
        .expect("sign-and-install locked");
    assert!(!locked_out.status.success());
}

#[test]
fn test_update_pause_at_committed_without_sigkill_preserves_committed_journal() {
    let h = TempHarness::new("pause-committed");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(88);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "pause-v1.deskpkg",
        &key,
        &app_id,
        "PauseApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2 = h.write_deskpkg(
        "pause-v2.deskpkg",
        &key,
        &app_id,
        "PauseApp",
        "1.1.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    // Fresh install with --pause-at-state COMMITTED preserves ACTIVE + COMMITTED
    let mut fresh_req = install_req(pkg_v1, h.apps_dir.clone());
    let fresh_iid = Uuid::new_v4().to_string();
    fresh_req.install_id = Some(fresh_iid.clone());
    fresh_req.pause_at_state = Some("COMMITTED".to_owned());
    assert!(matches!(
        install_package(&dr, &reg, &fresh_req),
        Err(InstallerError::PausedAtState(_))
    ));
    let inst_after_fresh = reg
        .get_install(&fresh_iid)
        .expect("get install")
        .expect("install exists");
    assert_eq!(inst_after_fresh.install_state, "ACTIVE");
    assert_eq!(inst_after_fresh.active_version.as_deref(), Some("1.0.0"));
    let tx_after_fresh = reg
        .latest_tx_journal(&fresh_iid)
        .expect("latest tx")
        .expect("tx exists");
    assert_eq!(tx_after_fresh.state, TxState::Committed);

    // Update with --pause-at-state COMMITTED without SIGKILL preserves tx_journal.state == COMMITTED
    let v2_verified = read_and_verify_deskpkg_file(&pkg_v2).expect("verify v2");
    let upd_res = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: fresh_iid.clone(),
            package_path: pkg_v2,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: Some("COMMITTED".to_owned()),
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    );
    assert!(matches!(upd_res, Err(InstallerError::PausedAtState(_))));

    let inst_after_upd = reg
        .get_install(&fresh_iid)
        .expect("get install")
        .expect("install exists");
    assert_eq!(inst_after_upd.install_state, "ACTIVE");
    assert_eq!(inst_after_upd.active_version.as_deref(), Some("1.1.0"));
    assert_eq!(
        inst_after_upd.active_digest.as_deref(),
        Some(v2_verified.release_digest.as_str())
    );
    let tx_after_upd = reg
        .latest_tx_journal(&fresh_iid)
        .expect("latest tx")
        .expect("tx exists");
    assert_eq!(tx_after_upd.state, TxState::Committed);

    let rec = reconcile_installs(&dr, &reg, Some(&fresh_iid), false).expect("reconcile");
    assert_eq!(rec.mode, "NORMAL");
    let tx_after_rec = reg
        .latest_tx_journal(&fresh_iid)
        .expect("latest tx")
        .expect("tx exists");
    assert_eq!(tx_after_rec.state, TxState::Committed);
}

#[test]
fn test_export_canary_ignores_boilerplate_notes_and_catches_real_leaks() {
    let h = TempHarness::new("export-canary-notes");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(91);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "notes-v1.deskpkg",
        &key,
        &app_id,
        "NotesApp",
        "1.0.0",
        vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileExport,
        ],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install");

    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    let boilerplate_notes = [
        "records",
        "approved",
        "hold",
        "category",
        "amountMinor",
        "review-table",
        "reviewerNote",
    ];
    let mut seeds: Vec<SeedRecord> = boilerplate_notes
        .iter()
        .enumerate()
        .map(|(i, note)| SeedRecord {
            id: format!("rec-bp-{i}"),
            external_id: None,
            category: "travel".to_owned(),
            amount_minor: 1000,
            currency: "USD".to_owned(),
            status: Status::Approved,
            note: (*note).to_owned(),
            source_fields_json: "{}".to_owned(),
        })
        .collect();
    seeds.push(SeedRecord {
        id: "rec-canary-db".to_owned(),
        external_id: None,
        category: "travel".to_owned(),
        amount_minor: 2000,
        currency: "USD".to_owned(),
        status: Status::Hold,
        note: "CANARY_DB_LEAK_TOKEN_99".to_owned(),
        source_fields_json: "{}".to_owned(),
    });
    seeds.push(SeedRecord {
        id: "rec-sensitive-vendor".to_owned(),
        external_id: None,
        category: "travel".to_owned(),
        amount_minor: 3000,
        currency: "USD".to_owned(),
        status: Status::Hold,
        note: "Confidential Vendor X".to_owned(),
        source_fields_json: "{}".to_owned(),
    });
    db.seed_records(&seeds).expect("seed records");

    // Clean export-package succeeds with 0 rows and no false-positive on "records" etc.
    let shared_pkg = h.root.join("clean-shared.deskpkg");
    let pkg_rep = export_package(
        &dr,
        &reg,
        &out1.install_id,
        &shared_pkg,
        None,
        None,
        &[],
        None,
        false,
        false,
    )
    .expect("export package must ignore boilerplate notes");
    assert_eq!(pkg_rep.selected_rows_count, 0);
    assert!(pkg_rep.canary_clean);

    // Clean export-source succeeds too
    let src_dir = h.root.join("clean-source");
    let src_rep = export_source(&dr, &reg, &out1.install_id, &src_dir, &[])
        .expect("export source must ignore boilerplate notes");
    assert!(src_rep.canary_clean);

    // Auto-collected DB CANARY token leaked in --extra-source triggers CANARY_LEAK_DETECTED
    let leaky_canary_src = h.root.join("leaky_canary.js");
    fs::write(
        &leaky_canary_src,
        "const tok = 'CANARY_DB_LEAK_TOKEN_99';\n",
    )
    .expect("write");
    let blocked_pkg_1 = h.root.join("blocked1.deskpkg");
    assert!(matches!(
        export_package(
            &dr,
            &reg,
            &out1.install_id,
            &blocked_pkg_1,
            None,
            Some(&leaky_canary_src),
            &[],
            None,
            true,
            false,
        ),
        Err(InstallerError::CanaryLeakDetected(_))
    ));
    assert!(!blocked_pkg_1.exists());

    // Realistic non-CANARY sensitive DB note leaked in --extra-source triggers CANARY_LEAK_DETECTED
    let leaky_vendor_src = h.root.join("leaky_vendor.js");
    fs::write(&leaky_vendor_src, "const v = 'Confidential Vendor X';\n").expect("write");
    let blocked_pkg_2 = h.root.join("blocked2.deskpkg");
    assert!(matches!(
        export_package(
            &dr,
            &reg,
            &out1.install_id,
            &blocked_pkg_2,
            None,
            Some(&leaky_vendor_src),
            &[],
            None,
            true,
            false,
        ),
        Err(InstallerError::CanaryLeakDetected(_))
    ));
    assert!(!blocked_pkg_2.exists());
}

#[test]
fn test_export_package_golden_csv_review_with_sbom_cdx_json() {
    let golden_pkg = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("templates")
        .join("csv-review")
        .join("dist")
        .join("csv-review-1.0.0.deskpkg");
    assert!(
        golden_pkg.is_file(),
        "golden csv-review-1.0.0.deskpkg missing at '{}'",
        golden_pkg.display()
    );

    let h = TempHarness::new("golden-sbom-export");
    let dr = h.data_root();
    let reg = h.registry();

    let out = install_package(&dr, &reg, &install_req(golden_pkg, h.apps_dir.clone()))
        .expect("install golden csv-review");
    let exported = h.root.join("golden-exported.deskpkg");
    let rep = export_package(
        &dr,
        &reg,
        &out.install_id,
        &exported,
        None,
        None,
        &[],
        None,
        false,
        false,
    )
    .expect("export golden csv-review package with sbom.cdx.json");
    assert!(rep.canary_clean);
    assert_eq!(rep.selected_rows_count, 0);
    assert_eq!(rep.release_digest, out.active_digest);

    let verified = read_and_verify_deskpkg_file(&exported).expect("verify exported golden pkg");
    assert_eq!(verified.release_digest, out.active_digest);
    assert!(verified.files.contains_key("sbom.cdx.json"));
}

#[test]
fn test_reconcile_scoped_by_install_id_preserves_other_staging() {
    let h = TempHarness::new("reconcile-scoped-staging");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(92);

    let pkg_a = h.write_deskpkg(
        "rec-a.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "RecAppA",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_b = h.write_deskpkg(
        "rec-b.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "RecAppB",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let inst_a = install_package(&dr, &reg, &install_req(pkg_a.clone(), h.apps_dir.clone()))
        .expect("install A");
    let inst_b = install_package(&dr, &reg, &install_req(pkg_b.clone(), h.apps_dir.clone()))
        .expect("install B");

    let staged_a = stage_package(&dr, &pkg_a, "txn-scoped-a").expect("stage A");
    let staged_b = stage_package(&dr, &pkg_b, "txn-scoped-b").expect("stage B");
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: "txn-scoped-a".to_owned(),
        install_id: inst_a.install_id.clone(),
        state: TxState::ReceivedVerified,
        old_digest: Some(inst_a.active_digest.clone()),
        new_digest: staged_a.release_digest,
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: None,
        migration_id: None,
        error_detail: None,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
    })
    .expect("journal A");
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: "txn-scoped-b".to_owned(),
        install_id: inst_b.install_id.clone(),
        state: TxState::ReceivedVerified,
        old_digest: Some(inst_b.active_digest.clone()),
        new_digest: staged_b.release_digest,
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: None,
        migration_id: None,
        error_detail: None,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
    })
    .expect("journal B");

    let rep_a =
        reconcile_installs(&dr, &reg, Some(&inst_a.install_id), false).expect("reconcile A");
    assert_eq!(rep_a.mode, "NORMAL");
    assert!(!staged_a.staged_dir.exists());
    assert!(
        staged_b.staged_dir.exists(),
        "scoped reconcile for A must not delete B's staging directory"
    );

    let rep_all = reconcile_installs(&dr, &reg, None, false).expect("reconcile all");
    assert_eq!(rep_all.mode, "NORMAL");
    assert!(!staged_b.staged_dir.exists());
}

#[test]
fn test_reconcile_preserves_preview_eval_edit_compile_and_live_tmp_txn() {
    let h = TempHarness::new("reconcile-staging-prefixes");
    let dr = h.data_root();
    let reg = h.registry();
    let staging = dr.staging_dir();
    fs::create_dir_all(&staging).unwrap();

    let preview_dir = staging.join("preview-1234");
    let eval_dir = staging.join("eval-5678");
    let edit_dir = staging.join("edit-compile-9999");
    let custom_dir = staging.join("other-tool-dir");
    let live_tmp = staging.join(format!(".tmp-txn-live-{}", std::process::id()));
    let dead_tmp = staging.join(".tmp-txn-dead-99999999");
    let orphan_txn = staging.join("txn-orphan-abc");

    for d in [
        &preview_dir,
        &eval_dir,
        &edit_dir,
        &custom_dir,
        &live_tmp,
        &dead_tmp,
        &orphan_txn,
    ] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("marker.txt"), b"keep").unwrap();
    }

    let rep = reconcile_installs(&dr, &reg, None, false).expect("reconcile all");
    assert_eq!(rep.mode, "NORMAL");
    assert!(preview_dir.is_dir(), "preview-* must be preserved");
    assert!(eval_dir.is_dir(), "eval-* must be preserved");
    assert!(edit_dir.is_dir(), "edit-compile-* must be preserved");
    assert!(custom_dir.is_dir(), "non-txn dir must be preserved");
    assert!(live_tmp.is_dir(), "live PID .tmp-txn-* must be preserved");
    assert!(!dead_tmp.exists(), "dead PID .tmp-txn-* must be cleaned");
    assert!(!orphan_txn.exists(), "orphaned txn-* must be cleaned");
}

#[test]
fn test_collision_safe_bundle_projection_and_uninstall_isolation() {
    let h = TempHarness::new("collision-safe-bundle");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(95);

    let pkg_a = h.write_deskpkg(
        "col-a.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "Supplier Review",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_b = h.write_deskpkg(
        "col-b.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "Supplier Review",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let out_a =
        install_package(&dr, &reg, &install_req(pkg_a, h.apps_dir.clone())).expect("install A");
    let out_b =
        install_package(&dr, &reg, &install_req(pkg_b, h.apps_dir.clone())).expect("install B");

    let bundle_a = out_a.launcher_bundle_path.clone().expect("bundle A");
    let bundle_b = out_b.launcher_bundle_path.clone().expect("bundle B");
    assert_eq!(bundle_a.file_name().unwrap(), "Supplier Review.app");
    let expected_b = format!("Supplier Review-{}.app", &out_b.install_id[..8]);
    assert_eq!(bundle_b.file_name().unwrap().to_str().unwrap(), expected_b);

    let rec_a = reg.get_install(&out_a.install_id).unwrap().unwrap();
    let rec_b = reg.get_install(&out_b.install_id).unwrap().unwrap();
    assert_eq!(
        rec_a.launcher_path.as_deref(),
        Some(bundle_a.to_string_lossy().as_ref())
    );
    assert_eq!(
        rec_b.launcher_path.as_deref(),
        Some(bundle_b.to_string_lossy().as_ref())
    );

    let plist_a = bundle_a.join("Contents/Info.plist");
    assert_eq!(
        antropic_installer::recovery::read_plist_string_value(&plist_a, "AntropicInstallId")
            .as_deref(),
        Some(out_a.install_id.as_str())
    );
    assert_eq!(
        antropic_installer::recovery::read_plist_string_value(&plist_a, "AntropicDataRoot")
            .as_deref(),
        Some(dr.root().to_string_lossy().as_ref())
    );

    // Uninstalling B must remove ONLY B's disambiguated bundle and leave A intact
    let uninst_b = antropic_installer::recovery::uninstall_app(
        &dr,
        &reg,
        &out_b.install_id,
        false,
        Some(&h.apps_dir),
    )
    .expect("uninstall B");
    assert!(uninst_b.launcher_removed);
    assert!(!bundle_b.exists());
    assert!(bundle_a.is_dir());

    // Legacy NULL launcher_path fallback finds A by AntropicInstallId
    reg.registry()
        .set_launcher_path(&out_a.install_id, None)
        .unwrap();
    let found_a = antropic_installer::recovery::find_existing_bundle_for_install(
        &h.apps_dir,
        &out_a.install_id,
    );
    assert_eq!(found_a, Some(bundle_a));
}

#[test]
fn test_failed_probation_install_aborts_journal_and_does_not_corrupt_subsequent_install() {
    use std::os::unix::fs::PermissionsExt;

    let h = TempHarness::new("failed_probation_abort");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(96);
    let iid = Uuid::new_v4().hyphenated().to_string();

    let pkg_v1 = h.write_deskpkg(
        "probation-v1.deskpkg",
        &key,
        &Uuid::new_v4().to_string(),
        "Probation Retry App",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let bad_host = h.root.join("failing-host-bin");
    fs::write(
        &bad_host,
        "#!/bin/sh\necho 'simulated probation fail' >&2\nexit 2\n",
    )
    .expect("write bad host");
    fs::set_permissions(&bad_host, fs::Permissions::from_mode(0o755)).expect("chmod bad host");

    let mut fail_req = install_req(pkg_v1.clone(), h.apps_dir.clone());
    fail_req.install_id = Some(iid.clone());
    fail_req.host_bin = Some(bad_host);
    let err = install_package(&dr, &reg, &fail_req).expect_err("bad host must fail probation");
    assert!(matches!(err, InstallerError::ProbationFailed(_)));

    let journal = reg
        .latest_tx_journal(&iid)
        .expect("read journal")
        .expect("tx_journal entry recorded");
    assert_eq!(journal.state, TxState::Aborted);
    assert!(
        journal
            .error_detail
            .as_deref()
            .is_some_and(|d| d.contains("PROBATION_FAILED"))
    );
    assert!(
        reg.get_install(&iid).expect("get_install").is_none(),
        "failed fresh install must clean up incomplete installs row"
    );

    // Subsequent clean install for the same install_id must stay ACTIVE after reconcile
    let mut ok_req = install_req(pkg_v1, h.apps_dir.clone());
    ok_req.install_id = Some(iid.clone());
    let out = install_package(&dr, &reg, &ok_req).expect("clean retry install");
    assert_eq!(out.install_id, iid);

    let rep = reconcile_installs(&dr, &reg, Some(&iid), false).expect("reconcile after retry");
    assert_eq!(rep.mode, "NORMAL");
    assert_eq!(
        reg.get_install(&iid)
            .expect("get_install after reconcile")
            .expect("install exists")
            .install_state,
        "ACTIVE"
    );
}

#[test]
fn test_reconcile_ignores_stale_probation_older_than_committed_and_preserves_crash_recovery() {
    let h = TempHarness::new("reconcile_rowid_order");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(97);
    let app_id = Uuid::new_v4().to_string();
    let iid = Uuid::new_v4().hyphenated().to_string();

    let pkg_v1 = h.write_deskpkg(
        "reconcile-v1.deskpkg",
        &key,
        &app_id,
        "Reconcile Order App",
        "1.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2 = h.write_deskpkg(
        "reconcile-v2.deskpkg",
        &key,
        &app_id,
        "Reconcile Order App",
        "2.0.0",
        vec![Capability::RecordsRead],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    // 1. Pre-existing orphaned PROBATION row (older rowid) before a healthy COMMITTED install
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: "txn-stale-precommit".to_owned(),
        install_id: iid.clone(),
        state: TxState::Probation,
        old_digest: None,
        new_digest: "aa".repeat(32),
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: None,
        migration_id: None,
        error_detail: None,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
    })
    .expect("seed stale pre-commit probation row");

    let mut req = install_req(pkg_v1, h.apps_dir.clone());
    req.install_id = Some(iid.clone());
    let out_v1 = install_package(&dr, &reg, &req).expect("install v1");

    let rep_normal = reconcile_installs(&dr, &reg, Some(&iid), false).expect("reconcile normal");
    assert_eq!(rep_normal.mode, "NORMAL");
    assert_eq!(
        reg.get_install(&iid).unwrap().unwrap().install_state,
        "ACTIVE"
    );

    // 2. Interrupted PROBATION update AFTER COMMITTED (newer rowid, valid staging + matching old_digest)
    let verified_v2 = read_and_verify_deskpkg_file(&pkg_v2).expect("verify v2");
    let crash_txn = "txn-crash-probation-after-commit";
    let staging_crash = dr.staging_txn_dir(crash_txn).expect("staging dir");
    fs::create_dir_all(&staging_crash).expect("mkdir crash staging");
    fs::write(staging_crash.join("manifest.json"), b"{}").expect("write manifest placeholder");
    reg.upsert_tx_journal(&TxJournalEntry {
        txn_id: crash_txn.to_owned(),
        install_id: iid.clone(),
        state: TxState::Probation,
        old_digest: Some(out_v1.active_digest.clone()),
        new_digest: verified_v2.release_digest.clone(),
        checkpoint_id: None,
        checkpoint_sha256: None,
        mutation_watermark: Some(0),
        migration_id: None,
        error_detail: None,
        created_at: "2026-11-29T00:00:00Z".to_owned(),
        updated_at: "2026-11-29T00:00:00Z".to_owned(),
    })
    .expect("seed post-commit crash probation row");

    let rep_crash = reconcile_installs(&dr, &reg, Some(&iid), false).expect("reconcile crash");
    assert_eq!(rep_crash.mode, "NORMAL");
    assert!(!staging_crash.exists(), "crash staging must be cleaned");
    let latest = reg.latest_tx_journal(&iid).unwrap().unwrap();
    assert_eq!(latest.txn_id, crash_txn);
    assert_eq!(latest.state, TxState::Aborted);
    let inst = reg.get_install(&iid).unwrap().unwrap();
    assert_eq!(inst.install_state, "ACTIVE");
    assert_eq!(
        inst.active_digest.as_deref(),
        Some(out_v1.active_digest.as_str())
    );
}

#[test]
fn test_shell_fallback_strips_psn_and_passes_data_root() {
    use std::os::unix::fs::PermissionsExt;

    let h = TempHarness::new("shell_fallback_hardened");
    let non_default_dr = h.root.join("custom data root's dir");
    fs::create_dir_all(&non_default_dr).expect("create non-default data root");

    let echo_host = h.root.join("echo host.sh");
    fs::write(&echo_host, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").expect("write echo host");
    fs::set_permissions(&echo_host, fs::Permissions::from_mode(0o755)).expect("chmod echo host");

    let iid = Uuid::new_v4().hyphenated().to_string();
    let outcome = antropic_installer::recovery::create_app_bundle_with_options(
        &h.apps_dir,
        &iid,
        "Shell Fallback App",
        &antropic_installer::recovery::AppBundleOptions {
            explicit_launcher_bin: None,
            force_shell_fallback: true,
            data_root: Some(&non_default_dr),
            host_bin: Some(&echo_host),
            icon_icns_bytes: None,
            existing_launcher_path: None,
        },
    )
    .expect("create bundle");

    let bundle_dir = match outcome {
        antropic_installer::recovery::LauncherBundleOutcome::Created(p) => p,
        other => panic!("expected Created bundle, got {other:?}"),
    };
    let launcher_exe = bundle_dir.join("Contents/MacOS/antropic-launcher");
    let script_body = fs::read_to_string(&launcher_exe).expect("read fallback shell script");
    assert!(script_body.starts_with("#!/bin/sh\n"));

    // Launch with -psn_0_12345 and --offline, ANTROPIC_DATA_ROOT unset
    let out_psn = Command::new(&launcher_exe)
        .env_remove("ANTROPIC_DATA_ROOT")
        .args(["-psn_0_12345", "--offline"])
        .output()
        .expect("run fallback launcher with -psn");
    assert!(
        out_psn.status.success(),
        "fallback launcher failed: {}",
        String::from_utf8_lossy(&out_psn.stderr)
    );
    let lines_psn: Vec<String> = String::from_utf8_lossy(&out_psn.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines_psn,
        vec![
            "--mode".to_owned(),
            "guest".to_owned(),
            "--install-id".to_owned(),
            iid.clone(),
            "--data-root".to_owned(),
            non_default_dr.to_string_lossy().into_owned(),
            "--offline".to_owned(),
        ]
    );

    // Launch with 0 arguments
    let out_zero = Command::new(&launcher_exe)
        .env_remove("ANTROPIC_DATA_ROOT")
        .output()
        .expect("run fallback launcher with 0 args");
    assert!(out_zero.status.success());
    let lines_zero: Vec<String> = String::from_utf8_lossy(&out_zero.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines_zero,
        vec![
            "--mode".to_owned(),
            "guest".to_owned(),
            "--install-id".to_owned(),
            iid,
            "--data-root".to_owned(),
            non_default_dr.to_string_lossy().into_owned(),
        ]
    );
}

#[test]
fn test_f18_expected_base_digest_cas_and_concurrent_update_race() {
    let h = TempHarness::new("f18_cas_race");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(101);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "cas-v1.deskpkg",
        &key,
        &app_id,
        "CasApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2a = h.write_deskpkg(
        "cas-v2a.deskpkg",
        &key,
        &app_id,
        "CasApp",
        "1.1.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2b = h.write_deskpkg(
        "cas-v2b.deskpkg",
        &key,
        &app_id,
        "CasApp",
        "1.2.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install v1");
    assert_eq!(out1.mutation_watermark, Some(0));
    let _ids = seed_sample_rows(&dr, &out1.install_id, 3);

    // Mismatched expected_base_digest fails immediately with CasConflict
    let mismatch_err = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v2a.clone(),
            expected_base_digest: Some("0".repeat(64)),
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    );
    assert!(matches!(mismatch_err, Err(InstallerError::CasConflict(_))));

    // Two concurrent threads racing on the same expected_base_digest: exactly one wins, one fails CasConflict (or LockHeld if lock contended)
    let dr_a = h.data_root();
    let dr_b = h.data_root();
    let iid_a = out1.install_id.clone();
    let iid_b = out1.install_id.clone();
    let base_a = out1.active_digest.clone();
    let base_b = out1.active_digest.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier.clone();

    let t1 = std::thread::spawn(move || {
        let reg_a = InstallerRegistry::open(&dr_a).expect("reg a");
        b1.wait();
        update_package(
            &dr_a,
            &reg_a,
            &UpdateRequest {
                install_id: iid_a,
                package_path: pkg_v2a,
                expected_base_digest: Some(base_a),
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: Some(3000),
                storage_ceiling_bytes: None,
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        )
    });
    let t2 = std::thread::spawn(move || {
        let reg_b = InstallerRegistry::open(&dr_b).expect("reg b");
        b2.wait();
        update_package(
            &dr_b,
            &reg_b,
            &UpdateRequest {
                install_id: iid_b,
                package_path: pkg_v2b,
                expected_base_digest: Some(base_b),
                verdict_path: None,
                approve: true,
                deny_new_caps: false,
                rotation_proof_path: None,
                confirm_rotation: false,
                host_bin: None,
                drain_timeout_ms: Some(3000),
                storage_ceiling_bytes: None,
                pause_at_state: None,
                simulate_open_window: false,
                simulate_incompatible_migration: false,
                simulate_free_bytes_shortfall: None,
                host_version: None,
            },
        )
    });

    let r1 = t1.join().expect("join t1");
    let r2 = t2.join().expect("join t2");
    match (&r1, &r2) {
        (Ok(win), Err(InstallerError::CasConflict(_)))
        | (Err(InstallerError::CasConflict(_)), Ok(win)) => {
            assert_eq!(
                win.previous_digest.as_deref(),
                Some(out1.active_digest.as_str())
            );
            assert_eq!(win.mutation_watermark, Some(0));
        }
        other => panic!("expected exactly 1 winner and 1 CasConflict, got {other:?}"),
    }
}

#[test]
fn test_f19_f20_explicit_rollback_validation_restore_metadata_and_rebind_safety() {
    let h = TempHarness::new("f19_f20_recovery");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(102);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "rec-v1.deskpkg",
        &key,
        &app_id,
        "RecApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let pkg_v2 = h.write_deskpkg(
        "rec-v2.deskpkg",
        &key,
        &app_id,
        "RecApp",
        "1.1.0",
        vec![Capability::RecordsRead, Capability::RecordsWrite],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );

    let out1 = install_package(&dr, &reg, &install_req(pkg_v1.clone(), h.apps_dir.clone()))
        .expect("install v1");
    let ids = seed_sample_rows(&dr, &out1.install_id, 3);
    let out2 = update_package(
        &dr,
        &reg,
        &UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_v2.clone(),
            expected_base_digest: Some(out1.active_digest.clone()),
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        },
    )
    .expect("update v2");

    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    let backup_path = dr
        .app_backup_path(&out1.install_id, "pre-note")
        .expect("ckpt");
    let bk_receipt = create_verified_backup(&db, &backup_path, "pre-note", true).expect("backup");

    db.records_update(&RecordsUpdateRequest {
        id: ids[0].clone(),
        expected_revision: 0,
        operation_id: "op-post-upd".to_owned(),
        patch: ReviewPatch {
            status: Some(Status::Hold),
            note: Some("preserved-after-rollback".to_owned()),
        },
    })
    .expect("mutate");

    // Rollback to active digest must fail InvalidInput
    assert!(matches!(
        rollback_code_only(
            &dr,
            &reg,
            &out1.install_id,
            Some(&out2.active_digest),
            false,
            None,
            None,
        ),
        Err(InstallerError::InvalidInput(_))
    ));

    // Rollback to v1 explicitly preserves post-update note & reports mutation_watermark
    let rb = rollback_code_only(
        &dr,
        &reg,
        &out1.install_id,
        Some(&out1.active_digest),
        true,
        Some("f19-explicit"),
        None,
    )
    .expect("explicit rollback");
    assert_eq!(rb.active_digest, out1.active_digest);
    assert_eq!(rb.mutation_watermark, 1);
    let row0 = db.get_record(&ids[0]).expect("get row0").expect("row0");
    assert_eq!(row0.note, "preserved-after-rollback");
    assert_eq!(row0.revision, 1);

    // Rescue-first restore returns rescue_checkpoint_id & totals_by_currency
    let restored =
        restore_backup(&dr, &reg, &out1.install_id, &backup_path, false).expect("restore");
    assert!(restored.rescue_checkpoint_id.starts_with("rescue-"));
    assert_eq!(restored.watermark_seq, bk_receipt.mutation_watermark);
    assert_eq!(restored.totals_by_currency, bk_receipt.totals_by_currency);

    // Uninstall keeping data, then simulate a pre-commit failure during retained-data reinstall:
    // app.sqlite MUST NOT be deleted!
    let uninst = uninstall_app(&dr, &reg, &out1.install_id, false, Some(&h.apps_dir))
        .expect("uninstall keep data");
    assert!(uninst.data_retained);
    let mut failing_rebind = install_req(pkg_v1, h.apps_dir.clone());
    failing_rebind.install_id = Some(out1.install_id.clone());
    failing_rebind.pause_at_state = Some("CHECKPOINTED".to_owned());
    failing_rebind.simulate_free_bytes = Some(1); // triggers DiskSpaceInsufficient pre-commit!
    assert!(matches!(
        install_package(&dr, &reg, &failing_rebind),
        Err(InstallerError::DiskSpaceInsufficient(_))
    ));
    let retained_db_path = dr.app_db_path(&out1.install_id).expect("db path");
    assert!(
        retained_db_path.is_file(),
        "retained app.sqlite must survive pre-commit reinstall failure"
    );
}

#[test]
fn test_f21_export_package_and_source_directory_guard() {
    let h = TempHarness::new("f21_export_hardening");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(103);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "exp-v1.deskpkg",
        &key,
        &app_id,
        "ExportHardened",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::FileExport],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install");

    let pkg_out = h.root.join("exported.deskpkg");
    let exp_rep = export_package(
        &dr,
        &reg,
        &out1.install_id,
        &pkg_out,
        None,
        None,
        &[],
        None,
        false,
        false,
    )
    .expect("export package");
    assert_eq!(exp_rep.archive_sha256.len(), 64);
    assert!(exp_rep.members.contains(&"manifest.json".to_owned()));
    assert!(
        exp_rep
            .members
            .contains(&"META-INF/signature.ed25519".to_owned())
    );

    // Non-empty existing directory MUST be refused by export_source
    let non_empty_dir = h.root.join("existing-downloads");
    fs::create_dir_all(&non_empty_dir).expect("mkdir");
    fs::write(non_empty_dir.join("user-file.txt"), b"do not delete").expect("write");
    let src_err = export_source(&dr, &reg, &out1.install_id, &non_empty_dir, &[]);
    assert!(matches!(src_err, Err(InstallerError::InvalidInput(_))));
    assert!(non_empty_dir.join("user-file.txt").is_file());

    // Fresh directory succeeds with lockfile_sha256 & files list
    let clean_dir = h.root.join("clean-source");
    let src_rep =
        export_source(&dr, &reg, &out1.install_id, &clean_dir, &[]).expect("export source");
    assert_eq!(src_rep.lockfile_sha256.len(), 64);
    assert!(
        src_rep
            .files
            .contains(&"lockfiles/export-lock.json".to_owned())
    );
}

#[test]
fn test_f21_canary_guard_catches_partial_tokens_from_multiword_notes_and_categories() {
    let h = TempHarness::new("f21_canary_partial_tokens");
    let dr = h.data_root();
    let reg = h.registry();
    let key = deterministic_key(104);
    let app_id = Uuid::new_v4().to_string();

    let pkg_v1 = h.write_deskpkg(
        "canary-v1.deskpkg",
        &key,
        &app_id,
        "CanaryApp",
        "1.0.0",
        vec![Capability::RecordsRead, Capability::FileExport],
        default_compat(),
        ">=0.1.0 <0.2.0",
        1,
        None,
    );
    let out1 =
        install_package(&dr, &reg, &install_req(pkg_v1, h.apps_dir.clone())).expect("install");

    let db = AppDatabase::open(&dr, &out1.install_id).expect("db");
    db.seed_records(&[SeedRecord {
        id: "R01".to_owned(),
        external_id: None,
        category: "Ops CANARY_CAT_99 SecretDepartmentX".to_owned(),
        amount_minor: 1500,
        currency: "USD".to_owned(),
        status: Status::New,
        note: "+cmd CANARY_PRIVATE_NOTE_77 CONFIDENTIAL_PROJECT_ALPHA".to_owned(),
        source_fields_json: "{}".to_owned(),
    }])
    .expect("seed canary row");

    for leaked_token in [
        "CANARY_PRIVATE_NOTE_77",
        "CONFIDENTIAL_PROJECT_ALPHA",
        "CANARY_CAT_99",
        "SecretDepartmentX",
    ] {
        let pkg_leak = h.write_deskpkg(
            &format!("leak-{leaked_token}.deskpkg"),
            &key,
            &app_id,
            "CanaryApp",
            "1.0.1",
            vec![Capability::RecordsRead, Capability::FileExport],
            default_compat(),
            ">=0.1.0 <0.2.0",
            1,
            Some((
                "app/leaked.js",
                &format!("const leak = \"{leaked_token}\";"),
            )),
        );
        let mut upd_req = UpdateRequest {
            install_id: out1.install_id.clone(),
            package_path: pkg_leak,
            expected_base_digest: None,
            verdict_path: None,
            approve: true,
            deny_new_caps: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            host_bin: None,
            drain_timeout_ms: None,
            storage_ceiling_bytes: None,
            pause_at_state: None,
            simulate_open_window: false,
            simulate_incompatible_migration: false,
            simulate_free_bytes_shortfall: None,
            host_version: None,
        };
        upd_req.approve = true;
        update_package(&dr, &reg, &upd_req).expect("stage leaky package");

        let pkg_out = h.root.join(format!("out-{leaked_token}.deskpkg"));
        let err = export_package(
            &dr,
            &reg,
            &out1.install_id,
            &pkg_out,
            None,
            None,
            &[],
            None,
            false,
            false,
        )
        .expect_err("partial canary token leak must fail export_package");
        assert!(
            matches!(err, InstallerError::CanaryLeakDetected(_)),
            "expected CanaryLeakDetected for '{leaked_token}', got {err:?}"
        );
        assert!(
            !pkg_out.exists(),
            "failed export must not leave output file for '{leaked_token}'"
        );
    }
}
