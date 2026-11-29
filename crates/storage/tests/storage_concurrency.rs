use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use antropic_contract::{
    Capability, RecordsListRequest, RecordsUpdateRequest, ReviewPatch, Status,
};
use antropic_storage::{
    AppDatabase, DataRoot, InitAppParams, LockMode, RegistryDb, SeedRecord, StorageError,
    acquire_cli_lease, default_digest_hex, default_publisher_key_id, release_cli_lease,
    try_acquire_lock,
};
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("storage_conc_{name}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn multi_window_500_op_cas_dedupe_and_reader_isolation() {
    let td = TestDir::new("500ops");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let registry = RegistryDb::open(&data_root).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let pub_id = default_publisher_key_id();
    let digest = default_digest_hex();

    registry
        .init_app(&InitAppParams {
            install_id: &install_id,
            app_id: &install_id,
            display_name: "Concurrency App",
            publisher_key_id: &pub_id,
            publisher_pubkey_hex: &pub_id,
            active_digest: &digest,
            active_version: "1.0.0",
            data_family: "records",
            capabilities: &[Capability::RecordsRead, Capability::RecordsWrite],
            initial_epoch: 1,
            spec_json: None,
        })
        .unwrap();

    let app_db = Arc::new(AppDatabase::open(&data_root, &install_id).unwrap());

    let mut seeds = Vec::new();
    for i in 0..20 {
        seeds.push(SeedRecord {
            id: format!("row-{i:02}"),
            external_id: Some(format!("ext-{i:02}")),
            category: if i % 2 == 0 {
                "Parts".to_owned()
            } else {
                "Labor".to_owned()
            },
            amount_minor: (i + 1) * 100,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        });
    }
    app_db.seed_records(&seeds).unwrap();

    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader_db = Arc::clone(&app_db);
    let reader_stop = Arc::clone(&stop_reader);
    let reader_handle = thread::spawn(move || {
        let mut reads = 0usize;
        while !reader_stop.load(Ordering::Acquire) {
            let page = reader_db
                .records_list(&RecordsListRequest {
                    category: None,
                    filter_field: None,
                    filter_value: None,
                    cursor: None,
                    limit: 50,
                })
                .expect("reader must never hit SQLITE_BUSY");
            assert_eq!(page.rows.len(), 20);
            assert_eq!(page.filtered_total_minor, "21000");
            reads += 1;
        }
        reads
    });

    // Two concurrent writer threads ("Window A", "Window B") issuing 500 total operations
    let mut writer_handles = Vec::new();
    for win_idx in 0..2 {
        let db = Arc::clone(&app_db);
        writer_handles.push(thread::spawn(move || {
            let mut committed = 0usize;
            let mut rev_conflicts = 0usize;
            let mut op_conflicts = 0usize;
            let mut deduped = 0usize;

            for step in 0..250 {
                let row_idx = if step % 5 == 0 {
                    // Contend on row-00 every 5th op across both windows
                    0
                } else {
                    (win_idx * 10) + (step % 10)
                };
                let row_id = format!("row-{row_idx:02}");
                let cur = db.get_record(&row_id).unwrap().unwrap();
                let op_id = format!("win{win_idx}-step-{step}");

                let req = RecordsUpdateRequest {
                    id: row_id.clone(),
                    expected_revision: cur.revision,
                    patch: ReviewPatch {
                        status: Some(Status::Approved),
                        note: Some(format!("updated by win{win_idx} at step {step}")),
                    },
                    operation_id: op_id.clone(),
                };

                match db.records_update(&req) {
                    Ok(out) => {
                        assert!(!out.deduplicated);
                        committed += 1;
                        // Every 25th committed op: test idempotent retry + operationId payload conflict
                        if step % 25 == 0 {
                            let retry = db.records_update(&req).unwrap();
                            assert!(retry.deduplicated);
                            assert_eq!(retry.row, out.row);
                            deduped += 1;

                            let mismatch = RecordsUpdateRequest {
                                id: row_id,
                                expected_revision: out.row.revision,
                                patch: ReviewPatch {
                                    status: Some(Status::Hold),
                                    note: Some("different payload".to_owned()),
                                },
                                operation_id: op_id,
                            };
                            match db.records_update(&mismatch) {
                                Err(StorageError::OperationConflict(_)) => op_conflicts += 1,
                                other => panic!("expected OperationConflict, got {other:?}"),
                            }
                        }
                    }
                    Err(StorageError::RevisionConflict { current_revision }) => {
                        assert!(current_revision >= cur.revision);
                        rev_conflicts += 1;
                    }
                    Err(e) => panic!("unexpected storage error (no SQLITE_BUSY allowed): {e}"),
                }
            }

            (committed, rev_conflicts, op_conflicts, deduped)
        }));
    }

    let mut total_committed = 0usize;
    let mut total_rev_conflicts = 0usize;
    let mut total_op_conflicts = 0usize;
    let mut total_deduped = 0usize;
    for h in writer_handles {
        let (c, rc, oc, dd) = h.join().unwrap();
        total_committed += c;
        total_rev_conflicts += rc;
        total_op_conflicts += oc;
        total_deduped += dd;
    }

    stop_reader.store(true, Ordering::Release);
    let read_count = reader_handle.join().unwrap();
    assert!(read_count > 0);
    assert_eq!(total_committed + total_rev_conflicts, 500);
    assert!(total_committed >= 400);
    assert!(total_deduped > 0);
    assert_eq!(total_op_conflicts, total_deduped);

    // Close and reopen, verifying exact totals and mutation count match
    drop(app_db);
    let reopened = AppDatabase::open(&data_root, &install_id).unwrap();
    let snap = reopened.compute_totals_snapshot().unwrap();
    assert_eq!(snap.row_count, 20);
    assert_eq!(snap.totals_by_currency.get("USD"), Some(&21_000));
    let mutations = reopened.mutations_since(0).unwrap();
    assert_eq!(mutations.len(), total_committed);
}

#[test]
fn advisory_lock_flock_and_cli_lease_semantics() {
    let td = TestDir::new("locks");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();

    // In-process exclusive flock blocks concurrent exclusive acquire
    let guard = try_acquire_lock(&data_root, &install_id, LockMode::ExclusiveMaintenance).unwrap();
    assert!(matches!(
        try_acquire_lock(&data_root, &install_id, LockMode::ExclusiveMaintenance),
        Err(StorageError::LockHeld(_))
    ));
    guard.release().unwrap();

    // Sequential CLI lease: acquire -> acquire fails -> release -> acquire succeeds
    let lease = acquire_cli_lease(&data_root, &install_id).unwrap();
    assert!(lease.cli_lease);
    assert!(matches!(
        acquire_cli_lease(&data_root, &install_id),
        Err(StorageError::LockHeld(_))
    ));
    assert!(release_cli_lease(&data_root, &install_id).unwrap());
    let _reacquired = acquire_cli_lease(&data_root, &install_id).unwrap();
    release_cli_lease(&data_root, &install_id).unwrap();
}
