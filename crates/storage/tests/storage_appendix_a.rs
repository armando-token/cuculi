use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use antropic_contract::{
    Capability, RecordsListRequest, RecordsUpdateRequest, ReviewPatch, Status,
};
use antropic_storage::{
    AppDatabase, DataRoot, InitAppParams, RegistryDb, SeedRecord, StorageError,
    create_verified_backup, default_digest_hex, default_publisher_key_id, linked_sqlite_info,
    verify_backup_file, verify_backup_for_install,
};
use rusqlite::Connection;
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("storage_appendix_a_{name}_{}", Uuid::new_v4()));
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
fn appendix_a_sqlite_wal_backup_and_code_only_rollback() {
    let info = linked_sqlite_info().unwrap();
    assert!(info.version_number >= 3_051_000);
    assert!(info.wal_reset_fix_verified);
    assert!(!info.source_id.is_empty());

    let td = TestDir::new("main");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();

    let registry = RegistryDb::open(&data_root).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let pub_id = default_publisher_key_id();
    let v1_digest = default_digest_hex();
    let v1_1_digest = "a".repeat(64);

    registry
        .init_app(&InitAppParams {
            install_id: &install_id,
            app_id: &install_id,
            display_name: "CSV Review",
            publisher_key_id: &pub_id,
            publisher_pubkey_hex: &pub_id,
            active_digest: &v1_digest,
            active_version: "1.0.0",
            data_family: "records",
            capabilities: &[
                Capability::RecordsRead,
                Capability::RecordsWrite,
                Capability::FileImport,
                Capability::FileExport,
            ],
            initial_epoch: 1,
            spec_json: None,
        })
        .unwrap();

    let app_db = AppDatabase::open(&data_root, &install_id).unwrap();
    let pragmas = app_db.inspect_pragmas().unwrap();
    assert_eq!(pragmas.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(pragmas.synchronous, 2);
    assert_eq!(pragmas.foreign_keys, 1);
    assert!(pragmas.busy_timeout_ms >= 5000);

    app_db
        .seed_records(&[
            SeedRecord {
                id: "A1".to_owned(),
                external_id: Some("ext-a1".to_owned()),
                category: "Parts".to_owned(),
                amount_minor: 1050,
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
            SeedRecord {
                id: "A2".to_owned(),
                external_id: Some("ext-a2".to_owned()),
                category: "Labor".to_owned(),
                amount_minor: 2000,
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
            SeedRecord {
                id: "A3".to_owned(),
                external_id: Some("ext-a3".to_owned()),
                category: "Parts".to_owned(),
                amount_minor: 525,
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
        ])
        .unwrap();

    let all_page = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(all_page.rows.len(), 3);
    assert_eq!(all_page.filtered_total_minor, "3575");

    let backup_path = data_root
        .app_backup_path(&install_id, "pre-update")
        .unwrap();
    let receipt = create_verified_backup(&app_db, &backup_path, "pre-update", true).unwrap();
    assert!(receipt.verified);
    assert_eq!(receipt.row_count, 3);
    assert_eq!(
        receipt.totals_by_currency.get("USD").map(String::as_str),
        Some("3575")
    );

    // Update registry to v1.1.0
    registry
        .update_active_version(&install_id, Some(&v1_digest), &v1_1_digest, "1.1.0")
        .unwrap();

    // Filter Parts: 2 rows totaling 1575 cents
    let parts_page = app_db
        .records_list(&RecordsListRequest {
            category: Some("Parts".to_owned()),
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(parts_page.rows.len(), 2);
    assert_eq!(parts_page.filtered_total_minor, "1575");

    // Mutate A1 under v1.1
    let updated = app_db
        .records_update(&RecordsUpdateRequest {
            id: "A1".to_owned(),
            expected_revision: 0,
            patch: ReviewPatch {
                status: None,
                note: Some("Saved under v1.1".to_owned()),
            },
            operation_id: "op-appendix-a-1".to_owned(),
        })
        .unwrap();
    assert_eq!(updated.row.note, "Saved under v1.1");
    assert_eq!(updated.row.revision, 1);

    // Code-only rollback to 1.0.0 without touching app.sqlite
    registry
        .update_active_version(&install_id, Some(&v1_1_digest), &v1_digest, "1.0.0")
        .unwrap();
    drop(app_db);

    // Reopen app.sqlite and verify post-update note survived code rollback
    let reopened = AppDatabase::open(&data_root, &install_id).unwrap();
    let install_rec = registry.get_install(&install_id).unwrap().unwrap();
    assert_eq!(install_rec.active_version.as_deref(), Some("1.0.0"));

    let after_page = reopened
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(after_page.rows.len(), 3);
    assert_eq!(after_page.filtered_total_minor, "3575");
    let a1 = reopened.get_record("A1").unwrap().unwrap();
    assert_eq!(a1.note, "Saved under v1.1");
    assert_eq!(a1.revision, 1);

    // Verify pre-update backup still passes independent verification and retains earlier state
    let bkup_report = verify_backup_file(&backup_path, None, None).unwrap();
    assert!(bkup_report.valid);
    assert_eq!(bkup_report.row_count, 3);
    assert_eq!(
        bkup_report
            .totals_by_currency
            .get("USD")
            .map(String::as_str),
        Some("3575")
    );
    assert_eq!(bkup_report.mutation_watermark, receipt.mutation_watermark);

    let bkup_db = AppDatabase::open_path("backup-inspect".to_owned(), backup_path).unwrap();
    let bkup_a1 = bkup_db.get_record("A1").unwrap().unwrap();
    assert_eq!(bkup_a1.note, "");
    assert_eq!(bkup_a1.revision, 0);
}

#[test]
fn multi_currency_totals_and_query_bound_cursor_pagination() {
    let td = TestDir::new("multicur");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let app_db = AppDatabase::open(&data_root, &install_id).unwrap();

    app_db
        .seed_records(&[
            SeedRecord {
                id: "r1".to_owned(),
                external_id: None,
                category: "Travel".to_owned(),
                amount_minor: 3575,
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
            SeedRecord {
                id: "r2".to_owned(),
                external_id: None,
                category: "Travel".to_owned(),
                amount_minor: -525,
                currency: "EUR".to_owned(),
                status: Status::Approved,
                note: "Credit".to_owned(),
                source_fields_json: "{}".to_owned(),
            },
            SeedRecord {
                id: "r3".to_owned(),
                external_id: None,
                category: "Parts".to_owned(),
                amount_minor: 1000,
                currency: "USD".to_owned(),
                status: Status::Hold,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
        ])
        .unwrap();

    // Page 1 of Travel (limit=1) returns only r1 (USD), yet filteredTotalsByCurrency covers BOTH USD and EUR!
    let page1 = app_db
        .records_list(&RecordsListRequest {
            category: Some("Travel".to_owned()),
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 1,
        })
        .unwrap();
    assert_eq!(page1.rows.len(), 1);
    assert_eq!(page1.rows[0].id, "r1");
    assert_eq!(page1.filtered_total_minor, "0");
    let expected_totals: BTreeMap<String, String> = BTreeMap::from([
        ("EUR".to_owned(), "-525".to_owned()),
        ("USD".to_owned(), "3575".to_owned()),
    ]);
    assert_eq!(page1.filtered_totals_by_currency, Some(expected_totals));
    let cursor = page1.next.clone().unwrap();

    // Using cursor with a DIFFERENT category fails
    let cross_cat = app_db.records_list(&RecordsListRequest {
        category: Some("Parts".to_owned()),
        filter_field: None,
        filter_value: None,
        cursor: Some(cursor.clone()),
        limit: 1,
    });
    assert!(cross_cat.is_err());

    // Using cursor with a status filter fails
    let cross_status = app_db.records_list(&RecordsListRequest {
        category: None,
        filter_field: Some("status".to_owned()),
        filter_value: Some("hold".to_owned()),
        cursor: Some(cursor.clone()),
        limit: 1,
    });
    assert!(cross_status.is_err());

    // Using cursor on a DIFFERENT install fails
    let other_id = Uuid::new_v4().hyphenated().to_string();
    let other_db = AppDatabase::open(&data_root, &other_id).unwrap();
    let cross_app = other_db.records_list(&RecordsListRequest {
        category: Some("Travel".to_owned()),
        filter_field: None,
        filter_value: None,
        cursor: Some(cursor.clone()),
        limit: 1,
    });
    assert!(cross_app.is_err());

    // Page 2 with matching category succeeds
    let page2 = app_db
        .records_list(&RecordsListRequest {
            category: Some("Travel".to_owned()),
            filter_field: None,
            filter_value: None,
            cursor: Some(cursor),
            limit: 1,
        })
        .unwrap();
    assert_eq!(page2.rows.len(), 1);
    assert_eq!(page2.rows[0].id, "r2");
    assert!(page2.next.is_none());
}

#[test]
fn backup_string_totals_above_max_safe_integer_and_rejects_uncheckpointed_raw_copy() {
    let td = TestDir::new("backup_guard");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let registry = RegistryDb::open(&data_root).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let pub_id = default_publisher_key_id();
    let digest = default_digest_hex();

    registry
        .init_app(&InitAppParams {
            install_id: &install_id,
            app_id: &install_id,
            display_name: "Backup Guard",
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

    let app_db = AppDatabase::open(&data_root, &install_id).unwrap();
    // 2^53 + 1 = 9_007_199_254_740_993 (exceeds JS Number.MAX_SAFE_INTEGER)
    app_db
        .seed_records(&[SeedRecord {
            id: "BIG1".to_owned(),
            external_id: None,
            category: "Ops".to_owned(),
            amount_minor: 9_007_199_254_740_993,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        }])
        .unwrap();

    let recorded_bak = data_root
        .app_backup_path(&install_id, "recorded-big")
        .unwrap();
    let receipt = create_verified_backup(&app_db, &recorded_bak, "recorded-big", true).unwrap();
    assert_eq!(
        receipt.totals_by_currency.get("USD").map(String::as_str),
        Some("9007199254740993")
    );
    registry
        .record_backup_receipt(&install_id, &receipt)
        .unwrap();

    // Perform an uncheckpointed write in WAL and copy the raw main DB file without -wal
    drop(app_db);
    let raw_copy = td.path().join("raw_copy_missing_wal.sqlite");
    {
        let live_path = data_root.app_db_path(&install_id).unwrap();
        let raw_con = Connection::open(&live_path).unwrap();
        raw_con
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 UPDATE records SET reviewer_note = 'UNCHECKPOINTED_IN_WAL', revision = 1 WHERE id = 'BIG1';",
            )
            .unwrap();
        fs::copy(&live_path, &raw_copy).unwrap();
    }

    // Recorded online backup remains valid even after live app.sqlite advanced
    let ok_rep = verify_backup_for_install(&data_root, &registry, &install_id, &recorded_bak)
        .expect("recorded online backup must stay valid");
    assert_eq!(
        ok_rep.totals_by_currency.get("USD").map(String::as_str),
        Some("9007199254740993")
    );

    // Raw main-file copy missing WAL state MUST be rejected
    let raw_err = verify_backup_for_install(&data_root, &registry, &install_id, &raw_copy)
        .expect_err("uncheckpointed raw copy must be rejected");
    assert!(matches!(raw_err, StorageError::Corruption(_)));
}

#[test]
fn budget_ledger_daily_token_seed_enforces_100k_cap() {
    let td = TestDir::new("budget_seed");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let registry = RegistryDb::open(&data_root).unwrap();
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let pub_id = default_publisher_key_id();
    let digest = default_digest_hex();

    registry
        .init_app(&InitAppParams {
            install_id: &install_id,
            app_id: &install_id,
            display_name: "Budget App",
            publisher_key_id: &pub_id,
            publisher_pubkey_hex: &pub_id,
            active_digest: &digest,
            active_version: "1.0.0",
            data_family: "records",
            capabilities: &[Capability::AiSuggest],
            initial_epoch: 1,
            spec_json: None,
        })
        .unwrap();

    let con = Connection::open(data_root.registry_db_path()).unwrap();
    con.execute(
        "INSERT INTO budget_ledger (
            reservation_id, install_id, entry_kind, work_class, provider, model,
            balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
            tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
        ) VALUES ('seed-1', ?1, 'daily_token_seed', 'seed', 'local', 'broker', 0, 0, NULL, 99950, 0, 1, 'SETTLED', '2026-11-28', '2026-11-28T00:00:00Z', '2026-11-28T00:00:00Z')",
        rusqlite::params![install_id],
    )
    .unwrap();

    // 99,950 + 50 == 100,000 succeeds
    registry
        .check_and_reserve_ai_budget(&install_id, "res-ok", 100, 50, "2026-11-28")
        .unwrap();

    // 99,950 + 50 + 1 > 100,000 fails
    let over_err = registry
        .check_and_reserve_ai_budget(&install_id, "res-over", 100, 1, "2026-11-28")
        .expect_err("exceeding 100,000 seeded+used+estimated tokens must fail");
    assert!(matches!(over_err, StorageError::InvalidData(_)));
}

#[test]
fn registry_v1_migrates_to_v2_preserving_existing_rows() {
    let td = TestDir::new("v1_to_v2_migration");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();

    let install_id = Uuid::new_v4().hyphenated().to_string();
    let digest = default_digest_hex();
    let pub_id = default_publisher_key_id();

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "
            CREATE TABLE installs (
                install_id TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                publisher_key_id TEXT NOT NULL,
                active_digest TEXT,
                previous_digest TEXT,
                active_version TEXT,
                data_family TEXT NOT NULL,
                schema_min_read INTEGER NOT NULL DEFAULT 1,
                schema_write_version INTEGER NOT NULL DEFAULT 1,
                origin TEXT NOT NULL UNIQUE,
                webkit_store_id INTEGER NOT NULL UNIQUE CHECK (webkit_store_id > 0),
                install_state TEXT NOT NULL DEFAULT 'ACTIVE',
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                spec_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                uninstalled_at TEXT
            ) STRICT;
            CREATE TABLE validation_receipts (
                receipt_id TEXT PRIMARY KEY,
                digest TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            ) STRICT;
            CREATE TABLE session_leases (
                lease_id TEXT PRIMARY KEY,
                install_id TEXT NOT NULL,
                digest TEXT NOT NULL,
                pid INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL
            ) STRICT;
            CREATE TABLE repair_jobs (
                job_id TEXT PRIMARY KEY,
                work_class TEXT NOT NULL,
                base_digest TEXT,
                attempts_used INTEGER NOT NULL DEFAULT 0,
                settled_micro_usd INTEGER NOT NULL DEFAULT 0,
                consent_revoked INTEGER NOT NULL DEFAULT 0,
                last_failure_sig TEXT,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ) STRICT;
            PRAGMA user_version = 1;
            ",
        )
        .unwrap();

        con.execute(
            "INSERT INTO installs (
                install_id, app_id, display_name, publisher_key_id, active_digest,
                active_version, data_family, origin, webkit_store_id, install_state,
                capabilities_json, created_at, updated_at
             ) VALUES (?1, ?1, 'Seeded v1 App', ?2, ?3, '1.0.0', 'records', ?4, 1, 'ACTIVE', '[]', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')",
            rusqlite::params![
                install_id,
                pub_id,
                digest,
                format!("antropic-app://{install_id}.localhost")
            ],
        )
        .unwrap();

        con.execute(
            "INSERT INTO validation_receipts (receipt_id, digest, created_at) VALUES ('rcpt-v1', ?1, '2026-11-01T00:00:00Z')",
            rusqlite::params![digest],
        )
        .unwrap();

        con.execute(
            "INSERT INTO session_leases (lease_id, install_id, digest, pid, expires_at_ms, created_at) VALUES ('lease-v1', ?1, ?2, 42, 9999999999999, '2026-11-01T00:00:00Z')",
            rusqlite::params![install_id, digest],
        )
        .unwrap();

        con.execute(
            "INSERT INTO repair_jobs (job_id, work_class, base_digest, attempts_used, settled_micro_usd, consent_revoked, status, updated_at) VALUES ('job-v1', 'template-edit', ?1, 1, 250, 0, 'OPEN', '2026-11-01T00:00:00Z')",
            rusqlite::params![digest],
        )
        .unwrap();
    }

    let registry = RegistryDb::open(&data_root).expect("v1 registry must migrate cleanly to v3");
    let rec = registry
        .get_install(&install_id)
        .unwrap()
        .expect("seeded install row must be preserved");
    assert_eq!(rec.display_name, "Seeded v1 App");
    assert_eq!(rec.active_digest.as_deref(), Some(digest.as_str()));

    let receipts = registry.list_validation_receipts(10).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].receipt_id, "rcpt-v1");

    let con = Connection::open(&db_path).unwrap();
    let ver: u32 = con
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, antropic_storage::REGISTRY_SCHEMA_VERSION);

    let lease_count: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM session_leases WHERE lease_id = 'lease-v1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lease_count, 1);

    let repair_count: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM repair_jobs WHERE job_id = 'job-v1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(repair_count, 1);

    let studio_ops_exists: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'studio_operations'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(studio_ops_exists, 1);

    let verdicts_exists: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'behavioral_verdicts'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(verdicts_exists, 1);

    let gen_jobs_exists: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'generation_jobs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(gen_jobs_exists, 1);
}

#[test]
fn registry_v2_migrates_to_v3_idempotently() {
    let td = TestDir::new("v2_to_v3_migration");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "
            CREATE TABLE privacy_receipts (
                receipt_id TEXT PRIMARY KEY,
                install_id TEXT,
                request_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                destination TEXT NOT NULL,
                purpose TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                decision TEXT NOT NULL,
                route TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            ) STRICT;
            INSERT INTO privacy_receipts (
                receipt_id, install_id, request_id, scope, provider, model, destination,
                purpose, payload_digest, decision, route, expires_at, consumed, created_at
            ) VALUES ('rcpt-v2', NULL, 'req-1', 'cloud_builder', 'openai', 'gpt-4o-mini', 'https://api.openai.com', 'builder-generate', 'abc', 'send_once', 'cloud', '2099-01-01T00:00:00Z', 0, '2026-11-01T00:00:00Z');
            PRAGMA user_version = 2;
            ",
        )
        .unwrap();
    }

    let registry = RegistryDb::open(&data_root).expect("v2 must migrate cleanly to v4");
    let rcpt = registry
        .get_privacy_receipt("rcpt-v2")
        .unwrap()
        .expect("v2 privacy receipt must survive migration");
    assert_eq!(rcpt.grant_epoch, None);
    assert_eq!(rcpt.payload_text, None);

    // Reopening at v4 is idempotent
    drop(registry);
    let _reopened = RegistryDb::open(&data_root).expect("v4 reopen must succeed");
}

#[test]
fn registry_v3_migrates_to_v4_with_payload_text_idempotently() {
    let td = TestDir::new("v3_to_v4_migration");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "
            CREATE TABLE privacy_receipts (
                receipt_id TEXT PRIMARY KEY,
                install_id TEXT,
                request_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                destination TEXT NOT NULL,
                purpose TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                decision TEXT NOT NULL,
                route TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                grant_epoch INTEGER
            ) STRICT;
            INSERT INTO privacy_receipts (
                receipt_id, install_id, request_id, scope, provider, model, destination,
                purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch
            ) VALUES ('rcpt-v3', NULL, 'req-1', 'cloud_builder', 'openai', 'gpt-4o-mini', 'https://api.openai.com', 'builder-generate', 'abc', 'send_once', 'cloud', '2099-01-01T00:00:00Z', 0, '2026-11-01T00:00:00Z', 1);
            PRAGMA user_version = 3;
            ",
        )
        .unwrap();
    }

    let registry = RegistryDb::open(&data_root).expect("v3 must migrate cleanly to v4");
    let rcpt = registry
        .get_privacy_receipt("rcpt-v3")
        .unwrap()
        .expect("v3 privacy receipt must survive migration");
    assert_eq!(rcpt.grant_epoch, Some(1));
    assert_eq!(rcpt.payload_text, None);

    let con = Connection::open(&db_path).unwrap();
    let ver: u32 = con
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, antropic_storage::REGISTRY_SCHEMA_VERSION);

    // Reopening at current schema version is idempotent
    drop(registry);
    let _reopened = RegistryDb::open(&data_root).expect("current schema reopen must succeed");
}

#[test]
fn registry_v4_migrates_to_v5_with_launcher_path_idempotently() {
    let td = TestDir::new("v4_to_v5_migration");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();
    let iid = "44444444-4444-4444-8444-444444444444";

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "
            CREATE TABLE installs (
                install_id TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                publisher_key_id TEXT NOT NULL,
                active_digest TEXT,
                previous_digest TEXT,
                active_version TEXT,
                data_family TEXT NOT NULL,
                schema_min_read INTEGER NOT NULL DEFAULT 1,
                schema_write_version INTEGER NOT NULL DEFAULT 1,
                origin TEXT NOT NULL UNIQUE,
                webkit_store_id INTEGER NOT NULL UNIQUE CHECK (webkit_store_id > 0),
                install_state TEXT NOT NULL DEFAULT 'ACTIVE',
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                spec_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                uninstalled_at TEXT
            ) STRICT;
            PRAGMA user_version = 4;
            ",
        )
        .unwrap();
        con.execute(
            "INSERT INTO installs (
                install_id, app_id, display_name, publisher_key_id, active_digest,
                previous_digest, active_version, data_family, origin, webkit_store_id,
                install_state, capabilities_json, spec_json, created_at, updated_at, uninstalled_at
            ) VALUES (?1, 'app-v4', 'Legacy V4 App', ?2, ?2, NULL, '1.0.0', 'review', 'antropic-app://legacy.localhost', 1, 'ACTIVE', '[]', NULL, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', NULL)",
            rusqlite::params![iid, antropic_storage::default_digest_hex()],
        )
        .unwrap();
    }

    let registry = RegistryDb::open(&data_root).expect("v4 must migrate cleanly to v5");
    let rec = registry
        .get_install(iid)
        .unwrap()
        .expect("v4 install row must survive migration");
    assert_eq!(rec.launcher_path, None);

    registry
        .set_launcher_path(iid, Some("/tmp/Applications/Legacy V4 App.app"))
        .unwrap();
    let updated = registry.get_install(iid).unwrap().unwrap();
    assert_eq!(
        updated.launcher_path.as_deref(),
        Some("/tmp/Applications/Legacy V4 App.app")
    );

    let con = Connection::open(&db_path).unwrap();
    let ver: u32 = con
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, antropic_storage::REGISTRY_SCHEMA_VERSION);
    drop(registry);
    let _reopened = RegistryDb::open(&data_root).expect("v6 reopen must succeed");
}

#[test]
fn registry_v5_migrates_to_v6_and_persists_in_app_ai_config() {
    let td = TestDir::new("registry_v5_to_v6");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "
            CREATE TABLE installs (
                install_id TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                publisher_key_id TEXT NOT NULL,
                active_digest TEXT,
                previous_digest TEXT,
                active_version TEXT,
                data_family TEXT NOT NULL,
                schema_min_read INTEGER NOT NULL DEFAULT 1,
                schema_write_version INTEGER NOT NULL DEFAULT 1,
                origin TEXT NOT NULL UNIQUE,
                webkit_store_id INTEGER NOT NULL UNIQUE CHECK (webkit_store_id > 0),
                install_state TEXT NOT NULL DEFAULT 'ACTIVE',
                capabilities_json TEXT NOT NULL DEFAULT '[]',
                spec_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                uninstalled_at TEXT,
                launcher_path TEXT
            ) STRICT;
            PRAGMA user_version = 5;
            ",
        )
        .unwrap();
    }

    let registry = RegistryDb::open(&data_root).expect("v5 must migrate cleanly to v6");
    assert_eq!(registry.get_in_app_ai_config(None).unwrap(), None);

    let saved = registry
        .set_in_app_ai_config(
            "*",
            "ollama",
            "qwen2.5-coder:3b",
            "http://127.0.0.1:11434",
            "Local Ollama",
        )
        .unwrap();
    assert_eq!(saved.provider, "ollama");
    assert_eq!(saved.model, "qwen2.5-coder:3b");

    let fetched = registry
        .get_in_app_ai_config(Some("some-install"))
        .unwrap()
        .unwrap();
    assert_eq!(fetched.provider, "ollama");
    assert_eq!(fetched.endpoint, "http://127.0.0.1:11434");

    let con = Connection::open(&db_path).unwrap();
    let ver: u32 = con
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, antropic_storage::REGISTRY_SCHEMA_VERSION);
}

#[test]
fn seed_records_with_batch_idempotent_and_conflict() {
    let td = TestDir::new("seed_records_batch");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let app_db = AppDatabase::open(&data_root, "seed-batch-app").unwrap();

    let rows = vec![
        SeedRecord {
            id: "S1".to_owned(),
            external_id: None,
            category: "Parts".to_owned(),
            amount_minor: 1234,
            currency: "USD".to_owned(),
            status: Status::New,
            note: "Initial".to_owned(),
            source_fields_json: "{}".to_owned(),
        },
        SeedRecord {
            id: "S2".to_owned(),
            external_id: None,
            category: "Labor".to_owned(),
            amount_minor: 2005,
            currency: "USD".to_owned(),
            status: Status::Hold,
            note: "Hold".to_owned(),
            source_fields_json: "{}".to_owned(),
        },
    ];

    let inserted = app_db
        .seed_records_with_batch(&rows, "batch-seed-1")
        .unwrap();
    assert_eq!(inserted.len(), 2);

    // Same batch_id + identical rows -> 0 new rows inserted
    let replay = app_db
        .seed_records_with_batch(&rows, "batch-seed-1")
        .unwrap();
    assert_eq!(replay.len(), 0);
    let snap = app_db.compute_totals_snapshot().unwrap();
    assert_eq!(snap.row_count, 2);
    assert_eq!(snap.totals_by_currency.get("USD"), Some(&3239));

    // Same batch_id + different rows -> OperationConflict
    let mut modified = rows.clone();
    modified[0].amount_minor = 9999;
    let conflict = app_db.seed_records_with_batch(&modified, "batch-seed-1");
    assert!(matches!(conflict, Err(StorageError::OperationConflict(_))));
}

#[test]
fn seed_records_with_batch_rejects_intra_batch_duplicates_and_prevalidates_existing_db() {
    let td = TestDir::new("seed_prevalidate_dup");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let missing_db = td.path().join("nonexistent-app.sqlite");

    let dup_id_rows = vec![
        SeedRecord {
            id: "DUP1".to_owned(),
            external_id: Some("EXT-1".to_owned()),
            category: "Parts".to_owned(),
            amount_minor: 100,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        },
        SeedRecord {
            id: "DUP1".to_owned(),
            external_id: Some("EXT-2".to_owned()),
            category: "Labor".to_owned(),
            amount_minor: 200,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        },
    ];
    let dup_ext_rows = vec![
        SeedRecord {
            id: "U1".to_owned(),
            external_id: Some("EXT-SAME".to_owned()),
            category: "Parts".to_owned(),
            amount_minor: 100,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        },
        SeedRecord {
            id: "U2".to_owned(),
            external_id: Some("EXT-SAME".to_owned()),
            category: "Labor".to_owned(),
            amount_minor: 200,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        },
    ];

    // Pre-validation on missing DB rejects intra-batch duplicates and never creates app.sqlite
    assert!(matches!(
        antropic_storage::prevalidate_seed_batch_at_path(&missing_db, &dup_id_rows, "batch-dup-id"),
        Err(StorageError::InvalidData(_))
    ));
    assert!(matches!(
        antropic_storage::prevalidate_seed_batch_at_path(
            &missing_db,
            &dup_ext_rows,
            "batch-dup-ext"
        ),
        Err(StorageError::InvalidData(_))
    ));
    assert!(
        !missing_db.exists(),
        "prevalidate must not create app.sqlite"
    );

    let app_db = AppDatabase::open(&data_root, "seed-dup-app").unwrap();
    let app_db_path = data_root.app_db_path("seed-dup-app").unwrap();
    assert!(matches!(
        app_db.seed_records_with_batch(&dup_id_rows, "batch-dup-id"),
        Err(StorageError::InvalidData(_))
    ));
    assert!(matches!(
        app_db.seed_records_with_batch(&dup_ext_rows, "batch-dup-ext"),
        Err(StorageError::InvalidData(_))
    ));
    assert_eq!(app_db.compute_totals_snapshot().unwrap().row_count, 0);

    // Seed valid rows under batch-1
    let valid_rows = vec![SeedRecord {
        id: "R-EXISTING".to_owned(),
        external_id: Some("EXT-EXISTING".to_owned()),
        category: "Parts".to_owned(),
        amount_minor: 500,
        currency: "USD".to_owned(),
        status: Status::New,
        note: "Existing".to_owned(),
        source_fields_json: "{}".to_owned(),
    }];
    app_db
        .seed_records_with_batch(&valid_rows, "batch-1")
        .unwrap();

    // Idempotent replay passes prevalidate_seed_batch_at_path
    antropic_storage::prevalidate_seed_batch_at_path(&app_db_path, &valid_rows, "batch-1")
        .expect("identical replay must pass prevalidation");

    // Reused batch_id with modified payload returns OperationConflict
    let mut modified_batch = valid_rows.clone();
    modified_batch[0].amount_minor = 777;
    assert!(matches!(
        antropic_storage::prevalidate_seed_batch_at_path(&app_db_path, &modified_batch, "batch-1"),
        Err(StorageError::OperationConflict(_))
    ));

    // New batch_id colliding with existing record id or external_id returns InvalidData
    assert!(matches!(
        antropic_storage::prevalidate_seed_batch_at_path(&app_db_path, &valid_rows, "batch-2"),
        Err(StorageError::InvalidData(_))
    ));
    let ext_collision = vec![SeedRecord {
        id: "R-NEW".to_owned(),
        external_id: Some("EXT-EXISTING".to_owned()),
        category: "Parts".to_owned(),
        amount_minor: 500,
        currency: "USD".to_owned(),
        status: Status::New,
        note: String::new(),
        source_fields_json: "{}".to_owned(),
    }];
    assert!(matches!(
        antropic_storage::prevalidate_seed_batch_at_path(&app_db_path, &ext_collision, "batch-3"),
        Err(StorageError::InvalidData(_))
    ));
}

#[test]
fn status_hold_and_category_filtering_with_seven_row_totals_and_csv_export() {
    let td = TestDir::new("status_hold_filter");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    let app_db = AppDatabase::open(&data_root, "status-filter-app").unwrap();

    let rows_data = [
        ("R01", "Parts", 1234, Status::New),
        ("R02", "Labor", 2005, Status::Hold),
        ("R03", "Parts", 10, Status::New),
        ("R04", "Freight", 849, Status::New),
        ("R05", "Labor", 1102, Status::New),
        ("R06", "Parts", 375, Status::Hold),
        ("R07", "Freight", 25, Status::New),
    ];
    let seeds: Vec<SeedRecord> = rows_data
        .iter()
        .map(|(id, cat, amt, st)| SeedRecord {
            id: (*id).to_owned(),
            external_id: Some((*id).to_owned()),
            category: (*cat).to_owned(),
            amount_minor: *amt,
            currency: "USD".to_owned(),
            status: *st,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        })
        .collect();
    app_db.seed_records(&seeds).unwrap();

    let all = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(all.rows.len(), 7);
    assert_eq!(all.filtered_total_minor, "5600");

    let hold_p1 = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: Some("status".to_owned()),
            filter_value: Some("hold".to_owned()),
            cursor: None,
            limit: 1,
        })
        .unwrap();
    assert_eq!(hold_p1.rows.len(), 1);
    assert_eq!(hold_p1.rows[0].id, "R02");
    assert_eq!(hold_p1.filtered_total_minor, "2380");
    let cur = hold_p1.next.clone().unwrap();

    let hold_p2 = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: Some("status".to_owned()),
            filter_value: Some("hold".to_owned()),
            cursor: Some(cur.clone()),
            limit: 1,
        })
        .unwrap();
    assert_eq!(hold_p2.rows.len(), 1);
    assert_eq!(hold_p2.rows[0].id, "R06");
    assert_eq!(hold_p2.filtered_total_minor, "2380");
    assert!(hold_p2.next.is_none());

    // Cursor from status=hold cannot be reused on status=new
    assert!(
        app_db
            .records_list(&RecordsListRequest {
                category: None,
                filter_field: Some("status".to_owned()),
                filter_value: Some("new".to_owned()),
                cursor: Some(cur),
                limit: 1,
            })
            .is_err()
    );

    let parts = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: Some("category".to_owned()),
            filter_value: Some("Parts".to_owned()),
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(parts.rows.len(), 3);
    assert_eq!(parts.filtered_total_minor, "1619");

    let export_path = td.path().join("hold_export.csv");
    let out_file = fs::File::create(&export_path).unwrap();
    let rep = antropic_storage::export_app_view_csv_filtered(
        &app_db,
        out_file,
        Some("status"),
        Some("hold"),
    )
    .unwrap();
    assert_eq!(rep.written, 2);
    let csv_text = fs::read_to_string(&export_path).unwrap();
    assert!(csv_text.contains("R02"));
    assert!(csv_text.contains("R06"));
    assert!(!csv_text.contains("R01"));
}

#[test]
fn registry_forward_schema_version_fails_closed() {
    let td = TestDir::new("forward_schema_version");
    let data_root = DataRoot::resolve(Some(td.path())).unwrap();
    data_root.ensure_layout().unwrap();
    let db_path = data_root.registry_db_path();

    {
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch("PRAGMA user_version = 99;").unwrap();
    }

    let err = match RegistryDb::open(&data_root) {
        Ok(_) => panic!("forward schema version > 2 must fail closed"),
        Err(e) => e,
    };
    assert!(matches!(err, StorageError::InvalidData(_)));
}
