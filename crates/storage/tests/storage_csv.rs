use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use antropic_contract::RecordsListRequest;
use antropic_storage::{
    AppDatabase, CsvColumnMapping, DataRoot, MAX_CSV_CELL_BYTES, MAX_CSV_ROWS, StorageError,
    export_app_view_csv, import_csv_to_app, neutralize_csv_text_cell, preview_csv_file,
};
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("storage_csv_{name}_{}", Uuid::new_v4()));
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
fn csv_bom_crlf_multiline_quotes_and_tsv_preview() {
    let td = TestDir::new("parse");
    let csv_path = td.path().join("bom_multiline.csv");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(
        b"external_id,category,amount,currency,note\r\n\
          ext-1,\"Parts, Hardware\",10.50,USD,\"Line 1\nLine \"\"quoted\"\" 2\"\r\n\
          ext-2,Labor,-15.75,USD,\"Credit memo\"\r\n",
    );
    fs::write(&csv_path, &bytes).unwrap();

    let preview = preview_csv_file(File::open(&csv_path).unwrap(), None).unwrap();
    assert!(preview.ok);
    assert_eq!(preview.delimiter, ",");
    assert_eq!(preview.row_count, 2);
    assert_eq!(preview.headers[0], "external_id");
    assert_eq!(preview.preview_rows[0][1], "Parts, Hardware");
    assert_eq!(preview.preview_rows[0][4], "Line 1\nLine \"quoted\" 2");

    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-test-app").unwrap();
    let report =
        import_csv_to_app(&app_db, File::open(&csv_path).unwrap(), None, None, None).unwrap();
    assert_eq!(report.rows, 2);

    let page = app_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.filtered_total_minor, "-525");

    // TSV preview + import
    let tsv_path = td.path().join("sample.tsv");
    fs::write(
        &tsv_path,
        "external_id\tcategory\tamount\tcurrency\n\
         ext-3\tTravel\t25.00\tEUR\n",
    )
    .unwrap();
    let tsv_prev = preview_csv_file(File::open(&tsv_path).unwrap(), None).unwrap();
    assert_eq!(tsv_prev.delimiter, "\t");
    assert_eq!(tsv_prev.row_count, 1);
    let tsv_rep = import_csv_to_app(
        &app_db,
        File::open(&tsv_path).unwrap(),
        Some(b'\t'),
        None,
        None,
    )
    .unwrap();
    assert_eq!(tsv_rep.rows, 1);
}

#[test]
fn csv_rejects_duplicates_over_limits_bad_decimals_and_fault_rollback() {
    let td = TestDir::new("rejections");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-reject-app").unwrap();

    // 1. Duplicate header
    let dup_hdr = td.path().join("dup_hdr.csv");
    fs::write(&dup_hdr, "category,Category,amount\nParts,Parts,10.00\n").unwrap();
    assert!(import_csv_to_app(&app_db, File::open(&dup_hdr).unwrap(), None, None, None).is_err());

    // 2. Duplicate external_id
    let dup_ext = td.path().join("dup_ext.csv");
    fs::write(
        &dup_ext,
        "external_id,category,amount\ne1,Parts,10.00\ne1,Labor,20.00\n",
    )
    .unwrap();
    assert!(import_csv_to_app(&app_db, File::open(&dup_ext).unwrap(), None, None, None).is_err());

    // 3. >2 decimals & locale ambiguity
    let bad_dec = td.path().join("bad_dec.csv");
    fs::write(&bad_dec, "category,amount\nParts,10.123\n").unwrap();
    assert!(import_csv_to_app(&app_db, File::open(&bad_dec).unwrap(), None, None, None).is_err());

    let locale_amb = td.path().join("locale.csv");
    fs::write(&locale_amb, "category,amount\nParts,\"1,234.56\"\n").unwrap();
    let prev_locale = preview_csv_file(File::open(&locale_amb).unwrap(), None).unwrap();
    assert!(!prev_locale.warnings.is_empty());
    assert!(
        import_csv_to_app(&app_db, File::open(&locale_amb).unwrap(), None, None, None).is_err()
    );

    // 4. Cell > 64 KiB
    let big_cell_path = td.path().join("big_cell.csv");
    {
        let mut f = File::create(&big_cell_path).unwrap();
        writeln!(f, "category,amount,note").unwrap();
        let big_note = "x".repeat(MAX_CSV_CELL_BYTES + 1);
        writeln!(f, "Parts,10.00,{big_note}").unwrap();
    }
    assert!(matches!(
        import_csv_to_app(
            &app_db,
            File::open(&big_cell_path).unwrap(),
            None,
            None,
            None
        ),
        Err(StorageError::CsvLimitExceeded(_))
    ));

    // 5. > 10,000 rows
    let many_rows_path = td.path().join("many_rows.csv");
    {
        let mut f = File::create(&many_rows_path).unwrap();
        writeln!(f, "category,amount").unwrap();
        for _ in 0..=MAX_CSV_ROWS {
            writeln!(f, "Parts,1.00").unwrap();
        }
    }
    assert!(matches!(
        import_csv_to_app(
            &app_db,
            File::open(&many_rows_path).unwrap(),
            None,
            None,
            None
        ),
        Err(StorageError::CsvLimitExceeded(_))
    ));

    // 6. Mid-import fault leaves 0 rows (atomic rollback)
    let valid_path = td.path().join("valid3.csv");
    fs::write(
        &valid_path,
        "category,amount\nParts,10.50\nLabor,20.00\nParts,5.25\n",
    )
    .unwrap();
    let fault_res = import_csv_to_app(
        &app_db,
        File::open(&valid_path).unwrap(),
        None,
        None,
        Some(2),
    );
    assert!(fault_res.is_err());
    let snap = app_db.compute_totals_snapshot().unwrap();
    assert_eq!(snap.row_count, 0);
}

#[test]
fn csv_500_row_responsiveness_and_formula_safe_export() {
    let td = TestDir::new("export_perf");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-perf-app").unwrap();

    let perf_csv = td.path().join("rows500.csv");
    {
        let mut f = File::create(&perf_csv).unwrap();
        writeln!(f, "external_id,category,amount,currency,note").unwrap();
        writeln!(f, "f1,=CMD,10.00,USD,=1+1").unwrap();
        writeln!(f, "f2,+SUM,-15.75,USD,+2+2").unwrap();
        writeln!(f, "f3,-NEG,5.25,USD,-3+3").unwrap();
        writeln!(f, "f4,@AT,1.00,USD,@SUM(A1)").unwrap();
        writeln!(f, "f5,Parts,2.00,USD,\"\t=cmd\"").unwrap();
        writeln!(f, "f6,Parts,2.00,USD,\"\r=cmd\"").unwrap();
        for i in 6..500 {
            writeln!(f, "r{i},Parts,1.00,USD,normal note {i}").unwrap();
        }
    }

    let start = Instant::now();
    let rep = import_csv_to_app(&app_db, File::open(&perf_csv).unwrap(), None, None, None).unwrap();
    assert_eq!(rep.rows, 500);
    assert!(
        start.elapsed().as_secs_f64() < 5.0,
        "500-row import took too long: {:?}",
        start.elapsed()
    );

    let export_path = td.path().join("exported.csv");
    let exp_rep = export_app_view_csv(&app_db, File::create(&export_path).unwrap(), None).unwrap();
    assert_eq!(exp_rep.written, 500);

    let exported_txt = fs::read_to_string(&export_path).unwrap();
    assert!(exported_txt.contains("'=CMD"));
    assert!(exported_txt.contains("'=1+1"));
    assert!(exported_txt.contains("'+SUM"));
    assert!(exported_txt.contains("'-NEG"));
    assert!(exported_txt.contains("'@AT"));
    assert!(exported_txt.contains("'\t=cmd"));
    assert!(exported_txt.contains("'\r=cmd"));
    // Negative monetary values MUST NOT be prefixed with '
    assert!(exported_txt.contains(",-15.75,-1575,USD,"));
    assert!(!exported_txt.contains(",'-15.75,"));

    // Verify DB was not mutated by export neutralization
    let page = app_db
        .records_list(&RecordsListRequest {
            category: Some("=CMD".to_owned()),
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].note, "=1+1");
    assert_eq!(
        neutralize_csv_text_cell("  =HYPERLINK()"),
        "'  =HYPERLINK()"
    );
}

#[test]
fn csv_rejects_unclosed_quotes_at_eof() {
    let td = TestDir::new("unclosed_quote");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-unclosed-app").unwrap();

    let unclosed = td.path().join("unclosed.csv");
    fs::write(
        &unclosed,
        "id,category,amount,currency,status,note\nQ1,Parts,10.00,USD,new,\"unclosed quote\n",
    )
    .unwrap();
    let err = import_csv_to_app(&app_db, File::open(&unclosed).unwrap(), None, None, None)
        .expect_err("unclosed quote at EOF must be rejected");
    assert!(matches!(err, StorageError::InvalidData(_)));
    let snap = app_db.compute_totals_snapshot().unwrap();
    assert_eq!(snap.row_count, 0);
}

#[test]
fn csv_detects_repeat_import_batch_and_mutations_only_track_updates() {
    let td = TestDir::new("repeat_import");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-repeat-app").unwrap();

    let csv_path = td.path().join("golden3.csv");
    fs::write(
        &csv_path,
        "id,category,amount,currency,status,note\nA1,Parts,10.50,USD,new,\nA2,Labor,20.00,USD,new,\nA3,Parts,5.25,USD,new,\n",
    )
    .unwrap();

    let first =
        import_csv_to_app(&app_db, File::open(&csv_path).unwrap(), None, None, None).unwrap();
    assert_eq!(first.rows, 3);
    assert_eq!(first.first_mutation_seq, 0);
    assert_eq!(first.last_mutation_seq, 0);

    // mutations table must have 0 rows after import (watermarkSeq == 0)
    assert!(app_db.mutations_since(0).unwrap().is_empty());
    let snap_after_import = app_db.compute_totals_snapshot().unwrap();
    assert_eq!(snap_after_import.mutation_watermark, 0);

    // Repeat import of identical file + mapping must fail with InvalidData (VALIDATION_ERROR)
    let dup_err = import_csv_to_app(&app_db, File::open(&csv_path).unwrap(), None, None, None)
        .expect_err("repeat import must fail");
    assert!(matches!(dup_err, StorageError::InvalidData(_)));
    assert_eq!(app_db.compute_totals_snapshot().unwrap().row_count, 3);

    // First records_update advances watermark to 1
    app_db
        .records_update(&antropic_contract::RecordsUpdateRequest {
            id: "A1".to_owned(),
            expected_revision: 0,
            patch: antropic_contract::desktop_host::ReviewPatch {
                status: Some(antropic_contract::Status::Approved),
                note: Some("edited".to_owned()),
            },
            operation_id: "op-after-import-1".to_owned(),
        })
        .unwrap();
    assert_eq!(app_db.mutations_since(0).unwrap().len(), 1);
    assert_eq!(
        app_db.compute_totals_snapshot().unwrap().mutation_watermark,
        1
    );
}

#[test]
fn csv_column_mapping_accepts_short_key_aliases_and_rejects_unknown_fields() {
    let td = TestDir::new("short_aliases");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-alias-app").unwrap();

    let mapping: CsvColumnMapping = serde_json::from_str(
        r#"{"category":"Dept","amount":"Cost","status":"State","note":"Memo"}"#,
    )
    .unwrap();
    assert_eq!(mapping.category_column.as_deref(), Some("Dept"));
    assert_eq!(mapping.amount_column.as_deref(), Some("Cost"));
    assert_eq!(mapping.status_column.as_deref(), Some("State"));
    assert_eq!(mapping.note_column.as_deref(), Some("Memo"));

    let unknown_err = serde_json::from_str::<CsvColumnMapping>(r#"{"unknownField":"Dept"}"#);
    assert!(unknown_err.is_err());

    let tsv_path = td.path().join("custom.tsv");
    fs::write(
        &tsv_path,
        "Dept\tCost\tState\tMemo\nParts\t10.50\tapproved\tfirst\nLabor\t25.25\thold\tsecond\n",
    )
    .unwrap();
    let rep = import_csv_to_app(
        &app_db,
        File::open(&tsv_path).unwrap(),
        Some(b'\t'),
        Some(&mapping),
        None,
    )
    .unwrap();
    assert_eq!(rep.rows, 2);
}

#[test]
fn csv_cross_file_record_id_collision_returns_invalid_data_and_rolls_back() {
    let td = TestDir::new("cross_csv_id_collision");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "csv-id-collision-app").unwrap();

    let csv1 = td.path().join("first.csv");
    fs::write(&csv1, "id,category,amount,currency\nA1,Parts,10.50,USD\n").unwrap();
    let rep1 = import_csv_to_app(&app_db, File::open(&csv1).unwrap(), None, None, None).unwrap();
    assert_eq!(rep1.rows, 1);

    let csv2 = td.path().join("second.csv");
    fs::write(
        &csv2,
        "id,category,amount,currency\nB2,Labor,5.00,USD\nA1,Parts,99.00,USD\n",
    )
    .unwrap();
    let err = import_csv_to_app(&app_db, File::open(&csv2).unwrap(), None, None, None)
        .expect_err("cross-CSV records.id collision must fail");
    assert!(
        matches!(err, StorageError::InvalidData(_)),
        "expected StorageError::InvalidData (VALIDATION_ERROR), got {err:?}"
    );
    assert_eq!(app_db.compute_totals_snapshot().unwrap().row_count, 1);
}

#[test]
fn csv_imports_public_seven_row_amount_usd_fixture() {
    let td = TestDir::new("public_seven_row_amount_usd");
    let data_root = DataRoot::resolve(Some(&td.path().join("data"))).unwrap();
    let app_db = AppDatabase::open(&data_root, "seven-row-app").unwrap();

    let csv_path = td.path().join("public_7rows.csv");
    fs::write(
        &csv_path,
        "external_id,category,amount_usd\n\
         R01,Parts,12.34\n\
         R02,Labor,20.05\n\
         R03,Parts,0.10\n\
         R04,Freight,8.49\n\
         R05,Labor,11.02\n\
         R06,Parts,3.75\n\
         R07,Freight,0.25\n",
    )
    .unwrap();

    let preview = antropic_storage::preview_csv_file(File::open(&csv_path).unwrap(), None).unwrap();
    assert!(preview.ok, "preview errors: {:?}", preview.errors);
    assert_eq!(preview.row_count, 7);
    assert_eq!(
        preview.inferred_types.get("amount_usd").map(String::as_str),
        Some("money")
    );

    let rep = import_csv_to_app(&app_db, File::open(&csv_path).unwrap(), None, None, None).unwrap();
    assert_eq!(rep.rows, 7);

    let page = app_db
        .records_list(&antropic_contract::RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(page.rows.len(), 7);
    assert_eq!(page.filtered_total_minor, "5600");

    let parts = app_db
        .records_list(&antropic_contract::RecordsListRequest {
            category: None,
            filter_field: Some("category".to_owned()),
            filter_value: Some("Parts".to_owned()),
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(parts.rows.len(), 3);
    assert_eq!(parts.filtered_total_minor, "1619");
}
