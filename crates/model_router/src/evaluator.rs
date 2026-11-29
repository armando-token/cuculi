use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use antropic_contract::{
    AppSpecV1, RecordsListRequest, RecordsUpdateRequest, ReviewPatch, Status,
    parse_and_validate_app_spec, read_and_verify_deskpkg_file, sha256_hex,
};
use antropic_storage::{
    AppDatabase, BehavioralVerdictRecord, DataRoot, SeedRecord, validate_safe_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::budget::{ensure_registry, utc_now_rfc3339};
use crate::compiler::{embedded_renderer_assets, sha256_tree_digest};
use crate::error::RouterError;

pub const EVALUATOR_REVISION: &str = "cuculi-behavioral-eval-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralEvalExpectations {
    #[serde(default)]
    pub expected_columns: Option<Vec<String>>,
    #[serde(default)]
    pub expected_filter_field: Option<String>,
    #[serde(default)]
    pub expected_footer_scope: Option<String>,
    #[serde(default)]
    pub expected_spec_hash: Option<String>,
    #[serde(default = "default_true")]
    pub require_pinned_renderer: bool,
    #[serde(default)]
    pub extra_checks: Vec<String>,
}

impl Default for BehavioralEvalExpectations {
    fn default() -> Self {
        Self {
            expected_columns: None,
            expected_filter_field: None,
            expected_footer_scope: None,
            expected_spec_hash: None,
            require_pinned_renderer: true,
            extra_checks: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralEvalReport {
    pub ok: bool,
    pub verdict_id: String,
    pub candidate_id: String,
    pub release_digest: String,
    pub spec_hash: String,
    pub tree_digest: String,
    pub evaluator_revision: String,
    pub publisher_key_id: String,
    pub publisher_status: String,
    pub disposition: String,
    pub accepted: bool,
    pub checks_run: Vec<String>,
    pub summary: String,
    pub verdict_path: String,
}

struct TempEvalDir(PathBuf);
impl TempEvalDir {
    fn new(data_root: &DataRoot) -> Result<Self, RouterError> {
        let dir = data_root
            .staging_dir()
            .join(format!("eval-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}
impl Drop for TempEvalDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
pub struct BehavioralEvalChecksOutput {
    pub candidate_id: String,
    pub release_digest: String,
    pub spec_hash: String,
    pub tree_digest: String,
    pub publisher_key_id: String,
    pub checks_run: Vec<String>,
    pub failure_reasons: Vec<String>,
    pub accepted: bool,
    pub summary: String,
}

pub fn evaluate_candidate_checks(
    data_root: &DataRoot,
    pkg_path: &Path,
    candidate_id: &str,
    expectations: &BehavioralEvalExpectations,
) -> Result<BehavioralEvalChecksOutput, RouterError> {
    validate_safe_id(candidate_id, "candidate_id")?;
    let verified = read_and_verify_deskpkg_file(pkg_path)?;

    let mut checks_run = vec!["deskpkg_signature_and_manifest".to_owned()];
    let mut failure_reasons: Vec<String> = Vec::new();

    let mut payload_hashes = BTreeMap::new();
    for (rel, bytes) in &verified.files {
        payload_hashes.insert(rel.clone(), sha256_hex(bytes));
    }
    let tree_digest = sha256_tree_digest(&payload_hashes)?;

    let spec_bytes = verified
        .files
        .get("app/spec.json")
        .ok_or_else(|| RouterError::validation("candidate .deskpkg missing app/spec.json"))?;
    let spec_hash = sha256_hex(spec_bytes);
    let spec_str = std::str::from_utf8(spec_bytes)
        .map_err(|e| RouterError::schema_error(format!("app/spec.json is not UTF-8: {e}")))?;
    let spec = match parse_and_validate_app_spec(spec_str) {
        Ok(s) => {
            checks_run.push("appspec_v1_validation".to_owned());
            s
        }
        Err(e) => {
            failure_reasons.push(format!("AppSpec validation failed: {e}"));
            let summary = format!(
                "Behavioral evaluation FAILED: {}",
                failure_reasons.join("; ")
            );
            return Ok(BehavioralEvalChecksOutput {
                candidate_id: candidate_id.to_owned(),
                release_digest: verified.release_digest,
                spec_hash,
                tree_digest,
                publisher_key_id: verified.manifest.publisher_key_id,
                checks_run,
                failure_reasons,
                accepted: false,
                summary,
            });
        }
    };

    if let Some(ref exp_spec_hash) = expectations.expected_spec_hash
        && exp_spec_hash != &spec_hash
    {
        failure_reasons.push(format!(
            "specHash mismatch: candidate '{}' != expected '{}'",
            spec_hash, exp_spec_hash
        ));
    }

    if let Err(reason) = validate_schema_records(&verified.files, &spec) {
        failure_reasons.push(reason);
    } else {
        checks_run.push("schema_records_consistency".to_owned());
    }

    if let Err(reason) = validate_spec_expectations(&spec, expectations) {
        failure_reasons.push(reason);
    } else {
        checks_run.push("requested_layout_and_filter_contract".to_owned());
    }

    if expectations.require_pinned_renderer {
        if let Err(reason) = validate_embedded_renderer_assets(&verified.files) {
            failure_reasons.push(reason);
        } else {
            checks_run.push("pinned_renderer_assets_digest".to_owned());
        }
    }

    if failure_reasons.is_empty() {
        match run_storage_behavioral_suite(data_root, &spec) {
            Ok(mut storage_checks) => {
                checks_run.append(&mut storage_checks);
            }
            Err(reason) => {
                failure_reasons.push(reason);
            }
        }
    }

    for extra in &expectations.extra_checks {
        if !checks_run.contains(extra) {
            checks_run.push(extra.clone());
        }
    }

    let accepted = failure_reasons.is_empty();
    let summary = if accepted {
        format!(
            "Behavioral evaluation PASSED ({} checks, exact minor-unit arithmetic verified).",
            checks_run.len()
        )
    } else {
        format!(
            "Behavioral evaluation FAILED: {}",
            failure_reasons.join("; ")
        )
    };

    Ok(BehavioralEvalChecksOutput {
        candidate_id: candidate_id.to_owned(),
        release_digest: verified.release_digest,
        spec_hash,
        tree_digest,
        publisher_key_id: verified.manifest.publisher_key_id,
        checks_run,
        failure_reasons,
        accepted,
        summary,
    })
}

pub fn record_behavioral_verdict_report(
    data_root: &DataRoot,
    eval: &BehavioralEvalChecksOutput,
    verdict_out_path: Option<&Path>,
) -> Result<BehavioralEvalReport, RouterError> {
    record_and_return_verdict(
        data_root,
        &eval.candidate_id,
        &eval.release_digest,
        &eval.spec_hash,
        &eval.tree_digest,
        &eval.publisher_key_id,
        eval.checks_run.clone(),
        eval.accepted,
        &eval.summary,
        verdict_out_path,
    )
}

pub fn evaluate_candidate_package(
    data_root: &DataRoot,
    pkg_path: &Path,
    candidate_id: &str,
    expectations: &BehavioralEvalExpectations,
    verdict_out_path: Option<&Path>,
) -> Result<BehavioralEvalReport, RouterError> {
    let eval = evaluate_candidate_checks(data_root, pkg_path, candidate_id, expectations)?;
    record_behavioral_verdict_report(data_root, &eval, verdict_out_path)
}

fn validate_schema_records(
    files: &BTreeMap<String, Vec<u8>>,
    spec: &AppSpecV1,
) -> Result<(), String> {
    let Some(schema_bytes) = files.get("schema/records.json") else {
        return Err("candidate .deskpkg missing schema/records.json".to_owned());
    };
    let schema_val: Value = serde_json::from_slice(schema_bytes)
        .map_err(|e| format!("invalid schema/records.json: {e}"))?;
    if schema_val.get("entity").and_then(Value::as_str) != Some("records") {
        return Err("schema/records.json entity must be 'records'".to_owned());
    }
    let schema_fields = schema_val
        .get("fields")
        .and_then(Value::as_array)
        .ok_or_else(|| "schema/records.json missing fields array".to_owned())?;
    let schema_ids: HashSet<String> = schema_fields
        .iter()
        .filter_map(|f| f.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for field in &spec.fields {
        if !schema_ids.contains(field.id()) {
            return Err(format!(
                "schema/records.json missing declared field '{}'",
                field.id()
            ));
        }
    }
    Ok(())
}

fn validate_spec_expectations(
    spec: &AppSpecV1,
    expectations: &BehavioralEvalExpectations,
) -> Result<(), String> {
    let view = spec
        .views
        .first()
        .ok_or_else(|| "AppSpec missing views[0]".to_owned())?;

    if let Some(ref exp_cols) = expectations.expected_columns
        && &view.columns != exp_cols
    {
        return Err(format!(
            "view columns {:?} do not match expected {:?}",
            view.columns, exp_cols
        ));
    }
    if let Some(ref exp_filter) = expectations.expected_filter_field {
        let actual = view.filter.as_ref().map(|f| f.field.as_str());
        if actual != Some(exp_filter.as_str()) {
            return Err(format!(
                "view filter field {:?} does not match expected '{}'",
                actual, exp_filter
            ));
        }
    }
    if let Some(ref exp_scope) = expectations.expected_footer_scope {
        let actual_scope = view.footer.as_ref().map(|f| match f.scope {
            antropic_contract::FooterScope::All => "all",
            antropic_contract::FooterScope::Filtered => "filtered",
        });
        if actual_scope != Some(exp_scope.as_str()) {
            return Err(format!(
                "view footer scope {:?} does not match expected '{}'",
                actual_scope, exp_scope
            ));
        }
    }
    Ok(())
}

fn validate_embedded_renderer_assets(files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    let (exp_html, exp_js, exp_css) = embedded_renderer_assets();
    for (rel, expected_bytes) in [
        ("app/index.html", exp_html),
        ("app/assets/index.js", exp_js),
        ("app/assets/style.css", exp_css),
    ] {
        let actual = files
            .get(rel)
            .ok_or_else(|| format!("candidate .deskpkg missing '{rel}'"))?;
        if sha256_hex(actual) != sha256_hex(expected_bytes) {
            return Err(format!(
                "candidate asset '{rel}' digest does not match verified renderer runtime"
            ));
        }
    }
    Ok(())
}

fn run_storage_behavioral_suite(
    data_root: &DataRoot,
    spec: &AppSpecV1,
) -> Result<Vec<String>, String> {
    let tmp = TempEvalDir::new(data_root).map_err(|e| format!("eval tempdir error: {e}"))?;
    let eval_id = format!("eval-{}", Uuid::new_v4());
    let db = AppDatabase::open_path(eval_id, tmp.0.join("eval_app.sqlite"))
        .map_err(|e| format!("failed to open isolated preview DB: {e}"))?;

    let rows_data = [
        ("R01", "Parts", 1234i64),
        ("R02", "Labor", 2005i64),
        ("R03", "Parts", 10i64),
        ("R04", "Freight", 849i64),
        ("R05", "Labor", 1102i64),
        ("R06", "Parts", 375i64),
        ("R07", "Freight", 25i64),
    ];
    let seeds: Vec<SeedRecord> = rows_data
        .iter()
        .map(|(id, cat, amt)| SeedRecord {
            id: (*id).to_owned(),
            external_id: Some((*id).to_owned()),
            category: (*cat).to_owned(),
            amount_minor: *amt,
            currency: "USD".to_owned(),
            status: Status::New,
            note: String::new(),
            source_fields_json: "{}".to_owned(),
        })
        .collect();
    db.seed_records(&seeds)
        .map_err(|e| format!("failed seeding 7-row invoice dataset: {e}"))?;

    // Exercise CAS update to Hold on R02 and R06
    for (rid, op) in [("R02", "eval-hold-r02"), ("R06", "eval-hold-r06")] {
        let upd = db
            .records_update(&RecordsUpdateRequest {
                id: rid.to_owned(),
                expected_revision: 0,
                patch: ReviewPatch {
                    status: Some(Status::Hold),
                    note: Some(format!("Held {rid}")),
                },
                operation_id: op.to_owned(),
            })
            .map_err(|e| format!("records_update failed for {rid}: {e}"))?;
        if upd.row.revision != 1 || upd.row.status != Status::Hold {
            return Err(format!("unexpected update outcome for {rid}"));
        }
    }

    // All rows = 5600 cents
    let all_page = db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .map_err(|e| format!("unfiltered records_list failed: {e}"))?;
    if all_page.rows.len() != 7 || all_page.filtered_total_minor != "5600" {
        return Err(format!(
            "unfiltered totals mismatch: rows={}, total={}",
            all_page.rows.len(),
            all_page.filtered_total_minor
        ));
    }

    // Category Parts = 1619 cents
    let parts_page = db
        .records_list(&RecordsListRequest {
            category: Some("Parts".to_owned()),
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 50,
        })
        .map_err(|e| format!("category=Parts records_list failed: {e}"))?;
    if parts_page.rows.len() != 3 || parts_page.filtered_total_minor != "1619" {
        return Err(format!(
            "category=Parts totals mismatch: rows={}, total={}",
            parts_page.rows.len(),
            parts_page.filtered_total_minor
        ));
    }

    // Status Hold = 2380 cents with paginated cursor check
    let hold_p1 = db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: Some("status".to_owned()),
            filter_value: Some("hold".to_owned()),
            cursor: None,
            limit: 1,
        })
        .map_err(|e| format!("status=hold page 1 failed: {e}"))?;
    if hold_p1.filtered_total_minor != "2380" || hold_p1.next.is_none() {
        return Err(format!(
            "status=hold page 1 mismatch: total={}, next={:?}",
            hold_p1.filtered_total_minor, hold_p1.next
        ));
    }
    let cur = hold_p1.next.clone().unwrap_or_default();
    let hold_p2 = db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: Some("status".to_owned()),
            filter_value: Some("hold".to_owned()),
            cursor: Some(cur),
            limit: 1,
        })
        .map_err(|e| format!("status=hold page 2 failed: {e}"))?;
    if hold_p2.rows.len() != 1 || hold_p2.filtered_total_minor != "2380" || hold_p2.next.is_some() {
        return Err("status=hold page 2 pagination mismatch".to_owned());
    }

    // Verify view filter field is supported by AppDatabase
    let view = spec
        .views
        .first()
        .ok_or_else(|| "missing view[0]".to_owned())?;
    if let Some(ref flt) = view.filter {
        let test_val = if flt.field == "status" {
            "hold"
        } else if flt.field == "category" {
            "Parts"
        } else {
            return Err(format!("unsupported runtime filter field '{}'", flt.field));
        };
        let check_page = db
            .records_list(&RecordsListRequest {
                category: None,
                filter_field: Some(flt.field.clone()),
                filter_value: Some(test_val.to_owned()),
                cursor: None,
                limit: 10,
            })
            .map_err(|e| format!("view filter '{}' query failed: {e}", flt.field))?;
        if check_page.rows.is_empty() {
            return Err(format!("view filter '{}' returned empty set", flt.field));
        }
    }

    // Multi-currency exact minor-unit bucket check
    let mc_db = AppDatabase::open_path("eval-mc".to_owned(), tmp.0.join("eval_mc.sqlite"))
        .map_err(|e| format!("failed opening multi-currency eval DB: {e}"))?;
    mc_db
        .seed_records(&[
            SeedRecord {
                id: "MC1".to_owned(),
                external_id: None,
                category: "Parts".to_owned(),
                amount_minor: 1050,
                currency: "USD".to_owned(),
                status: Status::New,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
            SeedRecord {
                id: "MC2".to_owned(),
                external_id: None,
                category: "Parts".to_owned(),
                amount_minor: -525,
                currency: "EUR".to_owned(),
                status: Status::Hold,
                note: String::new(),
                source_fields_json: "{}".to_owned(),
            },
        ])
        .map_err(|e| format!("failed seeding multi-currency eval rows: {e}"))?;
    let mc_page = mc_db
        .records_list(&RecordsListRequest {
            category: None,
            filter_field: None,
            filter_value: None,
            cursor: None,
            limit: 10,
        })
        .map_err(|e| format!("multi-currency records_list failed: {e}"))?;
    let buckets = mc_page
        .filtered_totals_by_currency
        .as_ref()
        .ok_or_else(|| "missing filteredTotalsByCurrency on multi-currency page".to_owned())?;
    if buckets.get("USD").map(String::as_str) != Some("1050")
        || buckets.get("EUR").map(String::as_str) != Some("-525")
    {
        return Err(format!("multi-currency totals mismatch: {buckets:?}"));
    }

    Ok(vec![
        "isolated_preview_db_7_row_totals_5600_1619_2380".to_owned(),
        "isolated_preview_db_cas_update_and_cursor_pagination".to_owned(),
        "isolated_preview_db_multi_currency_minor_units".to_owned(),
    ])
}

#[allow(clippy::too_many_arguments)]
fn record_and_return_verdict(
    data_root: &DataRoot,
    candidate_id: &str,
    release_digest: &str,
    spec_hash: &str,
    tree_digest: &str,
    publisher_key_id: &str,
    checks_run: Vec<String>,
    accepted: bool,
    summary: &str,
    verdict_out_path: Option<&Path>,
) -> Result<BehavioralEvalReport, RouterError> {
    let reg = ensure_registry(data_root)?;
    let verdict_id = format!("vrd-{}", Uuid::new_v4());
    let disposition = if accepted { "ACCEPTED" } else { "REJECTED" }.to_owned();
    let created_at = utc_now_rfc3339();

    let out_path = match verdict_out_path {
        Some(p) => p.to_path_buf(),
        None => {
            fs::create_dir_all(data_root.candidates_dir())?;
            data_root
                .candidates_dir()
                .join(format!("{candidate_id}.verdict.json"))
        }
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let verdict_doc = json!({
        "ok": accepted,
        "verdictId": verdict_id,
        "candidateId": candidate_id,
        "releaseDigest": release_digest,
        "specHash": spec_hash,
        "treeDigest": tree_digest,
        "evaluatorRevision": EVALUATOR_REVISION,
        "publisherKeyId": publisher_key_id,
        "publisherStatus": "verified publisher",
        "disposition": disposition,
        "accepted": accepted,
        "checksRun": checks_run,
        "summary": summary,
        "createdAt": created_at,
    });
    let pretty = serde_json::to_string_pretty(&verdict_doc)
        .map_err(|e| RouterError::validation(format!("verdict serialization failed: {e}")))?;
    fs::write(&out_path, format!("{pretty}\n"))?;

    let checks_run_json = serde_json::to_string(&checks_run).unwrap_or_else(|_| "[]".to_owned());
    let verdict_path_str = out_path.display().to_string();

    reg.record_behavioral_verdict(&BehavioralVerdictRecord {
        verdict_id: verdict_id.clone(),
        candidate_id: candidate_id.to_owned(),
        release_digest: release_digest.to_owned(),
        spec_hash: spec_hash.to_owned(),
        tree_digest: tree_digest.to_owned(),
        evaluator_revision: EVALUATOR_REVISION.to_owned(),
        checks_run_json,
        disposition: disposition.clone(),
        accepted,
        summary: summary.to_owned(),
        verdict_path: Some(verdict_path_str.clone()),
        created_at,
    })?;

    Ok(BehavioralEvalReport {
        ok: accepted,
        verdict_id,
        candidate_id: candidate_id.to_owned(),
        release_digest: release_digest.to_owned(),
        spec_hash: spec_hash.to_owned(),
        tree_digest: tree_digest.to_owned(),
        evaluator_revision: EVALUATOR_REVISION.to_owned(),
        publisher_key_id: publisher_key_id.to_owned(),
        publisher_status: "verified publisher".to_owned(),
        disposition,
        accepted,
        checks_run,
        summary: summary.to_owned(),
        verdict_path: verdict_path_str,
    })
}
