use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use antropic_contract::read_and_verify_deskpkg_file;
use antropic_model_router::budget::{
    available_micro_usd, compute_economics_scorecard, reserve_strict, seed_balance,
    seed_daily_tokens,
};
use antropic_model_router::compiler::{
    SignCandidateMetadata, apply_module_edit_worktree, apply_template_ops, compile_local,
    edit_and_compile, edit_and_compile_for_install, load_active_spec_for_install,
    obtain_author_signing_key, sha256_tree, sha256_tree_digest, sign_candidate,
    sign_candidate_with_metadata, sign_preview_verdict,
};
use antropic_model_router::error::RouterErrorCode;
use antropic_model_router::evaluator::{
    BehavioralEvalExpectations, EVALUATOR_REVISION, evaluate_candidate_package,
};
use antropic_model_router::local_profiler::{local_check_memory_pressure, prompt_assemble};
use antropic_model_router::privacy::{
    PrivacyPreviewSchemaField, PrivacyPreviewSchemaInput, in_app_suggest, policy_set_local_only,
    privacy_dispatch, privacy_edit_preview, privacy_preview_builder,
    privacy_preview_builder_from_schema, scrub_diagnostic_text, telemetry_flush,
    verify_and_consume_builder_receipt, verify_and_consume_builder_receipt_bound,
};
use antropic_model_router::providers::{
    GenerateOptions, check_local_only_endpoint, default_endpoint_for_provider, discover_models,
    generate_appspec, normalize_app_spec_json,
};
use antropic_model_router::repair::{
    RepairLoopOptions, rebase_repair_job, repair_init, repair_record_attempt, revoke_ai_consent,
    run_repair_loop,
};
use antropic_model_router::tariffs::{
    DisjointTariffInput, DisjointUsageInput, estimate_worst_case, lookup_tariff,
    price_disjoint_usage,
};
use antropic_storage::{DataRoot, open_readonly};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp")
            .join(format!("{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).expect("create temp test dir");
        Self { path: base }
    }

    fn data_root(&self) -> DataRoot {
        let dr = self.path.join("data_root");
        DataRoot::resolve(Some(&dr)).expect("resolve temp data root")
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone)]
enum MockMode {
    OkJson,
    OkSse,
    OkSseCrlf,
    SlowStall { delay_ms: u64 },
    HugeUsage,
    MissingUsage,
    Http401,
    Http429 { retry_after: u64 },
    Transient503ThenOk { remaining_fails: Arc<AtomicUsize> },
    Http500,
    InvalidJson,
    BilledInvalidAppSpec,
    MidStreamAbort,
}

async fn spawn_mock_http_server(
    mode: MockMode,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback test port");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let m = mode.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");

                let appspec_str = json!({
                    "specVersion": 1,
                    "archetype": "review-table",
                    "entity": "records",
                    "fields": [
                        { "id": "category", "kind": "text", "label": "Category", "editable": false },
                        { "id": "amountMinor", "kind": "money", "currency": "USD", "scale": 2, "label": "Amount", "editable": false },
                        { "id": "status", "kind": "enum", "values": ["new", "approved", "hold"], "label": "Status", "editable": true },
                        { "id": "note", "kind": "text", "label": "Note", "editable": true }
                    ],
                    "views": [{
                        "id": "ledger",
                        "component": "ReviewTable",
                        "columns": ["category", "amountMinor", "status", "note"],
                        "filter": { "field": "category", "operator": "equals", "optional": true },
                        "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "filtered" }
                    }],
                    "actions": [{ "id": "update_record", "kind": "update", "fields": ["status", "note"] }]
                })
                .to_string();

                if first_line.starts_with("GET /v1/models") {
                    let body = json!({
                        "object": "list",
                        "data": [{ "id": "gpt-4o-mini-mock", "context_window": 128000 }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                match m {
                    MockMode::Http401 => {
                        let body = r#"{"error":{"message":"Invalid key"}}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::Http429 { retry_after } => {
                        let body = r#"{"error":{"message":"Rate limit"}}"#;
                        let resp = format!(
                            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {retry_after}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::Transient503ThenOk { remaining_fails } => {
                        if remaining_fails.load(Ordering::SeqCst) > 0 {
                            remaining_fails.fetch_sub(1, Ordering::SeqCst);
                            let body = r#"{"error":{"message":"Busy"}}"#;
                            let resp = format!(
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            let body = json!({
                                "id": "chatcmpl_ok_after_503",
                                "choices": [{ "message": { "content": appspec_str } }],
                                "usage": {
                                    "prompt_tokens": 120,
                                    "completion_tokens": 45,
                                    "prompt_tokens_details": { "cached_tokens": 32 },
                                    "completion_tokens_details": { "reasoning_tokens": 12 }
                                }
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-request-id: req_retry_ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                    MockMode::Http500 => {
                        let body = r#"{"error":{"message":"Server fault"}}"#;
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::InvalidJson => {
                        let body = "{not-valid-json";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::BilledInvalidAppSpec => {
                        let body = json!({
                            "id": "chatcmpl_billed_bad_spec",
                            "choices": [{ "message": { "content": "{not-valid-appspec" } }],
                            "usage": {
                                "prompt_tokens": 110,
                                "completion_tokens": 35
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-request-id: req_billed_bad_spec\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::MissingUsage => {
                        let body = json!({
                            "id": "chatcmpl_no_usage",
                            "choices": [{ "message": { "content": appspec_str } }]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-request-id: req_no_usage\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::OkSse => {
                        let mid = appspec_str.len() / 2;
                        let c1 = json!({
                            "id": "chatcmpl_sse",
                            "choices": [{ "delta": { "content": &appspec_str[..mid] } }]
                        });
                        let c2 = json!({
                            "id": "chatcmpl_sse",
                            "choices": [{ "delta": { "content": &appspec_str[mid..] }, "finish_reason": "stop" }],
                            "usage": { "prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165 }
                        });
                        let body = format!("data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nx-request-id: req_sse_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::OkSseCrlf => {
                        let mid = appspec_str.len() / 2;
                        let c1 = json!({
                            "id": "chatcmpl_sse_crlf",
                            "choices": [{ "delta": { "content": &appspec_str[..mid] } }]
                        });
                        let c2 = json!({
                            "id": "chatcmpl_sse_crlf",
                            "choices": [{ "delta": { "content": &appspec_str[mid..] }, "finish_reason": "stop" }],
                            "usage": { "prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165 }
                        });
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nx-request-id: req_sse_crlf\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(headers.as_bytes()).await;
                        // Send chunk 1 with \r\n\r\n, then split \r and \n across chunk 2 & 3
                        let _ = sock
                            .write_all(format!("data: {c1}\r\n\r\n").as_bytes())
                            .await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let _ = sock.write_all(format!("data: {c2}\r\n\r").as_bytes()).await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let _ = sock.write_all(b"\ndata: [DONE]\r\n\r\n").await;
                        let _ = sock.shutdown().await;
                    }
                    MockMode::SlowStall { delay_ms } => {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let body = json!({
                            "id": "chatcmpl_slow",
                            "choices": [{ "message": { "content": appspec_str } }],
                            "usage": { "prompt_tokens": 120, "completion_tokens": 45 }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::HugeUsage => {
                        let body = json!({
                            "id": "chatcmpl_huge",
                            "choices": [{ "message": { "content": appspec_str } }],
                            "usage": {
                                "prompt_tokens": 20000,
                                "completion_tokens": 5000
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-request-id: req_huge\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    MockMode::MidStreamAbort => {
                        let c1 = r#"data: {"id":"sse_abort","choices":[{"delta":{"content":"{\"specVersion\":"}}]}"#;
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(headers.as_bytes()).await;
                        let _ = sock.write_all(format!("{c1}\n\n").as_bytes()).await;
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let _ = sock.shutdown().await;
                    }
                    MockMode::OkJson => {
                        let body = json!({
                            "id": "chatcmpl_ok",
                            "choices": [{ "message": { "content": appspec_str } }],
                            "usage": {
                                "prompt_tokens": 120,
                                "completion_tokens": 45,
                                "prompt_tokens_details": { "cached_tokens": 32 },
                                "completion_tokens_details": { "reasoning_tokens": 12 }
                            }
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-request-id: req_ok_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), hits, handle)
}

#[test]
fn tariffs_and_disjoint_usage_pricing_are_exact() {
    let est = estimate_worst_case("openai", "gpt-4o-mini-mock", 1000, 500, 90_000)
        .expect("estimate priced model");
    assert!(est.assumes_cache_miss);
    assert!(est.worst_case_micro_usd > 0);
    assert!(est.fits_deadline);

    let err = lookup_tariff("openai", "unpriced-mystery-model-v9")
        .expect_err("unpriced cloud model must be blocked");
    assert_eq!(err.code(), RouterErrorCode::ValidationError);

    let local = lookup_tariff("ollama", "qwen2.5-coder:3b").expect("local model tariff");
    assert_eq!(local.uncached_input_micro_usd_per_1m, 0);

    let priced = price_disjoint_usage(&DisjointUsageInput {
        uncached_input_tokens: 1000,
        cache_read_tokens: 500,
        cache_write_tokens: 200,
        visible_output_tokens: 300,
        reasoning_tokens: 100,
        tariff: DisjointTariffInput {
            uncached_input_micro_usd_per_1m: 1_000_000,
            cache_read_micro_usd_per_1m: 100_000,
            cache_write_micro_usd_per_1m: 250_000,
            output_micro_usd_per_1m: 4_000_000,
            reasoning_micro_usd_per_1m: 4_000_000,
            reasoning_billed_separately: true,
        },
    })
    .expect("price disjoint buckets");
    assert_eq!(priced.settled_micro_usd, 2700);
    assert_eq!(priced.cache_read_tokens_billed, 500);
}

#[test]
fn appspec_normalization_and_template_ops_work() {
    let tmp = TempTestDir::new("appspec");
    let raw_provider = r#"```json
    {
      "specVersion": 1,
      "archetype": "review-table",
      "entity": "records",
      "fields": [
        { "id": "category", "kind": "text", "label": "Category", "editable": false },
        { "id": "amountMinor", "kind": "money", "currency": "USD", "scale": 2, "label": "Amount", "editable": false },
        { "id": "status", "kind": "enum", "values": ["new", "approved", "hold"], "label": "Status", "editable": true },
        { "id": "note", "kind": "text", "label": "Note", "editable": true }
      ],
      "views": [{
        "id": "ledger",
        "component": "ReviewTable",
        "columns": ["category", "amountMinor", "status", "note"]
      }],
      "actions": [{ "id": "save", "kind": "update", "fields": ["status", "note"] }]
    }
    ```"#;
    let spec = normalize_app_spec_json(raw_provider).expect("normalize kind/label");
    let spec_path = tmp.path.join("spec.json");
    let ops_path = tmp.path.join("ops.json");
    let out_path = tmp.path.join("spec_v11.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();
    fs::write(
        &ops_path,
        json!([
            { "op": "addFilter", "viewId": "ledger", "field": "category", "operator": "equals", "optional": true },
            { "op": "setFooter", "viewId": "ledger", "aggregate": "sum", "field": "amountMinor", "scope": "filtered" }
        ])
        .to_string(),
    )
    .unwrap();

    apply_template_ops(&spec_path, &ops_path, &out_path).expect("apply template ops");
    let updated_raw = fs::read_to_string(&out_path).unwrap();
    let updated = antropic_contract::parse_and_validate_app_spec(&updated_raw).unwrap();
    assert_eq!(updated.views[0].filter.as_ref().unwrap().field, "category");
    assert!(updated.views[0].footer.is_some());
}

#[test]
fn module_edit_cas_atomicity_and_allowlist_guards() {
    let tmp = TempTestDir::new("modedit");
    let wt = tmp.path.join("wt");
    fs::create_dir_all(wt.join("src/views")).unwrap();
    let summary_rel = "src/views/SummaryBanner.js";
    let summary_orig = "// header\nexport const a = 1;\nexport const b = 2;\n";
    fs::write(wt.join(summary_rel), summary_orig).unwrap();

    let tree = sha256_tree(&wt).unwrap();
    let base_digest = sha256_tree_digest(&tree).unwrap();
    let file_digest = tree[summary_rel].clone();

    // 1. Valid replaceUniqueSpan
    let patch_ok = tmp.path.join("patch_ok.json");
    fs::write(
        &patch_ok,
        json!({
            "baseDigest": base_digest,
            "operations": [{
                "op": "replaceUniqueSpan",
                "path": summary_rel,
                "expectedFileDigest": file_digest,
                "search": "export const a = 1;",
                "replace": "export const a = 42;"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let out_ok = tmp.path.join("out_ok");
    let res = apply_module_edit_worktree(&wt, &patch_ok, &out_ok).expect("valid patch");
    assert_ne!(res["preimageDigest"], res["postimageDigest"]);
    assert!(
        fs::read_to_string(out_ok.join(summary_rel))
            .unwrap()
            .contains("a = 42")
    );
    // Worktree untouched
    assert_eq!(
        fs::read_to_string(wt.join(summary_rel)).unwrap(),
        summary_orig
    );

    // 2. Stale baseDigest -> CAS_CONFLICT
    let patch_stale = tmp.path.join("patch_stale.json");
    fs::write(
        &patch_stale,
        json!({
            "baseDigest": "0".repeat(64),
            "operations": [{
                "op": "replaceFile",
                "path": summary_rel,
                "expectedFileDigest": file_digest,
                "content": "// x"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = apply_module_edit_worktree(&wt, &patch_stale, &tmp.path.join("out_stale"))
        .expect_err("stale baseDigest must fail");
    assert_eq!(err.code(), RouterErrorCode::CasConflict);

    // 3. Disallowed path -> DISALLOWED_PATH
    let patch_bad_path = tmp.path.join("patch_bad_path.json");
    fs::write(
        &patch_bad_path,
        json!({
            "baseDigest": base_digest,
            "operations": [{
                "op": "replaceFile",
                "path": "Cargo.lock",
                "expectedFileDigest": "0".repeat(64),
                "content": "bad"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = apply_module_edit_worktree(&wt, &patch_bad_path, &tmp.path.join("out_bad_path"))
        .expect_err("disallowed path must fail");
    assert_eq!(err.code(), RouterErrorCode::DisallowedPath);

    // 4. Zero match replaceUniqueSpan -> atomic failure
    let patch_zero = tmp.path.join("patch_zero.json");
    fs::write(
        &patch_zero,
        json!({
            "baseDigest": base_digest,
            "operations": [{
                "op": "replaceUniqueSpan",
                "path": summary_rel,
                "expectedFileDigest": file_digest,
                "search": "NON_EXISTENT",
                "replace": "X"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(apply_module_edit_worktree(&wt, &patch_zero, &tmp.path.join("out_zero")).is_err());
}

#[test]
fn compile_local_determinism_src_guards_receipt_and_signing() {
    let tmp = TempTestDir::new("compile");
    let dr = tmp.data_root();
    let wrapper_spec = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../eval/e2e/fixtures/golden_vectors/appspec_v1_valid.json");

    let out1 = tmp.path.join("out1");
    let out2 = tmp.path.join("out2");
    let r1 = compile_local(&dr, &wrapper_spec, &out1, None, None, None, false).expect("compile 1");
    let r2 = compile_local(&dr, &wrapper_spec, &out2, None, None, None, true)
        .expect("compile 2 with receipt");
    assert_eq!(r1["outputDigest"], r2["outputDigest"]);
    assert!(r2["validationReceiptId"].as_str().is_some());
    assert_eq!(sha256_tree(&out1).unwrap(), sha256_tree(&out2).unwrap());

    let records_json = fs::read_to_string(out1.join("schema/records.json")).unwrap();
    assert!(!records_json.contains("CREATE TABLE"));
    assert!(out1.join("sbom.cdx.json").is_file());
    assert!(out1.join("notices/THIRD_PARTY.txt").is_file());

    // Signing without receipt must fail
    let pkg_fail = tmp.path.join("fail.deskpkg");
    assert!(sign_candidate(&dr, &out1, Some(&"a".repeat(64)), &pkg_fail).is_err());

    // Signing with valid receipt must succeed and verify
    let pkg_ok = tmp.path.join("ok.deskpkg");
    let signed = sign_candidate(&dr, &out2, None, &pkg_ok).expect("sign valid candidate");
    let verified = read_and_verify_deskpkg_file(&pkg_ok).expect("verify signed pkg");
    assert_eq!(signed["releaseDigest"], verified.release_digest);

    // Preview verdict
    let verdict_path = tmp.path.join("verdict.json");
    let v = sign_preview_verdict(&pkg_ok, &verdict_path).expect("sign verdict");
    assert_eq!(v["releaseDigest"], verified.release_digest);
    assert_ne!(v["evaluatorRevision"], EVALUATOR_REVISION);
    assert_eq!(v["verdictKind"], "manifest_only");
    assert_eq!(v["behavioralEvaluated"], false);

    // Syntax error must omit host path and report relative file name
    let bad_src = tmp.path.join("bad_src");
    fs::create_dir_all(&bad_src).unwrap();
    fs::write(
        bad_src.join("SummaryBanner.js"),
        "export const broken = ( ;;;\n",
    )
    .unwrap();
    let err = compile_local(
        &dr,
        &wrapper_spec,
        &tmp.path.join("out_bad_src"),
        Some(&bad_src),
        None,
        None,
        false,
    )
    .expect_err("broken JS syntax must fail");
    let msg = err.to_string();
    assert!(msg.contains("SummaryBanner.js"));
    assert!(!msg.contains(&tmp.path.display().to_string()));

    // edit-and-compile atomic flow
    let wt = tmp.path.join("ec_wt");
    fs::create_dir_all(wt.join("src")).unwrap();
    let js_orig = "export const title = 'old';\n";
    fs::write(wt.join("src/Banner.js"), js_orig).unwrap();
    let wt_tree = sha256_tree(&wt).unwrap();
    let patch_ec = tmp.path.join("patch_ec.json");
    fs::write(
        &patch_ec,
        json!({
            "baseDigest": sha256_tree_digest(&wt_tree).unwrap(),
            "operations": [{
                "op": "replaceUniqueSpan",
                "path": "src/Banner.js",
                "expectedFileDigest": wt_tree["src/Banner.js"],
                "search": "'old'",
                "replace": "'new'"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let ec_out = tmp.path.join("ec_out");
    let ec_res = edit_and_compile(&dr, &wt, &patch_ec, &ec_out).expect("edit_and_compile");
    assert!(ec_res["validationReceiptId"].as_str().is_some());
    assert!(
        fs::read_to_string(ec_out.join("src/Banner.js"))
            .unwrap()
            .contains("'new'")
    );
}

#[test]
fn atomic_budget_ledger_and_economics_scorecard() {
    let tmp = TempTestDir::new("budget");
    let dr = tmp.data_root();
    let app_id = "app-atomic-test";
    seed_balance(&dr, app_id, 50_000).unwrap();
    assert_eq!(available_micro_usd(&dr, app_id).unwrap(), 50_000);

    reserve_strict(&dr, app_id, "job-1", 40_000).expect("first 40k reservation succeeds");
    assert_eq!(available_micro_usd(&dr, app_id).unwrap(), 10_000);

    let err =
        reserve_strict(&dr, app_id, "job-2", 40_000).expect_err("second 40k reservation must fail");
    assert_eq!(err.code(), RouterErrorCode::BudgetInsufficient);

    let traj = tmp.path.join("traj.jsonl");
    fs::write(
        &traj,
        concat!(
            r#"{"run_id":"r1","strategy":"full_file","status":"accepted","settled_micro_usd":10000,"eval_micro_usd":1000}"#,
            "\n",
            r#"{"run_id":"r1","strategy":"full_file","status":"accepted","settled_micro_usd":10000,"eval_micro_usd":1000}"#,
            "\n",
            r#"{"run_id":"r2","strategy":"full_file","status":"rejected","settled_micro_usd":10000,"eval_micro_usd":1000}"#,
            "\n",
            r#"{"run_id":"r3","strategy":"targeted_patch","status":"accepted","settled_micro_usd":3000,"eval_micro_usd":1000}"#,
            "\n",
            r#"{"run_id":"r4","strategy":"unsafe","status":"accepted","settled_micro_usd":500,"eval_micro_usd":100,"invariant_violation":true}"#,
            "\n"
        ),
    )
    .unwrap();
    let sc = compute_economics_scorecard(&traj).unwrap();
    assert_eq!(
        sc["byStrategy"]["full_file"]["upstreamCostPerAcceptedMicroUsd"],
        20000
    );
    assert_eq!(
        sc["byStrategy"]["targeted_patch"]["upstreamCostPerAcceptedMicroUsd"],
        3000
    );
    assert_eq!(sc["byStrategy"]["unsafe"]["eligible"], false);
    assert_eq!(sc["pairedEditSaving"], 0.85);
}

#[test]
fn privacy_preview_edit_scrub_and_prompt_cache() {
    let tmp = TempTestDir::new("privacy_prompt");
    let dr = tmp.data_root();

    let csv_path = tmp.path.join("canary.csv");
    fs::write(
        &csv_path,
        "id,category,amount,currency,status,note\nC1,Parts,10.00,USD,new,CANARY_ROW_SECRET_999\n",
    )
    .unwrap();
    let preview = privacy_preview_builder(
        &dr,
        &csv_path,
        "openai",
        "gpt-4o-mini-mock",
        "http://127.0.0.1:9999",
        "Review invoices",
        Some(120),
    )
    .unwrap();
    let preview_str = serde_json::to_string(&preview).unwrap();
    assert!(!preview_str.contains("CANARY_ROW_SECRET_999"));
    assert!(!preview_str.contains(&tmp.path.display().to_string()));

    let p_file = tmp.path.join("preview.json");
    fs::write(&p_file, preview_str).unwrap();
    let edited = privacy_edit_preview(&dr, &p_file, r#"{"goal":"Sanitized"}"#).unwrap();
    assert_ne!(preview["payloadDigest"], edited["payloadDigest"]);

    let scrubbed = scrub_diagnostic_text(
        "Error in /Users/alice/secret.csv row CANARY_ROW_XYZ key CANARY_KEY_123 sk-1234567890abcdef\nSyntaxError: bad token",
    );
    assert!(!scrubbed.contains("/Users/alice/"));
    assert!(!scrubbed.contains("CANARY_ROW_XYZ"));
    assert!(!scrubbed.contains("CANARY_KEY_123"));
    assert!(!scrubbed.contains("sk-1234567890abcdef"));
    assert!(scrubbed.contains("SyntaxError: bad token"));

    policy_set_local_only(&dr, true, None, None, None, None).unwrap();
    assert_eq!(
        telemetry_flush(&dr, "http://127.0.0.1:9999")
            .expect_err("local-only blocks telemetry")
            .code(),
        RouterErrorCode::LocalOnlyBlocked
    );

    // Prompt cache prefix invariance & compaction
    let out1 = tmp.path.join("p1.txt");
    let out2 = tmp.path.join("p2.txt");
    prompt_assemble(
        "Task 1",
        Some("sha256:abc"),
        None,
        None,
        Some(r#"["d1"]"#),
        None,
        None,
        Some("cold"),
        Some(&out1),
    )
    .unwrap();
    prompt_assemble(
        "Task 2",
        Some("sha256:abc"),
        None,
        None,
        Some(r#"["d1","d2"]"#),
        None,
        None,
        Some("warm"),
        Some(&out2),
    )
    .unwrap();
    let b1 = fs::read(&out1).unwrap();
    let b2 = fs::read(&out2).unwrap();
    let marker = b"ACCEPTED_DELTAS";
    let idx1 = b1.windows(marker.len()).position(|w| w == marker).unwrap();
    let idx2 = b2.windows(marker.len()).position(|w| w == marker).unwrap();
    assert_eq!(idx1, idx2);
    assert_eq!(&b1[..idx1], &b2[..idx2]);
    assert!(b2.len() > b1.len());

    let big_deltas = tmp.path.join("big_deltas.json");
    let arr: Vec<Value> = (0..30)
        .map(|i| json!({"id": i, "pad": "x".repeat(512)}))
        .collect();
    fs::write(&big_deltas, serde_json::to_string(&arr).unwrap()).unwrap();
    let comp = prompt_assemble(
        "Compact",
        Some("sha256:tree"),
        Some("sha256:old"),
        Some("sha256:live"),
        None,
        Some(&big_deltas),
        Some(1024),
        None,
        None,
    )
    .unwrap();
    assert_eq!(comp["compacted"], true);
    assert_eq!(comp["cacheDiscarded"], true);
    assert_eq!(comp["authoritativeTreeDigest"], "sha256:live");

    let mp = local_check_memory_pressure(Some(1200), Some(2048), Some(4500));
    assert_eq!(mp["thrashWarning"], true);
}

#[test]
fn mock_http_sse_providers_repair_and_cli_integration() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = TempTestDir::new("http_mock");
        let dr = tmp.data_root();

        // 1. Discover + SSE Generate
        let (ep_sse, _hits, _h1) = spawn_mock_http_server(MockMode::OkSse).await;
        let disc = discover_models(&dr, "openai", &ep_sse).await.unwrap();
        assert_eq!(disc["status"], "probed");

        let gen_sse = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "SSE test".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_sse),
                model: None,
                app_id: Some("app-sse".to_owned()),
                work_class: Some("template-edit".to_owned()),
                deadline_ms: Some(15_000),
                max_attempts: 3,
                no_repair: false,
                stream: true,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .unwrap();
        assert!(gen_sse.usage.is_final);
        assert!(!gen_sse.reservation_held);

        // 2. 401 -> SETTINGS_REPAIR with 0 retries
        let (ep_401, hits_401, _h2) = spawn_mock_http_server(MockMode::Http401).await;
        let err_401 = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "401".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_401),
                model: None,
                app_id: None,
                work_class: None,
                deadline_ms: Some(10_000),
                max_attempts: 3,
                no_repair: false,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("401 must fail");
        assert_eq!(err_401.code(), RouterErrorCode::SettingsRepair);
        assert_eq!(hits_401.load(Ordering::SeqCst), 1);

        // 3. 429 Retry-After > deadline aborts immediately
        let (ep_429, _hits_429, _h3) =
            spawn_mock_http_server(MockMode::Http429 { retry_after: 5 }).await;
        let t0 = Instant::now();
        assert!(
            generate_appspec(
                &dr,
                GenerateOptions {
                    goal: "429".to_owned(),
                    provider: Some("openai".to_owned()),
                    endpoint: Some(ep_429),
                    model: None,
                    app_id: None,
                    work_class: None,
                    deadline_ms: Some(1000),
                    max_attempts: 3,
                    no_repair: false,
                    stream: false,
                    cancel_after_ms: None,
                    base_spec: None,
                    base_digest: None,
                    keychain_account: None,
                },
            )
            .await
            .is_err()
        );
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 4. Mid-stream cancel holds reservation
        let (ep_abort, _hits_abort, _h4) = spawn_mock_http_server(MockMode::MidStreamAbort).await;
        let err_cancel = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "cancel".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_abort),
                model: None,
                app_id: Some("app-cancel".to_owned()),
                work_class: Some("template-edit".to_owned()),
                deadline_ms: Some(10_000),
                max_attempts: 3,
                no_repair: false,
                stream: true,
                cancel_after_ms: Some(10),
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("cancel must fail");
        let cancel_json = err_cancel.to_error_json(None);
        assert_eq!(cancel_json["canceled"], true);
        assert_eq!(cancel_json["reservationHeld"], true);

        // 5. Missing usage -> HELD_UNKNOWN
        let (ep_no_u, _hits_nu, _h5) = spawn_mock_http_server(MockMode::MissingUsage).await;
        let res_nu = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "missing usage".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_no_u),
                model: None,
                app_id: Some("app-nu".to_owned()),
                work_class: None,
                deadline_ms: Some(10_000),
                max_attempts: 3,
                no_repair: false,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .unwrap();
        assert!(!res_nu.usage.is_final);
        assert!(res_nu.reservation_held);
        assert_eq!(res_nu.cost_status, "estimated");

        // 6. Repair loop: infra flake + rebase + consent + repeat + max attempts
        let (ep_503_ok, _h503, _h6) = spawn_mock_http_server(MockMode::Transient503ThenOk {
            remaining_fails: Arc::new(AtomicUsize::new(1)),
        })
        .await;
        let rep_flake = run_repair_loop(
            &dr,
            RepairLoopOptions {
                work_class: Some("standard-template".to_owned()),
                job_id: Some("job-flake".to_owned()),
                max_steps_this_run: None,
                resume: false,
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_503_ok),
                seed_fault: None,
                simulate_infra_flake: true,
                mock_response_kind: None,
                remaining_budget_micro_usd: None,
                distinct_failures: false,
                keychain_account: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(rep_flake["attemptsUsed"], 1);
        assert_eq!(rep_flake["stoppedReason"], "PASS");

        // Rebase preserves attempts and settled micro-USD
        repair_init(&dr, "job-reb", Some("sha256:v1"), Some("template-edit")).unwrap();
        repair_record_attempt(&dr, "job-reb", 15_000, "ERR1").unwrap();
        let reb = rebase_repair_job(&dr, "job-reb", Some("sha256:v1"), "sha256:v2").unwrap();
        assert_eq!(reb["attemptsUsed"], 1);
        assert_eq!(reb["settledMicroUsd"], 15_000);
        revoke_ai_consent(&dr, "job-reb").unwrap();
        let consent_err = run_repair_loop(
            &dr,
            RepairLoopOptions {
                work_class: None,
                job_id: Some("job-reb".to_owned()),
                max_steps_this_run: None,
                resume: true,
                provider: Some("openai".to_owned()),
                endpoint: None,
                seed_fault: None,
                simulate_infra_flake: false,
                mock_response_kind: None,
                remaining_budget_micro_usd: None,
                distinct_failures: false,
                keychain_account: None,
            },
        )
        .await
        .expect_err("revoked consent must halt");
        assert_eq!(consent_err.code(), RouterErrorCode::ConsentChanged);

        // Distinct failures -> 3 calls -> MAX_ATTEMPTS
        let (ep_500, hits_500, _h7) = spawn_mock_http_server(MockMode::Http500).await;
        let max_err = run_repair_loop(
            &dr,
            RepairLoopOptions {
                work_class: Some("standard-template".to_owned()),
                job_id: Some("job-max".to_owned()),
                max_steps_this_run: None,
                resume: false,
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_500),
                seed_fault: None,
                simulate_infra_flake: false,
                mock_response_kind: None,
                remaining_budget_micro_usd: None,
                distinct_failures: true,
                keychain_account: None,
            },
        )
        .await
        .expect_err("3 distinct failures must hit MAX_ATTEMPTS");
        assert_eq!(max_err.code(), RouterErrorCode::MaxAttempts);
        assert_eq!(hits_500.load(Ordering::SeqCst), 3);

        // Repeat failure -> 2 calls -> REPEAT_FAILURE
        let (ep_inv, hits_inv, _h8) = spawn_mock_http_server(MockMode::InvalidJson).await;
        let rep_err = run_repair_loop(
            &dr,
            RepairLoopOptions {
                work_class: Some("standard-template".to_owned()),
                job_id: Some("job-rep".to_owned()),
                max_steps_this_run: None,
                resume: false,
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_inv),
                seed_fault: None,
                simulate_infra_flake: false,
                mock_response_kind: None,
                remaining_budget_micro_usd: None,
                distinct_failures: false,
                keychain_account: None,
            },
        )
        .await
        .expect_err("repeat invalid json must stop on 2nd call");
        assert_eq!(rep_err.code(), RouterErrorCode::RepeatFailure);
        assert_eq!(hits_inv.load(Ordering::SeqCst), 2);

        // 7. In-App Suggest daily token cap & cancel & privacy dispatch
        let iid = "99999999-9999-4999-8999-999999990001";
        let (ep_ok, hits_ok, _h9) = spawn_mock_http_server(MockMode::OkJson).await;
        let cancel_res = in_app_suggest(
            &dr,
            iid,
            "A1",
            "review-anomaly",
            "openai",
            &ep_ok,
            "cancel",
            None,
        )
        .await
        .unwrap();
        assert_eq!(cancel_res["canceled"], true);
        assert_eq!(hits_ok.load(Ordering::SeqCst), 0);

        seed_daily_tokens(&dr, iid, 99_950).unwrap();
        let cap_err = in_app_suggest(
            &dr,
            iid,
            "A1",
            "review-anomaly",
            "openai",
            &ep_ok,
            "send-once",
            None,
        )
        .await
        .expect_err("daily 100k token cap must block");
        assert_eq!(cap_err.code(), RouterErrorCode::BudgetInsufficient);

        // Privacy dispatch rejects tampered payload pre-send, succeeds on exact match
        let csv_p = tmp.path.join("p.csv");
        fs::write(&csv_p, "id,amount\nA1,10.00\n").unwrap();
        let rcpt = privacy_preview_builder(
            &dr,
            &csv_p,
            "openai",
            "gpt-4o-mini-mock",
            &ep_ok,
            "Test",
            Some(60),
        )
        .unwrap();
        let rcpt_p = tmp.path.join("rcpt.json");
        fs::write(&rcpt_p, serde_json::to_string(&rcpt).unwrap()).unwrap();
        assert!(
            privacy_dispatch(&dr, &rcpt_p, true, Some("tampered"), None, None, None, None,)
                .await
                .is_err()
        );
        assert_eq!(hits_ok.load(Ordering::SeqCst), 0);

        let disp_ok = privacy_dispatch(&dr, &rcpt_p, true, None, None, None, None, None)
            .await
            .unwrap();
        assert_eq!(disp_ok["dispatched"], true);
        assert_eq!(hits_ok.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn cli_binary_out_json_on_error_and_bare_integer_budget_available() {
    let bin = env!("CARGO_BIN_EXE_antropic-router");
    let tmp = TempTestDir::new("cli_bin");
    let dr_str = tmp.path.join("data_root").display().to_string();

    let out_seed = Command::new(bin)
        .args([
            "--data-root",
            &dr_str,
            "budget-seed-balance",
            "--app-id",
            "cli-app",
            "--micro-usd",
            "100000",
        ])
        .output()
        .expect("run budget-seed-balance");
    assert!(out_seed.status.success());

    let out_resv = Command::new(bin)
        .args([
            "--data-root",
            &dr_str,
            "budget-reserve",
            "--app-id",
            "cli-app",
            "--job-id",
            "job-cli-1",
            "--micro-usd",
            "40000",
        ])
        .output()
        .expect("run budget-reserve");
    assert!(out_resv.status.success());

    let out_avail = Command::new(bin)
        .args([
            "--data-root",
            &dr_str,
            "budget-available",
            "--app-id",
            "cli-app",
        ])
        .output()
        .expect("run budget-available");
    assert!(out_avail.status.success());
    assert_eq!(String::from_utf8_lossy(&out_avail.stdout).trim(), "60000");

    // Non-zero exit writes structured error JSON to --out-json
    let err_json_path = tmp.path.join("unpriced_err.json");
    let out_err = Command::new(bin)
        .args([
            "--data-root",
            &dr_str,
            "--out-json",
            &err_json_path.display().to_string(),
            "generate",
            "--provider",
            "openai",
            "--model",
            "unpriced-mystery-model-v9",
            "--endpoint",
            "http://127.0.0.1:9999",
            "--goal",
            "test",
        ])
        .output()
        .expect("run unpriced generate");
    assert!(!out_err.status.success());
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&err_json_path).unwrap()).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["disposition"], "BLOCKED");
    assert_eq!(parsed["code"], "VALIDATION_ERROR");
}

#[test]
fn regression_sign_candidate_rejects_tampered_dir_with_historical_digest() {
    let tmp = TempTestDir::new("reg_sign_tamper");
    let dr = tmp.data_root();
    let wrapper_spec = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../eval/e2e/fixtures/golden_vectors/appspec_v1_valid.json");

    let valid_out = tmp.path.join("valid_out");
    let compiled = compile_local(&dr, &wrapper_spec, &valid_out, None, None, None, true)
        .expect("compile with receipt");
    let valid_digest = compiled["outputDigest"].as_str().expect("outputDigest");

    // Copy valid build and inject unvalidated file
    let tampered_out = tmp.path.join("tampered_out");
    fs::create_dir_all(tampered_out.join("app/assets")).unwrap();
    fs::create_dir_all(tampered_out.join("assets")).unwrap();
    fs::create_dir_all(tampered_out.join("notices")).unwrap();
    fs::create_dir_all(tampered_out.join("schema")).unwrap();
    for rel in [
        "app/index.html",
        "app/assets/index.js",
        "app/assets/style.css",
        "app/spec.json",
        "assets/icon.png",
        "notices/THIRD_PARTY.txt",
        "sbom.cdx.json",
        "schema/records.json",
    ] {
        fs::copy(valid_out.join(rel), tampered_out.join(rel)).unwrap();
    }
    fs::write(
        tampered_out.join("app/evil.js"),
        "console.log('TAMPERED_UNVALIDATED');\n",
    )
    .unwrap();

    let tampered_pkg = tmp.path.join("tampered.deskpkg");
    let err = sign_candidate(&dr, &tampered_out, Some(valid_digest), &tampered_pkg)
        .expect_err("tampered dir must be rejected even with historical valid digest");
    assert_eq!(err.code(), RouterErrorCode::ValidationError);
    assert!(!tampered_pkg.exists());
}

#[test]
fn regression_apply_module_edit_rejects_overlapping_out_and_worktree_dirs() {
    let tmp = TempTestDir::new("reg_modedit_overlap");
    let wt = tmp.path.join("wt");
    fs::create_dir_all(wt.join("src")).unwrap();
    let rel = "src/App.js";
    let orig = "export const v = 1;\n";
    fs::write(wt.join(rel), orig).unwrap();

    let tree = sha256_tree(&wt).unwrap();
    let patch = tmp.path.join("patch.json");
    fs::write(
        &patch,
        json!({
            "baseDigest": sha256_tree_digest(&tree).unwrap(),
            "operations": [{
                "op": "replaceFile",
                "path": rel,
                "expectedFileDigest": tree[rel],
                "content": "export const v = 2;\n"
            }]
        })
        .to_string(),
    )
    .unwrap();

    // out_dir == worktree_dir
    let err_same = apply_module_edit_worktree(&wt, &patch, &wt)
        .expect_err("out_dir == worktree_dir must fail");
    assert_eq!(err_same.code(), RouterErrorCode::ValidationError);
    assert_eq!(fs::read_to_string(wt.join(rel)).unwrap(), orig);

    // out_dir inside worktree_dir (non-existent nested path)
    let err_inside = apply_module_edit_worktree(&wt, &patch, &wt.join("nested/out"))
        .expect_err("out_dir inside worktree_dir must fail");
    assert_eq!(err_inside.code(), RouterErrorCode::ValidationError);
    assert_eq!(fs::read_to_string(wt.join(rel)).unwrap(), orig);

    // worktree_dir inside out_dir (parent directory)
    let err_parent = apply_module_edit_worktree(&wt, &patch, &tmp.path)
        .expect_err("worktree_dir inside out_dir must fail");
    assert_eq!(err_parent.code(), RouterErrorCode::ValidationError);
    assert_eq!(fs::read_to_string(wt.join(rel)).unwrap(), orig);
}

#[test]
fn regression_compile_local_src_dir_rejects_uppercase_remote_urls() {
    let tmp = TempTestDir::new("reg_uppercase_url");
    let dr = tmp.data_root();
    let wrapper_spec = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../eval/e2e/fixtures/golden_vectors/appspec_v1_valid.json");

    let bad_src = tmp.path.join("src_upper");
    fs::create_dir_all(&bad_src).unwrap();
    fs::write(
        bad_src.join("Evil.js"),
        "import x from \"HTTPS://evil.example/x.js\";\nexport const y = x;\n",
    )
    .unwrap();

    let out_dir = tmp.path.join("out_sentinel");
    fs::create_dir_all(&out_dir).unwrap();
    let keep = out_dir.join("KEEP.txt");
    fs::write(&keep, "sentinel").unwrap();

    let err = compile_local(
        &dr,
        &wrapper_spec,
        &out_dir,
        Some(&bad_src),
        None,
        None,
        false,
    )
    .expect_err("uppercase HTTPS:// remote URL must be rejected");
    assert_eq!(err.code(), RouterErrorCode::ValidationError);
    assert!(keep.exists());
}

#[test]
fn regression_local_only_and_async_fixes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = TempTestDir::new("reg_async");
        let dr = tmp.data_root();

        // 1. Local-only with empty engines blocks remote ollama/mlx pre-connect, allows loopback http
        policy_set_local_only(&dr, true, None, None, None, None).unwrap();
        let remote_err = discover_models(&dr, "ollama", "http://remote.invalid:11434")
            .await
            .expect_err("remote ollama endpoint must be blocked pre-connect under local-only");
        assert_eq!(remote_err.code(), RouterErrorCode::CapabilityUnavailable);
        assert_eq!(
            remote_err.to_error_json(None)["verificationStatus"],
            "unverified"
        );
        let https_err = check_local_only_endpoint(&dr, None, "ollama", "https://127.0.0.1:11434")
            .expect_err("https local endpoint must be blocked under local-only");
        assert_eq!(https_err.code(), RouterErrorCode::CapabilityUnavailable);
        assert!(check_local_only_endpoint(&dr, None, "ollama", "http://127.0.0.1:11434").is_ok());
        assert!(check_local_only_endpoint(&dr, None, "mlx", "http://localhost:11434").is_ok());
        assert!(check_local_only_endpoint(&dr, None, "ollama", "http://[::1]:11434").is_ok());

        // Turn off local-only for remaining provider/repair probes
        policy_set_local_only(&dr, false, None, None, None, None).unwrap();

        // 2. repair-loop --work-class strict-local --provider openai fails pre-connect with 0 HTTP hits
        let (ep_ok, hits_ok, _h1) = spawn_mock_http_server(MockMode::OkJson).await;
        let strict_err = run_repair_loop(
            &dr,
            RepairLoopOptions {
                work_class: Some("strict-local".to_owned()),
                job_id: Some("job-strict-cloud".to_owned()),
                max_steps_this_run: None,
                resume: false,
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_ok.clone()),
                seed_fault: None,
                simulate_infra_flake: false,
                mock_response_kind: None,
                remaining_budget_micro_usd: None,
                distinct_failures: false,
                keychain_account: None,
            },
        )
        .await
        .expect_err("strict-local with cloud provider must fail pre-connect");
        assert_eq!(strict_err.code(), RouterErrorCode::BudgetInsufficient);
        assert_eq!(hits_ok.load(Ordering::SeqCst), 0);

        // 3. generate --deadline-ms 200 aborts stalled 2500ms server well under 1.0s
        let (ep_slow, _hits_slow, _h2) =
            spawn_mock_http_server(MockMode::SlowStall { delay_ms: 2500 }).await;
        let t0 = Instant::now();
        let slow_err = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "stall test".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_slow),
                model: None,
                app_id: None,
                work_class: None,
                deadline_ms: Some(200),
                max_attempts: 1,
                no_repair: false,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("stalled server must abort at deadline_ms");
        let elapsed = t0.elapsed();
        assert_eq!(slow_err.code(), RouterErrorCode::ProviderError);
        assert_eq!(slow_err.0.reason.as_deref(), Some("TIMEOUT"));
        assert!(
            elapsed < Duration::from_secs(1),
            "expected <1s abort, got {elapsed:?}"
        );

        // 4. in-app-suggest on missing-usage leaves budget_ledger at HELD_UNKNOWN, usage_known = 0
        let (ep_nu, _hits_nu, _h3) = spawn_mock_http_server(MockMode::MissingUsage).await;
        let iid_nu = "77777777-7777-4777-8777-777777770001";
        let res_nu = in_app_suggest(
            &dr,
            iid_nu,
            "A1",
            "review-anomaly",
            "openai",
            &ep_nu,
            "send-once",
            None,
        )
        .await
        .expect("in-app-suggest missing usage succeeds with held reservation");
        assert_eq!(res_nu["reservationHeld"], true);
        assert_eq!(res_nu["costStatus"], "estimated");
        assert_eq!(res_nu["dailyTokensUsed"], 0);

        let conn = open_readonly(&dr.registry_db_path()).unwrap();
        let row: (String, i64, i64, i64, Option<i64>) = conn
            .query_row(
                "SELECT status, usage_known, tokens_in, tokens_out, settled_micro_usd
                 FROM budget_ledger WHERE install_id = ?1 ORDER BY rowid DESC LIMIT 1",
                rusqlite::params![iid_nu],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(row.0, "HELD_UNKNOWN");
        assert_eq!(row.1, 0);
        assert_eq!(row.2, 0);
        assert_eq!(row.3, 0);
        assert_eq!(row.4, None);

        // in-app-suggest rejects settled cost > 2000 micro-USD instead of clamping
        let (ep_huge, _hits_huge, _h4) = spawn_mock_http_server(MockMode::HugeUsage).await;
        let huge_err = in_app_suggest(
            &dr,
            "77777777-7777-4777-8777-777777770002",
            "A1",
            "review-anomaly",
            "openai",
            &ep_huge,
            "send-once",
            None,
        )
        .await
        .expect_err("cost > 2000 micro-USD must fail with BUDGET_INSUFFICIENT");
        assert_eq!(huge_err.code(), RouterErrorCode::BudgetInsufficient);

        // 5. read_sse_stream handles CRLF (\r\n\r\n) frames incrementally (even split across chunks)
        let (ep_crlf, _hits_crlf, _h5) = spawn_mock_http_server(MockMode::OkSseCrlf).await;
        let gen_crlf = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "CRLF SSE test".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_crlf),
                model: None,
                app_id: Some("app-sse-crlf".to_owned()),
                work_class: Some("template-edit".to_owned()),
                deadline_ms: Some(15_000),
                max_attempts: 1,
                no_repair: false,
                stream: true,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect("CRLF SSE streaming must parse incrementally");
        assert!(gen_crlf.usage.is_final);
        assert!(!gen_crlf.reservation_held);
    });
}

#[test]
fn regression_generate_strict_local_blocks_openai_compat_pre_connect_and_allows_ollama() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = TempTestDir::new("reg_gen_strict_local");
        let dr = tmp.data_root();
        let app_id = "poor-app";
        seed_balance(&dr, app_id, 0).unwrap();
        assert_eq!(available_micro_usd(&dr, app_id).unwrap(), 0);

        let (ep_compat, hits_compat, _h_compat) = spawn_mock_http_server(MockMode::OkJson).await;
        let err = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "strict-local openai-compat probe".to_owned(),
                provider: Some("openai-compat".to_owned()),
                endpoint: Some(ep_compat),
                model: None,
                app_id: Some(app_id.to_owned()),
                work_class: Some("strict-local".to_owned()),
                deadline_ms: Some(15_000),
                max_attempts: 1,
                no_repair: false,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("generate --work-class strict-local --provider openai-compat must fail pre-connect");
        assert_eq!(err.code(), RouterErrorCode::BudgetInsufficient);
        assert_eq!(hits_compat.load(Ordering::SeqCst), 0);
        assert_eq!(available_micro_usd(&dr, app_id).unwrap(), 0);

        // Positive control: ollama under strict-local succeeds with settledMicroUsd == 0
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits_ollama = Arc::new(AtomicUsize::new(0));
        let hits_ollama_clone = Arc::clone(&hits_ollama);
        let _h_ollama = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_ollama_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    let appspec_str = json!({
                        "specVersion": 1,
                        "archetype": "review-table",
                        "entity": "records",
                        "fields": [
                            { "id": "category", "type": "text", "editable": false },
                            { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2, "editable": false },
                            { "id": "status", "type": "enum", "values": ["new", "approved", "hold"], "editable": true },
                            { "id": "note", "type": "text", "editable": true }
                        ],
                        "views": [{
                            "id": "ledger",
                            "component": "ReviewTable",
                            "columns": ["category", "amountMinor", "status", "note"]
                        }],
                        "actions": [{ "id": "update_record", "kind": "update", "fields": ["status", "note"] }]
                    })
                    .to_string();
                    let body = json!({
                        "id": "ollama_chat_1",
                        "message": { "role": "assistant", "content": appspec_str },
                        "prompt_eval_count": 100,
                        "eval_count": 40
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ok = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "strict-local ollama control".to_owned(),
                provider: Some("ollama".to_owned()),
                endpoint: Some(format!("http://127.0.0.1:{}", addr.port())),
                model: None,
                app_id: Some(app_id.to_owned()),
                work_class: Some("strict-local".to_owned()),
                deadline_ms: Some(15_000),
                max_attempts: 1,
                no_repair: false,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect("generate --work-class strict-local --provider ollama must succeed");
        assert_eq!(ok.settled_micro_usd, 0);
        assert_eq!(ok.ledger.reserved_micro_usd, 0);
        assert_eq!(ok.ledger.settled_micro_usd, Some(0));
        assert_eq!(hits_ollama.load(Ordering::SeqCst), 1);
        assert_eq!(available_micro_usd(&dr, app_id).unwrap(), 0);
    });
}

#[cfg(target_os = "macos")]
#[test]
fn macos_keychain_persistence_redaction_and_locked_fail_closed() {
    use antropic_model_router::{
        keychain_delete_scoped, keychain_set_scoped, keychain_status_scoped,
        lookup_provider_api_key_strict, normalize_provider_key,
    };

    if let Ok(phase) = std::env::var("ANTROPIC_ROUTER_KC_PHASE") {
        match phase.as_str() {
            "set" => {
                assert_eq!(normalize_provider_key("openai-compatible"), "openai-compat");
                let st_builder =
                    keychain_set_scoped("openai", "builder", None, "sk-CANARY-BUILDER-901")
                        .unwrap();
                assert!(st_builder.configured);
                assert_eq!(st_builder.backend, "macos-keychain");
                assert_eq!(st_builder.account, "builder");

                let st_inapp =
                    keychain_set_scoped("openai", "inapp", None, "sk-CANARY-INAPP-902").unwrap();
                assert!(st_inapp.configured);
                assert_eq!(st_inapp.account, "in_app");

                let st_compat = keychain_set_scoped(
                    "openai-compatible",
                    "builder",
                    Some("relay-eu"),
                    "sk-CANARY-COMPAT-903",
                )
                .unwrap();
                assert_eq!(st_compat.provider, "openai-compat");
                assert_eq!(st_compat.account, "builder:relay-eu");
            }
            "verify_restart" => {
                assert_eq!(
                    lookup_provider_api_key_strict("openai", "builder")
                        .unwrap()
                        .as_deref(),
                    Some("sk-CANARY-BUILDER-901")
                );
                assert_eq!(
                    lookup_provider_api_key_strict("openai", "in_app")
                        .unwrap()
                        .as_deref(),
                    Some("sk-CANARY-INAPP-902")
                );
                assert_eq!(
                    lookup_provider_api_key_strict("openai-compatible", "builder:relay-eu")
                        .unwrap()
                        .as_deref(),
                    Some("sk-CANARY-COMPAT-903")
                );
                assert!(
                    !keychain_status_scoped("openai-compat", "builder", Some("relay-other"))
                        .unwrap()
                        .configured
                );

                let scrubbed = scrub_diagnostic_text(
                    "builder=sk-CANARY-BUILDER-901 inapp=sk-CANARY-INAPP-902 compat=sk-CANARY-COMPAT-903",
                );
                assert!(!scrubbed.contains("sk-CANARY-BUILDER-901"));
                assert!(!scrubbed.contains("sk-CANARY-INAPP-902"));
                assert!(!scrubbed.contains("sk-CANARY-COMPAT-903"));
            }
            "verify_locked" => {
                let err_lookup = lookup_provider_api_key_strict("openai", "builder")
                    .expect_err("locked keychain must fail closed on lookup");
                assert_eq!(err_lookup.code(), RouterErrorCode::CapabilityUnavailable);
                assert_eq!(err_lookup.0.reason.as_deref(), Some("USER_DENIED"));

                let err_set = keychain_set_scoped("openai", "builder", None, "sk-SHOULD-FAIL")
                    .expect_err("locked keychain must fail closed on set");
                assert_eq!(err_set.code(), RouterErrorCode::CapabilityUnavailable);
                assert_eq!(err_set.0.reason.as_deref(), Some("USER_DENIED"));

                let err_del = keychain_delete_scoped("openai", "builder", None)
                    .expect_err("locked keychain must fail closed on delete");
                assert_eq!(err_del.code(), RouterErrorCode::CapabilityUnavailable);
                assert_eq!(err_del.0.reason.as_deref(), Some("USER_DENIED"));
            }
            other => panic!("unknown test phase: {other}"),
        }
        return;
    }

    let td = TempTestDir::new("macos_kc_f09");
    let home = td.path.join("home");
    fs::create_dir_all(&home).unwrap();
    let kc_path = td.path.join("ephemeral_f09.keychain-db");

    struct KcCleanup(PathBuf);
    impl Drop for KcCleanup {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .args(["delete-keychain"])
                .arg(&self.0)
                .status();
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = KcCleanup(kc_path.clone());

    let create = Command::new("/usr/bin/security")
        .args(["create-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(create.status.success());
    let unlock = Command::new("/usr/bin/security")
        .args(["unlock-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(unlock.status.success());

    let exe = std::env::current_exe().unwrap();
    let run_phase = |phase: &str| {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "macos_keychain_persistence_redaction_and_locked_fail_closed",
                "--nocapture",
            ])
            .env("ANTROPIC_ROUTER_KC_PHASE", phase)
            .env("HOME", &home)
            .env("ANTROPIC_KEYCHAIN_MODE", "macos")
            .env("ANTROPIC_KEYCHAIN_PATH", &kc_path)
            .env_remove("ANTROPIC_VAULT_FILE")
            .env_remove("E2E_KEYCHAIN_ACTIVE")
            .env_remove("E2E_KEYCHAIN_PATH")
            .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "phase '{phase}' failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_phase("set");
    run_phase("verify_restart");
    assert!(!home.join(".antropic/keychain_vault.json").exists());

    let lock = Command::new("/usr/bin/security")
        .args(["lock-keychain"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(lock.status.success());

    run_phase("verify_locked");
    assert!(!home.join(".antropic/keychain_vault.json").exists());
}

#[test]
fn m3_f10_f11_f12_f14_privacy_billing_evaluator_reorder_and_tariffs() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = TempTestDir::new("m3_suite");
        let dr = tmp.data_root();

        // F11: Default endpoints are cloud for cloud providers and local for ollama
        assert_eq!(
            default_endpoint_for_provider("openai").unwrap(),
            "https://api.openai.com"
        );
        assert_eq!(
            default_endpoint_for_provider("google").unwrap(),
            "https://generativelanguage.googleapis.com"
        );
        assert_eq!(
            default_endpoint_for_provider("anthropic").unwrap(),
            "https://api.anthropic.com"
        );
        assert_eq!(
            default_endpoint_for_provider("ollama").unwrap(),
            "http://127.0.0.1:11434"
        );
        assert!(default_endpoint_for_provider("openai-compat").is_err());

        // F11: Real cloud models resolve tariffs while unpriced remains blocked
        assert!(lookup_tariff("openai", "gpt-4.1-mini").is_ok());
        assert!(lookup_tariff("google", "gemini-2.5-pro").is_ok());
        assert!(lookup_tariff("anthropic", "claude-sonnet-4-20250514").is_ok());
        assert!(lookup_tariff("openai", "unknown-unpriced-99").is_err());

        // F10: Schema-based privacy preview includes realRowsIncluded=0 and atomic consume blocks tampering
        let preview = privacy_preview_builder_from_schema(
            &dr,
            PrivacyPreviewSchemaInput {
                install_id: None,
                goal: "Create an invoice reviewer with Hold filter".to_owned(),
                fields: vec![PrivacyPreviewSchemaField {
                    name: "amount".to_owned(),
                    role: "amountMinor".to_owned(),
                    inferred_type: "money (USD, scale=2)".to_owned(),
                }],
                provider: "openai".to_owned(),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: Some("http://127.0.0.1:9999".to_owned()),
                destination_label: None,
                purpose: None,
                ttl_seconds: Some(120),
                cancel: false,
            },
        )
        .unwrap();
        assert_eq!(preview["realRowsIncluded"], 0);
        let rcpt_id = preview["receiptId"].as_str().unwrap();
        let digest = preview["payloadDigest"].as_str().unwrap();

        // Changed provider or digest fails pre-dispatch without consuming receipt
        assert!(
            verify_and_consume_builder_receipt(
                &dr,
                rcpt_id,
                digest,
                "anthropic",
                "gpt-4o-mini",
                "http://127.0.0.1:9999",
                None,
            )
            .is_err()
        );
        assert!(
            verify_and_consume_builder_receipt(
                &dr,
                rcpt_id,
                "deadbeef",
                "openai",
                "gpt-4o-mini",
                "http://127.0.0.1:9999",
                None,
            )
            .is_err()
        );
        // Exact match consumes atomically; replay fails
        let consumed = verify_and_consume_builder_receipt(
            &dr,
            rcpt_id,
            digest,
            "openai",
            "gpt-4o-mini",
            "http://127.0.0.1:9999",
            None,
        )
        .unwrap();
        assert!(consumed.consumed);
        assert!(
            verify_and_consume_builder_receipt(
                &dr,
                rcpt_id,
                digest,
                "openai",
                "gpt-4o-mini",
                "http://127.0.0.1:9999",
                None,
            )
            .is_err()
        );

        // F11: Billed invalid JSON output MUST settle reservation (never release_reservation)
        let (ep_inv, _hits_inv, _h_inv) =
            spawn_mock_http_server(MockMode::BilledInvalidAppSpec).await;
        let inv_err = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "invalid billed output".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(ep_inv),
                model: Some("gpt-4o-mini".to_owned()),
                app_id: Some("app-billed-invalid".to_owned()),
                work_class: Some("standard-template".to_owned()),
                deadline_ms: Some(10_000),
                max_attempts: 1,
                no_repair: true,
                stream: false,
                cancel_after_ms: None,
                base_spec: None,
                base_digest: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("invalid JSON output must fail");
        assert_eq!(inv_err.code(), RouterErrorCode::SchemaError);

        let conn = open_readonly(&dr.registry_db_path()).unwrap();
        let (status, settled_micro_usd): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, settled_micro_usd FROM budget_ledger WHERE install_id = 'app-billed-invalid' ORDER BY rowid DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, "SETTLED");
        assert!(settled_micro_usd.unwrap_or(0) > 0);

        // F12 & F14: ReorderColumns + status filter + behavioral evaluator pass & tampered asset rejection
        let base_spec_path = tmp.path.join("base_spec.json");
        fs::write(
            &base_spec_path,
            serde_json::to_string_pretty(&json!({
                "specVersion": 1,
                "archetype": "review-table",
                "entity": "records",
                "fields": [
                    { "id": "category", "type": "text" },
                    { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2 },
                    { "id": "status", "type": "enum", "values": ["new", "approved", "hold"] },
                    { "id": "note", "type": "text", "editable": true }
                ],
                "views": [{
                    "id": "ledger",
                    "component": "ReviewTable",
                    "columns": ["category", "amountMinor", "status", "note"],
                    "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "all" }
                }],
                "actions": [{ "id": "save-review", "kind": "update", "fields": ["status", "note"] }]
            }))
            .unwrap(),
        )
        .unwrap();

        let ops_path = tmp.path.join("ops.json");
        fs::write(
            &ops_path,
            serde_json::to_string_pretty(&json!([
                {
                    "op": "reorderColumns",
                    "viewId": "ledger",
                    "columns": ["note", "status", "amountMinor", "category"]
                },
                {
                    "op": "addFilter",
                    "viewId": "ledger",
                    "field": "status",
                    "operator": "equals",
                    "optional": true
                },
                {
                    "op": "setFooter",
                    "viewId": "ledger",
                    "aggregate": "sum",
                    "field": "amountMinor",
                    "scope": "filtered"
                }
            ]))
            .unwrap(),
        )
        .unwrap();
        let next_spec_path = tmp.path.join("next_spec.json");
        apply_template_ops(&base_spec_path, &ops_path, &next_spec_path).unwrap();

        let cand_dir = tmp.path.join("cand_out");
        compile_local(&dr, &next_spec_path, &cand_dir, None, None, None, true).unwrap();
        let pkg_path = tmp.path.join("cand.deskpkg");
        let signed = sign_candidate_with_metadata(
            &dr,
            &cand_dir,
            None,
            &pkg_path,
            &SignCandidateMetadata {
                app_id: Some("11111111-1111-4111-8111-111111111119".to_owned()),
                name: Some("Hold App".to_owned()),
                version: Some("1.0.0".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(signed["version"], "1.0.0");

        let report = evaluate_candidate_package(
            &dr,
            &pkg_path,
            "cand-hold-1",
            &BehavioralEvalExpectations {
                expected_columns: Some(vec![
                    "note".to_owned(),
                    "status".to_owned(),
                    "amountMinor".to_owned(),
                    "category".to_owned(),
                ]),
                expected_filter_field: Some("status".to_owned()),
                expected_footer_scope: Some("filtered".to_owned()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(report.accepted, "expected PASS, got {}", report.summary);
        assert_eq!(report.disposition, "ACCEPTED");
        assert_eq!(report.evaluator_revision, EVALUATOR_REVISION);

        // Validly signed candidate with altered renderer JS is REJECTED by evaluator
        let bad_dir = tmp.path.join("bad_cand");
        compile_local(&dr, &next_spec_path, &bad_dir, None, None, None, false).unwrap();
        fs::write(
            bad_dir.join("app/assets/index.js"),
            "console.log('wrong totals renderer');\n",
        )
        .unwrap();
        let bad_tree = sha256_tree(&bad_dir).unwrap();
        let bad_digest = sha256_tree_digest(&bad_tree).unwrap();
        antropic_model_router::compiler::record_validation_receipt(&dr, &bad_digest).unwrap();
        let bad_pkg = tmp.path.join("bad.deskpkg");
        sign_candidate(&dr, &bad_dir, None, &bad_pkg).unwrap();
        let bad_report = evaluate_candidate_package(
            &dr,
            &bad_pkg,
            "cand-bad-1",
            &BehavioralEvalExpectations::default(),
            None,
        )
        .unwrap();
        assert!(!bad_report.accepted);
        assert_eq!(bad_report.disposition, "REJECTED");
        assert_eq!(bad_report.publisher_status, "verified publisher");

        // load_active_spec_for_install fails closed when install missing
        assert!(load_active_spec_for_install(&dr, "missing-install").is_err());
    });
}

#[cfg(target_os = "macos")]
#[test]
fn macos_author_signing_key_persists_across_restart_and_fails_closed_when_locked() {
    if let Ok(phase) = std::env::var("ANTROPIC_AUTHOR_KC_PHASE") {
        let pub_file = PathBuf::from(std::env::var("ANTROPIC_AUTHOR_PUB_OUT").unwrap());
        match phase.as_str() {
            "init" => {
                let key = obtain_author_signing_key().expect("must create and persist author key");
                fs::write(&pub_file, hex::encode(key.verifying_key().to_bytes())).unwrap();
            }
            "restart" => {
                let key = obtain_author_signing_key().expect("must reload persisted author key");
                let expected = fs::read_to_string(&pub_file).unwrap();
                assert_eq!(hex::encode(key.verifying_key().to_bytes()), expected.trim());
            }
            "locked" => {
                let err = obtain_author_signing_key()
                    .expect_err("locked keychain must fail closed without ephemeral fallback");
                assert_eq!(err.code(), RouterErrorCode::CapabilityUnavailable);
                assert_eq!(err.0.reason.as_deref(), Some("USER_DENIED"));
            }
            other => panic!("unknown author kc phase: {other}"),
        }
        return;
    }

    let td = TempTestDir::new("author_kc_f13");
    let home = td.path.join("home");
    fs::create_dir_all(&home).unwrap();
    let kc_path = td.path.join("author_f13.keychain-db");
    let pub_out = td.path.join("author_pub.hex");

    struct KcCleanup(PathBuf);
    impl Drop for KcCleanup {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .args(["delete-keychain"])
                .arg(&self.0)
                .status();
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = KcCleanup(kc_path.clone());

    assert!(
        Command::new("/usr/bin/security")
            .args(["create-keychain", "-p", "author-pw"])
            .arg(&kc_path)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("/usr/bin/security")
            .args(["unlock-keychain", "-p", "author-pw"])
            .arg(&kc_path)
            .status()
            .unwrap()
            .success()
    );

    let exe = std::env::current_exe().unwrap();
    let run_phase = |phase: &str| {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "macos_author_signing_key_persists_across_restart_and_fails_closed_when_locked",
                "--nocapture",
            ])
            .env("ANTROPIC_AUTHOR_KC_PHASE", phase)
            .env("ANTROPIC_AUTHOR_PUB_OUT", &pub_out)
            .env("HOME", &home)
            .env("ANTROPIC_KEYCHAIN_MODE", "macos")
            .env("ANTROPIC_KEYCHAIN_PATH", &kc_path)
            .env_remove("ANTROPIC_VAULT_FILE")
            .env_remove("E2E_KEYCHAIN_ACTIVE")
            .env_remove("E2E_KEYCHAIN_PATH")
            .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "phase '{phase}' failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_phase("init");
    run_phase("restart");

    assert!(
        Command::new("/usr/bin/security")
            .args(["lock-keychain"])
            .arg(&kc_path)
            .status()
            .unwrap()
            .success()
    );
    run_phase("locked");
}

#[test]
fn remediation_f11_billed_missing_content_timeout_privacy_dispatch_and_edit_base() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = TempTestDir::new("rem_f11_f14");
        let dr = tmp.data_root();
        let app_id = "app-f11-billed-empty";
        seed_balance(&dr, app_id, 50_000).unwrap();

        // 1. HTTP 200 JSON missing content but containing usage MUST settle budget_ledger
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = json!({
                        "id": "chatcmpl-missing-content",
                        "choices": [{ "message": { "role": "assistant" } }],
                        "usage": { "prompt_tokens": 100, "completion_tokens": 20 }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let err = generate_appspec(
            &dr,
            GenerateOptions {
                goal: "missing content with usage".to_owned(),
                provider: Some("openai".to_owned()),
                endpoint: Some(format!("http://127.0.0.1:{}", addr.port())),
                model: Some("gpt-4o-mini".to_owned()),
                app_id: Some(app_id.to_owned()),
                base_spec: None,
                base_digest: None,
                work_class: Some("standard-template".to_owned()),
                deadline_ms: Some(10_000),
                max_attempts: 1,
                no_repair: true,
                stream: false,
                cancel_after_ms: None,
                keychain_account: None,
            },
        )
        .await
        .expect_err("missing content must fail");
        assert_eq!(err.code(), RouterErrorCode::SchemaError);

        let conn = open_readonly(&dr.registry_db_path()).unwrap();
        let (status, settled): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, settled_micro_usd FROM budget_ledger WHERE install_id = ?1 ORDER BY rowid DESC LIMIT 1",
                rusqlite::params![app_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, "SETTLED");
        assert!(settled.unwrap_or(0) > 0);

        // 2. Bound receipt rejects goal/fields mutation with 0 consumption
        let prev = privacy_preview_builder_from_schema(
            &dr,
            PrivacyPreviewSchemaInput {
                install_id: None,
                goal: "Original approved goal".to_owned(),
                fields: vec![],
                provider: "openai".to_owned(),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: Some(format!("http://127.0.0.1:{}", addr.port())),
                destination_label: None,
                purpose: None,
                ttl_seconds: Some(120),
                cancel: false,
            },
        )
        .unwrap();
        let rcpt_id = prev["receiptId"].as_str().unwrap();
        let digest = prev["payloadDigest"].as_str().unwrap();
        let err_goal = verify_and_consume_builder_receipt_bound(
            &dr,
            rcpt_id,
            digest,
            "Mutated malicious goal",
            Some(&[]),
            "openai",
            "gpt-4o-mini",
            &format!("http://127.0.0.1:{}", addr.port()),
            None,
        )
        .unwrap_err();
        assert_eq!(err_goal.0.reason.as_deref(), Some("CONSENT_CHANGED"));

        // 3. CLI privacy_dispatch blocks cancel receipts and consumes send_once atomically
        let cancel_prev = privacy_preview_builder_from_schema(
            &dr,
            PrivacyPreviewSchemaInput {
                install_id: None,
                goal: "Canceled disclosure".to_owned(),
                fields: vec![],
                provider: "openai".to_owned(),
                model: Some("gpt-4o-mini".to_owned()),
                endpoint: Some(format!("http://127.0.0.1:{}", addr.port())),
                destination_label: None,
                purpose: None,
                ttl_seconds: Some(120),
                cancel: true,
            },
        )
        .unwrap();
        let cancel_path = tmp.path.join("cancel_prev.json");
        fs::write(&cancel_path, cancel_prev.to_string()).unwrap();
        let cancel_err = privacy_dispatch(&dr, &cancel_path, true, None, None, None, None, None)
            .await
            .unwrap_err();
        assert!(cancel_err.to_string().contains("not send_once"));

        // 4. edit_and_compile_for_install fails closed when install_id is missing
        let wt = tmp.path.join("ec_inst_wt");
        fs::create_dir_all(wt.join("src")).unwrap();
        fs::write(wt.join("src/Banner.js"), "export const x = 'a';\n").unwrap();
        let wt_tree = sha256_tree(&wt).unwrap();
        let patch_ec = tmp.path.join("patch_ec_inst.json");
        fs::write(
            &patch_ec,
            json!({
                "baseDigest": sha256_tree_digest(&wt_tree).unwrap(),
                "operations": [{
                    "op": "replaceUniqueSpan",
                    "path": "src/Banner.js",
                    "expectedFileDigest": wt_tree["src/Banner.js"],
                    "search": "'a'",
                    "replace": "'b'"
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            edit_and_compile_for_install(
                &dr,
                Some("missing-install-id"),
                &wt,
                &patch_ec,
                &tmp.path.join("ec_inst_out"),
            )
            .is_err()
        );
    });
}
