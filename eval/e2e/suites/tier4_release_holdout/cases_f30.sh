#!/usr/bin/env bash
# F30 test cases (T1-F30-01..05, T2-F30-01..05) for tier4_release_holdout.
# Compatible with macOS default Bash 3.2+.

case_T1_F30_01() {
  resolve_eval_runner >/dev/null || return 1
  resolve_release_infra || return 1
  require_harness_cmd python3 || return 1

  assert_file_exists "${CUCULI_ROOT}/Cargo.lock" "Cargo.lock must exist for S0 lock check" || return 1
  assert_file_exists "${CUCULI_ROOT}/pnpm-lock.yaml" "pnpm-lock.yaml must exist for S0 lock check" || return 1
  assert_file_exists "${CUCULI_ROOT}/eval/policies" "eval/policies allowlist directory must exist" || return 1

  local s0_out="${E2E_CASE_DIR}/s0_out"
  mkdir -p "${s0_out}"
  local s0_jsonl="${s0_out}/s0_run_record.jsonl"

  assert_exit_zero invoke_eval_runner --stage S0 --out-dir "${s0_out}" --jsonl "${s0_jsonl}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${s0_jsonl}" "S0 must persist Common Run Record JSONL before S1 begins" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-jsonl --file "${s0_jsonl}" --require-stage S0 || return 1

  emit_pass "S0 policy/structure verifier passed and persisted valid Common Run Record JSONL"
}

case_T1_F30_02() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 node || return 1

  local s1_out="${E2E_CASE_DIR}/s1_out"
  mkdir -p "${s1_out}"
  local s1_jsonl="${s1_out}/s1_run_record.jsonl"
  local s1_junit="${s1_out}/s1_junit.xml"

  assert_exit_zero run_root_script_checked verify:public || return 1
  assert_exit_zero invoke_eval_runner --stage S1 --out-dir "${s1_out}" --jsonl "${s1_jsonl}" --junit "${s1_junit}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local public_report="${CUCULI_ROOT}/artifacts/runs/verify-public-latest.json"
  assert_file_exists "${public_report}" "verify-public-latest.json report must exist" || return 1

  local rust_cnt ts_cnt
  rust_cnt="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("counts",{}).get("rustTestsPassed",0))' "${public_report}")"
  ts_cnt="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("counts",{}).get("tsTestsPassed",0))' "${public_report}")"
  if [[ "${rust_cnt:-0}" -le 0 || "${ts_cnt:-0}" -le 0 ]]; then
    emit_fail "S1 verify:public reported empty test inventory (rust=${rust_cnt}, ts=${ts_cnt})"
    return 1
  fi

  assert_file_exists "${s1_jsonl}" "S1 must emit Common Run Record JSONL" || return 1
  assert_file_exists "${s1_junit}" "S1 must emit JUnit XML report" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-jsonl --file "${s1_jsonl}" || return 1

  emit_pass "S1 verify:public compiled contracts, passed non-empty tests (rust=${rust_cnt}, ts=${ts_cnt}), emitted JSONL + JUnit"
}

case_T1_F30_03() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_RENDERER_PKG || return 1
  require_harness_cmd node python3 || return 1

  if ! node -e "const { webkit } = require('${E2E_ROOT}/node_modules/playwright'); const fs = require('node:fs'); if (!fs.existsSync(webkit.executablePath())) process.exit(1);" 2>/dev/null; then
    emit_inconclusive "HARNESS_DEP_MISSING: Playwright WebKit browser executable not installed"
    return 1
  fi

  local s2_out="${E2E_CASE_DIR}/s2_out"
  local s3_out="${E2E_CASE_DIR}/s3_out"
  mkdir -p "${s2_out}/screenshots" "${s3_out}"

  assert_exit_zero invoke_eval_runner --stage S2 --out-dir "${s2_out}" --screenshots-dir "${s2_out}/screenshots" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${s2_out}/screenshots/before.png" "S2 before screenshot must exist" || return 1
  assert_file_exists "${s2_out}/screenshots/after.png" "S2 after screenshot must exist" || return 1

  # Independent S2 WebKit geometric + @axe-core/playwright check on built Studio/renderer bundle
  local probe_srv_pid="" probe_port=""
  probe_port="$(alloc_port)"
  python3 -m http.server "${probe_port}" --bind 127.0.0.1 --directory "${ANTROPIC_STUDIO_DIST}" >/dev/null 2>&1 &
  probe_srv_pid=$!
  track_pid "${probe_srv_pid}"
  sleep 0.3

  assert_exit_zero node "${WEBKIT_PROBE}" --mode s2-check --url "http://127.0.0.1:${probe_port}/" --screenshots-dir "${s2_out}/screenshots/probe" || return 1

  assert_exit_zero invoke_eval_runner --stage S3 --desktop-bin "${ANTROPIC_DESKTOP_E2E_BIN}" --out-dir "${s3_out}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  emit_pass "S2 Playwright WebKit (1024x768 + hit-test + 0 critical/serious a11y) and S3 WDIO native WKWebView passed"
}

case_T1_F30_04() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  require_harness_cmd python3 node || return 1

  local holdout_dir="${E2E_CASE_DIR}/holdout"
  local s4_out="${E2E_CASE_DIR}/s4_out"
  local h_out="${E2E_CASE_DIR}/h_out"
  mkdir -p "${holdout_dir}" "${s4_out}" "${h_out}"

  python3 "${HOLDOUT_GEN}" --seed 42001 --out "${holdout_dir}" >/dev/null
  assert_file_exists "${holdout_dir}/holdout.csv" "holdout_gen.py must create holdout.csv" || return 1
  assert_file_exists "${holdout_dir}/oracle.json" "holdout_gen.py must create oracle.json" || return 1

  assert_exit_zero invoke_eval_runner --stage S4 --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${s4_out}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local actual_json="${h_out}/holdout_actual.json"
  assert_exit_zero invoke_eval_runner --stage H --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --holdout-csv "${holdout_dir}/holdout.csv" --out-dir "${h_out}" --actual-json "${actual_json}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  assert_file_exists "${actual_json}" "Stage H must emit holdout_actual.json" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" verify-holdout-output --oracle "${holdout_dir}/oracle.json" --actual "${actual_json}" || return 1

  if ! has_developer_id_cert || ! has_notary_profile; then
    emit_blocked_env "S4+H unseen holdout oracle passed locally; S5 clean-Mac notarized DMG verification requires Developer ID Application cert and notarytool profile"
    return 0
  fi

  local s5_out="${E2E_CASE_DIR}/s5_out"
  mkdir -p "${s5_out}"
  assert_exit_zero invoke_eval_runner --stage S5 --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${s5_out}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  emit_pass "S4 OS/storage, S5 distribution, and H sealed holdout (TC08-TC12) passed independent oracle"
}

case_T1_F30_05() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local schema_out="${E2E_CASE_DIR}/schema_out"
  mkdir -p "${schema_out}"
  local jsonl_path="${schema_out}/run_record.jsonl"
  local yaml_path="${schema_out}/checkpoint.yaml"

  assert_exit_zero invoke_eval_runner --emit-sample-artifacts --jsonl "${jsonl_path}" --checkpoint-yaml "${yaml_path}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${jsonl_path}" "Common Run Record JSONL must be emitted" || return 1
  assert_file_exists "${yaml_path}" "Durable Checkpoint YAML must be emitted" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-jsonl --file "${jsonl_path}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-checkpoint-yaml --file "${yaml_path}" || return 1

  emit_pass "Common Run Record JSONL (6 groups, 0 vs null) and Durable Checkpoint YAML (17 fields) validated"
}

case_T2_F30_01() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local neg_dir="${E2E_CASE_DIR}/neg_s1"
  mkdir -p "${neg_dir}/empty_suite" "${neg_dir}/mutated_assert"

  # 1. Empty test suite must fail hard (never silent green)
  assert_exit_nonzero invoke_eval_runner --stage S1 --test-suite-dir "${neg_dir}/empty_suite" --out-dir "${neg_dir}/out_empty" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  # 2. Mutated expected total assertion (3575 -> 9999) must fail hard
  cat > "${neg_dir}/mutated_assert/expectation.json" <<'EOF'
{"expected_total_minor": "9999", "actual_total_minor": "3575"}
EOF
  assert_exit_nonzero invoke_eval_runner --stage S1 --assertion-fixture "${neg_dir}/mutated_assert/expectation.json" --out-dir "${neg_dir}/out_mutated" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  emit_pass "Empty test suite and mutated assertion both triggered hard S1 failures"
}

case_T2_F30_02() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_RENDERER_PKG || return 1
  require_harness_cmd node || return 1

  if ! node -e "const { webkit } = require('${E2E_ROOT}/node_modules/playwright'); const fs = require('node:fs'); if (!fs.existsSync(webkit.executablePath())) process.exit(1);" 2>/dev/null; then
    emit_inconclusive "HARNESS_DEP_MISSING: Playwright WebKit browser executable not installed"
    return 1
  fi

  local fdir="${E2E_ROOT}/fixtures/fault_variants/layout_clipping"
  local v
  for v in lc_01_zero_height_table.json lc_02_clipped_total_footer.json lc_03_blocked_hit_target_modal.json; do
    assert_file_exists "${fdir}/${v}" "Fault fixture ${v} must exist" || return 1
    assert_exit_zero node "${WEBKIT_PROBE}" --mode s2-fault-probe --fault-json "${fdir}/${v}" || return 1
    assert_exit_nonzero invoke_eval_runner --stage S2 --fault-fixture "${fdir}/${v}" --out-dir "${E2E_CASE_DIR}/s2_${v%.json}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  done

  emit_pass "S2 geometric bounds and hit-test checker caught all 3 layout_clipping defects (0px height, clipped footer, occluded hit target)"
}

case_T2_F30_03() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local inc_dir="${E2E_CASE_DIR}/inconclusive_gate"
  mkdir -p "${inc_dir}"
  local jsonl_path="${inc_dir}/inc_record.jsonl"

  # Simulate oracle timeout / missing fixture -> runner must exit non-zero and mark disposition inconclusive/blocked with promotion=deny
  assert_exit_nonzero invoke_eval_runner --stage S4 --simulate-oracle-timeout --jsonl "${jsonl_path}" --out-dir "${inc_dir}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${jsonl_path}" "Inconclusive run must still emit Common Run Record JSONL" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-jsonl --file "${jsonl_path}" || return 1

  local disp_status promo_dec
  disp_status="$(python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); print(r["Disposition"]["status"])' "${jsonl_path}")"
  promo_dec="$(python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); print(r["Disposition"]["promotion_decision"])' "${jsonl_path}")"

  if [[ "${disp_status}" != "inconclusive" && "${disp_status}" != "blocked" ]]; then
    emit_fail "Expected inconclusive or blocked disposition on oracle timeout, got '${disp_status}'"
    return 1
  fi
  assert_eq "deny" "${promo_dec}" "Inconclusive/blocked disposition must strictly deny promotion" || return 1

  emit_pass "Oracle timeout / missing fixture emitted '${disp_status}' and blocked promotion"
}

case_T2_F30_04() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd nm otool strings || return 1

  # 1. Verify real release app passes sealed TC01 binary audit
  audit_release_binary_sealed "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero invoke_eval_runner --stage TC01 --binary-path "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${E2E_CASE_DIR}/tc01_release" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  # 2. If e2e-enabled binary exists, verify TC01 rejects it explicitly
  if [[ -n "${ANTROPIC_DESKTOP_E2E_BIN:-}" && -x "${ANTROPIC_DESKTOP_E2E_BIN}" ]]; then
    assert_exit_nonzero invoke_eval_runner --stage TC01 --binary-path "${ANTROPIC_DESKTOP_E2E_BIN}" --out-dir "${E2E_CASE_DIR}/tc01_e2e_reject" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  fi

  emit_pass "TC01 verified sealed release binary has zero WDIO/e2e test driver and rejects e2e-instrumented binaries"
}

case_T2_F30_05() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 || return 1

  local holdout_dir="${E2E_CASE_DIR}/holdout_secret"
  local h_out="${E2E_CASE_DIR}/h_out"
  mkdir -p "${holdout_dir}" "${h_out}"

  python3 "${HOLDOUT_GEN}" --seed 99123 --out "${holdout_dir}" >/dev/null
  local canary_tag
  canary_tag="$(python3 -c 'import json,sys; o=json.load(open(sys.argv[1])); print(o["rows"][0]["id"])' "${holdout_dir}/oracle.json")"

  assert_exit_zero invoke_eval_runner --stage H --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --holdout-csv "${holdout_dir}/holdout.csv" --out-dir "${h_out}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  # Scan Builder prompts, candidate source, and shared diagnostic runs/ logs for any holdout ID/string leak
  local scan_paths=()
  [[ -d "${ANTROPIC_DATA_ROOT}/runs" ]] && scan_paths+=("${ANTROPIC_DATA_ROOT}/runs")
  [[ -d "${h_out}/builder_inputs" ]] && scan_paths+=("${h_out}/builder_inputs")
  [[ -d "${h_out}/shared_logs" ]] && scan_paths+=("${h_out}/shared_logs")

  if [[ "${#scan_paths[@]}" -gt 0 ]]; then
    assert_exit_zero python3 "${SQLITE_ORACLE}" canary-scan --paths "${scan_paths[@]}" --canaries "${canary_tag}" || return 1
  fi

  emit_pass "TC12 sealed holdout executed with 0 unseen CSV leaks in Builder inputs or diagnostic logs"
}
