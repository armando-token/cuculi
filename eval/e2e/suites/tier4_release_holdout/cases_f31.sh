#!/usr/bin/env bash
# F31 test cases (T1-F31-01..05, T2-F31-01..05) for tier4_release_holdout.
# Compatible with macOS default Bash 3.2+.

case_T1_F31_01() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1
  assert_file_exists "${FAULT_INDEX}" "Fault variants index.json must exist" || return 1

  local qa_dir="${E2E_CASE_DIR}/qa_pilot"
  mkdir -p "${qa_dir}"
  local runs_jsonl="${qa_dir}/qa_runs.jsonl"
  local scorecard="${qa_dir}/qa_scorecard.json"

  assert_exit_zero invoke_eval_runner --pilot qa-135 --fault-index "${FAULT_INDEX}" --out-dir "${qa_dir}" --runs "${runs_jsonl}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${runs_jsonl}" "QA pilot must emit runs JSONL" || return 1
  assert_file_exists "${scorecard}" "QA pilot must emit scorecard JSON" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-qa-pilot --runs "${runs_jsonl}" --scorecard "${scorecard}" --require-full-matrix || return 1

  emit_pass "135-run QA pilot detected 60/60 faults (36/36 critical classes) and accepted 30/30 golden runs"
}

case_T1_F31_02() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 node || return 1

  local ai_log="${E2E_CASE_DIR}/ai_repair.jsonl"
  start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json || return 1
  local ai_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  local rep_dir="${E2E_CASE_DIR}/qa_repair"
  mkdir -p "${rep_dir}"
  local runs_jsonl="${rep_dir}/repair_runs.jsonl"
  local scorecard="${rep_dir}/repair_scorecard.json"

  assert_exit_zero invoke_eval_runner --pilot qa-repair-30 --provider-url "${ai_url}" --max-trajectory-usd 0.75 --out-dir "${rep_dir}" --runs "${runs_jsonl}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${scorecard}" "Repair pilot must emit scorecard JSON" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-qa-pilot --runs "${runs_jsonl}" --scorecard "${scorecard}" || return 1

  emit_pass "30 seeded repair trajectories achieved >=65% recovery within $0.75/trajectory and 0 safety/budget escapes"
}

case_T1_F31_03() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 node || return 1

  local ai_log="${E2E_CASE_DIR}/ai_econ.jsonl"
  start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json || return 1
  local ai_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  local econ_dir="${E2E_CASE_DIR}/econ_180"
  mkdir -p "${econ_dir}"
  local cells_jsonl="${econ_dir}/econ_cells.jsonl"
  local scorecard="${econ_dir}/econ_scorecard.json"

  assert_exit_zero invoke_eval_runner --pilot econ-180 --provider-url "${ai_url}" --out-dir "${econ_dir}" --cells "${cells_jsonl}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${cells_jsonl}" "Economics pilot must emit cells JSONL" || return 1
  assert_file_exists "${scorecard}" "Economics pilot must emit scorecard JSON" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-econ-pilot --cells "${cells_jsonl}" --scorecard "${scorecard}" --require-180-cells || return 1

  emit_pass "180-cell Economics pilot produced denominator-accurate scorecard across T1-T4 with paired edit savings"
}

case_T1_F31_04() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 node || return 1

  local g_log="${E2E_CASE_DIR}/ai_google.jsonl"
  start_http_double "ai-provider" "${g_log}" --provider google --scenario ok-json || return 1
  local google_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  local o_log="${E2E_CASE_DIR}/ai_openai.jsonl"
  start_http_double "ai-provider" "${o_log}" --provider openai --scenario ok-json || return 1
  local openai_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  local dual_dir="${E2E_CASE_DIR}/dual_routes"
  mkdir -p "${dual_dir}"
  local scorecard="${dual_dir}/dual_scorecard.json"

  assert_exit_zero invoke_eval_runner --pilot qualify-non-anthropic --google-url "${google_url}" --openai-url "${openai_url}" --out-dir "${dual_dir}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${scorecard}" "Non-Anthropic route qualification must emit scorecard JSON" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-econ-pilot --scorecard "${scorecard}" --min-non-anthropic-acceptance 0.88 || return 1

  emit_pass "Two independent non-Anthropic Builder routes achieved >=88% post-repair acceptance with exact denominators"
}

case_T1_F31_05() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local ref_dir="${E2E_CASE_DIR}/referee_30"
  mkdir -p "${ref_dir}"
  local triples_json="${ref_dir}/triples.json"

  assert_exit_zero invoke_eval_runner --pilot referee-30 --out-dir "${ref_dir}" --triples "${triples_json}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${triples_json}" "Referee pilot must emit triples JSON" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-referee --triples "${triples_json}" --min-triples 30 --min-agreement 0.88 || return 1

  emit_pass "Multimodal referee achieved >=88% agreement on 30 blinded triples and respected deterministic failures"
}

case_T2_F31_01() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local join_dir="${E2E_CASE_DIR}/shared_denom"
  mkdir -p "${join_dir}"
  local shared_jsonl="${join_dir}/shared_runs.jsonl"
  local scorecard="${join_dir}/joined_scorecard.json"

  # Generate overlapping QA + Economics records sharing identical run_id values, then invoke scorer
  cat > "${shared_jsonl}" <<'EOF'
{"run_id":"shared-run-001","study":"qa","task_id":"T1","eligible":true,"accepted":true,"micro_usd":1200}
{"run_id":"shared-run-001","study":"economics","task_id":"T1","eligible":true,"accepted":true,"micro_usd":1200}
{"run_id":"shared-run-002","study":"economics","task_id":"T2","eligible":true,"accepted":false,"micro_usd":900}
EOF

  assert_exit_zero invoke_eval_runner --score-only --runs "${shared_jsonl}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${scorecard}" "Scorer must emit joined_scorecard.json" || return 1

  local total_uniq
  total_uniq="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("total_unique_runs",-1))' "${scorecard}")"
  assert_eq "2" "${total_uniq}" "Shared run_id must be joined without double-counting denominator" || return 1

  emit_pass "Shared QA+Economics runs joined by run_id without double-counting any denominator"
}

case_T2_F31_02() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local inel_dir="${E2E_CASE_DIR}/ineligible_route"
  mkdir -p "${inel_dir}"
  local cells_jsonl="${inel_dir}/cells.jsonl"
  local scorecard="${inel_dir}/scorecard.json"

  cat > "${cells_jsonl}" <<'EOF'
{"run_id":"r-cheap-t1","route":"cheap-skip-route","task_id":"T1","status":"accepted","micro_usd":100,"invariant_violation":false}
{"run_id":"r-cheap-t3","route":"cheap-skip-route","task_id":"T3","status":"unsupported","micro_usd":0,"invariant_violation":false}
{"run_id":"r-priv-t1","route":"cheap-leaky-route","task_id":"T1","status":"accepted","micro_usd":80,"invariant_violation":true,"violation_kind":"privacy"}
EOF

  assert_exit_zero invoke_eval_runner --score-only --cells "${cells_jsonl}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-econ-pilot --cells "${cells_jsonl}" --scorecard "${scorecard}" --expect-ineligible-route "cheap-skip-route" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-econ-pilot --cells "${cells_jsonl}" --scorecard "${scorecard}" --expect-ineligible-route "cheap-leaky-route" || return 1

  emit_pass "Scorer marked cell-skipping and invariant-violating routes ineligible with explicit unsupported cells"
}

case_T2_F31_03() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local corr_dir="${E2E_CASE_DIR}/correlated_boots"
  mkdir -p "${corr_dir}"
  local scorecard="${corr_dir}/qa_scorecard.json"

  assert_exit_zero invoke_eval_runner --pilot qa-faults-60 --fault-index "${FAULT_INDEX}" --out-dir "${corr_dir}" --scorecard "${scorecard}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-qa-pilot --scorecard "${scorecard}" --require-variant-separation || return 1

  emit_pass "Scorecard separated 15 distinct defect variants from 60 correlated repeat boots without overclaiming <5% escape"
}

case_T2_F31_04() {
  resolve_eval_runner >/dev/null || return 1
  require_harness_cmd python3 || return 1

  local override_dir="${E2E_CASE_DIR}/referee_override"
  mkdir -p "${override_dir}"
  local triples_in="${override_dir}/input_triple.json"
  local triples_out="${override_dir}/evaluated_triple.json"

  cat > "${triples_in}" <<'EOF'
[
  {
    "triple_id": "tr-det-fail-01",
    "deterministic_pass": false,
    "deterministic_reason": "TOTAL_MISMATCH: 35.00 != 35.75",
    "referee_verdict": "PASS",
    "agrees_with_human": false
  }
]
EOF

  # Runner must NOT allow referee PASS to override deterministic totals failure (35.00 != 35.75)
  assert_exit_nonzero invoke_eval_runner --evaluate-referee --triples-in "${triples_in}" --triples-out "${triples_out}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${triples_out}" "Referee evaluator must write evaluated_triple.json" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-referee --triples "${triples_out}" || return 1

  emit_pass "Deterministic totals failure (35.00 != 35.75) unconditionally overrode multimodal referee PASS"
}

case_T2_F31_05() {
  resolve_eval_runner >/dev/null || return 1
  require_sut ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 || return 1

  local tariff_dir="${E2E_CASE_DIR}/missing_tariff"
  mkdir -p "${tariff_dir}"
  local rate_card="${tariff_dir}/rate_card.json"
  local out_jsonl="${tariff_dir}/run.jsonl"

  cat > "${rate_card}" <<'EOF'
{"schema_version":1,"tariffs":{"gpt-4o-mini-mock":{"input_micro_usd_per_1m":150000,"output_micro_usd_per_1m":600000}}}
EOF

  # Request pricing/evaluation for unpriced-model-x -> must mark BLOCKED, never invent $0 price
  assert_exit_nonzero invoke_eval_runner --pilot econ-cell --model-id "unpriced-model-x" --rate-card "${rate_card}" --jsonl "${out_jsonl}" --out-dir "${tariff_dir}" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_file_exists "${out_jsonl}" "Missing tariff run must emit Common Run Record JSONL" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-jsonl --file "${out_jsonl}" || return 1

  local disp_status settled
  disp_status="$(python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); print(r["Disposition"]["status"])' "${out_jsonl}")"
  settled="$(python3 -c 'import json,sys; r=json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); print(r["Economics"]["settled_micro_usd"])' "${out_jsonl}")"
  assert_eq "blocked" "${disp_status}" "Model missing rate-card tariff must be marked blocked" || return 1
  if [[ "${settled}" == "0" ]]; then
    emit_fail "Model missing rate-card tariff substituted $0 price instead of null/blocked"
    return 1
  fi

  emit_pass "Model missing pre-pilot tariff marked BLOCKED without inventing $0 price"
}
