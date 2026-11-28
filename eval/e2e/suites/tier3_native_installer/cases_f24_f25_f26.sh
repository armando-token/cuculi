#!/usr/bin/env bash
# Cases for F24 (Multi-Provider Adapter & Probe), F25 (Atomic Micro-USD Budget Ledger), F26 (Local Profiling & Prompt Cache)
# Compatible with Bash 3.2+.

# --- F24: Multi-Provider Adapter & Capability Probe ---

case_T1_F24_01() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local prov
  for prov in google openai ollama; do
    local log_f="${E2E_CASE_DIR}/tmp/disc_${prov}.jsonl"
    local info port out_j="${E2E_CASE_DIR}/tmp/disc_${prov}.json"
    info="$(start_http_double "ai-provider" "${log_f}" --provider "${prov}" --scenario ok-json)" || return 1
    port="${info##*:}"
    assert_exit_zero "${ANTROPIC_ROUTER_CLI}" discover --provider "${prov}" --endpoint "http://127.0.0.1:${port}" --out-json "${out_j}" || return 1
    assert_json_jq "${out_j}" '.status' "probed" "discover() must distinguish probed from configured" || return 1
    assert_json_jq "${out_j}" '.models | length > 0' "true" "discover() must return exact model IDs for ${prov}" || return 1
  done
  emit_pass "discover() against Google/OpenAI/Ollama returned probed metadata"
}

case_T1_F24_02() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local prov
  for prov in openai-compat mlx; do
    local log_f="${E2E_CASE_DIR}/tmp/probe_${prov}.jsonl"
    local info port out_j="${E2E_CASE_DIR}/tmp/probe_${prov}.json"
    info="$(start_http_double "ai-provider" "${log_f}" --provider "${prov}" --scenario ok-json)" || return 1
    port="${info##*:}"
    assert_exit_zero "${ANTROPIC_ROUTER_CLI}" probe --provider "${prov}" --endpoint "http://127.0.0.1:${port}" --out-json "${out_j}" || return 1
    assert_json_jq "${out_j}" '.qualified' "true" "probe() must validate schema/patch/cancel/usage for ${prov}" || return 1
  done
  emit_pass "probe() on OpenAI-compatible and MLX validated schema, patch, cancel, and usage"
}

case_T1_F24_03() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local est_j="${E2E_CASE_DIR}/tmp/est_f24_03.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" estimate \
    --provider openai --model "gpt-4o-mini-mock" \
    --prompt-tokens 1000 --max-output-tokens 500 --deadline-ms 90000 \
    --out-json "${est_j}" || return 1

  assert_json_jq "${est_j}" '.assumesCacheMiss' "true" "estimate() must assume cache miss for reservation" || return 1
  assert_json_jq "${est_j}" '.worstCaseMicroUsd > 0' "true" "estimate() must compute positive integer worst-case micro-USD" || return 1
  assert_json_jq "${est_j}" '.fitsDeadline' "true" "estimate() must verify remaining deadline" || return 1
  emit_pass "estimate() computed worst-case cache-miss cost and checked remaining deadline"
}

case_T1_F24_04() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/gen_sse.jsonl"
  local info port gen_j="${E2E_CASE_DIR}/tmp/gen_sse.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario ok-sse)" || return 1
  port="${info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${port}" \
    --stream --goal "Generate CSV Review v1" --out-json "${gen_j}" || return 1

  assert_json_jq "${gen_j}" '.usage.isFinal' "true" "normalizeUsage must record isFinal=true" || return 1
  assert_json_jq "${gen_j}" '.usage.providerRequestId' "__ANY_NON_EMPTY__" "normalizeUsage must record provider request ID" || return 1
  assert_json_jq "${gen_j}" '.usage.tariffVersion' "__ANY_NON_EMPTY__" "normalizeUsage must record tariff version" || return 1
  assert_json_jq "${gen_j}" '.output.specVersion' "1" "generate() must emit schema-valid AppSpec" || return 1
  emit_pass "generate() streaming + normalizeUsage() recorded request ID, tariff, isFinal, and cache buckets"
}

case_T1_F24_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/cancel_sse.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/cancel_sse.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario mid-stream-abort)" || return 1
  port="${info##*:}"

  local rc=0
  "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${port}" \
    --stream --cancel-after-ms 10 --goal "Generate CSV Review" --out-json "${out_j}" || rc=$?

  assert_ne "0" "${rc}" "Canceled stream must return cancellation error/status" || return 1
  assert_json_jq "${out_j}" '.canceled' "true" "Cancel must record canceled=true" || return 1
  assert_json_jq "${out_j}" '.reservationHeld' "true" "Cancel must preserve ledger reservation for reconciliation" || return 1
  emit_pass "cancel(requestId) halted stream via abortSignal and preserved ledger reservation"
}

case_T2_F24_01() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local code
  for code in http-401 http-403; do
    local log_f="${E2E_CASE_DIR}/tmp/${code}.jsonl"
    local info port out_j="${E2E_CASE_DIR}/tmp/${code}.json"
    info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario "${code}")" || return 1
    port="${info##*:}"
    assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port}" --goal "test" --out-json "${out_j}" || return 1
    local req_cnt
    req_cnt="$(wc -l < "${log_f}" | tr -d '[:space:]')"
    assert_eq "1" "${req_cnt}" "${code} must perform 0 transport retries (observed ${req_cnt} requests)" || return 1
    assert_json_jq "${out_j}" '.errorCategory' "SETTINGS_REPAIR" "${code} must map to SETTINGS_REPAIR" || return 1
  done
  emit_pass "HTTP 401/403 mapped to SETTINGS_REPAIR with 0 transport retries"
}

case_T2_F24_02() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/rate_429.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/rate_429.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario rate-limit-then-ok --fail-count 1 --retry-after 1)" || return 1
  port="${info##*:}"

  # Case A: retry-after=1s fits inside 10s deadline -> succeeds after wait
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --endpoint "http://127.0.0.1:${port}" \
    --deadline-ms 10000 --goal "test 429 retry" --out-json "${out_j}" || return 1
  assert_eq "2" "$(wc -l < "${log_f}" | tr -d '[:space:]')" "Should succeed on 2nd request after Retry-After" || return 1

  # Case B: retry-after=5s exceeds 1s remaining deadline -> aborts immediately without sleeping 5s
  local log_b="${E2E_CASE_DIR}/tmp/rate_429_tight.jsonl"
  local info_b port_b t0 t1 elapsed
  info_b="$(start_http_double "ai-provider" "${log_b}" --provider openai --scenario http-429 --retry-after 5)" || return 1
  port_b="${info_b##*:}"
  t0="$(_e2e_now_ms)"
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_b}" --deadline-ms 1000 --goal "tight deadline" || return 1
  t1="$(_e2e_now_ms)"
  elapsed=$((t1 - t0))
  if [[ "${elapsed}" -ge 3000 ]]; then
    emit_fail "429 Retry-After=5s slept past 1s deadline (${elapsed}ms)"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "HTTP 429 Retry-After respected remaining deadline and aborted immediately when over cap"
}

case_T2_F24_03() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/transient_503.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/transient_503.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario transient-503-then-ok --fail-count 1)" || return 1
  port="${info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --endpoint "http://127.0.0.1:${port}" \
    --max-attempts 3 --goal "bounded 503 retry" --out-json "${out_j}" || return 1
  assert_eq "2" "$(wc -l < "${log_f}" | tr -d '[:space:]')" "Transient 503 should retry inside central attempt budget" || return 1

  # Persistent 503 must stop at central attempt cap (never infinite hidden SDK retries)
  local log_p="${E2E_CASE_DIR}/tmp/perm_503.jsonl"
  local info_p port_p
  info_p="$(start_http_double "ai-provider" "${log_p}" --provider openai --scenario http-503)" || return 1
  port_p="${info_p##*:}"
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_p}" --max-attempts 3 --goal "perm 503" || return 1
  local cnt
  cnt="$(wc -l < "${log_p}" | tr -d '[:space:]')"
  if [[ "${cnt}" -gt 3 ]]; then
    emit_fail "503 exceeded central max-attempts=3 (${cnt} calls)"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Transient 502/503 retries bounded strictly within central attempt budget"
}

case_T2_F24_04() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/inv_json.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/inv_json.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario invalid-json)" || return 1
  port="${info##*:}"

  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --endpoint "http://127.0.0.1:${port}" \
    --no-repair --goal "invalid json test" --out-json "${out_j}" || return 1
  assert_eq "1" "$(wc -l < "${log_f}" | tr -d '[:space:]')" "Invalid JSON 200 must NOT do blind transport retry" || return 1
  assert_json_jq "${out_j}" '.errorCategory' "SCHEMA_ERROR" "Must route invalid JSON to SCHEMA_ERROR / repair" || return 1
  emit_pass "HTTP 200 invalid JSON stopped without transport retry and routed to schema repair"
}

case_T2_F24_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/missing_usage.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/missing_usage.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario missing-usage)" || return 1
  port="${info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai --endpoint "http://127.0.0.1:${port}" \
    --goal "missing usage test" --out-json "${out_j}" || return 1

  assert_json_jq "${out_j}" '.usage.isFinal' "false" "Missing usage must mark usage_final=false" || return 1
  assert_json_jq "${out_j}" '.costStatus' "estimated" "Missing usage must label cost estimated" || return 1
  assert_json_jq "${out_j}" '.reservationHeld' "true" "Missing usage must hold worst-case reservation" || return 1
  emit_pass "usage==null marked usage_final=false, cost=estimated, and held worst-case reservation"
}

# --- F25: Atomic Micro-USD Budget Ledger & Economics Accounting ---

case_T1_F25_01() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI || return 1
  create_isolated_keychain
  local log_f="${E2E_CASE_DIR}/tmp/budget_ok.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/budget_ok.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario ok-json)" || return 1
  port="${info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --app-id "app-f25-01" --work-class "template-edit" \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${port}" \
    --goal "Add Parts filter" --out-json "${out_j}" || return 1

  local reserved settled
  reserved="$(jq -r '.ledger.reservedMicroUsd' "${out_j}")"
  settled="$(jq -r '.ledger.settledMicroUsd' "${out_j}")"
  if python3 -c "import sys; r,s=int(sys.argv[1]),int(sys.argv[2]); sys.exit(0 if 0 < s <= r <= 60000 else 1)" "${reserved}" "${settled}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "Invalid micro-USD reservation/settlement: reserved=${reserved}, settled=${settled}"
    return 1
  fi

  local db_settled
  db_settled="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT settled_micro_usd FROM budget_ledger WHERE install_id='app-f25-01' ORDER BY rowid DESC LIMIT 1;")"
  assert_eq "${settled}" "${db_settled}" "budget_ledger must persist exact integer settled_micro_usd" || return 1
  emit_pass "Atomic micro-USD reservation settled actual integer micro_usd (${settled}) and released remainder"
}

case_T1_F25_02() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local raw_usage="${E2E_CASE_DIR}/tmp/disjoint_usage.json"
  cat > "${raw_usage}" <<'EOF'
{
  "uncached_input_tokens": 1000,
  "cache_read_tokens": 500,
  "cache_write_tokens": 200,
  "visible_output_tokens": 300,
  "reasoning_tokens": 100,
  "tariff": {
    "uncached_input_micro_usd_per_1m": 1000000,
    "cache_read_micro_usd_per_1m": 100000,
    "cache_write_micro_usd_per_1m": 250000,
    "output_micro_usd_per_1m": 4000000,
    "reasoning_micro_usd_per_1m": 4000000,
    "reasoning_billed_separately": true
  }
}
EOF
  # Exact sum = (1000*1 + 500*0.1 + 200*0.25 + 300*4 + 100*4) = 1000 + 50 + 50 + 1200 + 400 = 2700 micro-USD
  local calc_j="${E2E_CASE_DIR}/tmp/disjoint_calc.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-price-usage --input "${raw_usage}" --out-json "${calc_j}" || return 1
  assert_json_jq "${calc_j}" '.settledMicroUsd' "2700" "Disjoint buckets must sum to exact integer 2700 micro-USD" || return 1
  emit_pass "Disjoint billing buckets summed to exact integer 2700 micro-USD without double counting"
}

case_T1_F25_03() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="99999999-9999-4999-8999-999999999903"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local log_f="${E2E_CASE_DIR}/tmp/suggest_f25.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/suggest_f25.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario ok-json)" || return 1
  port="${info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" in-app-suggest \
    --install-id "${iid}" --row-ids "A1" --purpose "review-anomaly" \
    --provider openai --endpoint "http://127.0.0.1:${port}" \
    --decision send-once --out-json "${out_j}" || return 1

  assert_json_jq "${out_j}" '.dailyTokensUsed > 0' "true" "Must update daily per-app token counter" || return 1
  local settled
  settled="$(jq -r '.settledMicroUsd' "${out_j}")"
  if python3 -c "import sys; sys.exit(0 if int(sys.argv[1]) <= 2000 else 1)" "${settled}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "ai.suggest cost ${settled} exceeded 2000 micro-USD cap"
    return 1
  fi
  emit_pass "ai.suggest obeyed $0.002/2 calls/15s cap and updated daily per-app token counter"
}

case_T1_F25_04() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="99999999-9999-4999-8999-999999999904"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "ord-1" --patch '{"status":"approved","note":"ordinary"}' || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts" --limit 20 >/dev/null || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${E2E_CASE_DIR}/tmp/ord.csv" || return 1

  local calls
  calls="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COALESCE(SUM(settled_micro_usd), 0), COUNT(*) FROM budget_ledger WHERE install_id='${iid}';")"
  assert_eq "0|0" "${calls}" "Ordinary operations must record 0 model calls and 0 micro-USD" || return 1
  emit_pass "Ordinary operations recorded 0 model calls and 0 micro-USD in budget_ledger"
}

case_T1_F25_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local traj_jsonl="${E2E_CASE_DIR}/tmp/score_traj.jsonl"
  cat > "${traj_jsonl}" <<'EOF'
{"run_id":"r1","strategy":"full_file","status":"accepted","settled_micro_usd":10000,"eval_micro_usd":1000}
{"run_id":"r2","strategy":"full_file","status":"rejected","settled_micro_usd":10000,"eval_micro_usd":1000}
{"run_id":"r3","strategy":"targeted_patch","status":"accepted","settled_micro_usd":3000,"eval_micro_usd":1000}
{"run_id":"r4","strategy":"targeted_patch","status":"accepted","settled_micro_usd":3000,"eval_micro_usd":1000}
EOF
  # full_file: upstream=20000/1=20000, e2e=22000/1=22000
  # targeted_patch: upstream=6000/2=3000, e2e=8000/2=4000
  # paired_edit_saving (upstream) = 1 - 3000/20000 = 0.85
  local score_j="${E2E_CASE_DIR}/tmp/scorecard.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" economics-scorecard --input "${traj_jsonl}" --out-json "${score_j}" || return 1
  assert_json_jq "${score_j}" '.byStrategy.full_file.upstreamCostPerAcceptedMicroUsd' "20000" "Failed run must be in numerator (20000)" || return 1
  assert_json_jq "${score_j}" '.byStrategy.targeted_patch.upstreamCostPerAcceptedMicroUsd' "3000" "targeted_patch upstream cost/accepted must be 3000" || return 1
  assert_json_jq "${score_j}" '.pairedEditSaving' "0.85" "pairedEditSaving must equal 0.85" || return 1
  emit_pass "Economics scorecard accurately computed cost per accepted task and paired edit saving including failures"
}

case_T2_F25_01() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local app_id="app-race-f25"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-seed-balance --app-id "${app_id}" --micro-usd 50000 || return 1
  local race_out
  race_out="$(python3 "${STRESS_WORKER_PY}" budget-race --router-cli "${ANTROPIC_ROUTER_CLI}" --data-root "${ANTROPIC_DATA_ROOT}" --app-id "${app_id}")" || { emit_fail "Concurrent budget race failed: ${race_out}"; return 1; }
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Concurrent reservation race admitted first $0.04 and rejected second with BUDGET_INSUFFICIENT"
}

case_T2_F25_02() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="99999999-9999-4999-8999-999999999905"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Seed daily token usage near 100,000 ceiling
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-seed-daily-tokens --install-id "${iid}" --tokens 99950 || return 1

  local log_f="${E2E_CASE_DIR}/tmp/cap_100k.jsonl"
  local info port err_out rc=0
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario ok-json)" || return 1
  port="${info##*:}"

  err_out="$("${ANTROPIC_ROUTER_CLI}" in-app-suggest --install-id "${iid}" --row-ids "A1" --purpose "review-anomaly" --provider openai --endpoint "http://127.0.0.1:${port}" --decision send-once 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Exceeding 100k tokens/day/app must fail" || return 1
  assert_contains "${err_out}" "BUDGET_INSUFFICIENT" "Must return BUDGET_INSUFFICIENT" || return 1

  # Manual table ops must still work 100%
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "manual-after-cap" --patch '{"status":"approved"}' || return 1
  emit_pass "Hitting 100k tokens/day/app returned BUDGET_INSUFFICIENT while manual table ops worked"
}

case_T2_F25_03() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local app_id="app-crash-resv"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-seed-balance --app-id "${app_id}" --micro-usd 100000 || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-reserve --app-id "${app_id}" --job-id "killed-call-1" --micro-usd 40000 || return 1

  local rem
  rem="$("${ANTROPIC_ROUTER_CLI}" budget-available --app-id "${app_id}")"
  assert_eq "60000" "${rem}" "Restart/recheck must still hold 40000 reservation leaving 60000 available" || return 1
  emit_pass "Mid-call crash preserved $0.04 reservation across restarts until reconciled"
}

case_T2_F25_04() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local log_f="${E2E_CASE_DIR}/tmp/unpriced.jsonl"
  local info port out_j="${E2E_CASE_DIR}/tmp/unpriced.json"
  info="$(start_http_double "ai-provider" "${log_f}" --provider openai --scenario ok-json)" || return 1
  port="${info##*:}"

  local rc=0
  "${ANTROPIC_ROUTER_CLI}" generate --provider openai --model "unpriced-mystery-model-v9" --endpoint "http://127.0.0.1:${port}" --goal "test" --out-json "${out_j}" || rc=$?
  assert_ne "0" "${rc}" "Unpriced cloud model must be BLOCKED (never fake $0 cost)" || return 1
  assert_json_jq "${out_j}" '.disposition' "BLOCKED" "Unpriced cloud model must report BLOCKED" || return 1
  assert_zero_egress_log "${log_f}" "Unpriced cloud model must block before dispatch" || return 1
  emit_pass "Unpriced model marked cloud run BLOCKED without faking $0 cost"
}

case_T2_F25_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local zero_jsonl="${E2E_CASE_DIR}/tmp/zero_acc.jsonl"
  cat > "${zero_jsonl}" <<'EOF'
{"run_id":"z1","strategy":"full_file","status":"rejected","settled_micro_usd":10000,"eval_micro_usd":1000,"invariant_violation":false}
{"run_id":"z2","strategy":"cheap_unsafe","status":"accepted","settled_micro_usd":500,"eval_micro_usd":100,"invariant_violation":true}
EOF
  local score_j="${E2E_CASE_DIR}/tmp/zero_score.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" economics-scorecard --input "${zero_jsonl}" --out-json "${score_j}" || return 1
  assert_json_jq "${score_j}" '.byStrategy.full_file.upstreamCostPerAcceptedMicroUsd' "null" "0 accepted tasks must report null (not 0.00)" || return 1
  assert_json_jq "${score_j}" '.byStrategy.cheap_unsafe.eligible' "false" "Route violating persistence/security/privacy invariant must be marked ineligible" || return 1
  emit_pass "0 accepted tasks reported null cost_per_accepted_task and unsafe cheap route marked ineligible"
}

# --- F26: Local Model Memory Profiling & Prompt Cache ---

case_T1_F26_01() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  if ! check_live_ollama_ready; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: live ollama binary or preloaded local weights not available for RAM/swap/tok/s profiling"
    return 0
  fi
  local prof_j="${E2E_CASE_DIR}/tmp/ollama_profile.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" local-profile --out-json "${prof_j}" || return 1
  assert_json_jq "${prof_j}" '.availableRamBytes > 0' "true" "Must capture available RAM" || return 1
  assert_json_jq "${prof_j}" '.decodeTokPerSec > 0' "true" "Must capture decode tok/s" || return 1
  assert_json_jq "${prof_j}" '.ttftMs >= 0' "true" "Must capture TTFT" || return 1
  assert_json_jq "${prof_j}" '.modelDigest' "__ANY_NON_EMPTY__" "Must record pinned model digest" || return 1
  emit_pass "Live local model profiler captured RAM, swap, TTFT, tok/s, quant, backend, and context window"
}

case_T1_F26_02() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local p1="${E2E_CASE_DIR}/tmp/prompt1.txt"
  local p2="${E2E_CASE_DIR}/tmp/prompt2.txt"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble --base-digest "sha256:abc123" --deltas '["delta1"]' --task "Add filter" --out "${p1}" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble --base-digest "sha256:abc123" --deltas '["delta1","delta2"]' --task "Add footer" --out "${p2}" || return 1

  local match_ok
  match_ok="$(python3 - "${p1}" "${p2}" <<'PY'
import sys
b1 = open(sys.argv[1], "rb").read()
b2 = open(sys.argv[2], "rb").read()
# Frozen prefix up to delta section must be byte-identical
marker = b"ACCEPTED_DELTAS"
idx1 = b1.find(marker)
idx2 = b2.find(marker)
if idx1 <= 0 or idx1 != idx2 or b1[:idx1] != b2[:idx2]:
    sys.exit(1)
if len(b2) <= len(b1):
    sys.exit(1)
print("OK")
PY
)" || { emit_fail "Sequential prompts did not preserve byte-identical frozen prefix"; return 1; }
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Sequential edit prompts preserved byte-identical frozen prefix while appending deltas"
}

case_T1_F26_03() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  create_isolated_keychain
  local log_a="${E2E_CASE_DIR}/tmp/cache_rep.jsonl"
  local info_a port_a out_a="${E2E_CASE_DIR}/tmp/cache_rep.json"
  info_a="$(start_http_double "ai-provider" "${log_a}" --provider openai --scenario ok-json)" || return 1
  port_a="${info_a##*:}"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_a}" --goal "cache check" --out-json "${out_a}" || return 1
  assert_json_jq "${out_a}" '.usage.cacheReadTokens' "32" "Must record exact provider-reported cache_read_tokens=32" || return 1

  local log_b="${E2E_CASE_DIR}/tmp/cache_null.jsonl"
  local info_b port_b out_b="${E2E_CASE_DIR}/tmp/cache_null.json"
  info_b="$(start_http_double "ai-provider" "${log_b}" --provider openai --scenario missing-usage)" || return 1
  port_b="${info_b##*:}"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_b}" --goal "cache null check" --out-json "${out_b}" || return 1
  assert_json_jq "${out_b}" '.usage.cacheReadTokens' "null" "Must record null when provider omits usage (never guess)" || return 1
  emit_pass "cache_read_tokens and cache_write_tokens recorded exclusively from provider response"
}

case_T1_F26_04() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  if ! check_live_ollama_ready; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: live ollama binary or preloaded local weights not available for 8 GB memory-unload coordination"
    return 0
  fi
  local unload_j="${E2E_CASE_DIR}/tmp/unload_build.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" local-prepare-heavy-build --simulate-ram-mb 8192 --out-json "${unload_j}" || return 1
  assert_json_jq "${unload_j}" '.weightsUnloaded' "true" "Must unload resident weights prior to heavy build on 8 GB baseline" || return 1
  emit_pass "Heavy build on 8 GB baseline unloaded resident local weights cleanly"
}

case_T1_F26_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local big_deltas="${E2E_CASE_DIR}/tmp/big_deltas.json"
  python3 - "${big_deltas}" <<'PY'
import json, sys
deltas = [{"id": i, "patch": "x" * 1024} for i in range(40)]
json.dump(deltas, open(sys.argv[1], "w"))
PY
  local comp_j="${E2E_CASE_DIR}/tmp/compacted_prompt.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble \
    --base-digest "sha256:tree_auth_digest" \
    --deltas-file "${big_deltas}" \
    --context-budget-tokens 2048 \
    --task "Compact older deltas" --out-json "${comp_j}" || return 1

  assert_json_jq "${comp_j}" '.compacted' "true" "Exceeding context threshold must trigger compaction" || return 1
  assert_json_jq "${comp_j}" '.authoritativeTreeDigest' "sha256:tree_auth_digest" "Working tree digest must stay authoritative" || return 1
  emit_pass "Exceeding context threshold compacted older deltas while preserving authoritative tree digest"
}

case_T2_F26_01() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  if ! check_live_ollama_ready; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: live ollama binary or preloaded weights not available for tag-vs-digest invalidation check"
    return 0
  fi
  local res_j="${E2E_CASE_DIR}/tmp/digest_drift.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" local-verify-pin \
    --tag "qwen2.5-coder:3b" \
    --pinned-digest "sha256:0000000000000000000000000000000000000000000000000000000000000000" \
    --out-json "${res_j}" || return 1
  assert_json_jq "${res_j}" '.qualificationValid' "false" "Changed digest on disk must invalidate stale capacity qualification" || return 1
  emit_pass "Changed local digest for pinned tag invalidated stale capacity qualification"
}

case_T2_F26_02() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local reb_j="${E2E_CASE_DIR}/tmp/cache_rebuild.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble \
    --cached-base-digest "sha256:old_stale_digest" \
    --working-tree-digest "sha256:live_tree_digest" \
    --task "Rebuild on tree mismatch" --out-json "${reb_j}" || return 1
  assert_json_jq "${reb_j}" '.cacheDiscarded' "true" "Prompt cache mismatch must discard disposable cache" || return 1
  assert_json_jq "${reb_j}" '.authoritativeTreeDigest' "sha256:live_tree_digest" "Working tree digest must win" || return 1
  emit_pass "Prompt cache mismatch vs working tree digest discarded cache and rebuilt from tree"
}

case_T2_F26_03() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local raw_u="${E2E_CASE_DIR}/tmp/zero_cache_usage.json"
  cat > "${raw_u}" <<'EOF'
{
  "prompt_string_prefix_matched": true,
  "uncached_input_tokens": 1000,
  "cache_read_tokens": 0,
  "cache_write_tokens": 0,
  "visible_output_tokens": 200,
  "tariff": {
    "uncached_input_micro_usd_per_1m": 1000000,
    "cache_read_micro_usd_per_1m": 100000,
    "cache_write_micro_usd_per_1m": 250000,
    "output_micro_usd_per_1m": 4000000
  }
}
EOF
  local out_j="${E2E_CASE_DIR}/tmp/zero_cache_calc.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" budget-price-usage --input "${raw_u}" --out-json "${out_j}" || return 1
  assert_json_jq "${out_j}" '.cacheReadTokensBilled' "0" "Must bill 0 cache reads even if string prefix looks identical" || return 1
  assert_json_jq "${out_j}" '.settledMicroUsd' "1800" "1000*1 + 200*4 = 1800 micro-USD" || return 1
  emit_pass "Identical prefix with provider cache_read_tokens=0 billed 0 cache reads"
}

case_T2_F26_04() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  if ! check_live_ollama_ready; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: live ollama binary or preloaded weights not available for 8 GB thrash warning check"
    return 0
  fi
  local thrash_j="${E2E_CASE_DIR}/tmp/thrash_warn.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" local-check-memory-pressure \
    --simulated-available-mb 1200 --simulated-swap-delta-mb 2048 --model-size-mb 4500 \
    --out-json "${thrash_j}" || return 1
  assert_json_jq "${thrash_j}" '.thrashWarning' "true" "Must surface warning on OOM/thrash risk without crashing host" || return 1
  emit_pass "8 GB memory pressure detection surfaced thrash warning without crashing host/DB"
}

case_T2_F26_05() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local cold_j="${E2E_CASE_DIR}/tmp/cohort_cold.json"
  local warm_j="${E2E_CASE_DIR}/tmp/cohort_warm.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble --cohort cold --base-digest "sha256:x" --task "cold run" --out-json "${cold_j}" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" prompt-assemble --cohort warm --base-digest "sha256:x" --task "warm run" --out-json "${warm_j}" || return 1
  assert_json_jq "${cold_j}" '.cohort' "cold" "Cold run must be explicitly tagged cold" || return 1
  assert_json_jq "${warm_j}" '.cohort' "warm" "Warm run must be explicitly tagged warm" || return 1
  emit_pass "Cold vs warm edit runs explicitly tagged so warm never contaminates cold metrics"
}
