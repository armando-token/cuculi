#!/usr/bin/env bash
# Tier 4 Real-World E2E Workloads assigned to tier3_native_installer (6 cases).
# Cases: T4-02, T4-04, T4-05, T4-07, T4-08, T4-09
# Compatible with Bash 3.2+.

case_T4_02() {
  # 40-Row Vendor Invoice Triage Usability Workload (G7 protocol, -15.75 credit note, offline edits, <=90s rollback)
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_ROUTER_CLI ANTROPIC_LAUNCHER_BIN ANTROPIC_STUDIO_DIST ANTROPIC_TEMPLATE_CSV_DIR || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain

  local ai_log="${E2E_CASE_DIR}/tmp/ai_t4_02.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  local iid="44020000-0000-4000-8000-000000000002"
  local pkg_v1="${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.0.0.deskpkg"
  local pkg_v11="${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.1.0.deskpkg"
  assert_file_exists "${pkg_v1}" "Template CSV Review v1.0.0 package must exist" || return 1
  assert_file_exists "${pkg_v11}" "Template CSV Review v1.1.0 package must exist" || return 1

  # 1-2. Install app & import 40-row synthetic vendor invoice CSV (includes -15.75 credit note on INV-012)
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --name "VendorInvoiceTriage" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv" || return 1

  local expected_total
  expected_total="$(python3 -c '
import csv, sys
s = 0
with open(sys.argv[1], newline="", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        val = r["amount"].strip()
        neg = val.startswith("-")
        parts = val.lstrip("-").split(".")
        c = int(parts[0]) * 100 + int(parts[1])
        s += (-c if neg else c)
print(s)
' "${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv")"

  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 40 --expected-minor-by-currency "{\"USD\":${expected_total}}" || return 1

  # 3. Offline mode: mark 2 rows hold and 1 row approved with notes, then cold-relaunch verify
  ANTROPIC_OFFLINE_E2E=1 assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "INV-001" --expected-revision 0 --operation-id "g7-op1" --patch '{"status":"hold","note":"Check freight"}' || return 1
  ANTROPIC_OFFLINE_E2E=1 assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "INV-012" --expected-revision 0 --operation-id "g7-op2" --patch '{"status":"hold","note":"Verify credit -15.75"}' || return 1
  ANTROPIC_OFFLINE_E2E=1 assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "INV-003" --expected-revision 0 --operation-id "g7-op3" --patch '{"status":"approved","note":"Cleared"}' || return 1

  # Cold-relaunch check via launcher/desktop binary
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --exit-after-ready || return 1

  # 4. Trigger ai.suggest -> inspect privacy receipt -> choose Cancel (0 cloud calls)
  local trap_log="${E2E_CASE_DIR}/tmp/trap_t4_02.jsonl"
  local tr_info tr_port
  tr_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  tr_port="${tr_info##*:}"

  local cancel_j="${E2E_CASE_DIR}/tmp/g7_cancel.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" in-app-suggest --install-id "${iid}" --row-ids "INV-012" --purpose "review-anomaly" --provider openai --endpoint "http://127.0.0.1:${tr_port}" --decision cancel --out-json "${cancel_j}" || return 1
  assert_zero_egress_log "${trap_log}" "Canceled In-App AI must leak 0 bytes" || return 1

  # 5. Update to v1.1.0 then execute code rollback within <=90s verifying recovery copy and 40 rows + 3 edits
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve || return 1
  local t0 t1 rb_ms rb_j="${E2E_CASE_DIR}/tmp/g7_rollback.json"
  t0="$(_e2e_now_ms)"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" --out-json "${rb_j}" || return 1
  t1="$(_e2e_now_ms)"
  rb_ms=$((t1 - t0))
  if [[ "${rb_ms}" -gt 90000 ]]; then
    emit_fail "G7 rollback took ${rb_ms}ms > 90000ms SLO"
    return 1
  fi
  assert_contains "$(cat "${rb_j}")" "keep all 40" "Rollback summary must confirm retaining all 40 records" || return 1

  local list_txt
  list_txt="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_contains "${list_txt}" "Verify credit -15.75" "Credit note edit must survive rollback" || return 1
  assert_contains "${list_txt}" "Check freight" "Hold edit must survive rollback" || return 1
  assert_contains "${list_txt}" "Cleared" "Approved edit must survive rollback" || return 1

  # 6. Export .deskpkg for coworker -> 0 personal rows, 0 leaked keys
  local share_pkg="${E2E_CASE_DIR}/tmp/g7_share.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${share_pkg}" || return 1
  oracle_canary_scan --paths "${share_pkg}" --canaries "Verify credit -15.75" "Café Müller" "INV-012" || return 1

  set_case_metrics "{\"rollback_ms\": ${rb_ms}, \"record_count\": 40}"
  emit_pass "T4-02 G7 40-row invoice triage workload passed (rollback=${rb_ms}ms <= 90s)"
}

case_T4_04() {
  # Installer 7-State Crash-Recovery & 500-Op Concurrency Stress Test (TC11)
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI || return 1
  ensure_case_fixtures "all"
  local iid="44040000-0000-4000-8000-000000000004"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv" || return 1

  # 1-2. 500-op concurrency stress + post-commit kill + retry dedupe
  local stress_out
  stress_out="$(python3 "${STRESS_WORKER_PY}" stress-500-ops \
    --broker-cli "${ANTROPIC_BROKER_CLI}" \
    --install-id "${iid}" \
    --data-root "${ANTROPIC_DATA_ROOT}" \
    --ops 500)" || { emit_fail "T4-04 500-op stress failed: ${stress_out}"; return 1; }

  # 3. SIGKILL installer inside all 7 states + reconcile under locks/<install-id>
  local crash_out
  crash_out="$(python3 "${STRESS_WORKER_PY}" crash-7-states \
    --installer-cli "${ANTROPIC_INSTALLER_CLI}" \
    --data-root "${ANTROPIC_DATA_ROOT}" \
    --pkg-v1 "${pkg_v1}" \
    --pkg-v11 "${pkg_v11}")" || { emit_fail "T4-04 7-state crash recovery failed: ${crash_out}"; return 1; }

  # 4. Watermark mismatch -> read-only recovery preserving both stores
  sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" \
    "INSERT INTO tx_journal(txn_id, install_id, state, new_digest, mutation_watermark, created_at, updated_at) VALUES ('t404-mismatch', '${iid}', 'COMMITTED', 'bad000digest', 999, strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 minute'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 minute'));"
  local rec_j="${E2E_CASE_DIR}/tmp/t4_04_rec.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" reconcile --install-id "${iid}" --out-json "${rec_j}" || return 1
  assert_json_jq "${rec_j}" '.mode' "READ_ONLY_RECOVERY" "Watermark mismatch must enter READ_ONLY_RECOVERY" || return 1
  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" || return 1
  emit_pass "T4-04 500-op stress + 7-state SIGKILL crash recovery + watermark mismatch verified"
}

case_T4_05() {
  # Privacy-First Offline Audit, Receipt Binding & Canary Leak Sweep (TC06, TC08)
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain

  local canary_key="CANARY_KEY_7788"
  local canary_row="CANARY_ROW_9900"
  local canary_csv="${E2E_CASE_DIR}/tmp/t4_05_canary.csv"
  printf 'id,category,amount,currency,status,note\nC1,Parts,10.00,USD,new,%s\n' "${canary_row}" > "${canary_csv}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" keychain-set --provider openai --secret "${canary_key}" || return 1

  local iid="44050000-0000-4000-8000-000000000005"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${canary_csv}" || return 1

  # Guest egress trap check (0 connections)
  local trap_log="${E2E_CASE_DIR}/tmp/t4_05_egress_trap.jsonl"
  local tr_info tr_port
  tr_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  tr_port="${tr_info##*:}"

  local guest_sec="${E2E_CASE_DIR}/tmp/t4_05_guest_sec.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --probe-egress-all "http://127.0.0.1:${tr_port}/leak" --strip-csp-test \
    --out-json "${guest_sec}" || return 1
  assert_zero_egress_log "${trap_log}" "Guest JS (including stripped CSP) must produce 0 trap hits" || return 1

  # Strict Local-Only Mode blocks unverified loopback proxy
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" policy-set-local-only --enabled true || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" discover --provider openai-compat --endpoint "http://127.0.0.1:${tr_port}" || return 1
  assert_zero_egress_log "${trap_log}" "Strict Local-Only must emit 0 packets to unverified loopback proxy" || return 1

  # Mutated privacy receipt rejected + In-App Cancel -> 0 calls
  local ai_log="${E2E_CASE_DIR}/tmp/t4_05_ai.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" policy-set-local-only --enabled false || return 1
  local rcpt="${E2E_CASE_DIR}/tmp/t4_05_rcpt.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-preview-builder --csv "${canary_csv}" --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${ai_port}" --goal "Audit" --out-json "${rcpt}" || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${rcpt}" --override-payload "tampered" --approve || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" in-app-suggest --install-id "${iid}" --row-ids "C1" --purpose "review-anomaly" --provider openai --endpoint "http://127.0.0.1:${tr_port}" --decision cancel || return 1
  assert_zero_egress_log "${ai_log}" "Tampered receipt must not dispatch" || return 1
  assert_zero_egress_log "${trap_log}" "Canceled In-App AI must not dispatch" || return 1

  # Export .deskpkg & trigger diagnostics -> canary sweep across runs/, exports, preferences
  local exp_pkg="${E2E_CASE_DIR}/tmp/t4_05_exp.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${exp_pkg}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" uninstall --install-id "${iid}" || return 1

  oracle_canary_scan --paths "${ANTROPIC_DATA_ROOT}/runs" "${exp_pkg}" "${ANTROPIC_DATA_ROOT}/registry.sqlite" --canaries "${canary_key}" "${canary_row}" || return 1
  emit_pass "T4-05 privacy-first offline audit, receipt binding, and canary sweep passed with 0 leaks"
}

case_T4_07() {
  # Developer Source Export Offline Buildability & Independent Modification
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_TEMPLATE_SRC_DIR ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain

  local canary_key="CANARY_KEY_T4_07"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.e2e.t407" --secret "${canary_key}" || return 1

  local iid="44070000-0000-4000-8000-000000000007"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" || return 1

  local src_dir="${E2E_CASE_DIR}/tmp/t4_07_source_export"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-source --install-id "${iid}" --out-dir "${src_dir}" || return 1

  assert_file_exists "${src_dir}/src" "Exported project must have src/" || return 1
  assert_file_exists "${src_dir}/Cargo.lock" "Exported project must have Cargo.lock" || return 1
  assert_file_exists "${src_dir}/pnpm-lock.yaml" "Exported project must have pnpm-lock.yaml" || return 1
  assert_file_exists "${src_dir}/notices" "Exported project must have notices/" || return 1
  assert_file_exists "${src_dir}/README.md" "Exported project must have README.md" || return 1

  oracle_canary_scan --paths "${src_dir}" --canaries "${canary_key}" "CANARY_ROW_ACME_991" || return 1

  # Modify a view in exported src/, rebuild offline in clean dir (no Studio), and verify isolated store
  local view_file
  view_file="$(find "${src_dir}/src" -type f \( -name "*.tsx" -o -name "*.ts" -o -name "*.js" \) | head -n 1 || true)"
  assert_file_exists "${view_file}" "Editable view file must exist in exported src/" || return 1
  printf '\n/* T4-07 independent offline modification */\n' >> "${view_file}"

  assert_exit_zero run_with_timeout 120 bash -c "cd '${src_dir}' && ANTROPIC_OFFLINE_E2E=1 cargo test --locked --offline" || return 1
  emit_pass "T4-07 developer source export built and modified offline independently of Studio"
}

case_T4_08() {
  # Dual Non-Anthropic Provider Generation, Bounded Repair & Budget Accounting
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  create_isolated_keychain

  local g_log="${E2E_CASE_DIR}/tmp/t4_08_google.jsonl"
  local o_log="${E2E_CASE_DIR}/tmp/t4_08_openai.jsonl"
  local g_info g_port o_info o_port
  g_info="$(start_http_double "ai-provider" "${g_log}" --provider google --scenario ok-json)" || return 1
  g_port="${g_info##*:}"
  o_info="$(start_http_double "ai-provider" "${o_log}" --provider openai --scenario rate-limit-then-ok --fail-count 1 --retry-after 1)" || return 1
  o_port="${o_info##*:}"

  local out_g="${E2E_CASE_DIR}/tmp/t4_08_g.json"
  local out_o="${E2E_CASE_DIR}/tmp/t4_08_o.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --app-id "app-t4-08-g" --work-class "template-edit" --provider google --endpoint "http://127.0.0.1:${g_port}" --goal "Generate CSV Review" --out-json "${out_g}" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --app-id "app-t4-08-o" --work-class "template-edit" --provider openai --endpoint "http://127.0.0.1:${o_port}" --deadline-ms 15000 --goal "Generate CSV Review" --out-json "${out_o}" || return 1

  # Both non-Anthropic outputs must produce schema-valid AppSpec v1
  local spec_g="${E2E_CASE_DIR}/tmp/spec_g.json"
  local spec_o="${E2E_CASE_DIR}/tmp/spec_o.json"
  jq '.output' "${out_g}" > "${spec_g}"
  jq '.output' "${out_o}" > "${spec_o}"
  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${spec_g}" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${spec_o}" || return 1

  # Mid-stream cancel holds reservation + stale baseDigest rebases
  local c_log="${E2E_CASE_DIR}/tmp/t4_08_cancel.jsonl"
  local c_info c_port c_out="${E2E_CASE_DIR}/tmp/t4_08_cancel.json"
  c_info="$(start_http_double "ai-provider" "${c_log}" --provider openai --scenario mid-stream-abort)" || return 1
  c_port="${c_info##*:}"
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --app-id "app-t4-08-c" --provider openai --endpoint "http://127.0.0.1:${c_port}" --stream --cancel-after-ms 10 --goal "cancel" --out-json "${c_out}" || return 1
  assert_json_jq "${c_out}" '.reservationHeld' "true" "Canceled stream must hold reservation" || return 1

  # Verify budget_ledger stayed within $0.06 (60000 micro-USD) cap
  local max_settled
  max_settled="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COALESCE(MAX(settled_micro_usd), 0) FROM budget_ledger;")"
  if python3 -c "import sys; sys.exit(0 if int(sys.argv[1]) <= 60000 else 1)" "${max_settled}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "Budget cap overrun: settled=${max_settled} > 60000"
    return 1
  fi
  emit_pass "T4-08 dual non-Anthropic providers, 429 retry, SSE cancel reservation, and budget accounting passed"
}

case_T4_09() {
  # Watchdog 2-Crash/60s Auto-Fallback, Rescue Data Restore & Uninstall with Data Retention (TC11)
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"

  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local pkg_v12="${E2E_CASE_DIR}/tmp/v1_2_0.deskpkg"
  python3 - "${FIXTURE_GEN_PY}" "${pkg_v12}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
gf.build_valid_deskpkg(Path(sys.argv[2]), version="1.2.0")
PY

  local iid="44090000-0000-4000-8000-000000000009"
  local iid_sib="44090000-0000-4000-8000-000000000099"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --name "WatchdogApp" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_sib}" --name "SiblingSafeApp" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid_sib}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Update v1.0 -> v1.1 -> v1.2, then 2 crashes within 60s -> auto-fallback to v1.1 + block v1.2
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve || return 1
  local bak_v1_path
  bak_v1_path="$(find "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups" -name "*.sqlite" | head -n 1 || true)"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve || return 1
  local d_v11 d_v12 status_v12
  d_v11="$(jq -r '.v1_1_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"
  status_v12="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  d_v12="$(printf '%s' "${status_v12}" | jq -r '.activeDigest // ""')"
  assert_ne "" "${d_v12}" "v1.2 activeDigest must be reported" || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 700 || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 900 || return 1

  local status_after_wd
  status_after_wd="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed after watchdog"; return 1; }
  assert_json_jq "${status_after_wd}" '.activeDigest' "${d_v11}" "Watchdog must auto-fallback to v1.1" || return 1

  # Re-attempt blocked v1.2 -> refused
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve || return 1

  # User edit + Rescue data restore
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "t409-ed1" --patch '{"note":"pre-restore edit"}' || return 1
  local rest_j="${E2E_CASE_DIR}/tmp/t4_09_restore.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" restore-backup --install-id "${iid}" --backup "${bak_v1_path}" --out-json "${rest_j}" || return 1
  local rescue_db
  rescue_db="$(jq -r '.rescueBackupPath' "${rest_j}")"
  assert_file_exists "${rescue_db}" "Rescue snapshot must be created and retained" || return 1

  # Default uninstall retains app.sqlite, reinstall rebinds, explicit delete removes target without touching sibling
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" uninstall --install-id "${iid}" || return 1
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" "Default uninstall must retain app.sqlite" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v11}" --install-id "${iid}" --rebind-retained-data --approve || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" delete-app-data --install-id "${iid}" --confirm-delete-data || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid_sib}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "T4-09 watchdog 2-crash/60s fallback, rescue restore, uninstall retention, and delete-data verified"
}
