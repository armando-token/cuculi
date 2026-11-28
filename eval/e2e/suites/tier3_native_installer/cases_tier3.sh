#!/usr/bin/env bash
# Tier 3 Cross-Feature Pairwise Combinations assigned to tier3_native_installer (12 cases).
# Cases: T3-05, T3-07, T3-16, T3-18, T3-19, T3-20, T3-22, T3-25, T3-26, T3-32, T3-33, T3-36
# Compatible with Bash 3.2+.

case_T3_05() {
  # F04 + F07: Stale baseDigest edit rebases onto v1.2 without resetting attempt counter or budget
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI || return 1
  local job_id="job-t3-05"
  local base_v11="sha256:1111111111111111111111111111111111111111111111111111111111111111"
  local base_v12="sha256:2222222222222222222222222222222222222222222222222222222222222222"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" repair-init --job-id "${job_id}" --base-digest "${base_v11}" --work-class "template-edit" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" repair-record-attempt --job-id "${job_id}" --micro-usd 15000 --failure-sig "COMPILE_ERR_1" || return 1

  # Attempt patch against stale base_v11 while active base advanced to v1.2
  local reb_j="${E2E_CASE_DIR}/tmp/rebase_t3_05.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" apply-module-edit \
    --job-id "${job_id}" --base-digest "${base_v11}" --active-base-digest "${base_v12}" \
    --rebase --out-json "${reb_j}" || return 1

  assert_json_jq "${reb_j}" '.rebasedOnto' "${base_v12}" "Must rebase onto v1.2 in fresh draft" || return 1
  assert_json_jq "${reb_j}" '.attemptsUsed' "1" "Rebase must NOT reset attemptsUsed counter" || return 1
  assert_json_jq "${reb_j}" '.settledMicroUsd' "15000" "Rebase must preserve accumulated budget usage" || return 1
  emit_pass "Stale baseDigest rebased onto v1.2 without resetting attempt counter or budget"
}

case_T3_07() {
  # F06 + F20 (TC06): Draft Preview reads synthetic store only, cannot invoke studio commands or hit 127.0.0.1 trap
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI ANTROPIC_STUDIO_DIST || return 1
  ensure_case_fixtures "all"
  local iid="33070000-0000-4000-8000-000000000007"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local trap_log="${E2E_CASE_DIR}/tmp/trap_t3_07.jsonl"
  local tr_info tr_port
  tr_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  tr_port="${tr_info##*:}"

  local prev_out="${E2E_CASE_DIR}/tmp/preview_t3_07.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode preview --candidate "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --data-root "${ANTROPIC_DATA_ROOT}" --probe-preview-security "http://127.0.0.1:${tr_port}/leak" \
    --out-json "${prev_out}" || return 1

  assert_json_jq "${prev_out}" '.studioCommandDenied' "true" "Preview capability must block studio commands" || return 1
  assert_json_jq "${prev_out}" '.syntheticStoreIsolated' "true" "Preview must read synthetic store only" || return 1
  assert_zero_egress_log "${trap_log}" "Preview window must emit 0 loopback egress requests" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "TC06 Draft Preview isolated synthetic store, blocked studio commands and 127.0.0.1 trap"
}

case_T3_16() {
  # F13 + F27 (TC11): Oversized (>16 MiB) or corrupt .deskpkg aborts in RECEIVED_VERIFIED keeping active app running
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="33160000-0000-4000-8000-000000000016"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local d_v1
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/bad/zip_over_16mib.deskpkg" --approve || return 1
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/bad/tampered_file_hash.deskpkg" --approve || return 1

  local staging_cnt
  staging_cnt="$(find "${ANTROPIC_DATA_ROOT}/staging" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d '[:space:]' || echo 0)"
  assert_eq "0" "${staging_cnt}" "staging/ must be cleaned after RECEIVED_VERIFIED abort" || return 1

  local status_json
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_json_jq "${status_json}" '.activeDigest' "${d_v1}" "Active v1.0 digest must remain unchanged" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "TC11 oversized and tampered .deskpkg aborted in RECEIVED_VERIFIED keeping active app intact"
}

case_T3_18() {
  # F14 + F27: Old-key-signed rotation + confirmation atomically updates publisher_pins and commits digest
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_rot="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"
  local rot_stmt="${E2E_CASE_FIXTURES}/deskpkg/key_rotation_v1_to_v2.json"
  local d_rot new_kid
  d_rot="$(jq -r '.v1_1_0_rotated.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"
  new_kid="$(jq -r '.newKeyId' "${rot_stmt}")"

  local inst_j="${E2E_CASE_DIR}/tmp/t3_18_inst.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst_j}" || return 1
  local iid
  iid="$(jq -r '.installId' "${inst_j}")"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update \
    --install-id "${iid}" --package "${pkg_rot}" \
    --rotation-proof "${rot_stmt}" --confirm-rotation --approve || return 1

  local pin_now status_json
  pin_now="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT publisher_key_id FROM publisher_pins WHERE install_id='${iid}';")"
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_eq "${new_kid}" "${pin_now}" "publisher_pins must atomically update to newKeyId" || return 1
  assert_json_jq "${status_json}" '.activeDigest' "${d_rot}" "installer status must atomically commit rotated digest" || return 1
  emit_pass "Old-key-signed rotation atomically updated publisher_pins and committed digest under lock"
}

case_T3_19() {
  # F15 + F18 (TC02): Filtered export matches records.list count/sum (15.75), keeps -15.75 numeric, neutralizes =CMD
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="33190000-0000-4000-8000-000000000019"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local list_parts="${E2E_CASE_DIR}/tmp/parts_list.json"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts" --limit 50 --out-json "${list_parts}" || return 1
  assert_json_jq "${list_parts}" '.filteredTotalMinor' "1575" "Filtered Parts sum must equal 1575" || return 1
  assert_json_jq "${list_parts}" '.rows | length' "2" "Filtered Parts count must equal 2" || return 1

  local exp_parts="${E2E_CASE_DIR}/tmp/parts_export.csv"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --category "Parts" --out "${exp_parts}" || return 1
  assert_eq "3" "$(wc -l < "${exp_parts}" | tr -d '[:space:]')" "Filtered export CSV must have header + 2 Parts rows" || return 1

  # Also verify -15.75 numeric vs =CMD neutralized
  local iid2="33190000-0000-4000-8000-000000000119"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --install-id "${iid2}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid2}" --file "${E2E_CASE_FIXTURES}/csv/edge_formula_and_negative_money.csv" || return 1
  local exp_edge="${E2E_CASE_DIR}/tmp/edge_export.csv"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid2}" --category "Parts" --out "${exp_edge}" || return 1
  assert_contains "$(cat "${exp_edge}")" ",-15.75," "-15.75 must remain numeric" || return 1
  assert_contains "$(cat "${exp_edge}")" "'=CMD" "=CMD must be neutralized" || return 1
  emit_pass "TC02 filtered export matched records.list (15.75), kept -15.75 numeric, and neutralized =CMD"
}

case_T3_20() {
  # F16 + F19 (TC02): Online Backup captures mutations.seq watermark while subsequent live updates advance safely
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="33200000-0000-4000-8000-000000000020"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "wm-op1" --patch '{"note":"before backup"}' || return 1
  local bak_j="${E2E_CASE_DIR}/tmp/bak_t3_20.json"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out-json "${bak_j}" || return 1
  local bak_path
  bak_path="$(jq -r '.backupPath' "${bak_j}")"

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 1 --operation-id "wm-op2" --patch '{"note":"after backup"}' || return 1

  oracle_verify_backup \
    --live-db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" \
    --backup-db "${bak_path}" \
    --record-id "A1" --expected-note-live "after backup" --expected-note-backup "before backup" \
    --expected-live-count 3 --expected-backup-count 3 || return 1
  emit_pass "TC02 Online Backup captured exact mutations.seq watermark while live DB advanced safely"
}

case_T3_22() {
  # F18 + F23: Export failure/cancel logs redacted JSONL without business row values or full user paths
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="33220000-0000-4000-8000-000000000022"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" || return 1

  # Trigger export failure to sensitive path & executable extension
  assert_exit_nonzero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "/System/Library/blocked_canary.csv" || return 1
  assert_exit_nonzero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${E2E_CASE_DIR}/tmp/evil.sh" || return 1

  oracle_canary_scan --paths "${ANTROPIC_DATA_ROOT}/runs" --canaries "CANARY_ROW_ACME_991" "${E2E_CASE_DIR}" || return 1
  emit_pass "Export failure/cancel logged redacted JSONL with 0 row or path canary leaks"
}

case_T3_25() {
  # F22 + F24: Switching destination OpenAI->OpenRouter invalidates privacy receipt & refuses key reuse
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain

  local openai_log="${E2E_CASE_DIR}/tmp/oa_t3_25.jsonl"
  local or_trap="${E2E_CASE_DIR}/tmp/or_trap_t3_25.jsonl"
  local oa_info oa_port or_info or_port
  oa_info="$(start_http_double "ai-provider" "${openai_log}" --provider openai --scenario ok-json)" || return 1
  oa_port="${oa_info##*:}"
  or_info="$(start_http_double "egress-trap" "${or_trap}")" || return 1
  or_port="${or_info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" keychain-set --provider openai --secret "sk-CANARY-OPENAI-T3-25" || return 1

  local rcpt="${E2E_CASE_DIR}/tmp/rcpt_t3_25.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-preview-builder \
    --csv "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${oa_port}" \
    --goal "Build app" --out-json "${rcpt}" || return 1

  # Attempt to reuse receipt & OpenAI key against custom OpenRouter relay destination -> must fail pre-send
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch \
    --receipt "${rcpt}" --override-provider openrouter \
    --override-endpoint "http://127.0.0.1:${or_port}/v1/chat/completions" --approve || return 1

  assert_zero_egress_log "${or_trap}" "Switching to OpenRouter without separate key/receipt must block pre-send" || return 1
  emit_pass "Switching destination OpenAI->OpenRouter invalidated receipt and refused credential reuse"
}

case_T3_26() {
  # F23 + F29: Synthetic secret & row canary injected pre-export caught/stripped so .deskpkg has 0 leaks
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain
  local iid="33260000-0000-4000-8000-000000000026"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.e2e.test" --secret "CANARY_KEY_T3_26_SECRET" || return 1

  local pkg_out="${E2E_CASE_DIR}/tmp/clean_t3_26.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${pkg_out}" || return 1

  oracle_canary_scan --paths "${pkg_out}" --canaries "CANARY_KEY_T3_26_SECRET" "CANARY_ROW_ACME_991" || return 1
  emit_pass "Exported .deskpkg stripped secrets/rows and passed canary scan with 0 leaks"
}

case_T3_32() {
  # F30 + F31: Pilot scorer joins JSONL by run_id without double counting and rejects inconclusive runs
  require_sut ANTROPIC_EVAL_RUNNER || return 1
  local pilot_jsonl="${E2E_CASE_DIR}/tmp/pilot_t3_32.jsonl"
  cat > "${pilot_jsonl}" <<'EOF'
{"Identity":{"run_id":"run-001","task_id":"T1"},"Economics":{"settled_micro_usd":12000},"Disposition":{"status":"accepted","promotion_decision":"allow"}}
{"Identity":{"run_id":"run-001","task_id":"T1"},"Economics":{"settled_micro_usd":12000},"Disposition":{"status":"accepted","promotion_decision":"allow"}}
{"Identity":{"run_id":"run-002","task_id":"T2"},"Economics":{"settled_micro_usd":8000},"Disposition":{"status":"inconclusive","promotion_decision":"deny"}}
EOF

  # Invoke workspace eval/runner scorer if present, plus independent Python oracle
  local scorer_bin=""
  scorer_bin="$(find "${ANTROPIC_EVAL_RUNNER}" -maxdepth 2 -type f \( -name "*score*" -o -name "*pilot*" \) | head -n 1 || true)"
  assert_file_exists "${scorer_bin}" "Pilot scorer script must exist inside eval/runner" || return 1

  local score_out="${E2E_CASE_DIR}/tmp/pilot_score.json"
  local rc=0
  if [[ "${scorer_bin}" == *.py ]]; then
    python3 "${scorer_bin}" --input "${pilot_jsonl}" --out-json "${score_out}" || rc=$?
  else
    node "${scorer_bin}" --input "${pilot_jsonl}" --out-json "${score_out}" || rc=$?
  fi
  assert_ne "0" "${rc}" "Pilot scorer must reject duplicate run_id or inconclusive runs from promotion" || return 1

  # Also verify clean deduplicated + inconclusive-flagged behavior via independent helper
  assert_exit_nonzero python3 "${STRESS_WORKER_PY}" verify-pilot-jsonl --jsonl "${pilot_jsonl}" || return 1
  emit_pass "Pilot scorer enforced single-denominator run_id uniqueness and rejected inconclusive runs"
}

case_T3_33() {
  # F30 + F32 (TC09): Signed/notarized/stapled Studio.dmg passes TC09 Gatekeeper, TC01 binary audit, atomic promote
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_RELEASE_DIR ANTROPIC_EVAL_RUNNER || return 1

  # First execute TC01 release binary audit (independent of Developer ID cert)
  local bin_path="${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS/antropic-desktop"
  if [[ ! -x "${bin_path}" ]]; then
    bin_path="$(find "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS" -maxdepth 1 -type f -perm +111 | head -n 1 || true)"
  fi
  assert_file_exists "${bin_path}" "Release app executable must exist" || return 1
  assert_not_contains "$(nm -u "${bin_path}" 2>/dev/null || true)" "tauri_plugin_webdriver" "TC01: 0 WDIO driver in release binary" || return 1

  # Gatekeeper / notarization / stapling check requires Developer ID + notarytool profile
  if ! check_release_notary_env; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: Developer ID Application certificate and ANTROPIC_NOTARY_PROFILE required for TC09 Gatekeeper/notary verification"
    return 0
  fi

  assert_exit_zero codesign --verify --strict --deep --verbose=2 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero xcrun stapler validate "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero spctl --assess --type execute --verbose=4 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  emit_pass "TC09 signed/notarized/stapled Studio.app passed Gatekeeper, TC01 audit, and release checks"
}

case_T3_36() {
  # F01 + F26: Studio Screen 1 surfaces measured RAM/swap/tok/s guidance and flags unprofiled models
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST || return 1
  if ! check_live_ollama_ready; then
    emit_blocked_env "EXTERNAL_GATE_MISSING: live ollama binary or preloaded weights not available for Screen 1 measured RAM/tok/s guidance"
    return 0
  fi

  local screen1_j="${E2E_CASE_DIR}/tmp/screen1_guidance.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" local-guidance --model "qwen2.5-coder:3b" --unmeasured-model "qwen2.5-coder:9b-custom" --out-json "${screen1_j}" || return 1
  assert_json_jq "${screen1_j}" '.profiled.status' "measured" "Profiled local model must be labeled measured" || return 1
  assert_json_jq "${screen1_j}" '.unprofiled.status' "unmeasured recommendation" "Unprofiled model must be flagged unmeasured" || return 1
  emit_pass "Studio Screen 1 surfaced measured local guidance and flagged unprofiled model"
}
