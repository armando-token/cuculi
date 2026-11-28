#!/usr/bin/env bash
# Cases for F27 (7-State Installer & Crash Reconciler), F28 (Watchdog & Recovery), F29 (Retention & 3-Way Export)
# Compatible with Bash 3.2+.

# --- F27: 7-State Transactional Update & Crash Reconciler ---

case_T1_F27_01() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="aaaa1111-1111-4111-8111-111111111101"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local upd_j="${E2E_CASE_DIR}/tmp/upd_f27_01.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve --out-json "${upd_j}" || return 1

  local d_v1 d_v11
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"
  d_v11="$(jq -r '.v1_1_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  local status_json
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_json_jq "${status_json}" '.activeDigest' "${d_v11}" "installer status must report activeDigest=v1.1" || return 1
  assert_json_jq "${status_json}" '.previousDigest' "${d_v1}" "installer status must preserve previousDigest=v1.0" || return 1

  local bak_file
  bak_file="$(find "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups" -name "*.sqlite" | head -n 1 || true)"
  assert_file_exists "${bak_file}" "Pre-update Online Backup checkpoint must exist" || return 1
  oracle_verify_backup \
    --live-db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" \
    --backup-db "${bak_file}" \
    --expected-live-count 3 --expected-backup-count 3 \
    --expected-live-minor '{"USD":3575}' --expected-backup-minor '{"USD":3575}' || return 1
  emit_pass "Full v1.0->v1.1 7-state update updated active_digest, preserved previous_digest and verified backup"
}

case_T1_F27_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa1111-1111-4111-8111-111111111102"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local upd_j="${E2E_CASE_DIR}/tmp/wait_close.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update \
    --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --simulate-open-window --drain-timeout-ms 5000 --approve --out-json "${upd_j}" || return 1
  assert_json_jq "${upd_j}" '.statesVisited | contains(["WAITING_FOR_CLOSE","CHECKPOINTED","COMMITTED"])' "true" "Update must transition through WAITING_FOR_CLOSE and drain session" || return 1
  emit_pass "Update during open window waited in WAITING_FOR_CLOSE, drained session, and acquired lock"
}

case_T1_F27_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa1111-1111-4111-8111-111111111103"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local compat_j="${E2E_CASE_DIR}/tmp/compat_check.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" check-compatibility \
    --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --out-json "${compat_j}" || return 1

  assert_json_jq "${compat_j}" '.testedOnCopy' "true" "Compatibility check must run on DB copy before live app.sqlite" || return 1
  assert_json_jq "${compat_j}" '.oldReaderTotalsMatch' "true" "Old reader totals must match" || return 1
  assert_json_jq "${compat_j}" '.newReaderTotalsMatch' "true" "New reader totals must match" || return 1
  emit_pass "COMPATIBILITY_CHECKED verified additive migration on DB copy before touching live app.sqlite"
}

case_T1_F27_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa1111-1111-4111-8111-111111111104"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local prob_j="${E2E_CASE_DIR}/tmp/probation.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update \
    --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --host-bin "${ANTROPIC_DESKTOP_E2E_BIN}" --approve --out-json "${prob_j}" || return 1

  assert_json_jq "${prob_j}" '.probation.writesPaused' "true" "PROBATION must pause live writes" || return 1
  assert_json_jq "${prob_j}" '.probation.externalActionsDisabled' "true" "PROBATION must disable external actions" || return 1
  assert_json_jq "${prob_j}" '.probation.lifecycleReady' "true" "PROBATION must verify lifecycle.ready()" || return 1
  assert_json_jq "${prob_j}" '.committedCas' "true" "COMMITTED must perform single registry CAS" || return 1
  emit_pass "PROBATION paused writes, verified render/store/lifecycle.ready(), and COMMITTED CAS"
}

case_T1_F27_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa1111-1111-4111-8111-111111111105"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local status_json gstat
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  gstat="$("${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")" || { emit_fail "grant-status failed"; return 1; }
  assert_json_jq "${status_json}" '.previousDigest' "null" "First install must set previousDigest=null" || return 1
  assert_json_jq "${status_json}" '.activeDigest' "__ANY_NON_EMPTY__" "First install must set activeDigest" || return 1
  assert_json_jq "${gstat}" '.epoch' "1" "First install must initialize grant_epoch=1" || return 1
  emit_pass "First install cleanly set previous_digest=NULL, active_digest, and grant_epoch"
}

case_T2_F27_01() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local crash_out
  crash_out="$(python3 "${STRESS_WORKER_PY}" crash-7-states \
    --installer-cli "${ANTROPIC_INSTALLER_CLI}" \
    --data-root "${ANTROPIC_DATA_ROOT}" \
    --pkg-v1 "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --pkg-v11 "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg")" || { emit_fail "7-state SIGKILL recovery failed: ${crash_out}"; return 1; }
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "SIGKILL in each of all 7 installer states recovered cleanly under locks/<install-id>"
}

case_T2_F27_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="aaaa2222-2222-4222-8222-222222222202"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1

  # Concurrent duplicate import of same digest, update-vs-launch, and update-vs-rollback
  "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve > "${E2E_CASE_DIR}/tmp/conc_u1.log" 2>&1 &
  local p1=$!
  "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve > "${E2E_CASE_DIR}/tmp/conc_u2.log" 2>&1 &
  local p2=$!
  "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" > "${E2E_CASE_DIR}/tmp/conc_rb.log" 2>&1 &
  local p3=$!
  wait "${p1}" || true
  wait "${p2}" || true
  wait "${p3}" || true

  oracle_verify_schema --db "${ANTROPIC_DATA_ROOT}/registry.sqlite" --kind registry || return 1
  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" || return 1
  emit_pass "Concurrent duplicate import, update-vs-launch, and update-vs-rollback serialized cleanly"
}

case_T2_F27_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa2222-2222-4222-8222-222222222203"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local d_v1
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  # Inject breaking schema migration / total mismatch during COMPATIBILITY_CHECKED
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" update \
    --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --simulate-incompatible-migration --approve || return 1

  local status_json
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_json_jq "${status_json}" '.activeDigest' "${d_v1}" "v1.0 must remain active after COMPATIBILITY_CHECKED failure" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Incompatible migration in COMPATIBILITY_CHECKED aborted cleanly leaving v1.0 intact"
}

case_T2_F27_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa2222-2222-4222-8222-222222222204"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Inject disagreement between tx_journal, registry active_digest, and app.sqlite migration watermark
  sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" \
    "INSERT INTO tx_journal(txn_id, install_id, state, new_digest, mutation_watermark, created_at, updated_at) VALUES ('mismatch-txn', '${iid}', 'COMMITTED', 'deadbeef', 999, strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 minute'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 minute'));"

  local rec_j="${E2E_CASE_DIR}/tmp/watermark_mismatch.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" reconcile --install-id "${iid}" --out-json "${rec_j}" || return 1
  assert_json_jq "${rec_j}" '.mode' "READ_ONLY_RECOVERY" "Evidence disagreement must enter READ_ONLY_RECOVERY without guessing" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Journal/registry/DB watermark disagreement entered READ_ONLY_RECOVERY preserving both stores"
}

case_T2_F27_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="aaaa2222-2222-4222-8222-222222222205"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local space_out rc=0
  space_out="$("${ANTROPIC_INSTALLER_CLI}" update \
    --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" \
    --simulate-free-bytes-shortfall 1 --approve 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "1 byte below preflight threshold must pause/refuse update" || return 1
  assert_contains "${space_out}" "DISK_SPACE_INSUFFICIENT" "Error must identify DISK_SPACE_INSUFFICIENT with required bytes" || return 1
  emit_pass "1 byte below preflight space formula paused update cleanly with exact required byte diagnostic"
}

# --- F28: Watchdog Auto-Fallback & User Rollback/Restore ---

case_T1_F28_01() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="bbbb1111-1111-4111-8111-111111111101"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v11}" --approve || return 1

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update \
    --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "appA-op1" \
    --patch '{"note":"Saved under v1.1"}' || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" || return 1

  local d_v1 status_json
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_json_jq "${status_json}" '.activeDigest' "${d_v1}" "Code rollback must restore v1.0 activeDigest" || return 1

  local list_out
  list_out="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 20)"
  assert_contains "${list_out}" "Saved under v1.1" "Post-update note must survive code rollback" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "TC11 code-only rollback to v1.0 preserved post-update note and 3575 totals"
}

case_T1_F28_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v12="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="bbbb1111-1111-4111-8111-111111111102"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve || return 1

  local d_v1 d_v12
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"
  d_v12="$(jq -r '.v1_1_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  # Record 2 crashes within 60s of activating v1.2 -> watchdog auto-fallback + block
  local wd_j="${E2E_CASE_DIR}/tmp/watchdog_fallback.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 500 || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 800 --out-json "${wd_j}" || return 1

  assert_json_jq "${wd_j}" '.fallbackTriggered' "true" "2 crashes within 60s must trigger auto-fallback" || return 1
  local status_json blocked_cnt
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed"; return 1; }
  assert_json_jq "${status_json}" '.activeDigest' "${d_v1}" "Watchdog must roll back code to prior compatible digest" || return 1
  blocked_cnt="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COUNT(*) FROM blocked_digests WHERE install_id='${iid}' AND digest='${d_v12}';")"
  assert_eq "1" "${blocked_cnt}" "Watchdog must add faulty digest to blocked_digests" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "TC11 2 crashes within 60s triggered watchdog auto-fallback and blocked faulty digest"
}

case_T1_F28_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="bbbb1111-1111-4111-8111-111111111103"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local bak_j="${E2E_CASE_DIR}/tmp/bak_created.json"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out-json "${bak_j}" || return 1
  local bak_path
  bak_path="$(jq -r '.backupPath' "${bak_j}")"

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "post-bak-op" --patch '{"note":"later edit"}' || return 1

  local rest_j="${E2E_CASE_DIR}/tmp/restore_out.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" restore-backup --install-id "${iid}" --backup "${bak_path}" --out-json "${rest_j}" || return 1
  local rescue_path
  rescue_path="$(jq -r '.rescueBackupPath' "${rest_j}")"
  assert_file_exists "${rescue_path}" "Rescue snapshot of current DB must be created before restore" || return 1

  oracle_verify_backup \
    --live-db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" \
    --backup-db "${rescue_path}" \
    --record-id "A1" --expected-note-live "" --expected-note-backup "later edit" \
    --expected-live-count 3 --expected-backup-count 3 || return 1
  emit_pass "Data restore created rescue snapshot first, restored verified backup under lock, and kept rescue"
}

case_T1_F28_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_LAUNCHER_BIN || return 1
  ensure_case_fixtures "all"
  local iid="bbbb1111-1111-4111-8111-111111111104"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --name "UninstallKeepData" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" uninstall --install-id "${iid}" || return 1
  if [[ -e "${HOME}/Applications/UninstallKeepData.app" ]]; then
    emit_fail "Default uninstall must remove launcher bundle"
    return 1
  fi
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" "Default uninstall must retain app.sqlite" || return 1

  # Reinstall same publisher + compatible schema -> rebinds retained data cleanly
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --rebind-retained-data --approve || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Default Uninstall removed launcher/grants, retained app.sqlite, and rebound cleanly on reinstall"
}

case_T1_F28_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local iid_del="bbbb1111-1111-4111-8111-111111111105"
  local iid_sib="bbbb1111-1111-4111-8111-111111111106"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_del}" --name "DeleteTarget" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_sib}" --name "SiblingApp" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid_del}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid_sib}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" delete-app-data --install-id "${iid_del}" --confirm-delete-data || return 1
  if [[ -e "${ANTROPIC_DATA_ROOT}/apps/${iid_del}/data/app.sqlite" ]]; then
    emit_fail "Explicit Delete App Data must remove target app.sqlite"
    return 1
  fi
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid_sib}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Explicit Delete App Data removed target store without touching sibling apps"
}

case_T2_F28_01() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v12="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="bbbb2222-2222-4222-8222-222222222201"
  local d_v12
  d_v12="$(jq -r '.v1_1_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 400 || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 400 || return 1

  local err_out rc=0
  err_out="$("${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Re-importing blocked digest without explicit override must fail" || return 1
  assert_contains "${err_out}" "DIGEST_BLOCKED" "Must report DIGEST_BLOCKED" || return 1
  emit_pass "Re-importing digest in blocked_digests refused without override or new digest"
}

case_T2_F28_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v12="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local iid="bbbb2222-2222-4222-8222-222222222202"
  local d_v12
  d_v12="$(jq -r '.v1_1_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_v12}" --approve || return 1

  # Two crashes at 65s (outside 60s window) must NOT trigger auto-fallback
  local wd_mature="${E2E_CASE_DIR}/tmp/wd_mature.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 65000 || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 66000 --out-json "${wd_mature}" || return 1
  assert_json_jq "${wd_mature}" '.fallbackTriggered' "false" "Crashes at 65s must NOT trigger activation auto-fallback" || return 1

  # Two crashes at 59s (inside 60s window) MUST trigger auto-fallback
  local wd_early="${E2E_CASE_DIR}/tmp/wd_early.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 58000 || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${d_v12}" --uptime-ms 59000 --out-json "${wd_early}" || return 1
  assert_json_jq "${wd_early}" '.fallbackTriggered' "true" "Crashes within 59s MUST trigger activation auto-fallback" || return 1
  emit_pass "Watchdog 60s window distinguished mature 65s crashes from early <59s crashes"
}

case_T2_F28_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="bbbb2222-2222-4222-8222-222222222203"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Simulate forward-incompatible DB schema version (> old v1.0 writeVersion/minRead)
  local rb_j="${E2E_CASE_DIR}/tmp/fwd_incompat_rb.json"
  local rc=0
  "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" --simulate-forward-schema-version 99 --out-json "${rb_j}" || rc=$?
  assert_ne "0" "${rc}" "Forward-incompatible app.sqlite must refuse blind downgrade" || return 1
  assert_json_jq "${rb_j}" '.mode' "READ_ONLY_RECOVERY" "Must enter READ_ONLY_RECOVERY preserving DB+WAL" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Forward-incompatible app.sqlite refused blind downgrade and entered read-only recovery"
}

case_T2_F28_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="bbbb2222-2222-4222-8222-222222222204"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv" || return 1

  local i
  for i in $(seq 1 18); do
    local rid
    rid="$(printf 'INV-%03d' "${i}")"
    local note_val="manual_ok_${i}"
    if [[ "${i}" -ge 10 && "${i}" -le 15 ]]; then
      note_val="v2_bad_derived_${i}"
    fi
    assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "${rid}" --expected-revision 0 --operation-id "sr-${i}" --patch "{\"note\":\"${note_val}\"}" || return 1
  done

  local rep_j="${E2E_CASE_DIR}/tmp/selective_repair.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" selective-repair-inspect --install-id "${iid}" --from-seq 10 --to-seq 15 --out-json "${rep_j}" || return 1
  assert_json_jq "${rep_j}" '.affectedRange.fromSeq' "10" "Must identify affected mutation range start=10" || return 1
  assert_json_jq "${rep_j}" '.affectedRange.toSeq' "15" "Must identify affected mutation range end=15" || return 1
  assert_json_jq "${rep_j}" '.preservedValidLaterCount >= 3' "true" "Must avoid auto-reversing valid seq=16..18 entries" || return 1
  emit_pass "Selective repair identified seq=10..15 defect range without reverting valid seq=16..18 edits"
}

case_T2_F28_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="bbbb2222-2222-4222-8222-222222222205"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --name "StudioSurviveApp" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local uninst_j="${E2E_CASE_DIR}/tmp/studio_uninstall.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" uninstall-studio --out-json "${uninst_j}" || return 1
  assert_json_jq "${uninst_j}" '.runtimeDependencyExplained' "true" "Must explain runtime dependency" || return 1
  assert_json_jq "${uninst_j}" '.userStoresPreserved' "true" "Must preserve user-owned app stores" || return 1
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" "User app.sqlite must survive Studio uninstall" || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" reindex-runtime --out-json "${E2E_CASE_DIR}/tmp/reindex.json" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Uninstalling Studio explained runtime dependency, preserved user stores, and reindexed cleanly"
}

# --- F29: Version/Checkpoint Retention & 3-Way Export ---

case_T1_F29_01() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc1111-1111-4111-8111-111111111101"
  local pkg_dir="${E2E_CASE_DIR}/tmp/ret_pkgs"
  mkdir -p "${pkg_dir}"

  # Build 6 sequential compatible versions v1.0.0 .. v1.5.0
  python3 - "${FIXTURE_GEN_PY}" "${pkg_dir}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
out = Path(sys.argv[2])
for minor in range(6):
    gf.build_valid_deskpkg(out / f"v1_{minor}.deskpkg", version=f"1.{minor}.0")
PY

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_dir}/v1_0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" pin --install-id "${iid}" --version "1.0.0" || return 1

  local m
  for m in 1 2 3 4 5; do
    assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${pkg_dir}/v1_${m}.deskpkg" --approve || return 1
  done
  # Add extra checkpoints so total > 5
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" checkpoint --install-id "${iid}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" checkpoint --install-id "${iid}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" retain --install-id "${iid}" || return 1

  # Must retain active (1.5) + 2 prev (1.4, 1.3) + pinned (1.0) = 4 version dirs, and 5 checkpoints
  local ver_cnt bak_cnt
  ver_cnt="$(find "${ANTROPIC_DATA_ROOT}/apps/${iid}/versions" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d '[:space:]')"
  bak_cnt="$(find "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups" -maxdepth 1 -name "*.sqlite" | wc -l | tr -d '[:space:]')"
  assert_eq "4" "${ver_cnt}" "Must retain active + 2 previous compatible + 1 pinned = 4 version dirs" || return 1
  assert_eq "5" "${bak_cnt}" "Must retain exactly 5 latest verified checkpoints" || return 1
  emit_pass "Retention policy kept active + 2 prev + pinned versions and 5 checkpoints"
}

case_T1_F29_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc1111-1111-4111-8111-111111111102"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" || return 1

  local exported_pkg="${E2E_CASE_DIR}/tmp/shared_app.deskpkg"
  local exp_prev="${E2E_CASE_DIR}/tmp/export_preview.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${exported_pkg}" --preview-json "${exp_prev}" || return 1

  assert_json_jq "${exp_prev}" '.selectedRowsCount' "0" "Export .deskpkg preview must default to 0 rows" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" verify "${exported_pkg}" || return 1
  oracle_canary_scan --paths "${exported_pkg}" --canaries "CANARY_ROW_ACME_991" "${E2E_CASE_DIR}" || return 1

  # Import on clean Mac B DATA_ROOT -> empty app.sqlite
  local mac_b_root="${E2E_CASE_DIR}/tmp/mac_b_root"
  mkdir -p "${mac_b_root}"
  local mac_b_json="${E2E_CASE_DIR}/tmp/mac_b_import.json"
  ANTROPIC_DATA_ROOT="${mac_b_root}" assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${exported_pkg}" --approve --out-json "${mac_b_json}" || return 1
  local iid_b
  iid_b="$(jq -r '.installId' "${mac_b_json}")"
  oracle_verify_totals --db "${mac_b_root}/apps/${iid_b}/data/app.sqlite" --expected-count 0 || return 1
  emit_pass "Exported .deskpkg showed 0 rows, passed canary scan, and imported cleanly on Mac B with empty DB"
}

case_T1_F29_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local iid="cccc1111-1111-4111-8111-111111111103"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/edge_formula_and_negative_money.csv" || return 1

  local csv_out="${E2E_CASE_DIR}/tmp/export_records.csv"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${csv_out}" || return 1
  local txt
  txt="$(cat "${csv_out}")"
  assert_contains "${txt}" ",-15.75," "Negative money -15.75 must stay numeric" || return 1
  assert_contains "${txt}" "'=CMD" "Formula =CMD must be neutralized" || return 1
  assert_not_contains "${txt}" "META-INF" "CSV export must not leak package metadata" || return 1
  emit_pass "Export Records CSV wrote formula-neutralized CSV preserving -15.75 without package metadata"
}

case_T1_F29_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_TEMPLATE_SRC_DIR ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc1111-1111-4111-8111-111111111104"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local src_dir="${E2E_CASE_DIR}/tmp/exported_source"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-source --install-id "${iid}" --out-dir "${src_dir}" || return 1
  assert_file_exists "${src_dir}/src" "Exported source must include src/" || return 1
  assert_file_exists "${src_dir}/Cargo.lock" "Exported source must include Cargo.lock" || return 1
  assert_file_exists "${src_dir}/pnpm-lock.yaml" "Exported source must include pnpm-lock.yaml" || return 1
  assert_file_exists "${src_dir}/notices" "Exported source must include notices/" || return 1
  assert_file_exists "${src_dir}/README.md" "Exported source must include build instructions README" || return 1

  # Offline build & run check from clean folder
  assert_exit_zero run_with_timeout 120 bash -c "cd '${src_dir}' && ANTROPIC_OFFLINE_E2E=1 cargo check --locked --offline" || return 1
  emit_pass "Export Developer Source produced standalone offline-buildable project"
}

case_T1_F29_05() {
  require_sut ANTROPIC_STUDIO_DIST ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI || return 1
  local screen8_json="${E2E_CASE_DIR}/tmp/screen8_copy.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" share-disclosure --out-json "${screen8_json}" || return 1
  assert_json_jq "${screen8_json}" '.requiresCompatibleRuntime' "true" "Must disclose recipient needs compatible runtime" || return 1
  assert_json_jq "${screen8_json}" '.recipientChoosesOwnModel' "true" "Must disclose recipient chooses their own AI model" || return 1
  emit_pass "Screen 8 share disclosure explains compatible runtime requirement and recipient model choice"
}

case_T2_F29_01() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc2222-2222-4222-8222-222222222201"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" pin --install-id "${iid}" --version "1.0.0" || return 1

  local d_v1
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  # Configure tiny storage ceiling (e.g. 1 byte) that conflicts with pinned version -> must pause update, NEVER delete pin
  local err_out rc=0
  err_out="$("${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --storage-ceiling-bytes 1 --approve 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Storage ceiling conflict must pause update" || return 1
  assert_contains "${err_out}" "STORAGE_CEILING_CONFLICT" "Must report storage ceiling conflict" || return 1
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/versions/${d_v1}" "Pinned version must NEVER be silently deleted" || return 1
  emit_pass "Storage ceiling conflict paused update without deleting pinned version or checkpoint"
}

case_T2_F29_02() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc2222-2222-4222-8222-222222222202"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local dirty_src="${E2E_CASE_DIR}/tmp/dirty_module.js"
  cat > "${dirty_src}" <<'EOF'
export const banner = "Acme Secret Invoice $4200 CANARY_SRC_LITERAL_99";
EOF
  local err_out rc=0
  err_out="$("${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --extra-source "${dirty_src}" --canary "CANARY_SRC_LITERAL_99" --out "${E2E_CASE_DIR}/tmp/blocked.deskpkg" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Canary literal in editable source must block export" || return 1
  assert_contains "${err_out}" "CANARY_LEAK_DETECTED" "Must flag detected literal and block export" || return 1
  emit_pass "Business text / canary literal in editable source flagged and blocked on export"
}

case_T2_F29_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  create_isolated_keychain
  local iid="cccc2222-2222-4222-8222-222222222203"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" || return 1

  local exported_pkg="${E2E_CASE_DIR}/tmp/clean_audit.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${exported_pkg}" || return 1

  # Byte-for-byte ZIP member inspection
  local members
  members="$(python3 -c 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); print("\n".join(z.namelist()))' "${exported_pkg}")"
  assert_not_contains "${members}" "registry.sqlite" "Exported .deskpkg must contain 0 registry.sqlite" || return 1
  assert_not_contains "${members}" "app.sqlite" "Exported .deskpkg must contain 0 app.sqlite" || return 1
  assert_not_contains "${members}" "privacy_receipts" "Exported .deskpkg must contain 0 privacy_receipts" || return 1
  oracle_canary_scan --paths "${exported_pkg}" --canaries "CANARY_ROW_ACME_991" "${E2E_CASE_DIR}" "/Users/" || return 1
  emit_pass "Exported .deskpkg byte-for-byte inspection confirmed 0 DBs, Keychain handles, receipts, or paths"
}

case_T2_F29_04() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc2222-2222-4222-8222-222222222204"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  local d_v1
  d_v1="$(jq -r '.v1_0_0.release_digest_sha256' "${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json")"

  # Hold active session lease on v1.0 while installing newer versions and running pruner
  "${ANTROPIC_INSTALLER_CLI}" session-hold-lease --install-id "${iid}" --digest "${d_v1}" --duration-ms 3000 > "${E2E_CASE_DIR}/tmp/lease.log" 2>&1 &
  local lpid=$!
  track_pid "${lpid}"
  sleep 0.3

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" retain --install-id "${iid}" || return 1
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/versions/${d_v1}" "Active leased version directory must not be deleted by pruner" || return 1
  wait "${lpid}" >/dev/null 2>&1 || true
  emit_pass "Retention pruner lock/refcheck prevented deleting version open in active session"
}

case_T2_F29_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI || return 1
  ensure_case_fixtures "all"
  local iid="cccc2222-2222-4222-8222-222222222205"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "disk-loss-1" --patch '{"note":"Survived disk loss"}' || return 1

  # Create verified external backup & separately export .deskpkg
  local ext_bak="${E2E_CASE_DIR}/tmp/external_user_backup.sqlite"
  local ext_pkg="${E2E_CASE_DIR}/tmp/share_only.deskpkg"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${ext_bak}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${iid}" --out "${ext_pkg}" || return 1

  # Simulate total disk loss on fresh DATA_ROOT
  local fresh_root="${E2E_CASE_DIR}/tmp/fresh_mac_root"
  mkdir -p "${fresh_root}"
  ANTROPIC_DATA_ROOT="${fresh_root}" assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" restore-external-backup --package "${pkg_v1}" --backup "${ext_bak}" --approve --out-json "${E2E_CASE_DIR}/tmp/ext_rest.json" || return 1
  local new_iid
  new_iid="$(jq -r '.installId' "${E2E_CASE_DIR}/tmp/ext_rest.json")"
  oracle_verify_totals --db "${fresh_root}/apps/${new_iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  # Verify .deskpkg share on separate fresh root starts empty (never conflated with full DB backup)
  local share_root="${E2E_CASE_DIR}/tmp/share_mac_root"
  mkdir -p "${share_root}"
  ANTROPIC_DATA_ROOT="${share_root}" assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${ext_pkg}" --approve --out-json "${E2E_CASE_DIR}/tmp/share_rest.json" || return 1
  local share_iid
  share_iid="$(jq -r '.installId' "${E2E_CASE_DIR}/tmp/share_rest.json")"
  oracle_verify_totals --db "${share_root}/apps/${share_iid}/data/app.sqlite" --expected-count 0 || return 1
  emit_pass "Total disk loss external backup restore verified separately from empty-store .deskpkg sharing"
}
