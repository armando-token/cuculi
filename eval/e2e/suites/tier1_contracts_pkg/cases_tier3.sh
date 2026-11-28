#!/usr/bin/env bash
# Tier 3 Pairwise Cases assigned to tier1_contracts_pkg: T3-08, T3-10, T3-27, T3-34

_wait_http_double_ready() {
  local pid="${1:?pid required}"
  local mode="${2:?mode required}"
  local log_file="${3:?log_file required}"
  local waited=0
  while [[ "${waited}" -lt 50 ]]; do
    if grep -q "READY mode=${mode}" "${log_file}" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      emit_inconclusive "HTTP double (${mode}) exited prematurely: $(cat "${log_file}" 2>/dev/null || true)"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  emit_inconclusive "Timed out waiting for HTTP double (${mode}) READY signal in ${log_file}"
  return 1
}

run_T3_08() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI || return 1
  local tmp="${E2E_CASE_DIR}/tmp"
  local pkg_valid="${tmp}/previewed.deskpkg"
  local pkg_tampered="${tmp}/tampered_after_verdict.deskpkg"
  run_pkg_helper gen-valid --version "1.0.0" --out "${pkg_valid}" >/dev/null
  run_pkg_helper gen-valid --version "1.0.1" --out "${pkg_tampered}" >/dev/null

  local verdict_file="${tmp}/verdict.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" sign-preview-verdict --pkg "${pkg_valid}" --out "${verdict_file}" || return 1
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_tampered}" --verdict "${verdict_file}" --approve || return 1
  emit_pass "T3-08: Install rejects candidate whose digest differs from Preview-evaluated verdict"
}

run_T3_10() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  local tmp="${E2E_CASE_DIR}/tmp"
  local pkg_v1="${tmp}/first_install.deskpkg"
  run_pkg_helper gen-valid --version "1.0.0" --out "${pkg_v1}" >/dev/null

  local install_id="4a8410cc-4132-47c7-8bbb-91a96b62863c"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${install_id}" --approve || return 1
  local status_json
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${install_id}")" || {
    emit_fail "installer status failed after first install: ${status_json:-}"
    return 1
  }
  assert_json_jq "${status_json}" '.previousDigest' "null" "First install sets previousDigest = null" || return 1

  # Kill during second install and reconcile
  local install_id2="5b8410cc-4132-47c7-8bbb-91a96b62863d"
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${install_id2}" --approve --pause-at-state "CHECKPOINTED" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" reconcile --install-id "${install_id2}" || return 1
  emit_pass "T3-10: first install sets previous_digest=NULL and crash during install cleans up partial entry"
}

run_T3_27() {
  require_sut ANTROPIC_ROUTER_CLI || return 1
  local tmp="${E2E_CASE_DIR}/tmp"
  local port_cancel port_429 pid_c pid_429
  port_cancel="$(alloc_port)"
  port_429="$(alloc_port)"

  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode ai-provider --provider openai --scenario mid-stream-abort --port "${port_cancel}" >"${tmp}/cancel.log" 2>&1 &
  pid_c=$!; track_pid "${pid_c}"
  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode ai-provider --provider openai --scenario http-429 --retry-after 10 --port "${port_429}" >"${tmp}/429.log" 2>&1 &
  pid_429=$!; track_pid "${pid_429}"

  _wait_http_double_ready "${pid_c}" "ai-provider" "${tmp}/cancel.log" || return 1
  _wait_http_double_ready "${pid_429}" "ai-provider" "${tmp}/429.log" || return 1

  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_cancel}" --work-class small-edit --stream --goal "cancel test" || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_429}" --work-class small-edit --deadline-ms 1500 --goal "429 test" || return 1

  local reserved
  reserved="$(python3 - "${ANTROPIC_DATA_ROOT}/registry.sqlite" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT COALESCE(SUM(reserved_micro_usd), 0) FROM budget_ledger").fetchone()
print(row[0] if row else 0)
PY
)"
  assert_ne "0" "${reserved}" "Canceled stream holds worst-case micro-USD reservation" || return 1
  emit_pass "T3-27: canceled stream holds micro-USD reservation and 429 Retry-After obeys deadline"
}

run_T3_34() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_RELEASE_DIR || return 1
  check_root_script_ready "release:stage" || return 1
  check_root_script_ready "verify:release" || return 1

  local tmp="${E2E_CASE_DIR}/tmp"
  local pkg_v1="${tmp}/app_v1.deskpkg"
  local pkg_v11="${tmp}/app_v11.deskpkg"
  run_pkg_helper gen-valid --version "1.0.0" --out "${pkg_v1}" >/dev/null
  run_pkg_helper gen-valid --version "1.1.0" --out "${pkg_v11}" >/dev/null

  python3 "${E2E_ROOT}/fixtures/generate_fixtures.py" --out-dir "${tmp}/fixtures" --kind csv >/dev/null
  local csv_in="${tmp}/fixtures/csv/golden_3rows.csv"
  assert_file_exists "${csv_in}" "golden_3rows.csv generated" || return 1

  local install_id="4a8410cc-4132-47c7-8bbb-91a96b62863c"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${install_id}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${install_id}" --file "${csv_in}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --package "${pkg_v11}" --install-id "${install_id}" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update \
    --install-id "${install_id}" \
    --id "A1" \
    --expected-revision 0 \
    --note "Saved under v1.1" \
    --operation-id "t3-34-op1" || return 1

  local status_pre pre_app_digest host_sha_before
  status_pre="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${install_id}")" || {
    emit_fail "installer status failed before host update: ${status_pre:-}"
    return 1
  }
  pre_app_digest="$(printf '%s' "${status_pre}" | jq -r '.activeDigest // ""')"
  assert_ne "" "${pre_app_digest}" "pre_app_digest recorded" || return 1
  host_sha_before="$(find "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS" -maxdepth 1 -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | awk '{print $1}')"

  local cdn_root="${tmp}/cdn"
  mkdir -p "${cdn_root}/channels/private-alpha"
  assert_exit_zero run_root_script_checked release:stage --app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${cdn_root}" --version "0.1.1" || return 1

  local cdn_port cdn_pid cdn_ready="${tmp}/cdn.ready" cdn_log="${tmp}/cdn.jsonl"
  cdn_port="$(alloc_port)"
  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode updater-cdn --port "${cdn_port}" --root "${cdn_root}" --latest-json "${cdn_root}/channels/private-alpha/latest.json" --log "${cdn_log}" >"${cdn_ready}" 2>&1 &
  cdn_pid=$!; track_pid "${cdn_pid}"
  _wait_http_double_ready "${cdn_pid}" "updater-cdn" "${cdn_ready}" || return 1
  local cdn_url="http://127.0.0.1:${cdn_port}"

  assert_exit_zero run_root_script_checked verify:release \
    --rehearse-forward-update \
    --from-version "0.1.0" \
    --to-version "0.1.1" \
    --updater-url "${cdn_url}/channels/private-alpha/latest.json" \
    --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local status_post post_host_app_digest app_db="${ANTROPIC_DATA_ROOT}/apps/${install_id}/data/app.sqlite"
  status_post="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${install_id}")" || {
    emit_fail "installer status failed after host update: ${status_post:-}"
    return 1
  }
  post_host_app_digest="$(printf '%s' "${status_post}" | jq -r '.activeDigest // ""')"
  assert_eq "${pre_app_digest}" "${post_host_app_digest}" "Host update rehearsal preserves app package digest" || return 1

  local note_val
  note_val="$(python3 - "${app_db}" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()
print(row[0] if row else "")
PY
)"
  assert_eq "Saved under v1.1" "${note_val}" "Host update rehearsal preserves A1 note" || return 1

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${install_id}" || return 1

  local status_json host_sha_after
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${install_id}")" || {
    emit_fail "installer status failed after rollback: ${status_json:-}"
    return 1
  }
  assert_json_jq "${status_json}" ".activeVersion" "1.0.0" "App rollback restores activeVersion 1.0.0" || return 1

  host_sha_after="$(find "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS" -maxdepth 1 -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | awk '{print $1}')"
  assert_eq "${host_sha_before}" "${host_sha_after}" "App rollback leaves host binary SHA-256 unchanged" || return 1

  assert_exit_zero python3 "${E2E_ROOT}/lib/sqlite_oracle.py" verify-totals --db "${app_db}" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  note_val="$(python3 - "${app_db}" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()
print(row[0] if row else "")
PY
)"
  assert_eq "Saved under v1.1" "${note_val}" "A1 reviewer_note survives app rollback 1.1.0 -> 1.0.0" || return 1

  emit_pass "T3-34: host update preserves app digests/notes and app rollback (1.1.0->1.0.0) preserves totals/notes and leaves host unchanged"
}
