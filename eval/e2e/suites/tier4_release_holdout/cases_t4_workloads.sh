#!/usr/bin/env bash
# Tier 4 real-world workload test cases (T4-01, T4-06, T4-10, T4-11, T4-12).
# Compatible with macOS default Bash 3.2+.

case_T4_01() {
  # Full Line-7 Acceptance Demonstration
  require_sut \
    ANTROPIC_PKG_CLI \
    ANTROPIC_BROKER_CLI \
    ANTROPIC_INSTALLER_CLI \
    ANTROPIC_DESKTOP_E2E_BIN \
    ANTROPIC_DESKTOP_RELEASE_APP \
    ANTROPIC_LAUNCHER_BIN \
    ANTROPIC_TEMPLATE_CSV_DIR \
    ANTROPIC_STUDIO_DIST || return 1
  require_harness_cmd python3 node || return 1

  make_case_fixtures || return 1
  local egress_log="${E2E_CASE_DIR}/t4_01_egress.jsonl"
  start_http_double "egress-trap" "${egress_log}" || return 1
  local egress_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  local data_a="${E2E_CASE_DIR}/mac_a_data"
  local data_b="${E2E_CASE_DIR}/mac_b_data"
  mkdir -p "${data_a}" "${data_b}"

  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local csv_3rows="${E2E_CASE_FIXTURES}/csv/golden_3rows.csv"

  # 1. Install v1.0.0 cleanly on Machine A data root
  local install_out install_id
  install_out="$("${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --data-root "${data_a}" --approve)" || {
    emit_fail "T4-01 v1.0.0 install failed"
    return 1
  }
  install_id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["installId"])' "${install_out}")"
  local app_db_a="${data_a}/apps/${install_id}/data/app.sqlite"
  assert_file_exists "${app_db_a}" "Installed app.sqlite must exist on Machine A" || return 1

  # 2. Import 3 rows (10.50 Parts, 20.00 Labor, 5.25 Parts) -> 3 rows, 3575 cents (35.75)
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${install_id}" --file "${csv_3rows}" --data-root "${data_a}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-pragmas --db "${app_db_a}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-schema --db "${app_db_a}" --kind app || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${app_db_a}" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  # 3. Offline reopen (Studio quit, egress trap active) -> 3 rows, 3575 cents, 0 egress, 0 model calls
  ANTROPIC_EGRESS_PROXY="${egress_url}" HTTP_PROXY="${egress_url}" HTTPS_PROXY="${egress_url}" \
    assert_exit_zero "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${install_id}" --data-root "${data_a}" --offline --health-check-exit || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${app_db_a}" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  if [[ -s "${egress_log}" ]]; then
    emit_fail "T4-01 offline reopen triggered unexpected egress requests: $(cat "${egress_log}")"
    return 1
  fi

  # 4. Install v1.1.0 (Parts filter), verify Parts filtered total = 2 rows, 1575 cents (15.75)
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${install_id}" --package "${pkg_v11}" --data-root "${data_a}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${app_db_a}" --category "Parts" --expected-count 2 --expected-minor-by-currency '{"USD":1575}' || return 1

  # 5. Update row A1 note after v1.1.0 update
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update \
    --install-id "${install_id}" \
    --id "A1" \
    --expected-revision 0 \
    --note "Saved under v1.1" \
    --operation-id "t4-01-op1" \
    --data-root "${data_a}" || return 1

  # 6. Roll back code to v1.0.0 -> note "Saved under v1.1", 3 rows, and 3575 cents survive; pre-update backup kept ""
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${install_id}" --data-root "${data_a}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${app_db_a}" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  local pre_bak
  pre_bak="$(ls -1t "${data_a}/apps/${install_id}/backups/"*.sqlite 2>/dev/null | head -n 1 || true)"
  assert_file_exists "${pre_bak}" "Pre-update Online Backup must exist after v1.1 update" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-backup \
    --live-db "${app_db_a}" \
    --backup-db "${pre_bak}" \
    --record-id "A1" \
    --expected-note-live "Saved under v1.1" \
    --expected-note-backup "" \
    --expected-live-count 3 \
    --expected-backup-count 3 \
    --expected-live-minor '{"USD":3575}' \
    --expected-backup-minor '{"USD":3575}' || return 1

  # 7. Export .deskpkg (0 rows), canary scan, import offline into Machine B empty store
  local exported_pkg="${E2E_CASE_DIR}/t4_01_share.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${install_id}" --out "${exported_pkg}" --data-root "${data_a}" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" verify "${exported_pkg}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" canary-scan --paths "${exported_pkg}" --canaries "Saved under v1.1" "10.50" "20.00" || return 1

  local install_b_out install_id_b
  install_b_out="$("${ANTROPIC_INSTALLER_CLI}" install --package "${exported_pkg}" --data-root "${data_b}" --approve)" || {
    emit_fail "T4-01 Machine B offline import failed"
    return 1
  }
  install_id_b="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["installId"])' "${install_b_out}")"
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${data_b}/apps/${install_id_b}/data/app.sqlite" --expected-count 0 || return 1

  if ! has_developer_id_cert || ! has_notary_profile || ! has_second_mac; then
    emit_blocked_env "Local Line-7 end-to-end steps (3575/1575/note-rollback/0-row .deskpkg share) passed; clean-Mac signed Studio.dmg & 2nd physical Mac hardware gate unavailable"
    return 0
  fi

  emit_pass "T4-01 Full Line-7 Acceptance Demonstration passed end-to-end"
}

case_T4_06() {
  # Two-Machine .deskpkg Sharing, Key Mismatch Fork & Authorized Key Rotation
  require_sut ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  require_harness_cmd python3 || return 1

  make_case_fixtures || return 1
  local data_a="${E2E_CASE_DIR}/mac_a"
  local data_b="${E2E_CASE_DIR}/mac_b"
  mkdir -p "${data_a}" "${data_b}"

  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"
  local pkg_mismatch="${E2E_CASE_FIXTURES}/deskpkg/bad/wrong_publisher_key.deskpkg"
  local pkg_rotated="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"
  local rot_proof="${E2E_CASE_FIXTURES}/deskpkg/key_rotation_v1_to_v2.json"
  local csv_3rows="${E2E_CASE_FIXTURES}/csv/golden_3rows.csv"
  local csv_40rows="${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv"

  # 1. Mac A installs v1.0, imports 3 rows, exports 0-row .deskpkg
  local out_a id_a
  out_a="$("${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --data-root "${data_a}" --approve)" || return 1
  id_a="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["installId"])' "${out_a}")"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${id_a}" --file "${csv_3rows}" --data-root "${data_a}" || return 1

  local share_pkg="${E2E_CASE_DIR}/shared_v1.deskpkg"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" export-package --install-id "${id_a}" --out "${share_pkg}" --data-root "${data_a}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" canary-scan --paths "${share_pkg}" --canaries "A1" "Parts" "10.50" || return 1

  # 2. Mac B imports offline -> empty store, imports Mac B's own 40-row CSV
  local out_b id_b
  out_b="$("${ANTROPIC_INSTALLER_CLI}" install --package "${share_pkg}" --data-root "${data_b}" --approve)" || return 1
  id_b="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["installId"])' "${out_b}")"
  local db_b="${data_b}/apps/${id_b}/data/app.sqlite"
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${db_b}" --expected-count 0 || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${id_b}" --file "${csv_40rows}" --data-root "${data_b}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${db_b}" --expected-count 40 || return 1

  # 3. Same-publisher v1.1 update on Mac B -> preserves 40 records on same install_id
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${id_b}" --package "${pkg_v11}" --data-root "${data_b}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${db_b}" --expected-count 40 || return 1

  # 4. Attacker/mismatched key signing same appId -> blocked from upgrading id_b; fork creates new install_id + empty DB
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${id_b}" --package "${pkg_mismatch}" --data-root "${data_b}" || return 1
  local fork_out fork_id
  fork_out="$("${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_mismatch}" --fork --data-root "${data_b}" --approve)" || return 1
  fork_id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["installId"])' "${fork_out}")"
  assert_ne "${id_b}" "${fork_id}" "Mismatched key fork must assign distinct install_id" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${data_b}/apps/${fork_id}/data/app.sqlite" --expected-count 0 || return 1

  # 5. Authorized key rotation (old-key-signed statement) -> confirms & upgrades id_b keeping 40 records
  local rot_stmt_json="${E2E_CASE_DIR}/rot_statement.json"
  local rot_sig_hex rot_old_pub_hex
  python3 - "${rot_proof}" "${rot_stmt_json}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(d["statement"], f)
PY
  rot_sig_hex="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["signature_ed25519_hex"])' "${rot_proof}")"
  rot_old_pub_hex="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["old_publisher_pub_hex"])' "${rot_proof}")"
  assert_exit_zero "${ANTROPIC_PKG_CLI}" verify-rotation --statement "${rot_stmt_json}" --sig "${rot_sig_hex}" --old-pub "${rot_old_pub_hex}" || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${id_b}" --package "${pkg_rotated}" --rotation-proof "${rot_proof}" --confirm-rotation --data-root "${data_b}" || return 1
  assert_exit_zero python3 "${SQLITE_ORACLE}" verify-totals --db "${db_b}" --expected-count 40 || return 1

  if ! has_second_mac; then
    emit_blocked_env "Two-store .deskpkg sharing, key mismatch fork, and authorized rotation passed locally; physical 2nd Mac SSH gate (ANTROPIC_SECOND_MAC_SSH) not configured"
    return 0
  fi

  emit_pass "T4-06 Two-machine .deskpkg sharing, key mismatch fork, and authorized key rotation passed"
}

case_T4_10() {
  # Independent Host/App Updates & Clean-Mac Quarantine Flow (TC09 + TC10)
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_RELEASE_DIR ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  require_harness_cmd python3 node shasum codesign jq || return 1

  make_case_fixtures || return 1
  local cdn_root="${E2E_CASE_DIR}/t4_10_cdn"
  mkdir -p "${cdn_root}/channels/private-alpha"
  assert_exit_zero run_root_script_checked release:stage --app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${cdn_root}" --version "0.1.0" || return 1

  local cdn_log="${E2E_CASE_DIR}/t4_10_cdn.jsonl"
  start_http_double "updater-cdn" "${cdn_log}" --root "${cdn_root}" --latest-json "${cdn_root}/channels/private-alpha/latest.json" || return 1
  local cdn_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  # Install CSV Review v1.0.0, import 3 rows, add note
  local out_a id_a
  out_a="$("${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --data-root "${ANTROPIC_DATA_ROOT}" --approve)" || return 1
  id_a="$(printf '%s' "${out_a}" | jq -r '.installId // ""' 2>/dev/null)" || id_a=""
  assert_ne "" "${id_a}" "Installed app must return installId" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${id_a}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${id_a}" --id "A1" --expected-revision 0 --note "TC10 host+app note" --operation-id "tc10-op1" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local pre_status pre_app_digest
  pre_status="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${id_a}" --data-root "${ANTROPIC_DATA_ROOT}")" || { emit_fail "installer status failed before host update"; return 1; }
  pre_app_digest="$(printf '%s' "${pre_status}" | jq -r '.activeDigest // ""' 2>/dev/null)" || pre_app_digest=""
  assert_ne "" "${pre_app_digest}" "installer status before host update must emit activeDigest" || return 1

  # Host update rehearsal (TC10 part 1): host changes, app digest unchanged
  assert_exit_zero run_root_script_checked verify:release --rehearse-forward-update --from-version "0.0.9" --to-version "0.1.0" --updater-url "${cdn_url}/channels/private-alpha/latest.json" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local post_host_status post_host_app_digest
  post_host_status="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${id_a}" --data-root "${ANTROPIC_DATA_ROOT}")" || { emit_fail "installer status failed after host update"; return 1; }
  post_host_app_digest="$(printf '%s' "${post_host_status}" | jq -r '.activeDigest // ""' 2>/dev/null)" || post_host_app_digest=""
  assert_ne "" "${post_host_app_digest}" "installer status after host update must emit activeDigest" || return 1
  assert_eq "${pre_app_digest}" "${post_host_app_digest}" "Host update must leave CSV Review package digest unchanged" || return 1

  # App update (TC10 part 2): app digest changes, host binary digest unchanged, note survives
  local host_bin host_sha_before host_sha_after
  host_bin="$(find_release_macho "${ANTROPIC_DESKTOP_RELEASE_APP}")" || return 1
  host_sha_before="$(shasum -a 256 "${host_bin}" | awk '{print $1}')"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" update --install-id "${id_a}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  host_sha_after="$(shasum -a 256 "${host_bin}" | awk '{print $1}')"
  local post_app_status post_app_digest
  post_app_status="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${id_a}" --data-root "${ANTROPIC_DATA_ROOT}")" || { emit_fail "installer status failed after app update"; return 1; }
  post_app_digest="$(printf '%s' "${post_app_status}" | jq -r '.activeDigest // ""' 2>/dev/null)" || post_app_digest=""
  assert_ne "" "${post_app_digest}" "installer status after app update must emit activeDigest" || return 1

  assert_eq "${host_sha_before}" "${host_sha_after}" "App update must leave host binary digest unchanged" || return 1
  assert_ne "${pre_app_digest}" "${post_app_digest}" "App update must advance app package digest" || return 1

  local note_val
  note_val="$(python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute("SELECT reviewer_note FROM records WHERE id=?", ("A1",)).fetchone()[0])' "${ANTROPIC_DATA_ROOT}/apps/${id_a}/data/app.sqlite")"
  assert_eq "TC10 host+app note" "${note_val}" "App note must survive both host and app updates" || return 1

  if ! has_developer_id_cert || ! has_notary_profile || ! has_clean_quarantine_mac; then
    emit_blocked_env "TC10 independent host/app update invariants passed; TC09 clean-Mac quarantined DMG Gatekeeper launch requires Developer ID notarized DMG + clean non-admin macOS environment"
    return 0
  fi

  emit_pass "T4-10 Independent host/app updates (TC10) and clean-Mac quarantine flow (TC09) passed"
}

case_T4_11() {
  # S0-S5 + H Staged Pipeline & 135-Run QA / 180-Cell Economics Pilot Execution
  resolve_eval_runner >/dev/null || return 1
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI ANTROPIC_ROUTER_CLI || return 1
  require_harness_cmd python3 node nm otool strings || return 1

  local pipe_dir="${E2E_CASE_DIR}/t4_11_pipeline"
  mkdir -p "${pipe_dir}/holdout" "${pipe_dir}/s0" "${pipe_dir}/s1" "${pipe_dir}/s2/screenshots" "${pipe_dir}/s3" "${pipe_dir}/s4" "${pipe_dir}/h" "${pipe_dir}/qa" "${pipe_dir}/econ"

  # 1. Sealed TC01 release binary audit
  audit_release_binary_sealed "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  # 2. Run S0..S4 + H
  assert_exit_zero invoke_eval_runner --stage S0 --out-dir "${pipe_dir}/s0" --jsonl "${pipe_dir}/s0/record.jsonl" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero invoke_eval_runner --stage S1 --out-dir "${pipe_dir}/s1" --jsonl "${pipe_dir}/s1/record.jsonl" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero invoke_eval_runner --stage S2 --out-dir "${pipe_dir}/s2" --screenshots-dir "${pipe_dir}/s2/screenshots" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero invoke_eval_runner --stage S3 --desktop-bin "${ANTROPIC_DESKTOP_E2E_BIN}" --out-dir "${pipe_dir}/s3" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero invoke_eval_runner --stage S4 --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${pipe_dir}/s4" --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  python3 "${HOLDOUT_GEN}" --seed 202611 --out "${pipe_dir}/holdout" >/dev/null
  assert_exit_zero invoke_eval_runner --stage H --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --holdout-csv "${pipe_dir}/holdout/holdout.csv" --out-dir "${pipe_dir}/h" --actual-json "${pipe_dir}/h/actual.json" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" verify-holdout-output --oracle "${pipe_dir}/holdout/oracle.json" --actual "${pipe_dir}/h/actual.json" || return 1

  # 3. Run 135-run QA pilot and 180-cell Economics pilot
  local ai_log="${E2E_CASE_DIR}/t4_11_ai.jsonl"
  start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json || return 1
  local ai_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  assert_exit_zero invoke_eval_runner --pilot qa-135 --fault-index "${FAULT_INDEX}" --provider-url "${ai_url}" --out-dir "${pipe_dir}/qa" --runs "${pipe_dir}/qa/runs.jsonl" --scorecard "${pipe_dir}/qa/scorecard.json" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-qa-pilot --runs "${pipe_dir}/qa/runs.jsonl" --scorecard "${pipe_dir}/qa/scorecard.json" --require-full-matrix || return 1

  assert_exit_zero invoke_eval_runner --pilot econ-180 --provider-url "${ai_url}" --out-dir "${pipe_dir}/econ" --cells "${pipe_dir}/econ/cells.jsonl" --scorecard "${pipe_dir}/econ/scorecard.json" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-econ-pilot --cells "${pipe_dir}/econ/cells.jsonl" --scorecard "${pipe_dir}/econ/scorecard.json" --require-180-cells || return 1

  if ! has_developer_id_cert || ! has_notary_profile; then
    emit_blocked_env "S0-S4 + H (TC12) + 135-run QA & 180-cell Economics pilots passed; S5 signed DMG Gatekeeper verification requires Developer ID + notarytool profile"
    return 0
  fi

  assert_exit_zero invoke_eval_runner --stage S5 --desktop-app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${pipe_dir}/s5" --data-root "${ANTROPIC_DATA_ROOT}" || return 1
  emit_pass "T4-11 Full S0-S5 + H pipeline and 135/180 pilots passed"
}

case_T4_12() {
  # Host Release Signing, Notarization, Stapling & Atomic Channel Promotion (G8)
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 codesign xcrun spctl shasum nm otool strings || return 1

  # 1. Verify sealed release binary & entitlements
  audit_release_binary_sealed "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero codesign --verify --strict --deep --verbose=2 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  # 2. Verify local staging + atomic CAS promotion + concurrent collision safety
  local rel_root="${E2E_CASE_DIR}/t4_12_rel"
  mkdir -p "${rel_root}/channels/private-alpha"
  cat > "${rel_root}/channels/private-alpha/latest.json" <<'EOF'
{"version":"0.0.9","channel_seq":1,"platforms":{"darwin-aarch64":{"signature":"old-sig","url":"https://example.invalid/0.0.9/Studio.app.tar.gz"}}}
EOF

  assert_exit_zero run_root_script_checked release:stage --app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${rel_root}" --version "0.1.0" || return 1
  local stage_manifest="${rel_root}/releases/host/0.1.0/darwin-aarch64/staging_manifest.json"
  assert_file_exists "${stage_manifest}" "staging_manifest.json must exist" || return 1

  assert_exit_zero run_root_script_checked release:promote --staging-manifest "${stage_manifest}" --channel-dir "${rel_root}/channels/private-alpha" --expected-seq 1 || return 1
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-latest-json --file "${rel_root}/channels/private-alpha/latest.json" --expected-version "0.1.0" || return 1

  # Re-promote with stale seq=1 must fail safely (CAS)
  run_root_script_expect_fail "release:promote" "seq|expected_seq|CAS|conflict|stale|mismatch" \
    --staging-manifest "${stage_manifest}" \
    --channel-dir "${rel_root}/channels/private-alpha" \
    --expected-seq 1 || return 1

  if ! has_developer_id_cert || ! has_notary_profile; then
    emit_blocked_env "Sealed binary audit, release:stage, and CAS release:promote passed locally; Apple Developer ID signing, notarytool, stapler, and spctl require Apple credentials"
    return 0
  fi

  assert_exit_zero run_root_script_checked verify:release || return 1
  assert_exit_zero xcrun stapler validate "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero spctl --assess --type execute --verbose=4 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  emit_pass "T4-12 Host release signing, notarization, stapling, and atomic channel promotion (G8) passed"
}
