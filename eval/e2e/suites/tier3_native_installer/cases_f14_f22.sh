#!/usr/bin/env bash
# Cases for F14 (Publisher Key Pinning, Forking & Rotation) and F22 (Privacy Receipts & Local-Only Policy)
# Compatible with Bash 3.2+.

# --- F14: Publisher Key Pinning, Forking & Rotation ---

case_T1_F14_01() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local meta="${E2E_CASE_FIXTURES}/deskpkg/valid_packages_meta.json"
  local expected_key_id expected_app_id
  expected_key_id="$(jq -r '.v1_0_0.publisher_key_id' "${meta}")"
  expected_app_id="$(jq -r '.v1_0_0.app_id' "${meta}")"

  local preview_json="${E2E_CASE_DIR}/tmp/import_preview.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" inspect-import --package "${pkg_v1}" --out-json "${preview_json}" || return 1
  assert_json_jq "${preview_json}" '.publisherKeyId' "${expected_key_id}" "Import preview must display publisher fingerprint" || return 1
  assert_json_jq "${preview_json}" '.capabilities | length > 0' "true" "Import preview must display requested capabilities" || return 1

  local inst_json="${E2E_CASE_DIR}/tmp/import_ok.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst_json}" || return 1
  local iid
  iid="$(jq -r '.installId' "${inst_json}")"
  assert_ne "" "${iid}" "Fresh installId must be created" || return 1

  local pin_count
  pin_count="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COUNT(*) FROM publisher_pins WHERE install_id='${iid}' AND app_id='${expected_app_id}' AND publisher_key_id='${expected_key_id}';")"
  assert_eq "1" "${pin_count}" "publisher_pins must record (install_id, appId, publisherKeyId)" || return 1
  emit_pass "First offline import approved and recorded publisher_pins cleanly"
}

case_T1_F14_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_v11="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg"

  local inst1="${E2E_CASE_DIR}/tmp/inst1.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst1}" || return 1
  local iid
  iid="$(jq -r '.installId' "${inst1}")"

  local inst2="${E2E_CASE_DIR}/tmp/inst2.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v11}" --approve --out-json "${inst2}" || return 1
  assert_json_jq "${inst2}" '.installId' "${iid}" "Same-publisher v1.1.0 must target existing install-id" || return 1
  assert_json_jq "${inst2}" '.isSamePublisherUpdate' "true" "Must be recognized as trusted same-publisher update" || return 1
  emit_pass "Import v1.1.0 with matching pinned publisherKeyId targeted existing install-id"
}

case_T1_F14_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_rot="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"
  local rot_stmt="${E2E_CASE_FIXTURES}/deskpkg/key_rotation_v1_to_v2.json"
  local rotated_key_id
  rotated_key_id="$(jq -r '.newKeyId' "${rot_stmt}")"

  local inst1="${E2E_CASE_DIR}/tmp/rot_inst1.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst1}" || return 1
  local iid
  iid="$(jq -r '.installId' "${inst1}")"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local rot_out="${E2E_CASE_DIR}/tmp/rot_inst2.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rot}" --rotation-proof "${rot_stmt}" --confirm-rotation --approve --out-json "${rot_out}" || return 1
  assert_json_jq "${rot_out}" '.installId' "${iid}" "Authorized key rotation must continue same install-id" || return 1

  local rot_digest status_json gstat rotated_grant_pub
  rot_digest="$(jq -r '.activeDigest // ""' "${rot_out}")"
  assert_ne "" "${rot_digest}" "Rotated install must emit activeDigest" || return 1
  status_json="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")" || { emit_fail "installer status failed after rotation"; return 1; }
  assert_json_jq "${status_json}" '.activeVersion' "1.1.0" "Rotated package version must be active" || return 1
  assert_json_jq "${status_json}" '.activeDigest' "${rot_digest}" "status.activeDigest must match rotated package" || return 1

  gstat="$("${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")" || { emit_fail "grant-status failed after rotation"; return 1; }
  rotated_grant_pub="$(printf '%s' "${gstat}" | jq -r --arg d "${rot_digest}" '[(.grants // [])[] | select(.digest == $d) | .publisherKeyId] | unique | .[0] // ""' 2>/dev/null)" || rotated_grant_pub=""
  assert_eq "${rotated_key_id}" "${rotated_grant_pub}" "Rotated install grants must bind to newKeyId" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 10 >/dev/null || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Authorized old-key-signed key rotation updated rotated grants and preserved app.sqlite"
}

case_T1_F14_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_fork="${E2E_CASE_FIXTURES}/deskpkg/bad/wrong_publisher_key.deskpkg"

  local inst1="${E2E_CASE_DIR}/tmp/orig.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst1}" || return 1
  local iid1
  iid1="$(jq -r '.installId' "${inst1}")"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid1}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local fork_out="${E2E_CASE_DIR}/tmp/forked.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_fork}" --fork --approve --out-json "${fork_out}" || return 1
  local iid2
  iid2="$(jq -r '.installId' "${fork_out}")"
  assert_ne "${iid1}" "${iid2}" "Fork must create distinct install-id" || return 1

  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid2}/data/app.sqlite" --expected-count 0 || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid1}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Unrotated different key fork created independent install-id with empty app.sqlite"
}

case_T1_F14_05() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"

  local rc=0
  "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --reject || rc=$?
  assert_ne "0" "${rc}" "Rejected first import must abort cleanly" || return 1

  if [[ -f "${ANTROPIC_DATA_ROOT}/registry.sqlite" ]]; then
    local pins installs
    pins="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COUNT(*) FROM publisher_pins;")"
    installs="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COUNT(*) FROM installs;")"
    assert_eq "0" "${pins}" "0 publisher_pins rows on rejected import" || return 1
    assert_eq "0" "${installs}" "0 installs rows on rejected import" || return 1
  fi
  local staging_left
  staging_left="$(find "${ANTROPIC_DATA_ROOT}/staging" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d '[:space:]' || echo 0)"
  assert_eq "0" "${staging_left}" "Staging directory must be cleaned up on rejection" || return 1
  emit_pass "Rejected first import left 0 rows in publisher_pins/installs and cleaned staging"
}

case_T2_F14_01() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_fork="${E2E_CASE_FIXTURES}/deskpkg/bad/wrong_publisher_key.deskpkg"

  local inst1="${E2E_CASE_DIR}/tmp/t2_orig.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst1}" || return 1
  local iid1
  iid1="$(jq -r '.installId' "${inst1}")"

  local err_out rc=0
  err_out="$("${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_fork}" --install-id "${iid1}" --approve 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Installer must forbid binding mismatched key to existing install-id without rotation proof" || return 1
  assert_contains "${err_out}" "PUBLISHER_KEY_MISMATCH" "Error must identify key mismatch (Fork or Cancel only)" || return 1
  emit_pass "Mismatched key without rotation proof refused binding to existing store"
}

case_T2_F14_02() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_rot="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"
  local rot_stmt="${E2E_CASE_FIXTURES}/deskpkg/key_rotation_v1_to_v2.json"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve || return 1

  local bad_seq="${E2E_CASE_DIR}/tmp/bad_seq_rot.json"
  python3 - "${rot_stmt}" "${bad_seq}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["statement"]["sequence"] = 0
json.dump(d, open(sys.argv[2], "w"))
PY
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rot}" --rotation-proof "${bad_seq}" --confirm-rotation --approve || return 1

  local bad_appid="${E2E_CASE_DIR}/tmp/bad_appid_rot.json"
  python3 - "${rot_stmt}" "${bad_appid}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["statement"]["appId"] = "99999999-9999-4999-8999-999999999999"
json.dump(d, open(sys.argv[2], "w"))
PY
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rot}" --rotation-proof "${bad_appid}" --confirm-rotation --approve || return 1
  emit_pass "Stale rotation sequence and mismatched appId rejected cleanly"
}

case_T2_F14_03() {
  require_sut ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_rot="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"
  local rot_stmt="${E2E_CASE_FIXTURES}/deskpkg/key_rotation_v1_to_v2.json"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve || return 1

  # Re-sign rotation statement using the NEW key instead of the OLD pinned key
  local forged_rot="${E2E_CASE_DIR}/tmp/forged_new_key_rot.json"
  python3 - "${FIXTURE_GEN_PY}" "${rot_stmt}" "${forged_rot}" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
d = json.load(open(sys.argv[2]))
kp_new = gf.derive_ed25519_keypair(gf.PUBLISHER_B_SEED)
canon = gf.canonicalize_jcs_bytes(d["statement"])
sig = gf.sign_ed25519(kp_new["seed_hex"], gf.KEY_ROTATION_SIGNING_DOMAIN + canon)
d["signature_ed25519_hex"] = sig.hex()
json.dump(d, open(sys.argv[3], "w"))
PY

  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rot}" --rotation-proof "${forged_rot}" --confirm-rotation --approve || return 1
  emit_pass "Rotation statement signed by new key instead of old pinned key rejected"
}

case_T2_F14_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_rekeyed="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0_rotated.deskpkg"

  local inst1="${E2E_CASE_DIR}/tmp/lost_key_orig.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --approve --out-json "${inst1}" || return 1
  local iid1
  iid1="$(jq -r '.installId' "${inst1}")"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid1}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Importing re-keyed package without rotation proof must fail direct update and force isolated fork
  assert_exit_nonzero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rekeyed}" --install-id "${iid1}" --approve || return 1
  local fork_out="${E2E_CASE_DIR}/tmp/lost_key_fork.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_rekeyed}" --fork --approve --out-json "${fork_out}" || return 1
  local iid2
  iid2="$(jq -r '.installId' "${fork_out}")"
  assert_ne "${iid1}" "${iid2}" "Lost key without prior rotation proof must create isolated fork" || return 1
  emit_pass "Lost publisher key forced isolated fork without touching existing store"
}

case_T2_F14_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"

  # Offline first import without explicit approval flag must require confirmation (no auto-trust)
  local err_out rc=0
  err_out="$(ANTROPIC_OFFLINE_E2E=1 "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --non-interactive 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Offline first import without user approval must not auto-trust unknown publisher" || return 1
  assert_contains "${err_out}" "APPROVAL_REQUIRED" "Must require explicit user approval of fingerprint and capabilities" || return 1
  emit_pass "Offline first import required explicit user approval of unknown fingerprint"
}

# --- F22: Privacy Receipts & Local-Only Policy Enforcement ---

case_T1_F22_01() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local ai_log="${E2E_CASE_DIR}/tmp/ai_f22_01.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  local receipt_json="${E2E_CASE_DIR}/tmp/builder_receipt.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-preview-builder \
    --csv "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" \
    --provider openai --model "gpt-4o-mini-mock" \
    --endpoint "http://127.0.0.1:${ai_port}" \
    --goal "Turn this CSV into an offline review app" \
    --out-json "${receipt_json}" || return 1

  assert_json_jq "${receipt_json}" '.destination' "http://127.0.0.1:${ai_port}" "Receipt must show destination" || return 1
  assert_json_jq "${receipt_json}" '.dataCategories | length > 0' "true" "Receipt must list data categories" || return 1
  assert_not_contains "$(cat "${receipt_json}")" "CANARY_ROW_ACME_991" "Default Cloud Builder payload preview must contain 0 real CSV row values" || return 1
  assert_not_contains "$(cat "${receipt_json}")" "${E2E_CASE_DIR}" "Payload preview must contain 0 absolute host paths" || return 1
  emit_pass "Cloud Builder Privacy Receipt displayed destination/categories/editable preview with 0 row leaks"
}

case_T1_F22_02() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST || return 1
  ensure_case_fixtures "all"
  local ai_log="${E2E_CASE_DIR}/tmp/ai_f22_02.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  local preview1="${E2E_CASE_DIR}/tmp/p1.json"
  local preview2="${E2E_CASE_DIR}/tmp/p2.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-preview-builder \
    --csv "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${ai_port}" \
    --goal "Review SensitiveProjectAlpha invoices" --out-json "${preview1}" || return 1

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-edit-preview \
    --preview "${preview1}" \
    --new-payload-text '{"goal":"Review sanitized invoices","columns":["category","amountMinor"]}' \
    --out-json "${preview2}" || return 1

  local d1 d2
  d1="$(jq -r '.payloadDigest' "${preview1}")"
  d2="$(jq -r '.payloadDigest' "${preview2}")"
  assert_ne "${d1}" "${d2}" "Editing payload preview must update payload_digest" || return 1

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${preview2}" --approve || return 1
  assert_contains "$(cat "${ai_log}")" "Review sanitized invoices" "Provider must receive edited sanitized text" || return 1
  assert_not_contains "$(cat "${ai_log}")" "SensitiveProjectAlpha" "Provider must not receive original pre-edit text" || return 1
  emit_pass "Editing Cloud Builder payload preview updated payload_digest and sent edited bytes only"
}

case_T1_F22_03() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="88888888-8888-4888-8888-888888888881"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local ai_log="${E2E_CASE_DIR}/tmp/ai_f22_03.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  local suggest_out="${E2E_CASE_DIR}/tmp/inapp_suggest.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" in-app-suggest \
    --install-id "${iid}" --row-ids "A1" --purpose "review-anomaly" \
    --provider openai --endpoint "http://127.0.0.1:${ai_port}" \
    --decision send-once --out-json "${suggest_out}" || return 1

  assert_json_jq "${suggest_out}" '.receiptId' "__ANY_NON_EMPTY__" "Receipt ID must be logged" || return 1
  local rec_cnt
  rec_cnt="$(sqlite3 "${ANTROPIC_DATA_ROOT}/registry.sqlite" "SELECT COUNT(*) FROM privacy_receipts WHERE payload_digest IS NOT NULL;")"
  assert_ne "0" "${rec_cnt}" "privacy_receipts must record digest & outcome" || return 1
  # DB row A1 must remain unmutated (revision=0) until user explicitly accepts suggestion
  local rev_a1
  rev_a1="$(sqlite3 "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" "SELECT revision FROM records WHERE id='A1';")"
  assert_eq "0" "${rev_a1}" "In-app ai.suggest must not mutate app.sqlite unconfirmed" || return 1
  emit_pass "In-App ai.suggest Send once logged receipt hash without unconfirmed DB mutation"
}

case_T1_F22_04() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="88888888-8888-4888-8888-888888888882"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local trap_log="${E2E_CASE_DIR}/tmp/trap_f22_04.jsonl"
  local trap_info trap_port
  trap_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  trap_port="${trap_info##*:}"

  local cancel_out="${E2E_CASE_DIR}/tmp/inapp_cancel.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" in-app-suggest \
    --install-id "${iid}" --row-ids "A1" --purpose "review-anomaly" \
    --provider openai --endpoint "http://127.0.0.1:${trap_port}" \
    --decision cancel --out-json "${cancel_out}" || return 1

  assert_json_jq "${cancel_out}" '.canceled' "true" "Decision cancel must report canceled=true" || return 1
  assert_json_jq "${cancel_out}" '.selectedRowId' "A1" "Must return user to exact same row A1" || return 1
  assert_zero_egress_log "${trap_log}" "Canceled In-App AI must make 0 network calls and no failover" || return 1
  emit_pass "In-App AI Cancel returned to exact same row with 0 network calls"
}

case_T1_F22_05() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"

  local ollama_log="${E2E_CASE_DIR}/tmp/ollama_f22_05.jsonl"
  local trap_log="${E2E_CASE_DIR}/tmp/trap_f22_05.jsonl"
  local ol_info ol_port tr_info tr_port
  ol_info="$(start_http_double "ai-provider" "${ollama_log}" --provider ollama --scenario ok-json)" || return 1
  ol_port="${ol_info##*:}"
  tr_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  tr_port="${tr_info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" policy-set-local-only --enabled true --verified-ollama "http://127.0.0.1:${ol_port}" --model "qwen2.5-coder:3b" --digest "sha256:e2e00000000000000000000000000000000000000000000000000000000003b0" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --goal "Add Parts filter" --telemetry-url "http://127.0.0.1:${tr_port}" --updater-url "http://127.0.0.1:${tr_port}" || return 1

  assert_zero_egress_log "${trap_log}" "Strict Local-Only Mode must emit 0 external/telemetry/update packets" || return 1
  emit_pass "Strict Local-Only Mode ran verified local route with 0 external/telemetry/update packets"
}

case_T2_F22_01() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local ai_log="${E2E_CASE_DIR}/tmp/ai_t2_f22_01.jsonl"
  local ai_info ai_port
  ai_info="$(start_http_double "ai-provider" "${ai_log}" --provider openai --scenario ok-json)" || return 1
  ai_port="${ai_info##*:}"

  local receipt="${E2E_CASE_DIR}/tmp/rcpt_t2.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" privacy-preview-builder \
    --csv "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" \
    --provider openai --model "gpt-4o-mini-mock" --endpoint "http://127.0.0.1:${ai_port}" \
    --goal "Original goal" --ttl-seconds 60 --out-json "${receipt}" || return 1

  # Mutate payload -> dispatch must reject
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${receipt}" --override-payload "Mutated payload" --approve || return 1
  # Mutate destination -> dispatch must reject
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${receipt}" --override-endpoint "http://127.0.0.1:${ai_port}/other" --approve || return 1
  # Mutate purpose -> dispatch must reject
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${receipt}" --override-purpose "exfiltrate" --approve || return 1
  # Expired receipt -> dispatch must reject
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" privacy-dispatch --receipt "${receipt}" --simulate-clock-advance-sec 120 --approve || return 1

  assert_zero_egress_log "${ai_log}" "Invalidated/expired receipts must reject dispatch pre-send" || return 1
  emit_pass "Mutating payload/destination/purpose or expiring receipt rejected pre-send"
}

case_T2_F22_02() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI || return 1
  local proxy_log="${E2E_CASE_DIR}/tmp/unverified_proxy.jsonl"
  local px_info px_port
  px_info="$(start_http_double "egress-trap" "${proxy_log}")" || return 1
  px_port="${px_info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" policy-set-local-only --enabled true || return 1
  local probe_out="${E2E_CASE_DIR}/tmp/unverified_probe.json"
  local rc=0
  "${ANTROPIC_ROUTER_CLI}" discover --provider openai-compat --endpoint "http://127.0.0.1:${px_port}" --out-json "${probe_out}" || rc=$?

  assert_ne "0" "${rc}" "Unverified loopback proxy must be blocked under Strict Local-Only Mode" || return 1
  if [[ -f "${probe_out}" ]]; then
    assert_json_jq "${probe_out}" '.verificationStatus' "unverified" "Endpoint must be labeled unverified" || return 1
  fi
  assert_zero_egress_log "${proxy_log}" "Strict Local-Only Mode must exclude unverified loopback proxy" || return 1
  emit_pass "Unverified loopback proxy labeled unverified and excluded under Strict Local-Only Mode"
}

case_T2_F22_03() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI || return 1
  local trap_log="${E2E_CASE_DIR}/tmp/trap_f22_03.jsonl"
  local tr_info tr_port
  tr_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  tr_port="${tr_info##*:}"

  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" policy-set-local-only --enabled true || return 1

  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" discover --provider openai --endpoint "http://127.0.0.1:${tr_port}" || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${tr_port}" --goal "test" || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" telemetry-flush --endpoint "http://127.0.0.1:${tr_port}" || return 1
  assert_exit_nonzero "${ANTROPIC_ROUTER_CLI}" updater-check --endpoint "http://127.0.0.1:${tr_port}" || return 1

  assert_zero_egress_log "${trap_log}" "Strict Local-Only Mode must block all network-capable paths with 0 packets" || return 1
  emit_pass "Strict Local-Only Mode blocked discover(), generate/retry, telemetry, and update poll"
}

case_T2_F22_04() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="88888888-8888-4888-8888-888888888884"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local cloud_log="${E2E_CASE_DIR}/tmp/cloud_503.jsonl"
  local fallback_trap="${E2E_CASE_DIR}/tmp/fallback_trap.jsonl"
  local c_info c_port f_info f_port
  c_info="$(start_http_double "ai-provider" "${cloud_log}" --provider openai --scenario http-503)" || return 1
  c_port="${c_info##*:}"
  f_info="$(start_http_double "egress-trap" "${fallback_trap}")" || return 1
  f_port="${f_info##*:}"

  local err_out rc=0
  err_out="$("${ANTROPIC_ROUTER_CLI}" in-app-suggest \
    --install-id "${iid}" --row-ids "A1" --purpose "review-anomaly" \
    --provider openai --endpoint "http://127.0.0.1:${c_port}" \
    --secondary-endpoint "http://127.0.0.1:${f_port}" \
    --decision send-once 2>&1)" || rc=$?

  assert_ne "0" "${rc}" "Cloud In-App AI 503 must return actionable error" || return 1
  assert_zero_egress_log "${fallback_trap}" "Must NEVER fail over silently across a privacy boundary" || return 1
  emit_pass "Cloud In-App AI 503 surfaced error without silent failover across privacy boundary"
}

case_T2_F22_05() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI || return 1
  local raw_log="${E2E_CASE_DIR}/tmp/raw_compiler_err.log"
  cat > "${raw_log}" <<'EOF'
Error compiling /Users/alice/secret_invoices.csv at line 42
Row marker: CANARY_ROW_SECRET_F22_05 ($999.00)
SyntaxError: Unexpected token '}'
EOF
  local scrubbed_out
  scrubbed_out="$("${ANTROPIC_ROUTER_CLI}" diagnostics-scrub --input "${raw_log}")" || { emit_fail "diagnostics scrub failed"; return 1; }
  assert_not_contains "${scrubbed_out}" "/Users/alice/" "Scrubber must strip absolute host paths" || return 1
  assert_not_contains "${scrubbed_out}" "CANARY_ROW_SECRET_F22_05" "Scrubber must strip row markers" || return 1
  assert_contains "${scrubbed_out}" "SyntaxError" "Scrubber must preserve sanitized compiler error" || return 1
  emit_pass "Cloud repair diagnostic scrubbed absolute host paths and row data"
}
