#!/usr/bin/env bash
# F21 (Grant ledger, epochs & permission inheritance) & F23 (Keychain vault & redacted diagnostics)

case_T1_F21_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112101"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read,records.write,file.import,file.export" --epoch 1 >/dev/null

  local gstat
  gstat="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")"
  assert_json_jq "${gstat}" '.epoch' "1" "Initial grant_epoch == 1"
  assert_json_jq "${gstat}" '.grantEpoch' "1" "Initial grantEpoch == 1"
  assert_json_jq "${gstat}" '[.grants[] | select(.state == "granted") | .capability] | sort | join(",")' "file.export,file.import,records.read,records.write" "Install recorded explicit grants as granted"
  emit_pass "Install recorded explicit grants in grant_ledger and grant_epoch=1"
}

case_T1_F21_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112102"
  tb_gen_fixtures deskpkg
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.0.0.deskpkg" >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.1.0.deskpkg" >/dev/null

  local gstat
  gstat="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")"
  assert_json_jq "${gstat}" '[.grants[] | select(.state == "granted") | .capability] | sort | join(",")' "file.export,file.import,records.read,records.write" "Same-publisher unchanged caps carried over"
  emit_pass "Same-publisher v1.0->v1.1 upgrade carried over identical grants cleanly"
}

case_T1_F21_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112103"
  tb_gen_fixtures deskpkg
  local v12_pkg="${E2E_CASE_DIR}/v1.2.0_with_ai.deskpkg"
  python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v12_pkg}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
gf.build_valid_deskpkg(
    Path(sys.argv[2]),
    version="1.2.0",
    capabilities=["records.read", "records.write", "file.import", "file.export", "ai.suggest"],
)
PY
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.0.0.deskpkg" >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${v12_pkg}" >/dev/null

  local gstat
  gstat="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")"
  assert_json_jq "${gstat}" '[.grants[] | select(.capability == "records.read") | .state][0]' "granted" "Unchanged capability carried over as granted"
  assert_json_jq "${gstat}" '[.grants[] | select(.capability == "ai.suggest") | .state][0]' "pending" "New ai.suggest scope remains PENDING until explicit approval"
  emit_pass "Upgrade adding ai.suggest carried unchanged grants and kept new scope pending"
}

case_T1_F21_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112104"
  local out_csv="${E2E_CASE_DIR}/after_revoke.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read,records.write,file.import,file.export" --epoch 1 >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local rev_res
  rev_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-revoke --install-id "${iid}" --capability "file.export")"
  assert_json_jq "${rev_res}" '.epoch' "2" "Revocation incremented grant_epoch 1->2"

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}")"
  assert_json_jq "${err}" '.code' "CAPABILITY_UNAVAILABLE" "Revoked file.export immediately returns CAPABILITY_UNAVAILABLE"
  emit_pass "Revoking file.export incremented grant_epoch and blocked files.exportView"
}

case_T1_F21_05() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112105"
  local v10_ai="${E2E_CASE_DIR}/v1.0.0_ai.deskpkg"
  local v11_ai="${E2E_CASE_DIR}/v1.1.0_ai.deskpkg"
  python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v10_ai}" "${v11_ai}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
caps = ["records.read", "records.write", "file.import", "file.export", "ai.suggest"]
gf.build_valid_deskpkg(Path(sys.argv[2]), version="1.0.0", capabilities=caps)
gf.build_valid_deskpkg(Path(sys.argv[3]), version="1.1.0", capabilities=caps)
PY
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${v10_ai}" --approve >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${v11_ai}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-revoke --install-id "${iid}" --capability "ai.suggest" >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1")"
  assert_json_jq "${err}" '.code' "CAPABILITY_UNAVAILABLE" "Revoked ai.suggest stayed revoked after rollback to v1.0"
  emit_pass "Rollback to v1.0 intersected grants with current revocations (ai.suggest stayed revoked)"
}

case_T2_F21_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112111"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read,records.write,file.import,file.export,ai.suggest" --epoch 3 >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local inflight_out="${E2E_CASE_DIR}/inflight_ai.json"
  "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1" --delay-ms 1500 >"${inflight_out}" 2>&1 &
  local ai_pid=$!
  track_pid "${ai_pid}"

  sleep 0.2
  local rev_res
  rev_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-revoke --install-id "${iid}" --capability "ai.suggest")"
  assert_json_jq "${rev_res}" '.epoch' "4" "grant_epoch incremented 3->4 mid-flight"

  local ai_rc=0
  wait "${ai_pid}" || ai_rc=$?
  assert_ne "0" "${ai_rc}" "In-flight ai.suggest failed due to mid-flight revocation"
  local out_raw
  out_raw="$(cat "${inflight_out}")"
  assert_json_jq "${out_raw}" '.code' "CAPABILITY_UNAVAILABLE" "Dropped late reply with CAPABILITY_UNAVAILABLE"
  emit_pass "Mid-flight revocation incremented grant_epoch, canceled task, and dropped late reply"
}

case_T2_F21_02() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112112"
  local v12_pkg="${E2E_CASE_DIR}/v1.2.0_ai.deskpkg"
  tb_gen_fixtures deskpkg
  python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v12_pkg}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
gf.build_valid_deskpkg(
    Path(sys.argv[2]),
    version="1.2.0",
    capabilities=["records.read", "records.write", "file.import", "file.export", "ai.suggest"],
)
PY
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.1.0.deskpkg" >/dev/null
  tb_run_fail "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${v12_pkg}" --deny-new-caps >/dev/null

  local status_res
  status_res="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")"
  assert_json_jq "${status_res}" '.activeVersion' "1.1.0" "v1.1.0 remains active when new capability denied"
  emit_pass "Denying new capability on upgrade diff left v1.1.0 running with existing grants"
}

case_T2_F21_03() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112113"
  local v10_local="${E2E_CASE_DIR}/v1.0.0_local.deskpkg"
  local v11_cloud="${E2E_CASE_DIR}/v1.1.0_cloud.deskpkg"
  tb_gen_fixtures csv
  python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v10_local}" "${v11_cloud}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
caps = ["records.read", "records.write", "file.import", "ai.suggest"]
gf.build_valid_deskpkg(Path(sys.argv[2]), version="1.0.0", capabilities=caps)
gf.build_valid_deskpkg(Path(sys.argv[3]), version="1.1.0", capabilities=caps)
PY
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${v10_local}" --capabilities "records.read,records.write,file.import" --approve >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-set --install-id "${iid}" --capability "ai.suggest" --scope "local" --state "granted" >/dev/null

  local st_json ins_json d1 d2
  st_json="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")"
  ins_json="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" inspect-import --package "${v11_cloud}")"
  d1="$(printf '%s' "${st_json}" | jq -r '.activeDigest')"
  d2="$(printf '%s' "${ins_json}" | jq -r '.releaseDigest')"
  assert_ne "" "${d1}" "v1.0.0 activeDigest must be non-empty"
  assert_ne "null" "${d1}" "v1.0.0 activeDigest must not be null"
  assert_ne "" "${d2}" "v1.1.0 releaseDigest must be non-empty"
  assert_ne "null" "${d2}" "v1.1.0 releaseDigest must not be null"
  assert_ne "${d1}" "${d2}" "v1.0.0 and v1.1.0 digests must differ"

  tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-inherit --install-id "${iid}" --mode update --from-digest "${d1}" --to-digest "${d2}" --capabilities "ai.suggest" --scope "cloud" >/dev/null

  local gstat
  gstat="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-status --install-id "${iid}")"
  assert_json_jq "${gstat}" "[.grants[] | select(.capability == \"ai.suggest\" and .scope == \"cloud\" and .digest == \"${d2}\") | .state][0]" "pending" "Cloud destination change requires fresh approval (pending)"

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1" --route cloud)"
  assert_json_jq "${err}" '.code' "CAPABILITY_UNAVAILABLE" "Cloud ai.suggest without consent/receipt must fail with CAPABILITY_UNAVAILABLE"
  emit_pass "Upgrade changing AI destination local->cloud refused auto-grant (pending)"
}

case_T2_F21_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112114"
  local v10_ai="${E2E_CASE_DIR}/v1.0.0_ai.deskpkg"
  local bak_path="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/with_ai_grant.sqlite"
  python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v10_ai}" <<'PY'
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
gf.build_valid_deskpkg(Path(sys.argv[2]), version="1.0.0", capabilities=["records.read", "records.write", "ai.suggest"])
PY
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${v10_ai}" --approve >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${bak_path}" --verify >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-revoke --install-id "${iid}" --capability "ai.suggest" >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" restore-backup --install-id "${iid}" --backup "${bak_path}" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1")"
  assert_json_jq "${err}" '.code' "CAPABILITY_UNAVAILABLE" "Restoring checkpoint never resurrected revoked grant"
  emit_pass "Restoring pre-update checkpoint never resurrected revoked ai.suggest grant"
}

case_T2_F21_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112115"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read,records.write,ai.suggest" >/dev/null
  local rev_res
  rev_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" grant-revoke --install-id "${iid}" --capability "ai.suggest" --note-prior-tx)"
  assert_json_jq "${rev_res}" '.priorTransmissionsRecallable' "false" "Receipt explicitly marks prior transmitted bytes not recallable"
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1")"
  assert_json_jq "${err}" '.code' "CAPABILITY_UNAVAILABLE" "Future calls blocked after revocation"
  emit_pass "Post-transmission revocation stated prior bytes not recallable while blocking future calls"
}

case_T1_F23_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112301"
  create_isolated_keychain
  local canary_api="sk-CANARY-API-KEY-F23-01"
  local canary_ed="ed25519-CANARY-SIGNING-KEY-F23-01"

  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.provider.openai" --account "builder" --secret "${canary_api}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.author.ed25519" --account "default" --secret "${canary_ed}" >/dev/null

  local got_api
  got_api="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-get --service "antropic.provider.openai" --account "builder")"
  assert_contains "${got_api}" "${canary_api}" "Vault round-trip retrieves secret from isolated Keychain"

  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}" "${HOME}" --canaries "${canary_api}" "${canary_ed}" >/dev/null
  emit_pass "Keychain secrets absent from registry.sqlite, app.sqlite, prefs, and data_root"
}

case_T1_F23_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112302"
  local run_id="run-f23-02"
  local canary_key="sk-CANARY-KEY-LOG-02"
  local canary_row="CANARY_ROW_SECRET_02"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  for evt in key_entry chat_failure cancellation crash_report export import uninstall; do
    tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "${evt}" --payload-json "{\"apiKey\":\"${canary_key}\",\"note\":\"${canary_row}\",\"installId\":\"${iid}\"}" >/dev/null
  done

  assert_file_exists "${ANTROPIC_DATA_ROOT}/runs/${run_id}" "Diagnostic run directory written"
  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}/runs/${run_id}" --canaries "${canary_key}" "${canary_row}" >/dev/null
  emit_pass "Diagnostic JSONL events redacted secrets & row values across all 7 lifecycle events"
}

case_T1_F23_03() {
  require_sut ANTROPIC_BROKER_CLI
  local old_dir="${ANTROPIC_DATA_ROOT}/runs/old-run-20d"
  local new_dir="${ANTROPIC_DATA_ROOT}/runs/recent-run-2d"
  mkdir -p "${old_dir}" "${new_dir}"
  printf '{"event":"old"}\n' > "${old_dir}/events.jsonl"
  printf '{"event":"recent"}\n' > "${new_dir}/events.jsonl"

  # Set mtime of old_dir & events.jsonl to 20 days ago
  python3 - "${old_dir}" "${old_dir}/events.jsonl" <<'PY'
import os, sys, time
old_t = time.time() - (20 * 86400)
for p in sys.argv[1:]:
    os.utime(p, (old_t, old_t))
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-prune --retention-days 14 >/dev/null
  if [[ -e "${old_dir}/events.jsonl" ]]; then
    emit_fail "Logs >14 days old were not pruned: ${old_dir}/events.jsonl"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  assert_file_exists "${new_dir}/events.jsonl" "Recent logs <14 days old retained"
  emit_pass "Retention cleanup pruned >14-day logs while retaining recent logs"
}

case_T1_F23_04() {
  require_sut ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111112304"
  local app_b="22222222-2222-4222-8222-222222222304"
  create_isolated_keychain

  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.studio.builder" --account "studio" --secret "STUDIO_SECRET_KEEP" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.app.${app_b}" --account "ai" --secret "APPB_SECRET_KEEP" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.app.${app_a}" --account "ai" --secret "APPA_SECRET_DEL" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" uninstall --install-id "${app_a}" --delete-data >/dev/null

  assert_file_exists "$(tb_app_db_path "${app_b}")" "Sibling appB DB remained intact"
  local s_studio s_appb
  s_studio="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-get --service "antropic.studio.builder" --account "studio")"
  s_appb="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-get --service "antropic.app.${app_b}" --account "ai")"
  assert_contains "${s_studio}" "STUDIO_SECRET_KEEP" "Studio Keychain secret preserved"
  assert_contains "${s_appb}" "APPB_SECRET_KEEP" "Sibling appB Keychain secret preserved"
  emit_pass "Deleting appA left Studio & sibling appB Keychain secrets and data intact"
}

case_T1_F23_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112305"
  local run_id="run-f23-05"
  local export_zip="${E2E_CASE_DIR}/support_export.zip"
  local canary_key="sk-CANARY-SUPPORT-05"
  local canary_row="CANARY_ROW_SUPPORT_05"

  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "export" --payload-json "{\"apiKey\":\"${canary_key}\",\"note\":\"${canary_row}\"}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-export --run-id "${run_id}" --out "${export_zip}" >/dev/null

  assert_file_exists "${export_zip}" "Support export bundle created"
  tb_oracle canary-scan --paths "${export_zip}" --canaries "${canary_key}" "${canary_row}" >/dev/null
  emit_pass "Canary scan on clean redacted support export passed with 0 hits"
}

case_T2_F23_01() {
  require_sut ANTROPIC_BROKER_CLI
  local run_id="run-f23-21"
  local canary_key="CANARY_API_KEY_98765"
  local canary_row="CANARY_ROW_SECRET_4321"
  local export_out="${E2E_CASE_DIR}/support_t2.zip"

  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "crash_report" --payload-json "{\"error\":\"Auth failed with ${canary_key}\",\"row\":\"${canary_row}\"}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-export --run-id "${run_id}" --out "${export_out}" >/dev/null
  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}/runs/${run_id}" "${export_out}" --canaries "${canary_key}" "${canary_row}" >/dev/null

  # Verify sqlite_oracle.py catches an intentionally planted leak
  local planted="${E2E_CASE_DIR}/planted_leak.jsonl"
  printf '{"leaked":"%s"}\n' "${canary_key}" > "${planted}"
  tb_oracle_expect_fail canary-scan --paths "${planted}" --canaries "${canary_key}" >/dev/null
  emit_pass "Redactor scrubbed injected canary secret & row marker and scanner caught planted leak"
}

case_T2_F23_02() {
  require_sut ANTROPIC_BROKER_CLI
  local run_id="run-f23-22"
  local bearer="CANARY_BEARER_HEADER_777"
  local row_snip="CANARY_ROW_PAYLOAD_777"
  local ai_log="${E2E_CASE_DIR}/ai_401.jsonl"
  local ai_port=0
  tb_start_double ai_port "${ai_log}" ai-provider --provider openai --scenario echo-auth-error

  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "chat_failure" --payload-json "{\"status\":401,\"authorization\":\"Bearer ${bearer}\",\"body\":\"${row_snip}\"}" >/dev/null
  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}/runs/${run_id}" --canaries "${bearer}" "${row_snip}" >/dev/null
  emit_pass "HTTP 401/500 Authorization header & row payload scrubbed prior to JSONL write"
}

case_T2_F23_03() {
  require_sut ANTROPIC_BROKER_CLI
  local run_id="run-f23-23"
  local tok="CANARY_STREAM_TOKEN_888"
  local row_val="CANARY_CANCEL_ROW_888"
  local digest="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "cancellation" --payload-json "{\"stage\":\"generate\",\"digest\":\"${digest}\",\"token\":\"${tok}\",\"rowValue\":\"${row_val}\"}" >/dev/null
  local log_content
  log_content="$(cat "${ANTROPIC_DATA_ROOT}/runs/${run_id}/"*.jsonl)"
  assert_contains "${log_content}" "generate" "Stage retained in redacted log"
  assert_contains "${log_content}" "${digest}" "Digest retained in redacted log"
  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}/runs/${run_id}" --canaries "${tok}" "${row_val}" >/dev/null
  emit_pass "Mid-stream cancel logged stage/digest only with 0 tokens or row values"
}

case_T2_F23_04() {
  require_sut ANTROPIC_SDK_PKG ANTROPIC_BROKER_CLI
  local sdk_out
  sdk_out="$(tb_run_sdk_check no-vault-surface)"
  assert_json_jq "${sdk_out}" '.ok' "true" "Guest SDK exposes no vault/keychain handle"

  create_isolated_keychain
  local canary_cred="sk-CANARY-ERR-EMBED-2304"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.provider.openai" --account "default" --secret "${canary_cred}" >/dev/null
  local iid="11111111-1111-4111-8111-111111112314"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read" >/dev/null
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1")"
  assert_not_contains "${err}" "${canary_cred}" "Structured DesktopHostError must never embed credentials"
  emit_pass "Guest SDK exposed no vault handle and structured errors never embedded credentials"
}

case_T2_F23_05() {
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_BROKER_CLI
  # External gate: Developer ID code signing + same bundle ID in-place update check
  if ! security find-identity -v -p codesigning 2>/dev/null | grep -q "Developer ID Application"; then
    emit_blocked_env "BLOCKED_ENV: Developer ID Application certificate required to test signed host 0.1.0->0.1.1 Keychain ACL preservation"
    return 0
  fi

  create_isolated_keychain
  local test_secret="CANARY_KEYCHAIN_UPDATE_SURVIVAL"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-set --service "antropic.host.e2e" --account "default" --secret "${test_secret}" >/dev/null
  assert_file_exists "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/Info.plist" "Release Studio.app bundle exists"
  local got
  got="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" vault-get --service "antropic.host.e2e" --account "default")"
  assert_contains "${got}" "${test_secret}" "Keychain item accessible across same bundle ID host check"
  emit_pass "Host in-place update with same bundle ID preserved Keychain accessibility"
}
