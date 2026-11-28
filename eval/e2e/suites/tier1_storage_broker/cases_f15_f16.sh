#!/usr/bin/env bash
# F15 (records.list & exact minor-unit totals) & F16 (records.update CAS, dedupe & audit trail)

case_T1_F15_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111501"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_json_jq "${res}" '.rows | length' "3" "records.list returns 3 rows"
  assert_json_jq "${res}" '.filteredTotalMinor' "3575" "filteredTotalMinor is exact decimal string 3575"
  assert_json_jq "${res}" '[.rows[].id] | join(",")' "A1,A2,A3" "deterministic stable sort order"

  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "records.list 3-row fixture returned 3 rows and exact filteredTotalMinor=3575"
}

case_T1_F15_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111502"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts" --limit 50)"
  assert_json_jq "${res}" '.rows | length' "2" "Parts filter returns 2 rows"
  assert_json_jq "${res}" '.filteredTotalMinor' "1575" "Parts filteredTotalMinor is 1575"

  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --category "Parts" --expected-count 2 --expected-minor-by-currency '{"USD":1575}' >/dev/null
  emit_pass "records.list category=Parts returned 2 rows and filteredTotalMinor=1575"
}

case_T1_F15_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111503"
  local csv_50="${E2E_CASE_DIR}/rows50.csv"
  python3 - "${csv_50}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    for i in range(1, 51):
        f.write(f"P-{i:03d},Parts,1.00,USD,new,row {i}\n")
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${csv_50}" >/dev/null

  local p1 p2 p3 c1 c2
  p1="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 20)"
  assert_json_jq "${p1}" '.rows | length' "20" "page 1 has 20 rows"
  c1="$(printf '%s' "${p1}" | jq -r '.next // empty')"
  assert_ne "" "${c1}" "page 1 has next cursor"

  p2="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 20 --cursor "${c1}")"
  assert_json_jq "${p2}" '.rows | length' "20" "page 2 has 20 rows"
  c2="$(printf '%s' "${p2}" | jq -r '.next // empty')"
  assert_ne "" "${c2}" "page 2 has next cursor"

  p3="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 20 --cursor "${c2}")"
  assert_json_jq "${p3}" '.rows | length' "10" "page 3 has 10 rows"
  assert_json_jq "${p3}" '.next // "NONE"' "NONE" "page 3 has no next cursor"

  python3 - "${p1}" "${p2}" "${p3}" <<'PY'
import json, sys
ids = []
for raw in sys.argv[1:4]:
    ids.extend(r["id"] for r in json.loads(raw)["rows"])
assert len(ids) == 50, f"expected 50, got {len(ids)}"
assert len(set(ids)) == 50, "duplicate IDs across pages"
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Paginated 50 rows with limit=20 -> exact 50 unique rows, 0 skips/dups"
}

case_T1_F15_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111504"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_json_jq "${res}" '.rows | length' "0" "empty table returns 0 rows"
  assert_json_jq "${res}" '.next // "NONE"' "NONE" "empty table has no next cursor"
  assert_json_jq "${res}" '.filteredTotalMinor' "0" "empty table filteredTotalMinor is '0'"
  emit_pass "Empty table returned rows=[], next=null, filteredTotalMinor='0'"
}

case_T1_F15_05() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG
  local sdk_out
  sdk_out="$(tb_run_sdk_check minor-units-parity)"
  assert_json_jq "${sdk_out}" '.ok' "true" "TS SDK minor-units parity check passed"

  # Cross-verify exact decimal-string preservation & JCS/SHA-256 parity between antropic-pkg and @antropic/sdk
  local payload_json="${E2E_CASE_DIR}/big_page.json"
  cat > "${payload_json}" <<'JSON'
{"rows":[{"id":"big-1","category":"Parts","amountMinor":"9007199254740993","currency":"USD","status":"new","note":"exact","revision":0},{"id":"neg-1","category":"Parts","amountMinor":"-9223372036854775808","currency":"USD","status":"hold","note":"min-i64","revision":1}],"filteredTotalMinor":"9223372036854775807"}
JSON
  local pkg_jcs sdk_jcs pkg_canon sdk_canon pkg_dig sdk_dig
  pkg_jcs="$(tb_run_ok "${ANTROPIC_PKG_CLI}" canon-jcs --digest "${payload_json}")"
  sdk_jcs="$(tb_run_sdk_check canon-jcs "${payload_json}")"

  pkg_canon="$(printf '%s' "${pkg_jcs}" | jq -r '.canonicalJson')"
  sdk_canon="$(printf '%s' "${sdk_jcs}" | jq -r '.canonicalJson')"
  pkg_dig="$(printf '%s' "${pkg_jcs}" | jq -r '.releaseDigest')"
  sdk_dig="$(printf '%s' "${sdk_jcs}" | jq -r '.releaseDigest')"

  assert_contains "${pkg_canon}" '"9007199254740993"' "antropic-pkg preserved >MAX_SAFE_INTEGER string"
  assert_contains "${pkg_canon}" '"9223372036854775807"' "antropic-pkg preserved i64::MAX string"
  assert_contains "${pkg_canon}" '"-9223372036854775808"' "antropic-pkg preserved i64::MIN string"
  assert_eq "${pkg_canon}" "${sdk_canon}" "antropic-pkg and @antropic/sdk JCS canonicalization match byte-for-byte"
  assert_eq "${pkg_dig}" "${sdk_dig}" "antropic-pkg and @antropic/sdk SHA-256 releaseDigest match"
  emit_pass "SDK & Contract preserve exact decimal string minor units > MAX_SAFE_INTEGER with Rust/TS JCS parity"
}

case_T2_F15_01() {
  require_sut ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111111511"
  local app_b="22222222-2222-4222-8222-222222221511"
  local csv_30="${E2E_CASE_DIR}/rows30.csv"
  python3 - "${csv_30}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    for i in range(1, 31):
        cat = "Parts" if i % 2 else "Labor"
        f.write(f"C-{i:03d},{cat},1.00,USD,new,row\n")
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${app_a}" --file "${csv_30}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${app_b}" --file "${csv_30}" >/dev/null

  local p1 cur_a
  p1="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${app_a}" --category "Parts" --limit 5)"
  cur_a="$(printf '%s' "${p1}" | jq -r '.next // empty')"
  assert_ne "" "${cur_a}" "Parts query returned cursor"

  # Cross-app cursor rejected
  local err1
  err1="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${app_b}" --category "Parts" --limit 5 --cursor "${cur_a}")"
  assert_json_jq "${err1}" '.code' "VALIDATION_ERROR" "Cross-app cursor rejected with VALIDATION_ERROR"

  # Mismatched filter cursor rejected on same app
  local err2
  err2="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${app_a}" --category "Labor" --limit 5 --cursor "${cur_a}")"
  assert_json_jq "${err2}" '.code' "VALIDATION_ERROR" "Mismatched-filter cursor rejected with VALIDATION_ERROR"
  emit_pass "Cross-app and mismatched-filter cursors rejected with VALIDATION_ERROR"
}

case_T2_F15_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111512"
  local mixed_csv="${E2E_CASE_DIR}/mixed_currencies.csv"
  cat > "${mixed_csv}" <<'CSV'
id,category,amount,currency,status,note
MC1,Parts,10.00,USD,new,us dollar
MC2,Parts,10.00,EUR,new,euro
CSV
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${mixed_csv}" >/dev/null

  local rc=0 out=""
  out="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50 2>&1)" || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    # If succeeded, must return per-currency buckets and NEVER blindly add USD+EUR=2000
    assert_json_jq "${out}" '.filteredTotalsByCurrency.USD' "1000" "USD bucket equals 1000"
    assert_json_jq "${out}" '.filteredTotalsByCurrency.EUR' "1000" "EUR bucket equals 1000"
    assert_ne "2000" "$(printf '%s' "${out}" | jq -r '.filteredTotalMinor // empty')" "Must never blindly sum mixed currencies"
  else
    assert_json_jq "${out}" '.code' "VALIDATION_ERROR" "Mixed currencies refused with VALIDATION_ERROR"
  fi
  emit_pass "Mixed USD/EUR currencies refused blind single sum"
}

case_T2_F15_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111513"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local db_path
  db_path="$(tb_app_db_path "${iid}")"

  # Seed two rows whose sum overflows i64::MAX (9223372036854775807 + 1)
  python3 - "${db_path}" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("INSERT INTO records(id,external_id,source_fields_json,category,amount_minor,currency,review_status,reviewer_note,revision,updated_at) VALUES ('OV1','OV1','{}','Parts','9223372036854775807','USD','new','',0,'2026-11-28T00:00:00Z')")
con.execute("INSERT INTO records(id,external_id,source_fields_json,category,amount_minor,currency,review_status,reviewer_note,revision,updated_at) VALUES ('OV2','OV2','{}','Parts','1','USD','new','',0,'2026-11-28T00:00:00Z')")
con.commit()
con.close()
PY
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  local code
  code="$(printf '%s' "${err}" | jq -r '.code // empty')"
  if [[ "${code}" != "STORAGE_ERROR" && "${code}" != "VALIDATION_ERROR" ]]; then
    emit_fail "Expected STORAGE_ERROR or VALIDATION_ERROR on i64 overflow, got '${code}' (${err})"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Checked i64::MAX sum overflow returned structured error (${code}) without wraparound"
}

case_T2_F15_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111514"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  for bad_limit in 0 -5 1000000; do
    local err
    err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit "${bad_limit}")"
    assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Invalid limit=${bad_limit} rejected"
  done

  # Unknown filter key rejected
  local bad_filter_err
  bad_filter_err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --raw-json '{"limit":10,"unknownKey":"x"}')"
  assert_json_jq "${bad_filter_err}" '.code' "VALIDATION_ERROR" "Invalid filter key rejected"

  # SQL injection string treated as bound parameter returning 0 rows, DB intact
  local sqli_res
  sqli_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts' OR '1'='1" --limit 50)"
  assert_json_jq "${sqli_res}" '.rows | length' "0" "SQLi category bound safely and returns 0 rows"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "Invalid limits, unknown filter keys, and SQLi category rejected/bound safely"
}

case_T2_F15_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111515"
  local scale3_csv="${E2E_CASE_DIR}/scale3.csv"
  cat > "${scale3_csv}" <<'CSV'
id,category,amount,currency,status,note
S1,Parts,10.555,USD,new,sub-cent three decimals
CSV
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${scale3_csv}")"
  assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Unsupported scale=3 rejected explicitly without silent truncation"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Unsupported decimal scale=3 rejected explicitly with 0 rows committed"
}

case_T1_F16_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111601"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local row
  row="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --note "Verified invoice" --operation-id "op-1")"
  assert_json_jq "${row}" '.revision' "1" "revision incremented 0->1"
  assert_json_jq "${row}" '.status' "approved" "status updated to approved"
  assert_json_jq "${row}" '.note' "Verified invoice" "note updated"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute("SELECT operation_id, record_id, revision, kind, delta_json FROM mutations").fetchall()
assert len(rows) == 1, f"expected 1 mutation, got {len(rows)}"
op, rid, rev, kind, delta = rows[0]
assert op == "op-1" and rid == "A1" and rev == 1
assert "Verified invoice" in delta
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "records.update incremented revision 0->1 and recorded audit row in mutations"
}

case_T1_F16_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111602"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --note "Verified" --operation-id "op-1" >/dev/null
  local retry
  retry="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --note "Verified" --operation-id "op-1")"
  assert_json_jq "${retry}" '.revision' "1" "Idempotent retry returns revision=1"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cnt = con.execute("SELECT COUNT(*) FROM mutations WHERE operation_id = 'op-1'").fetchone()[0]
assert cnt == 1, f"expected 1 mutation row, got {cnt}"
rev = con.execute("SELECT revision FROM records WHERE id = 'A1'").fetchone()[0]
assert rev == 1, f"expected record revision 1, got {rev}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Idempotent operationId retry returned revision=1 with 0 duplicate mutations"
}

case_T1_F16_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111603"
  local extra_csv="${E2E_CASE_DIR}/extra_cols.csv"
  cat > "${extra_csv}" <<'CSV'
id,category,amount,currency,status,note,vendor_code
A1,Parts,10.50,USD,hold,initial note,VEND-42
CSV
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${extra_csv}" >/dev/null

  local row
  row="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "patched note only" --operation-id "op-note-only")"
  assert_json_jq "${row}" '.status' "hold" "status remained unchanged"
  assert_json_jq "${row}" '.note' "patched note only" "note updated"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
sf = con.execute("SELECT source_fields_json FROM records WHERE id = 'A1'").fetchone()[0]
assert "VEND-42" in sf, f"source_fields_json lost extra column: {sf}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Patching note only preserved status and source_fields_json"
}

case_T1_F16_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111604"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local r1 r2 r3
  r1="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --operation-id "op-s1")"
  assert_json_jq "${r1}" '.revision' "1" "rev 1"
  r2="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 1 --status "hold" --operation-id "op-s2")"
  assert_json_jq "${r2}" '.revision' "2" "rev 2"
  r3="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 2 --status "new" --operation-id "op-s3")"
  assert_json_jq "${r3}" '.revision' "3" "rev 3"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cnt = con.execute("SELECT COUNT(*) FROM mutations WHERE record_id = 'A1'").fetchone()[0]
assert cnt == 3, f"expected 3 mutations, got {cnt}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Status transitions advanced revision 0->1->2->3 with 3 audit rows"
}

case_T1_F16_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111605"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local out
  out="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-test broadcast-multi-window)"
  assert_json_jq "${out}" '.broadcastReceived' "true" "Window 2 received committed broadcast"
  assert_json_jq "${out}" '.newRevision' "1" "Broadcast carried revision 1"
  emit_pass "Committed records.update in Window 1 emitted broadcast to Window 2"
}

case_T2_F16_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111611"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "Original" --operation-id "op-conflict-1" >/dev/null

  local err1 err2
  err1="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "Tampered" --operation-id "op-conflict-1")"
  assert_json_jq "${err1}" '.code' "OPERATION_CONFLICT" "Different patch with same operationId returns OPERATION_CONFLICT"
  assert_json_jq "${err1}" '.retryable' "false" "OPERATION_CONFLICT retryable=false"
  assert_json_jq "${err1}" '.requestId' "__ANY_NON_EMPTY__" "requestId present"

  err2="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A2" --expected-revision 0 --note "Original" --operation-id "op-conflict-1")"
  assert_json_jq "${err2}" '.code' "OPERATION_CONFLICT" "Different id with same operationId returns OPERATION_CONFLICT"
  emit_pass "Reused operationId with different patch/id returned OPERATION_CONFLICT"
}

case_T2_F16_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111612"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --operation-id "op-r1" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 1 --status "hold" --operation-id "op-r2" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "new" --operation-id "op-stale")"
  assert_json_jq "${err}" '.code' "REVISION_CONFLICT" "Stale expectedRevision returns REVISION_CONFLICT"
  assert_json_jq "${err}" '.currentRevision' "2" "currentRevision=2 returned"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cnt = con.execute("SELECT COUNT(*) FROM mutations WHERE operation_id = 'op-stale'").fetchone()[0]
assert cnt == 0
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Stale expectedRevision returned REVISION_CONFLICT with currentRevision=2 and 0 mutations"
}

case_T2_F16_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111613"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local err_missing err_status
  err_missing="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "MISSING_ID" --expected-revision 0 --note "x" --operation-id "op-m1")"
  assert_json_jq "${err_missing}" '.code' "VALIDATION_ERROR" "Missing id returns VALIDATION_ERROR"

  err_status="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "deleted" --operation-id "op-m2")"
  assert_json_jq "${err_status}" '.code' "VALIDATION_ERROR" "Invalid status returns VALIDATION_ERROR"

  # SQLi note stored safely as literal string without dropping tables
  local sqli_row
  sqli_row="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "x'); DROP TABLE records;--" --operation-id "op-m3")"
  assert_json_jq "${sqli_row}" '.note' "x'); DROP TABLE records;--" "SQLi note stored literally"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "Invalid id/status returned VALIDATION_ERROR and SQLi note safely bound"
}

case_T2_F16_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111614"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  # Simulate crash immediately after SQLite COMMIT before IPC ACK returns
  tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --note "PostCommitKill" --operation-id "op-99" --simulate-post-commit-kill >/dev/null

  # Retry same operationId after reopen
  local retry
  retry="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --status "approved" --note "PostCommitKill" --operation-id "op-99")"
  assert_json_jq "${retry}" '.revision' "1" "Retry after post-commit kill returned committed Row"
  assert_json_jq "${retry}" '.note' "PostCommitKill" "Committed note preserved"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cnt = con.execute("SELECT COUNT(*) FROM mutations WHERE operation_id = 'op-99'").fetchone()[0]
assert cnt == 1, f"expected 1 mutation, got {cnt}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Post-commit kill + retry returned committed Row with 0 duplicate mutations"
}

case_T2_F16_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111615"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --raw-json '{"id":"A1","expectedRevision":0,"operationId":"op-bad","patch":{"status":"approved","amountMinor":"0","id":"hacked","revision":999}}')"
  assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Disallowed patch fields rejected"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "Disallowed patch fields (amountMinor/id/revision) rejected before DB write"
}
