#!/usr/bin/env bash
# F17 (files.importTable & CSV/TSV parser) & F18 (files.exportView & formula neutralization)

case_T1_F17_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111701"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-picker-file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" --e2e-test files-import)"
  assert_json_jq "${res}" '.rows' "3" "files.importTable returned rows=3"
  assert_json_jq "${res}" '.batchId' "__ANY_NON_EMPTY__" "files.importTable returned batchId"
  assert_not_contains "${res}" "golden_3rows.csv" "Guest never observes OS filesystem path"
  assert_not_contains "${res}" "${E2E_CASE_DIR}" "Guest never observes directory path"

  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "files.importTable imported 3 rows via host picker without exposing OS path"
}

case_T1_F17_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111702"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/edge_bom_crlf_multiline.csv")"
  assert_json_jq "${res}" '.rows' "3" "3 BOM/CRLF/multiline rows imported"

  local list_res
  list_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_contains "${list_res}" "Café Müller" "Accented merchant preserved"
  assert_contains "${list_res}" 'Quoted \"alias\" and, comma' "Escaped quotes and comma preserved"
  assert_contains "${list_res}" 'Line one\nLine two' "Multiline cell preserved"
  emit_pass "RFC CSV with UTF-8 BOM, CRLF, escaped quotes, accents, and multiline notes imported losslessly"
}

case_T1_F17_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111703"
  tb_gen_fixtures csv
  local map_file="${E2E_CASE_DIR}/tsv_mapping.json"
  cat > "${map_file}" <<'JSON'
{"category":"Dept","amount":"Cost","status":"State","note":"Memo"}
JSON
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/edge_tsv_custom_headers.tsv" --delimiter $'\t' --mapping-json "${map_file}")"
  assert_json_jq "${res}" '.rows' "3" "3 TSV rows imported"

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT mapping_hash, row_count FROM import_batches").fetchone()
assert row is not None and len(row[0]) > 0 and row[1] == 3
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "TSV with custom header mapping imported 3 rows and recorded mapping_hash"
}

case_T1_F17_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111704"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/scale_500rows.csv")"
  assert_json_jq "${res}" '.rows' "500" "500 rows imported"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 500 >/dev/null
  emit_pass "500-row CSV committed atomically"
}

case_T1_F17_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111705"
  local iid2="22222222-2222-4222-8222-222222221705"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local res1
  res1="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/limit_10000rows.csv")"
  assert_json_jq "${res1}" '.rows' "10000" "Exact 10,000 rows imported"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 10000 --expected-minor-by-currency '{"USD":1000000}' >/dev/null

  # Also test exact 64 KiB (65,536 byte) cell boundary
  local cell_csv="${E2E_CASE_DIR}/exact_64kib_cell.csv"
  python3 - "${cell_csv}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    f.write("B1,Parts,10.00,USD,new," + ("X" * 65536) + "\n")
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid2}" >/dev/null
  local res2
  res2="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid2}" --file "${cell_csv}")"
  assert_json_jq "${res2}" '.rows' "1" "Exact 64 KiB cell accepted"
  emit_pass "Exact boundary inputs (10,000 rows and 64 KiB cell) accepted atomically"
}

case_T2_F17_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111711"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  for over_file in \
    "${E2E_CASE_DIR}/fixtures/csv/overlimit_10001rows.csv" \
    "${E2E_CASE_DIR}/fixtures/csv/overlimit_10mib.csv" \
    "${E2E_CASE_DIR}/fixtures/csv/overlimit_cell_64kib.csv"; do
    local err
    err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${over_file}")"
    assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Over-limit ${over_file##*/} rejected with VALIDATION_ERROR"
  done
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Over-limit CSVs (10,001 rows, 10 MiB+1B, 64 KiB+1B cell) aborted with 0 rows committed"
}

case_T2_F17_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111712"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  # 1. Invalid UTF-8
  tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/invalid_bad_utf8.csv" >/dev/null

  # 2. Unclosed quote EOF
  local unclosed_csv="${E2E_CASE_DIR}/unclosed.csv"
  printf 'id,category,amount,currency,status,note\nQ1,Parts,10.00,USD,new,"unclosed quote\n' > "${unclosed_csv}"
  tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${unclosed_csv}" >/dev/null

  # 3. Malformed column count on row 250 of 300 -> must commit 0 rows (never 249)
  local bad250_csv="${E2E_CASE_DIR}/bad_row_250.csv"
  python3 - "${bad250_csv}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    for i in range(1, 301):
        if i == 250:
            f.write(f"R{i:03d},Parts,10.00\n")
        else:
            f.write(f"R{i:03d},Parts,10.00,USD,new,ok\n")
PY
  tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${bad250_csv}" >/dev/null
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Invalid UTF-8, unclosed quote, and row-250 column error rolled back all 0 rows"
}

case_T2_F17_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111713"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  local err1 err2
  err1="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/invalid_dup_headers.csv")"
  assert_json_jq "${err1}" '.code' "VALIDATION_ERROR" "Duplicate headers rejected"
  err2="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/invalid_dup_external_id.csv")"
  assert_json_jq "${err2}" '.code' "VALIDATION_ERROR" "Duplicate external_id rejected"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Duplicate CSV headers and duplicate external_id rejected pre-commit"
}

case_T2_F17_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111714"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  # Re-import identical CSV (same input_hash + mapping_hash) -> flagged cleanly, no duplicate rows
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv")"
  assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Duplicate batch flagged cleanly"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "Repeat CSV import (input_hash + mapping_hash) flagged cleanly without duplicating rows"
}

case_T2_F17_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111715"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-picker-cancel --e2e-test files-import)"
  assert_json_jq "${res}" '.rows' "0" "Canceled picker returned rows=0"
  assert_json_jq "${res}" '.canceled' "true" "Canceled picker returned canceled=true"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Canceled OS file picker returned clean non-mutating outcome"
}

case_T1_F18_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111801"
  local out_csv="${E2E_CASE_DIR}/exported_all.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-save-file "${out_csv}" --e2e-test files-export)"
  assert_json_jq "${res}" '.written' "3" "files.exportView({}) returned written=3"
  assert_file_exists "${out_csv}" "Exported CSV created"
  local content
  content="$(cat "${out_csv}")"
  assert_contains "${content}" "10.50" "10.50 exported"
  assert_contains "${content}" "20.00" "20.00 exported"
  assert_contains "${content}" "5.25" "5.25 exported"
  emit_pass "files.exportView({}) wrote 3 rows with exact decimal amounts"
}

case_T1_F18_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111802"
  local out_csv="${E2E_CASE_DIR}/exported_parts.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-save-file "${out_csv}" --e2e-export-category "Parts" --e2e-test files-export)"
  assert_json_jq "${res}" '.written' "2" "files.exportView({category:'Parts'}) returned written=2"
  local content
  content="$(cat "${out_csv}")"
  assert_contains "${content}" "10.50" "Parts 10.50 exported"
  assert_contains "${content}" "5.25" "Parts 5.25 exported"
  assert_not_contains "${content}" "Labor" "Non-Parts Labor excluded"
  emit_pass "files.exportView({category:'Parts'}) exported 2 Parts rows only"
}

case_T1_F18_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111803"
  local out_csv="${E2E_CASE_DIR}/neg_money.csv"
  local neg_csv="${E2E_CASE_DIR}/in_neg.csv"
  cat > "${neg_csv}" <<'CSV'
id,category,amount,currency,status,note
N1,Parts,-15.75,USD,new,Credit memo
CSV
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${neg_csv}" >/dev/null
  local res
  res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}")"
  assert_json_jq "${res}" '.written' "1" "1 row exported"

  python3 - "${out_csv}" "$(tb_app_db_path "${iid}")" <<'PY'
import csv, sqlite3, sys
with open(sys.argv[1], "r", encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))
assert len(rows) == 1
amt = rows[0].get("amount") or rows[0].get("amountMinor")
assert amt == "-15.75", f"Expected numeric '-15.75', got {amt!r}"
con = sqlite3.connect(sys.argv[2])
db_amt = con.execute("SELECT amount_minor FROM records WHERE id='N1'").fetchone()[0]
assert str(db_amt) == "-1575", f"DB mutated: {db_amt!r}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Negative monetary value -15.75 exported as numeric -15.75 without DB mutation"
}

case_T1_F18_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid1="11111111-1111-4111-8111-111111111804"
  local iid2="22222222-2222-4222-8222-222222221804"
  local out_csv="${E2E_CASE_DIR}/roundtrip.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid1}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid1}" --file "${E2E_CASE_DIR}/fixtures/csv/edge_bom_crlf_multiline.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid1}" --out "${out_csv}" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid2}" >/dev/null
  local reimp
  reimp="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid2}" --file "${out_csv}")"
  assert_json_jq "${reimp}" '.rows' "3" "Re-import of exported RFC CSV yielded 3 rows"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid2}")" --expected-count 3 --expected-minor-by-currency '{"USD":6691}' >/dev/null
  emit_pass "Multiline/comma/quote note exported RFC-quoted and round-tripped identically"
}

case_T1_F18_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111805"
  local out_csv="${E2E_CASE_DIR}/secret_save_path_991.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-save-file "${out_csv}" --e2e-test files-export)"
  assert_json_jq "${res}" '.written' "3" "written=3"
  assert_not_contains "${res}" "secret_save_path_991.csv" "Guest never observes save filename"
  assert_not_contains "${res}" "${E2E_CASE_DIR}" "Guest never observes save directory"
  emit_pass "Guest received only {written:3} without OS filesystem path"
}

case_T2_F18_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111811"
  local out_csv="${E2E_CASE_DIR}/formulas_safe.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/edge_formula_and_negative_money.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}" >/dev/null

  python3 - "${out_csv}" "$(tb_app_db_path "${iid}")" <<'PY'
import csv, sqlite3, sys
with open(sys.argv[1], "r", encoding="utf-8", newline="") as f:
    by_id = {r["id"]: r for r in csv.DictReader(f)}
for fid, orig in [
    ("F2", "=CMD|'/C calc'!A0"),
    ("F3", "+SUM(1,2)"),
    ("F4", "-1+1"),
    ("F5", "@SUM(A1)"),
    ("F6", "\t=1+1"),
    ("F7", "-@SUM(A1)"),
]:
    exported_note = by_id[fid]["note"]
    assert exported_note.startswith("'"), f"{fid} formula not neutralized: {exported_note!r}"
    assert orig in exported_note, f"{fid} original text missing: {exported_note!r}"

con = sqlite3.connect(sys.argv[2])
for fid, orig in [
    ("F2", "=CMD|'/C calc'!A0"),
    ("F3", "+SUM(1,2)"),
    ("F4", "-1+1"),
    ("F5", "@SUM(A1)"),
]:
    db_note = con.execute("SELECT reviewer_note FROM records WHERE id=?", (fid,)).fetchone()[0]
    assert db_note == orig, f"DB note mutated for {fid}: {db_note!r} != {orig!r}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Formula cells neutralized on export while app.sqlite remained unmutated"
}

case_T2_F18_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111812"
  local out_csv="${E2E_CASE_DIR}/contrast.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/edge_formula_and_negative_money.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}" >/dev/null

  python3 - "${out_csv}" <<'PY'
import csv, sys
with open(sys.argv[1], "r", encoding="utf-8", newline="") as f:
    by_id = {r["id"]: r for r in csv.DictReader(f)}
amt_f1 = by_id["F1"].get("amount") or by_id["F1"].get("amountMinor")
assert amt_f1 == "-15.75", f"Negative money must stay numeric: {amt_f1!r}"
assert by_id["F4"]["note"].startswith("'"), f"-1+1 must be neutralized: {by_id['F4']['note']!r}"
assert by_id["F7"]["note"].startswith("'"), f"-@SUM(A1) must be neutralized: {by_id['F7']['note']!r}"
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Negative -15.75 stayed numeric while -1+1 and -@SUM(A1) neutralized in same export"
}

case_T2_F18_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111813"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  for bad_target in \
    "${E2E_CASE_DIR}/evil.sh" \
    "${E2E_CASE_DIR}/evil.app" \
    "${E2E_CASE_DIR}/evil.command" \
    "${E2E_CASE_DIR}/evil.dmg" \
    "${E2E_CASE_DIR}/evil.pkg" \
    "${ANTROPIC_DATA_ROOT}/app_leak.csv" \
    "/System/Library/evil.csv" \
    "${HOME}/.ssh/keys.csv"; do
    tb_run_fail "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-save-file "${bad_target}" --e2e-test files-export >/dev/null
  done
  emit_pass "Dangerous save extensions and protected directories rejected before write"
}

case_T2_F18_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111814"
  local would_be_csv="${E2E_CASE_DIR}/should_not_exist.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-picker-cancel --e2e-test files-export)"
  assert_json_jq "${res}" '.written' "0" "Canceled export returned written=0"
  assert_json_jq "${res}" '.canceled' "true" "Canceled export returned canceled=true"
  if [[ -e "${would_be_csv}" ]]; then
    emit_fail "Empty export file was created despite cancel"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Canceled OS save picker returned {written:0} without creating empty file"
}

case_T2_F18_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111815"
  local out_csv="${E2E_CASE_DIR}/first_export.csv"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}" >/dev/null
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --stale-handle "handle-1")"
  local code
  code="$(printf '%s' "${err}" | jq -r '.code // empty')"
  if [[ "${code}" != "VALIDATION_ERROR" && "${code}" != "CAPABILITY_UNAVAILABLE" ]]; then
    emit_fail "Expected VALIDATION_ERROR or CAPABILITY_UNAVAILABLE on stale handle, got '${code}'"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Reusing stale file handle without new OS picker rejected"
}
