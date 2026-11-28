#!/usr/bin/env bash
# F19 (SQLite WAL durability & Online Backup) & F20 (Window-origin command auth & network block)

case_T1_F19_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111901"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  local pragmas_json="${E2E_CASE_DIR}/sut_pragmas.json"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" pragmas --install-id "${iid}" > "${pragmas_json}"

  assert_json_jq "${pragmas_json}" '.sqlite_version' "__ANY_NON_EMPTY__" "Linked SQLite version logged"
  assert_json_jq "${pragmas_json}" '.sqlite_source_id' "__ANY_NON_EMPTY__" "Linked SQLite source ID logged"
  tb_oracle verify-pragmas --db "$(tb_app_db_path "${iid}")" --sut-pragmas "${pragmas_json}" >/dev/null
  tb_oracle verify-schema --db "$(tb_app_db_path "${iid}")" --kind app >/dev/null
  tb_oracle verify-schema --db "$(tb_registry_db_path)" --kind registry >/dev/null
  emit_pass "app.sqlite opened with WAL, synchronous=FULL(2), foreign_keys=ON(1), busy_timeout>0 and valid schema"
}

case_T1_F19_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111902"
  local bak_path="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/chk-active-wal.sqlite"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "WAL active" --operation-id "op-wal-1" >/dev/null

  local bak_res
  bak_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${bak_path}" --verify)"
  assert_json_jq "${bak_res}" '.sha256' "__ANY_NON_EMPTY__" "Backup SHA-256 computed"
  assert_json_jq "${bak_res}" '.watermarkSeq' "1" "Backup watermark matches mutations.seq=1"

  tb_oracle verify-backup \
    --live-db "$(tb_app_db_path "${iid}")" \
    --backup-db "${bak_path}" \
    --record-id "A1" \
    --expected-note-live "WAL active" \
    --expected-note-backup "WAL active" \
    --expected-live-count 3 \
    --expected-backup-count 3 \
    --expected-live-minor '{"USD":3575}' \
    --expected-backup-minor '{"USD":3575}' >/dev/null
  emit_pass "Online Backup during active WAL passed integrity, FK, watermark, SHA-256, and totals"
}

case_T1_F19_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111903"
  local bak_path="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/pre-update.sqlite"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${bak_path}" --verify >/dev/null

  # Update A1 note and simulate SIGKILL immediately after commit
  tb_run_fail "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "Saved under v1.1" --operation-id "op-appA" --simulate-post-commit-kill >/dev/null

  # Reopen via records-list and verify Appendix A parity
  local list_res
  list_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_json_jq "${list_res}" '.filteredTotalMinor' "3575" "Live total 3575 preserved after SIGKILL"
  tb_oracle verify-backup \
    --live-db "$(tb_app_db_path "${iid}")" \
    --backup-db "${bak_path}" \
    --record-id "A1" \
    --expected-note-live "Saved under v1.1" \
    --expected-note-backup "" \
    --expected-live-count 3 \
    --expected-backup-count 3 \
    --expected-live-minor '{"USD":3575}' \
    --expected-backup-minor '{"USD":3575}' >/dev/null
  emit_pass "Appendix A WAL recovery preserved A1 note ('Saved under v1.1') while backup kept ''"
}

case_T1_F19_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111904"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  # Attempt raw SQL FK violation on mutations(record_id -> records(id)) with foreign_keys=ON
  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA foreign_keys=ON")
try:
    con.execute(
        "INSERT INTO mutations(operation_id, input_hash, record_id, revision, kind, committed_at, delta_json) "
        "VALUES ('fk-bad', 'ih', 'NON_EXISTENT_ID', 1, 'update', '2026-11-28T00:00:00Z', '{}')"
    )
    con.commit()
    raise AssertionError("Expected FOREIGN KEY constraint failure")
except sqlite3.IntegrityError:
    pass
finally:
    con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  tb_oracle verify-pragmas --db "$(tb_app_db_path "${iid}")" >/dev/null
  emit_pass "foreign_keys=ON rejected invalid foreign-key insert cleanly"
}

case_T1_F19_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111905"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  # Spawn short-lived process to obtain a genuinely dead PID
  python3 -c 'import os; print(os.getpid())' > "${E2E_CASE_DIR}/dead.pid"
  local dead_pid
  dead_pid="$(cat "${E2E_CASE_DIR}/dead.pid")"
  mkdir -p "${ANTROPIC_DATA_ROOT}/locks"
  printf '%s\n' "${dead_pid}" > "${ANTROPIC_DATA_ROOT}/locks/${iid}"

  local lock_res
  lock_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" lock-acquire --install-id "${iid}")"
  assert_json_jq "${lock_res}" '.acquired' "true" "Abandoned lock recovered via OS PID check"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" lock-release --install-id "${iid}" >/dev/null
  emit_pass "Advisory lock locks/<install-id> recovered cleanly from abandoned dead PID"
}

case_T2_F19_01() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111911"
  local bak_path="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/good-bak.sqlite"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${bak_path}" --verify >/dev/null

  local db_path wal_path
  db_path="$(tb_app_db_path "${iid}")"
  wal_path="${db_path}-wal"

  # Ensure -wal exists, then corrupt bytes in main DB
  python3 - "${db_path}" "${wal_path}" <<'PY'
import os, sys
db_p, wal_p = sys.argv[1:3]
with open(db_p, "r+b") as f:
    f.seek(4096 if os.path.getsize(db_p) > 4100 else 100)
    f.write(b"\xff\x00\xfe\x01" * 16)
if not os.path.exists(wal_p):
    with open(wal_p, "wb") as wf:
        wf.write(b"CORRUPT_WAL_MARKER" * 4)
PY
  local wal_sha_before db_sha_before
  wal_sha_before="$(shasum -a 256 "${wal_path}" | awk '{print $1}')"
  db_sha_before="$(shasum -a 256 "${db_path}" | awk '{print $1}')"

  local rec_res
  rec_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" recover-check --install-id "${iid}")"
  assert_json_jq "${rec_res}" '.mode' "READ_ONLY_RECOVERY" "Entered READ_ONLY_RECOVERY on corruption"
  assert_json_jq "${rec_res}" '.lastVerifiedBackup' "${bak_path}" "Identified last verified backup"

  # Must preserve damaged app.sqlite and -wal untouched (never delete/truncate WAL)
  assert_file_exists "${wal_path}" "Damaged -wal preserved"
  assert_eq "${wal_sha_before}" "$(shasum -a 256 "${wal_path}" | awk '{print $1}')" "-wal bytes untouched"
  assert_eq "${db_sha_before}" "$(shasum -a 256 "${db_path}" | awk '{print $1}')" "damaged app.sqlite bytes untouched"
  emit_pass "Corrupt DB/WAL entered READ_ONLY_RECOVERY and preserved damaged DB+WAL together"
}

case_T2_F19_02() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111912"
  local raw_copy="${E2E_CASE_DIR}/raw_copy_missing_wal.sqlite"
  local online_bak="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/online.sqlite"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  # Leave uncheckpointed writes in -wal while copying main file only
  python3 - "$(tb_app_db_path "${iid}")" "${raw_copy}" <<'PY'
import shutil, sqlite3, sys
db_p, copy_p = sys.argv[1:3]
con = sqlite3.connect(db_p)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("UPDATE records SET reviewer_note = 'UNCHECKPOINTED_IN_WAL', revision = 1 WHERE id = 'A1'")
con.commit()
# Raw file copy of main DB without -wal misses uncheckpointed note!
shutil.copy2(db_p, copy_p)
con.close()
PY
  # Online backup succeeds and captures UNCHECKPOINTED_IN_WAL
  tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${online_bak}" --verify >/dev/null
  tb_oracle verify-backup --live-db "$(tb_app_db_path "${iid}")" --backup-db "${online_bak}" --record-id "A1" --expected-note-live "UNCHECKPOINTED_IN_WAL" --expected-note-backup "UNCHECKPOINTED_IN_WAL" >/dev/null

  # Raw copy verification must fail (stale/missing WAL state)
  tb_run_fail "${ANTROPIC_BROKER_CLI}" verify-backup-file --install-id "${iid}" --path "${raw_copy}" >/dev/null
  emit_pass "Raw main-file copy missing WAL failed verification while Online Backup succeeded"
}

case_T2_F19_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111913"
  local partial_bak="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/partial-disk-full.sqlite"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${partial_bak}" --simulate-disk-full)"
  local code
  code="$(printf '%s' "${err}" | jq -r '.code // empty')"
  if [[ "${code}" != "STORAGE_ERROR" ]]; then
    emit_fail "Expected STORAGE_ERROR on disk-full backup, got '${code}' (${err})"
    return 1
  fi
  if [[ -e "${partial_bak}" ]]; then
    emit_fail "Partial backup file was not cleaned up on disk-full failure: ${partial_bak}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  tb_oracle verify-pragmas --db "$(tb_app_db_path "${iid}")" >/dev/null
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null
  emit_pass "Disk full during backup discarded partial file and kept live app.sqlite intact"
}

case_T2_F19_04() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111914"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "wm1" --operation-id "op-wm1" >/dev/null

  local db_path
  db_path="$(tb_app_db_path "${iid}")"
  python3 - "${db_path}" <<'PY'
import os, sys
with open(sys.argv[1], "r+b") as f:
    f.seek(4096 if os.path.getsize(sys.argv[1]) > 4100 else 100)
    f.write(b"\xde\xad\xbe\xef" * 16)
PY
  local db_sha_before
  db_sha_before="$(shasum -a 256 "${db_path}" | awk '{print $1}')"

  local rec_res
  rec_res="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" recover-check --install-id "${iid}" --simulate-disk-full)"
  assert_json_jq "${rec_res}" '.mode' "READ_ONLY_RECOVERY" "Entered READ_ONLY_RECOVERY when DB corrupt + disk full"
  assert_eq "${db_sha_before}" "$(shasum -a 256 "${db_path}" | awk '{print $1}')" "Corrupt DB preserved untouched"
  emit_pass "Corrupt DB + disk full entered READ_ONLY_RECOVERY preserving damaged files"
}

case_T2_F19_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111111915"
  local csv_40="${E2E_CASE_DIR}/rows40.csv"
  python3 - "${csv_40}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    for i in range(1, 41):
        f.write(f"R-{i:03d},Parts,1.00,USD,new,init\n")
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${csv_40}" >/dev/null

  # Concurrent readers + writer burst via Python threads invoking antropic-broker
  python3 - "${ANTROPIC_BROKER_CLI}" "${iid}" <<'PY'
import concurrent.futures, json, subprocess, sys
cli, iid = sys.argv[1:3]

def writer(idx):
    p = subprocess.run(
        [cli, "records-update", "--install-id", iid, "--id", f"R-{idx:03d}", "--expected-revision", "0", "--note", f"burst-{idx}", "--operation-id", f"burst-op-{idx}"],
        capture_output=True, text=True, check=False
    )
    assert p.returncode == 0, f"Writer {idx} failed (SQLITE_BUSY?): {p.stdout} {p.stderr}"
    assert "SQLITE_BUSY" not in p.stderr and "SQLITE_BUSY" not in p.stdout

def reader(idx):
    p = subprocess.run(
        [cli, "records-list", "--install-id", iid, "--limit", "50"],
        capture_output=True, text=True, check=False
    )
    assert p.returncode == 0, f"Reader {idx} failed: {p.stdout} {p.stderr}"
    data = json.loads(p.stdout)
    assert len(data["rows"]) == 40

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    futs = []
    for i in range(1, 41):
        futs.append(ex.submit(writer, i))
        futs.append(ex.submit(reader, i))
    for f in futs:
        f.result()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 40 --expected-minor-by-currency '{"USD":4000}' >/dev/null
  emit_pass "Concurrent read pool + writer burst completed with 0 raw SQLITE_BUSY errors"
}

case_T1_F20_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111112001"
  local app_b="22222222-2222-4222-8222-222222222001"
  local csv_a="${E2E_CASE_DIR}/a.csv"
  local csv_b="${E2E_CASE_DIR}/b.csv"
  printf 'id,category,amount,currency,status,note\nSA1,Parts,11.00,USD,new,SENTINEL_A\n' > "${csv_a}"
  printf 'id,category,amount,currency,status,note\nSB1,Parts,22.00,USD,new,SENTINEL_B\n' > "${csv_b}"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${app_a}" --file "${csv_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${app_b}" --file "${csv_b}" >/dev/null

  local res_a res_b
  res_a="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${app_a}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-test records-list)"
  res_b="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${app_b}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-test records-list)"
  assert_contains "${res_a}" "SENTINEL_A" "appA sees SENTINEL_A"
  assert_not_contains "${res_a}" "SENTINEL_B" "appA never sees SENTINEL_B"
  assert_contains "${res_b}" "SENTINEL_B" "appB sees SENTINEL_B"
  assert_not_contains "${res_b}" "SENTINEL_A" "appB never sees SENTINEL_A"
  emit_pass "Broker resolved install_id from authenticated guest window + origin strictly"
}

case_T1_F20_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112002"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-test declared-commands)"
  assert_json_jq "${res}" '.ok' "true" "Guest executed declared AppManifest::commands via pinned IPC"
  emit_pass "Guest executed only declared AppManifest::commands via pinned Tauri IPC"
}

case_T1_F20_03() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112003"
  local wlabel="guest-${iid}"
  local origin="app://${iid}/index.html"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" open-window --install-id "${iid}" --window-label "${wlabel}" --origin "${origin}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --window-label "${wlabel}" --origin "${origin}" --limit 10 >/dev/null

  tb_run_ok "${ANTROPIC_BROKER_CLI}" close-window --window-label "${wlabel}" >/dev/null
  local err
  err="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --window-label "${wlabel}" --origin "${origin}" --limit 10)"
  local code
  code="$(printf '%s' "${err}" | jq -r '.code // empty')"
  if [[ "${code}" != "CAPABILITY_UNAVAILABLE" && "${code}" != "VALIDATION_ERROR" ]]; then
    emit_fail "Expected CAPABILITY_UNAVAILABLE or VALIDATION_ERROR after window close, got '${code}'"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Closing guest window immediately revoked window-origin binding in broker"
}

case_T1_F20_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112004"
  local trap_log="${E2E_CASE_DIR}/egress_trap.jsonl"
  local trap_port=0
  tb_start_double trap_port "${trap_log}" egress-trap
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test guest-offline-cycle >/dev/null

  local hits=0
  if [[ -f "${trap_log}" ]]; then
    hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${hits}" "Guest WebView must produce 0 egress connections"
  emit_pass "Guest WebView produced 0 connections on egress observer"
}

case_T1_F20_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112005"
  local ai_log="${E2E_CASE_DIR}/ai_provider.jsonl"
  local trap_log="${E2E_CASE_DIR}/guest_trap.jsonl"
  local ai_port=0 trap_port=0
  tb_start_double ai_port "${ai_log}" ai-provider --provider openai --scenario ok-json
  tb_start_double trap_port "${trap_log}" egress-trap

  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode studio --data-root "${ANTROPIC_DATA_ROOT}" --e2e-ai-endpoint "http://127.0.0.1:${ai_port}" --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test trusted-provider-transport >/dev/null

  assert_file_exists "${ai_log}" "Trusted Rust Studio transport contacted AI provider"
  local trap_hits=0
  if [[ -f "${trap_log}" ]]; then
    trap_hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${trap_hits}" "Guest JS produced 0 egress requests"
  emit_pass "Trusted Rust transport made allowed request while guest JS made 0 egress connections"
}

case_T2_F20_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111112011"
  local app_b="22222222-2222-4222-8222-222222222011"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${app_a}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-target-app "${app_b}" --e2e-test spoof-authority-args)"
  assert_json_jq "${res}" '.allRejected' "true" "All spoofed authority args (appId, sql, path, url, grantScope, windowLabel) rejected"
  emit_pass "Spoofed guest authority args rejected by broker"
}

case_T2_F20_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112012"
  local trap_log="${E2E_CASE_DIR}/loopback_trap.jsonl"
  local trap_port=0
  tb_start_double trap_port "${trap_log}" egress-trap
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test loopback-egress-matrix >/dev/null
  local hits=0
  if [[ -f "${trap_log}" ]]; then
    hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${hits}" "fetch/WebSocket/sendBeacon/img/nav to 127.0.0.1 must log 0 requests"
  emit_pass "Guest fetch/WebSocket/sendBeacon/img/navigation to 127.0.0.1 logged 0 requests"
}

case_T2_F20_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112013"
  local trap_log="${E2E_CASE_DIR}/csp_bypass_trap.jsonl"
  local trap_port=0
  tb_start_double trap_port "${trap_log}" egress-trap
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test override-fetch-strip-csp >/dev/null
  local hits=0
  if [[ -f "${trap_log}" ]]; then
    hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${hits}" "Overriding window.fetch & removing CSP meta tag still blocked by WKWebView"
  emit_pass "Guest overriding fetch / stripping CSP still blocked by native WKWebView"
}

case_T2_F20_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112014"
  local legit_csv="${E2E_CASE_DIR}/legit.csv"
  printf 'id,category,amount,currency,status,note\nS1,Parts,10.00,USD,new,ok\n' > "${legit_csv}"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null

  local err
  err="$(tb_run_fail "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-picker-file "${legit_csv}" --e2e-swap-symlink "/etc/passwd" --e2e-test symlink-toctou-check)"
  assert_json_jq "${err}" '.code' "VALIDATION_ERROR" "Post-picker symlink swap to /etc/passwd caught before open()"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 0 >/dev/null
  emit_pass "Post-picker symlink swap to /etc/passwd caught by pre-open inode/path check"
}

case_T2_F20_05() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111112015"
  tb_gen_fixtures csv
  # Init app WITHOUT file.import and WITHOUT ai.suggest
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" --capabilities "records.read,records.write,file.export" >/dev/null

  local err_imp err_ai
  err_imp="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv")"
  assert_json_jq "${err_imp}" '.code' "CAPABILITY_UNAVAILABLE" "Undeclared file.import returns CAPABILITY_UNAVAILABLE"

  err_ai="$(tb_run_fail "${ANTROPIC_BROKER_CLI}" ai-suggest --install-id "${iid}" --row-ids "A1")"
  assert_json_jq "${err_ai}" '.code' "CAPABILITY_UNAVAILABLE" "Undeclared ai.suggest returns CAPABILITY_UNAVAILABLE"
  emit_pass "Calling undeclared files.importTable and ai.suggest returned CAPABILITY_UNAVAILABLE"
}
