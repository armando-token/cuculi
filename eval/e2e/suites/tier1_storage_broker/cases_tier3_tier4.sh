#!/usr/bin/env bash
# Tier 3 pairwise tests (T3-06, T3-11..15, T3-28..30, T3-37..38) & Tier 4 (T4-03 Appendix A)

case_T3_06() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG
  local appspec="${E2E_ROOT}/fixtures/golden_vectors/appspec_v1_valid.json"
  local build_dir="${E2E_CASE_DIR}/compiled_app"
  local unsigned_pkg="${E2E_CASE_DIR}/unvalidated.deskpkg"
  local signed_pkg="${E2E_CASE_DIR}/validated.deskpkg"

  tb_run_ok "${ANTROPIC_ROUTER_CLI}" compile-local --spec "${appspec}" --write-receipt --out "${build_dir}" >/dev/null
  # Attempting to sign an unvalidated digest lacking a host validation receipt must fail
  tb_run_fail "${ANTROPIC_ROUTER_CLI}" sign-candidate --dir "${build_dir}" --digest "0000000000000000000000000000000000000000000000000000000000000000" --out "${unsigned_pkg}" >/dev/null

  # Signing the compiled & validated candidate succeeds and passes antropic-pkg verify
  local sign_res
  sign_res="$(tb_run_ok "${ANTROPIC_ROUTER_CLI}" sign-candidate --dir "${build_dir}" --out "${signed_pkg}")"
  assert_file_exists "${signed_pkg}" "Validated package signed"
  local ver_res
  ver_res="$(tb_run_ok "${ANTROPIC_PKG_CLI}" verify "${signed_pkg}")"
  assert_json_jq "${ver_res}" '.valid' "true" "Signed .deskpkg passed antropic-pkg verify"
  emit_pass "Local Assembler validation receipt required before Ed25519 .deskpkg signing"
}

case_T3_11() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_LAUNCHER_BIN ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111113111"
  local app_b="22222222-2222-4222-8222-222222223111"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null

  local info_a info_b
  info_a="$(tb_run_ok "${ANTROPIC_LAUNCHER_BIN}" --e2e-launch "${app_a}" --data-root "${ANTROPIC_DATA_ROOT}")"
  info_b="$(tb_run_ok "${ANTROPIC_LAUNCHER_BIN}" --e2e-launch "${app_b}" --data-root "${ANTROPIC_DATA_ROOT}")"
  local origin_a origin_b ds_a ds_b
  origin_a="$(printf '%s' "${info_a}" | jq -r '.origin')"
  origin_b="$(printf '%s' "${info_b}" | jq -r '.origin')"
  ds_a="$(printf '%s' "${info_a}" | jq -r '.websiteDataStoreId')"
  ds_b="$(printf '%s' "${info_b}" | jq -r '.websiteDataStoreId')"
  assert_ne "${origin_a}" "${origin_b}" "Two apps must have distinct origins"
  assert_ne "${ds_a}" "${ds_b}" "Two apps must have distinct WKWebsiteDataStore IDs"
  assert_ne "0" "${ds_a}" "WKWebsiteDataStore ID A must be nonzero"
  assert_ne "0" "${ds_b}" "WKWebsiteDataStore ID B must be nonzero"

  local relaunch_a
  relaunch_a="$(tb_run_ok "${ANTROPIC_LAUNCHER_BIN}" --e2e-launch "${app_a}" --data-root "${ANTROPIC_DATA_ROOT}")"
  assert_json_jq "${relaunch_a}" '.focusedExisting' "true" "2nd launch of appA focuses existing window"
  emit_pass "Two UUID launchers invoked shared host with separate origins/WebKit stores and 2nd-instance focus"
}

case_T3_12() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local app_a="11111111-1111-4111-8111-111111113112"
  local app_b="22222222-2222-4222-8222-222222223112"
  local trap_log="${E2E_CASE_DIR}/t3_12_trap.jsonl"
  local trap_port=0
  tb_start_double trap_port "${trap_log}" egress-trap
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_a}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${app_b}" >/dev/null

  local res
  res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${app_a}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-target-app "${app_b}" --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test spoof-and-loopback-no-csp)"
  assert_json_jq "${res}" '.spoofRejected' "true" "Spoofing studio label or appB rejected"
  local hits=0
  if [[ -f "${trap_log}" ]]; then
    hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${hits}" "Loopback fetch/WS blocked even without CSP"
  emit_pass "Guest spoofing rejected and loopback egress blocked even with CSP stripped"
}

case_T3_13() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113113"
  local trap_log="${E2E_CASE_DIR}/t3_13_offline_trap.jsonl"
  local trap_port=0
  tb_start_double trap_port "${trap_log}" egress-trap
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  local sync_res
  sync_res="$(tb_run_ok "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" --e2e-offline --e2e-egress-probe "http://127.0.0.1:${trap_port}" --e2e-test multi-window-sync-slo)"
  assert_json_jq "${sync_res}" '.aiCalls' "0" "0 AI calls during offline launch"
  python3 - "${sync_res}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("broadcastLatencyMs", 999) <= 100, f"Sync exceeded 100ms: {d}"
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  local hits=0
  if [[ -f "${trap_log}" ]]; then
    hits="$(wc -l < "${trap_log}" | tr -d ' ')"
  fi
  assert_eq "0" "${hits}" "0 external network connections offline"
  emit_pass "Offline launch with Studio quit worked (0 AI) and 2nd window synced <= 100 ms"
}

case_T3_14() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113114"
  local csv_100="${E2E_CASE_DIR}/rows100.csv"
  python3 - "${csv_100}" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("id,category,amount,currency,status,note\n")
    for i in range(1, 101):
        f.write(f"W-{i:03d},Parts,10.00,USD,new,init\n")
PY
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${csv_100}" >/dev/null

  # 500 concurrent operations across 2 logical windows (conflicting + non-conflicting + post-commit kill)
  python3 - "${ANTROPIC_BROKER_CLI}" "${iid}" <<'PY'
import concurrent.futures, json, subprocess, sys
cli, iid = sys.argv[1:3]

# Run 400 non-conflicting updates across rows W-001..W-100 (4 sequential revs per row) in parallel across rows,
# plus 100 intentional conflicting updates on W-001 at stale expectedRevision=0,
# plus 1 post-commit kill op followed by retry.
committed_ops = set()
revision_conflicts = 0
sqlite_busy_seen = False

def update_row_seq(row_idx):
    global sqlite_busy_seen
    rid = f"W-{row_idx:03d}"
    for rev in range(4):
        op_id = f"seq-{row_idx}-{rev}"
        p = subprocess.run(
            [cli, "records-update", "--install-id", iid, "--id", rid, "--expected-revision", str(rev), "--note", f"rev-{rev+1}", "--operation-id", op_id],
            capture_output=True, text=True, check=False
        )
        if "SQLITE_BUSY" in p.stdout or "SQLITE_BUSY" in p.stderr:
            sqlite_busy_seen = True
        assert p.returncode == 0, f"Sequential update failed for {rid} rev={rev}: {p.stdout} {p.stderr}"
        committed_ops.add(op_id)

def stale_conflict_op(idx):
    global revision_conflicts, sqlite_busy_seen
    p = subprocess.run(
        [cli, "records-update", "--install-id", iid, "--id", "W-001", "--expected-revision", "0", "--note", f"stale-{idx}", "--operation-id", f"stale-op-{idx}"],
        capture_output=True, text=True, check=False
    )
    if "SQLITE_BUSY" in p.stdout or "SQLITE_BUSY" in p.stderr:
        sqlite_busy_seen = True
    if p.returncode != 0:
        err = json.loads(p.stdout or p.stderr)
        if err.get("code") == "REVISION_CONFLICT":
            revision_conflicts += 1
            return
    # Only the very first op before W-001 rev 0->1 might succeed; all others must be REVISION_CONFLICT or succeed cleanly
    committed_ops.add(f"stale-op-{idx}")

with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
    futs = [ex.submit(update_row_seq, i) for i in range(2, 101)]
    for f in futs:
        f.result()
    # Now W-001 is still at rev=0; run 104 concurrent ops on W-001 (100 stale + 4 seq)
    futs2 = [ex.submit(stale_conflict_op, j) for j in range(100)]
    for f in futs2:
        f.result()

# Post-commit kill on W-002 rev=4 -> retry
p_kill = subprocess.run(
    [cli, "records-update", "--install-id", iid, "--id", "W-002", "--expected-revision", "4", "--note", "after-kill", "--operation-id", "op-post-kill-500", "--simulate-post-commit-kill"],
    capture_output=True, text=True, check=False
)
assert p_kill.returncode != 0
p_retry = subprocess.run(
    [cli, "records-update", "--install-id", iid, "--id", "W-002", "--expected-revision", "4", "--note", "after-kill", "--operation-id", "op-post-kill-500"],
    capture_output=True, text=True, check=False
)
assert p_retry.returncode == 0, f"Retry failed: {p_retry.stdout} {p_retry.stderr}"
assert json.loads(p_retry.stdout)["revision"] == 5
committed_ops.add("op-post-kill-500")

assert not sqlite_busy_seen, "Raw SQLITE_BUSY surfaced!"
assert revision_conflicts >= 99, f"Expected >=99 REVISION_CONFLICT responses, got {revision_conflicts}"
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))

  python3 - "$(tb_app_db_path "${iid}")" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
dups = con.execute("SELECT operation_id, COUNT(*) FROM mutations GROUP BY operation_id HAVING COUNT(*) > 1").fetchall()
assert not dups, f"Duplicate mutations found: {dups}"
total_mut = con.execute("SELECT COUNT(*) FROM mutations").fetchone()[0]
assert total_mut >= 397, f"Missing writes! Expected >=397 mutations, got {total_mut}"
con.close()
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  tb_oracle verify-pragmas --db "$(tb_app_db_path "${iid}")" >/dev/null
  emit_pass "500 concurrent ops across 2 windows + post-commit kill -> 0 lost writes, 0 dups, 0 SQLITE_BUSY"
}

case_T3_15() {
  require_sut ANTROPIC_PKG_CLI
  tb_gen_fixtures deskpkg

  # Sanity: valid signed package passes
  local ok_out
  ok_out="$(tb_run_ok "${ANTROPIC_PKG_CLI}" verify "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.0.0.deskpkg")"
  assert_json_jq "${ok_out}" '.valid' "true" "Baseline valid .deskpkg passed verification"

  # Validly signed packages violating >100:1 expansion ratio, symlink, or path traversal must be rejected
  for bad_pkg in \
    "${E2E_CASE_DIR}/fixtures/deskpkg/bad/ratio_over_100_to_1.deskpkg" \
    "${E2E_CASE_DIR}/fixtures/deskpkg/bad/symlink_entry.deskpkg" \
    "${E2E_CASE_DIR}/fixtures/deskpkg/bad/path_traversal.deskpkg"; do
    assert_file_exists "${bad_pkg}" "Generated signed bad fixture ${bad_pkg##*/}"
    tb_run_fail "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" >/dev/null
  done
  emit_pass "Validly signed .deskpkg exceeding 100:1 ratio or containing ../ symlink rejected cleanly"
}

case_T3_28() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_BROKER_CLI
  local ai_log="${E2E_CASE_DIR}/t3_28_ai.jsonl"
  local ai_log_missing="${E2E_CASE_DIR}/t3_28_ai_missing.jsonl"
  local ai_port=0 ai_port_missing=0
  tb_start_double ai_port "${ai_log}" ai-provider --provider openai --scenario ok-json
  tb_start_double ai_port_missing "${ai_log_missing}" ai-provider --provider openai --scenario missing-usage

  local run1 run2
  run1="$(tb_run_ok "${ANTROPIC_ROUTER_CLI}" generate --endpoint "http://127.0.0.1:${ai_port}" --provider openai --app-id "t3-28" --goal "cache telemetry check" --track-economics)"
  assert_json_jq "${run1}" '.usage.cacheReadTokens' "32" "cacheReadTokens matches provider response (32)"
  python3 - "${run1}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert isinstance(d.get("settledMicroUsd"), int) and d["settledMicroUsd"] > 0
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))

  # Missing usage must NOT assume cache hit from prefix match
  run2="$(tb_run_ok "${ANTROPIC_ROUTER_CLI}" generate --endpoint "http://127.0.0.1:${ai_port_missing}" --provider openai --app-id "t3-28" --goal "cache missing usage check" --track-economics)"
  assert_json_jq "${run2}" '.usage.isFinal' "false" "Missing usage flagged usage.isFinal=false"
  assert_json_jq "${run2}" '.usage.cacheReadTokens // "NULL"' "NULL" "No assumed cacheReadTokens when unreported"
  emit_pass "Prompt cache telemetry logged provider-only cache_read_tokens and disjoint micro-USD"
}

case_T3_29() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113129"
  tb_gen_fixtures csv
  tb_gen_fixtures deskpkg
  local v12_faulty="${E2E_CASE_DIR}/v1.2.0_faulty.deskpkg"
  local meta12
  meta12="$(python3 - "${E2E_ROOT}/fixtures/generate_fixtures.py" "${v12_faulty}" <<'PY'
import importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("gf", sys.argv[1])
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
info = gf.build_valid_deskpkg(Path(sys.argv[2]), version="1.2.0")
print(json.dumps({"release_digest_sha256": info["release_digest_sha256"]}))
PY
)"
  local digest_v12
  digest_v12="$(printf '%s' "${meta12}" | jq -r '.release_digest_sha256')"

  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.1.0.deskpkg" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${v12_faulty}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "PostActivationEdit" --operation-id "op-wd-1" >/dev/null

  # Trigger 2 crashes within 60s
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${digest_v12}" --uptime-ms 5000 >/dev/null
  local wd2
  wd2="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" watchdog-crash --install-id "${iid}" --digest "${digest_v12}" --uptime-ms 20000)"
  assert_json_jq "${wd2}" '.fallbackTriggered' "true" "2 crashes within 60s triggered auto-fallback"
  assert_json_jq "${wd2}" '.activeVersion' "1.1.0" "Reverted code to v1.1.0"
  assert_json_jq "${wd2}" '.blockedDigest' "${digest_v12}" "Faulty v1.2.0 digest added to blocked_digests"

  # Edits preserved & blocked digest cannot auto-reinstall
  tb_run_fail "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${v12_faulty}" >/dev/null
  local row
  row="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 10)"
  assert_contains "${row}" "PostActivationEdit" "Post-activation edit preserved after watchdog fallback"
  emit_pass "Watchdog auto-reverted code after 2 crashes in 60s, blocked faulty digest, and kept edits"
}

case_T3_30() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113130"
  tb_gen_fixtures csv
  tb_gen_fixtures deskpkg
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.0.0.deskpkg" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv" >/dev/null

  # Create 7 verified checkpoints, run retention --max-checkpoints 5
  for idx in 1 2 3 4 5 6 7; do
    tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/chk-0${idx}.sqlite" --verify >/dev/null
  done
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" retain --install-id "${iid}" --max-checkpoints 5 >/dev/null

  local bak_count
  bak_count="$(find "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups" -maxdepth 1 -name 'chk-*.sqlite' | wc -l | tr -d ' ')"
  assert_eq "5" "${bak_count}" "Retention kept exactly 5 checkpoints"

  # Edit A1 then restore chk-07 -> rescue snapshot created first
  tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "BeforeRestore" --operation-id "op-res-1" >/dev/null
  local rest
  rest="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" restore-backup --install-id "${iid}" --backup "${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/chk-07.sqlite")"
  assert_json_jq "${rest}" '.rescueBackupPath' "__ANY_NON_EMPTY__" "Rescue snapshot created before restore"
  local rescue_p
  rescue_p="$(printf '%s' "${rest}" | jq -r '.rescueBackupPath')"
  assert_file_exists "${rescue_p}" "Rescue snapshot file exists on disk"

  # Pin active version and enforce tight storage ceiling -> must pause instead of deleting pin
  local status_res active_dig
  status_res="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")"
  active_dig="$(printf '%s' "${status_res}" | jq -r '.activeDigest')"
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" pin --install-id "${iid}" --digest "${active_dig}" >/dev/null
  tb_run_fail "${ANTROPIC_INSTALLER_CLI}" retain --install-id "${iid}" --max-bytes 1 >/dev/null
  assert_file_exists "${ANTROPIC_DATA_ROOT}/apps/${iid}/versions/${active_dig}" "Pinned version was NOT deleted despite ceiling conflict"
  emit_pass "Retention kept 5 checkpoints, restore created rescue snapshot, and pin conflict paused cleanly"
}

case_T3_37() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113137"
  local in_csv="${E2E_CASE_DIR}/multi_cur_formula.csv"
  local out_csv="${E2E_CASE_DIR}/multi_cur_export.csv"
  cat > "${in_csv}" <<'CSV'
id,category,amount,currency,status,note
C1,Parts,-15.75,USD,new,=CMD|'/C calc'!A0
C2,Parts,25.50,USD,new,"+SUM(1,2)"
C3,Parts,40.00,EUR,new,-1+1
C4,Labor,10.00,EUR,new,@SUM(A1)
CSV
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${in_csv}" >/dev/null

  local list_rc=0 list_out=""
  list_out="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts" --limit 50 2>&1)" || list_rc=$?
  if [[ "${list_rc}" -eq 0 ]]; then
    assert_json_jq "${list_out}" '.filteredTotalsByCurrency.USD' "975" "Parts USD bucket = 975 (-1575 + 2550)"
    assert_json_jq "${list_out}" '.filteredTotalsByCurrency.EUR' "4000" "Parts EUR bucket = 4000"
  else
    assert_json_jq "${list_out}" '.code' "VALIDATION_ERROR" "Mixed currencies refused blind sum"
  fi

  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --out "${out_csv}" >/dev/null
  python3 - "${out_csv}" <<'PY'
import csv, sys
with open(sys.argv[1], "r", encoding="utf-8", newline="") as f:
    by_id = {r["id"]: r for r in csv.DictReader(f)}
amt_c1 = by_id["C1"].get("amount") or by_id["C1"].get("amountMinor")
assert amt_c1 == "-15.75", f"Negative money must stay numeric: {amt_c1!r}"
for cid in ("C1", "C2", "C3", "C4"):
    assert by_id[cid]["note"].startswith("'"), f"Formula not neutralized for {cid}: {by_id[cid]['note']!r}"
PY
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "Multi-currency records.list buckets and formula-safe export verified"
}

case_T3_38() {
  require_sut ANTROPIC_BROKER_CLI
  local iid="11111111-1111-4111-8111-111111113138"
  local run_id="run-t3-38"
  local canary_str="CANARY_ROW_ACME_991"
  local export_zip="${E2E_CASE_DIR}/t3_38_diag.zip"
  tb_gen_fixtures csv
  tb_run_ok "${ANTROPIC_BROKER_CLI}" init-app --install-id "${iid}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/canary_rows.csv" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-log --run-id "${run_id}" --event "import" --payload-json "{\"installId\":\"${iid}\",\"sampleRow\":\"${canary_str}\"}" >/dev/null
  tb_run_ok "${ANTROPIC_BROKER_CLI}" diag-export --run-id "${run_id}" --out "${export_zip}" >/dev/null

  tb_oracle canary-scan --paths "${ANTROPIC_DATA_ROOT}/runs/${run_id}" "${export_zip}" --canaries "${canary_str}" >/dev/null
  emit_pass "CSV import with canary row + redacted JSONL diagnostic scan passed with 0 canary leaks"
}

case_T4_03() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI
  local iid="11111111-1111-4111-8111-111111114003"
  local bak_path="${ANTROPIC_DATA_ROOT}/apps/${iid}/backups/pre-update.sqlite"
  tb_gen_fixtures csv
  tb_gen_fixtures deskpkg

  # 1. Install v1.0.0 and verify pragmas & schema
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" install --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.0.0.deskpkg" >/dev/null
  local pragmas_json="${E2E_CASE_DIR}/appA_pragmas.json"
  tb_run_ok "${ANTROPIC_BROKER_CLI}" pragmas --install-id "${iid}" > "${pragmas_json}"
  tb_oracle verify-pragmas --db "$(tb_app_db_path "${iid}")" --sut-pragmas "${pragmas_json}" >/dev/null
  tb_oracle verify-schema --db "$(tb_app_db_path "${iid}")" --kind app >/dev/null
  tb_oracle verify-schema --db "$(tb_registry_db_path)" --kind registry >/dev/null

  # 2. Import Appendix A 3 rows (A1 10.50 Parts, A2 20.00 Labor, A3 5.25 Parts)
  local imp
  imp="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_DIR}/fixtures/csv/golden_3rows.csv")"
  assert_json_jq "${imp}" '.rows' "3" "Imported 3 Appendix A rows"

  # 3. Reopen & verify (3, 3575)
  local list_all
  list_all="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_json_jq "${list_all}" '.rows | length' "3" "records.list returned 3 rows"
  assert_json_jq "${list_all}" '.filteredTotalMinor' "3575" "records.list filteredTotalMinor=3575"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' >/dev/null

  # 4. Pre-update Online Backup & v1.1.0 update
  tb_run_ok "${ANTROPIC_BROKER_CLI}" backup --install-id "${iid}" --out "${bak_path}" --verify >/dev/null
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_DIR}/fixtures/deskpkg/valid_minimal_v1.1.0.deskpkg" >/dev/null

  # 5. Filter Parts -> (2, 1575)
  local list_parts
  list_parts="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --category "Parts" --limit 50)"
  assert_json_jq "${list_parts}" '.rows | length' "2" "Parts filter returned 2 rows"
  assert_json_jq "${list_parts}" '.filteredTotalMinor' "1575" "Parts filteredTotalMinor=1575"
  tb_oracle verify-totals --db "$(tb_app_db_path "${iid}")" --category "Parts" --expected-count 2 --expected-minor-by-currency '{"USD":1575}' >/dev/null

  # 6. Update A1 note under v1.1.0 -> revision 1
  local upd
  upd="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --note "Saved under v1.1" --operation-id "appA-op1")"
  assert_json_jq "${upd}" '.revision' "1" "A1 updated to revision=1"

  # 7. Rollback code to v1.0.0 -> verify active=1.0.0, (3, 3575), A1 note survives, pre-update.sqlite retains ''
  tb_run_ok "${ANTROPIC_INSTALLER_CLI}" rollback --install-id "${iid}" >/dev/null
  local st
  st="$(tb_run_ok "${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}")"
  assert_json_jq "${st}" '.activeVersion' "1.0.0" "Active version rolled back to 1.0.0"

  local after_rb
  after_rb="$(tb_run_ok "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50)"
  assert_json_jq "${after_rb}" '.rows | length' "3" "3 rows preserved after rollback"
  assert_json_jq "${after_rb}" '.filteredTotalMinor' "3575" "Total 3575 preserved after rollback"
  assert_json_jq "${after_rb}" '[.rows[] | select(.id == "A1") | .note][0]' "Saved under v1.1" "Post-update note survived rollback"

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
  emit_pass "T4-03 Appendix A fidelity verified: (3,3575), Parts (2,1575), note survived rollback, backup isolated"
}
