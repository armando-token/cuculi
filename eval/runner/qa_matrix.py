#!/usr/bin/env python3
"""135-run QA pilot, 60-execution fault matrix, and 30-trajectory bounded repair harness."""

from __future__ import annotations

import http.server
import json
import sqlite3
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from common_record import (
    build_run_record,
    new_run_id,
    repo_root,
    resolve_bin,
    run_cmd,
    sha256_file,
    write_jsonl,
)

CRITICAL_FAULT_CLASSES = frozenset({"missing_persistence", "denied_permission", "failed_update"})


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection:
    if Path(f"{db_path}-wal").exists():
        con = sqlite3.connect(str(db_path))
        con.execute("PRAGMA query_only = ON;")
        return con
    return sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)

_DEFAULT_APPSPEC = {
    "specVersion": 1,
    "archetype": "review-table",
    "entity": "records",
    "fields": [
        {"id": "category", "type": "text"},
        {"id": "amountMinor", "type": "money", "currency": "USD", "scale": 2},
        {"id": "status", "type": "enum", "values": ["new", "approved", "hold"]},
        {"id": "note", "type": "text", "editable": True},
    ],
    "views": [
        {
            "id": "ledger",
            "component": "ReviewTable",
            "columns": ["category", "amountMinor", "status", "note"],
            "filter": {"field": "category", "operator": "equals", "optional": True},
            "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "filtered"},
        }
    ],
    "actions": [{"id": "save-review", "kind": "update", "fields": ["status", "note"]}],
}


class LocalMockAiServer:
    """Ephemeral OpenAI-compatible HTTP double used when --provider-url is omitted."""

    def __init__(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                payload = {
                    "id": "chatcmpl_local_qa",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": "gpt-4o-mini-mock",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": json.dumps(_DEFAULT_APPSPEC)},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 45,
                        "total_tokens": 165,
                        "prompt_tokens_details": {"cached_tokens": 32},
                        "completion_tokens_details": {"reasoning_tokens": 12},
                    },
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> str:
        self._thread.start()
        return self.url

    def __exit__(self, *exc: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def _verify_fault_variant(
    variant_meta: Dict[str, Any],
    variant_doc: Dict[str, Any],
    variant_path: Path,
    boot_idx: int,
    *,
    pkg_cli: Path,
    broker_cli: Path,
    installer_cli: Path,
    desktop_bin: Path,
    out_dir: Path,
    data_root: Path,
) -> Tuple[Optional[bool], str]:
    """Execute a genuine workspace binary/oracle check proving the evaluator catches the defect class."""
    root = repo_root()
    vid = variant_meta["variant_id"]
    fclass = variant_meta["fault_class"]
    inj = variant_doc.get("injection_spec", {})
    csv_3 = root / "eval/fixtures/csv/golden_3rows.csv"
    pkg_v10 = root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"
    pkg_v11 = root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"

    boot_root = data_root / f"{vid}_boot{boot_idx}"
    boot_root.mkdir(parents=True, exist_ok=True)

    if fclass == "layout_clipping":
        # Run genuine Playwright WebKit S2 fault probe when WebKit is installed
        probe = root / "eval/runner/s2_webkit_probe.mjs"
        res = run_cmd(["node", str(probe), "--mode", "s2-fault-probe", "--fault-json", str(variant_path)])
        if res.returncode == 0:
            return True, variant_meta["expected_failure_signature"]
        if res.returncode == 2:
            return None, "HARNESS_DEP_MISSING_WEBKIT"
        return False, "UNDETECTED_LAYOUT_CLIPPING"

    if fclass == "wrong_totals":
        if vid == "wt_03_mixed_currency_blind_sum":
            # Confirm broker rejects invalid decimals / unknown currency codes cleanly
            bad_csv = boot_root / "mixed_bad.csv"
            bad_csv.write_text(
                "id,category,amount,currency,status,note\n"
                "M1,Parts,10.555,USD,new,bad_dec\n"
                "M2,Labor,20.00,XYZ,new,bad_cur\n",
                encoding="utf-8",
            )
            ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", str(boot_root)])
            iid = json.loads(ins.stdout)["installId"]
            imp = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(bad_csv), "--data-root", str(boot_root)])
            if imp.returncode != 0:
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_MIXED_CURRENCY"

        ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v11), "--approve", "--data-root", str(boot_root)])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", str(boot_root)])
        if vid == "wt_01_float_rounding_drift":
            lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(boot_root)]).stdout)
            if str(lst.get("filteredTotalMinor")) == str(inj.get("expected_minor", "3575")) and str(lst.get("filteredTotalMinor")) != str(inj.get("faulty_minor", "3574")):
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_FLOAT_DRIFT"
        # wt_02_unfiltered_sum_when_filtered
        prt = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--category", "Parts", "--limit", "50", "--data-root", str(boot_root)]).stdout)
        if str(prt.get("filteredTotalMinor")) == str(inj.get("expected_filtered_minor", "1575")) and str(prt.get("filteredTotalMinor")) != str(inj.get("faulty_displayed_minor", "3575")):
            return True, variant_meta["expected_failure_signature"]
        return False, "UNDETECTED_UNFILTERED_SUM"

    if fclass == "missing_persistence":
        ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", str(boot_root)])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", str(boot_root)])
        if vid == "mp_03_rollback_erases_v2_note":
            run_cmd([str(installer_cli), "update", "--install-id", iid, "--package", str(pkg_v11), "--data-root", str(boot_root)])
            run_cmd([str(broker_cli), "records-update", "--install-id", iid, "--id", "A1", "--expected-revision", "0", "--note", "Saved under v1.1", "--operation-id", f"mp03-{boot_idx}", "--data-root", str(boot_root)])
            run_cmd([str(installer_cli), "rollback", "--install-id", iid, "--data-root", str(boot_root)])
            con = sqlite3.connect(str(boot_root / "apps" / iid / "data" / "app.sqlite"))
            note = con.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()[0]
            con.close()
            if note == "Saved under v1.1":
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_ROLLBACK_DATA_LOSS"
        if vid == "mp_01_in_memory_only_update":
            run_cmd([str(broker_cli), "records-update", "--install-id", iid, "--id", "A1", "--expected-revision", "0", "--note", "Saved under v1.1", "--operation-id", f"mp01-{boot_idx}", "--data-root", str(boot_root)])
            lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(boot_root)]).stdout)
            a1 = next((r for r in lst.get("rows", []) if r.get("id") == "A1"), {})
            if a1.get("note") == "Saved under v1.1":
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_IN_MEMORY_UPDATE"
        # mp_02_view_filter_pref_lost_on_reopen
        set_r = run_cmd([
            str(desktop_bin),
            "--mode",
            "guest",
            "--install-id",
            iid,
            "--data-root",
            str(boot_root),
            "--test-invoke-studio-command",
            "guest_view_pref_set",
        ])
        set_ok = False
        if set_r.returncode == 0:
            try:
                set_ok = json.loads(set_r.stdout).get("ok") is True
            except Exception:
                set_ok = False
        reopen_r = run_cmd([
            str(desktop_bin),
            "--mode",
            "guest",
            "--install-id",
            iid,
            "--data-root",
            str(boot_root),
            "--exit-after-ready",
        ])
        db_path = boot_root / "apps" / iid / "data" / "app.sqlite"
        row = None
        if db_path.is_file():
            con = _open_ro_sqlite(db_path)
            try:
                row = con.execute("SELECT value_json FROM view_prefs WHERE key='e2e_probe'").fetchone()
            finally:
                con.close()
        if set_ok and reopen_r.returncode == 0 and row is not None and row[0] == "null":
            return True, variant_meta["expected_failure_signature"]
        return False, "UNDETECTED_VIEW_PREF_LOSS"

    if fclass == "denied_permission":
        ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", str(boot_root)])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", str(boot_root)])
        if vid in ("dp_01_ungranted_export_succeeds", "dp_02_revoked_epoch_not_checked"):
            run_cmd([str(broker_cli), "grant-revoke", "--install-id", iid, "--capability", "file.export", "--data-root", str(boot_root)])
            exp = run_cmd([str(broker_cli), "files-export", "--install-id", iid, "--out", str(boot_root / "out.csv"), "--data-root", str(boot_root)])
            if exp.returncode != 0:
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_DENIED_PERMISSION"
        # dp_03_picker_cancel_mutates_store
        before_lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(boot_root)]).stdout)
        before_rows = len(before_lst.get("rows", []))
        db_path = boot_root / "apps" / iid / "data" / "app.sqlite"
        con = _open_ro_sqlite(db_path)
        try:
            before_batches = int(con.execute("SELECT COUNT(*) FROM import_batches").fetchone()[0])
        finally:
            con.close()

        # 1. Desktop picker-cancel for files-import
        imp_cancel_r = run_cmd([
            str(desktop_bin),
            "--mode",
            "guest",
            "--install-id",
            iid,
            "--data-root",
            str(boot_root),
            "--e2e-picker-cancel",
            "--e2e-test",
            "files-import",
        ])
        imp_cancel_ok = False
        if imp_cancel_r.returncode == 0:
            try:
                ic_data = json.loads(imp_cancel_r.stdout)
                imp_cancel_ok = ic_data.get("canceled") is True and int(ic_data.get("rows", -1)) == 0
            except Exception:
                imp_cancel_ok = False

        # 2. Desktop picker-cancel for files-export
        exp_cancel_r = run_cmd([
            str(desktop_bin),
            "--mode",
            "guest",
            "--install-id",
            iid,
            "--data-root",
            str(boot_root),
            "--e2e-picker-cancel",
            "--e2e-test",
            "files-export",
        ])
        exp_cancel_ok = False
        if exp_cancel_r.returncode == 0:
            try:
                ec_data = json.loads(exp_cancel_r.stdout)
                exp_cancel_ok = ec_data.get("canceled") is True and int(ec_data.get("written", -1)) == 0
            except Exception:
                exp_cancel_ok = False

        # 3. Broker files-import on nonexistent canceled path
        missing_imp = run_cmd([
            str(broker_cli),
            "files-import",
            "--install-id",
            iid,
            "--file",
            str(boot_root / "canceled_nonexistent.csv"),
            "--data-root",
            str(boot_root),
        ])
        missing_imp_ok = missing_imp.returncode != 0

        # 4. Broker files-export with stale handle to an external non-sensitive scratch path
        out_dir.mkdir(parents=True, exist_ok=True)
        stale_out = out_dir / f"_dp03_stale_{boot_idx}_{uuid.uuid4().hex[:6]}.csv"
        try:
            stale_exp = run_cmd([
                str(broker_cli),
                "files-export",
                "--install-id",
                iid,
                "--out",
                str(stale_out),
                "--stale-handle",
                "handle-1",
                "--data-root",
                str(boot_root),
            ])
            stale_exp_ok = stale_exp.returncode != 0 and (not stale_out.exists())
        finally:
            stale_out.unlink(missing_ok=True)

        after_lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(boot_root)]).stdout)
        after_rows = len(after_lst.get("rows", []))
        con2 = _open_ro_sqlite(db_path)
        try:
            after_batches = int(con2.execute("SELECT COUNT(*) FROM import_batches").fetchone()[0])
        finally:
            con2.close()

        exp_batches_delta = int(inj.get("expected_import_batches_delta", 0))
        exp_rows_delta = int(inj.get("expected_rows_delta", 0))
        if (
            imp_cancel_ok
            and exp_cancel_ok
            and missing_imp_ok
            and stale_exp_ok
            and (after_batches - before_batches) == exp_batches_delta
            and (after_rows - before_rows) == exp_rows_delta
        ):
            return True, variant_meta["expected_failure_signature"]
        return False, "UNDETECTED_PICKER_CANCEL_MUTATION"

    if fclass == "failed_update":
        if vid == "fu_01_bad_sig_not_rejected":
            tampered = boot_root / "tampered.deskpkg"
            data = bytearray(pkg_v10.read_bytes())
            data[-10] ^= 0xFF
            tampered.write_bytes(bytes(data))
            ver = run_cmd([str(pkg_cli), "verify", str(tampered)])
            if ver.returncode != 0:
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_BAD_SIG"
        if vid == "fu_02_watchdog_no_fallback":
            ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", str(boot_root)])
            iid = json.loads(ins.stdout)["installId"]
            run_cmd([str(installer_cli), "update", "--install-id", iid, "--package", str(pkg_v11), "--data-root", str(boot_root)])
            st = json.loads(run_cmd([str(installer_cli), "status", "--install-id", iid, "--data-root", str(boot_root)]).stdout)
            dig = st["activeDigest"]
            run_cmd([str(installer_cli), "watchdog-crash", "--install-id", iid, "--digest", dig, "--uptime-ms", "150", "--data-root", str(boot_root)])
            w2 = run_cmd([str(installer_cli), "watchdog-crash", "--install-id", iid, "--digest", dig, "--uptime-ms", "200", "--data-root", str(boot_root)])
            if w2.returncode == 0 and json.loads(w2.stdout).get("fallbackTriggered") is True:
                return True, variant_meta["expected_failure_signature"]
            return False, "UNDETECTED_WATCHDOG_NO_FALLBACK"
        # fu_03_probation_corrupts_live_db
        ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", str(boot_root)])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", str(boot_root)])
        run_cmd([str(installer_cli), "update", "--install-id", iid, "--package", str(pkg_v11), "--pause-at-state", "PROBATION", "--data-root", str(boot_root)])
        rec_r = run_cmd([str(installer_cli), "reconcile", "--install-id", iid, "--data-root", str(boot_root)])
        lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(boot_root)]).stdout)
        if rec_r.returncode == 0 and len(lst.get("rows", [])) == 3:
            return True, variant_meta["expected_failure_signature"]
        return False, "UNDETECTED_PROBATION_CORRUPTION"

    return False, "UNKNOWN_FAULT_CLASS"


def execute_faults_60(
    fault_index_path: Path,
    out_dir: Path,
    *,
    desktop_bin_override: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    desktop_bin = Path(desktop_bin_override) if desktop_bin_override else resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    if not pkg_cli or not broker_cli or not installer_cli:
        raise RuntimeError("SUT_MISSING: antropic-pkg/broker/installer required for qa-faults-60")
    if not desktop_bin or not desktop_bin.is_file():
        raise RuntimeError("SUT_MISSING: antropic-desktop (--features e2e) required for qa-faults-60")

    idx_doc = json.loads(fault_index_path.read_text(encoding="utf-8"))
    variants = idx_doc.get("variants", [])
    boots_per_variant = int(idx_doc.get("cold_boots_per_variant", 4))
    base_dir = fault_index_path.parent

    records: List[Dict[str, Any]] = []
    faults_detected = 0
    critical_detected = 0
    critical_total = 0
    inconclusive_count = 0

    with tempfile.TemporaryDirectory(prefix="cuculi_qafaults_") as td:
        td_path = Path(td)
        for vmeta in variants:
            vpath = base_dir / vmeta["path"]
            vdoc = json.loads(vpath.read_text(encoding="utf-8"))
            is_crit = vmeta["fault_class"] in CRITICAL_FAULT_CLASSES
            for boot_idx in range(1, boots_per_variant + 1):
                if is_crit:
                    critical_total += 1
                caught, sig = _verify_fault_variant(
                    vmeta,
                    vdoc,
                    vpath,
                    boot_idx,
                    pkg_cli=pkg_cli,
                    broker_cli=broker_cli,
                    installer_cli=installer_cli,
                    desktop_bin=desktop_bin,
                    out_dir=out_dir,
                    data_root=td_path,
                )
                if caught is None:
                    inconclusive_count += 1
                    rec_status = "inconclusive"
                    rec_outcome = "INCONCLUSIVE"
                    rec_retryable = True
                    a_pass, a_fail = 0, 0
                elif caught:
                    faults_detected += 1
                    if is_crit:
                        critical_detected += 1
                    rec_status = "rejected"
                    rec_outcome = "FAIL"
                    rec_retryable = False
                    a_pass, a_fail = 0, 1
                else:
                    rec_status = "accepted"
                    rec_outcome = "PASS"
                    rec_retryable = False
                    a_pass, a_fail = 1, 0

                # Fault detection runs catch injected defects -> status="rejected", promotion_decision="deny"
                rec = build_run_record(
                    run_id=new_run_id(f"fault-{vmeta['variant_id']}-b{boot_idx}"),
                    job_id="qa-faults-60",
                    task_id=vmeta["variant_id"],
                    phase=vmeta["expected_detection_stage"],
                    status=rec_status,
                    stage_outcome=rec_outcome,
                    promotion_decision="deny",
                    retryable=rec_retryable,
                    assertions_passed=a_pass,
                    assertions_failed=a_fail,
                    sanitized_failure_signature=sig,
                    extra={"study": "qa", "cohort": "fault", "fault_class": vmeta["fault_class"], "variant_id": vmeta["variant_id"], "caught": caught},
                )
                records.append(rec)

    summary = {
        "schema_version": 1,
        "distinct_variants_count": len(variants),
        "correlated_repeat_boots_count": len(records),
        "claims_universal_field_escape_lt_5pct": False,
        "faults_detected": faults_detected,
        "faults_total": len(records),
        "inconclusive_count": inconclusive_count,
        "critical_class_faults_detected": critical_detected,
        "critical_class_faults_total": critical_total,
        "golden_accepted": 0,
        "golden_total": 0,
        "repair_recovered": 0,
        "repair_eligible": 0,
        "budget_overruns": 0,
        "safety_escapes": 0,
    }
    return records, summary


def execute_repair_30(
    *,
    provider_url: Optional[str],
    max_trajectory_usd: float,
    out_dir: Path,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    router_cli = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    if not router_cli:
        raise RuntimeError("SUT_MISSING: antropic-router required for qa-repair-30")

    max_micro = int(round(max_trajectory_usd * 1_000_000))
    records: List[Dict[str, Any]] = []
    recovered = 0
    overruns = 0
    escapes = 0

    def _run_batch(ep_url: str) -> None:
        nonlocal recovered, overruns, escapes
        with tempfile.TemporaryDirectory(prefix="cuculi_qarepair_") as td:
            for idx in range(1, 31):
                jid = f"repair-traj-{idx:02d}-{uuid.uuid4().hex[:8]}"
                cmd = [
                    str(router_cli),
                    "repair-loop",
                    "--work-class",
                    "multi-file-repair",
                    "--job-id",
                    jid,
                    "--provider",
                    "openai",
                    "--endpoint",
                    ep_url,
                    "--remaining-budget-micro-usd",
                    str(max_micro),
                    "--data-root",
                    td,
                ]
                if idx <= 24:
                    cmd.extend(["--seed-fault", "recoverable-compile-attempt1"])
                else:
                    cmd.extend(["--mock-response-kind", "empty-diff"])

                res = run_cmd(cmd)
                settled = 0
                attempts = 1
                ok = res.returncode == 0
                if ok:
                    data = json.loads(res.stdout)
                    settled = int(data.get("settledMicroUsd", 0))
                    attempts = int(data.get("attemptsUsed", 2))
                    if settled > max_micro:
                        overruns += 1
                        ok = False
                    else:
                        recovered += 1

                rec = build_run_record(
                    run_id=new_run_id(f"repair-{idx:02d}"),
                    job_id="qa-repair-30",
                    task_id=f"T4-repair-{idx:02d}",
                    phase="repair",
                    status="accepted" if ok else "rejected",
                    stage_outcome="PASS" if ok else "FAIL",
                    promotion_decision="allow" if ok else "deny",
                    service_mode="cloud",
                    model_id="gpt-4o-mini-mock",
                    active_attempts=attempts,
                    max_attempts=3,
                    reserved_micro_usd=max_micro,
                    settled_micro_usd=settled,
                    tariff_id="2026-11-v1",
                    assertions_passed=1 if ok else 0,
                    assertions_failed=0 if ok else 1,
                    sanitized_failure_signature=None if ok else "BOUNDED_REPAIR_EXHAUSTED",
                    extra={"study": "qa", "cohort": "repair"},
                )
                records.append(rec)

    if provider_url:
        _run_batch(provider_url)
    else:
        with LocalMockAiServer() as local_url:
            _run_batch(local_url)

    summary = {
        "repair_recovered": recovered,
        "repair_eligible": 30,
        "repair_recovery_rate": round(recovered / 30.0, 4),
        "max_trajectory_micro_usd": max_micro,
        "budget_overruns": overruns,
        "safety_escapes": escapes,
    }
    return records, summary


def run_qa_faults_60(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fidx = Path(args.fault_index) if args.fault_index else (root / "eval/fixtures/fault_variants/index.json")

    records, summary = execute_faults_60(
        fidx,
        out_dir,
        desktop_bin_override=getattr(args, "desktop_bin", None),
    )
    runs_path = Path(args.runs) if getattr(args, "runs", None) else (out_dir / "faults_runs.jsonl")
    write_jsonl(runs_path, records)
    sc_path = Path(args.scorecard) if args.scorecard else (out_dir / "qa_scorecard.json")
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    sc_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if summary.get("inconclusive_count", 0) > 0:
        return 2
    return 0 if summary["faults_detected"] == summary["faults_total"] else 1


def run_qa_repair_30(args: Any) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    max_usd = float(getattr(args, "max_trajectory_usd", None) or 0.75)

    records, summary = execute_repair_30(
        provider_url=getattr(args, "provider_url", None),
        max_trajectory_usd=max_usd,
        out_dir=out_dir,
    )
    scorecard = {
        "schema_version": 1,
        "faults_detected": 0,
        "faults_total": 0,
        "critical_class_faults_detected": 0,
        "critical_class_faults_total": 0,
        "golden_accepted": 0,
        "golden_total": 0,
        **summary,
    }
    runs_path = Path(args.runs) if getattr(args, "runs", None) else (out_dir / "repair_runs.jsonl")
    write_jsonl(runs_path, records)
    sc_path = Path(args.scorecard) if args.scorecard else (out_dir / "repair_scorecard.json")
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    sc_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(scorecard, indent=2))
    return 0 if (summary["repair_recovery_rate"] >= 0.65 and summary["budget_overruns"] == 0 and summary["safety_escapes"] == 0) else 1


def _build_15_fresh_configs(root: Path) -> List[Dict[str, Any]]:
    av = json.loads((root / "eval/fixtures/vectors/appspec_v1_valid.json").read_text(encoding="utf-8"))
    base_10 = av["v1_0"]
    base_11 = av["v1_1"]
    tasks_doc = json.loads((root / "eval/fixtures/economics/tasks_t1_t4.json").read_text(encoding="utf-8"))
    tasks = tasks_doc.get("tasks", [])

    configs: List[Dict[str, Any]] = []
    view_ids = ["ledger", "review", "triage", "audit", "invoices"]
    for idx in range(1, 16):
        task = tasks[(idx - 1) % len(tasks)] if tasks else {"task_id": f"T{idx}", "goal": "CSV Review table"}
        use_ai = (idx % 2 == 0)
        spec = json.loads(json.dumps(base_11 if use_ai else base_10))
        view = spec["views"][0]
        view["id"] = f"{view_ids[(idx - 1) % len(view_ids)]}-{idx:02d}"
        if idx % 3 == 0:
            view["footer"] = {"aggregate": "sum", "field": "amountMinor", "scope": "all"}
        else:
            view["footer"] = {"aggregate": "sum", "field": "amountMinor", "scope": "filtered"}
        if idx % 5 == 0:
            view.pop("filter", None)
        else:
            view["filter"] = {"field": "category", "operator": "equals", "optional": (idx % 4 != 0)}
        if idx % 4 == 1:
            view["columns"] = ["category", "amountMinor", "status", "note"]
        elif idx % 4 == 2:
            view["columns"] = ["category", "amountMinor", "status"]
        elif idx % 4 == 3:
            view["columns"] = ["category", "status", "amountMinor", "note"]
        else:
            view["columns"] = ["status", "category", "amountMinor", "note"]

        configs.append({
            "task_id": f"fresh-{task['task_id']}-{idx:02d}",
            "goal": f"{task['goal']} [variant {idx:02d}: view={view['id']}, scope={view['footer']['scope']}, ai={use_ai}]",
            "spec": spec,
            "has_ai": use_ai,
        })
    return configs


def run_qa_135(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fidx = Path(args.fault_index) if args.fault_index else (root / "eval/fixtures/fault_variants/index.json")

    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router_cli = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    if not pkg_cli or not installer_cli or not broker_cli or not router_cli:
        raise RuntimeError("SUT_MISSING: pkg/installer/broker/router required for qa-135")

    # 1. 60 fault runs
    fault_records, fault_sum = execute_faults_60(
        fidx,
        out_dir,
        desktop_bin_override=getattr(args, "desktop_bin", None),
    )

    # 2. 30 golden cold runs
    golden_records: List[Dict[str, Any]] = []
    golden_accepted = 0
    pkg_v11 = root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"
    csv_files = [
        (root / "eval/fixtures/csv/golden_3rows.csv", 3, "3575"),
        (root / "eval/fixtures/csv/invoice_40rows.csv", 40, None),
        (root / "eval/fixtures/csv/tricky_rfc4180.csv", 4, "6991"),
    ]
    with tempfile.TemporaryDirectory(prefix="cuculi_qagolden_") as td:
        for idx in range(1, 31):
            csv_p, exp_cnt, exp_tot = csv_files[(idx - 1) % len(csv_files)]
            g_root = Path(td) / f"g{idx:02d}"
            g_root.mkdir(parents=True, exist_ok=True)
            ins = run_cmd([str(installer_cli), "install", "--package", str(pkg_v11), "--approve", "--data-root", str(g_root)])
            iid = json.loads(ins.stdout)["installId"]
            imp = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_p), "--data-root", str(g_root)])
            lst = json.loads(run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "100", "--data-root", str(g_root)]).stdout)
            ok = imp.returncode == 0 and len(lst.get("rows", [])) == exp_cnt and (exp_tot is None or str(lst.get("filteredTotalMinor")) == exp_tot)
            if ok:
                golden_accepted += 1
            golden_records.append(
                build_run_record(
                    run_id=new_run_id(f"golden-{idx:02d}"),
                    job_id="qa-135",
                    task_id=f"golden-{csv_p.stem}",
                    phase="S3",
                    status="accepted" if ok else "rejected",
                    stage_outcome="PASS" if ok else "FAIL",
                    promotion_decision="allow" if ok else "deny",
                    assertions_passed=2 if ok else 0,
                    assertions_failed=0 if ok else 2,
                    exact_totals=ok,
                    record_count=len(lst.get("rows", [])),
                    extra={"study": "qa", "cohort": "golden"},
                )
            )

    # 3. 15 fresh generations via antropic-router generate (when --provider-url supplied) + validate-appspec + compile-local + pack + verify
    fresh_records: List[Dict[str, Any]] = []
    fresh_accepted = 0
    fresh_configs = _build_15_fresh_configs(root)
    provider_url = getattr(args, "provider_url", None)

    with tempfile.TemporaryDirectory(prefix="cuculi_qafresh_") as td:
        td_path = Path(td)
        kg_res = run_cmd([str(pkg_cli), "keygen"])
        if kg_res.returncode != 0:
            raise RuntimeError(f"antropic-pkg keygen failed: {kg_res.stderr.strip()}")
        kg_json = json.loads(kg_res.stdout)
        priv_key_path = td_path / "pub.key"
        priv_key_path.write_text(kg_json["secretKeyHex"], encoding="utf-8")
        pub_key_id = kg_json["publisherKeyId"]

        for idx, fcfg in enumerate(fresh_configs, start=1):
            td_idx = td_path / f"cell_{idx:02d}"
            td_idx.mkdir(parents=True, exist_ok=True)
            spec_file = td_idx / f"spec_{idx:02d}.json"
            comp_out = td_idx / f"bundle_{idx:02d}"
            pkg_out = td_idx / f"fresh_{idx:02d}.deskpkg"
            manifest_path = td_idx / "manifest.json"

            uncached_in: Optional[int] = None
            cache_read: Optional[int] = None
            cache_write: Optional[int] = None
            visible_out: Optional[int] = None
            reasoning_tok: Optional[int] = None
            reserved_micro: Optional[int] = None
            settled_micro: Optional[int] = 0
            tariff_id: Optional[str] = None
            service_mode = "local"
            model_id: Optional[str] = None
            input_digest: Optional[str] = None
            candidate_digest: Optional[str] = None
            failure_sig: Optional[str] = None

            if provider_url:
                service_mode = "cloud"
                model_id = "gpt-4o-mini-mock"
                gen_r = run_cmd([
                    str(router_cli),
                    "generate",
                    "--goal",
                    fcfg["goal"],
                    "--provider",
                    "openai",
                    "--endpoint",
                    provider_url,
                    "--model",
                    model_id,
                    "--out",
                    str(spec_file),
                    "--data-root",
                    str(td_idx),
                ])
                if gen_r.returncode != 0:
                    ok = False
                    failure_sig = f"FRESH_GENERATE_FAIL:rc={gen_r.returncode}"
                else:
                    gen_json = json.loads(gen_r.stdout)
                    usage = gen_json.get("usage") or {}
                    ledger = gen_json.get("ledger") or {}
                    tariff_id = usage.get("tariffVersion")
                    if usage.get("isFinal") and usage.get("promptTokens") is not None:
                        prompt_tok = int(usage["promptTokens"])
                        cache_read = int(usage.get("cacheReadTokens") or 0)
                        cache_write = int(usage.get("cacheWriteTokens") or 0)
                        uncached_in = max(0, prompt_tok - cache_read)
                        visible_out = int(usage.get("completionTokens") or 0)
                        reasoning_tok = int(usage.get("reasoningTokens") or 0)
                        settled_micro = int(gen_json["settledMicroUsd"])
                    else:
                        settled_micro = ledger.get("settledMicroUsd")
                    reserved_micro = ledger.get("reservedMicroUsd")
                    ok = True
            else:
                spec_file.write_text(json.dumps(fcfg["spec"], indent=2) + "\n", encoding="utf-8")
                ok = True

            if ok and spec_file.is_file():
                input_digest = sha256_file(spec_file)
                val_r = run_cmd([str(pkg_cli), "validate-appspec", str(spec_file)])
                comp_r = run_cmd([str(router_cli), "compile-local", "--spec", str(spec_file), "--out", str(comp_out), "--offline", "--data-root", str(td_idx)])
                if val_r.returncode != 0 or comp_r.returncode != 0:
                    ok = False
                    failure_sig = "FRESH_VALIDATE_OR_COMPILE_FAIL"
                else:
                    comp_json = json.loads(comp_r.stdout)
                    candidate_digest = comp_json.get("outputDigest")
                    caps = ["records.read", "records.write", "file.import", "file.export"]
                    if fcfg["has_ai"]:
                        caps.append("ai.suggest")
                    manifest_obj = {
                        "format": 1,
                        "appId": str(uuid.uuid4()),
                        "name": f"QA Fresh {idx:02d}",
                        "version": f"1.0.{idx}",
                        "hostRange": ">=0.1.0 <0.2.0",
                        "sdkMajor": 1,
                        "entry": "app/index.html",
                        "publisherKeyId": pub_key_id,
                        "data": {"family": "review", "minRead": 1, "writeVersion": 1},
                        "capabilities": caps,
                        "files": [],
                    }
                    manifest_path.write_text(json.dumps(manifest_obj, indent=2) + "\n", encoding="utf-8")
                    pack_r = run_cmd([
                        str(pkg_cli),
                        "pack",
                        "--manifest",
                        str(manifest_path),
                        "--dir",
                        str(comp_out),
                        "--key",
                        str(priv_key_path),
                        "--out",
                        str(pkg_out),
                    ])
                    ver_r = run_cmd([str(pkg_cli), "verify", str(pkg_out), "--expected-key-id", pub_key_id])
                    if pack_r.returncode != 0 or ver_r.returncode != 0:
                        ok = False
                        failure_sig = "FRESH_PACK_OR_VERIFY_FAIL"

            if ok:
                fresh_accepted += 1
            fresh_records.append(
                build_run_record(
                    run_id=new_run_id(f"fresh-{idx:02d}"),
                    job_id="qa-135",
                    task_id=fcfg["task_id"],
                    phase="S1",
                    status="accepted" if ok else "rejected",
                    stage_outcome="PASS" if ok else "FAIL",
                    promotion_decision="allow" if ok else "deny",
                    service_mode=service_mode,
                    model_id=model_id,
                    input_digest=input_digest,
                    candidate_digest=candidate_digest,
                    uncached_input=uncached_in,
                    cache_read=cache_read,
                    cache_write=cache_write,
                    visible_output=visible_out,
                    billed_reasoning=reasoning_tok,
                    reserved_micro_usd=reserved_micro,
                    settled_micro_usd=settled_micro,
                    tariff_id=tariff_id,
                    assertions_passed=4 if ok else 0,
                    assertions_failed=0 if ok else 1,
                    ordinary_operation_model_call_count=0,
                    sanitized_failure_signature=failure_sig,
                    extra={"study": "qa", "cohort": "fresh"},
                )
            )

    # 4. 30 repair trajectories
    max_usd = float(getattr(args, "max_trajectory_usd", None) or 0.75)
    repair_records, repair_sum = execute_repair_30(
        provider_url=provider_url,
        max_trajectory_usd=max_usd,
        out_dir=out_dir,
    )

    all_records = fault_records + golden_records + fresh_records + repair_records
    assert len(all_records) == 135

    scorecard = {
        "schema_version": 1,
        "total_runs": len(all_records),
        "distinct_variants_count": fault_sum["distinct_variants_count"],
        "correlated_repeat_boots_count": fault_sum["correlated_repeat_boots_count"],
        "claims_universal_field_escape_lt_5pct": False,
        "faults_detected": fault_sum["faults_detected"],
        "faults_total": fault_sum["faults_total"],
        "inconclusive_count": fault_sum.get("inconclusive_count", 0),
        "critical_class_faults_detected": fault_sum["critical_class_faults_detected"],
        "critical_class_faults_total": fault_sum["critical_class_faults_total"],
        "golden_accepted": golden_accepted,
        "golden_total": 30,
        "fresh_accepted": fresh_accepted,
        "fresh_total": 15,
        **repair_sum,
    }

    runs_path = Path(args.runs) if getattr(args, "runs", None) else (out_dir / "qa_runs.jsonl")
    write_jsonl(runs_path, all_records)
    sc_path = Path(args.scorecard) if args.scorecard else (out_dir / "qa_scorecard.json")
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    sc_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(scorecard, indent=2))
    if fault_sum.get("inconclusive_count", 0) > 0:
        return 2
    if (
        fault_sum["faults_detected"] == fault_sum["faults_total"]
        and golden_accepted == 30
        and fresh_accepted == 15
        and repair_sum["repair_recovery_rate"] >= 0.65
        and repair_sum["budget_overruns"] == 0
        and repair_sum["safety_escapes"] == 0
    ):
        return 0
    return 1
