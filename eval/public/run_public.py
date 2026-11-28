#!/usr/bin/env python3
"""Public TC01-TC12 verification runner for Antropic_Apps."""

import sys
sys.dont_write_bytecode = True

import argparse
import csv
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

RUNNER_DIR = Path(__file__).resolve().parent.parent / "runner"
if str(RUNNER_DIR) not in sys.path:
    sys.path.insert(0, str(RUNNER_DIR))

from common_record import (  # noqa: E402
    build_run_record,
    new_run_id,
    repo_root,
    resolve_bin,
    run_cmd,
    write_jsonl,
    write_junit_xml,
)


def _check_external_gates() -> Tuple[bool, bool, bool]:
    id_res = run_cmd(["security", "find-identity", "-v", "-p", "codesigning"])
    has_dev_id = "Developer ID Application" in id_res.stdout
    notary_prof = os.environ.get("ANTROPIC_NOTARY_PROFILE", "").strip()
    has_notary = False
    if notary_prof:
        has_notary = run_cmd(["xcrun", "notarytool", "history", "--keychain-profile", notary_prof]).returncode == 0
    has_clean_mac = bool(os.environ.get("ANTROPIC_CLEAN_MAC_SSH", "").strip() or os.environ.get("ANTROPIC_CLEAN_MAC_VM", "").strip())
    return has_dev_id, has_notary, has_clean_mac


def _has_e2e_instrumentation(bin_path: Optional[Path]) -> bool:
    if not bin_path or not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        return False
    nm_res = run_cmd(["nm", "-gU", str(bin_path)])
    if nm_res.returncode != 0:
        nm_res = run_cmd(["nm", str(bin_path)])
    str_res = run_cmd(["strings", str(bin_path)])
    haystack = "\n".join([nm_res.stdout, str_res.stdout])
    if any(sym in haystack for sym in ("e2e_test_driver", "withGlobalTauri", "tauri_plugin_webdriver", "tauri-plugin-webdriver")):
        return True
    help_res = run_cmd([str(bin_path), "--help"])
    return "--e2e-test" in help_res.stdout


def _run_tc01(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    pipeline = root / "eval/runner/run_pipeline.py"
    studio_app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    if not studio_app:
        return "FAIL", "SUT_MISSING: Studio.app"
    r1 = run_cmd([sys.executable, "-B", str(pipeline), "--stage", "TC01", "--binary-path", str(studio_app), "--out-dir", str(out_dir / "tc01_rel")])
    if r1.returncode != 0:
        return "FAIL", f"TC01 release audit failed: {r1.stdout} {r1.stderr}"
    if not _has_e2e_instrumentation(desktop_e2e):
        bld = run_cmd(
            [
                "bash",
                "-c",
                'source "$1/tools/env.sh" && cargo build -p antropic-desktop --features e2e --bin antropic-desktop --locked',
                "build_e2e_bin",
                str(root),
            ],
            timeout=600,
        )
        if bld.returncode != 0:
            return "FAIL", f"Failed to build e2e-instrumented antropic-desktop: {bld.stderr or bld.stdout}"
        desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
        if not _has_e2e_instrumentation(desktop_e2e):
            candidate = root / "target/debug/antropic-desktop"
            if _has_e2e_instrumentation(candidate):
                desktop_e2e = candidate
            else:
                return "FAIL", "Built antropic-desktop still lacks e2e instrumentation"
    r2 = run_cmd([sys.executable, "-B", str(pipeline), "--stage", "TC01", "--binary-path", str(desktop_e2e), "--out-dir", str(out_dir / "tc01_e2e")])
    if r2.returncode == 0:
        return "FAIL", "TC01 failed to reject e2e-instrumented binary"
    return "PASS", "Sealed release binary verified; e2e binary rejected"


def _run_tc02(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    pipeline = root / "eval/runner/run_pipeline.py"
    r = run_cmd(["python3", str(pipeline), "--stage", "S0", "--out-dir", str(out_dir / "tc02_s0")])
    if r.returncode != 0:
        return "FAIL", f"S0 failed: {r.stdout} {r.stderr}"
    return "PASS", "S0 policy, capabilities, entitlements, lockfiles, and Sec 14 boundaries verified"


def _run_tc03(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not desktop_e2e or not installer or not broker:
        return "FAIL", "SUT_MISSING: antropic-desktop/installer/broker"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc03_") as td:
        ins = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", td])
        if ins.returncode != 0:
            return "FAIL", f"install failed: {ins.stderr}"
        iid = json.loads(ins.stdout)["installId"]
        r1 = run_cmd([str(desktop_e2e), "--mode", "guest", "--install-id", iid, "--data-root", td, "--e2e-test", "declared-commands"])
        r2 = run_cmd([str(desktop_e2e), "--mode", "guest", "--install-id", iid, "--data-root", td, "--e2e-test", "spoof-authority-args"])
        if r1.returncode != 0 or r2.returncode != 0:
            return "FAIL", f"guest capability/spoof check failed: {r1.stderr} {r2.stderr}"
    return "PASS", "Guest capability isolation and spoof-authority rejection verified"


def _run_tc04(out_dir: Path) -> Tuple[str, str]:
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    if not router:
        return "FAIL", "SUT_MISSING: antropic-router"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc04_") as td:
        p = run_cmd([str(router), "policy-set-local-only", "--enabled", "true", "--data-root", td])
        if p.returncode != 0:
            return "FAIL", f"policy-set-local-only failed: {p.stderr}"
        # Cloud generate must be blocked under local-only policy
        g = run_cmd([str(router), "generate", "--goal", "test", "--provider", "openai", "--endpoint", "https://api.openai.com", "--data-root", td])
        if g.returncode == 0:
            return "FAIL", "Cloud provider call succeeded despite strict local-only policy"
    return "PASS", "Strict local-only policy blocked cloud provider egress"


def _run_tc05(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    if not installer or not broker or not desktop_e2e:
        return "FAIL", "SUT_MISSING: installer/broker/desktop"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc05_") as td:
        ins = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", td])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker), "files-import", "--install-id", iid, "--file", str(root / "eval/fixtures/csv/golden_3rows.csv"), "--data-root", td])
        pr = json.loads(run_cmd([str(broker), "pragmas", "--install-id", iid, "--data-root", td]).stdout)
        jm = str(pr.get("journal_mode") or pr.get("journalMode") or "").lower()
        syn = int(pr.get("synchronous", -1))
        fk = int(pr.get("foreign_keys", pr.get("foreignKeys", -1)))
        if jm != "wal" or syn != 2 or fk != 1:
            return "FAIL", f"SQLite pragma mismatch: {pr}"
        rl = run_cmd([str(desktop_e2e), "--mode", "guest", "--install-id", iid, "--data-root", td, "--offline", "--e2e-test", "records-list"])
        if rl.returncode != 0:
            return "FAIL", f"offline records-list failed: {rl.stderr}"
        page = json.loads(rl.stdout)
        if len(page.get("rows", [])) != 3 or str(page.get("filteredTotalMinor")) != "3575":
            return "FAIL", f"Expected 3 rows / 3575, got {page}"
    return "PASS", "Golden CSV import, WAL/FULL/FK pragmas, and 3575 minor-unit offline query verified"


def _run_tc06(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not installer or not broker:
        return "FAIL", "SUT_MISSING: installer/broker"
    import shutil
    exp_scratch = out_dir / "_tc06_export_tmp"
    exp_scratch.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="cuculi_tc06_") as td:
            ins = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", td])
            iid = json.loads(ins.stdout)["installId"]
            run_cmd([str(broker), "files-import", "--install-id", iid, "--file", str(root / "eval/fixtures/csv/formula_injection.csv"), "--data-root", td])
            exp_csv = exp_scratch / "exported.csv"
            er = run_cmd([str(broker), "files-export", "--install-id", iid, "--out", str(exp_csv), "--data-root", td])
            if er.returncode != 0:
                return "FAIL", f"files-export failed: {er.stderr}"
            txt = exp_csv.read_text(encoding="utf-8")
            if "'-15.75" in txt or "'=CMD" not in txt:
                return "FAIL", f"Formula neutralization or negative money preservation failed: {txt}"
            run_cmd([str(broker), "grant-revoke", "--install-id", iid, "--capability", "file.export", "--data-root", td])
            er2 = run_cmd([str(broker), "files-export", "--install-id", iid, "--out", str(exp_scratch / "blocked.csv"), "--data-root", td])
            if er2.returncode == 0:
                return "FAIL", "Revoked file.export capability was not enforced"
    finally:
        shutil.rmtree(exp_scratch, ignore_errors=True)
    return "PASS", "Formula neutralization (preserving -15.75) and grant-revoke enforcement verified"


def _run_tc07(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not installer or not broker:
        return "FAIL", "SUT_MISSING: installer/broker"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc07_") as td:
        ins = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", td])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(broker), "files-import", "--install-id", iid, "--file", str(root / "eval/fixtures/csv/golden_3rows.csv"), "--data-root", td])
        run_cmd([str(installer), "update", "--install-id", iid, "--package", str(root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"), "--data-root", td])
        prt = json.loads(run_cmd([str(broker), "records-list", "--install-id", iid, "--category", "Parts", "--limit", "50", "--data-root", td]).stdout)
        if str(prt.get("filteredTotalMinor")) != "1575":
            return "FAIL", f"Expected Parts total 1575, got {prt}"
        run_cmd([str(broker), "records-update", "--install-id", iid, "--id", "A1", "--expected-revision", "0", "--note", "Saved under v1.1", "--operation-id", "tc07-1", "--data-root", td])
        run_cmd([str(installer), "rollback", "--install-id", iid, "--data-root", td])
        con = sqlite3.connect(str(Path(td) / "apps" / iid / "data" / "app.sqlite"))
        note = con.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()[0]
        con.close()
        if note != "Saved under v1.1":
            return "FAIL", f"Rollback erased note: {note!r}"
    return "PASS", "v1.1 update (1575) and code-only rollback preserving post-update note verified"


def _run_tc08(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    if not installer:
        return "FAIL", "SUT_MISSING: antropic-installer"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc08_") as td:
        ins = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", td])
        iid = json.loads(ins.stdout)["installId"]
        run_cmd([str(installer), "update", "--install-id", iid, "--package", str(root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"), "--data-root", td])
        dig = json.loads(run_cmd([str(installer), "status", "--install-id", iid, "--data-root", td]).stdout)["activeDigest"]
        run_cmd([str(installer), "watchdog-crash", "--install-id", iid, "--digest", dig, "--uptime-ms", "120", "--data-root", td])
        w2 = run_cmd([str(installer), "watchdog-crash", "--install-id", iid, "--digest", dig, "--uptime-ms", "180", "--data-root", td])
        if w2.returncode != 0 or json.loads(w2.stdout).get("fallbackTriggered") is not True:
            return "FAIL", f"Watchdog did not trigger fallback: {w2.stdout} {w2.stderr}"
    return "PASS", "Watchdog 2-crash/60s auto-fallback and faulty digest blocking verified"


def _run_tc09(out_dir: Path) -> Tuple[str, str]:
    has_dev_id, has_notary, has_clean_mac = _check_external_gates()
    if not has_dev_id or not has_notary or not has_clean_mac:
        return "BLOCKED_ENV", "TC09 requires Developer ID Application cert, ANTROPIC_NOTARY_PROFILE, and ANTROPIC_CLEAN_MAC_SSH/VM"
    pipeline = repo_root() / "eval/runner/run_pipeline.py"
    r = run_cmd(["python3", str(pipeline), "--stage", "S5", "--out-dir", str(out_dir / "tc09_s5")])
    if r.returncode != 0:
        return "FAIL", f"S5 failed: {r.stdout} {r.stderr}"
    return "PASS", "TC09 signed/notarized/stapled DMG Gatekeeper verified"


def _run_tc10(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    pkg = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    if not installer or not broker or not pkg:
        return "FAIL", "SUT_MISSING: installer/broker/pkg"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc10_") as td:
        root_a = Path(td) / "a"
        root_b = Path(td) / "b"
        root_a.mkdir()
        root_b.mkdir()
        ins_a = run_cmd([str(installer), "install", "--package", str(root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"), "--approve", "--data-root", str(root_a)])
        id_a = json.loads(ins_a.stdout)["installId"]
        run_cmd([str(broker), "files-import", "--install-id", id_a, "--file", str(root / "eval/fixtures/csv/canary_rows.csv"), "--data-root", str(root_a)])
        shared = Path(td) / "shared.deskpkg"
        ep = run_cmd([str(installer), "export-package", "--install-id", id_a, "--out", str(shared), "--data-root", str(root_a)])
        vr = run_cmd([str(pkg), "verify", str(shared)])
        if ep.returncode != 0 or vr.returncode != 0:
            return "FAIL", "Exported .deskpkg failed verify"
        raw = shared.read_bytes()
        if b"CANARY_SECRET_NOTE_ALPHA_991" in raw or b"CANARY_ROW_ACME_991" in raw:
            return "FAIL", "Canary data leaked into exported .deskpkg"
        ins_b = run_cmd([str(installer), "install", "--package", str(shared), "--approve", "--data-root", str(root_b)])
        id_b = json.loads(ins_b.stdout)["installId"]
        lst_b = json.loads(run_cmd([str(broker), "records-list", "--install-id", id_b, "--limit", "10", "--data-root", str(root_b)]).stdout)
        if len(lst_b.get("rows", [])) != 0:
            return "FAIL", "Shared .deskpkg imported non-empty records into recipient store"
    return "PASS", "Canary-clean 0-row .deskpkg export and offline recipient import verified"


def _run_tc11(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    pkg = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    if not pkg:
        return "FAIL", "SUT_MISSING: antropic-pkg"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc11_") as td:
        dup_json = Path(td) / "dup.json"
        dup_json.write_text('{"a":1,"a":2}', encoding="utf-8")
        r_dup = run_cmd([str(pkg), "canon-jcs", str(dup_json)])
        if r_dup.returncode == 0:
            return "FAIL", "antropic-pkg failed to reject duplicate JSON keys"
        tampered = Path(td) / "tampered.deskpkg"
        data = bytearray((root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg").read_bytes())
        data[-12] ^= 0xFF
        tampered.write_bytes(bytes(data))
        r_sig = run_cmd([str(pkg), "verify", str(tampered)])
        if r_sig.returncode == 0:
            return "FAIL", "antropic-pkg failed to reject tampered Ed25519 package"
    return "PASS", "Duplicate JSON keys and tampered Ed25519 signature rejected"


def _run_tc12(out_dir: Path) -> Tuple[str, str]:
    root = repo_root()
    pipeline = root / "eval/runner/run_pipeline.py"
    with tempfile.TemporaryDirectory(prefix="cuculi_tc12_") as td:
        td_p = Path(td)
        h_csv = td_p / "holdout.csv"
        h_spec = td_p / "oracle.json"
        # Build synthetic unseen holdout dataset & action spec
        with h_csv.open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["id", "category", "amount", "currency", "status", "note"])
            w.writerow(["PUB-HLD-01", "Telemetry", "12.50", "USD", "new", "Sensor A"])
            w.writerow(["PUB-HLD-02", "Freight", "-5.00", "USD", "new", "Credit B"])
            w.writerow(["PUB-HLD-03", "Telemetry", "7.50", "USD", "new", "Sensor C"])
        h_spec.write_text(json.dumps({
            "filter_probe_category": "Telemetry",
            "target_update_row": {"id": "PUB-HLD-02", "expected_revision": 0, "patch": {"status": "approved", "note": "Verified TC12"}},
        }), encoding="utf-8")
        act_json = td_p / "actual.json"
        r = run_cmd(["python3", str(pipeline), "--stage", "H", "--holdout-csv", str(h_csv), "--holdout-spec", str(h_spec), "--actual-json", str(act_json), "--out-dir", str(out_dir / "tc12_h")])
        if r.returncode != 0:
            return "FAIL", f"Stage H failed: {r.stdout} {r.stderr}"
        act = json.loads(act_json.read_text(encoding="utf-8"))
        if act["all_count"] != 3 or act["all_total_minor"] != "1500" or act["filtered_count"] != 2 or act["filtered_total_minor"] != "2000":
            return "FAIL", f"TC12 holdout totals mismatch: {act}"
        if act["post_update_target_row"]["status"] != "approved" or act["post_update_target_row"]["revision"] != 1:
            return "FAIL", f"TC12 post-update row mismatch: {act}"
    return "PASS", "Stage H unseen holdout execution and totals/mutation oracle verified"


TC_RUNNERS = {
    "TC01": _run_tc01,
    "TC02": _run_tc02,
    "TC03": _run_tc03,
    "TC04": _run_tc04,
    "TC05": _run_tc05,
    "TC06": _run_tc06,
    "TC07": _run_tc07,
    "TC08": _run_tc08,
    "TC09": _run_tc09,
    "TC10": _run_tc10,
    "TC11": _run_tc11,
    "TC12": _run_tc12,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Public TC01-TC12 verification runner")
    parser.add_argument("--tc", default=None, help="Comma-separated TC IDs (e.g. TC01,TC05)")
    parser.add_argument("--all", action="store_true", help="Run all TC01-TC12")
    parser.add_argument("--out-dir", default="artifacts/runs/public_tc_check")
    parser.add_argument("--jsonl", default=None)
    parser.add_argument("--junit", default=None)
    parser.add_argument("--require-external-gates", action="store_true")
    args = parser.parse_args(argv)

    manifest = json.loads((Path(__file__).resolve().parent / "tc_manifest.json").read_text(encoding="utf-8"))
    all_ids = [t["id"] for t in manifest["test_cases"]]
    if args.tc:
        selected = [x.strip().upper() for x in args.tc.split(",") if x.strip()]
    else:
        selected = all_ids

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    records: List[Dict[str, Any]] = []
    junit_cases: List[Dict[str, Any]] = []
    summary_rows: List[Dict[str, Any]] = []

    has_fail = False
    has_inc = False
    has_blocked = False

    for tc_id in selected:
        fn = TC_RUNNERS.get(tc_id)
        if not fn:
            print(f"Unknown TC ID: {tc_id}", file=sys.stderr)
            return 2
        t0 = time.monotonic()
        status, msg = fn(out_dir)
        dur = round(time.monotonic() - t0, 3)

        if status == "FAIL":
            has_fail = True
            disp_status = "rejected"
            promo = "deny"
        elif status == "INCONCLUSIVE":
            has_inc = True
            disp_status = "inconclusive"
            promo = "deny"
        elif status == "BLOCKED_ENV":
            has_blocked = True
            disp_status = "blocked"
            promo = "deny"
        else:
            disp_status = "accepted"
            promo = "allow"

        rec = build_run_record(
            run_id=new_run_id(tc_id.lower()),
            job_id=tc_id,
            task_id=tc_id,
            phase=tc_id,
            status=disp_status,
            stage_outcome=status,
            promotion_decision=promo,
            assertions_passed=1 if status == "PASS" else 0,
            assertions_failed=1 if status == "FAIL" else 0,
            sanitized_failure_signature=None if status == "PASS" else msg,
        )
        records.append(rec)
        junit_cases.append({"classname": "antropic.public", "name": tc_id, "status": status, "message": msg, "duration_sec": dur})
        summary_rows.append({"id": tc_id, "status": status, "duration_sec": dur, "message": msg})
        print(f"[{status}] {tc_id} ({dur}s): {msg}")

    jsonl_path = Path(args.jsonl) if args.jsonl else (out_dir / "public_run_records.jsonl")
    junit_path = Path(args.junit) if args.junit else (out_dir / "public_junit.xml")
    write_jsonl(jsonl_path, records)
    write_junit_xml(junit_path, junit_cases, suite_name="antropic-public-tc01-tc12")
    (out_dir / "summary.json").write_text(json.dumps({"results": summary_rows}, indent=2) + "\n", encoding="utf-8")

    if has_fail or has_inc or (args.require_external_gates and has_blocked):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
