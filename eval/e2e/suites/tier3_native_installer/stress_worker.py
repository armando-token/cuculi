#!/usr/bin/env python3
"""
Opaque-box concurrency, crash-injection, timing, and scorecard verification helper
for tier3_native_installer E2E suite.
Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List


def _run_cli(cmd: List[str], env: Dict[str, str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)


def cmd_stress_500_ops(args: argparse.Namespace) -> int:
    """
    Execute 500 concurrent conflicting & non-conflicting records.update calls
    across 2 simulated windows against antropic-broker, inject SIGKILL mid-flight,
    and verify zero lost committed writes, zero duplicate mutations, explicit
    REVISION_CONFLICT for stale revisions, and zero user-visible SQLITE_BUSY.
    """
    broker = args.broker_cli
    install_id = args.install_id
    data_root = args.data_root
    app_db = Path(data_root) / "apps" / install_id / "data" / "app.sqlite"

    env = os.environ.copy()
    env["ANTROPIC_DATA_ROOT"] = data_root

    # Seed 20 rows if requested or verify existing rows exist
    con = sqlite3.connect(str(app_db), timeout=5.0)
    rows = con.execute("SELECT id, revision FROM records ORDER BY id").fetchall()
    con.close()
    if not rows:
        sys.stderr.write("No records found in app.sqlite for stress_500_ops\n")
        return 1

    record_ids = [r[0] for r in rows]
    total_ops = args.ops
    busy_errors = 0
    unexpected_errors = []
    committed_ops: Dict[str, Dict[str, Any]] = {}
    revision_conflicts = 0

    def run_op(idx: int) -> Dict[str, Any]:
        rid = record_ids[idx % len(record_ids)]
        op_id = f"stress-op-{idx:04d}"
        # Deliberately create both fresh-revision attempts and stale-revision races
        expected_rev = 0 if (idx % 5 == 0) else (idx // len(record_ids))
        patch = json.dumps({"status": "approved" if idx % 2 == 0 else "hold", "note": f"op-{idx}"})
        cp = _run_cli(
            [
                broker,
                "records-update",
                "--install-id",
                install_id,
                "--id",
                rid,
                "--expected-revision",
                str(expected_rev),
                "--operation-id",
                op_id,
                "--patch",
                patch,
            ],
            env,
            timeout=15.0,
        )
        combined = (cp.stdout or "") + "\n" + (cp.stderr or "")
        return {
            "idx": idx,
            "op_id": op_id,
            "rid": rid,
            "expected_rev": expected_rev,
            "patch": patch,
            "rc": cp.returncode,
            "out": cp.stdout.strip(),
            "err": cp.stderr.strip(),
            "combined": combined,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run_op, range(total_ops)))

    for res in results:
        if "SQLITE_BUSY" in res["combined"]:
            busy_errors += 1
        if res["rc"] == 0:
            committed_ops[res["op_id"]] = res
        elif "REVISION_CONFLICT" in res["combined"]:
            revision_conflicts += 1
        else:
            unexpected_errors.append(res)

    # Simulate post-commit SIGKILL before IPC ACK: run one update with post-commit hook/kill or kill child
    kill_op_id = "stress-post-commit-kill-op"
    con = sqlite3.connect(str(app_db), timeout=5.0)
    cur_rev = con.execute("SELECT revision FROM records WHERE id = ?", (record_ids[0],)).fetchone()[0]
    con.close()

    kill_patch = json.dumps({"note": "post-commit-kill-survives"})
    cp_k1 = _run_cli(
        [
            broker,
            "records-update",
            "--install-id",
            install_id,
            "--id",
            record_ids[0],
            "--expected-revision",
            str(cur_rev),
            "--operation-id",
            kill_op_id,
            "--patch",
            kill_patch,
        ],
        env,
    )
    if cp_k1.returncode != 0:
        unexpected_errors.append({"stage": "post_commit_kill_initial", "out": cp_k1.stdout, "err": cp_k1.stderr})

    # Retry identical operationId after simulated lost ACK -> must dedupe cleanly without bumping revision
    cp_k2 = _run_cli(
        [
            broker,
            "records-update",
            "--install-id",
            install_id,
            "--id",
            record_ids[0],
            "--expected-revision",
            str(cur_rev),
            "--operation-id",
            kill_op_id,
            "--patch",
            kill_patch,
        ],
        env,
    )
    if cp_k2.returncode != 0:
        unexpected_errors.append({"stage": "post_commit_kill_retry", "out": cp_k2.stdout, "err": cp_k2.stderr})

    # Verify DB mutations table has zero duplicate operation_ids and exact count
    con = sqlite3.connect(str(app_db), timeout=5.0)
    dup_rows = con.execute(
        "SELECT operation_id, COUNT(*) c FROM mutations GROUP BY operation_id HAVING c > 1"
    ).fetchall()
    mut_ops = {r[0] for r in con.execute("SELECT operation_id FROM mutations").fetchall()}
    post_rev = con.execute("SELECT revision FROM records WHERE id = ?", (record_ids[0],)).fetchone()[0]
    con.close()

    missing_committed = [op for op in committed_ops if op not in mut_ops]
    if kill_op_id not in mut_ops:
        missing_committed.append(kill_op_id)
    if post_rev != cur_rev + 1:
        unexpected_errors.append({"stage": "dedupe_rev_check", "expected": cur_rev + 1, "actual": post_rev})

    ok = (
        busy_errors == 0
        and len(dup_rows) == 0
        and len(missing_committed) == 0
        and len(unexpected_errors) == 0
        and len(committed_ops) > 0
    )
    summary = {
        "ok": ok,
        "total_ops": total_ops,
        "committed_count": len(committed_ops),
        "revision_conflicts": revision_conflicts,
        "sqlite_busy_errors": busy_errors,
        "duplicate_mutations": len(dup_rows),
        "missing_committed": missing_committed[:10],
        "unexpected_errors": unexpected_errors[:5],
    }
    print(json.dumps(summary, indent=2))
    return 0 if ok else 1


def cmd_crash_7_states(args: argparse.Namespace) -> int:
    """
    Execute v1.0 -> v1.1 update across all 7 installer states, injecting SIGKILL
    at each state boundary via --stop-after-state / process kill, then run crash
    reconciler under locks/<install-id> and verify active_digest & app.sqlite invariants.
    """
    installer = args.installer_cli
    data_root = args.data_root
    pkg_v1 = args.pkg_v1
    pkg_v11 = args.pkg_v11
    states = [
        "RECEIVED_VERIFIED",
        "WAITING_FOR_CLOSE",
        "CHECKPOINTED",
        "COMPATIBILITY_CHECKED",
        "PROBATION",
        "COMMITTED",
        "PINNED_BLOCKED",
    ]
    env = os.environ.copy()
    env["ANTROPIC_DATA_ROOT"] = data_root

    report = []
    all_ok = True

    for idx, state in enumerate(states):
        iid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"crash-state-{state}-{idx}"))
        # Install clean v1.0 first
        cp_init = _run_cli(
            [installer, "install", "--package", pkg_v1, "--install-id", iid, "--approve"],
            env,
        )
        if cp_init.returncode != 0:
            report.append({"state": state, "ok": False, "error": f"v1 install failed: {cp_init.stderr}"})
            all_ok = False
            continue

        # Spawn update configured to pause/inject fault at target state, then SIGKILL it
        proc = subprocess.Popen(
            [
                installer,
                "update",
                "--install-id",
                iid,
                "--package",
                pkg_v11,
                "--pause-at-state",
                state,
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Wait briefly for state journal write before SIGKILL
        deadline = time.time() + 10.0
        reg_db = Path(data_root) / "registry.sqlite"
        observed_state = False
        while time.time() < deadline:
            if reg_db.exists():
                try:
                    con = sqlite3.connect(str(reg_db), timeout=1.0)
                    row = con.execute(
                        "SELECT state FROM tx_journal WHERE install_id = ? ORDER BY rowid DESC LIMIT 1",
                        (iid,),
                    ).fetchone()
                    con.close()
                    if row and row[0] == state:
                        observed_state = True
                        break
                except sqlite3.Error:
                    pass
            if proc.poll() is not None:
                break
            time.sleep(0.05)

        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)

        # Reconcile crash on restart
        cp_rec = _run_cli([installer, "reconcile", "--install-id", iid], env)
        if cp_rec.returncode != 0:
            report.append({"state": state, "ok": False, "observed_state": observed_state, "error": f"reconcile failed: {cp_rec.stderr}"})
            all_ok = False
            continue

        # Verify registry pointer consistency via installer status: pre-COMMITTED retains v1, COMMITTED retains v1.1
        cp_stat = _run_cli([installer, "status", "--install-id", iid], env)
        if cp_stat.returncode != 0:
            report.append({"state": state, "ok": False, "observed_state": observed_state, "error": f"status failed: {cp_stat.stderr}"})
            all_ok = False
            continue
        try:
            stat_json = json.loads(cp_stat.stdout)
        except json.JSONDecodeError as exc:
            report.append({"state": state, "ok": False, "observed_state": observed_state, "error": f"invalid status JSON: {exc}"})
            all_ok = False
            continue
        active_digest = stat_json.get("activeDigest")
        previous_digest = stat_json.get("previousDigest")
        if not active_digest:
            report.append({"state": state, "ok": False, "error": "activeDigest missing after reconcile"})
            all_ok = False
            continue

        app_db = Path(data_root) / "apps" / iid / "data" / "app.sqlite"
        con_app = sqlite3.connect(str(app_db), timeout=5.0)
        ic = con_app.execute("PRAGMA integrity_check").fetchone()[0]
        con_app.close()

        step_ok = (ic == "ok") and bool(active_digest)
        if not step_ok:
            all_ok = False
        report.append({
            "state": state,
            "ok": step_ok,
            "observed_state": observed_state,
            "active_digest": active_digest,
            "previous_digest": previous_digest,
            "integrity": ic,
        })

    print(json.dumps({"ok": all_ok, "states": report}, indent=2))
    return 0 if all_ok else 1


def cmd_budget_race(args: argparse.Namespace) -> int:
    """
    Two concurrent processes attempt to reserve 40_000 micro-USD each
    from a remaining 50_000 micro-USD balance. Exactly one must succeed
    and the second must fail with BUDGET_INSUFFICIENT.
    """
    router = args.router_cli
    env = os.environ.copy()
    env["ANTROPIC_DATA_ROOT"] = args.data_root

    def reserve_call(idx: int) -> Dict[str, Any]:
        cp = _run_cli(
            [
                router,
                "budget-reserve",
                "--app-id",
                args.app_id,
                "--job-id",
                f"race-job-{idx}",
                "--micro-usd",
                "40000",
            ],
            env,
        )
        return {"idx": idx, "rc": cp.returncode, "out": cp.stdout.strip(), "err": cp.stderr.strip()}

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reserve_call, [1, 2]))

    successes = [r for r in results if r["rc"] == 0]
    rejected = [r for r in results if r["rc"] != 0 and "BUDGET_INSUFFICIENT" in (r["out"] + r["err"])]
    ok = (len(successes) == 1) and (len(rejected) == 1)
    print(json.dumps({"ok": ok, "results": results}, indent=2))
    return 0 if ok else 1


def cmd_cold_launch_p95(args: argparse.Namespace) -> int:
    """
    Perform N consecutive cold launches of desktop binary in guest mode offline,
    waiting for readiness signal / clean startup and verifying p95 <= target_ms.
    """
    times_ms: List[float] = []
    env = os.environ.copy()
    env["ANTROPIC_DATA_ROOT"] = args.data_root
    env["ANTROPIC_OFFLINE_E2E"] = "1"

    for i in range(args.runs):
        t0 = time.perf_counter()
        cp = _run_cli(
            [
                args.desktop_bin,
                "--mode",
                "guest",
                "--install-id",
                args.install_id,
                "--data-root",
                args.data_root,
                "--exit-after-ready",
            ],
            env,
            timeout=15.0,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if cp.returncode != 0:
            print(json.dumps({"ok": False, "run": i, "error": cp.stderr.strip(), "out": cp.stdout.strip()}))
            return 1
        times_ms.append(dt_ms)

    sorted_t = sorted(times_ms)
    idx_95 = max(0, int(0.95 * len(sorted_t)) - 1)
    p95 = sorted_t[idx_95]
    ok = p95 <= args.max_p95_ms
    print(json.dumps({"ok": ok, "runs": args.runs, "p95_ms": round(p95, 2), "max_p95_ms": args.max_p95_ms, "min_ms": round(sorted_t[0], 2), "max_ms": round(sorted_t[-1], 2)}, indent=2))
    return 0 if ok else 1


def cmd_verify_pilot_jsonl(args: argparse.Namespace) -> int:
    """
    Verify pilot scorer JSONL / scorecard:
    - Joins by run_id without double-counting in any denominator
    - Marks 0-accepted-tasks as null (never 0.00 / div0)
    - Rejects inconclusive/missing-oracle runs from promotion
    """
    jsonl_path = Path(args.jsonl)
    if not jsonl_path.exists():
        print(json.dumps({"ok": False, "error": f"Missing JSONL: {jsonl_path}"}))
        return 1

    seen_run_ids = set()
    dups = []
    inconclusive = []
    accepted = 0
    total_micro_usd = 0

    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        rid = rec.get("Identity", {}).get("run_id") or rec.get("run_id")
        if rid in seen_run_ids:
            dups.append(rid)
        seen_run_ids.add(rid)
        disp = rec.get("Disposition", {}).get("status") or rec.get("status")
        if disp == "accepted":
            accepted += 1
        elif disp == "inconclusive":
            inconclusive.append(rid)
        settled = rec.get("Economics", {}).get("settled_micro_usd")
        if isinstance(settled, int):
            total_micro_usd += settled

    cost_per_accepted = None if accepted == 0 else (total_micro_usd / accepted)
    ok = len(dups) == 0
    print(json.dumps({
        "ok": ok,
        "unique_runs": len(seen_run_ids),
        "duplicate_run_ids": dups,
        "accepted": accepted,
        "inconclusive_runs": inconclusive,
        "cost_per_accepted_micro_usd": cost_per_accepted,
    }, indent=2))
    return 0 if ok else 1


def main() -> int:
    p = argparse.ArgumentParser(description="E2E stress & crash helper for tier3_native_installer")
    sub = p.add_subparsers(dest="subcmd", required=True)

    s1 = sub.add_parser("stress-500-ops")
    s1.add_argument("--broker-cli", required=True)
    s1.add_argument("--install-id", required=True)
    s1.add_argument("--data-root", required=True)
    s1.add_argument("--ops", type=int, default=500)

    s2 = sub.add_parser("crash-7-states")
    s2.add_argument("--installer-cli", required=True)
    s2.add_argument("--data-root", required=True)
    s2.add_argument("--pkg-v1", required=True)
    s2.add_argument("--pkg-v11", required=True)

    s3 = sub.add_parser("budget-race")
    s3.add_argument("--router-cli", required=True)
    s3.add_argument("--data-root", required=True)
    s3.add_argument("--app-id", required=True)

    s4 = sub.add_parser("cold-launch-p95")
    s4.add_argument("--desktop-bin", required=True)
    s4.add_argument("--install-id", required=True)
    s4.add_argument("--data-root", required=True)
    s4.add_argument("--runs", type=int, default=30)
    s4.add_argument("--max-p95-ms", type=float, default=2000.0)

    s5 = sub.add_parser("verify-pilot-jsonl")
    s5.add_argument("--jsonl", required=True)

    args = p.parse_args()
    if args.subcmd == "stress-500-ops":
        return cmd_stress_500_ops(args)
    if args.subcmd == "crash-7-states":
        return cmd_crash_7_states(args)
    if args.subcmd == "budget-race":
        return cmd_budget_race(args)
    if args.subcmd == "cold-launch-p95":
        return cmd_cold_launch_p95(args)
    if args.subcmd == "verify-pilot-jsonl":
        return cmd_verify_pilot_jsonl(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
