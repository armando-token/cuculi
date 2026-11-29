#!/usr/bin/env python3
"""
Q01-Q26 & Q25 Qualification Suite Runner CLI (Megaplan §8, §10, §11).
Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
RUNNER_DIR = REPO_ROOT / "eval" / "runner"
if str(RUNNER_DIR) not in sys.path:
    sys.path.insert(0, str(RUNNER_DIR))

from common_record import build_run_record, write_jsonl  # noqa: E402
from eval.observers.evidence_schema import validate_case_evidence, validate_path  # noqa: E402
from eval.q_suite.q25_harness import run_q25  # noqa: E402
from eval.q_suite.q_cases_l1_l3 import L1_L3_HANDLERS  # noqa: E402
from eval.q_suite.q_cases_l4_l5 import L4_L5_HANDLERS  # noqa: E402
from eval.q_suite.q_common import (  # noqa: E402
    full_git_commit,
    os_build_str,
    resolve_host_sha256,
    utc_now_iso,
)

MANIFEST_PATH = Path(__file__).resolve().parent / "q_manifest.json"

LANE_CODE_TO_SCHEMA = {
    "L1": "unit-contract",
    "L2": "controlled-provider",
    "L3": "instrumented-native",
    "L4": "sealed-macos",
    "L5": "external-live",
}


def load_manifest() -> Dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def validate_manifest(manifest: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    cases = manifest.get("cases")
    if not isinstance(cases, list):
        return ["q_manifest.json missing 'cases' list"]
    expected_ids = [f"Q{i:02d}" for i in range(1, 27)]
    actual_ids = [c.get("id") for c in cases]
    if actual_ids != expected_ids:
        errors.append(f"Expected exact Q01..Q26 sequence, got {actual_ids}")

    seen_gates = set()
    for c in cases:
        cid = c.get("id")
        if not c.get("lanes") or not isinstance(c["lanes"], list):
            errors.append(f"{cid} missing lanes")
        if not c.get("gates") or not isinstance(c["gates"], list):
            errors.append(f"{cid} missing gates")
        else:
            seen_gates.update(c["gates"])
        if not c.get("summary"):
            errors.append(f"{cid} missing summary")
    expected_gates = {f"G{i}" for i in range(1, 9)}
    missing_gates = sorted(expected_gates - seen_gates)
    if missing_gates:
        errors.append(f"G1-G8 gate coverage incomplete; missing {missing_gates}")
    return errors


def print_manifest_table(manifest: Dict[str, Any]) -> None:
    print(f"{'Case':<6} {'Lanes':<10} {'Gates':<14} {'External Prereqs':<34} {'Mapped E2E/TCs':<18} Summary")
    print("-" * 124)
    for c in manifest["cases"]:
        lanes = ",".join(c["lanes"])
        gates = ",".join(c["gates"])
        prereqs = ",".join(c.get("external_prereqs") or []) or "-"
        if len(prereqs) > 32:
            prereqs = prereqs[:29] + "..."
        mapped = ",".join(c.get("mapped_e2e_tcs") or []) or "-"
        if len(mapped) > 16:
            mapped = mapped[:13] + "..."
        print(f"{c['id']:<6} {lanes:<10} {gates:<14} {prereqs:<34} {mapped:<18} {c['summary']}")
    print(f"\nTotal registered cases: {len(manifest['cases'])}")


def _write_junit(path: Path, case_docs: Sequence[Dict[str, Any]], require_external_gates: bool) -> None:
    total_ms = sum(int(c.get("duration_ms") or 0) for c in case_docs)
    counts = {k: sum(1 for c in case_docs if c.get("disposition") == k) for k in ("PASS", "FAIL", "BLOCKED_ENV", "INCONCLUSIVE", "UNSUPPORTED", "NOT_RUN")}
    failures = counts["FAIL"] + (counts["BLOCKED_ENV"] if require_external_gates else 0)
    errors = counts["INCONCLUSIVE"] + counts["UNSUPPORTED"]
    skipped = (0 if require_external_gates else counts["BLOCKED_ENV"]) + counts["NOT_RUN"]

    root = ET.Element(
        "testsuite",
        {
            "name": "Cuculi_Q_Suite",
            "tests": str(len(case_docs)),
            "failures": str(failures),
            "errors": str(errors),
            "skipped": str(skipped),
            "time": f"{total_ms / 1000.0:.3f}",
        },
    )
    for c in case_docs:
        tc = ET.SubElement(
            root,
            "testcase",
            {
                "classname": f"q_suite.{c.get('lane', 'unknown')}",
                "name": str(c["case_id"]),
                "time": f"{int(c.get('duration_ms') or 0) / 1000.0:.3f}",
            },
        )
        disp = c.get("disposition")
        msg = str(c.get("summary") or disp)
        if disp == "FAIL":
            el = ET.SubElement(tc, "failure", {"type": "QualificationFailure", "message": msg})
            el.text = msg
        elif disp == "BLOCKED_ENV":
            prereqs = ",".join(c.get("missing_prerequisites") or [])
            if require_external_gates:
                el = ET.SubElement(tc, "failure", {"type": "BlockedExternalGate", "message": f"{msg} [{prereqs}]"})
                el.text = f"{msg} [{prereqs}]"
            else:
                el = ET.SubElement(tc, "skipped", {"message": f"BLOCKED_ENV: {prereqs}"})
        elif disp in ("INCONCLUSIVE", "UNSUPPORTED"):
            el = ET.SubElement(tc, "error", {"type": disp, "message": msg})
            el.text = msg
        elif disp == "NOT_RUN":
            ET.SubElement(tc, "skipped", {"message": "NOT_RUN"})

    path.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Cuculi Q01-Q26 & Q25 Qualification Suite Runner")
    parser.add_argument("--list", action="store_true", help="List Q01-Q26 qualification cases and exit 0")
    parser.add_argument("--all", action="store_true", help="Run all registered Q01-Q26 cases")
    parser.add_argument("--case", default=None, help="Case ID or comma-separated case IDs (e.g., Q01,Q14)")
    parser.add_argument("--lane", default=None, help="Filter by lane(s): L1,L2,L3,L4,L5")
    parser.add_argument("--require-external-gates", action="store_true", help="Treat BLOCKED_ENV as nonzero failure")
    parser.add_argument("--validate-only", action="store_true", help="Validate q_manifest.json and any cases JSONs in --out-dir")
    parser.add_argument("--q25-layer", choices=["bridge", "rust"], default="bridge", help="Q25 mutation layer")
    parser.add_argument("--out-dir", default=None, help="Unique artifact directory (default artifacts/q_suite/<run_id>)")
    args = parser.parse_args(argv)

    manifest = load_manifest()
    if args.list:
        print_manifest_table(manifest)
        return 0

    manifest_errs = validate_manifest(manifest)
    if manifest_errs:
        print(json.dumps({"ok": False, "manifest_errors": manifest_errs}, indent=2), file=sys.stderr)
        return 1

    if args.validate_only:
        out_report: Dict[str, Any] = {"ok": True, "manifest_ok": True, "cases_checked": 0}
        if args.out_dir:
            cases_dir = Path(args.out_dir) / "cases"
            if cases_dir.is_dir():
                v = validate_path(cases_dir, check_artifacts_exist=True)
                out_report["cases_checked"] = v["checked"]
                out_report["cases_validation"] = v
                out_report["ok"] = v["ok"]
        print(json.dumps(out_report, indent=2))
        return 0 if out_report["ok"] else 1

    all_cases = {c["id"]: c for c in manifest["cases"]}
    selected_ids: List[str] = []
    if args.case:
        for raw_id in args.case.split(","):
            cid = raw_id.strip().upper()
            if not cid:
                continue
            if cid not in all_cases:
                print(f"Unknown case ID: {cid}", file=sys.stderr)
                return 2
            if cid not in selected_ids:
                selected_ids.append(cid)
    elif args.all or args.lane:
        selected_ids = [c["id"] for c in manifest["cases"]]
    else:
        parser.print_help()
        return 2

    lane_filter: Optional[List[str]] = None
    if args.lane:
        lane_filter = []
        for l_tok in args.lane.split(","):
            lu = l_tok.strip().upper()
            if lu not in LANE_CODE_TO_SCHEMA:
                print(f"Unknown lane: {lu} (expected L1..L5)", file=sys.stderr)
                return 2
            lane_filter.append(lu)
        selected_ids = [
            cid for cid in selected_ids if any(l in all_cases[cid]["lanes"] for l in lane_filter)
        ]

    if not selected_ids:
        print("No cases matched filters", file=sys.stderr)
        return 1

    run_id = f"q_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{os.getpid()}"
    out_dir = (Path(args.out_dir) if args.out_dir else (REPO_ROOT / "artifacts" / "q_suite" / run_id)).resolve()
    cases_out_dir = out_dir / "cases"
    work_root = out_dir / "work"
    cases_out_dir.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)

    case_docs: List[Dict[str, Any]] = []
    run_records: List[Dict[str, Any]] = []

    for cid in selected_ids:
        meta = all_cases[cid]
        chosen_lane = meta["default_lane"]
        if lane_filter:
            for lf in lane_filter:
                if lf in meta["lanes"]:
                    chosen_lane = LANE_CODE_TO_SCHEMA[lf]
                    break

        c_work = work_root / cid
        c_work.mkdir(parents=True, exist_ok=True)
        try:
            if cid == "Q25":
                doc = run_q25(c_work, run_id, lane=chosen_lane, q25_layer=args.q25_layer)
            elif cid in L1_L3_HANDLERS:
                doc = L1_L3_HANDLERS[cid](c_work, run_id, lane=chosen_lane)
            elif cid in L4_L5_HANDLERS:
                doc = L4_L5_HANDLERS[cid](c_work, run_id, lane=chosen_lane)
            else:
                raise RuntimeError(f"No handler registered for {cid}")
        except Exception as exc:
            doc = {
                "case_id": cid,
                "run_id": run_id,
                "commit": full_git_commit(),
                "host_sha256": resolve_host_sha256(),
                "lane": chosen_lane,
                "provider_mode": "none",
                "install_id": None,
                "expected_active_digest": None,
                "observed_active_digest": None,
                "pre_rollback_business_watermark": None,
                "post_rollback_business_watermark": None,
                "note_hash_before": None,
                "note_hash_after": None,
                "row_count_after": None,
                "observer_artifacts": [],
                "disposition": "FAIL",
                "started_at_utc": utc_now_iso(),
                "finished_at_utc": utc_now_iso(),
                "duration_ms": 0,
                "ui_timestamp": None,
                "fixture_seed": None,
                "os_build": os_build_str(),
                "missing_prerequisites": [],
                "child_events": [{"name": "runner_exception", "ok": False, "error": str(exc)}],
                "summary": f"Unhandled exception: {exc}",
            }

        # Strict Megaplan §10 validation gate: never permit invalid PASS
        v_errs = validate_case_evidence(doc, check_artifacts_exist=True, base_dir=out_dir)
        if v_errs and doc.get("disposition") == "PASS":
            doc["disposition"] = "FAIL"
            doc["child_events"].append({"name": "evidence_schema_validator", "ok": False, "errors": v_errs})
            doc["summary"] = f"Rejected PASS by evidence_schema validator: {'; '.join(v_errs)}"
        elif v_errs:
            doc.setdefault("validation_notes", v_errs)

        case_path = cases_out_dir / f"{cid}.json"
        case_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        case_docs.append(doc)

        disp = doc["disposition"]
        rr_status = {
            "PASS": "accepted",
            "FAIL": "rejected",
            "BLOCKED_ENV": "blocked",
            "INCONCLUSIVE": "inconclusive",
            "UNSUPPORTED": "rejected",
            "NOT_RUN": "inconclusive",
        }[disp]
        run_records.append(
            build_run_record(
                run_id=f"{run_id}_{cid}",
                parent_id=run_id,
                job_id="q_suite",
                task_id=cid,
                phase="qualification",
                status=rr_status,
                stage_outcome=disp,
                verdict=disp,
                candidate_digest=doc.get("observed_active_digest"),
                runner_type=f"q_suite_{doc.get('lane')}",
                service_mode=doc.get("provider_mode"),
                record_count=doc.get("row_count_after"),
                last_mutation_watermark=doc.get("post_rollback_business_watermark"),
                assertions_passed=sum(1 for e in doc.get("child_events", []) if e.get("ok") is True),
                assertions_failed=sum(1 for e in doc.get("child_events", []) if e.get("ok") is False),
                sanitized_failure_signature=None if disp == "PASS" else doc.get("summary"),
                artifacts=[str(case_path), *doc.get("observer_artifacts", [])],
                reviewer="eval/q_suite/run_q_suite.py",
            )
        )

    counts = {
        k: sum(1 for d in case_docs if d.get("disposition") == k)
        for k in ("PASS", "FAIL", "BLOCKED_ENV", "INCONCLUSIVE", "UNSUPPORTED", "NOT_RUN")
    }
    gates_rollup: Dict[str, Dict[str, Any]] = {}
    for g_id, g_desc in manifest["gates"].items():
        g_cases = [d for d in case_docs if g_id in all_cases[d["case_id"]]["gates"]]
        g_counts = {
            k: sum(1 for d in g_cases if d.get("disposition") == k)
            for k in ("PASS", "FAIL", "BLOCKED_ENV", "INCONCLUSIVE", "UNSUPPORTED", "NOT_RUN")
        }
        gates_rollup[g_id] = {
            "description": g_desc,
            "cases": [d["case_id"] for d in g_cases],
            "counts": g_counts,
        }

    passed = (
        len(case_docs) > 0
        and counts["FAIL"] == 0
        and counts["INCONCLUSIVE"] == 0
        and counts["UNSUPPORTED"] == 0
        and (not args.require_external_gates or counts["BLOCKED_ENV"] == 0)
    )

    summary = {
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "git_commit": full_git_commit(),
        "host_sha256": resolve_host_sha256(),
        "os_build": os_build_str(),
        "total": len(case_docs),
        "counts": counts,
        "require_external_gates": bool(args.require_external_gates),
        "passed": passed,
        "gates": gates_rollup,
        "cases": [
            {
                "case_id": d["case_id"],
                "lane": d["lane"],
                "disposition": d["disposition"],
                "duration_ms": d["duration_ms"],
                "missing_prerequisites": d["missing_prerequisites"],
                "summary": d.get("summary"),
            }
            for d in case_docs
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    write_jsonl(out_dir / "run_record.jsonl", run_records)
    _write_junit(out_dir / "junit.xml", case_docs, args.require_external_gates)

    print(
        f"=== Q-Suite Summary ({run_id}) ===\n"
        f"Total: {summary['total']} | PASS: {counts['PASS']} | FAIL: {counts['FAIL']} | "
        f"BLOCKED_ENV: {counts['BLOCKED_ENV']} | INCONCLUSIVE: {counts['INCONCLUSIVE']}\n"
        f"Summary JSON: {out_dir / 'summary.json'}"
    )
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
