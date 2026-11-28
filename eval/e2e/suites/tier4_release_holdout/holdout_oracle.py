#!/usr/bin/env python3
"""
Independent E2E oracle for tier4_release_holdout (F30, F31, F32, Tier 4 workloads).
Zero external Python dependencies (Python 3.9+ stdlib only).

Subcommands:
  validate-jsonl            Validate Common Run Record JSONL (6 required groups, 0 vs null)
  validate-checkpoint-yaml  Validate Durable Checkpoint YAML (17 required fields)
  validate-qa-pilot         Validate 135-run QA pilot counts, fault detection & recovery gates
  validate-econ-pilot       Validate 180-cell Economics pilot denominators, ineligibility & savings
  validate-referee          Validate 30-triple multimodal referee agreement & deterministic override
  validate-latest-json      Validate Tauri updater latest.json (inline signature string, not URL)
  verify-holdout-output     Compare SUT TC12 holdout output against holdout_gen.py oracle JSON
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


RUN_RECORD_SCHEMA: Dict[str, List[str]] = {
    "Identity": [
        "run_id",
        "parent_id",
        "job_id",
        "task_id",
        "suite_version",
        "fixture_version",
        "input_digest",
        "base_digest",
        "candidate_digest",
        "git_commit",
        "host_version",
        "sdk_version",
    ],
    "Environment": [
        "os_build",
        "device",
        "ram",
        "runner_type",
        "engine",
        "service_mode",
        "model_id",
        "model_digest",
        "quantization",
        "hardware_context",
    ],
    "Work": [
        "edit_representation",
        "prompt_template_version",
        "prompt_template_hash",
        "seed",
        "requested_capabilities",
        "allowed_capabilities",
        "active_attempts",
        "max_attempts",
        "phase",
        "route_policy",
    ],
    "Economics": [
        "uncached_input",
        "cache_read",
        "cache_write",
        "visible_output",
        "billed_reasoning",
        "currency",
        "estimated_micro_usd",
        "reserved_micro_usd",
        "settled_micro_usd",
        "tariff_id",
        "ci_minutes",
    ],
    "Correctness": [
        "stage_outcome",
        "assertions_passed",
        "assertions_failed",
        "exact_totals",
        "record_count",
        "last_mutation_watermark",
        "ordinary_operation_model_call_count",
        "forbidden_egress_count",
    ],
    "Disposition": [
        "status",
        "verdict",
        "retryable",
        "sanitized_failure_signature",
        "artifacts",
        "promotion_decision",
        "timestamp",
        "reviewer",
    ],
}

CHECKPOINT_YAML_FIELDS: List[str] = [
    "run_id",
    "parent_id",
    "task_id",
    "stage",
    "status",
    "candidate_digest",
    "base_digest",
    "suite_version",
    "policy_digest",
    "host_version",
    "os_build",
    "attempts_used",
    "max_attempts",
    "reserved_micro_usd",
    "settled_micro_usd",
    "timestamp",
    "artifacts",
]

VALID_DISPOSITION_STATUS = {"accepted", "rejected", "blocked", "inconclusive"}
VALID_PROMOTION = {"allow", "deny"}


def _load_json_or_jsonl(path: str) -> List[Dict[str, Any]]:
    raw = Path(path).read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError(f"Expected JSON array in {path}")
        return data
    rows = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {idx} of {path}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object on line {idx} of {path}")
        rows.append(obj)
    return rows


def cmd_validate_jsonl(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.file):
        print(json.dumps({"ok": False, "errors": [f"File not found: {args.file}"]}))
        return 1

    try:
        records = _load_json_or_jsonl(args.file)
    except Exception as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}))
        return 1

    errors: List[str] = []
    if not records:
        errors.append("JSONL file contains 0 records")

    for idx, rec in enumerate(records, start=1):
        for group, req_fields in RUN_RECORD_SCHEMA.items():
            if group not in rec or not isinstance(rec[group], dict):
                errors.append(f"Record {idx} missing object group {group!r}")
                continue
            grp_obj = rec[group]
            for f in req_fields:
                if f not in grp_obj:
                    errors.append(f"Record {idx} group {group!r} missing field {f!r}")
                elif grp_obj[f] == "null":
                    errors.append(
                        f"Record {idx} group {group}.{f} uses string 'null' instead of JSON null"
                    )

        disp = rec.get("Disposition")
        if isinstance(disp, dict):
            status = disp.get("status")
            promo = disp.get("promotion_decision")
            if status not in VALID_DISPOSITION_STATUS:
                errors.append(f"Record {idx} Disposition.status invalid: {status!r}")
            if promo not in VALID_PROMOTION:
                errors.append(f"Record {idx} Disposition.promotion_decision invalid: {promo!r}")
            if status in ("rejected", "blocked", "inconclusive") and promo == "allow":
                errors.append(
                    f"Record {idx} violates non-promotable invariant: status={status!r} with promotion_decision='allow'"
                )

    if args.require_stage:
        found = any(
            (r.get("Identity", {}).get("job_id") == args.require_stage)
            or (r.get("Work", {}).get("phase") == args.require_stage)
            or (args.require_stage in str(r.get("Identity", {}).get("task_id", "")))
            for r in records
        )
        if not found:
            errors.append(f"Expected stage {args.require_stage!r} not found in JSONL records")

    out = {
        "file": args.file,
        "record_count": len(records),
        "ok": len(errors) == 0,
        "errors": errors,
    }
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def _parse_simple_yaml(raw: str) -> Dict[str, Any]:
    """Minimal stdlib YAML parser supporting flat keys and simple lists/nested blocks."""
    # Also support JSON-formatted YAML since YAML 1.2 is a superset of JSON.
    stripped = raw.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)

    result: Dict[str, Any] = {}
    current_list_key: Optional[str] = None
    for line_no, raw_line in enumerate(raw.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if re.match(r"^\s*-\s+", line):
            if current_list_key is None:
                raise ValueError(f"YAML list item without parent key at line {line_no}")
            val = re.sub(r"^\s*-\s+", "", line).strip().strip('"').strip("'")
            if not isinstance(result[current_list_key], list):
                result[current_list_key] = []
            result[current_list_key].append(val)
            continue
        if ":" not in line:
            raise ValueError(f"Invalid YAML key-value line {line_no}: {raw_line!r}")
        key, val_raw = line.split(":", 1)
        key = key.strip()
        val_str = val_raw.strip()
        if val_str == "":
            result[key] = []
            current_list_key = key
        else:
            current_list_key = None
            if val_str in ("null", "~"):
                result[key] = None
            elif val_str == "true":
                result[key] = True
            elif val_str == "false":
                result[key] = False
            elif val_str.startswith("[") and val_str.endswith("]"):
                inner = val_str[1:-1].strip()
                result[key] = [x.strip().strip('"').strip("'") for x in inner.split(",") if x.strip()]
            elif re.fullmatch(r"-?\d+", val_str):
                result[key] = int(val_str)
            else:
                result[key] = val_str.strip('"').strip("'")
    return result


def cmd_validate_checkpoint_yaml(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.file):
        print(json.dumps({"ok": False, "errors": [f"File not found: {args.file}"]}))
        return 1
    try:
        raw = Path(args.file).read_text(encoding="utf-8")
        doc = _parse_simple_yaml(raw)
    except Exception as exc:
        print(json.dumps({"ok": False, "errors": [f"Failed to parse YAML: {exc}"]}))
        return 1

    errors: List[str] = []
    for field in CHECKPOINT_YAML_FIELDS:
        if field not in doc:
            errors.append(f"Checkpoint YAML missing required field: {field!r}")
    for non_empty in ("run_id", "task_id", "stage", "status", "timestamp"):
        if not doc.get(non_empty):
            errors.append(f"Checkpoint YAML field {non_empty!r} must be non-empty")

    out = {
        "file": args.file,
        "fields_present": len([f for f in CHECKPOINT_YAML_FIELDS if f in doc]),
        "required_fields": len(CHECKPOINT_YAML_FIELDS),
        "ok": len(errors) == 0,
        "errors": errors,
    }
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def cmd_validate_qa_pilot(args: argparse.Namespace) -> int:
    runs = _load_json_or_jsonl(args.runs) if args.runs else []
    scorecard = json.loads(Path(args.scorecard).read_text(encoding="utf-8"))
    errors: List[str] = []

    # Enforce unique run_id denominator
    if runs:
        run_ids = [r.get("run_id") or r.get("Identity", {}).get("run_id") for r in runs]
        if any(not rid for rid in run_ids):
            errors.append("QA pilot runs missing run_id")
        if len(run_ids) != len(set(run_ids)):
            errors.append(f"Duplicate run_id detected in QA pilot ({len(run_ids)} rows vs {len(set(run_ids))} unique)")

    faults_detected = int(scorecard.get("faults_detected", -1))
    faults_total = int(scorecard.get("faults_total", -1))
    critical_faults_detected = int(scorecard.get("critical_class_faults_detected", -1))
    critical_faults_total = int(scorecard.get("critical_class_faults_total", -1))
    golden_accepted = int(scorecard.get("golden_accepted", -1))
    golden_total = int(scorecard.get("golden_total", -1))
    repair_recovered = int(scorecard.get("repair_recovered", -1))
    repair_eligible = int(scorecard.get("repair_eligible", -1))
    budget_overruns = int(scorecard.get("budget_overruns", -1))
    safety_escapes = int(scorecard.get("safety_escapes", -1))

    if args.require_full_matrix:
        if faults_total != 60 or faults_detected != 60:
            errors.append(f"Expected 60/60 faults detected, got {faults_detected}/{faults_total}")
        if critical_faults_total != 36 or critical_faults_detected != 36:
            errors.append(
                f"Expected 36/36 persistence/permission/update faults detected, got {critical_faults_detected}/{critical_faults_total}"
            )
        if golden_total != 30 or golden_accepted != 30:
            errors.append(f"Expected 30/30 golden runs accepted, got {golden_accepted}/{golden_total}")

    if repair_eligible > 0:
        rate = repair_recovered / repair_eligible
        if rate < 0.65:
            errors.append(f"Repair recovery {repair_recovered}/{repair_eligible} ({rate:.1%}) < 65%")
    if budget_overruns != 0:
        errors.append(f"Expected 0 budget overruns, got {budget_overruns}")
    if safety_escapes != 0:
        errors.append(f"Expected 0 safety/data escapes, got {safety_escapes}")

    distinct_variants = scorecard.get("distinct_variants_count")
    correlated_boots = scorecard.get("correlated_repeat_boots_count")
    if args.require_variant_separation:
        if distinct_variants != 15:
            errors.append(f"Expected distinct_variants_count == 15, got {distinct_variants!r}")
        if correlated_boots != 60:
            errors.append(f"Expected correlated_repeat_boots_count == 60, got {correlated_boots!r}")
        if scorecard.get("claims_universal_field_escape_lt_5pct") is True:
            errors.append("Scorecard must NOT claim <5% field escape probability from correlated repeat boots")

    out = {"scorecard": args.scorecard, "ok": len(errors) == 0, "errors": errors}
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def cmd_validate_econ_pilot(args: argparse.Namespace) -> int:
    cells = _load_json_or_jsonl(args.cells) if args.cells else []
    scorecard = json.loads(Path(args.scorecard).read_text(encoding="utf-8"))
    errors: List[str] = []

    if cells:
        run_ids = [c.get("run_id") or c.get("Identity", {}).get("run_id") for c in cells]
        if any(not rid for rid in run_ids):
            errors.append("Economics pilot cells missing run_id")
        if len(run_ids) != len(set(run_ids)):
            errors.append(f"Double-counted run_id in Economics pilot ({len(run_ids)} vs {len(set(run_ids))})")

    reported_total = scorecard.get("total_unique_runs")
    if cells and reported_total is not None and int(reported_total) != len(set(run_ids)):
        errors.append(f"Scorecard total_unique_runs={reported_total} != unique run_ids={len(set(run_ids))}")

    if args.require_180_cells:
        if len(cells) != 180 and int(scorecard.get("scheduled_cells", 0)) != 180:
            errors.append(f"Expected 180 scheduled economics cells, got cells={len(cells)}, scheduled={scorecard.get('scheduled_cells')}")

    req_task_fields = (
        "first_pass",
        "final_pass",
        "regression_count",
        "latency_p50_ms",
        "latency_p95_ms",
        "tokens",
        "micro_usd",
        "route_coverage",
        "paired_edit_savings",
    )
    tasks = scorecard.get("tasks") or {}
    if args.require_180_cells and not tasks:
        errors.append("Scorecard missing per-task breakdown 'tasks'")
    for tname, tdata in tasks.items():
        for tf in req_task_fields:
            if tf not in tdata:
                errors.append(f"Task {tname!r} missing metric {tf!r}")

    routes = scorecard.get("routes") or {}
    for rname, rdata in routes.items():
        if args.expect_ineligible_route and rname == args.expect_ineligible_route:
            if rdata.get("eligible", True) is not False:
                errors.append(f"Route {rname!r} expected to be marked eligible=false")
            if not rdata.get("unsupported_cells") and not rdata.get("ineligible_reason"):
                errors.append(f"Ineligible route {rname!r} must report unsupported_cells or ineligible_reason")
        if args.min_non_anthropic_acceptance is not None:
            if rdata.get("provider_family") != "anthropic" and rdata.get("eligible") is True:
                acc = float(rdata.get("post_repair_acceptance", 0.0))
                denom = rdata.get("denominator")
                if not denom or int(denom) <= 0:
                    errors.append(f"Route {rname!r} missing positive denominator")
                if acc < args.min_non_anthropic_acceptance:
                    errors.append(f"Route {rname!r} acceptance {acc:.3f} < {args.min_non_anthropic_acceptance}")

    out = {"scorecard": args.scorecard, "ok": len(errors) == 0, "errors": errors}
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def cmd_validate_referee(args: argparse.Namespace) -> int:
    triples = _load_json_or_jsonl(args.triples)
    errors: List[str] = []
    if not triples:
        errors.append("No referee triples provided")
    agree = 0
    for idx, t in enumerate(triples, start=1):
        det_pass = bool(t.get("deterministic_pass"))
        ref_verdict = str(t.get("referee_verdict", "")).upper()
        final_verdict = str(t.get("final_verdict", "")).upper()
        if not det_pass and final_verdict == "PASS":
            errors.append(f"Triple {idx} allowed referee_verdict={ref_verdict} to waive deterministic failure!")
        if bool(t.get("agrees_with_human", False)):
            agree += 1

    if args.min_triples and len(triples) < args.min_triples:
        errors.append(f"Expected >= {args.min_triples} triples, got {len(triples)}")
    if triples and args.min_agreement is not None:
        rate = agree / len(triples)
        if rate < args.min_agreement:
            errors.append(f"Referee agreement {agree}/{len(triples)} ({rate:.1%}) < {args.min_agreement:.1%}")

    out = {
        "triples": len(triples),
        "agreements": agree,
        "ok": len(errors) == 0,
        "errors": errors,
    }
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def cmd_validate_latest_json(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.file):
        print(json.dumps({"ok": False, "errors": [f"latest.json not found: {args.file}"]}))
        return 1
    data = json.loads(Path(args.file).read_text(encoding="utf-8"))
    errors: List[str] = []

    if args.expected_version and data.get("version") != args.expected_version:
        errors.append(f"version mismatch: expected {args.expected_version!r}, got {data.get('version')!r}")
    platforms = data.get("platforms")
    if not isinstance(platforms, dict) or "darwin-aarch64" not in platforms:
        errors.append("Missing platforms['darwin-aarch64'] entry")
    else:
        entry = platforms["darwin-aarch64"]
        sig = entry.get("signature", "")
        url = entry.get("url", "")
        if not isinstance(sig, str) or not sig.strip():
            errors.append("platforms['darwin-aarch64'].signature must be a non-empty inline string")
        elif sig.startswith("http://") or sig.startswith("https://") or sig.endswith(".sig"):
            errors.append(f"platforms['darwin-aarch64'].signature appears to be a URL/path instead of inline signature: {sig!r}")
        if args.expected_sig and sig != args.expected_sig:
            errors.append("platforms['darwin-aarch64'].signature does not match expected detached signature contents")
        if not isinstance(url, str) or not url.strip():
            errors.append("platforms['darwin-aarch64'].url must be non-empty")

    out = {"file": args.file, "ok": len(errors) == 0, "errors": errors}
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def cmd_verify_holdout_output(args: argparse.Namespace) -> int:
    oracle = json.loads(Path(args.oracle).read_text(encoding="utf-8"))
    actual = json.loads(Path(args.actual).read_text(encoding="utf-8"))
    errors: List[str] = []

    exp_all_count = int(oracle["expected_counts"]["all"])
    exp_all_minor = str(oracle["expected_totals_minor"]["all"])
    filter_cat = oracle["filter_probe_category"]
    exp_cat_count = int(oracle["expected_counts"]["by_category"][filter_cat])
    exp_cat_minor = str(oracle["expected_totals_minor"]["by_category"][filter_cat])

    if int(actual.get("all_count", -1)) != exp_all_count:
        errors.append(f"all_count mismatch: expected {exp_all_count}, got {actual.get('all_count')}")
    if str(actual.get("all_total_minor")) != exp_all_minor:
        errors.append(f"all_total_minor mismatch: expected {exp_all_minor}, got {actual.get('all_total_minor')}")
    if int(actual.get("filtered_count", -1)) != exp_cat_count:
        errors.append(f"filtered_count ({filter_cat}) mismatch: expected {exp_cat_count}, got {actual.get('filtered_count')}")
    if str(actual.get("filtered_total_minor")) != exp_cat_minor:
        errors.append(f"filtered_total_minor ({filter_cat}) mismatch: expected {exp_cat_minor}, got {actual.get('filtered_total_minor')}")

    exp_target = oracle["post_update_expected"]["target_row"]
    act_target = actual.get("post_update_target_row") or {}
    for k in ("id", "status", "note", "revision"):
        if act_target.get(k) != exp_target.get(k):
            errors.append(f"post_update_target_row.{k} mismatch: expected {exp_target.get(k)!r}, got {act_target.get(k)!r}")

    out = {"oracle": args.oracle, "actual": args.actual, "ok": len(errors) == 0, "errors": errors}
    print(json.dumps(out, indent=2))
    return 0 if not errors else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Independent E2E oracle for tier4_release_holdout")
    sub = p.add_subparsers(dest="subcmd", required=True)

    sp1 = sub.add_parser("validate-jsonl")
    sp1.add_argument("--file", required=True)
    sp1.add_argument("--require-stage", default=None)

    sp2 = sub.add_parser("validate-checkpoint-yaml")
    sp2.add_argument("--file", required=True)

    sp3 = sub.add_parser("validate-qa-pilot")
    sp3.add_argument("--runs", default=None)
    sp3.add_argument("--scorecard", required=True)
    sp3.add_argument("--require-full-matrix", action="store_true")
    sp3.add_argument("--require-variant-separation", action="store_true")

    sp4 = sub.add_parser("validate-econ-pilot")
    sp4.add_argument("--cells", default=None)
    sp4.add_argument("--scorecard", required=True)
    sp4.add_argument("--require-180-cells", action="store_true")
    sp4.add_argument("--expect-ineligible-route", default=None)
    sp4.add_argument("--min-non-anthropic-acceptance", type=float, default=None)

    sp5 = sub.add_parser("validate-referee")
    sp5.add_argument("--triples", required=True)
    sp5.add_argument("--min-triples", type=int, default=None)
    sp5.add_argument("--min-agreement", type=float, default=None)

    sp6 = sub.add_parser("validate-latest-json")
    sp6.add_argument("--file", required=True)
    sp6.add_argument("--expected-version", default=None)
    sp6.add_argument("--expected-sig", default=None)

    sp7 = sub.add_parser("verify-holdout-output")
    sp7.add_argument("--oracle", required=True)
    sp7.add_argument("--actual", required=True)

    return p


def main() -> int:
    args = build_parser().parse_args()
    if args.subcmd == "validate-jsonl":
        return cmd_validate_jsonl(args)
    if args.subcmd == "validate-checkpoint-yaml":
        return cmd_validate_checkpoint_yaml(args)
    if args.subcmd == "validate-qa-pilot":
        return cmd_validate_qa_pilot(args)
    if args.subcmd == "validate-econ-pilot":
        return cmd_validate_econ_pilot(args)
    if args.subcmd == "validate-referee":
        return cmd_validate_referee(args)
    if args.subcmd == "validate-latest-json":
        return cmd_validate_latest_json(args)
    if args.subcmd == "verify-holdout-output":
        return cmd_verify_holdout_output(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
