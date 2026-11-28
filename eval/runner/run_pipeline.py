#!/usr/bin/env python3
"""Unified CLI entrypoint for Antropic_Apps staged verification & pilot harnesses."""

import sys
sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path
from typing import Optional, Sequence

from common_record import (
    build_checkpoint_fields,
    build_run_record,
    compute_policy_digest,
    new_run_id,
    write_checkpoint_yaml,
    write_jsonl,
)
from econ_matrix import run_econ_180, run_econ_cell, run_qualify_non_anthropic
from metrics_agg import load_json_or_jsonl, score_records
from qa_matrix import run_qa_135, run_qa_faults_60, run_qa_repair_30
from referee import run_evaluate_referee, run_referee_30
from stages import run_h, run_s0, run_s1, run_s2, run_s3, run_s4, run_s5, run_tc01


def _emit_sample_artifacts(args: argparse.Namespace) -> int:
    rid = new_run_id("sample")
    pol_digest = compute_policy_digest()
    out_dir = Path(args.out_dir) if args.out_dir else Path("artifacts/runs/sample")
    jsonl_path = Path(args.jsonl) if args.jsonl else (out_dir / "sample_run_record.jsonl")
    yaml_path = Path(args.checkpoint_yaml) if args.checkpoint_yaml else (out_dir / "sample_checkpoint.yaml")

    rec_ok = build_run_record(
        run_id=rid,
        job_id="S1",
        task_id="sample-golden-3rows",
        phase="S1",
        status="accepted",
        stage_outcome="PASS",
        promotion_decision="allow",
        input_digest=pol_digest,
        uncached_input=None,
        cache_read=None,
        cache_write=None,
        visible_output=None,
        billed_reasoning=None,
        estimated_micro_usd=None,
        reserved_micro_usd=None,
        settled_micro_usd=0,
        assertions_passed=3,
        assertions_failed=0,
        exact_totals=True,
        record_count=3,
        ordinary_operation_model_call_count=0,
        forbidden_egress_count=0,
        artifacts=[str(jsonl_path), str(yaml_path)],
    )
    write_jsonl(jsonl_path, [rec_ok])

    ckpt = build_checkpoint_fields(
        run_id=rid,
        task_id="sample-golden-3rows",
        stage="S1",
        status="accepted",
        policy_digest=pol_digest,
        attempts_used=1,
        max_attempts=1,
        reserved_micro_usd=None,
        settled_micro_usd=0,
        artifacts=[str(jsonl_path), str(yaml_path)],
    )
    write_checkpoint_yaml(yaml_path, ckpt)
    print(json.dumps({"ok": True, "jsonl": str(jsonl_path), "checkpoint_yaml": str(yaml_path)}, indent=2))
    return 0


def _score_only(args: argparse.Namespace) -> int:
    in_file = args.runs or args.cells or args.input
    if not in_file:
        print("Error: --score-only requires --runs, --cells, or --input", file=sys.stderr)
        return 2
    records = load_json_or_jsonl(Path(in_file))
    result = score_records(records, allow_cross_study_join=True)
    out_sc = args.scorecard or args.out_json
    if out_sc:
        out_path = Path(out_sc)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Antropic_Apps Evaluation & Pilot Pipeline")
    p.add_argument("--stage", choices=["S0", "S1", "S2", "S3", "S4", "S5", "H", "TC01"], default=None)
    p.add_argument("--pilot", choices=[
        "qa-135",
        "qa-repair-30",
        "qa-faults-60",
        "econ-180",
        "qualify-non-anthropic",
        "referee-30",
        "econ-cell",
    ], default=None)
    p.add_argument("--emit-sample-artifacts", action="store_true")
    p.add_argument("--score-only", action="store_true")
    p.add_argument("--evaluate-referee", action="store_true")

    p.add_argument("--out-dir", default="artifacts/runs/eval_default")
    p.add_argument("--data-root", default=None)
    p.add_argument("--jsonl", default=None)
    p.add_argument("--junit", default=None)
    p.add_argument("--checkpoint-yaml", default=None)
    p.add_argument("--screenshots-dir", default=None)

    p.add_argument("--test-suite-dir", default=None)
    p.add_argument("--assertion-fixture", default=None)
    p.add_argument("--run-full-verify", action="store_true")
    p.add_argument("--fault-fixture", default=None)
    p.add_argument("--simulate-oracle-timeout", action="store_true")

    p.add_argument("--desktop-bin", default=None)
    p.add_argument("--desktop-app", default=None)
    p.add_argument("--binary-path", default=None)
    p.add_argument("--holdout-csv", default=None)
    p.add_argument("--holdout-spec", default=None)
    p.add_argument("--actual-json", default=None)

    p.add_argument("--fault-index", default=None)
    p.add_argument("--runs", default=None)
    p.add_argument("--cells", default=None)
    p.add_argument("--input", default=None)
    p.add_argument("--scorecard", default=None)
    p.add_argument("--out-json", default=None)
    p.add_argument("--provider-url", default=None)
    p.add_argument("--ollama-url", default=None)
    p.add_argument("--google-url", default=None)
    p.add_argument("--openai-url", default=None)
    p.add_argument("--max-trajectory-usd", type=float, default=0.75)
    p.add_argument("--model-id", default=None)
    p.add_argument("--rate-card", default=None)

    p.add_argument("--triples", default=None)
    p.add_argument("--triples-in", default=None)
    p.add_argument("--triples-out", default=None)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.emit_sample_artifacts:
        return _emit_sample_artifacts(args)
    if args.score_only:
        return _score_only(args)
    if args.evaluate_referee:
        return run_evaluate_referee(args)

    if args.stage:
        dispatch = {
            "S0": run_s0,
            "S1": run_s1,
            "S2": run_s2,
            "S3": run_s3,
            "S4": run_s4,
            "S5": run_s5,
            "H": run_h,
            "TC01": run_tc01,
        }
        return dispatch[args.stage](args)

    if args.pilot:
        p_dispatch = {
            "qa-135": run_qa_135,
            "qa-repair-30": run_qa_repair_30,
            "qa-faults-60": run_qa_faults_60,
            "econ-180": run_econ_180,
            "qualify-non-anthropic": run_qualify_non_anthropic,
            "referee-30": run_referee_30,
            "econ-cell": run_econ_cell,
        }
        return p_dispatch[args.pilot](args)

    print("Specify --stage, --pilot, --emit-sample-artifacts, --score-only, or --evaluate-referee", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
