#!/usr/bin/env python3
"""
Standalone pilot scorer CLI (discovered by eval/e2e T3-32).
Enforces single-denominator run_id uniqueness, zero-accepted null semantics,
route ineligibility, and strict non-promotion of inconclusive/duplicate runs.
"""

import sys
sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path
from typing import Optional, Sequence

from metrics_agg import load_json_or_jsonl, score_records


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Single-denominator pilot scorer for Antropic_Apps Common Run Record JSONL."
    )
    parser.add_argument("--input", required=True, help="Input JSONL/JSON run records file")
    parser.add_argument("--out-json", required=True, help="Output scorecard JSON path")
    parser.add_argument(
        "--allow-cross-study-join",
        action="store_true",
        help="Join identical run_id values only when study tags differ (qa vs economics)",
    )
    args = parser.parse_args(argv)

    records = load_json_or_jsonl(Path(args.input))
    result = score_records(records, allow_cross_study_join=args.allow_cross_study_join)

    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))

    # Reject duplicate run_id, missing run_id, inconclusive, or invariant-violating runs from promotion
    if (
        result["duplicate_run_ids"]
        or result["missing_run_ids"] > 0
        or result["inconclusive_runs"]
        or result.get("invariant_violations")
        or not result["promotion_eligible"]
    ):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
