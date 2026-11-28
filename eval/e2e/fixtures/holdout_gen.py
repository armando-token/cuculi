#!/usr/bin/env python3
"""
Seeded random holdout dataset & independent oracle generator for TC12
(Megaplan Sec 9: unpublished unseen CSV + altered IDs/categories/order/amounts + 1 new write).

Usage:
    python3 eval/e2e/fixtures/holdout_gen.py --seed <int> --out <path>
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

PUBLIC_GOLDEN_IDS = frozenset({"A1", "A2", "A3"})

HOLDOUT_CATEGORY_POOL = (
    "Logistics",
    "Calibration",
    "Packaging",
    "Tooling",
    "Freight",
    "Compliance",
    "Inspection",
    "Telemetry",
)

HOLDOUT_NOTE_POOL = (
    "Dock batch verification",
    "Unit seal check",
    "Pallet manifest reconciliation",
    "Vendor adjustment memo",
    "Sensor tolerance sweep",
    "Carrier surcharge audit",
    "Warehouse cycle count",
)


def _format_minor_usd(minor: int) -> str:
    sign = "-" if minor < 0 else ""
    abs_m = abs(minor)
    return f"{sign}{abs_m // 100}.{abs_m % 100:02d}"


def generate_holdout(seed: int, out_path: Path) -> Dict[str, Any]:
    """
    Generate an unpublished holdout CSV and an independent oracle JSON for TC12.

    If `out_path` ends with `.csv`, writes `<out_path>` and `<stem>.oracle.json`.
    Otherwise treats `out_path` as a directory and writes `holdout.csv` and `oracle.json`.
    """
    rng = random.Random(int(seed))
    out_path = Path(out_path)
    if out_path.suffix.lower() == ".csv":
        out_path.parent.mkdir(parents=True, exist_ok=True)
        csv_path = out_path
        oracle_path = out_path.with_name(f"{out_path.stem}.oracle.json")
    else:
        out_path.mkdir(parents=True, exist_ok=True)
        csv_path = out_path / "holdout.csv"
        oracle_path = out_path / "oracle.json"

    prefix_tag = hashlib.sha256(f"tc12-seed-{seed}".encode("utf-8")).hexdigest()[:6].upper()
    row_count = rng.randint(14, 36)
    num_cats = rng.randint(3, 5)
    categories = rng.sample(HOLDOUT_CATEGORY_POOL, num_cats)

    # Guarantee at least 2 rows in the first selected category for filtered-total testing
    # and at least 1 negative monetary row.
    raw_rows: List[Dict[str, Any]] = []
    indices = list(range(1, row_count + 1))
    rng.shuffle(indices)

    neg_pos = rng.randrange(row_count)
    for pos, seq_num in enumerate(indices):
        rid = f"HLD-{prefix_tag}-{seq_num:03d}"
        assert rid not in PUBLIC_GOLDEN_IDS
        if pos < 2:
            cat = categories[0]
        else:
            cat = rng.choice(categories)

        if pos == neg_pos:
            # Explicit negative credit amount in minor units
            amount_minor = -rng.randint(500, 9999)
        else:
            amount_minor = rng.randint(125, 45000)

        note = f"{rng.choice(HOLDOUT_NOTE_POOL)} [{prefix_tag}-{seq_num:03d}]"
        raw_rows.append(
            {
                "id": rid,
                "category": cat,
                "amount_minor": amount_minor,
                "amount": _format_minor_usd(amount_minor),
                "currency": "USD",
                "status": "new",
                "note": note,
                "revision": 0,
            }
        )

    # Randomize row order independently of ID numbering
    rng.shuffle(raw_rows)

    # Write CSV
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(["id", "category", "amount", "currency", "status", "note"])
    for r in raw_rows:
        writer.writerow([r["id"], r["category"], r["amount"], r["currency"], r["status"], r["note"]])
    csv_bytes = buf.getvalue().encode("utf-8")
    csv_path.write_bytes(csv_bytes)

    # Compute independent oracle aggregates
    total_minor = sum(r["amount_minor"] for r in raw_rows)
    by_cat_minor: Dict[str, int] = {}
    by_cat_count: Dict[str, int] = {}
    for r in raw_rows:
        c = r["category"]
        by_cat_minor[c] = by_cat_minor.get(c, 0) + r["amount_minor"]
        by_cat_count[c] = by_cat_count.get(c, 0) + 1

    # Select target row for TC12 post-import mutation
    target_idx = rng.randrange(len(raw_rows))
    target = raw_rows[target_idx]
    new_status = rng.choice(["approved", "hold"])
    new_note = f"TC12 verified seed={seed} tag={prefix_tag}"

    post_rows = []
    for idx, r in enumerate(raw_rows):
        entry = dict(r)
        entry["amount_minor"] = str(r["amount_minor"])
        if idx == target_idx:
            entry["status"] = new_status
            entry["note"] = new_note
            entry["revision"] = 1
        post_rows.append(entry)

    oracle: Dict[str, Any] = {
        "schema_version": 1,
        "seed": int(seed),
        "csv_path": str(csv_path),
        "csv_sha256": hashlib.sha256(csv_bytes).hexdigest(),
        "currency": "USD",
        "categories": categories,
        "filter_probe_category": categories[0],
        "expected_totals_minor": {
            "all": str(total_minor),
            "by_category": {k: str(v) for k, v in sorted(by_cat_minor.items())},
        },
        "expected_counts": {
            "all": len(raw_rows),
            "by_category": {k: v for k, v in sorted(by_cat_count.items())},
        },
        "rows": [
            {
                "id": r["id"],
                "category": r["category"],
                "amount_minor": str(r["amount_minor"]),
                "amount": r["amount"],
                "currency": r["currency"],
                "status": r["status"],
                "note": r["note"],
                "revision": r["revision"],
            }
            for r in raw_rows
        ],
        "target_update_row": {
            "id": target["id"],
            "category": target["category"],
            "amount_minor": str(target["amount_minor"]),
            "expected_revision": 0,
            "patch": {
                "status": new_status,
                "note": new_note,
            },
        },
        "post_update_expected": {
            "target_row": {
                "id": target["id"],
                "category": target["category"],
                "amount_minor": str(target["amount_minor"]),
                "currency": target["currency"],
                "status": new_status,
                "note": new_note,
                "revision": 1,
            },
            "expected_totals_minor": {
                "all": str(total_minor),
                "by_category": {k: str(v) for k, v in sorted(by_cat_minor.items())},
            },
            "expected_counts": {
                "all": len(raw_rows),
                "by_category": {k: v for k, v in sorted(by_cat_count.items())},
            },
            "rows": post_rows,
        },
    }

    oracle_path.write_text(json.dumps(oracle, indent=2) + "\n", encoding="utf-8")
    return {
        "csv_path": str(csv_path),
        "oracle_path": str(oracle_path),
        "oracle": oracle,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seeded random TC12 holdout CSV + independent oracle generator."
    )
    parser.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed")
    parser.add_argument("--out", required=True, help="Output directory or .csv path")
    args = parser.parse_args(argv)
    res = generate_holdout(args.seed, Path(args.out))
    print(
        json.dumps(
            {
                "status": "ok",
                "seed": args.seed,
                "csv_path": res["csv_path"],
                "oracle_path": res["oracle_path"],
                "row_count": res["oracle"]["expected_counts"]["all"],
                "total_minor": res["oracle"]["expected_totals_minor"]["all"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
