#!/usr/bin/env python3
"""Shared pilot and run-record scoring & denominator aggregation helpers."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def load_json_or_jsonl(path: Path) -> List[Dict[str, Any]]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError(f"Expected JSON array in {path}")
        return [d for d in data if isinstance(d, dict)]
    rows: List[Dict[str, Any]] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        if not isinstance(obj, dict):
            raise ValueError(f"Line {idx} in {path} is not a JSON object")
        rows.append(obj)
    return rows


def _extract_run_id(rec: Dict[str, Any]) -> Optional[str]:
    if rec.get("run_id"):
        return str(rec["run_id"])
    ident = rec.get("Identity")
    if isinstance(ident, dict) and ident.get("run_id"):
        return str(ident["run_id"])
    return None


def _extract_task_id(rec: Dict[str, Any]) -> Optional[str]:
    if rec.get("task_id"):
        return str(rec["task_id"])
    ident = rec.get("Identity")
    if isinstance(ident, dict) and ident.get("task_id"):
        return str(ident["task_id"])
    return None


def _extract_status(rec: Dict[str, Any]) -> str:
    if rec.get("status"):
        return str(rec["status"]).lower()
    disp = rec.get("Disposition")
    if isinstance(disp, dict) and disp.get("status"):
        return str(disp["status"]).lower()
    if rec.get("accepted") is True:
        return "accepted"
    if rec.get("accepted") is False:
        return "rejected"
    return "unknown"


def _extract_accepted(rec: Dict[str, Any]) -> bool:
    if "accepted" in rec:
        return bool(rec["accepted"])
    return _extract_status(rec) == "accepted"


def _extract_promotion_decision(rec: Dict[str, Any]) -> Optional[str]:
    disp = rec.get("Disposition")
    if isinstance(disp, dict) and disp.get("promotion_decision"):
        return str(disp["promotion_decision"]).strip().lower()
    if rec.get("promotion_decision"):
        return str(rec["promotion_decision"]).strip().lower()
    return None


STATUS_SEVERITY: Dict[str, int] = {
    "inconclusive": 5,
    "blocked": 4,
    "rejected": 3,
    "unsupported": 2,
    "unknown": 1,
    "accepted": 0,
}

NON_PROMOTABLE_STATUSES = frozenset({"rejected", "blocked", "inconclusive"})

_NESTED_GROUPS = ("Identity", "Environment", "Work", "Economics", "Correctness", "Disposition")


def _merge_cross_study_records(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    """Merge two study records for the same run_id preserving worst-case Disposition and non-None Economics."""
    st_a = _extract_status(existing)
    st_b = _extract_status(incoming)
    sev_a = STATUS_SEVERITY.get(st_a, 1)
    sev_b = STATUS_SEVERITY.get(st_b, 1)
    worst_status = st_a if sev_a >= sev_b else st_b

    worst_accepted = _extract_accepted(existing) and _extract_accepted(incoming)
    if worst_status != "accepted":
        worst_accepted = False

    promo_a = _extract_promotion_decision(existing)
    promo_b = _extract_promotion_decision(incoming)
    if promo_a == "deny" or promo_b == "deny" or worst_status in NON_PROMOTABLE_STATUSES or worst_status == "unsupported":
        worst_promo: Optional[str] = "deny"
    elif promo_a == "allow" or promo_b == "allow":
        worst_promo = "allow"
    else:
        worst_promo = None

    merged: Dict[str, Any] = dict(existing)
    for k, v in incoming.items():
        if k in _NESTED_GROUPS:
            continue
        if v is not None or k not in merged:
            merged[k] = v

    for grp in _NESTED_GROUPS:
        g_a = existing.get(grp) if isinstance(existing.get(grp), dict) else None
        g_b = incoming.get(grp) if isinstance(incoming.get(grp), dict) else None
        if g_a is not None or g_b is not None:
            mg: Dict[str, Any] = dict(g_a or {})
            for k, v in (g_b or {}).items():
                if v is not None or k not in mg:
                    mg[k] = v
            merged[grp] = mg

    # Preserve non-None settled_micro_usd / micro_usd
    mu_a = _extract_micro_usd(existing)
    mu_b = _extract_micro_usd(incoming)
    best_mu = mu_b if mu_b is not None else mu_a
    if "micro_usd" in merged or best_mu is not None:
        if "micro_usd" in existing or "micro_usd" in incoming:
            merged["micro_usd"] = best_mu
    if isinstance(merged.get("Economics"), dict):
        merged["Economics"]["settled_micro_usd"] = best_mu

    # Preserve invariant violations and ineligibility from either record
    if existing.get("invariant_violation") is True or incoming.get("invariant_violation") is True:
        merged["invariant_violation"] = True
        merged["violation_kind"] = (
            existing.get("violation_kind") or incoming.get("violation_kind") or "invariant_violation"
        )
    if existing.get("eligible") is False or incoming.get("eligible") is False:
        merged["eligible"] = False

    # Write worst-case disposition fields
    if isinstance(merged.get("Disposition"), dict):
        merged["Disposition"]["status"] = worst_status
        if worst_promo is not None:
            merged["Disposition"]["promotion_decision"] = worst_promo
        sig_a = existing.get("Disposition", {}).get("sanitized_failure_signature") if isinstance(existing.get("Disposition"), dict) else None
        sig_b = incoming.get("Disposition", {}).get("sanitized_failure_signature") if isinstance(incoming.get("Disposition"), dict) else None
        worst_sig = sig_a if sev_a >= sev_b else sig_b
        merged["Disposition"]["sanitized_failure_signature"] = worst_sig or sig_a or sig_b

    if "status" in existing or "status" in incoming:
        merged["status"] = worst_status
    if "accepted" in existing or "accepted" in incoming:
        merged["accepted"] = worst_accepted
    if ("promotion_decision" in existing or "promotion_decision" in incoming) and worst_promo is not None:
        merged["promotion_decision"] = worst_promo

    return merged


def _extract_micro_usd(rec: Dict[str, Any]) -> Optional[int]:
    if "micro_usd" in rec:
        v = rec["micro_usd"]
        return int(v) if v is not None else None
    econ = rec.get("Economics")
    if isinstance(econ, dict) and "settled_micro_usd" in econ:
        v = econ["settled_micro_usd"]
        return int(v) if v is not None else None
    return None


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * pct
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = idx - lo
    return round(ordered[lo] * (1.0 - frac) + ordered[hi] * frac, 2)


def score_records(
    records: List[Dict[str, Any]],
    *,
    allow_cross_study_join: bool = True,
) -> Dict[str, Any]:
    seen_runs: Dict[str, Dict[str, Any]] = {}
    study_membership: Dict[str, set] = {}
    duplicate_run_ids: List[str] = []
    missing_run_ids = 0
    inconclusive_runs: List[str] = []
    blocked_runs: List[str] = []
    invariant_violations: List[Dict[str, Any]] = []
    seen_inv_keys: set = set()

    routes_agg: Dict[str, Dict[str, Any]] = {}
    tasks_agg: Dict[str, List[Dict[str, Any]]] = {}
    strategy_agg: Dict[str, Dict[str, Any]] = {}

    def _check_promo_invariant(rec: Dict[str, Any], rid_val: str) -> None:
        st_val = _extract_status(rec)
        promo_val = _extract_promotion_decision(rec)
        if st_val in NON_PROMOTABLE_STATUSES and promo_val == "allow":
            key = (rid_val, st_val, promo_val)
            if key not in seen_inv_keys:
                seen_inv_keys.add(key)
                invariant_violations.append({
                    "run_id": rid_val,
                    "status": st_val,
                    "promotion_decision": promo_val,
                })

    for rec in records:
        rid = _extract_run_id(rec)
        if not rid:
            missing_run_ids += 1
            continue

        _check_promo_invariant(rec, rid)

        study = rec.get("study")
        if rid in seen_runs:
            prev_studies = study_membership[rid]
            if allow_cross_study_join and study and study not in prev_studies and None not in prev_studies:
                # Valid cross-study join on shared run_id (e.g., qa + economics)
                prev_studies.add(study)
                seen_runs[rid] = _merge_cross_study_records(seen_runs[rid], rec)
            else:
                if rid not in duplicate_run_ids:
                    duplicate_run_ids.append(rid)
        else:
            seen_runs[rid] = dict(rec)
            study_membership[rid] = {study}

    unique_records = list(seen_runs.values())

    total_micro_usd = 0
    priced_count = 0
    accepted_count = 0
    rejected_count = 0

    for rec in unique_records:
        rid = _extract_run_id(rec) or "unknown"
        _check_promo_invariant(rec, rid)
        st = _extract_status(rec)
        acc = _extract_accepted(rec)
        mu = _extract_micro_usd(rec)
        if mu is not None:
            total_micro_usd += mu
            priced_count += 1

        if st == "inconclusive":
            inconclusive_runs.append(rid)
        elif st == "blocked":
            blocked_runs.append(rid)
        elif acc:
            accepted_count += 1
        else:
            rejected_count += 1

        # Route accounting (cell-level ineligibility & invariant enforcement)
        route_name = rec.get("route") or rec.get("config_id") or rec.get("Environment", {}).get("model_id")
        if route_name:
            r_entry = routes_agg.setdefault(
                str(route_name),
                {
                    "provider_family": rec.get("provider_family") or rec.get("provider") or "unknown",
                    "eligible": True,
                    "denominator": 0,
                    "accepted": 0,
                    "post_repair_acceptance": 0.0,
                    "micro_usd": 0,
                    "unsupported_cells": [],
                    "ineligible_reason": None,
                },
            )
            if rec.get("provider_family"):
                r_entry["provider_family"] = rec["provider_family"]
            r_entry["denominator"] += 1
            if mu is not None:
                r_entry["micro_usd"] += mu
            if acc and st != "unsupported" and not rec.get("invariant_violation"):
                r_entry["accepted"] += 1

            reasons: List[str] = []
            if st == "unsupported" or rec.get("status") == "unsupported":
                r_entry["eligible"] = False
                cell_desc = f"{_extract_task_id(rec) or 'unknown'}:{rid}"
                r_entry["unsupported_cells"].append(cell_desc)
                reasons.append("unsupported_cell")
            if rec.get("invariant_violation") is True:
                r_entry["eligible"] = False
                vk = rec.get("violation_kind") or "invariant_violation"
                reasons.append(f"invariant_violation:{vk}")
            if rec.get("eligible") is False:
                r_entry["eligible"] = False
                reasons.append("marked_ineligible")
            if reasons:
                existing = r_entry["ineligible_reason"]
                joined = ", ".join(reasons)
                r_entry["ineligible_reason"] = f"{existing}; {joined}" if existing else joined

        # Task accounting
        tid = _extract_task_id(rec)
        if tid:
            tasks_agg.setdefault(tid, []).append(rec)

        # Strategy accounting
        strat = rec.get("strategy") or rec.get("Work", {}).get("edit_representation")
        if strat:
            s_entry = strategy_agg.setdefault(
                str(strat),
                {"cells": 0, "accepted": 0, "tokens": 0, "micro_usd": 0},
            )
            s_entry["cells"] += 1
            if acc:
                s_entry["accepted"] += 1
            s_entry["tokens"] += int(rec.get("tokens") or 0)
            if mu is not None:
                s_entry["micro_usd"] += mu

    for r_entry in routes_agg.values():
        denom = r_entry["denominator"]
        r_entry["post_repair_acceptance"] = round(r_entry["accepted"] / denom, 4) if denom > 0 else 0.0

    tasks_out: Dict[str, Any] = {}
    for tid, t_recs in sorted(tasks_agg.items()):
        denom = len(t_recs)
        fp = sum(1 for r in t_recs if r.get("first_pass") is True or (_extract_accepted(r) and int(r.get("attempts") or r.get("Work", {}).get("active_attempts") or 1) == 1))
        fn = sum(1 for r in t_recs if _extract_accepted(r))
        regs = sum(int(r.get("regressions") or 0) for r in t_recs)
        lats = [float(r.get("latency_ms") or 0.0) for r in t_recs]
        toks = sum(int(r.get("tokens") or 0) for r in t_recs)
        musd = sum(m for m in (_extract_micro_usd(r) for r in t_recs) if m is not None)
        elig_routes = {str(r.get("route") or r.get("config_id")) for r in t_recs if (r.get("route") or r.get("config_id"))}
        whole_toks = [int(r.get("tokens") or 0) for r in t_recs if (r.get("strategy") or r.get("Work", {}).get("edit_representation")) == "whole_file"]
        targeted_toks = [int(r.get("tokens") or 0) for r in t_recs if (r.get("strategy") or r.get("Work", {}).get("edit_representation")) in ("targeted_patch", "constrained_template")]
        avg_whole = sum(whole_toks) / len(whole_toks) if whole_toks else 0.0
        avg_targeted = sum(targeted_toks) / len(targeted_toks) if targeted_toks else 0.0
        savings = round((avg_whole - avg_targeted) / avg_whole, 4) if avg_whole > 0 else 0.0

        tasks_out[tid] = {
            "denominator": denom,
            "first_pass": round(fp / denom, 4) if denom else 0.0,
            "final_pass": round(fn / denom, 4) if denom else 0.0,
            "regression_count": regs,
            "latency_p50_ms": _percentile(lats, 0.50),
            "latency_p95_ms": _percentile(lats, 0.95),
            "tokens": toks,
            "micro_usd": musd,
            "route_coverage": len(elig_routes),
            "paired_edit_savings": savings,
        }

    # Zero accepted tasks -> null (never $0)
    cost_per_accepted: Optional[float] = None
    if accepted_count > 0:
        cost_per_accepted = round(total_micro_usd / accepted_count, 2)

    paired_saving = 0.0
    if "whole_file" in strategy_agg and strategy_agg["whole_file"]["tokens"] > 0:
        w_tok = strategy_agg["whole_file"]["tokens"] / max(1, strategy_agg["whole_file"]["cells"])
        t_cells = sum(strategy_agg[k]["cells"] for k in ("targeted_patch", "constrained_template") if k in strategy_agg)
        t_tok_sum = sum(strategy_agg[k]["tokens"] for k in ("targeted_patch", "constrained_template") if k in strategy_agg)
        if t_cells > 0 and w_tok > 0:
            paired_saving = round((w_tok - (t_tok_sum / t_cells)) / w_tok, 4)

    promotion_eligible = (
        len(duplicate_run_ids) == 0
        and missing_run_ids == 0
        and len(inconclusive_runs) == 0
        and len(blocked_runs) == 0
        and len(invariant_violations) == 0
        and accepted_count > 0
    )

    return {
        "schema_version": 1,
        "total_input_records": len(records),
        "total_unique_runs": len(unique_records),
        "scheduled_cells": len(unique_records),
        "accepted_count": accepted_count,
        "rejected_count": rejected_count,
        "blocked_count": len(blocked_runs),
        "inconclusive_count": len(inconclusive_runs),
        "duplicate_run_ids": duplicate_run_ids,
        "missing_run_ids": missing_run_ids,
        "inconclusive_runs": inconclusive_runs,
        "blocked_runs": blocked_runs,
        "invariant_violations": invariant_violations,
        "invariant_violation_count": len(invariant_violations),
        "total_micro_usd": total_micro_usd if priced_count > 0 else None,
        "cost_per_accepted_micro_usd": cost_per_accepted,
        "promotion_eligible": promotion_eligible,
        "tasks": tasks_out,
        "routes": routes_agg,
        "byStrategy": strategy_agg,
        "pairedEditSaving": paired_saving,
    }
