#!/usr/bin/env python3
"""
Megaplan §10 Qualification Evidence Schema & Strict Validator.
Zero external dependencies (Python 3.9+ stdlib only).

Rejects PASS whenever:
- Required keys are missing or invalid
- observer_artifacts is empty or any referenced file is missing/empty
- missing_prerequisites is non-empty
- Any child_event has ok == False
- expected_active_digest != observed_active_digest
- Rollback/DB invariants fail (watermark regression, note_hash mismatch, invalid row_count_after,
  or disagreeing child observer row_count / totals)
- Secrets or raw canary tokens leak in any field
Rejects BLOCKED_ENV whenever missing_prerequisites is empty.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

ALLOWED_DISPOSITIONS = frozenset({"PASS", "FAIL", "BLOCKED_ENV", "INCONCLUSIVE", "UNSUPPORTED", "NOT_RUN"})
ALLOWED_LANES = frozenset(
    {
        "unit-contract",
        "controlled-provider",
        "instrumented-native",
        "sealed-macos",
        "external-live",
    }
)
REQUIRED_LIVE_EVENTS: Dict[str, Sequence[str]] = {
    "Q19": ("live_mac_b_transfer",),
    "Q21": ("live_gemini_generate", "live_openai_generate"),
    "Q22": ("live_ollama_generate", "live_ollama_outage_fallback"),
    "Q24": ("live_notarized_dmg_mac_b",),
}

REQUIRED_EVIDENCE_FIELDS: Sequence[str] = (
    "case_id",
    "run_id",
    "commit",
    "host_sha256",
    "lane",
    "provider_mode",
    "install_id",
    "expected_active_digest",
    "observed_active_digest",
    "pre_rollback_business_watermark",
    "post_rollback_business_watermark",
    "note_hash_before",
    "note_hash_after",
    "row_count_after",
    "observer_artifacts",
    "disposition",
    "started_at_utc",
    "finished_at_utc",
    "duration_ms",
    "ui_timestamp",
    "fixture_seed",
    "os_build",
    "missing_prerequisites",
    "child_events",
)

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SECRET_VALUE_PATTERNS: Sequence[re.Pattern[str]] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{8,}"),
    re.compile(r"Bearer\s+(?!\[REDACTED\])[A-Za-z0-9._-]{8,}", re.IGNORECASE),
)


def _scan_obj_for_secrets(obj: Any, path_prefix: str = "$") -> List[str]:
    errs: List[str] = []
    if isinstance(obj, str):
        for pat in SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                errs.append(f"Secret pattern leaked at {path_prefix}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(_scan_obj_for_secrets(item, f"{path_prefix}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            errs.extend(_scan_obj_for_secrets(v, f"{path_prefix}.{k}"))
    return errs


def build_case_evidence(
    *,
    case_id: str,
    run_id: str,
    commit: str,
    host_sha256: Optional[str],
    lane: str,
    provider_mode: str,
    install_id: Optional[str] = None,
    expected_active_digest: Optional[str] = None,
    observed_active_digest: Optional[str] = None,
    pre_rollback_business_watermark: Optional[int] = None,
    post_rollback_business_watermark: Optional[int] = None,
    note_hash_before: Optional[str] = None,
    note_hash_after: Optional[str] = None,
    row_count_after: Optional[int] = None,
    observer_artifacts: Sequence[str] = (),
    disposition: str = "NOT_RUN",
    started_at_utc: str = "",
    finished_at_utc: str = "",
    duration_ms: int = 0,
    ui_timestamp: Optional[str] = None,
    fixture_seed: Optional[Any] = None,
    os_build: str = "",
    missing_prerequisites: Sequence[str] = (),
    child_events: Sequence[Dict[str, Any]] = (),
    summary: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "case_id": case_id,
        "run_id": run_id,
        "commit": commit,
        "host_sha256": host_sha256,
        "lane": lane,
        "provider_mode": provider_mode,
        "install_id": install_id,
        "expected_active_digest": expected_active_digest,
        "observed_active_digest": observed_active_digest,
        "pre_rollback_business_watermark": pre_rollback_business_watermark,
        "post_rollback_business_watermark": post_rollback_business_watermark,
        "note_hash_before": note_hash_before,
        "note_hash_after": note_hash_after,
        "row_count_after": row_count_after,
        "observer_artifacts": list(observer_artifacts),
        "disposition": disposition,
        "started_at_utc": started_at_utc,
        "finished_at_utc": finished_at_utc,
        "duration_ms": int(duration_ms),
        "ui_timestamp": ui_timestamp,
        "fixture_seed": fixture_seed,
        "os_build": os_build,
        "missing_prerequisites": list(missing_prerequisites),
        "child_events": list(child_events),
    }
    if summary is not None:
        doc["summary"] = summary
    if extra:
        doc.update(extra)
    return doc


def validate_case_evidence(
    doc: Dict[str, Any],
    *,
    check_artifacts_exist: bool = True,
    base_dir: Optional[Path] = None,
) -> List[str]:
    errors: List[str] = []
    if not isinstance(doc, dict):
        return ["Evidence document must be a JSON object"]

    for field in REQUIRED_EVIDENCE_FIELDS:
        if field not in doc:
            errors.append(f"Missing required field: {field}")

    disp = doc.get("disposition")
    if disp not in ALLOWED_DISPOSITIONS:
        errors.append(f"Invalid disposition {disp!r}; allowed: {sorted(ALLOWED_DISPOSITIONS)}")

    lane = doc.get("lane")
    if lane not in ALLOWED_LANES:
        errors.append(f"Invalid lane {lane!r}; allowed: {sorted(ALLOWED_LANES)}")

    if not isinstance(doc.get("observer_artifacts"), list):
        errors.append("observer_artifacts must be a list")
    if not isinstance(doc.get("missing_prerequisites"), list):
        errors.append("missing_prerequisites must be a list")
    if not isinstance(doc.get("child_events"), list):
        errors.append("child_events must be a list")

    dur = doc.get("duration_ms")
    if not isinstance(dur, int) or isinstance(dur, bool) or dur < 0:
        errors.append(f"duration_ms must be non-negative int, got {dur!r}")

    errors.extend(_scan_obj_for_secrets(doc))

    if disp == "BLOCKED_ENV":
        prereqs = doc.get("missing_prerequisites") or []
        if not prereqs or not all(isinstance(p, str) and p.strip() for p in prereqs):
            errors.append("BLOCKED_ENV requires non-empty missing_prerequisites list")

    if disp == "PASS":
        commit = str(doc.get("commit") or "")
        if not HEX40_RE.match(commit):
            errors.append(f"PASS requires 40-char lowercase hex commit SHA, got {commit!r}")
        host_sha = doc.get("host_sha256")
        if not isinstance(host_sha, str) or not HEX64_RE.match(host_sha):
            errors.append(f"PASS requires 64-char lowercase hex host_sha256, got {host_sha!r}")

        if doc.get("missing_prerequisites"):
            errors.append(f"PASS cannot have non-empty missing_prerequisites: {doc.get('missing_prerequisites')}")

        artifacts = doc.get("observer_artifacts") or []
        if len(artifacts) == 0:
            errors.append("PASS requires non-empty observer_artifacts")
        elif check_artifacts_exist:
            for art in artifacts:
                if not isinstance(art, str) or not art.strip():
                    errors.append(f"Invalid artifact path entry: {art!r}")
                    continue
                ap = Path(art)
                if not ap.is_absolute() and base_dir is not None:
                    cand_rel = base_dir / ap
                    ap = cand_rel if cand_rel.exists() else ap
                if not ap.is_file():
                    errors.append(f"Observer artifact missing on disk: {ap}")
                elif ap.stat().st_size == 0:
                    errors.append(f"Observer artifact is empty (0 bytes): {ap}")

        child_events = doc.get("child_events") or []
        for idx, ev in enumerate(child_events):
            if not isinstance(ev, dict):
                errors.append(f"child_events[{idx}] must be an object")
                continue
            if ev.get("ok") is False:
                errors.append(f"PASS rejected because child_events[{idx}] ({ev.get('name', 'unnamed')}) has ok=False")
            if (
                "expected_row_count" in ev
                and "observed_row_count" in ev
                and ev["expected_row_count"] != ev["observed_row_count"]
            ):
                errors.append(
                    f"child_events[{idx}] row_count disagreement: expected {ev['expected_row_count']} != observed {ev['observed_row_count']}"
                )
            if (
                "expected_totals_minor" in ev
                and "observed_totals_minor" in ev
                and ev["expected_totals_minor"] != ev["observed_totals_minor"]
            ):
                errors.append(
                    f"child_events[{idx}] totals disagreement: expected {ev['expected_totals_minor']} != observed {ev['observed_totals_minor']}"
                )

        exp_dig = doc.get("expected_active_digest")
        obs_dig = doc.get("observed_active_digest")
        is_q14 = str(doc.get("case_id") or "") == "Q14"
        if is_q14 and (not isinstance(exp_dig, str) or not HEX64_RE.match(exp_dig)):
            errors.append(f"Q14 PASS requires non-null 64-hex expected_active_digest, got {exp_dig!r}")
        if exp_dig is not None:
            if not isinstance(obs_dig, str) or obs_dig != exp_dig:
                errors.append(f"Digest mismatch: expected_active_digest={exp_dig!r} != observed_active_digest={obs_dig!r}")

        if lane == "external-live":
            has_live_event = any(
                isinstance(ev, dict)
                and ev.get("ok") is True
                and str(ev.get("name") or "").startswith("live_")
                for ev in child_events
            )
            if not has_live_event:
                errors.append("PASS on lane='external-live' requires at least one verified live_* child_event")
            cid = str(doc.get("case_id") or "")
            for req_ev in REQUIRED_LIVE_EVENTS.get(cid, ()):
                if not any(
                    isinstance(ev, dict) and ev.get("name") == req_ev and ev.get("ok") is True
                    for ev in child_events
                ):
                    errors.append(f"{cid} PASS on lane='external-live' requires verified child_event '{req_ev}'")

        pre_wm = doc.get("pre_rollback_business_watermark")
        post_wm = doc.get("post_rollback_business_watermark")
        if is_q14 or pre_wm is not None:
            if not isinstance(pre_wm, int) or isinstance(pre_wm, bool) or pre_wm < 0:
                errors.append(f"Invalid pre_rollback_business_watermark: {pre_wm!r}")
            if not isinstance(post_wm, int) or isinstance(post_wm, bool) or post_wm < 0:
                errors.append(f"Invalid post_rollback_business_watermark: {post_wm!r}")
            elif isinstance(pre_wm, int) and post_wm < pre_wm:
                errors.append(f"Rollback watermark regressed: post={post_wm} < pre={pre_wm}")

            nh_b = doc.get("note_hash_before")
            nh_a = doc.get("note_hash_after")
            if not isinstance(nh_b, str) or not HEX64_RE.match(nh_b):
                errors.append(f"Invalid 64-hex note_hash_before: {nh_b!r}")
            if not isinstance(nh_a, str) or not HEX64_RE.match(nh_a):
                errors.append(f"Invalid 64-hex note_hash_after: {nh_a!r}")
            if isinstance(nh_b, str) and isinstance(nh_a, str) and nh_b != nh_a:
                errors.append(f"Rollback note hash mismatch: before={nh_b} != after={nh_a}")

            rca = doc.get("row_count_after")
            if not isinstance(rca, int) or isinstance(rca, bool) or rca <= 0:
                errors.append(f"Rollback case requires positive integer row_count_after, got {rca!r}")

        rca_any = doc.get("row_count_after")
        if rca_any is not None and (not isinstance(rca_any, int) or isinstance(rca_any, bool) or rca_any < 0):
            errors.append(f"row_count_after must be non-negative int or null, got {rca_any!r}")

    return errors


def validate_path(target: Path, *, check_artifacts_exist: bool = True) -> Dict[str, Any]:
    files: List[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.glob("*.json"))
    else:
        return {"ok": False, "errors": [f"Path not found: {target}"], "checked": 0}

    results: List[Dict[str, Any]] = []
    all_ok = True
    for fp in files:
        try:
            doc = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            all_ok = False
            results.append({"file": str(fp), "ok": False, "errors": [f"JSON parse error: {exc}"]})
            continue
        errs = validate_case_evidence(doc, check_artifacts_exist=check_artifacts_exist, base_dir=fp.parent)
        if errs:
            all_ok = False
        results.append({"file": str(fp), "case_id": doc.get("case_id"), "ok": len(errs) == 0, "errors": errs})
    return {"ok": all_ok, "checked": len(results), "results": results}


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="ev_schema_selftest_") as td:
        art = Path(td) / "obs.json"
        art.write_text('{"ok": true}\n', encoding="utf-8")

        valid_pass = build_case_evidence(
            case_id="Q14",
            run_id="run-1",
            commit="a" * 40,
            host_sha256="b" * 64,
            lane="sealed-macos",
            provider_mode="none-during-rollback",
            install_id="11111111-1111-4111-8111-111111111111",
            expected_active_digest="c" * 64,
            observed_active_digest="c" * 64,
            pre_rollback_business_watermark=3,
            post_rollback_business_watermark=3,
            note_hash_before="d" * 64,
            note_hash_after="d" * 64,
            row_count_after=7,
            observer_artifacts=[str(art)],
            disposition="PASS",
            started_at_utc="2026-11-28T00:00:00Z",
            finished_at_utc="2026-11-28T00:00:01Z",
            duration_ms=1000,
            os_build="macOS-27.0.1-26A434-arm64",
            child_events=[{"name": "sqlite_wal_observer", "ok": True, "expected_row_count": 7, "observed_row_count": 7}],
        )
        assert validate_case_evidence(valid_pass) == []

        bad_digest = dict(valid_pass, observed_active_digest="e" * 64)
        assert len(validate_case_evidence(bad_digest)) > 0

        bad_note = dict(valid_pass, note_hash_after="f" * 64)
        assert len(validate_case_evidence(bad_note)) > 0

        bad_missing_art = dict(valid_pass, observer_artifacts=[str(Path(td) / "nonexistent.json")])
        assert len(validate_case_evidence(bad_missing_art)) > 0

        bad_child = dict(valid_pass, child_events=[{"name": "ax", "ok": False}])
        assert len(validate_case_evidence(bad_child)) > 0

        bad_secret = dict(valid_pass, ui_timestamp="sk-secret-leak-999999")
        assert len(validate_case_evidence(bad_secret)) > 0

        bad_blocked = build_case_evidence(
            case_id="Q21",
            run_id="run-1",
            commit="a" * 40,
            host_sha256="b" * 64,
            lane="external-live",
            provider_mode="gemini-live",
            disposition="BLOCKED_ENV",
            missing_prerequisites=[],
        )
        assert len(validate_case_evidence(bad_blocked)) > 0

        good_blocked = dict(bad_blocked, missing_prerequisites=["OPENAI_API_KEY"])
        assert validate_case_evidence(good_blocked) == []

        # Q14 PASS with expected_active_digest=None must be rejected
        bad_q14_null_dig = dict(valid_pass, expected_active_digest=None)
        assert len(validate_case_evidence(bad_q14_null_dig)) > 0

        # external-live PASS with only controlled_* events must be rejected
        bad_live_pass = build_case_evidence(
            case_id="Q21",
            run_id="run-1",
            commit="a" * 40,
            host_sha256="b" * 64,
            lane="external-live",
            provider_mode="gemini+openai-live",
            observer_artifacts=[str(art)],
            disposition="PASS",
            started_at_utc="2026-11-28T00:00:00Z",
            finished_at_utc="2026-11-28T00:00:01Z",
            duration_ms=100,
            os_build="macOS-27.0.1-26A434-arm64",
            child_events=[
                {"name": "controlled_double_google", "ok": True},
                {"name": "controlled_double_openai", "ok": True},
            ],
        )
        assert len(validate_case_evidence(bad_live_pass)) > 0

        good_live_pass = dict(
            bad_live_pass,
            child_events=[
                {"name": "controlled_double_google", "ok": True},
                {"name": "live_gemini_generate", "ok": True},
                {"name": "live_openai_generate", "ok": True},
            ],
        )
        assert validate_case_evidence(good_live_pass) == []

    print("SELF_TEST_OK: evidence_schema verified strict Megaplan §10 PASS/BLOCKED_ENV/leak/digest/Q14 validation")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Megaplan §10 Evidence Schema Validator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate")
    p_val.add_argument("target")
    p_val.add_argument("--no-artifact-check", action="store_true")

    sub.add_parser("self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()
    if args.cmd == "validate":
        res = validate_path(Path(args.target), check_artifacts_exist=not args.no_artifact_check)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
