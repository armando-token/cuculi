#!/usr/bin/env python3
"""
Independent Network Metadata & Secret/Canary Leak Observer (Megaplan §8 & §10).
Zero external dependencies (Python 3.9+ stdlib only).

Parses http_doubles.mjs JSONL logs (ai-provider, updater-cdn, egress-trap),
verifies zero leaked secrets and zero private DB canary tokens, counts
ai_call_count, ordinary_operation_model_call_count, and forbidden_egress_count,
and emits sanitized metadata summaries.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SECRET_PATTERNS: Sequence[re.Pattern[str]] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{8,}"),
    re.compile(r"Bearer\s+(?!\[REDACTED\])[A-Za-z0-9._-]{8,}", re.IGNORECASE),
)


def scan_for_secrets_and_canaries(
    paths: Sequence[Path],
    canaries: Sequence[str] = (),
) -> Dict[str, Any]:
    canary_bytes = [(c, c.encode("utf-8")) for c in canaries if c]
    hits: List[Dict[str, str]] = []
    files_scanned = 0

    def _scan_text_or_bytes(raw: bytes, location: str) -> None:
        for c_str, c_b in canary_bytes:
            if c_b in raw:
                hits.append({"location": location, "kind": "canary", "token": c_str})
        text = raw.decode("utf-8", errors="ignore")
        for pat in SECRET_PATTERNS:
            if pat.search(text):
                hits.append({"location": location, "kind": "secret_pattern", "pattern": pat.pattern})

    def _scan_file(fpath: Path) -> None:
        nonlocal files_scanned
        files_scanned += 1
        try:
            raw = fpath.read_bytes()
        except OSError as exc:
            hits.append({"location": str(fpath), "kind": "read_error", "detail": str(exc)})
            return
        _scan_text_or_bytes(raw, str(fpath))
        if fpath.suffix.lower() in (".zip", ".deskpkg") or raw[:4] == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(fpath, "r") as zf:
                    for info in zf.infolist():
                        if not info.is_dir():
                            _scan_text_or_bytes(zf.read(info.filename), f"{fpath}::{info.filename}")
            except zipfile.BadZipFile:
                pass

    for p_item in paths:
        p = Path(p_item)
        if not p.exists():
            continue
        if p.is_file():
            _scan_file(p)
        elif p.is_dir():
            for sub in sorted(p.rglob("*")):
                if sub.is_file():
                    _scan_file(sub)

    return {
        "ok": len(hits) == 0,
        "files_scanned": files_scanned,
        "leaks_found": len(hits),
        "hits": hits,
    }


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    entries: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        entries.append(json.loads(line))
    return entries


def analyze_network_logs(
    *,
    ai_logs: Sequence[Path] = (),
    egress_logs: Sequence[Path] = (),
    updater_logs: Sequence[Path] = (),
    canaries: Sequence[str] = (),
    ordinary_operation_mode: bool = False,
) -> Dict[str, Any]:
    all_paths: List[Path] = [Path(p) for p in (*ai_logs, *egress_logs, *updater_logs)]
    leak_report = scan_for_secrets_and_canaries(all_paths, canaries=canaries)

    ai_events: List[Dict[str, Any]] = []
    for p in ai_logs:
        ai_events.extend(_read_jsonl(Path(p)))

    egress_events: List[Dict[str, Any]] = []
    for p in egress_logs:
        egress_events.extend(_read_jsonl(Path(p)))

    updater_events: List[Dict[str, Any]] = []
    for p in updater_logs:
        updater_events.extend(_read_jsonl(Path(p)))

    status_counts: Counter[str] = Counter()
    destinations: set[str] = set()
    request_ids: List[str] = []
    scenarios: Counter[str] = Counter()
    unredacted_headers: List[str] = []

    for ev in ai_events + updater_events + egress_events:
        if ev.get("status_code") is not None:
            status_counts[str(ev["status_code"])] += 1
        if ev.get("url"):
            destinations.add(str(ev["url"]))
        if ev.get("request_id"):
            request_ids.append(str(ev["request_id"]))
        if ev.get("scenario"):
            scenarios[str(ev["scenario"])] += 1
        hdrs = ev.get("headers") or {}
        hdrs_lc = {str(k).lower(): v for k, v in hdrs.items()} if isinstance(hdrs, dict) else {}
        for sensitive in ("authorization", "x-api-key", "x-goog-api-key", "proxy-authorization", "cookie"):
            if sensitive in hdrs_lc and hdrs_lc[sensitive] != "[REDACTED]":
                unredacted_headers.append(f"{ev.get('mode', 'unknown')}:{sensitive}")

    ai_call_count = len(ai_events)
    ordinary_model_calls = ai_call_count if ordinary_operation_mode else 0
    forbidden_egress_count = len(egress_events)

    errors: List[str] = []
    if leak_report["leaks_found"] > 0:
        errors.append(f"Leaked secrets or canary tokens detected: {leak_report['hits']}")
    if unredacted_headers:
        errors.append(f"Unredacted sensitive headers in log: {unredacted_headers}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "ai_call_count": ai_call_count,
        "ordinary_operation_model_call_count": ordinary_model_calls,
        "forbidden_egress_count": forbidden_egress_count,
        "updater_call_count": len(updater_events),
        "status_counts": dict(status_counts),
        "scenarios": dict(scenarios),
        "destinations": sorted(destinations),
        "request_ids": request_ids,
        "leak_scan": leak_report,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="net_obs_selftest_") as td:
        td_path = Path(td)
        clean_ai = td_path / "ai.jsonl"
        clean_ai.write_text(
            json.dumps(
                {
                    "timestamp": "2026-11-28T00:00:00Z",
                    "request_id": "req_1",
                    "mode": "ai-provider",
                    "url": "/v1/chat/completions",
                    "headers": {"authorization": "[REDACTED]"},
                    "auth_header_present": True,
                    "scenario": "ok-json",
                    "status_code": 200,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        empty_trap = td_path / "trap.jsonl"
        empty_trap.write_text("", encoding="utf-8")

        res_ok = analyze_network_logs(ai_logs=[clean_ai], egress_logs=[empty_trap], canaries=["CANARY_ROW_1"])
        assert res_ok["ok"], res_ok
        assert res_ok["ai_call_count"] == 1
        assert res_ok["forbidden_egress_count"] == 0

        dirty_ai = td_path / "dirty_ai.jsonl"
        dirty_ai.write_text(
            json.dumps(
                {
                    "request_id": "req_2",
                    "mode": "ai-provider",
                    "url": "/v1/chat/completions",
                    "headers": {"authorization": "Bearer sk-leaked-token-123456"},
                    "status_code": 401,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        res_bad = analyze_network_logs(ai_logs=[dirty_ai], canaries=["CANARY_ROW_1"])
        assert not res_bad["ok"]
        assert res_bad["leak_scan"]["leaks_found"] >= 1

        dirty_goog = td_path / "dirty_goog.jsonl"
        dirty_goog.write_text(
            json.dumps(
                {
                    "request_id": "req_3",
                    "mode": "ai-provider",
                    "url": "/v1beta/models/gemini:generateContent",
                    "headers": {"X-Goog-Api-Key": "custom-goog-token-999"},
                    "status_code": 401,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        res_goog = analyze_network_logs(ai_logs=[dirty_goog])
        assert not res_goog["ok"]
        assert any("x-goog-api-key" in err for err in res_goog["errors"]), res_goog

        trap_hit = td_path / "trap_hit.jsonl"
        trap_hit.write_text(json.dumps({"mode": "egress-trap", "event": "http_request", "url": "/leak"}) + "\n", encoding="utf-8")
        res_trap = analyze_network_logs(egress_logs=[trap_hit])
        assert res_trap["forbidden_egress_count"] == 1

    print("SELF_TEST_OK: network_observer verified metadata aggregation, header redaction & secret/egress detection")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Network Metadata & Leak Observer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze")
    p_an.add_argument("--ai-log", action="append", default=[])
    p_an.add_argument("--egress-log", action="append", default=[])
    p_an.add_argument("--updater-log", action="append", default=[])
    p_an.add_argument("--canary", action="append", default=[])
    p_an.add_argument("--ordinary-op", action="store_true")
    p_an.add_argument("--out", default=None)

    p_cs = sub.add_parser("canary-scan")
    p_cs.add_argument("--paths", nargs="+", required=True)
    p_cs.add_argument("--canaries", nargs="+", required=True)

    sub.add_parser("self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()

    if args.cmd == "analyze":
        res = analyze_network_logs(
            ai_logs=[Path(p) for p in args.ai_log],
            egress_logs=[Path(p) for p in args.egress_log],
            updater_logs=[Path(p) for p in args.updater_log],
            canaries=args.canary,
            ordinary_operation_mode=args.ordinary_op,
        )
        payload = json.dumps(res, indent=2)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0 if res["ok"] else 1

    if args.cmd == "canary-scan":
        res = scan_for_secrets_and_canaries([Path(p) for p in args.paths], canaries=args.canaries)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
