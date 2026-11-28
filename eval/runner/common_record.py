#!/usr/bin/env python3
"""Shared Common Run Record JSONL, Durable Checkpoint YAML, JUnit XML, retention pruner, and workspace discovery."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SUITE_VERSION = "0.1.0"
FIXTURE_VERSION = "2026-11-v1"
SDK_VERSION = "1.0.0"
HOST_VERSION = "0.1.0"
DEFAULT_RETENTION_DAYS = 14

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

NON_PROMOTABLE_STATUSES = frozenset({"rejected", "blocked", "inconclusive"})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id(prefix: str = "run") -> str:
    return f"{prefix}-{uuid.uuid4()}"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_policy_digest(policies_dir: Optional[Path] = None) -> str:
    pdir = policies_dir or (repo_root() / "eval" / "policies")
    h = hashlib.sha256()
    if pdir.is_dir():
        for p in sorted(pdir.glob("*.json")):
            h.update(p.name.encode("utf-8"))
            h.update(b"\x00")
            h.update(sha256_file(p).encode("utf-8"))
            h.update(b"\n")
    return h.hexdigest()


def get_git_commit(root: Optional[Path] = None) -> Optional[str]:
    r = root or repo_root()
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(r),
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return out or None
    except Exception:
        return None


def get_os_build() -> str:
    sys_name = platform.system()
    rel = platform.release()
    mach = platform.machine()
    if sys_name == "Darwin":
        try:
            pv = subprocess.check_output(["sw_vers", "-productVersion"], text=True, timeout=3).strip()
            bv = subprocess.check_output(["sw_vers", "-buildVersion"], text=True, timeout=3).strip()
            return f"macOS-{pv}-{bv}-{mach}"
        except Exception:
            pass
    return f"{sys_name}-{rel}-{mach}"


def get_ram_gb() -> Optional[int]:
    try:
        if platform.system() == "Darwin":
            raw = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
            return int(int(raw) // (1024 ** 3))
    except Exception:
        pass
    return None


def resolve_bin(name: str, env_var: Optional[str] = None) -> Optional[Path]:
    if env_var:
        val = os.environ.get(env_var, "").strip()
        if val and os.path.isfile(val) and os.access(val, os.X_OK):
            return Path(val)
    r = repo_root()
    candidates: List[Path] = []
    if name == "antropic-desktop":
        candidates.extend([
            r / "apps/desktop/src-tauri/target/debug/antropic-desktop",
            r / "apps/desktop/src-tauri/target/release/antropic-desktop",
            r / "target/debug/antropic-desktop",
            r / "target/release/antropic-desktop",
        ])
    elif name == "Studio.app":
        candidates.extend([
            r / "target/aarch64-apple-darwin/release/bundle/macos/Studio.app",
            r / "apps/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/Studio.app",
            r / "target/release/bundle/macos/Studio.app",
        ])
        for c in candidates:
            if c.is_dir():
                return c
        return None
    else:
        candidates.extend([
            r / "target/debug" / name,
            r / "target/release" / name,
            r / "apps/desktop/src-tauri/target/debug" / name,
            r / "apps/desktop/src-tauri/target/release" / name,
        ])
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    found = shutil.which(name)
    return Path(found) if found else None


def find_app_macho(app_or_bin: Path) -> Optional[Path]:
    if app_or_bin.is_file():
        return app_or_bin
    macos_dir = app_or_bin / "Contents" / "MacOS"
    if not macos_dir.is_dir():
        return None
    for p in sorted(macos_dir.iterdir()):
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None


def run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    home = Path.home()
    merged_env["PATH"] = f"{home / '.cargo/bin'}:{home / '.local/bin'}:{merged_env.get('PATH', '')}"
    if env:
        merged_env.update(env)
    return subprocess.run(
        list(cmd),
        cwd=str(cwd or repo_root()),
        env=merged_env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _sanitize_nullable(val: Any) -> Any:
    if val == "null":
        return None
    return val


def build_run_record(
    *,
    run_id: Optional[str] = None,
    parent_id: Optional[str] = None,
    job_id: str,
    task_id: str,
    phase: str,
    status: str,
    stage_outcome: str,
    verdict: Optional[str] = None,
    promotion_decision: Optional[str] = None,
    input_digest: Optional[str] = None,
    base_digest: Optional[str] = None,
    candidate_digest: Optional[str] = None,
    runner_type: str = "eval-harness",
    engine: Optional[str] = None,
    service_mode: Optional[str] = None,
    model_id: Optional[str] = None,
    model_digest: Optional[str] = None,
    quantization: Optional[str] = None,
    hardware_context: Optional[str] = None,
    edit_representation: Optional[str] = None,
    prompt_template_version: Optional[str] = None,
    prompt_template_hash: Optional[str] = None,
    seed: Optional[int] = None,
    requested_capabilities: Optional[List[str]] = None,
    allowed_capabilities: Optional[List[str]] = None,
    active_attempts: int = 1,
    max_attempts: int = 1,
    route_policy: Optional[str] = None,
    uncached_input: Optional[int] = None,
    cache_read: Optional[int] = None,
    cache_write: Optional[int] = None,
    visible_output: Optional[int] = None,
    billed_reasoning: Optional[int] = None,
    currency: Optional[str] = "USD",
    estimated_micro_usd: Optional[int] = None,
    reserved_micro_usd: Optional[int] = None,
    settled_micro_usd: Optional[int] = None,
    tariff_id: Optional[str] = None,
    ci_minutes: Optional[float] = None,
    assertions_passed: int = 0,
    assertions_failed: int = 0,
    exact_totals: Optional[bool] = None,
    record_count: Optional[int] = None,
    last_mutation_watermark: Optional[int] = None,
    ordinary_operation_model_call_count: Optional[int] = 0,
    forbidden_egress_count: Optional[int] = 0,
    retryable: bool = False,
    sanitized_failure_signature: Optional[str] = None,
    artifacts: Optional[List[str]] = None,
    reviewer: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if status not in ("accepted", "rejected", "blocked", "inconclusive"):
        raise ValueError(f"Invalid Disposition.status: {status!r}")

    if status in NON_PROMOTABLE_STATUSES:
        final_promo = "deny"
    else:
        final_promo = promotion_decision if promotion_decision in ("allow", "deny") else "allow"

    if verdict is None:
        verdict = "PASS" if status == "accepted" else status.upper()

    rec: Dict[str, Any] = {
        "Identity": {
            "run_id": run_id or new_run_id(job_id.lower()),
            "parent_id": _sanitize_nullable(parent_id),
            "job_id": job_id,
            "task_id": task_id,
            "suite_version": SUITE_VERSION,
            "fixture_version": FIXTURE_VERSION,
            "input_digest": _sanitize_nullable(input_digest),
            "base_digest": _sanitize_nullable(base_digest),
            "candidate_digest": _sanitize_nullable(candidate_digest),
            "git_commit": get_git_commit(),
            "host_version": HOST_VERSION,
            "sdk_version": SDK_VERSION,
        },
        "Environment": {
            "os_build": get_os_build(),
            "device": platform.machine() or "arm64",
            "ram": get_ram_gb(),
            "runner_type": runner_type,
            "engine": _sanitize_nullable(engine),
            "service_mode": _sanitize_nullable(service_mode),
            "model_id": _sanitize_nullable(model_id),
            "model_digest": _sanitize_nullable(model_digest),
            "quantization": _sanitize_nullable(quantization),
            "hardware_context": _sanitize_nullable(hardware_context),
        },
        "Work": {
            "edit_representation": _sanitize_nullable(edit_representation),
            "prompt_template_version": _sanitize_nullable(prompt_template_version),
            "prompt_template_hash": _sanitize_nullable(prompt_template_hash),
            "seed": seed,
            "requested_capabilities": requested_capabilities if requested_capabilities is not None else [],
            "allowed_capabilities": allowed_capabilities if allowed_capabilities is not None else [],
            "active_attempts": active_attempts,
            "max_attempts": max_attempts,
            "phase": phase,
            "route_policy": _sanitize_nullable(route_policy),
        },
        "Economics": {
            "uncached_input": uncached_input,
            "cache_read": cache_read,
            "cache_write": cache_write,
            "visible_output": visible_output,
            "billed_reasoning": billed_reasoning,
            "currency": _sanitize_nullable(currency),
            "estimated_micro_usd": estimated_micro_usd,
            "reserved_micro_usd": reserved_micro_usd,
            "settled_micro_usd": settled_micro_usd,
            "tariff_id": _sanitize_nullable(tariff_id),
            "ci_minutes": ci_minutes,
        },
        "Correctness": {
            "stage_outcome": stage_outcome,
            "assertions_passed": assertions_passed,
            "assertions_failed": assertions_failed,
            "exact_totals": exact_totals,
            "record_count": record_count,
            "last_mutation_watermark": last_mutation_watermark,
            "ordinary_operation_model_call_count": ordinary_operation_model_call_count,
            "forbidden_egress_count": forbidden_egress_count,
        },
        "Disposition": {
            "status": status,
            "verdict": verdict,
            "retryable": bool(retryable),
            "sanitized_failure_signature": _sanitize_nullable(sanitized_failure_signature),
            "artifacts": list(artifacts or []),
            "promotion_decision": final_promo,
            "timestamp": utc_now_iso(),
            "reviewer": _sanitize_nullable(reviewer),
        },
    }
    if extra:
        rec.update(extra)
    return rec


def write_jsonl(path: Path, records: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(r, separators=(",", ":")) for r in records]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def append_jsonl(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, separators=(",", ":")) + "\n")


def _yaml_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        return str(val)
    s = str(val)
    # Quote strings so _parse_simple_yaml (which strips quotes) & YAML 1.2 both parse cleanly
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_checkpoint_fields(
    *,
    run_id: str,
    task_id: str,
    stage: str,
    status: str,
    parent_id: Optional[str] = None,
    candidate_digest: Optional[str] = None,
    base_digest: Optional[str] = None,
    policy_digest: Optional[str] = None,
    attempts_used: int = 1,
    max_attempts: int = 1,
    reserved_micro_usd: Optional[int] = None,
    settled_micro_usd: Optional[int] = None,
    artifacts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "run_id": run_id,
        "parent_id": parent_id,
        "task_id": task_id,
        "stage": stage,
        "status": status,
        "candidate_digest": candidate_digest,
        "base_digest": base_digest,
        "suite_version": SUITE_VERSION,
        "policy_digest": policy_digest or compute_policy_digest(),
        "host_version": HOST_VERSION,
        "os_build": get_os_build(),
        "attempts_used": attempts_used,
        "max_attempts": max_attempts,
        "reserved_micro_usd": reserved_micro_usd,
        "settled_micro_usd": settled_micro_usd,
        "timestamp": utc_now_iso(),
        "artifacts": list(artifacts or []),
    }


def write_checkpoint_yaml(path: Path, fields: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = []
    for k in CHECKPOINT_YAML_FIELDS:
        v = fields.get(k)
        if k == "artifacts":
            items = list(v or [])
            if not items:
                lines.append("artifacts: []")
            else:
                lines.append("artifacts:")
                for item in items:
                    lines.append(f"  - {_yaml_scalar(str(item))}")
        else:
            lines.append(f"{k}: {_yaml_scalar(v)}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_junit_xml(path: Path, cases: Sequence[Dict[str, Any]], suite_name: str = "antropic-eval") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    failures = sum(1 for c in cases if c.get("status") in ("FAIL", "REJECTED", "rejected"))
    skipped = sum(1 for c in cases if c.get("status") in ("BLOCKED", "BLOCKED_ENV", "INCONCLUSIVE", "blocked", "inconclusive"))
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": suite_name,
            "tests": str(len(cases)),
            "failures": str(failures),
            "skipped": str(skipped),
            "timestamp": utc_now_iso(),
        },
    )
    for c in cases:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": str(c.get("classname", suite_name)),
                "name": str(c.get("name", "unknown")),
                "time": f"{float(c.get('duration_sec', 0.0)):.3f}",
            },
        )
        st = str(c.get("status", "PASS")).upper()
        msg = str(c.get("message", ""))
        if st in ("FAIL", "REJECTED"):
            f_el = ET.SubElement(tc, "failure", attrib={"message": msg or st})
            f_el.text = msg or st
        elif st in ("BLOCKED", "BLOCKED_ENV", "INCONCLUSIVE"):
            s_el = ET.SubElement(tc, "skipped", attrib={"message": msg or st})
            s_el.text = msg or st
    tree = ET.ElementTree(suite)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def prune_expired_runs(runs_root: Path, retention_days: int = DEFAULT_RETENTION_DAYS) -> List[str]:
    if not runs_root.is_dir():
        return []
    cutoff = time.time() - (max(1, retention_days) * 86400)
    removed: List[str] = []
    for entry in runs_root.iterdir():
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            if entry.is_dir():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                entry.unlink(missing_ok=True)
            removed.append(str(entry))
    return removed
