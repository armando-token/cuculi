#!/usr/bin/env python3
"""Shared helpers for Q01-Q26 & Q25 qualification suite."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OBSERVERS_DIR = REPO_ROOT / "eval" / "observers"
E2E_ROOT = REPO_ROOT / "eval" / "e2e"
PUBLIC_CSV_7ROWS = REPO_ROOT / "eval" / "fixtures" / "csv" / "public_invoice_7rows.csv"
TRICKY_CSV = REPO_ROOT / "eval" / "fixtures" / "csv" / "tricky_rfc4180.csv"
SAMPLE_TSV = REPO_ROOT / "eval" / "fixtures" / "csv" / "sample_tsv.tsv"
TEMPLATE_V1_PKG = REPO_ROOT / "templates" / "csv-review" / "dist" / "csv-review-1.0.0.deskpkg"
TEMPLATE_V11_PKG = REPO_ROOT / "templates" / "csv-review" / "dist" / "csv-review-1.1.0.deskpkg"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def full_git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        if len(out) == 40:
            return out
    except Exception:
        pass
    return "0" * 40


def os_build_str() -> str:
    if platform.system() == "Darwin":
        try:
            pv = subprocess.check_output(["sw_vers", "-productVersion"], text=True, timeout=3).strip()
            bv = subprocess.check_output(["sw_vers", "-buildVersion"], text=True, timeout=3).strip()
            return f"macOS-{pv}-{bv}-{platform.machine()}"
        except Exception:
            pass
    return f"{platform.system()}-{platform.release()}-{platform.machine()}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def resolve_bin(name: str, env_var: Optional[str] = None) -> Optional[Path]:
    if env_var:
        val = os.environ.get(env_var, "").strip()
        if val:
            p = Path(val)
            if p.exists():
                return p
    if name == "Studio.app":
        for cand in (
            REPO_ROOT / "target/aarch64-apple-darwin/release/bundle/macos/Studio.app",
            REPO_ROOT / "apps/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/Studio.app",
            REPO_ROOT / "target/release/bundle/macos/Studio.app",
        ):
            if cand.is_dir():
                return cand
        return None
    for cand in (
        REPO_ROOT / "target/debug" / name,
        REPO_ROOT / "target/release" / name,
        REPO_ROOT / "apps/desktop/src-tauri/target/debug" / name,
        REPO_ROOT / "apps/desktop/src-tauri/target/release" / name,
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name)
    return Path(found) if found else None


def resolve_host_sha256(prefer_release: bool = True) -> Optional[str]:
    if prefer_release:
        app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
        if app is not None:
            macho = app / "Contents" / "MacOS" / "antropic-desktop"
            if macho.is_file():
                return sha256_file(macho)
    e2e_bin = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    if e2e_bin is not None and e2e_bin.is_file():
        return sha256_file(e2e_bin)
    return None


def make_isolated_env(case_dir: Path, *, vault_mode: str = "file") -> Dict[str, str]:
    home_dir = case_dir / "home"
    data_root = case_dir / "data_root"
    apps_dir = home_dir / "Applications"
    tmp_dir = case_dir / "tmp"
    for d in (home_dir, home_dir / "Library" / "Application Support", apps_dir, data_root, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    orig_home = os.environ.get("HOME", str(Path.home()))
    env["PATH"] = f"{Path(orig_home) / '.cargo/bin'}:{Path(orig_home) / '.local/bin'}:{env.get('PATH', '')}"
    env["CARGO_HOME"] = os.environ.get("CARGO_HOME", str(Path(orig_home) / ".cargo"))
    env["RUSTUP_HOME"] = os.environ.get("RUSTUP_HOME", str(Path(orig_home) / ".rustup"))
    env["PLAYWRIGHT_BROWSERS_PATH"] = os.environ.get(
        "PLAYWRIGHT_BROWSERS_PATH", str(Path(orig_home) / "Library/Caches/ms-playwright")
    )
    env["HOME"] = str(home_dir)
    env["ANTROPIC_DATA_ROOT"] = str(data_root)
    env["TMPDIR"] = str(tmp_dir)
    env["ANTROPIC_KEYCHAIN_MODE"] = vault_mode
    env["ANTROPIC_KEYCHAIN_PATH"] = str(case_dir / "isolated_vault.json")
    return env


def run_proc(
    cmd: Sequence[str],
    *,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd or REPO_ROOT),
        env=env or os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def alloc_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class HttpDoubleProc:
    """Managed subprocess for eval/e2e/lib/http_doubles.mjs."""

    def __init__(
        self,
        *,
        mode: str,
        log_path: Path,
        summary_out: Optional[Path] = None,
        provider: str = "openai",
        scenario: str = "ok-json",
        hang_ms: Optional[int] = None,
        response_file: Optional[Path] = None,
        fail_count: Optional[int] = None,
    ) -> None:
        self.mode = mode
        self.log_path = log_path
        self.summary_out = summary_out
        self.provider = provider
        self.scenario = scenario
        self.hang_ms = hang_ms
        self.response_file = response_file
        self.fail_count = fail_count
        self.port: int = 0
        self.proc: Optional[subprocess.Popen] = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "HttpDoubleProc":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "node",
            str(E2E_ROOT / "lib" / "http_doubles.mjs"),
            "--mode",
            self.mode,
            "--port",
            "0",
            "--log",
            str(self.log_path),
        ]
        if self.summary_out is not None:
            cmd.extend(["--summary-out", str(self.summary_out)])
        if self.mode == "ai-provider":
            cmd.extend(["--provider", self.provider, "--scenario", self.scenario])
        if self.hang_ms is not None:
            cmd.extend(["--hang-ms", str(self.hang_ms)])
        if self.fail_count is not None:
            cmd.extend(["--fail-count", str(self.fail_count)])
        if self.response_file is not None:
            cmd.extend(["--response-file", str(self.response_file)])

        self.proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"http_doubles exited early ({self.proc.returncode}): {err}")
            line = self.proc.stdout.readline() if self.proc.stdout else ""
            if line.startswith("READY "):
                for tok in line.strip().split():
                    if tok.startswith("port="):
                        self.port = int(tok.split("=", 1)[1])
                        return self
            time.sleep(0.02)
        raise TimeoutError("Timed out waiting for http_doubles READY line")

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)


def write_artifact_json(path: Path, data: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return str(path)
