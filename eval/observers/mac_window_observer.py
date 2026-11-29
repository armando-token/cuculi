#!/usr/bin/env python3
"""
Independent macOS Window, Process, Bundle & Accessibility Observer (Megaplan §8 & §10).
Combines a lazily compiled Swift probe (CoreGraphics, AppKit, ApplicationServices)
cached under gitignored artifacts/.cache/observers/mac_ax_probe with ps, codesign,
shasum, and plutil Info.plist inspection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SWIFT_SRC = Path(__file__).resolve().parent / "mac_window_observer.swift"
CACHE_DIR = REPO_ROOT / "artifacts" / ".cache" / "observers"
PROBE_BIN = CACHE_DIR / "mac_ax_probe"


def ensure_probe_binary(force_rebuild: bool = False) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    need_build = force_rebuild or not PROBE_BIN.is_file()
    if not need_build:
        try:
            if SWIFT_SRC.stat().st_mtime > PROBE_BIN.stat().st_mtime:
                need_build = True
        except OSError:
            need_build = True
    if need_build:
        tmp_bin = CACHE_DIR / f"mac_ax_probe.tmp.{os.getpid()}"
        cmd = [
            "swiftc",
            "-O",
            str(SWIFT_SRC),
            "-o",
            str(tmp_bin),
            "-framework",
            "AppKit",
            "-framework",
            "CoreGraphics",
            "-framework",
            "ApplicationServices",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            tmp_bin.unlink(missing_ok=True)
            raise RuntimeError(f"Failed compiling mac_window_observer.swift: {res.stderr or res.stdout}")
        tmp_bin.replace(PROBE_BIN)
    return PROBE_BIN


def run_swift_probe(
    *,
    filter_name: Optional[str] = None,
    pid: Optional[int] = None,
    ax_dump: bool = False,
) -> Dict[str, Any]:
    probe = ensure_probe_binary()
    cmd = [str(probe)]
    if filter_name:
        cmd.extend(["--filter-name", filter_name])
    if pid is not None:
        cmd.extend(["--pid", str(pid)])
    if ax_dump:
        cmd.append("--ax-dump")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
    if res.returncode != 0:
        return {"ok": False, "error": res.stderr or res.stdout, "axTrusted": False, "processes": [], "windows": []}
    return json.loads(res.stdout)


def list_ps_processes(match_substring: Optional[str] = None) -> List[Dict[str, Any]]:
    res = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,lstart=,args="],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    rows: List[Dict[str, Any]] = []
    if res.returncode != 0:
        return rows
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        # Format: PID PPID Day Mon DD HH:MM:SS YYYY ARGS...
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        try:
            pid_val = int(parts[0])
            ppid_val = int(parts[1])
        except ValueError:
            continue
        lstart = " ".join(parts[2:7])
        args_str = parts[7]
        if match_substring and match_substring.lower() not in args_str.lower():
            continue
        rows.append(
            {
                "pid": pid_val,
                "ppid": ppid_val,
                "lstart": lstart,
                "args": args_str,
            }
        )
    return rows


def inspect_bundle_and_codesign(bundle_or_bin: Path) -> Dict[str, Any]:
    target = Path(bundle_or_bin).resolve()
    errors: List[str] = []
    if not target.exists():
        return {"ok": False, "errors": [f"Target does not exist: {target}"], "path": str(target)}

    macho_path: Optional[Path] = None
    plist_data: Optional[Dict[str, Any]] = None
    if target.is_dir() and target.suffix == ".app":
        plist_file = target / "Contents" / "Info.plist"
        if plist_file.is_file():
            pl_res = subprocess.run(
                ["plutil", "-convert", "xml1", "-o", "-", str(plist_file)],
                capture_output=True,
                check=False,
            )
            if pl_res.returncode == 0 and pl_res.stdout:
                plist_data = plistlib.loads(pl_res.stdout)
            else:
                plist_data = plistlib.loads(plist_file.read_bytes())
            exe_name = plist_data.get("CFBundleExecutable")
            if exe_name:
                cand = target / "Contents" / "MacOS" / str(exe_name)
                if cand.is_file():
                    macho_path = cand
        if macho_path is None:
            macos_dir = target / "Contents" / "MacOS"
            if macos_dir.is_dir():
                for child in sorted(macos_dir.iterdir()):
                    if child.is_file() and os.access(child, os.X_OK):
                        macho_path = child
                        break
    elif target.is_file():
        macho_path = target

    macho_sha256: Optional[str] = None
    if macho_path and macho_path.is_file():
        h = hashlib.sha256()
        with macho_path.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        macho_sha256 = h.hexdigest()
    else:
        errors.append(f"Executable Mach-O not found under {target}")

    cs_res = subprocess.run(
        ["codesign", "--verify", "--strict", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    cs_display = subprocess.run(
        ["codesign", "-dv", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    codesign_ok = cs_res.returncode == 0

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "path": str(target),
        "macho_path": str(macho_path) if macho_path else None,
        "macho_sha256": macho_sha256,
        "codesign_verify_ok": codesign_ok,
        "codesign_verify_stderr": cs_res.stderr.strip(),
        "codesign_details": (cs_display.stderr or cs_display.stdout).strip().splitlines(),
        "info_plist": plist_data,
    }


def _contains_flag_pair(args_str: str, flag: str, value: str) -> bool:
    for needle in (f"{flag} {value}", f"{flag}={value}"):
        start = 0
        while True:
            idx = args_str.find(needle, start)
            if idx < 0:
                break
            before_ok = idx == 0 or args_str[idx - 1].isspace()
            after_pos = idx + len(needle)
            after_ok = after_pos == len(args_str) or args_str[after_pos].isspace()
            if before_ok and after_ok:
                return True
            start = idx + len(needle)
    return False


def _args_match_guest_install(
    args_str: str,
    install_id: str,
    expected_process: str = "antropic-desktop",
) -> bool:
    exe_part = args_str.split(" --", 1)[0].strip()
    exe_name = Path(exe_part).name if exe_part else ""
    exe_ok = (
        exe_name == expected_process
        or exe_part == expected_process
        or exe_part.endswith(f"/{expected_process}")
    )
    return (
        exe_ok
        and _contains_flag_pair(args_str, "--mode", "guest")
        and _contains_flag_pair(args_str, "--install-id", install_id)
    )


def observe_app(
    *,
    install_id: Optional[str] = None,
    expected_title: Optional[str] = None,
    expected_process: str = "antropic-desktop",
    bundle_path: Optional[Path] = None,
    ax_dump: bool = False,
) -> Dict[str, Any]:
    ps_procs = list_ps_processes(expected_process)
    if install_id:
        matching_ps = [
            p
            for p in ps_procs
            if _args_match_guest_install(p["args"], install_id, expected_process=expected_process)
        ]
    else:
        matching_ps = ps_procs

    target_pids = sorted({int(p["pid"]) for p in matching_ps})
    target_pid_set = set(target_pids)
    probe = run_swift_probe(
        pid=target_pids[0] if len(target_pids) == 1 else None,
        ax_dump=ax_dump and len(target_pids) == 1,
    )
    probe_procs = [
        p for p in probe.get("processes", []) if (not target_pid_set or p["pid"] in target_pid_set)
    ]
    probe_wins = [
        w for w in probe.get("windows", []) if (not target_pid_set or w["ownerPID"] in target_pid_set)
    ]
    onscreen_windows = [
        w for w in probe_wins if w.get("layer") == 0 and w.get("isOnscreen") is True
    ]
    is_focused = bool(
        target_pids
        and probe.get("frontmostPID") in target_pid_set
        and any(p.get("isActive") is True for p in probe_procs)
    )

    bundle_info = inspect_bundle_and_codesign(bundle_path) if bundle_path else None
    bundle_install_id_matched = True
    if bundle_info is not None and install_id is not None:
        plist_iid = (bundle_info.get("info_plist") or {}).get("AntropicInstallId")
        bundle_install_id_matched = bool(bundle_info.get("ok")) and (plist_iid == install_id)

    title_matched = True
    if expected_title is not None:
        win_titles = [w.get("title", "") for w in probe_wins] + [
            p.get("focusedWindowTitle") or "" for p in probe_procs
        ]
        title_matched = any(expected_title in t for t in win_titles)

    return {
        "ok": (
            bool(probe.get("ok"))
            and (not install_id or len(matching_ps) > 0)
            and title_matched
            and bundle_install_id_matched
        ),
        "ax_trusted": bool(probe.get("axTrusted")),
        "frontmost_pid": probe.get("frontmostPID"),
        "frontmost_bundle_id": probe.get("frontmostBundleID"),
        "session_screen_locked": probe.get("frontmostBundleID") == "com.apple.loginwindow",
        "install_id": install_id,
        "target_pids": target_pids,
        "is_focused": is_focused,
        "onscreen_windows": onscreen_windows,
        "bundle_install_id_matched": bundle_install_id_matched,
        "expected_title": expected_title,
        "title_matched": title_matched,
        "ps_matches": matching_ps,
        "running_apps": probe_procs,
        "windows": probe_wins,
        "ax_tree": probe.get("axTree"),
        "bundle_inspection": bundle_info,
    }


def run_self_test() -> int:
    probe_bin = ensure_probe_binary()
    assert probe_bin.is_file()
    snap = run_swift_probe()
    assert snap.get("ok") is True, snap
    assert isinstance(snap.get("axTrusted"), bool)
    assert isinstance(snap.get("processes"), list) and len(snap["processes"]) > 0
    assert isinstance(snap.get("windows"), list) and len(snap["windows"]) > 0
    assert isinstance(snap["windows"][0].get("zOrder"), int), snap["windows"][0]

    iid_sample = "11111111-2222-4333-8444-555555555555"
    assert _args_match_guest_install(f"/tmp/Studio.app/Contents/MacOS/antropic-desktop --mode guest --install-id {iid_sample}", iid_sample)
    assert _args_match_guest_install(f"antropic-desktop --mode=guest --install-id={iid_sample} --data-root /tmp/d", iid_sample)
    assert not _args_match_guest_install(f"/usr/bin/python3 --mode guest --install-id {iid_sample}", iid_sample)
    assert not _args_match_guest_install(f"/tmp/antropic-desktop --mode studio --install-id {iid_sample}", iid_sample)
    assert not _args_match_guest_install(f"/tmp/antropic-desktop --mode guest --install-id {iid_sample}0", iid_sample)

    studio_app = REPO_ROOT / "target" / "aarch64-apple-darwin" / "release" / "bundle" / "macos" / "Studio.app"
    if studio_app.is_dir():
        b_info = inspect_bundle_and_codesign(studio_app)
        assert b_info["ok"], b_info
        assert b_info["macho_sha256"] and len(b_info["macho_sha256"]) == 64
        assert b_info["info_plist"]["CFBundleIdentifier"] == "com.antropic.apps.studio"

    print(
        f"SELF_TEST_OK: mac_window_observer compiled {probe_bin.name}, ax_trusted={snap['axTrusted']}, "
        f"processes={len(snap['processes'])}, windows={len(snap['windows'])}"
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independent macOS Window/Process/AX Observer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--filter-name", default=None)
    p_snap.add_argument("--pid", type=int, default=None)
    p_snap.add_argument("--ax-dump", action="store_true")
    p_snap.add_argument("--out", default=None)

    p_obs = sub.add_parser("observe-app")
    p_obs.add_argument("--install-id", default=None)
    p_obs.add_argument("--expected-title", default=None)
    p_obs.add_argument("--expected-process", default="antropic-desktop")
    p_obs.add_argument("--bundle-path", default=None)
    p_obs.add_argument("--ax-dump", action="store_true")
    p_obs.add_argument("--out", default=None)

    p_bnd = sub.add_parser("inspect-bundle")
    p_bnd.add_argument("--path", required=True)
    p_bnd.add_argument("--out", default=None)

    sub.add_parser("self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()

    if args.cmd == "snapshot":
        res = run_swift_probe(filter_name=args.filter_name, pid=args.pid, ax_dump=args.ax_dump)
    elif args.cmd == "observe-app":
        res = observe_app(
            install_id=args.install_id,
            expected_title=args.expected_title,
            expected_process=args.expected_process,
            bundle_path=Path(args.bundle_path) if args.bundle_path else None,
            ax_dump=args.ax_dump,
        )
    elif args.cmd == "inspect-bundle":
        res = inspect_bundle_and_codesign(Path(args.path))
    else:
        return 2

    payload = json.dumps(res, indent=2)
    if getattr(args, "out", None):
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
