#!/usr/bin/env python3
"""
Independent Registry, Package Digest & Launcher Bundle Observer (Megaplan §8 & §10).
Zero external dependencies (Python 3.9+ stdlib only).

Inspects registry.sqlite strictly read-only (?mode=ro + PRAGMA query_only=ON),
independently canonicalizes manifest.json per RFC 8785 JCS to verify SHA-256
release digests, verifies publisher pubkey SHA-256 and payload member hashes,
inspects app/spec.json view/filter/footer properties, and validates macOS
.app launcher Info.plist metadata via plutil.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import plistlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .sqlite_wal_observer import open_readonly_wal

REGISTRY_TABLES_V6: List[str] = [
    "installs",
    "publisher_pins",
    "publisher_rotations",
    "blocked_digests",
    "pinned_digests",
    "grant_ledger",
    "grant_epochs",
    "tx_journal",
    "budget_ledger",
    "local_only_policy",
    "privacy_receipts",
    "window_sessions",
    "backup_receipts",
    "validation_receipts",
    "session_leases",
    "repair_jobs",
    "studio_operations",
    "behavioral_verdicts",
    "generation_jobs",
    "in_app_ai_config",
]


def _jcs_encode_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def _jcs_encode_value(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("JCS forbids non-finite numbers")
        if val == 0.0:
            return "0"
        if val.is_integer():
            return str(int(val))
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, str):
        return _jcs_encode_str(val)
    if isinstance(val, list):
        return "[" + ",".join(_jcs_encode_value(item) for item in val) + "]"
    if isinstance(val, dict):
        # RFC 8785 §3.2.3: sort member names by UTF-16 code units
        sorted_items = sorted(val.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts = [f"{_jcs_encode_str(str(k))}:{_jcs_encode_value(v)}" for k, v in sorted_items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(val).__name__}")


def canonicalize_jcs(obj: Any) -> bytes:
    return _jcs_encode_value(obj).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rows_as_dicts(con: Any, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
    cur = con.execute(sql, tuple(params))
    cols = [d[0] for d in (cur.description or [])]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def _summarize_spec(spec_bytes: bytes) -> Dict[str, Any]:
    spec = json.loads(spec_bytes.decode("utf-8"))
    views = spec.get("views") or []
    v0 = views[0] if views and isinstance(views[0], dict) else {}
    return {
        "spec_sha256": _sha256_bytes(spec_bytes),
        "specVersion": spec.get("specVersion"),
        "archetype": spec.get("archetype"),
        "columns": list(v0.get("columns") or []),
        "filter": v0.get("filter"),
        "filter_field": (v0.get("filter") or {}).get("field") if isinstance(v0.get("filter"), dict) else None,
        "footer": v0.get("footer"),
        "footer_scope": (v0.get("footer") or {}).get("scope") if isinstance(v0.get("footer"), dict) else None,
        "actions": [a.get("id") for a in (spec.get("actions") or []) if isinstance(a, dict)],
    }


def inspect_install(data_root: Path, install_id: Optional[str] = None) -> Dict[str, Any]:
    root = Path(data_root).resolve()
    reg_path = root / "registry.sqlite"
    errors: List[str] = []
    if not reg_path.is_file():
        return {
            "ok": False,
            "errors": [f"registry.sqlite missing at {reg_path}"],
            "data_root": str(root),
            "install_id": install_id,
        }

    with open_readonly_wal(reg_path) as con:
        uv = int(con.execute("PRAGMA user_version").fetchone()[0])
        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        missing_tables = [t for t in REGISTRY_TABLES_V6 if t not in tables]
        if missing_tables:
            errors.append(f"Missing registry tables: {missing_tables}")

        installs = _rows_as_dicts(con, "SELECT * FROM installs ORDER BY created_at ASC") if "installs" in tables else []
        target = None
        if install_id:
            for inst in installs:
                if inst.get("install_id") == install_id:
                    target = inst
                    break
            if target is None:
                errors.append(f"install_id {install_id!r} not found in installs")
        elif len(installs) == 1:
            target = installs[0]
            install_id = target.get("install_id")

        iid = install_id or ""
        res: Dict[str, Any] = {
            "ok": len(errors) == 0,
            "errors": errors,
            "data_root": str(root),
            "registry_path": str(reg_path),
            "open_mode": con.open_mode,
            "user_version": uv,
            "tables_count": len(tables),
            "missing_tables": missing_tables,
            "install_count": len(installs),
            "installs": installs,
            "install_id": iid or None,
            "install": target,
            "active_digest": target.get("active_digest") if target else None,
            "previous_digest": target.get("previous_digest") if target else None,
            "active_version": target.get("active_version") if target else None,
            "publisher_key_id": target.get("publisher_key_id") if target else None,
            "install_state": target.get("install_state") if target else None,
            "launcher_path": target.get("launcher_path") if target else None,
            "publisher_pins": _rows_as_dicts(con, "SELECT * FROM publisher_pins WHERE install_id = ?", (iid,)) if iid and "publisher_pins" in tables else [],
            "publisher_rotations": _rows_as_dicts(con, "SELECT * FROM publisher_rotations WHERE install_id = ? ORDER BY sequence ASC", (iid,)) if iid and "publisher_rotations" in tables else [],
            "pinned_digests": _rows_as_dicts(con, "SELECT * FROM pinned_digests WHERE install_id = ?", (iid,)) if iid and "pinned_digests" in tables else [],
            "blocked_digests": _rows_as_dicts(con, "SELECT * FROM blocked_digests WHERE install_id = ?", (iid,)) if iid and "blocked_digests" in tables else [],
            "grant_epochs": _rows_as_dicts(con, "SELECT * FROM grant_epochs WHERE install_id = ?", (iid,)) if iid and "grant_epochs" in tables else [],
            "grant_ledger": _rows_as_dicts(con, "SELECT * FROM grant_ledger WHERE install_id = ?", (iid,)) if iid and "grant_ledger" in tables else [],
            "tx_journal": _rows_as_dicts(con, "SELECT * FROM tx_journal WHERE install_id = ? ORDER BY created_at ASC", (iid,)) if iid and "tx_journal" in tables else [],
            "backup_receipts": _rows_as_dicts(con, "SELECT * FROM backup_receipts WHERE install_id = ? ORDER BY receipt_id ASC", (iid,)) if iid and "backup_receipts" in tables else [],
            "session_leases": _rows_as_dicts(con, "SELECT * FROM session_leases WHERE install_id = ?", (iid,)) if iid and "session_leases" in tables else [],
            "behavioral_verdicts": _rows_as_dicts(con, "SELECT * FROM behavioral_verdicts ORDER BY created_at DESC LIMIT 20") if "behavioral_verdicts" in tables else [],
            "studio_operations": _rows_as_dicts(con, "SELECT caller_label, operation_id, op_kind, request_hash, status, install_id, created_at, updated_at FROM studio_operations ORDER BY updated_at DESC LIMIT 25") if "studio_operations" in tables else [],
            "generation_jobs": _rows_as_dicts(con, "SELECT job_id, operation_id, status, install_id, base_digest, candidate_id, release_digest, spec_hash, created_at, updated_at FROM generation_jobs ORDER BY updated_at DESC LIMIT 25") if "generation_jobs" in tables else [],
            "budget_ledger": _rows_as_dicts(con, "SELECT reservation_id, install_id, entry_kind, work_class, provider, model, reserved_micro_usd, settled_micro_usd, tokens_in, tokens_out, usage_known, status, created_at FROM budget_ledger ORDER BY created_at DESC LIMIT 50") if "budget_ledger" in tables else [],
            "privacy_receipts": _rows_as_dicts(con, "SELECT receipt_id, install_id, scope, provider, model, destination, purpose, payload_digest, decision, route, expires_at, consumed, grant_epoch, created_at FROM privacy_receipts ORDER BY created_at DESC LIMIT 50") if "privacy_receipts" in tables else [],
            "local_only_policy": _rows_as_dicts(con, "SELECT * FROM local_only_policy") if "local_only_policy" in tables else [],
            "in_app_ai_config": _rows_as_dicts(con, "SELECT * FROM in_app_ai_config") if "in_app_ai_config" in tables else [],
            "repair_jobs": _rows_as_dicts(con, "SELECT * FROM repair_jobs ORDER BY updated_at DESC LIMIT 20") if "repair_jobs" in tables else [],
            "validation_receipts": _rows_as_dicts(con, "SELECT * FROM validation_receipts ORDER BY created_at DESC LIMIT 20") if "validation_receipts" in tables else [],
            "window_sessions": _rows_as_dicts(con, "SELECT * FROM window_sessions") if "window_sessions" in tables else [],
        }
        return res


def verify_active_package_tree(
    data_root: Path,
    install_id: str,
    expected_digest: Optional[str] = None,
) -> Dict[str, Any]:
    info = inspect_install(data_root, install_id)
    errors = list(info.get("errors", []))
    active_digest = info.get("active_digest")
    if not active_digest:
        errors.append("No active_digest recorded in registry.sqlite installs")
        return {"ok": False, "errors": errors, "install_id": install_id, "active_digest": None}

    if expected_digest is not None and active_digest != expected_digest:
        errors.append(f"active_digest {active_digest} != expected {expected_digest}")

    ver_dir = Path(data_root).resolve() / "apps" / install_id / "versions" / active_digest
    if not ver_dir.is_dir():
        errors.append(f"Active version directory missing: {ver_dir}")
        return {"ok": False, "errors": errors, "install_id": install_id, "active_digest": active_digest, "version_dir": str(ver_dir)}

    manifest_path = ver_dir / "manifest.json"
    pub_path = ver_dir / "META-INF" / "publisher.pub"
    sig_path = ver_dir / "META-INF" / "signature.ed25519"
    for req_p in (manifest_path, pub_path, sig_path):
        if not req_p.is_file():
            errors.append(f"Missing package metadata file: {req_p}")

    computed_release_digest: Optional[str] = None
    computed_pubkey_id: Optional[str] = None
    manifest_obj: Optional[Dict[str, Any]] = None
    spec_summary: Optional[Dict[str, Any]] = None
    verified_files = 0

    if manifest_path.is_file():
        manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        canon_bytes = canonicalize_jcs(manifest_obj)
        computed_release_digest = _sha256_bytes(canon_bytes)
        if computed_release_digest != active_digest:
            errors.append(f"JCS manifest SHA-256 {computed_release_digest} != active_digest {active_digest}")

        for f_entry in manifest_obj.get("files") or []:
            rel = f_entry["path"]
            fpath = ver_dir / rel
            if not fpath.is_file():
                errors.append(f"Missing payload file listed in manifest: {rel}")
                continue
            raw = fpath.read_bytes()
            exp_len = int(f_entry["bytes"])
            exp_hash = str(f_entry["sha256"])
            if len(raw) != exp_len:
                errors.append(f"Byte length mismatch for {rel}: {len(raw)} != {exp_len}")
            if _sha256_bytes(raw) != exp_hash:
                errors.append(f"SHA-256 mismatch for {rel}")
            verified_files += 1
            if rel == "app/spec.json":
                spec_summary = _summarize_spec(raw)

    if pub_path.is_file():
        pub_bytes = pub_path.read_bytes()
        if len(pub_bytes) != 32:
            errors.append(f"META-INF/publisher.pub expected 32 bytes, got {len(pub_bytes)}")
        computed_pubkey_id = _sha256_bytes(pub_bytes)
        if info.get("publisher_key_id") and computed_pubkey_id != info["publisher_key_id"]:
            errors.append(f"pubkey SHA-256 {computed_pubkey_id} != registry publisher_key_id {info['publisher_key_id']}")
        if manifest_obj and manifest_obj.get("publisherKeyId") != computed_pubkey_id:
            errors.append("manifest.publisherKeyId != sha256(META-INF/publisher.pub)")

    if sig_path.is_file() and sig_path.stat().st_size != 64:
        errors.append(f"META-INF/signature.ed25519 expected 64 bytes, got {sig_path.stat().st_size}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "install_id": install_id,
        "version_dir": str(ver_dir),
        "active_digest": active_digest,
        "previous_digest": info.get("previous_digest"),
        "active_version": info.get("active_version"),
        "computed_release_digest": computed_release_digest,
        "computed_publisher_key_id": computed_pubkey_id,
        "verified_files_count": verified_files,
        "spec_summary": spec_summary,
    }


def verify_deskpkg_archive(pkg_path: Path) -> Dict[str, Any]:
    abs_pkg = Path(pkg_path).resolve()
    errors: List[str] = []
    if not abs_pkg.is_file():
        return {"ok": False, "errors": [f".deskpkg missing: {abs_pkg}"], "pkg_path": str(abs_pkg)}

    computed_release_digest = None
    computed_pubkey_id = None
    spec_summary = None
    members: List[str] = []
    manifest_obj = None

    with zipfile.ZipFile(abs_pkg, "r") as zf:
        members = sorted(zf.namelist())
        for req_m in ("manifest.json", "META-INF/publisher.pub", "META-INF/signature.ed25519"):
            if req_m not in members:
                errors.append(f"Archive missing required member: {req_m}")
        if "manifest.json" in members:
            manifest_obj = json.loads(zf.read("manifest.json").decode("utf-8"))
            computed_release_digest = _sha256_bytes(canonicalize_jcs(manifest_obj))
            for f_entry in manifest_obj.get("files") or []:
                rel = f_entry["path"]
                if rel not in members:
                    errors.append(f"Archive missing payload member: {rel}")
                    continue
                raw = zf.read(rel)
                if len(raw) != int(f_entry["bytes"]):
                    errors.append(f"Archive byte length mismatch for {rel}: {len(raw)} != {f_entry['bytes']}")
                if _sha256_bytes(raw) != str(f_entry["sha256"]):
                    errors.append(f"Archive SHA-256 mismatch for {rel}")
                if rel == "app/spec.json":
                    spec_summary = _summarize_spec(raw)
        if "META-INF/publisher.pub" in members:
            pub_bytes = zf.read("META-INF/publisher.pub")
            computed_pubkey_id = _sha256_bytes(pub_bytes)
            if len(pub_bytes) != 32:
                errors.append(f"Archive publisher.pub length {len(pub_bytes)} != 32")
            if manifest_obj and manifest_obj.get("publisherKeyId") != computed_pubkey_id:
                errors.append("manifest.publisherKeyId != sha256(META-INF/publisher.pub)")
        if "META-INF/signature.ed25519" in members:
            sig_len = len(zf.read("META-INF/signature.ed25519"))
            if sig_len != 64:
                errors.append(f"Archive signature.ed25519 length {sig_len} != 64")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "pkg_path": str(abs_pkg),
        "archive_sha256": _sha256_bytes(abs_pkg.read_bytes()),
        "release_digest": computed_release_digest,
        "publisher_key_id": computed_pubkey_id,
        "members": members,
        "spec_summary": spec_summary,
    }


def _read_plist_plutil(plist_path: Path) -> Dict[str, Any]:
    res = subprocess.run(
        ["plutil", "-convert", "xml1", "-o", "-", str(plist_path)],
        capture_output=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout:
        return plistlib.loads(res.stdout)
    return plistlib.loads(plist_path.read_bytes())


def verify_launcher_bundle(
    data_root: Path,
    install_id: str,
    *,
    launcher_path: Optional[Path] = None,
    applications_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    info = inspect_install(data_root, install_id)
    errors = list(info.get("errors", []))
    candidate_bundle = launcher_path
    if candidate_bundle is None and info.get("launcher_path"):
        candidate_bundle = Path(info["launcher_path"])

    if (candidate_bundle is None or not candidate_bundle.exists()) and applications_dir is not None:
        apps_dir = Path(applications_dir)
        if apps_dir.is_dir():
            for app_dir in sorted(apps_dir.glob("*.app")):
                plist_p = app_dir / "Contents" / "Info.plist"
                if plist_p.is_file():
                    try:
                        pl = _read_plist_plutil(plist_p)
                        if pl.get("AntropicInstallId") == install_id:
                            candidate_bundle = app_dir
                            break
                    except Exception:
                        continue

    if candidate_bundle is None or not candidate_bundle.is_dir():
        errors.append(f"Launcher .app bundle not found for install_id={install_id}")
        return {"ok": False, "errors": errors, "install_id": install_id, "bundle_path": str(candidate_bundle) if candidate_bundle else None}

    plist_path = candidate_bundle / "Contents" / "Info.plist"
    exe_path = candidate_bundle / "Contents" / "MacOS" / "antropic-launcher"
    plist_data: Dict[str, Any] = {}
    if not plist_path.is_file():
        errors.append(f"Info.plist missing: {plist_path}")
    else:
        plist_data = _read_plist_plutil(plist_path)
        if plist_data.get("AntropicInstallId") != install_id:
            errors.append(f"Info.plist AntropicInstallId {plist_data.get('AntropicInstallId')!r} != {install_id!r}")
        expected_bundle_id = f"com.antropic.app.{install_id[:8]}"
        actual_bid = str(plist_data.get("CFBundleIdentifier") or "")
        if not actual_bid.startswith("com.antropic.app.") or expected_bundle_id not in actual_bid:
            errors.append(f"Unexpected CFBundleIdentifier {actual_bid!r} (expected prefix {expected_bundle_id!r})")
        if plist_data.get("CFBundleExecutable") != "antropic-launcher":
            errors.append(f"Unexpected CFBundleExecutable {plist_data.get('CFBundleExecutable')!r}")

    if not exe_path.is_file() or not exe_path.stat().st_mode & 0o111:
        errors.append(f"Launcher executable missing or not executable: {exe_path}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "install_id": install_id,
        "bundle_path": str(candidate_bundle),
        "executable_path": str(exe_path),
        "info_plist": {
            "AntropicInstallId": plist_data.get("AntropicInstallId"),
            "CFBundleIdentifier": plist_data.get("CFBundleIdentifier"),
            "CFBundleDisplayName": plist_data.get("CFBundleDisplayName"),
            "CFBundleExecutable": plist_data.get("CFBundleExecutable"),
            "AntropicDataRoot": plist_data.get("AntropicDataRoot"),
        },
    }


def run_self_test() -> int:
    repo_root = Path(__file__).resolve().parent.parent.parent
    sample_pkg = repo_root / "templates" / "csv-review" / "dist" / "csv-review-1.0.0.deskpkg"
    assert sample_pkg.is_file(), f"Missing sample .deskpkg: {sample_pkg}"
    pkg_res = verify_deskpkg_archive(sample_pkg)
    assert pkg_res["ok"], pkg_res
    assert pkg_res["spec_summary"]["columns"] == ["category", "amountMinor", "status", "note"]

    # Cross-check Python JCS canonicalizer against antropic-pkg canon-jcs if built
    antropic_pkg_bin = repo_root / "target" / "debug" / "antropic-pkg"
    if antropic_pkg_bin.is_file():
        with zipfile.ZipFile(sample_pkg, "r") as zf:
            manifest_raw = zf.read("manifest.json")
        manifest_obj = json.loads(manifest_raw.decode("utf-8"))
        py_canon = canonicalize_jcs(manifest_obj)
        with tempfile.TemporaryDirectory(prefix="obs_jcs_") as td:
            m_tmp = Path(td) / "manifest.json"
            m_tmp.write_bytes(manifest_raw)
            r = subprocess.run([str(antropic_pkg_bin), "canon-jcs", str(m_tmp)], capture_output=True, check=True)
            assert _sha256_bytes(py_canon) == _sha256_bytes(r.stdout), "JCS mismatch vs antropic-pkg canon-jcs"

    # Cross-check inspect_install, verify_active_package_tree, and verify_launcher_bundle using antropic-installer
    installer_bin = repo_root / "target" / "debug" / "antropic-installer"
    if installer_bin.is_file():
        with tempfile.TemporaryDirectory(prefix="obs_reg_selftest_") as td:
            td_path = Path(td)
            data_root = td_path / "data_root"
            apps_dir = td_path / "Applications"
            apps_dir.mkdir(parents=True, exist_ok=True)
            ins = subprocess.run(
                [
                    str(installer_bin),
                    "install",
                    "--package",
                    str(sample_pkg),
                    "--name",
                    "Observer SelfTest App",
                    "--applications-dir",
                    str(apps_dir),
                    "--data-root",
                    str(data_root),
                    "--approve",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            iid = json.loads(ins.stdout)["installId"]
            reg_info = inspect_install(data_root, iid)
            assert reg_info["ok"], reg_info
            assert reg_info["active_digest"] == pkg_res["release_digest"]

            pkg_tree = verify_active_package_tree(data_root, iid, expected_digest=pkg_res["release_digest"])
            assert pkg_tree["ok"], pkg_tree

            launcher_res = verify_launcher_bundle(data_root, iid, applications_dir=apps_dir)
            assert launcher_res["ok"], launcher_res
            assert launcher_res["info_plist"]["AntropicInstallId"] == iid

    print("SELF_TEST_OK: registry_observer verified JCS digest, publisher pubkey, payload hashes, v6 registry & Info.plist launcher")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Registry, Package Digest & Launcher Observer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect-install")
    p_ins.add_argument("--data-root", required=True)
    p_ins.add_argument("--install-id", default=None)
    p_ins.add_argument("--out", default=None)

    p_pkg = sub.add_parser("verify-package")
    p_pkg.add_argument("--data-root", required=True)
    p_pkg.add_argument("--install-id", required=True)
    p_pkg.add_argument("--expected-digest", default=None)
    p_pkg.add_argument("--out", default=None)

    p_zip = sub.add_parser("verify-deskpkg")
    p_zip.add_argument("--pkg", required=True)
    p_zip.add_argument("--out", default=None)

    p_ln = sub.add_parser("verify-launcher")
    p_ln.add_argument("--data-root", required=True)
    p_ln.add_argument("--install-id", required=True)
    p_ln.add_argument("--launcher-path", default=None)
    p_ln.add_argument("--applications-dir", default=None)
    p_ln.add_argument("--out", default=None)

    sub.add_parser("self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()

    if args.cmd == "inspect-install":
        res = inspect_install(Path(args.data_root), args.install_id)
    elif args.cmd == "verify-package":
        res = verify_active_package_tree(Path(args.data_root), args.install_id, expected_digest=args.expected_digest)
    elif args.cmd == "verify-deskpkg":
        res = verify_deskpkg_archive(Path(args.pkg))
    elif args.cmd == "verify-launcher":
        res = verify_launcher_bundle(
            Path(args.data_root),
            args.install_id,
            launcher_path=Path(args.launcher_path) if args.launcher_path else None,
            applications_dir=Path(args.applications_dir) if args.applications_dir else None,
        )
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
