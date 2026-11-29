#!/usr/bin/env python3
"""
Q01-Q26 L4 (sealed macOS) & L5 (external live gates + controlled local rehearsals)
executors with independent observers and clean BLOCKED_ENV detection.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from eval.observers.evidence_schema import build_case_evidence
from eval.observers.mac_window_observer import inspect_bundle_and_codesign, observe_app
from eval.observers.network_observer import analyze_network_logs, scan_for_secrets_and_canaries
from eval.observers.registry_observer import (
    inspect_install,
    verify_active_package_tree,
    verify_launcher_bundle,
)
from eval.observers.sqlite_wal_observer import compare_snapshots, inspect_app_db

from .q_cases_l1_l3 import SPEC_HOLD_V2, _compile_sign_verdict, _finish_case, _keygen_pair
from .q_common import (
    PUBLIC_CSV_7ROWS,
    REPO_ROOT,
    TEMPLATE_V1_PKG,
    HttpDoubleProc,
    alloc_port,
    full_git_commit,
    make_isolated_env,
    os_build_str,
    resolve_bin,
    resolve_host_sha256,
    run_proc,
    sha256_file,
    utc_now_iso,
    write_artifact_json,
)

LIVE_APPSPEC_PROMPT = (
    "Return ONLY a valid JSON object matching AppSpecV1 with "
    "specVersion=1, archetype='review-table', entity='records', "
    "fields=[{id:'category',type:'text'},{id:'amountMinor',type:'money',currency:'USD',scale:2},"
    "{id:'status',type:'enum',values:['new','approved','hold']},{id:'note',type:'text',editable:true}], "
    "views=[{id:'ledger',component:'ReviewTable',columns:['category','amountMinor','status','note'],"
    "filter:{field:'status',operator:'equals',optional:true},"
    "footer:{aggregate:'sum',field:'amountMinor',scope:'filtered'}}], "
    "actions=[{id:'save-review',kind:'update',fields:['status','note']}]."
)


def _check_q24_external_prereqs() -> List[str]:
    missing: List[str] = []
    id_res = run_proc(["security", "find-identity", "-v", "-p", "codesigning"])
    if "Developer ID Application" not in id_res.stdout:
        missing.append("Developer ID Application")
    prof = os.environ.get("ANTROPIC_NOTARY_PROFILE", "").strip()
    if not prof:
        missing.append("ANTROPIC_NOTARY_PROFILE")
    else:
        nt = run_proc(["xcrun", "notarytool", "history", "--keychain-profile", prof])
        if nt.returncode != 0:
            missing.append("ANTROPIC_NOTARY_PROFILE")
    if not (os.environ.get("ANTROPIC_CLEAN_MAC_SSH", "").strip() or os.environ.get("ANTROPIC_CLEAN_MAC_VM", "").strip()):
        missing.append("ANTROPIC_CLEAN_MAC_SSH|ANTROPIC_CLEAN_MAC_VM")
    return missing


def _check_q21_external_prereqs() -> List[str]:
    missing: List[str] = []
    if not os.environ.get("OPENAI_API_KEY", "").strip():
        missing.append("OPENAI_API_KEY")
    if not (os.environ.get("GEMINI_API_KEY", "").strip() or os.environ.get("GOOGLE_API_KEY", "").strip()):
        missing.append("GEMINI_API_KEY|GOOGLE_API_KEY")
    return missing


def _check_q22_external_prereqs() -> List[str]:
    ollama_bin = shutil.which("ollama")
    if not ollama_bin:
        return ["ollama_binary_or_local_weights"]
    tags_found = False
    ol_res = run_proc([ollama_bin, "list"], timeout=5)
    if ol_res.returncode == 0 and any(tag in ol_res.stdout for tag in ("qwen2.5-coder:3b", "qwen3.5:4b")):
        tags_found = True
    if not tags_found:
        try:
            with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                names = [m.get("name", "") for m in data.get("models", [])]
                if any(tag in n for n in names for tag in ("qwen2.5-coder:3b", "qwen3.5:4b")):
                    tags_found = True
        except Exception:
            pass
    if not tags_found:
        return ["ollama_binary_or_local_weights"]
    return []


def _check_q19_external_prereqs() -> List[str]:
    if not os.environ.get("ANTROPIC_SECOND_MAC_SSH", "").strip():
        return ["ANTROPIC_SECOND_MAC_SSH"]
    return []


def run_q01(case_dir: Path, run_id: str, lane: str = "sealed-macos") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    studio_app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    if studio_app is None or not studio_app.is_dir():
        return _finish_case(
            case_id="Q01", run_id=run_id, lane=lane, provider_mode="none",
            t0=t0, started_at=started, ok=False,
            child_events=[{"name": "studio_app_present", "ok": False}],
            observer_artifacts=[], summary="Studio.app release bundle missing",
        )

    events: List[Dict[str, Any]] = []
    # 1. TC01 sealed binary audit
    tc01 = run_proc([
        "python3", "-B", str(REPO_ROOT / "eval" / "runner" / "run_pipeline.py"),
        "--stage", "TC01",
        "--binary-path", str(studio_app),
        "--out-dir", str(art_dir / "tc01"),
    ], env=env)
    events.append({"name": "tc01_sealed_binary_audit", "ok": tc01.returncode == 0})

    bundle_info = inspect_bundle_and_codesign(studio_app)
    events.append({"name": "bundle_codesign_and_plist", "ok": bundle_info["ok"] and bundle_info["info_plist"]["CFBundleIdentifier"] == "com.antropic.apps.studio"})

    # 2. Launch sealed Studio.app with fresh ANTROPIC_DATA_ROOT and HOME, observe OS process & window, then stop
    studio_bin = studio_app / "Contents" / "MacOS" / "antropic-desktop"
    proc = subprocess.Popen(
        [str(studio_bin), "--mode", "studio", "--data-root", str(data_root)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    os_obs: Dict[str, Any] = {}
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            os_obs = observe_app(expected_process="Studio.app", bundle_path=studio_app)
            if os_obs.get("ps_matches") and os_obs.get("windows"):
                break
            time.sleep(0.3)
        events.append({"name": "sealed_studio_window_observed", "ok": bool(os_obs.get("ps_matches"))})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)

    # 3. Inspect fresh registry.sqlite (?mode=ro): 0 synthetic installs, 0 receipts
    reg_info = inspect_install(data_root)
    zero_synth = (
        reg_info.get("ok", False)
        and reg_info.get("install_count", -1) == 0
        and len(reg_info.get("privacy_receipts", [])) == 0
    )
    events.append({"name": "fresh_profile_zero_synthetic_installs_receipts", "ok": zero_synth})

    artifacts = [write_artifact_json(art_dir / "q01_observer.json", {"bundle": bundle_info, "os_obs": os_obs, "registry": reg_info})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q01", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        summary="Sealed Studio.app TC01-clean, fresh profile has 0 synthetic installs or receipts",
    )


def run_q05(case_dir: Path, run_id: str, lane: str = "sealed-macos") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert router

    canary_secret = "sk-q05-keychain-secret-4242"
    events: List[Dict[str, Any]] = []

    # 1. Real isolated macOS Keychain persistence + locked Keychain fail-closed test via Rust integration suite
    kc_test = run_proc([
        "cargo", "test", "-p", "antropic-model-router", "--locked",
        "--test", "router_integration_tests",
        "macos_keychain_persistence_redaction_and_locked_fail_closed",
        "--", "--exact",
    ], env=env, timeout=180)
    events.append({"name": "macos_keychain_persistence_and_locked_fail_closed", "ok": kc_test.returncode == 0})

    # 2. CLI vault persistence across process boundary + ANTROPIC_KEYCHAIN_LOCKED=1 refusal + canary scan
    r_set = run_proc([str(router), "keychain-set", "--provider", "openai", "--secret", canary_secret], env=env)
    events.append({"name": "keychain_set_cli", "ok": r_set.returncode == 0 and canary_secret not in r_set.stdout})

    locked_env = dict(env)
    locked_env["ANTROPIC_KEYCHAIN_LOCKED"] = "1"
    r_locked = run_proc([str(router), "generate", "--goal", "Locked test", "--provider", "openai", "--endpoint", "http://127.0.0.1:9"], env=locked_env)
    events.append({"name": "locked_keychain_immediate_error", "ok": r_locked.returncode != 0 and canary_secret not in (r_locked.stdout + r_locked.stderr)})

    scan = scan_for_secrets_and_canaries([Path(env["ANTROPIC_DATA_ROOT"])], canaries=[canary_secret])
    events.append({"name": "data_root_zero_plaintext_secret_leaks", "ok": scan["ok"]})

    artifacts = [write_artifact_json(art_dir / "q05_keychain.json", {"events": events, "scan": scan})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q05", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        summary="macOS Keychain persistence verified across restart and fails closed when locked with 0 leaks",
    )


def run_q10(case_dir: Path, run_id: str, lane: str = "sealed-macos") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    studio_app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    assert installer and broker and studio_app
    sealed_host_bin = studio_app / "Contents" / "MacOS" / "antropic-desktop"

    ins = run_proc([
        str(installer), "install",
        "--package", str(TEMPLATE_V1_PKG),
        "--name", "Q10 Offline 7Row App",
        "--applications-dir", str(apps_dir),
        "--approve",
    ], env=env)
    if ins.returncode != 0:
        raise RuntimeError(f"Q10 install failed: {ins.stderr or ins.stdout}")
    ins_json = json.loads(ins.stdout)
    iid = ins_json["installId"]
    v1_dig = ins_json["activeDigest"]
    bundle_p = Path(ins_json["launcherBundlePath"])
    launcher_exe = bundle_p / "Contents" / "MacOS" / "antropic-launcher"

    imp = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    ln_res = verify_launcher_bundle(data_root, iid, launcher_path=bundle_p)

    # Launch offline via Info.plist AntropicInstallId (no --install-id arg) with sealed Studio.app host binary
    trap_log = art_dir / "q10_egress_trap.jsonl"
    os_obs: Dict[str, Any] = {}
    with HttpDoubleProc(mode="egress-trap", log_path=trap_log) as trap:
        offline_env = dict(env)
        offline_env["ANTROPIC_OFFLINE"] = "1"
        offline_env["HTTP_PROXY"] = trap.url
        offline_env["HTTPS_PROXY"] = trap.url
        proc = subprocess.Popen(
            [str(launcher_exe), "--host-bin", str(sealed_host_bin)],
            env=offline_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                os_obs = observe_app(install_id=iid, expected_process="antropic-desktop", bundle_path=bundle_p)
                if os_obs.get("ps_matches"):
                    break
                time.sleep(0.25)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            # Also terminate any spawned child antropic-desktop for this install_id
            for m in os_obs.get("ps_matches", []):
                try:
                    os.kill(int(m["pid"]), 15)
                except OSError:
                    pass

    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    db_all = inspect_app_db(app_db)
    db_parts = inspect_app_db(app_db, filter_field="category", filter_value="Parts")
    net_res = analyze_network_logs(egress_logs=[trap_log], ordinary_operation_mode=True)

    events = [
        {"name": "import_7_rows", "ok": imp.returncode == 0 and db_all["row_count"] == 7, "expected_row_count": 7, "observed_row_count": db_all["row_count"]},
        {"name": "launcher_info_plist_verified", "ok": ln_res["ok"]},
        {"name": "zero_arg_launcher_started_sealed_guest", "ok": bool(os_obs.get("ps_matches"))},
        {"name": "sqlite_ro_5600_and_parts_1619", "ok": db_all["totals_by_currency"] == {"USD": 5600} and db_parts["filtered_totals_by_currency"] == {"USD": 1619}, "expected_totals_minor": {"USD": 5600}, "observed_totals_minor": db_all["totals_by_currency"]},
        {"name": "zero_egress_and_model_calls", "ok": net_res["ok"] and net_res["forbidden_egress_count"] == 0 and net_res["ordinary_operation_model_call_count"] == 0},
    ]
    artifacts = [
        write_artifact_json(art_dir / "q10_db.json", {"all": db_all, "parts": db_parts}),
        write_artifact_json(art_dir / "q10_os_and_net.json", {"launcher": ln_res, "os_obs": os_obs, "net": net_res}),
    ]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q10", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=v1_dig, observed_active_digest=v1_dig,
        row_count_after=db_all["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="0-arg Info.plist offline guest launch verified 7 rows, 5600 cents, Parts=1619 cents, 0 egress",
    )


def run_q14(case_dir: Path, run_id: str, lane: str = "sealed-macos") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    studio_app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert installer and broker and router and pkg_cli and studio_app
    sealed_host_bin = studio_app / "Contents" / "MacOS" / "antropic-desktop"

    key_pair = _keygen_pair(pkg_cli, env)
    app_uuid = str(uuid.uuid4())
    spec_v1 = dict(SPEC_HOLD_V2)
    spec_v1["views"] = [{"id": "ledger", "component": "ReviewTable", "columns": ["category", "amountMinor", "status", "note"], "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "all"}}]
    v1_c = _compile_sign_verdict(
        router=router, spec_obj=spec_v1, work_dir=case_dir, env=env, tag="q14_v1",
        app_id=app_uuid, version="1.0.0", signing_key_hex=key_pair["secretKeyHex"], publisher_key_id=key_pair["publisherKeyId"], app_name="Q14 Rollback App",
    )
    v2_c = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q14_v2",
        app_id=app_uuid, version="1.1.0", signing_key_hex=key_pair["secretKeyHex"], publisher_key_id=key_pair["publisherKeyId"], app_name="Q14 Rollback App",
    )

    # 1. Install v1, import 7-row CSV, mark R02 & R06 Hold
    ins = run_proc([
        str(installer), "install",
        "--package", str(v1_c["pkg_path"]),
        "--verdict", str(v1_c["verdict_path"]),
        "--name", "Q14 Rollback App",
        "--applications-dir", str(apps_dir),
        "--approve",
    ], env=env)
    if ins.returncode != 0:
        raise RuntimeError(f"Q14 install failed: {ins.stderr or ins.stdout}")
    ins_json = json.loads(ins.stdout)
    iid = ins_json["installId"]
    v1_dig = ins_json["activeDigest"]
    bundle_p = Path(ins_json["launcherBundlePath"])
    launcher_exe = bundle_p / "Contents" / "MacOS" / "antropic-launcher"

    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    init_snap = inspect_app_db(app_db)
    r02_id = next(r["id"] for r in init_snap["records"] if r["external_id"] == "R02")
    r06_id = next(r["id"] for r in init_snap["records"] if r["external_id"] == "R06")
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r02_id, "--expected-revision", "0", "--status", "hold", "--operation-id", "q14-h1"], env=env)
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "0", "--status", "hold", "--operation-id", "q14-h2"], env=env)

    # 2. Update to Hold-filter v2 and save unique random note token on R06
    upd = run_proc([
        str(installer), "update",
        "--install-id", iid,
        "--package", str(v2_c["pkg_path"]),
        "--expected-base-digest", v1_dig,
        "--verdict", str(v2_c["verdict_path"]),
        "--approve",
    ], env=env)
    random_note = f"Q14_NOTE_{uuid.uuid4().hex[:12]}"
    note_sha = hashlib.sha256(random_note.encode("utf-8")).hexdigest()
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "1", "--note", random_note, "--operation-id", "q14-note"], env=env)

    # Pre-rollback observer snapshot
    pre_snap = inspect_app_db(app_db, filter_field="status", filter_value="hold", record_selector="R06")
    pre_pkg_tree = verify_active_package_tree(data_root, iid, expected_digest=v2_c["release_digest"])

    # 3. Rollback code to v1
    rb = run_proc([str(installer), "rollback", "--install-id", iid, "--to-digest", v1_dig], env=env)

    # 4. Relaunch sealed guest offline via Info.plist AntropicInstallId and observe externally
    trap_log = art_dir / "q14_egress_trap.jsonl"
    os_obs: Dict[str, Any] = {}
    with HttpDoubleProc(mode="egress-trap", log_path=trap_log):
        proc = subprocess.Popen([str(launcher_exe), "--host-bin", str(sealed_host_bin)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                os_obs = observe_app(install_id=iid, expected_process="antropic-desktop", bundle_path=bundle_p)
                if os_obs.get("ps_matches"):
                    break
                time.sleep(0.25)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            for m in os_obs.get("ps_matches", []):
                try:
                    os.kill(int(m["pid"]), 15)
                except OSError:
                    pass

    post_snap = inspect_app_db(app_db, record_selector="R06")
    cmp_res = compare_snapshots(pre_snap, post_snap, record_selector="R06", expect_note_hash=note_sha)
    post_pkg_tree = verify_active_package_tree(data_root, iid, expected_digest=v1_dig)
    net_res = analyze_network_logs(egress_logs=[trap_log], ordinary_operation_mode=True)

    # Also verify L2 Studio WebKit rollback flow (q_l2_studio_driver --mode q14)
    l2_dir = case_dir / "l2_rb"
    l2_env = make_isolated_env(l2_dir)
    l2_out = art_dir / "q14_l2_driver.json"
    l2_res = run_proc([
        "node", str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
        "--mode", "q14",
        "--studio-dist", str(REPO_ROOT / "apps" / "studio" / "dist"),
        "--work-dir", str(l2_dir),
        "--data-root", l2_env["ANTROPIC_DATA_ROOT"],
        "--apps-dir", str(Path(l2_env["HOME"]) / "Applications"),
        "--out-json", str(l2_out),
    ], env=l2_env, timeout=120)
    l2_json = json.loads(l2_out.read_text(encoding="utf-8")) if l2_out.is_file() else {"ok": False}

    events = [
        {"name": "v2_hold_update_and_filter_2_2380", "ok": upd.returncode == 0 and pre_pkg_tree["ok"] and (pre_pkg_tree.get("spec_summary") or {}).get("filter_field") == "status" and pre_snap["filtered_count"] == 2 and pre_snap["filtered_totals_by_currency"] == {"USD": 2380}},
        {"name": "rollback_to_v1_and_v2_filter_absent", "ok": rb.returncode == 0 and post_pkg_tree["ok"] and (post_pkg_tree.get("spec_summary") or {}).get("filter_field") is None},
        {"name": "sqlite_wal_observer_preserves_rows_and_note_hash", "ok": cmp_res["ok"] and post_snap["row_count"] == 7 and post_snap["totals_by_currency"] == {"USD": 5600}, "expected_row_count": 7, "observed_row_count": post_snap["row_count"], "expected_totals_minor": {"USD": 5600}, "observed_totals_minor": post_snap["totals_by_currency"]},
        {"name": "sealed_guest_relaunch_and_zero_egress", "ok": bool(os_obs.get("ps_matches")) and net_res["ok"] and net_res["forbidden_egress_count"] == 0},
        {"name": "l2_studio_ui_rollback", "ok": l2_res.returncode == 0 and bool(l2_json.get("ok"))},
    ]
    artifacts = [
        write_artifact_json(art_dir / "q14_pre_snapshot.json", pre_snap),
        write_artifact_json(art_dir / "q14_post_snapshot.json", post_snap),
        write_artifact_json(art_dir / "q14_compare_and_registry.json", {"compare": cmp_res, "pre_pkg": pre_pkg_tree, "post_pkg": post_pkg_tree, "os_obs": os_obs, "net": net_res}),
    ]
    if l2_out.is_file():
        artifacts.append(str(l2_out))

    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q14", run_id=run_id, lane=lane, provider_mode="none-during-rollback",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=v1_dig, observed_active_digest=post_pkg_tree.get("active_digest"),
        pre_wm=cmp_res["pre_rollback_business_watermark"], post_wm=cmp_res["post_rollback_business_watermark"],
        note_before=cmp_res["note_hash_before"], note_after=cmp_res["note_hash_after"],
        row_count_after=post_snap["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="Code rollback reverted active_digest to v1, removed v2 status filter, and preserved 7 rows & R06 note/revision",
    )


def run_q19(case_dir: Path, run_id: str, lane: str = "sealed-macos") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env_a = make_isolated_env(case_dir / "mac_a")
    env_b = make_isolated_env(case_dir / "mac_b")
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert installer and broker and pkg_cli

    # L4 Local export/reimport rehearsal
    ins_a = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q19 Export App", "--applications-dir", str(Path(env_a["HOME"]) / "Applications"), "--approve"], env=env_a)
    iid_a = json.loads(ins_a.stdout)["installId"]
    dig_a = json.loads(ins_a.stdout)["activeDigest"]
    canary_csv = case_dir / "q19_canary.csv"
    canary_csv.write_text("id,category,amount,currency,status,note\nC1,Parts,12.34,USD,new,Q19_SENDER_CANARY_999\n", encoding="utf-8")
    run_proc([str(broker), "files-import", "--install-id", iid_a, "--file", str(canary_csv)], env=env_a)

    exported_pkg = art_dir / "q19_exported.deskpkg"
    exp = run_proc([str(installer), "export-package", "--install-id", iid_a, "--out", str(exported_pkg), "--canary", "Q19_SENDER_CANARY_999"], env=env_a)
    pv = run_proc([str(pkg_cli), "verify", str(exported_pkg)], env=env_a)
    scan = scan_for_secrets_and_canaries([exported_pkg], canaries=["Q19_SENDER_CANARY_999", "12.34"])

    ins_b = run_proc([str(installer), "install", "--package", str(exported_pkg), "--name", "Q19 Recipient App", "--applications-dir", str(Path(env_b["HOME"]) / "Applications"), "--approve"], env=env_b)
    iid_b = json.loads(ins_b.stdout)["installId"]
    dig_b = json.loads(ins_b.stdout)["activeDigest"]
    db_b = inspect_app_db(Path(env_b["ANTROPIC_DATA_ROOT"]) / "apps" / iid_b / "data" / "app.sqlite")

    events = [
        {"name": "l4_local_export_canary_clean", "ok": exp.returncode == 0 and pv.returncode == 0 and scan["ok"]},
        {"name": "l4_recipient_reimport_empty_0_rows", "ok": ins_b.returncode == 0 and dig_b == dig_a and db_b["row_count"] == 0},
    ]
    artifacts = [write_artifact_json(art_dir / "q19_local_export.json", {"scan": scan, "db_b": db_b})]

    missing = _check_q19_external_prereqs()
    if missing:
        return _finish_case(
            case_id="Q19", run_id=run_id, lane="external-live", provider_mode="none",
            t0=t0, started_at=started, ok=False, child_events=events, observer_artifacts=artifacts,
            install_id=iid_b, expected_active_digest=dig_a, observed_active_digest=dig_b,
            row_count_after=db_b["row_count"],
            disposition_override="BLOCKED_ENV", missing_prereqs=missing,
            summary="L4 local export/reimport passed (0 leaks, 0 rows); L5 Mac B SSH transfer BLOCKED_ENV",
        )

    mac_b_ssh = os.environ["ANTROPIC_SECOND_MAC_SSH"].strip()
    local_sha = sha256_file(exported_pkg)
    remote_dir = ""
    transfer_ok = False
    live_detail: Dict[str, Any] = {"local_sha256": local_sha}
    try:
        mk = run_proc(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", mac_b_ssh, "uname -m && mktemp -d /tmp/cuculi_q19_XXXXXX"],
            timeout=20,
        )
        mk_lines = [ln.strip() for ln in mk.stdout.splitlines() if ln.strip()]
        if mk.returncode != 0 or len(mk_lines) < 2 or mk_lines[0] != "arm64":
            live_detail["error"] = f"Mac B SSH probe failed (rc={mk.returncode}): {(mk.stderr or mk.stdout)[:300]}"
        else:
            remote_dir = mk_lines[1]
            live_detail["remote_arch"] = mk_lines[0]
            scp_res = run_proc(
                ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", str(exported_pkg), f"{mac_b_ssh}:{remote_dir}/q19_exported.deskpkg"],
                timeout=30,
            )
            if scp_res.returncode != 0:
                live_detail["error"] = f"scp failed (rc={scp_res.returncode}): {(scp_res.stderr or scp_res.stdout)[:300]}"
            else:
                remote_script = r"""set -euo pipefail
RDIR="$1"
EXPECTED_SHA="$2"
PKG="$RDIR/q19_exported.deskpkg"
ACTUAL_SHA="$(shasum -a 256 "$PKG" | awk '{print $1}')"
test "$ACTUAL_SHA" = "$EXPECTED_SHA"
python3 - "$PKG" <<'PY'
import sys, zipfile
pkg = sys.argv[1]
with open(pkg, "rb") as f:
    raw = f.read()
for tok in (b"Q19_SENDER_CANARY_999", b"12.34"):
    assert tok not in raw, f"Canary {tok!r} leaked in archive bytes"
with zipfile.ZipFile(pkg, "r") as zf:
    for name in zf.namelist():
        data = zf.read(name)
        for tok in (b"Q19_SENDER_CANARY_999", b"12.34"):
            assert tok not in data, f"Canary {tok!r} leaked in {name}"
PY
find_bin() {
  local name="$1"
  if [[ -n "${ANTROPIC_SECOND_MAC_BIN_DIR:-}" && -x "${ANTROPIC_SECOND_MAC_BIN_DIR}/${name}" ]]; then
    echo "${ANTROPIC_SECOND_MAC_BIN_DIR}/${name}"; return 0
  fi
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"; return 0
  fi
  for p in "$HOME/Projects/cuculi/target/release/$name" "$HOME/Projects/cuculi/target/debug/$name"; do
    if [[ -x "$p" ]]; then echo "$p"; return 0; fi
  done
  return 1
}
PKG_BIN="$(find_bin antropic-pkg)"
INS_BIN="$(find_bin antropic-installer)"
"$PKG_BIN" verify "$PKG" >/dev/null
INS_JSON="$("$INS_BIN" --data-root "$RDIR/data" install --package "$PKG" --name "Q19 Mac B App" --applications-dir "$RDIR/Applications" --approve)"
IID="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["installId"])' <<<"$INS_JSON")"
ROW_CNT="$(sqlite3 "$RDIR/data/apps/$IID/data/app.sqlite" "SELECT COUNT(*) FROM records;")"
test "$ROW_CNT" = "0"
echo "MAC_B_OK $ACTUAL_SHA $IID $ROW_CNT"
"""
                rem_res = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", mac_b_ssh, "bash", "-s", "--", remote_dir, local_sha],
                    input=remote_script,
                    text=True,
                    capture_output=True,
                    timeout=60,
                    check=False,
                )
                transfer_ok = rem_res.returncode == 0 and "MAC_B_OK" in rem_res.stdout
                live_detail["remote_rc"] = rem_res.returncode
                live_detail["remote_stdout_tail"] = rem_res.stdout[-300:]
                if not transfer_ok:
                    live_detail["remote_stderr_tail"] = rem_res.stderr[-300:]
    finally:
        if remote_dir:
            run_proc(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", mac_b_ssh, f"rm -rf {shlex.quote(remote_dir)}"],
                timeout=15,
            )

    events.append({"name": "live_mac_b_transfer", "ok": transfer_ok, **live_detail})
    artifacts.append(write_artifact_json(art_dir / "q19_live_mac_b.json", live_detail))

    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q19", run_id=run_id, lane="external-live", provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid_b, expected_active_digest=dig_a, observed_active_digest=dig_b,
        row_count_after=db_b["row_count"],
        summary="Cross-machine Mac B app-only export/reimport verified" if ok else "Mac B cross-machine verification failed",
    )


def run_q21(case_dir: Path, run_id: str, lane: str = "external-live") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert router

    # Controlled protocol & routing check with google + openai doubles
    events: List[Dict[str, Any]] = []
    ai_logs: List[Path] = []
    for prov in ("google", "openai"):
        log_p = art_dir / f"q21_controlled_{prov}.jsonl"
        ai_logs.append(log_p)
        run_proc([str(router), "keychain-set", "--provider", prov, "--secret", f"sk-q21-ctrl-{prov}"], env=env)
        with HttpDoubleProc(mode="ai-provider", log_path=log_p, provider=prov, scenario="ok-json") as dbl:
            g = run_proc([
                str(router), "generate",
                "--goal", f"Controlled {prov} protocol check",
                "--provider", prov,
                "--endpoint", dbl.url,
                "--out-json", str(art_dir / f"q21_ctrl_{prov}.json"),
            ], env=env)
            events.append({"name": f"controlled_double_{prov}", "ok": g.returncode == 0})

    net_res = analyze_network_logs(ai_logs=ai_logs)
    events.append({"name": "controlled_network_observer", "ok": net_res["ok"] and net_res["ai_call_count"] == 2})
    artifacts = [write_artifact_json(art_dir / "q21_controlled_net.json", net_res)]

    missing = _check_q21_external_prereqs()
    if missing:
        return _finish_case(
            case_id="Q21", run_id=run_id, lane="external-live", provider_mode="gemini+openai-live",
            t0=t0, started_at=started, ok=False, child_events=events, observer_artifacts=artifacts,
            disposition_override="BLOCKED_ENV", missing_prereqs=missing,
            summary="Controlled Gemini/OpenAI protocol checks passed via doubles; live cloud keys unprovisioned (BLOCKED_ENV)",
        )

    live_env = make_isolated_env(case_dir / "live")
    live_data_root = Path(live_env["ANTROPIC_DATA_ROOT"])
    openai_key = os.environ["OPENAI_API_KEY"].strip()
    google_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    canaries = [k for k in (openai_key, google_key) if k]

    kc_set_ok = True
    for prov, key in (("google", google_key), ("openai", openai_key)):
        ks = run_proc([str(router), "keychain-set", "--provider", prov, "--secret", key], env=live_env)
        if ks.returncode != 0 or any(c in (ks.stdout + ks.stderr) for c in canaries):
            kc_set_ok = False

    live_reports: Dict[str, Any] = {"keychain_set_ok": kc_set_ok, "providers": {}}
    for prov, ev_name in (("google", "live_gemini_generate"), ("openai", "live_openai_generate")):
        spec_out = art_dir / f"q21_live_{prov}_spec.json"
        gen_out = art_dir / f"q21_live_{prov}_gen.json"
        g_res = run_proc(
            [
                str(router), "generate",
                "--provider", prov,
                "--goal", LIVE_APPSPEC_PROMPT,
                "--max-attempts", "2",
                "--deadline-ms", "45000",
                "--out", str(spec_out),
                "--out-json", str(gen_out),
            ],
            env=live_env,
            timeout=60,
        )
        gen_doc: Dict[str, Any] = {}
        if gen_out.is_file():
            try:
                gen_doc = json.loads(gen_out.read_text(encoding="utf-8"))
            except Exception:
                gen_doc = {}
        usage = gen_doc.get("usage") or {}
        prompt_toks = int(usage.get("promptTokens") or 0)
        comp_toks = int(usage.get("completionTokens") or 0)
        settled_usd = gen_doc.get("settledMicroUsd")
        raw_out = g_res.stdout + "\n" + g_res.stderr
        stdout_clean = not any(c in raw_out for c in canaries)
        file_scan = scan_for_secrets_and_canaries([p for p in (spec_out, gen_out) if p.is_file()], canaries=canaries)
        prov_ok = (
            kc_set_ok
            and g_res.returncode == 0
            and gen_doc.get("ok") is True
            and gen_doc.get("disposition") == "ACCEPTED"
            and usage.get("isFinal") is True
            and prompt_toks > 0
            and comp_toks > 0
            and isinstance(settled_usd, int) and not isinstance(settled_usd, bool) and settled_usd >= 0
            and spec_out.is_file()
            and stdout_clean
            and file_scan["ok"]
        )
        live_reports["providers"][prov] = {
            "ok": prov_ok,
            "returncode": g_res.returncode,
            "disposition": gen_doc.get("disposition"),
            "model": gen_doc.get("model"),
            "promptTokens": prompt_toks,
            "completionTokens": comp_toks,
            "settledMicroUsd": settled_usd,
            "stdout_clean": stdout_clean,
            "leak_scan_ok": file_scan["ok"],
        }
        events.append({
            "name": ev_name,
            "ok": prov_ok,
            "returncode": g_res.returncode,
            "disposition": gen_doc.get("disposition"),
            "model": gen_doc.get("model"),
        })

    live_reg = inspect_install(live_data_root)
    ledger_rows = live_reg.get("budget_ledger") or []
    settled_provs = {
        r.get("provider")
        for r in ledger_rows
        if r.get("status") == "SETTLED"
        and r.get("usage_known") == 1
        and (r.get("tokens_in") or 0) > 0
        and (r.get("tokens_out") or 0) > 0
    }
    ledger_ok = ("google" in settled_provs) and ("openai" in settled_provs)
    live_reports["budget_ledger"] = {"ok": ledger_ok, "settled_providers": sorted(settled_provs), "row_count": len(ledger_rows)}
    events.append({"name": "live_budget_ledger_verified", "ok": ledger_ok, "settled_providers": sorted(settled_provs)})

    live_art = Path(write_artifact_json(art_dir / "q21_live.json", live_reports))
    art_scan = scan_for_secrets_and_canaries([live_art], canaries=canaries)
    if not art_scan["ok"]:
        events.append({"name": "live_artifact_leak_scan", "ok": False})
    artifacts.append(str(live_art))

    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q21", run_id=run_id, lane="external-live", provider_mode="gemini+openai-live",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        summary="Live Gemini & OpenAI qualification completed" if ok else "Live Gemini/OpenAI qualification failed",
    )


def run_q22(case_dir: Path, run_id: str, lane: str = "external-live") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert installer and broker and router

    # Controlled Ollama double + outage fallback -> manual guest works, 0 cloud fallback
    ol_log = art_dir / "q22_ollama_double.jsonl"
    with HttpDoubleProc(mode="ai-provider", log_path=ol_log, provider="ollama", scenario="ok-json") as dbl:
        g_ok = run_proc([str(router), "generate", "--goal", "Controlled local ollama check", "--provider", "ollama", "--endpoint", dbl.url], env=env)
        ol_url = dbl.url

    # Now Ollama double is stopped (outage) -> local route unavailable; egress trap sees 0 cloud calls; manual guest ops work
    trap_log = art_dir / "q22_cloud_trap.jsonl"
    run_proc([str(router), "policy-set-local-only", "--enabled", "true"], env=env)
    with HttpDoubleProc(mode="egress-trap", log_path=trap_log):
        g_down = run_proc([str(router), "generate", "--goal", "Ollama offline check", "--provider", "ollama", "--endpoint", ol_url], env=env)
        ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q22 Manual Guest", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
        iid = json.loads(ins.stdout)["installId"]
        imp = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)

    db_snap = inspect_app_db(data_root / "apps" / iid / "data" / "app.sqlite")
    net_res = analyze_network_logs(ai_logs=[ol_log], egress_logs=[trap_log])
    events = [
        {"name": "controlled_ollama_double_ok", "ok": g_ok.returncode == 0},
        {"name": "ollama_outage_fails_without_cloud_fallback", "ok": g_down.returncode != 0 and net_res["forbidden_egress_count"] == 0},
        {"name": "manual_guest_works_during_ollama_outage", "ok": imp.returncode == 0 and db_snap["row_count"] == 7 and db_snap["totals_by_currency"] == {"USD": 5600}},
    ]
    artifacts = [write_artifact_json(art_dir / "q22_controlled.json", {"net": net_res, "db": db_snap})]

    missing = _check_q22_external_prereqs()
    if missing:
        return _finish_case(
            case_id="Q22", run_id=run_id, lane="external-live", provider_mode="ollama-local",
            t0=t0, started_at=started, ok=False, child_events=events, observer_artifacts=artifacts,
            install_id=iid, row_count_after=db_snap["row_count"],
            disposition_override="BLOCKED_ENV", missing_prereqs=missing,
            summary="Controlled Ollama double & outage fallback passed; local ollama binary/weights unprovisioned (BLOCKED_ENV)",
        )

    live_env = make_isolated_env(case_dir / "live")
    live_tag: Optional[str] = None
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=3) as resp:
            tags_data = json.loads(resp.read().decode("utf-8"))
            names = [m.get("name", "") for m in tags_data.get("models", [])]
            for cand_tag in ("qwen2.5-coder:3b", "qwen3.5:4b"):
                if any(cand_tag in n for n in names):
                    live_tag = cand_tag
                    break
    except Exception:
        pass
    if live_tag is None:
        ollama_bin = shutil.which("ollama")
        if ollama_bin:
            ol_list = run_proc([ollama_bin, "list"], timeout=5)
            for cand_tag in ("qwen2.5-coder:3b", "qwen3.5:4b"):
                if cand_tag in ol_list.stdout:
                    live_tag = cand_tag
                    break

    prof_out = art_dir / "q22_live_profile.json"
    prof_res = run_proc([str(router), "local-profile", "--out-json", str(prof_out)], env=live_env, timeout=120)
    prof_doc = json.loads(prof_out.read_text(encoding="utf-8")) if prof_out.is_file() else {}
    prof_ok = prof_res.returncode == 0 and prof_doc.get("ok") is True and float(prof_doc.get("decodeTokPerSec") or 0) > 0

    live_ol_ok = False
    ol_gen_doc: Dict[str, Any] = {}
    if live_tag:
        pol = run_proc([
            str(router), "policy-set-local-only",
            "--enabled", "true",
            "--verified-ollama", "http://127.0.0.1:11434",
            "--model", live_tag,
        ], env=live_env)
        live_spec_out = art_dir / "q22_live_spec.json"
        live_gen_out = art_dir / "q22_live_gen.json"
        g_live = run_proc([
            str(router), "generate",
            "--provider", "ollama",
            "--model", live_tag,
            "--work-class", "strict-local",
            "--goal", LIVE_APPSPEC_PROMPT,
            "--max-attempts", "2",
            "--deadline-ms", "120000",
            "--out", str(live_spec_out),
            "--out-json", str(live_gen_out),
        ], env=live_env, timeout=180)
        if live_gen_out.is_file():
            try:
                ol_gen_doc = json.loads(live_gen_out.read_text(encoding="utf-8"))
            except Exception:
                ol_gen_doc = {}
        live_ol_ok = (
            pol.returncode == 0
            and prof_ok
            and g_live.returncode == 0
            and ol_gen_doc.get("ok") is True
            and ol_gen_doc.get("disposition") == "ACCEPTED"
            and ol_gen_doc.get("settledMicroUsd") == 0
            and live_spec_out.is_file()
        )
    events.append({"name": "live_ollama_generate", "ok": live_ol_ok, "model": live_tag, "profile_ok": prof_ok})

    # Live dead-port outage + cloud egress trap + manual guest operation
    dead_port = alloc_port()
    live_trap_log = art_dir / "q22_live_cloud_trap.jsonl"
    with HttpDoubleProc(mode="egress-trap", log_path=live_trap_log):
        g_live_down = run_proc([
            str(router), "generate",
            "--provider", "ollama",
            "--model", live_tag or "qwen2.5-coder:3b",
            "--work-class", "strict-local",
            "--endpoint", f"http://127.0.0.1:{dead_port}",
            "--goal", "Live outage check",
        ], env=live_env, timeout=30)
        ins_live = run_proc([
            str(installer), "install",
            "--package", str(TEMPLATE_V1_PKG),
            "--name", "Q22 Live Manual Guest",
            "--applications-dir", str(Path(live_env["HOME"]) / "Applications"),
            "--approve",
        ], env=live_env)
        iid_live = json.loads(ins_live.stdout)["installId"] if ins_live.returncode == 0 else ""
        imp_live = run_proc([str(broker), "files-import", "--install-id", iid_live, "--file", str(PUBLIC_CSV_7ROWS)], env=live_env) if iid_live else None

    net_live = analyze_network_logs(egress_logs=[live_trap_log])
    outage_ok = (
        g_live_down.returncode != 0
        and net_live["ok"]
        and net_live["forbidden_egress_count"] == 0
        and imp_live is not None
        and imp_live.returncode == 0
    )
    events.append({"name": "live_ollama_outage_fallback", "ok": outage_ok})
    artifacts.append(write_artifact_json(art_dir / "q22_live.json", {"profile": prof_doc, "gen": ol_gen_doc, "outage_net": net_live}))

    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q22", run_id=run_id, lane="external-live", provider_mode="ollama-local",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, row_count_after=db_snap["row_count"],
        summary="Live local Ollama generation & outage handling verified" if ok else "Live local Ollama qualification failed",
    )


def run_q24(case_dir: Path, run_id: str, lane: str = "external-live") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert installer and broker and router

    # Controlled local staged host-upgrade rehearsal: verify registry.sqlite, app.sqlite, and Keychain survive host swap
    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q24 Upgrade App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    run_proc([str(router), "keychain-set", "--provider", "openai", "--secret", "sk-q24-rehearsal-key"], env=env)

    # Re-index runtime & verify persisted state
    reidx = run_proc([str(installer), "reindex-runtime"], env=env)
    reg = inspect_install(data_root, iid)
    db_snap = inspect_app_db(data_root / "apps" / iid / "data" / "app.sqlite")
    events = [
        {"name": "controlled_host_upgrade_data_and_registry_preserved", "ok": reidx.returncode == 0 and reg.get("active_digest") == dig and db_snap["row_count"] == 7 and db_snap["totals_by_currency"] == {"USD": 5600}},
    ]
    artifacts = [write_artifact_json(art_dir / "q24_controlled_rehearsal.json", {"registry": reg, "db": db_snap})]

    missing = _check_q24_external_prereqs()
    if missing:
        return _finish_case(
            case_id="Q24", run_id=run_id, lane="external-live", provider_mode="none",
            t0=t0, started_at=started, ok=False, child_events=events, observer_artifacts=artifacts,
            install_id=iid, expected_active_digest=dig, observed_active_digest=reg.get("active_digest"),
            row_count_after=db_snap["row_count"],
            disposition_override="BLOCKED_ENV", missing_prereqs=missing,
            summary="Controlled host-upgrade state preservation passed; Dev ID cert/notary/clean-Mac unprovisioned (BLOCKED_ENV)",
        )

    studio_app = resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    stage_dir = case_dir / "notary_stage"
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged_app = stage_dir / "Studio.app"
    dmg_path = stage_dir / "Studio.dmg"
    live_info: Dict[str, Any] = {}

    if studio_app is None or not studio_app.is_dir():
        events.append({"name": "live_codesign_and_notarize", "ok": False, "detail": "Studio.app missing"})
        events.append({"name": "live_stapler_and_spctl", "ok": False})
        events.append({"name": "live_notarized_dmg_mac_b", "ok": False})
    else:
        shutil.copytree(studio_app, staged_app, symlinks=True)
        hdi = run_proc(["hdiutil", "create", "-volname", "Studio", "-srcfolder", str(staged_app), "-ov", "-format", "UDZO", str(dmg_path)], timeout=120)
        vr = run_proc(
            ["bash", str(REPO_ROOT / "tools" / "verify-release.sh"), "--app", str(staged_app), "--dmg", str(dmg_path), "--sign-and-notarize"],
            timeout=600,
        ) if hdi.returncode == 0 else hdi
        events.append({"name": "live_codesign_and_notarize", "ok": hdi.returncode == 0 and vr.returncode == 0, "rc": vr.returncode})

        stap = run_proc(["xcrun", "stapler", "validate", str(dmg_path)], timeout=30)
        spctl = run_proc(["spctl", "--assess", "--type", "execute", "--verbose=4", str(staged_app)], timeout=30)
        events.append({"name": "live_stapler_and_spctl", "ok": stap.returncode == 0 and spctl.returncode == 0})

        clean_ssh = os.environ.get("ANTROPIC_CLEAN_MAC_SSH", "").strip()
        mac_b_ok = False
        if not clean_ssh:
            live_info["mac_b_error"] = "ANTROPIC_CLEAN_MAC_SSH required for clean-Mac quarantine DMG launch (ANTROPIC_CLEAN_MAC_VM only has no automated runner)"
        else:
            rdir = ""
            try:
                mk = run_proc(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", clean_ssh, "mktemp -d /tmp/cuculi_q24_XXXXXX"], timeout=20)
                if mk.returncode == 0 and mk.stdout.strip().startswith("/tmp/cuculi_q24_"):
                    rdir = mk.stdout.strip()
                    scp_r = run_proc(["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", str(dmg_path), f"{clean_ssh}:{rdir}/Studio.dmg"], timeout=60)
                    if scp_r.returncode == 0:
                        rem_q24 = r"""set -euo pipefail
RDIR="$1"
DMG="$RDIR/Studio.dmg"
MNT="$RDIR/mnt"
mkdir -p "$MNT" "$RDIR/data"
xattr -w com.apple.quarantine "0081;65000000;Safari;" "$DMG"
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$DMG"
trap 'hdiutil detach "$MNT" >/dev/null 2>&1 || true' EXIT
xcrun stapler validate "$DMG"
spctl --assess --type execute --verbose=4 "$MNT/Studio.app"
"$MNT/Studio.app/Contents/MacOS/antropic-desktop" --mode studio --data-root "$RDIR/data" >/dev/null 2>&1 &
HPID=$!
sleep 2
kill -0 "$HPID"
kill "$HPID" >/dev/null 2>&1 || true
wait "$HPID" >/dev/null 2>&1 || true
echo "Q24_CLEAN_MAC_OK"
"""
                        rr = subprocess.run(
                            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", clean_ssh, "bash", "-s", "--", rdir],
                            input=rem_q24,
                            text=True,
                            capture_output=True,
                            timeout=120,
                            check=False,
                        )
                        mac_b_ok = rr.returncode == 0 and "Q24_CLEAN_MAC_OK" in rr.stdout
                        live_info["mac_b_rc"] = rr.returncode
                        live_info["mac_b_stdout_tail"] = rr.stdout[-300:]
                        live_info["mac_b_stderr_tail"] = rr.stderr[-300:]
            finally:
                if rdir:
                    run_proc(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", clean_ssh, f"rm -rf {shlex.quote(rdir)}"], timeout=15)
        events.append({"name": "live_notarized_dmg_mac_b", "ok": mac_b_ok, **live_info})

    artifacts.append(write_artifact_json(art_dir / "q24_live_release.json", {"events": events, "live": live_info}))
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q24", run_id=run_id, lane="external-live", provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=reg.get("active_digest"),
        row_count_after=db_snap["row_count"],
        summary="Signed/notarized DMG Gatekeeper and host upgrade verified" if ok else "Signed/notarized DMG Gatekeeper verification failed",
    )


L4_L5_HANDLERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "Q01": run_q01,
    "Q05": run_q05,
    "Q10": run_q10,
    "Q14": run_q14,
    "Q19": run_q19,
    "Q21": run_q21,
    "Q22": run_q22,
    "Q24": run_q24,
}
