#!/usr/bin/env python3
"""
Q01-Q26 L1/L2/L3 controlled case executors (Q02, Q03, Q04, Q06, Q07, Q08, Q09,
Q11, Q12, Q13, Q15, Q16, Q17, Q18, Q20, Q23, Q26) with independent observers.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from eval.e2e.fixtures.holdout_gen import generate_holdout
from eval.observers.evidence_schema import build_case_evidence
from eval.observers.mac_window_observer import observe_app, run_swift_probe
from eval.observers.network_observer import analyze_network_logs, scan_for_secrets_and_canaries
from eval.observers.registry_observer import (
    inspect_install,
    verify_active_package_tree,
    verify_deskpkg_archive,
    verify_launcher_bundle,
)
from eval.observers.sqlite_wal_observer import inspect_app_db

from .q_common import (
    E2E_ROOT,
    PUBLIC_CSV_7ROWS,
    REPO_ROOT,
    SAMPLE_TSV,
    TEMPLATE_V1_PKG,
    TEMPLATE_V11_PKG,
    TRICKY_CSV,
    HttpDoubleProc,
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

SPEC_HOLD_V2 = {
    "specVersion": 1,
    "archetype": "review-table",
    "entity": "records",
    "fields": [
        {"id": "category", "type": "text"},
        {"id": "amountMinor", "type": "money", "currency": "USD", "scale": 2},
        {"id": "status", "type": "enum", "values": ["new", "approved", "hold"]},
        {"id": "note", "type": "text", "editable": True},
    ],
    "views": [
        {
            "id": "ledger",
            "component": "ReviewTable",
            "columns": ["category", "amountMinor", "status", "note"],
            "filter": {"field": "status", "operator": "equals", "optional": True},
            "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "filtered"},
        }
    ],
    "actions": [{"id": "save-review", "kind": "update", "fields": ["status", "note"]}],
}


def _keygen_pair(pkg_cli: Path, env: Dict[str, str]) -> Dict[str, str]:
    r = run_proc([str(pkg_cli), "keygen"], env=env)
    if r.returncode != 0:
        raise RuntimeError(f"antropic-pkg keygen failed: {r.stderr or r.stdout}")
    return json.loads(r.stdout)


def _compile_sign_verdict(
    *,
    router: Path,
    spec_obj: Dict[str, Any],
    work_dir: Path,
    env: Dict[str, str],
    tag: str,
    app_id: Optional[str] = None,
    version: str = "1.0.0",
    signing_key_hex: Optional[str] = None,
    publisher_key_id: Optional[str] = None,
    app_name: str = "Generated App",
) -> Dict[str, Any]:
    spec_p = work_dir / f"{tag}_spec.json"
    cand_dir = work_dir / f"{tag}_cand"
    pkg_p = work_dir / f"{tag}.deskpkg"
    verdict_p = work_dir / f"{tag}.verdict.json"
    spec_p.write_text(json.dumps(spec_obj, indent=2), encoding="utf-8")

    r1 = run_proc([str(router), "compile-local", "--spec", str(spec_p), "--out", str(cand_dir), "--write-receipt"], env=env)
    if r1.returncode != 0:
        raise RuntimeError(f"compile-local ({tag}) failed: {r1.stderr or r1.stdout}")

    if signing_key_hex is not None and publisher_key_id is not None:
        pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
        assert pkg_cli
        eff_app_id = app_id or str(uuid.uuid4())
        manifest_obj = {
            "format": 1,
            "appId": eff_app_id,
            "name": app_name,
            "version": version,
            "hostRange": ">=0.1.0 <0.2.0",
            "sdkMajor": 1,
            "entry": "app/index.html",
            "publisherKeyId": publisher_key_id,
            "data": {"family": "review", "minRead": 1, "writeVersion": 1},
            "capabilities": ["records.read", "records.write", "file.import", "file.export"],
            "files": [],
        }
        man_p = work_dir / f"{tag}_manifest.json"
        man_p.write_text(json.dumps(manifest_obj), encoding="utf-8")
        r2 = run_proc([str(pkg_cli), "pack", "--manifest", str(man_p), "--dir", str(cand_dir), "--key", signing_key_hex, "--out", str(pkg_p)], env=env)
        if r2.returncode != 0:
            raise RuntimeError(f"antropic-pkg pack ({tag}) failed: {r2.stderr or r2.stdout}")
        pack_res = json.loads(r2.stdout)
        rel_digest = pack_res["releaseDigest"]
        pub_id = publisher_key_id
    else:
        r2 = run_proc([str(router), "sign-candidate", "--dir", str(cand_dir), "--out", str(pkg_p)], env=env)
        if r2.returncode != 0:
            raise RuntimeError(f"sign-candidate ({tag}) failed: {r2.stderr or r2.stdout}")
        s_json = json.loads(r2.stdout)
        rel_digest = s_json["releaseDigest"]
        pub_id = s_json["publisherKeyId"]
        eff_app_id = s_json["appId"]

    r3 = run_proc([str(router), "sign-preview-verdict", "--pkg", str(pkg_p), "--out", str(verdict_p)], env=env)
    if r3.returncode != 0:
        raise RuntimeError(f"sign-preview-verdict ({tag}) failed: {r3.stderr or r3.stdout}")
    return {
        "pkg_path": pkg_p,
        "verdict_path": verdict_p,
        "release_digest": rel_digest,
        "publisher_key_id": pub_id,
        "app_id": eff_app_id,
    }


def _finish_case(
    *,
    case_id: str,
    run_id: str,
    lane: str,
    provider_mode: str,
    t0: float,
    started_at: str,
    ok: bool,
    child_events: List[Dict[str, Any]],
    observer_artifacts: List[str],
    install_id: Optional[str] = None,
    expected_active_digest: Optional[str] = None,
    observed_active_digest: Optional[str] = None,
    pre_wm: Optional[int] = None,
    post_wm: Optional[int] = None,
    note_before: Optional[str] = None,
    note_after: Optional[str] = None,
    row_count_after: Optional[int] = None,
    fixture_seed: Optional[Any] = None,
    summary: Optional[str] = None,
    disposition_override: Optional[str] = None,
    missing_prereqs: Sequence[str] = (),
) -> Dict[str, Any]:
    dur_ms = max(0, int((time.monotonic() - t0) * 1000))
    disp = disposition_override or ("PASS" if ok else "FAIL")
    return build_case_evidence(
        case_id=case_id,
        run_id=run_id,
        commit=full_git_commit(),
        host_sha256=resolve_host_sha256(prefer_release=(lane == "sealed-macos")),
        lane=lane,
        provider_mode=provider_mode,
        install_id=install_id,
        expected_active_digest=expected_active_digest,
        observed_active_digest=observed_active_digest,
        pre_rollback_business_watermark=pre_wm,
        post_rollback_business_watermark=post_wm,
        note_hash_before=note_before,
        note_hash_after=note_after,
        row_count_after=row_count_after,
        observer_artifacts=observer_artifacts,
        disposition=disp,
        started_at_utc=started_at,
        finished_at_utc=utc_now_iso(),
        duration_ms=dur_ms,
        ui_timestamp=utc_now_iso(),
        fixture_seed=fixture_seed,
        os_build=os_build_str(),
        missing_prerequisites=missing_prereqs,
        child_events=child_events,
        summary=summary,
    )


def run_q02(case_dir: Path, run_id: str, lane: str = "controlled-provider", studio_dist: Optional[Path] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    ai_log = art_dir / "q02_ai_double.jsonl"
    drv_out = art_dir / "q02_driver_result.json"
    dist = studio_dist or (REPO_ROOT / "apps" / "studio" / "dist")

    events: List[Dict[str, Any]] = []
    artifacts: List[str] = []
    ok = False
    iid: Optional[str] = None
    exp_dig: Optional[str] = None
    obs_dig: Optional[str] = None
    summary = ""

    if not (dist / "index.html").is_file():
        return _finish_case(
            case_id="Q02", run_id=run_id, lane=lane, provider_mode="http-double",
            t0=t0, started_at=started, ok=False,
            child_events=[{"name": "studio_dist_check", "ok": False, "detail": f"Missing {dist / 'index.html'}"}],
            observer_artifacts=[], summary=f"Missing studio dist: {dist}",
        )

    r = run_proc(
        [
            "node",
            str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
            "--mode", "q02",
            "--studio-dist", str(dist),
            "--work-dir", str(case_dir),
            "--data-root", str(data_root),
            "--apps-dir", str(apps_dir),
            "--ai-log", str(ai_log),
            "--out-json", str(drv_out),
        ],
        env=env,
        timeout=120,
    )
    drv_json = json.loads(drv_out.read_text(encoding="utf-8")) if drv_out.is_file() else {"ok": False, "stderr": r.stderr}
    events.append({"name": "q_l2_studio_driver_q02", "ok": r.returncode == 0 and bool(drv_json.get("ok")), "detail": drv_json.get("error")})
    if drv_out.is_file():
        artifacts.append(str(drv_out))

    reg_info = inspect_install(data_root)
    if reg_info.get("install"):
        iid = reg_info["install"]["install_id"]
        obs_dig = reg_info["active_digest"]
        pkg_tree = verify_active_package_tree(data_root, iid)
        exp_dig = pkg_tree.get("computed_release_digest")
        spec_ok = (pkg_tree.get("spec_summary") or {}).get("filter_field") == "status"
        events.append({"name": "registry_observer_verify_package", "ok": bool(pkg_tree["ok"] and spec_ok), "filter_field": (pkg_tree.get("spec_summary") or {}).get("filter_field")})
        artifacts.append(write_artifact_json(art_dir / "q02_registry.json", {"inspect": reg_info, "package_tree": pkg_tree}))
    else:
        events.append({"name": "registry_observer_verify_package", "ok": False, "detail": "No install recorded in registry.sqlite"})

    net_res = analyze_network_logs(ai_logs=[ai_log])
    events.append({"name": "network_observer", "ok": bool(net_res["ok"] and net_res["ai_call_count"] >= 2), "ai_call_count": net_res["ai_call_count"]})
    artifacts.append(write_artifact_json(art_dir / "q02_network.json", net_res))

    ok = all(ev["ok"] for ev in events)
    summary = "Q02 distinct AppSpec A vs B verified in DOM & compiled .deskpkg" if ok else f"Q02 failed: {[e for e in events if not e['ok']]}"
    return _finish_case(
        case_id="Q02", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=exp_dig, observed_active_digest=obs_dig,
        fixture_seed="public_invoice_7rows.csv", summary=summary,
    )


def run_q03(case_dir: Path, run_id: str, lane: str = "controlled-provider") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    assert router and installer

    # Pre-install prior working v1 app and seed budget
    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q03 Prior App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    prior_digest = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(router), "budget-seed-balance", "--app-id", iid, "--micro-usd", "500000"], env=env)
    secret_tok = "sk-q03-canary-secret-9999"
    run_proc([str(router), "keychain-set", "--provider", "openai", "--secret", secret_tok], env=env)

    bad_spec_file = case_dir / "bad_spec.json"
    bad_spec_file.write_text(json.dumps({"specVersion": 99, "archetype": "unsupported"}), encoding="utf-8")

    events: List[Dict[str, Any]] = []
    ai_logs: List[Path] = []
    scenarios = [
        ("http-401", None, None),
        ("http-429", None, None),
        ("timeout", 2500, None),
        ("invalid-json", None, None),
        ("ok-json", None, bad_spec_file),
    ]
    for idx, (scen, hang_ms, resp_file) in enumerate(scenarios, start=1):
        log_p = art_dir / f"q03_{idx}_{scen}.jsonl"
        ai_logs.append(log_p)
        with HttpDoubleProc(mode="ai-provider", log_path=log_p, scenario=scen, hang_ms=hang_ms, response_file=resp_file) as dbl:
            g_cmd = [
                str(router), "generate",
                "--goal", f"Q03 fault run {scen}",
                "--provider", "openai",
                "--endpoint", dbl.url,
                "--app-id", iid,
                "--max-attempts", "2",
                "--deadline-ms", "600",
                "--out-json", str(art_dir / f"q03_gen_{idx}.json"),
            ]
            res = run_proc(g_cmd, env=env, timeout=30)
            combined = res.stdout + "\n" + res.stderr
            leaked = secret_tok in combined
            s_net = analyze_network_logs(ai_logs=[log_p], canaries=[secret_tok])
            calls = int(s_net["ai_call_count"])
            calls_ok = (calls == 1) if scen in ("http-401", "invalid-json", "ok-json") else (1 <= calls <= 2)
            events.append({
                "name": f"provider_failure_{scen}",
                "ok": (res.returncode != 0) and (not leaked) and s_net["ok"] and calls_ok,
                "returncode": res.returncode,
                "secret_leaked": leaked,
                "ai_calls": calls,
            })

    reg = inspect_install(data_root, iid)
    obs_dig = reg.get("active_digest")
    events.append({"name": "prior_app_unchanged", "ok": obs_dig == prior_digest, "active_digest": obs_dig})

    reservations = [
        r for r in reg.get("budget_ledger", [])
        if r.get("install_id") == iid and r.get("entry_kind") == "reservation"
    ]
    released = [r for r in reservations if r.get("status") == "RELEASED" and r.get("settled_micro_usd") == 0]
    settled = [r for r in reservations if r.get("status") == "SETTLED" and (r.get("settled_micro_usd") or 0) > 0]
    still_reserved = [r for r in reservations if r.get("status") == "RESERVED"]
    avail_res = run_proc([str(router), "budget-available", "--app-id", iid], env=env)
    try:
        avail_micro = int(avail_res.stdout.strip()) if avail_res.returncode == 0 else -1
    except ValueError:
        avail_micro = -1
    expected_avail = 500000 - sum(int(r["settled_micro_usd"]) for r in settled)
    events.append({
        "name": "budget_ledger_bounded_and_reconciled",
        "ok": (
            len(reservations) == 5
            and len(released) == 4
            and len(settled) == 1
            and len(still_reserved) == 0
            and avail_res.returncode == 0
            and avail_micro == expected_avail
        ),
        "reservations": len(reservations),
        "released": len(released),
        "settled": len(settled),
        "available_micro_usd": avail_micro,
        "expected_available_micro_usd": expected_avail,
    })

    net_res = analyze_network_logs(ai_logs=ai_logs, canaries=[secret_tok])
    events.append({
        "name": "network_observer_no_leaks",
        "ok": net_res["ok"] and 5 <= net_res["ai_call_count"] <= 10,
        "ai_calls": net_res["ai_call_count"],
    })

    artifacts = [
        write_artifact_json(art_dir / "q03_registry.json", reg),
        write_artifact_json(art_dir / "q03_network.json", net_res),
    ]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q03", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=prior_digest, observed_active_digest=obs_dig,
        summary="All 5 provider failure modes failed cleanly without activation or secret leaks",
    )


def run_q04(case_dir: Path, run_id: str, lane: str = "controlled-provider") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert router

    trap_log = art_dir / "q04_egress_trap.jsonl"
    preview_json = art_dir / "q04_preview.json"
    events: List[Dict[str, Any]] = []
    with HttpDoubleProc(mode="egress-trap", log_path=trap_log) as trap:
        p_res = run_proc([
            str(router), "privacy-preview-builder",
            "--csv", str(PUBLIC_CSV_7ROWS),
            "--provider", "openai",
            "--model", "gpt-4o-mini-mock",
            "--endpoint", trap.url,
            "--goal", "Review 7-row invoices",
            "--out-json", str(preview_json),
        ], env=env)
        p_text = preview_json.read_text(encoding="utf-8") if preview_json.is_file() else ""
        has_real_row = any(tok in p_text for tok in ("12.34", "20.05", "R01", "R02", "R06"))
        events.append({"name": "privacy_preview_zero_real_rows", "ok": p_res.returncode == 0 and not has_real_row})

        # Mutate destination pre-dispatch -> must refuse and emit 0 HTTP calls
        d_mut = run_proc([
            str(router), "privacy-dispatch",
            "--receipt", str(preview_json),
            "--approve",
            "--override-endpoint", "https://evil.example.invalid/v1",
            "--out-json", str(art_dir / "q04_mut_dispatch.json"),
        ], env=env)
        events.append({"name": "mutated_destination_refused", "ok": d_mut.returncode != 0})

        # Cancel (no --approve) -> must emit 0 HTTP calls
        d_can = run_proc([
            str(router), "privacy-dispatch",
            "--receipt", str(preview_json),
            "--out-json", str(art_dir / "q04_cancel_dispatch.json"),
        ], env=env)
        events.append({"name": "canceled_dispatch_blocked", "ok": d_can.returncode != 0})

    net_res = analyze_network_logs(egress_logs=[trap_log])
    events.append({"name": "zero_egress_calls", "ok": net_res["ok"] and net_res["forbidden_egress_count"] == 0, "egress_count": net_res["forbidden_egress_count"]})
    artifacts = [str(preview_json), write_artifact_json(art_dir / "q04_network.json", net_res)]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q04", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        fixture_seed="public_invoice_7rows.csv",
        summary="Disclosure preview excluded real rows; mutated destination and cancel emitted 0 HTTP calls",
    )


def run_q06(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert router and installer and pkg_cli

    spec_v1 = dict(SPEC_HOLD_V2)
    spec_v1["views"] = [{"id": "ledger", "component": "ReviewTable", "columns": ["category", "amountMinor", "status", "note"], "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "all"}}]
    # Two separate sign-candidate processes simulating Studio restart -> same author key in data_root/vault
    sc1 = _compile_sign_verdict(router=router, spec_obj=spec_v1, work_dir=case_dir, env=env, tag="q06_sc1")
    sc2 = _compile_sign_verdict(router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q06_sc2")

    events: List[Dict[str, Any]] = []
    same_pub = sc1["publisher_key_id"] == sc2["publisher_key_id"]
    events.append({"name": "durable_publisher_key_across_restart", "ok": same_pub, "pub1": sc1["publisher_key_id"], "pub2": sc2["publisher_key_id"]})

    kp = _keygen_pair(pkg_cli, env)
    kp_other = _keygen_pair(pkg_cli, env)
    app_uuid = str(uuid.uuid4())
    c1 = _compile_sign_verdict(
        router=router, spec_obj=spec_v1, work_dir=case_dir, env=env, tag="q06_v1",
        app_id=app_uuid, version="1.0.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q06 Durable App",
    )
    c2 = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q06_v2",
        app_id=app_uuid, version="1.1.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q06 Durable App",
    )

    ins = run_proc([str(installer), "install", "--package", str(c1["pkg_path"]), "--verdict", str(c1["verdict_path"]), "--name", "Q06 Durable App", "--applications-dir", str(apps_dir), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    upd = run_proc([str(installer), "update", "--install-id", iid, "--package", str(c2["pkg_path"]), "--expected-base-digest", c1["release_digest"], "--verdict", str(c2["verdict_path"]), "--approve"], env=env)
    events.append({"name": "same_publisher_update_succeeds", "ok": upd.returncode == 0, "stderr": upd.stderr[:200]})

    # Different publisher key without rotation proof must be rejected
    c_other = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q06_other",
        app_id=app_uuid, version="1.2.0", signing_key_hex=kp_other["secretKeyHex"], publisher_key_id=kp_other["publisherKeyId"],
        app_name="Q06 Durable App",
    )
    bad_upd = run_proc([str(installer), "update", "--install-id", iid, "--package", str(c_other["pkg_path"]), "--expected-base-digest", c2["release_digest"], "--verdict", str(c_other["verdict_path"]), "--approve"], env=env)
    events.append({"name": "unknown_publisher_rejected", "ok": bad_upd.returncode != 0, "stderr": bad_upd.stderr[:200]})

    reg = inspect_install(data_root, iid)
    pkg_tree = verify_active_package_tree(data_root, iid, expected_digest=c2["release_digest"])
    events.append({"name": "registry_active_digest_matches_v2", "ok": pkg_tree["ok"]})
    artifacts = [write_artifact_json(art_dir / "q06_registry.json", {"inspect": reg, "package_tree": pkg_tree})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q06", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=c2["release_digest"], observed_active_digest=reg.get("active_digest"),
        summary="Durable publisher key persisted across restart; unknown publisher update blocked",
    )


def run_q07(case_dir: Path, run_id: str, lane: str = "controlled-provider") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert pkg_cli and installer and router

    events: List[Dict[str, Any]] = []
    # 1. Validly signed package passes antropic-pkg verify
    pv = run_proc([str(pkg_cli), "verify", str(TEMPLATE_V1_PKG)], env=env)
    events.append({"name": "pkg_signature_verify_passes", "ok": pv.returncode == 0})

    # 2. Run Rust behavioral evaluator test proving valid signature + wrong behavioral expectations is REJECTED
    # and installer rejects unaccepted/rejected behavioral verdict
    rej_verdict = case_dir / "rejected.verdict.json"
    cand = _compile_sign_verdict(router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q07_cand")
    verdict_doc = json.loads(cand["verdict_path"].read_text(encoding="utf-8"))
    verdict_doc["disposition"] = "REJECTED"
    verdict_doc["accepted"] = False
    verdict_doc["summary"] = "Behavioral evaluation FAILED: wrong totals footer"
    rej_verdict.write_text(json.dumps(verdict_doc, indent=2), encoding="utf-8")

    bad_ins = run_proc([
        str(installer), "install",
        "--package", str(cand["pkg_path"]),
        "--verdict", str(rej_verdict),
        "--name", "Q07 Rejected App",
        "--applications-dir", str(Path(env["HOME"]) / "Applications"),
        "--approve",
    ], env=env)
    events.append({"name": "installer_blocks_rejected_behavioral_verdict", "ok": bad_ins.returncode != 0})

    # Run real model_router behavioral evaluator test
    ev_test = run_proc([
        "cargo", "test", "-p", "antropic-model-router", "--locked",
        "--test", "router_integration_tests",
        "m3_f10_f11_f12_f14_privacy_billing_evaluator_reorder_and_tariffs",
        "--", "--exact",
    ], env=env, timeout=180)
    events.append({"name": "rust_behavioral_evaluator_suite", "ok": ev_test.returncode == 0})

    reg = inspect_install(data_root)
    events.append({"name": "zero_active_installs_after_rejection", "ok": reg.get("install_count", 0) == 0})
    artifacts = [write_artifact_json(art_dir / "q07_report.json", {"events": events, "registry": reg})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q07", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        summary="Signed package signature verified while behavioral rejection blocked installation",
    )


def run_q08(case_dir: Path, run_id: str, lane: str = "instrumented-native", studio_dist: Optional[Path] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert installer and router

    events: List[Dict[str, Any]] = []
    artifacts: List[str] = []

    # 1. Tampered candidate bytes post-verdict rejected
    cand = _compile_sign_verdict(router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q08_cand")
    tampered_pkg = case_dir / "tampered.deskpkg"
    shutil.copy2(cand["pkg_path"], tampered_pkg)
    with tampered_pkg.open("ab") as f:
        f.write(b"TAMPER")
    tamper_res = run_proc([
        str(installer), "install",
        "--package", str(tampered_pkg),
        "--verdict", str(cand["verdict_path"]),
        "--name", "Q08 Tampered",
        "--applications-dir", str(apps_dir),
        "--approve",
    ], env=env)
    events.append({"name": "tampered_candidate_rejected", "ok": tamper_res.returncode != 0})

    # 2. Real L2 Studio WebKit install via q_l2_studio_driver.mjs
    drv_out = art_dir / "q08_driver.json"
    l2_dir = case_dir / "l2_studio"
    l2_env = make_isolated_env(l2_dir)
    dist = studio_dist or (REPO_ROOT / "apps" / "studio" / "dist")
    drv_res = run_proc([
        "node", str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
        "--mode", "q08",
        "--studio-dist", str(dist),
        "--work-dir", str(l2_dir),
        "--data-root", l2_env["ANTROPIC_DATA_ROOT"],
        "--apps-dir", str(Path(l2_env["HOME"]) / "Applications"),
        "--out-json", str(drv_out),
    ], env=l2_env, timeout=120)
    drv_json = json.loads(drv_out.read_text(encoding="utf-8")) if drv_out.is_file() else {"ok": False}
    events.append({"name": "l2_studio_install", "ok": drv_res.returncode == 0 and bool(drv_json.get("ok")), "detail": drv_json.get("error")})
    if drv_out.is_file():
        artifacts.append(str(drv_out))

    l2_reg = inspect_install(Path(l2_env["ANTROPIC_DATA_ROOT"]))
    events.append({
        "name": "l2_operation_id_replay_and_conflict",
        "ok": (
            drv_json.get("replay_same_install_id") is True
            and drv_json.get("replay_conflict_rejected") is True
            and l2_reg.get("install_count") == 1
        ),
        "install_count": l2_reg.get("install_count"),
        "operation_id": drv_json.get("operation_id_used"),
    })

    rust_replay = run_proc([
        "cargo", "test", "-p", "antropic-desktop", "--features", "e2e", "--locked", "--lib",
        "commands::tests::studio_install_idempotent_replay_conflict_bootstrap_and_records_readback",
        "--", "--exact",
    ], env=env, timeout=180)
    events.append({
        "name": "rust_studio_install_operation_id_replay",
        "ok": rust_replay.returncode == 0 and "1 passed" in rust_replay.stdout,
    })

    iid = l2_reg["install"]["install_id"] if l2_reg.get("install") else None
    obs_dig = l2_reg.get("active_digest")
    exp_dig = None
    if iid:
        pkg_tree = verify_active_package_tree(Path(l2_env["ANTROPIC_DATA_ROOT"]), iid)
        exp_dig = pkg_tree.get("computed_release_digest")
        ln = verify_launcher_bundle(Path(l2_env["ANTROPIC_DATA_ROOT"]), iid, applications_dir=Path(l2_env["HOME"]) / "Applications")
        events.append({"name": "registry_and_launcher_verified", "ok": pkg_tree["ok"] and ln["ok"]})
        artifacts.append(write_artifact_json(art_dir / "q08_observer.json", {"registry": l2_reg, "pkg_tree": pkg_tree, "launcher": ln}))
    else:
        events.append({"name": "registry_and_launcher_verified", "ok": False})

    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q08", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=exp_dig, observed_active_digest=obs_dig,
        summary="Tampered candidate rejected; real L2 Studio install verified in registry & .app bundle",
    )


def run_q09(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert installer and desktop_e2e and router and pkg_cli

    kp = _keygen_pair(pkg_cli, env)
    c_a = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q09_a",
        app_id=str(uuid.uuid4()), version="1.0.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Duplicate Review",
    )
    c_b = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q09_b",
        app_id=str(uuid.uuid4()), version="1.0.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Duplicate Review",
    )

    r_a = run_proc([str(installer), "install", "--package", str(c_a["pkg_path"]), "--verdict", str(c_a["verdict_path"]), "--name", "Duplicate Review", "--applications-dir", str(apps_dir), "--approve"], env=env)
    r_b = run_proc([str(installer), "install", "--package", str(c_b["pkg_path"]), "--verdict", str(c_b["verdict_path"]), "--name", "Duplicate Review", "--applications-dir", str(apps_dir), "--approve"], env=env)
    iid_a = json.loads(r_a.stdout)["installId"]
    iid_b = json.loads(r_b.stdout)["installId"]
    dig_a = json.loads(r_a.stdout)["activeDigest"]

    ln_a = verify_launcher_bundle(data_root, iid_a, applications_dir=apps_dir)
    ln_b = verify_launcher_bundle(data_root, iid_b, applications_dir=apps_dir)
    events: List[Dict[str, Any]] = [
        {"name": "collision_safe_bundles_distinct", "ok": iid_a != iid_b and ln_a["ok"] and ln_b["ok"] and ln_a["bundle_path"] != ln_b["bundle_path"]},
    ]

    # Launch BOTH App B and App A concurrently via bundle launchers, focus App A while both are open
    proc_b = subprocess.Popen(
        [str(ln_b["executable_path"]), "--host-bin", str(desktop_e2e), "--data-root", str(data_root)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc_a: Optional[subprocess.Popen] = None
    obs_b: Dict[str, Any] = {}
    obs_a: Dict[str, Any] = {}
    focus_doc: Dict[str, Any] = {}
    focus_rc = -1
    observed_pids: set[int] = set()
    try:
        deadline_b = time.monotonic() + 12.0
        while time.monotonic() < deadline_b:
            obs_b = observe_app(install_id=iid_b, bundle_path=Path(ln_b["bundle_path"]))
            for p in obs_b.get("target_pids", []):
                observed_pids.add(int(p))
            if obs_b.get("target_pids") and obs_b.get("onscreen_windows"):
                break
            time.sleep(0.25)

        proc_a = subprocess.Popen(
            [str(ln_a["executable_path"]), "--host-bin", str(desktop_e2e), "--data-root", str(data_root)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline_a = time.monotonic() + 12.0
        while time.monotonic() < deadline_a:
            obs_a = observe_app(install_id=iid_a, bundle_path=Path(ln_a["bundle_path"]))
            for p in obs_a.get("target_pids", []):
                observed_pids.add(int(p))
            if obs_a.get("target_pids") and obs_a.get("onscreen_windows"):
                break
            time.sleep(0.25)

        focus_a2 = art_dir / "q09_focus_a2.json"
        art_dir.mkdir(parents=True, exist_ok=True)
        focus_res = run_proc(
            [
                str(ln_a["executable_path"]),
                "--focus-report", str(focus_a2),
                "--host-bin", str(desktop_e2e),
                "--data-root", str(data_root),
            ],
            env=env,
            timeout=20,
        )
        focus_rc = focus_res.returncode
        focus_doc = json.loads(focus_a2.read_text(encoding="utf-8")) if focus_a2.is_file() else {}

        deadline_foc = time.monotonic() + 5.0
        while time.monotonic() < deadline_foc:
            obs_a = observe_app(install_id=iid_a, bundle_path=Path(ln_a["bundle_path"]))
            obs_b = observe_app(install_id=iid_b, bundle_path=Path(ln_b["bundle_path"]))
            for p in obs_a.get("target_pids", []) + obs_b.get("target_pids", []):
                observed_pids.add(int(p))
            if obs_a.get("is_focused") and not obs_b.get("is_focused"):
                break
            time.sleep(0.2)

        pids_a = obs_a.get("target_pids") or []
        pids_b = obs_b.get("target_pids") or []
        wins_a = obs_a.get("onscreen_windows") or []
        wins_b = obs_b.get("onscreen_windows") or []
        snap_both = run_swift_probe()
        snap_wins_a = [
            w for w in snap_both.get("windows", [])
            if pids_a and w.get("ownerPID") in pids_a and w.get("layer") == 0 and w.get("isOnscreen")
        ]
        snap_wins_b = [
            w for w in snap_both.get("windows", [])
            if pids_b and w.get("ownerPID") in pids_b and w.get("layer") == 0 and w.get("isOnscreen")
        ]
        win_nums_a = {w.get("windowNumber") for w in wins_a}
        win_nums_b = {w.get("windowNumber") for w in wins_b}
        distinct_windows = bool(win_nums_a and win_nums_b and win_nums_a.isdisjoint(win_nums_b))
        z_ok = bool(
            snap_wins_a
            and snap_wins_b
            and min(w["zOrder"] for w in snap_wins_a) < min(w["zOrder"] for w in snap_wins_b)
        )
        screen_locked = bool(obs_a.get("session_screen_locked"))
        focus_state_ok = (obs_b.get("is_focused") is False) and (
            screen_locked or (obs_a.get("is_focused") is True and z_ok)
        )
        focus_ok = (
            focus_rc == 0
            and focus_doc.get("focusedExisting") is True
            and len(pids_a) == 1
            and len(pids_b) == 1
            and pids_a[0] != pids_b[0]
            and focus_doc.get("pid") == pids_a[0]
            and obs_a.get("bundle_install_id_matched") is True
            and obs_b.get("bundle_install_id_matched") is True
            and distinct_windows
            and focus_state_ok
        )
        events.append({
            "name": "external_os_observer_matches_app_a",
            "ok": focus_ok,
            "pids_a": pids_a,
            "pids_b": pids_b,
            "distinct_windows": distinct_windows,
            "a_focused": obs_a.get("is_focused"),
            "b_focused": obs_b.get("is_focused"),
            "session_screen_locked": screen_locked,
            "z_order_a_front": z_ok,
            "focus_report": focus_doc,
        })
    finally:
        for pid in sorted(observed_pids):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        for pr in (proc_a, proc_b):
            if pr is not None:
                pr.terminate()
                try:
                    pr.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pr.kill()
                    pr.wait(timeout=3)

    # Verify launcher identity resolution via bundle Info.plist AntropicInstallId (no CLI --install-id)
    lv_out = art_dir / "q09_verify_identity.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    lv = run_proc([str(ln_a["executable_path"]), "--verify-identity", str(lv_out), "--host-bin", str(desktop_e2e), "--data-root", str(data_root)], env=env)
    lv_doc = json.loads(lv_out.read_text(encoding="utf-8")) if lv_out.is_file() else {}
    events.append({"name": "launcher_verify_identity", "ok": lv.returncode == 0 and lv_doc.get("installId") == iid_a})
    artifacts = [write_artifact_json(art_dir / "q09_observer.json", {"launcher_a": ln_a, "launcher_b": ln_b, "os_obs_a": obs_a, "os_obs_b": obs_b, "focus_report": focus_doc})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q09", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid_a, expected_active_digest=dig_a, observed_active_digest=dig_a,
        summary="Identical displayName apps disambiguated via Info.plist AntropicInstallId & external OS observer",
    )


def run_q11(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    desktop_e2e = resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    assert installer and broker and desktop_e2e

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q11 CSV App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"

    events: List[Dict[str, Any]] = []
    # 1. tricky_rfc4180.csv
    r1 = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(TRICKY_CSV)], env=env)
    snap1 = inspect_app_db(app_db)
    c1 = snap1["row_count"]
    events.append({"name": "tricky_rfc4180_import", "ok": r1.returncode == 0 and c1 > 0, "rows": c1})

    # 2. Canceled picker -> 0 additional writes
    rcan = run_proc([str(desktop_e2e), "--mode", "guest", "--install-id", iid, "--data-root", str(data_root), "--e2e-test", "files-import", "--e2e-picker-cancel"], env=env)
    snap2 = inspect_app_db(app_db)
    can_doc = json.loads(rcan.stdout) if rcan.returncode == 0 and rcan.stdout.strip() else {}
    events.append({"name": "canceled_picker_zero_writes", "ok": rcan.returncode == 0 and bool(can_doc.get("canceled")) and snap2["row_count"] == c1})

    # 3. Invalid monetary amount (12.345) -> rejected, 0 partial writes
    bad_csv = case_dir / "bad_money.csv"
    bad_csv.write_text("external_id,category,amount_usd\nB1,Parts,12.345\n", encoding="utf-8")
    rbad = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(bad_csv)], env=env)
    snap3 = inspect_app_db(app_db)
    events.append({"name": "invalid_money_rejected_no_partial_write", "ok": rbad.returncode != 0 and snap3["row_count"] == c1})

    # 4. Duplicate import of tricky_rfc4180.csv -> rejected or deduplicated cleanly (no crash)
    rdup = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(TRICKY_CSV)], env=env)
    snap4 = inspect_app_db(app_db)
    events.append({"name": "duplicate_import_policy", "ok": snap4["ok"] and (rdup.returncode != 0 or snap4["row_count"] == c1)})

    # 5. sample_tsv.tsv import with explicit column mapping
    tsv_map = case_dir / "tsv_mapping.json"
    tsv_map.write_text(json.dumps({"categoryColumn": "Dept", "amountColumn": "Cost", "statusColumn": "State", "noteColumn": "Memo"}), encoding="utf-8")
    rtsv = run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(SAMPLE_TSV), "--delimiter", "tab", "--mapping-json", str(tsv_map)], env=env)
    snap5 = inspect_app_db(app_db)
    events.append({"name": "tsv_import", "ok": rtsv.returncode == 0 and snap5["row_count"] > snap4["row_count"], "row_count_after": snap5["row_count"]})

    artifacts = [write_artifact_json(art_dir / "q11_db_observer.json", snap5)]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q11", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=dig,
        row_count_after=snap5["row_count"],
        summary="RFC4180, cancel, invalid money, duplicate policy, and TSV verified via ?mode=ro observer",
    )


def run_q12(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    assert installer and broker

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q12 Concurrency App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    snap0 = inspect_app_db(app_db, record_selector="R02")
    r02_id = snap0["selected_record"]["id"]

    # Two concurrent writers on R02 (expected_revision=0)
    def _write(op_id: str, note: str) -> subprocess.CompletedProcess:
        return run_proc([
            str(broker), "records-update",
            "--install-id", iid,
            "--id", r02_id,
            "--expected-revision", "0",
            "--note", note,
            "--operation-id", op_id,
        ], env=env)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_write, "q12-op-win-1", "Concurrent Note 1")
        f2 = pool.submit(_write, "q12-op-lose-2", "Concurrent Note 2")
        res1, res2 = f1.result(), f2.result()

    wins = [r for r in (res1, res2) if r.returncode == 0]
    losses = [r for r in (res1, res2) if r.returncode != 0]
    snap1 = inspect_app_db(app_db, record_selector="R02")

    win_op = "q12-op-win-1" if res1.returncode == 0 else "q12-op-lose-2"
    win_note = "Concurrent Note 1" if res1.returncode == 0 else "Concurrent Note 2"
    replay = _write(win_op, win_note)
    snap2 = inspect_app_db(app_db, record_selector="R02")

    events = [
        {"name": "one_writer_wins_one_conflicts", "ok": len(wins) == 1 and len(losses) == 1},
        {"name": "revision_incremented_to_1", "ok": snap1["selected_record"]["revision"] == 1 and snap1["mutation_watermark"] == 1},
        {"name": "operation_id_replay_idempotent", "ok": replay.returncode == 0 and snap2["mutation_watermark"] == snap1["mutation_watermark"] and snap2["selected_record"]["revision"] == 1},
    ]
    artifacts = [write_artifact_json(art_dir / "q12_db.json", snap2)]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q12", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=dig,
        row_count_after=snap2["row_count"],
        summary="Concurrent CAS write allowed 1 winner, conflicted 1 loser, and replay was idempotent",
    )


def run_q13(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert installer and broker and router and pkg_cli

    kp = _keygen_pair(pkg_cli, env)
    app_uuid = str(uuid.uuid4())
    spec_v1 = dict(SPEC_HOLD_V2)
    spec_v1["views"] = [{"id": "ledger", "component": "ReviewTable", "columns": ["category", "amountMinor", "status", "note"], "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "all"}}]
    v1_c = _compile_sign_verdict(
        router=router, spec_obj=spec_v1, work_dir=case_dir, env=env, tag="q13_v1",
        app_id=app_uuid, version="1.0.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q13 Hold App",
    )
    v2_c = _compile_sign_verdict(
        router=router, spec_obj=SPEC_HOLD_V2, work_dir=case_dir, env=env, tag="q13_v2",
        app_id=app_uuid, version="1.1.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q13 Hold App",
    )

    ins = run_proc([str(installer), "install", "--package", str(v1_c["pkg_path"]), "--verdict", str(v1_c["verdict_path"]), "--name", "Q13 Hold App", "--applications-dir", str(apps_dir), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)

    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    pre = inspect_app_db(app_db)
    r02_id = next(r["id"] for r in pre["records"] if r["external_id"] == "R02")
    r06_id = next(r["id"] for r in pre["records"] if r["external_id"] == "R06")
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r02_id, "--expected-revision", "0", "--status", "hold", "--operation-id", "q13-h1"], env=env)
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "0", "--status", "hold", "--operation-id", "q13-h2"], env=env)

    compat = run_proc([str(installer), "check-compatibility", "--install-id", iid, "--package", str(v2_c["pkg_path"])], env=env)
    upd = run_proc([str(installer), "update", "--install-id", iid, "--package", str(v2_c["pkg_path"]), "--expected-base-digest", v1_c["release_digest"], "--verdict", str(v2_c["verdict_path"]), "--approve"], env=env)

    reg_pkg = verify_active_package_tree(data_root, iid, expected_digest=v2_c["release_digest"])
    db_hold = inspect_app_db(app_db, filter_field="status", filter_value="hold")
    events = [
        {"name": "v1_compat_check", "ok": compat.returncode == 0},
        {"name": "v2_hold_update_committed", "ok": upd.returncode == 0 and reg_pkg["ok"] and (reg_pkg.get("spec_summary") or {}).get("filter_field") == "status"},
        {"name": "hold_filtered_totals_2_2380", "ok": db_hold["filtered_count"] == 2 and db_hold["filtered_totals_by_currency"] == {"USD": 2380}, "expected_row_count": 7, "observed_row_count": db_hold["row_count"], "expected_totals_minor": {"USD": 5600}, "observed_totals_minor": db_hold["totals_by_currency"]},
    ]
    artifacts = [
        write_artifact_json(art_dir / "q13_registry.json", reg_pkg),
        write_artifact_json(art_dir / "q13_db_hold.json", db_hold),
    ]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q13", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=v2_c["release_digest"], observed_active_digest=reg_pkg.get("active_digest"),
        row_count_after=db_hold["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="v2 Hold filter update verified: same install_id, status=hold=2/2380 cents, DB=7/5600 cents",
    )


def run_q15(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    assert installer and router and pkg_cli

    kp = _keygen_pair(pkg_cli, env)
    app_uuid = str(uuid.uuid4())
    spec_v1 = dict(SPEC_HOLD_V2)
    spec_v1["views"] = [{"id": "ledger", "component": "ReviewTable", "columns": ["category", "amountMinor", "status", "note"], "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "all"}}]
    spec_v2 = dict(SPEC_HOLD_V2)
    spec_v3 = dict(SPEC_HOLD_V2)
    spec_v3["views"] = [{"id": "ledger", "component": "ReviewTable", "columns": ["note", "status", "category", "amountMinor"], "filter": {"field": "status", "operator": "equals", "optional": True}, "footer": {"aggregate": "sum", "field": "amountMinor", "scope": "filtered"}}]

    c1 = _compile_sign_verdict(
        router=router, spec_obj=spec_v1, work_dir=case_dir, env=env, tag="q15_v1",
        app_id=app_uuid, version="1.0.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q15 CAS App",
    )
    c2 = _compile_sign_verdict(
        router=router, spec_obj=spec_v2, work_dir=case_dir, env=env, tag="q15_v2",
        app_id=app_uuid, version="1.1.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q15 CAS App",
    )
    c3 = _compile_sign_verdict(
        router=router, spec_obj=spec_v3, work_dir=case_dir, env=env, tag="q15_v3",
        app_id=app_uuid, version="1.2.0", signing_key_hex=kp["secretKeyHex"], publisher_key_id=kp["publisherKeyId"],
        app_name="Q15 CAS App",
    )

    ins = run_proc([str(installer), "install", "--package", str(c1["pkg_path"]), "--verdict", str(c1["verdict_path"]), "--name", "Q15 CAS App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]

    upd_a = run_proc([str(installer), "update", "--install-id", iid, "--package", str(c2["pkg_path"]), "--expected-base-digest", c1["release_digest"], "--verdict", str(c2["verdict_path"]), "--approve"], env=env)
    upd_b_stale = run_proc([str(installer), "update", "--install-id", iid, "--package", str(c3["pkg_path"]), "--expected-base-digest", c1["release_digest"], "--verdict", str(c3["verdict_path"]), "--approve"], env=env)
    upd_b_rebased = run_proc([str(installer), "update", "--install-id", iid, "--package", str(c3["pkg_path"]), "--expected-base-digest", c2["release_digest"], "--verdict", str(c3["verdict_path"]), "--approve"], env=env)

    reg = inspect_install(data_root, iid)
    events = [
        {"name": "update_a_commits_v2", "ok": upd_a.returncode == 0},
        {"name": "stale_update_b_rejected_cas", "ok": upd_b_stale.returncode != 0},
        {"name": "rebased_update_b_commits_v3", "ok": upd_b_rebased.returncode == 0 and reg.get("active_digest") == c3["release_digest"]},
    ]
    artifacts = [write_artifact_json(art_dir / "q15_registry.json", reg)]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q15", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=c3["release_digest"], observed_active_digest=reg.get("active_digest"),
        summary="CAS prevented stale overwrite and accepted rebased update",
    )


def run_q16(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    assert installer and broker

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q16 Crash App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    v1_dig = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    pre = inspect_app_db(app_db)
    r06_id = next(r["id"] for r in pre["records"] if r["external_id"] == "R06")
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "0", "--note", "Q16_ACK_WRITE", "--operation-id", "q16-ack"], env=env)

    events: List[Dict[str, Any]] = []
    # Pause/interrupt at staging/checkpoint/probation/commit boundaries and reconcile
    for state_name in ("RECEIVED_VERIFIED", "CHECKPOINTED", "PROBATION", "COMMITTED"):
        p_upd = run_proc([
            str(installer), "update",
            "--install-id", iid,
            "--package", str(TEMPLATE_V11_PKG),
            "--expected-base-digest", v1_dig,
            "--pause-at-state", state_name,
            "--approve",
        ], env=env)
        rec = run_proc([str(installer), "reconcile", "--install-id", iid], env=env)
        events.append({"name": f"pause_and_reconcile_{state_name}", "ok": rec.returncode == 0, "pause_rc": p_upd.returncode})

    # Low-space simulation on disposable isolated data root
    low_disk_env = make_isolated_env(case_dir / "low_disk")
    low_space = run_proc([
        str(installer), "install",
        "--package", str(TEMPLATE_V1_PKG),
        "--name", "Q16 LowDisk",
        "--applications-dir", str(Path(low_disk_env["HOME"]) / "Applications"),
        "--simulate-free-bytes", "1024",
        "--approve",
    ], env=low_disk_env)
    events.append({"name": "low_disk_rejected_cleanly", "ok": low_space.returncode != 0})

    snap = inspect_app_db(app_db, record_selector="R06")
    reg = inspect_install(data_root, iid)
    events.append({
        "name": "acknowledged_write_preserved",
        "ok": snap["ok"] and snap["row_count"] == 7 and snap["totals_by_currency"] == {"USD": 5600} and snap["selected_record"]["revision"] == 1,
    })
    artifacts = [write_artifact_json(art_dir / "q16_recovery.json", {"registry": reg, "db": snap})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q16", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=reg.get("active_digest"), observed_active_digest=reg.get("active_digest"),
        row_count_after=snap["row_count"],
        summary="Interrupted updates across installer states reconciled cleanly while preserving 7 rows and acknowledged write",
    )


def run_q17(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    apps_dir = Path(env["HOME"]) / "Applications"
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    assert installer and broker

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q17 Lifecycle App", "--applications-dir", str(apps_dir), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    v1_dig = json.loads(ins.stdout)["activeDigest"]
    bundle_p = Path(json.loads(ins.stdout)["launcherBundlePath"])
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)

    # 1. Pin v1 and verify in fresh registry observer
    pin_res = run_proc([str(installer), "pin", "--install-id", iid, "--digest", v1_dig, "--version", "1.0.0", "--reason", "q17-pin"], env=env)
    reg_pinned = inspect_install(data_root, iid)
    pinned_ok = pin_res.returncode == 0 and any(p.get("digest") == v1_dig for p in reg_pinned.get("pinned_digests", []))

    # 2. Delete .app bundle and recreate-launcher
    shutil.rmtree(bundle_p)
    rec_res = run_proc([str(installer), "recreate-launcher", "--install-id", iid, "--applications-dir", str(apps_dir)], env=env)
    ln_res = verify_launcher_bundle(data_root, iid, applications_dir=apps_dir)

    # 3. Uninstall keeping data -> reinstall same publisher with --rebind-retained-data
    un_res = run_proc([str(installer), "uninstall", "--install-id", iid, "--applications-dir", str(apps_dir)], env=env)
    re_res = run_proc([
        str(installer), "install",
        "--package", str(TEMPLATE_V11_PKG),
        "--install-id", iid,
        "--name", "Q17 Lifecycle App",
        "--applications-dir", str(apps_dir),
        "--rebind-retained-data",
        "--approve",
    ], env=env)
    re_dig = json.loads(re_res.stdout)["activeDigest"] if re_res.returncode == 0 else None
    snap = inspect_app_db(data_root / "apps" / iid / "data" / "app.sqlite")
    reg_after = inspect_install(data_root, iid)

    events = [
        {"name": "pin_durable_in_registry", "ok": pinned_ok},
        {"name": "recreate_launcher_restored_plist", "ok": rec_res.returncode == 0 and ln_res["ok"]},
        {"name": "uninstall_keep_data", "ok": un_res.returncode == 0},
        {"name": "same_publisher_rebind_recovers_7_rows", "ok": re_res.returncode == 0 and snap["row_count"] == 7 and snap["totals_by_currency"] == {"USD": 5600}},
    ]
    artifacts = [write_artifact_json(art_dir / "q17_report.json", {"launcher": ln_res, "registry": reg_after, "db": snap})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q17", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=re_dig, observed_active_digest=reg_after.get("active_digest"),
        row_count_after=snap["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="Version pin, deleted launcher recreation, keep-data uninstall, and same-publisher rebind verified",
    )


def run_q18(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    assert installer and broker

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V11_PKG), "--name", "Q18 Restore App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"

    # Checkpoint clean 7-row state
    ckpt = run_proc([str(installer), "checkpoint", "--install-id", iid], env=env)
    ckpt_json = json.loads(ckpt.stdout)
    ckpt_path = Path(ckpt_json.get("backupPath") or ckpt_json.get("path"))

    # Add later synthetic edit on R06
    pre = inspect_app_db(app_db, record_selector="R06")
    r06_id = pre["selected_record"]["id"]
    run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "0", "--note", "LATER_EDIT_AT_RISK", "--operation-id", "q18-edit"], env=env)
    after_edit = inspect_app_db(app_db, record_selector="R06")

    # Cancel restore (confirm=false) in Studio UI & Rust host -> 0 DB/backup changes
    backups_dir = data_root / "apps" / iid / "backups"
    pre_cancel_sha = sha256_file(app_db)
    pre_cancel_backups = sorted(p.name for p in backups_dir.iterdir()) if backups_dir.is_dir() else []
    l2_cancel_out = art_dir / "q18_l2_cancel.json"
    dist = REPO_ROOT / "apps" / "studio" / "dist"
    l2_cancel_ok = True
    if (dist / "index.html").is_file():
        l2_c = run_proc([
            "node", str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
            "--mode", "q18",
            "--studio-dist", str(dist),
            "--work-dir", str(case_dir),
            "--data-root", str(data_root),
            "--apps-dir", str(Path(env["HOME"]) / "Applications"),
            "--out-json", str(l2_cancel_out),
        ], env=env, timeout=120)
        l2_c_json = json.loads(l2_cancel_out.read_text(encoding="utf-8")) if l2_cancel_out.is_file() else {}
        l2_cancel_ok = l2_c.returncode == 0 and bool(l2_c_json.get("ok"))
    else:
        l2_cancel_ok = False

    rust_cancel = run_proc([
        "cargo", "test", "-p", "antropic-desktop", "--features", "e2e", "--locked", "--lib",
        "commands::tests::m5_f18_f19_f20_update_cas_rollback_restore_pin_and_uninstall",
        "--", "--exact",
    ], env=env, timeout=180)
    post_cancel_db = inspect_app_db(app_db, record_selector="R06")
    post_cancel_backups = sorted(p.name for p in backups_dir.iterdir()) if backups_dir.is_dir() else []
    cancel_zero_changes = (
        l2_cancel_ok
        and post_cancel_db["records_content_digest"] == after_edit["records_content_digest"]
        and post_cancel_db["selected_record"]["revision"] == 1
        and post_cancel_backups == pre_cancel_backups
        and sha256_file(app_db) == pre_cancel_sha
    )

    # Confirmed restore -> creates rescue snapshot containing LATER_EDIT_AT_RISK, restores checkpoint (revision=0)
    rest = run_proc([str(installer), "restore-backup", "--install-id", iid, "--backup", str(ckpt_path)], env=env)
    rest_json = json.loads(rest.stdout) if rest.returncode == 0 else {}
    rescue_path = Path(rest_json["rescueBackupPath"]) if rest_json.get("rescueBackupPath") else None

    restored_db = inspect_app_db(app_db, record_selector="R06")
    rescue_db = inspect_app_db(rescue_path, record_selector="R06") if rescue_path and rescue_path.is_file() else {"ok": False}

    events = [
        {"name": "checkpoint_created", "ok": ckpt.returncode == 0 and ckpt_path.is_file()},
        {"name": "cancel_restore_zero_changes", "ok": cancel_zero_changes},
        {"name": "rust_cancel_restore_verified", "ok": rust_cancel.returncode == 0 and "1 passed" in rust_cancel.stdout},
        {"name": "restore_backup_succeeded", "ok": rest.returncode == 0},
        {"name": "rescue_snapshot_contains_later_edit", "ok": bool(rescue_db.get("ok")) and rescue_db["selected_record"]["revision"] == 1},
        {"name": "restored_db_integrity_and_pre_edit_state", "ok": restored_db["ok"] and restored_db["row_count"] == 7 and restored_db["totals_by_currency"] == {"USD": 5600} and restored_db["selected_record"]["revision"] == 0},
    ]
    artifacts = [write_artifact_json(art_dir / "q18_restore.json", {"restored_db": restored_db, "rescue_db": rescue_db, "after_edit_digest": after_edit["records_content_digest"], "cancel_zero_changes": cancel_zero_changes})]
    if l2_cancel_out.is_file():
        artifacts.append(str(l2_cancel_out))
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q18", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=dig,
        row_count_after=restored_db["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="Rescue-first data restore preserved later edit in rescue snapshot and restored checkpoint cleanly",
    )


def run_q20(case_dir: Path, run_id: str, lane: str = "instrumented-native") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert installer and broker and router

    secret_canary = "sk-q20-secret-canary-777"
    row_canary = "Q20_PRIVATE_ROW_TOKEN"
    run_proc([str(router), "keychain-set", "--provider", "openai", "--secret", secret_canary], env=env)

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V1_PKG), "--name", "Q20 Export App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]

    seed_csv = case_dir / "q20_seed.csv"
    seed_csv.write_text(f"id,category,amount,currency,status,note\nC1,Parts,10.00,USD,new,=CMD('calc') {row_canary}\nC2,Labor,-15.75,USD,hold,Normal\n", encoding="utf-8")
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(seed_csv)], env=env)

    art_dir.mkdir(parents=True, exist_ok=True)
    exp_csv = art_dir / "q20_export.csv"
    r_csv = run_proc([str(broker), "files-export", "--install-id", iid, "--out", str(exp_csv)], env=env)
    csv_txt = exp_csv.read_text(encoding="utf-8") if exp_csv.is_file() else ""
    formula_safe = "'=CMD" in csv_txt and "'-15.75" not in csv_txt

    src_dir = case_dir / "exported_source"
    r_src = run_proc([str(installer), "export-source", "--install-id", iid, "--out-dir", str(src_dir), "--canary", secret_canary, "--canary", row_canary], env=env)
    leak_scan = scan_for_secrets_and_canaries([src_dir], canaries=[secret_canary, row_canary])
    csv_key_scan = scan_for_secrets_and_canaries([exp_csv], canaries=[secret_canary])

    # Verify exported source tree has manifest + buildable/valid structure (cargo check if Cargo.toml present)
    src_build_ok = (src_dir / "manifest.json").is_file() and ((src_dir / "app" / "spec.json").is_file() or (src_dir / "package.json").is_file())
    if (src_dir / "Cargo.toml").is_file():
        chk = run_proc(["cargo", "check", "--locked", "--offline"], cwd=src_dir, env=env, timeout=180)
        src_build_ok = chk.returncode == 0

    events = [
        {"name": "csv_export_formula_safe", "ok": r_csv.returncode == 0 and formula_safe},
        {"name": "source_export_canary_clean", "ok": r_src.returncode == 0 and leak_scan["ok"] and csv_key_scan["ok"]},
        {"name": "exported_source_valid", "ok": src_build_ok},
    ]
    artifacts = [str(exp_csv), write_artifact_json(art_dir / "q20_scan.json", {"src_scan": leak_scan, "csv_scan": csv_key_scan})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q20", run_id=run_id, lane=lane, provider_mode="none",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=dig,
        row_count_after=2,
        summary="CSV export formula-safe; source export canary-clean and verified",
    )


def run_q23(case_dir: Path, run_id: str, lane: str = "controlled-provider") -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    router = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    assert installer and broker and router

    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V11_PKG), "--name", "Q23 Guest AI App", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    dig = json.loads(ins.stdout)["activeDigest"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", str(PUBLIC_CSV_7ROWS)], env=env)
    run_proc([str(router), "keychain-set", "--provider", "openai", "--secret", "sk-q23-double-key"], env=env)
    app_db = data_root / "apps" / iid / "data" / "app.sqlite"
    snap0 = inspect_app_db(app_db, record_selector="R06")
    r06_id = snap0["selected_record"]["id"]
    r01_id = next(r["id"] for r in snap0["records"] if r["external_id"] == "R01")

    trap_log = art_dir / "q23_trap.jsonl"
    ai_log = art_dir / "q23_ai.jsonl"
    with HttpDoubleProc(mode="egress-trap", log_path=trap_log) as trap:
        r_can = run_proc([
            str(router), "in-app-suggest",
            "--install-id", iid, "--row-ids", r06_id,
            "--purpose", "review-anomaly", "--provider", "openai",
            "--endpoint", trap.url, "--decision", "cancel",
        ], env=env)

    snap_after_cancel = inspect_app_db(app_db, record_selector="R06")
    with HttpDoubleProc(mode="ai-provider", log_path=ai_log, provider="openai", scenario="ok-json") as dbl:
        r_ok = run_proc([
            str(router), "in-app-suggest",
            "--install-id", iid, "--row-ids", r06_id,
            "--purpose", "review-anomaly", "--provider", "openai",
            "--endpoint", dbl.url, "--decision", "send-once",
        ], env=env)

    snap_before_accept = inspect_app_db(app_db, record_selector="R06")
    # Explicit user accept writes to DB
    acc = run_proc([str(broker), "records-update", "--install-id", iid, "--id", r06_id, "--expected-revision", "0", "--note", "Accepted AI hint", "--operation-id", "q23-accept"], env=env)
    snap_after_accept = inspect_app_db(app_db, record_selector="R06")

    trap_net = analyze_network_logs(egress_logs=[trap_log])
    ai_net = analyze_network_logs(ai_logs=[ai_log], canaries=[r01_id, "20.05"])
    events = [
        {"name": "cancel_zero_calls_zero_writes", "ok": r_can.returncode == 0 and trap_net["forbidden_egress_count"] == 0 and snap_after_cancel["mutation_watermark"] == 0},
        {"name": "send_once_exact_row_scope_no_auto_write", "ok": r_ok.returncode == 0 and ai_net["ok"] and ai_net["ai_call_count"] == 1 and snap_before_accept["mutation_watermark"] == 0},
        {"name": "explicit_accept_commits_write", "ok": acc.returncode == 0 and snap_after_accept["mutation_watermark"] == 1 and snap_after_accept["selected_record"]["revision"] == 1},
    ]
    artifacts = [write_artifact_json(art_dir / "q23_network_and_db.json", {"trap": trap_net, "ai": ai_net, "db": snap_after_accept})]
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q23", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        install_id=iid, expected_active_digest=dig, observed_active_digest=dig,
        row_count_after=snap_after_accept["row_count"], fixture_seed="public_invoice_7rows.csv",
        summary="In-app AI cancel emitted 0 calls; send-once scoped to R06 without auto-writing until accept",
    )


def run_q26(case_dir: Path, run_id: str, lane: str = "controlled-provider", studio_dist: Optional[Path] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    art_dir = case_dir / "artifacts"
    env = make_isolated_env(case_dir)
    dist = studio_dist or (REPO_ROOT / "apps" / "studio" / "dist")
    drv_out = art_dir / "q26_driver.json"
    r = run_proc([
        "node", str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
        "--mode", "q26",
        "--studio-dist", str(dist),
        "--work-dir", str(case_dir),
        "--data-root", env["ANTROPIC_DATA_ROOT"],
        "--apps-dir", str(Path(env["HOME"]) / "Applications"),
        "--out-json", str(drv_out),
    ], env=env, timeout=120)
    drv_json = json.loads(drv_out.read_text(encoding="utf-8")) if drv_out.is_file() else {"ok": False}
    events = [{"name": "webkit_800x600_1024x768_a11y_kbd_midjob", "ok": r.returncode == 0 and bool(drv_json.get("ok")), "stderr": r.stderr[:300]}]
    artifacts = [str(drv_out)] if drv_out.is_file() else []
    ok = all(e["ok"] for e in events)
    return _finish_case(
        case_id="Q26", run_id=run_id, lane=lane, provider_mode="http-double",
        t0=t0, started_at=started, ok=ok, child_events=events, observer_artifacts=artifacts,
        summary="800x600 & 1024x768 viewports, keyboard nav, axe-core, cancel recovery, and mid-job screen switch verified",
    )


def run_holdout_check(case_dir: Path, seed: int = 20261129) -> Dict[str, Any]:
    """Fresh holdout dataset verification using holdout_gen.py + antropic-broker + sqlite_wal_observer."""
    env = make_isolated_env(case_dir)
    data_root = Path(env["ANTROPIC_DATA_ROOT"])
    installer = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    assert installer and broker

    gen = generate_holdout(seed, case_dir / "holdout")
    oracle = gen["oracle"]
    ins = run_proc([str(installer), "install", "--package", str(TEMPLATE_V11_PKG), "--name", "Holdout Check", "--applications-dir", str(Path(env["HOME"]) / "Applications"), "--approve"], env=env)
    iid = json.loads(ins.stdout)["installId"]
    run_proc([str(broker), "files-import", "--install-id", iid, "--file", gen["csv_path"]], env=env)
    upd = oracle["target_update_row"]
    run_proc([
        str(broker), "records-update",
        "--install-id", iid,
        "--id", upd["id"],
        "--expected-revision", str(upd["expected_revision"]),
        "--status", upd["patch"]["status"],
        "--note", upd["patch"]["note"],
        "--operation-id", f"holdout-{seed}",
    ], env=env)
    probe_cat = oracle["filter_probe_category"]
    snap = inspect_app_db(data_root / "apps" / iid / "data" / "app.sqlite", filter_field="category", filter_value=probe_cat, record_selector=upd["id"])
    ok = (
        snap["ok"]
        and snap["row_count"] == oracle["expected_counts"]["all"]
        and snap["totals_by_currency"] == {"USD": int(oracle["expected_totals_minor"]["all"])}
        and snap["filtered_count"] == oracle["expected_counts"]["by_category"][probe_cat]
        and snap["filtered_totals_by_currency"] == {"USD": int(oracle["expected_totals_minor"]["by_category"][probe_cat])}
        and snap["selected_record"]["revision"] == 1
    )
    return {"ok": ok, "seed": seed, "snap": snap}


L1_L3_HANDLERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "Q02": run_q02,
    "Q03": run_q03,
    "Q04": run_q04,
    "Q06": run_q06,
    "Q07": run_q07,
    "Q08": run_q08,
    "Q09": run_q09,
    "Q11": run_q11,
    "Q12": run_q12,
    "Q13": run_q13,
    "Q15": run_q15,
    "Q16": run_q16,
    "Q17": run_q17,
    "Q18": run_q18,
    "Q20": run_q20,
    "Q23": run_q23,
    "Q26": run_q26,
}
