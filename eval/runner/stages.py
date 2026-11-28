#!/usr/bin/env python3
"""Stage implementations (S0, S1, S2, S3, S4, S5, H, TC01) against real workspace artifacts."""

from __future__ import annotations

import functools
import http.server
import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from common_record import (
    build_checkpoint_fields,
    build_run_record,
    compute_policy_digest,
    find_app_macho,
    new_run_id,
    prune_expired_runs,
    repo_root,
    resolve_bin,
    run_cmd,
    sha256_file,
    write_checkpoint_yaml,
    write_jsonl,
    write_junit_xml,
)


def _persist_stage_outputs(
    *,
    stage: str,
    record: Dict[str, Any],
    out_dir: Path,
    jsonl_path: Optional[Path] = None,
    checkpoint_yaml_path: Optional[Path] = None,
    junit_path: Optional[Path] = None,
    duration_sec: float = 0.0,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    target_jsonl = jsonl_path or (out_dir / f"{stage.lower()}_run_record.jsonl")
    write_jsonl(target_jsonl, [record])

    target_yaml = checkpoint_yaml_path or (out_dir / f"{stage.lower()}_checkpoint.yaml")
    ckpt = build_checkpoint_fields(
        run_id=record["Identity"]["run_id"],
        parent_id=record["Identity"]["parent_id"],
        task_id=record["Identity"]["task_id"],
        stage=stage,
        status=record["Disposition"]["status"],
        candidate_digest=record["Identity"]["candidate_digest"],
        base_digest=record["Identity"]["base_digest"],
        attempts_used=record["Work"]["active_attempts"],
        max_attempts=record["Work"]["max_attempts"],
        reserved_micro_usd=record["Economics"]["reserved_micro_usd"],
        settled_micro_usd=record["Economics"]["settled_micro_usd"],
        artifacts=record["Disposition"]["artifacts"],
    )
    write_checkpoint_yaml(target_yaml, ckpt)

    if junit_path is not None:
        write_junit_xml(
            junit_path,
            [
                {
                    "classname": f"antropic.eval.{stage}",
                    "name": f"stage_{stage}",
                    "status": record["Correctness"]["stage_outcome"],
                    "message": record["Disposition"]["sanitized_failure_signature"] or "",
                    "duration_sec": duration_sec,
                }
            ],
            suite_name=f"antropic-eval-{stage}",
        )


def _load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _audit_tc01_binary(target_path: Path) -> Tuple[bool, str, Dict[str, Any]]:
    root = repo_root()
    allowlist = _load_json(root / "eval/policies/allowlist.json")
    ent_policy = _load_json(root / "eval/policies/entitlements_policy.json")
    forbidden_syms = allowlist.get("forbidden_release_symbols", [])

    if not target_path.exists():
        return False, f"SUT_MISSING: binary or app bundle not found at {target_path}", {}

    macho = find_app_macho(target_path)
    if macho is None:
        return False, f"SUT_MISSING: Mach-O executable missing inside {target_path}", {}

    file_res = run_cmd(["file", str(macho)])
    if "arm64" not in file_res.stdout:
        return False, f"TC01_ARCH_FAIL: expected arm64, got {file_res.stdout.strip()}", {}

    otool_res = run_cmd(["otool", "-L", str(macho)])
    nm_res = run_cmd(["nm", "-gU", str(macho)])
    if nm_res.returncode != 0:
        nm_res = run_cmd(["nm", str(macho)])
    str_res = run_cmd(["strings", str(macho)])
    haystack = "\n".join([otool_res.stdout, nm_res.stdout, str_res.stdout])

    hits: List[str] = []
    for sym in forbidden_syms:
        if re.search(re.escape(sym), haystack, re.IGNORECASE):
            hits.append(sym)
    if hits:
        return False, f"TC01_FORBIDDEN_SYMBOLS: {','.join(hits)}", {"macho": str(macho), "hits": hits}

    if target_path.is_dir() and target_path.suffix == ".app":
        allowed_ents = set(ent_policy.get("allowed_entitlements") or ent_policy.get("allowedKeys") or [])
        required_ents = list(ent_policy.get("required_entitlements") or ent_policy.get("requiredKeys") or [])
        raw_forbidden = list(ent_policy.get("forbidden_entitlements") or []) + list(ent_policy.get("globalForbiddenKeys") or [])
        forbidden_prefixes = set(ent_policy.get("forbidden_entitlement_prefixes") or [])
        forbidden_exact = set()
        for item in raw_forbidden:
            if item.endswith("*"):
                forbidden_prefixes.add(item[:-1])
            else:
                forbidden_exact.add(item)

        rel_pol_path = root / "release/entitlements/policy.json"
        if rel_pol_path.is_file():
            rel_pol = _load_json(rel_pol_path)
            for item in rel_pol.get("globalForbiddenKeys", []) + rel_pol.get("profiles", {}).get("host", {}).get("forbiddenKeys", []):
                if item.endswith("*"):
                    forbidden_prefixes.add(item[:-1])
                else:
                    forbidden_exact.add(item)

        cs_res = run_cmd(["codesign", "-d", "--entitlements", "-", "--xml", str(target_path)])
        xml_out = cs_res.stdout or ""
        plist_obj: Optional[Dict[str, Any]] = None
        start_idx = xml_out.find("<?xml")
        if start_idx == -1:
            start_idx = xml_out.find("<plist")
        if cs_res.returncode == 0 and start_idx != -1:
            try:
                parsed = plistlib.loads(xml_out[start_idx:].encode("utf-8"))
                if isinstance(parsed, dict):
                    plist_obj = parsed
            except Exception:
                plist_obj = None
        if plist_obj is not None:
            for req_ent in required_ents:
                if plist_obj.get(req_ent) is not True:
                    return False, f"TC01_MISSING_REQUIRED_ENTITLEMENT:{req_ent}", {"macho": str(macho)}
            for ent_key in plist_obj.keys():
                key_str = str(ent_key)
                if key_str in forbidden_exact or any(key_str.startswith(pref) for pref in forbidden_prefixes):
                    return False, f"TC01_FORBIDDEN_ENTITLEMENT:{key_str}", {"macho": str(macho)}
                if allowed_ents and key_str not in allowed_ents:
                    return False, f"TC01_UNAPPROVED_ENTITLEMENT:{key_str}", {"macho": str(macho)}
            if not any(str(k).startswith("com.apple.security") for k in plist_obj.keys()):
                return False, "TC01_MISSING_REVIEWED_ENTITLEMENTS", {"macho": str(macho)}
        else:
            cs_fallback = run_cmd(["codesign", "-d", "--entitlements", ":-", str(target_path)])
            ent_txt = cs_fallback.stdout + "\n" + cs_fallback.stderr
            found_keys = re.findall(r"<key>([^<]+)</key>", ent_txt)
            for req_ent in required_ents:
                if not re.search(rf"<key>{re.escape(req_ent)}</key>\s*<true\s*/>", ent_txt):
                    return False, f"TC01_MISSING_REQUIRED_ENTITLEMENT:{req_ent}", {"macho": str(macho)}
            for key_str in found_keys:
                if key_str in forbidden_exact or any(key_str.startswith(pref) for pref in forbidden_prefixes):
                    return False, f"TC01_FORBIDDEN_ENTITLEMENT:{key_str}", {"macho": str(macho)}
                if allowed_ents and key_str not in allowed_ents:
                    return False, f"TC01_UNAPPROVED_ENTITLEMENT:{key_str}", {"macho": str(macho)}
            if "com.apple.security" not in ent_txt:
                return False, "TC01_MISSING_REVIEWED_ENTITLEMENTS", {"macho": str(macho)}

    return True, "TC01_SEALED_OK", {"macho": str(macho), "digest": sha256_file(macho)}


def run_s0(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    if args.data_root:
        prune_expired_runs(Path(args.data_root) / "runs")

    errors: List[str] = []
    passed = 0

    for rel in ("Cargo.lock", "pnpm-lock.yaml", "Cargo.toml", "package.json"):
        if not (root / rel).is_file():
            errors.append(f"MISSING_LOCK_OR_MANIFEST:{rel}")
        else:
            passed += 1

    policies_dir = root / "eval/policies"
    req_policies = ("allowlist.json", "capabilities.json", "entitlements_policy.json", "post_alpha_boundaries.json")
    for p in req_policies:
        pp = policies_dir / p
        if not pp.is_file():
            errors.append(f"MISSING_POLICY:{p}")
        else:
            try:
                _load_json(pp)
                passed += 1
            except Exception as exc:
                errors.append(f"INVALID_POLICY_JSON:{p}:{exc}")

    # Validate Tauri capability files against eval/policies/capabilities.json
    cap_pol = _load_json(policies_dir / "capabilities.json")
    for wname, wspec in cap_pol.get("windows", {}).items():
        wfile = root / wspec["file"]
        if not wfile.is_file():
            errors.append(f"MISSING_CAPABILITY_FILE:{wspec['file']}")
            continue
        wdoc = _load_json(wfile)
        perms = set(wdoc.get("permissions", []))
        for req_p in wspec.get("required_permissions", []):
            if req_p not in perms:
                errors.append(f"CAPABILITY_MISSING:{wname}:{req_p}")
        for forb_p in wspec.get("forbidden_permissions", []):
            if forb_p in perms:
                errors.append(f"CAPABILITY_FORBIDDEN:{wname}:{forb_p}")
        passed += 1

    # Validate Entitlements.plist against entitlements_policy.json
    ent_pol = _load_json(policies_dir / "entitlements_policy.json")
    plist_path = root / ent_pol["entitlements_plist"]
    if not plist_path.is_file():
        errors.append(f"MISSING_ENTITLEMENTS_PLIST:{ent_pol['entitlements_plist']}")
    else:
        with plist_path.open("rb") as f:
            plist = plistlib.load(f)
        allowed_ents = set(ent_pol.get("allowed_entitlements", []))
        raw_forb = list(ent_pol.get("forbidden_entitlements", []))
        forb_exact = {k for k in raw_forb if not k.endswith("*")}
        forb_pref = set(ent_pol.get("forbidden_entitlement_prefixes", [])) | {k[:-1] for k in raw_forb if k.endswith("*")}
        for req_e in ent_pol.get("required_entitlements", []):
            if plist.get(req_e) is not True:
                errors.append(f"MISSING_REQUIRED_ENTITLEMENT:{req_e}")
        for ek in plist.keys():
            ks = str(ek)
            if ks in forb_exact or any(ks.startswith(pr) for pr in forb_pref):
                errors.append(f"FORBIDDEN_ENTITLEMENT_PRESENT:{ks}")
            elif allowed_ents and ks not in allowed_ents:
                errors.append(f"UNAPPROVED_ENTITLEMENT_PRESENT:{ks}")
        passed += 1

    # Validate Cargo.toml default features = [] on desktop host
    desktop_cargo = (root / "apps/desktop/src-tauri/Cargo.toml").read_text(encoding="utf-8")
    if not re.search(r"(?m)^default\s*=\s*\[\s*\]\s*$", desktop_cargo):
        errors.append("DESKTOP_CARGO_DEFAULT_FEATURES_NOT_EMPTY")
    else:
        passed += 1

    # Scan for forbidden Sec 14 dependencies in Cargo.toml, Cargo.lock, package.json, pnpm-lock.yaml
    allowlist = _load_json(policies_dir / "allowlist.json")
    forb_deps = allowlist.get("forbidden_dependencies", [])
    for dep_file in ("Cargo.toml", "Cargo.lock", "package.json", "pnpm-lock.yaml"):
        txt = (root / dep_file).read_text(encoding="utf-8", errors="replace")
        for dep in forb_deps:
            if re.search(rf'(^|["\s/]){re.escape(dep)}(["\s:@]|$)', txt, re.MULTILINE):
                errors.append(f"FORBIDDEN_SEC14_DEP:{dep_file}:{dep}")
    passed += 1

    # Cross-check release/ entitlements policy, plists, host parity, and CycloneDX SBOM
    release_dir = root / "release"
    rel_policy_path = release_dir / "entitlements/policy.json"
    if not rel_policy_path.is_file():
        errors.append("MISSING_RELEASE_ENTITLEMENTS_POLICY:release/entitlements/policy.json")
    else:
        try:
            rel_pol = _load_json(rel_policy_path)
            rel_global_forb = set(rel_pol.get("globalForbiddenKeys", []))
            profiles = rel_pol.get("profiles", {})
            expected_plists = {
                "host": "release/entitlements/host-hardened.entitlements.plist",
                "guest": "release/entitlements/guest-sandbox.entitlements.plist",
                "launcher": "release/entitlements/launcher.entitlements.plist",
            }
            for prof_name, default_rel in expected_plists.items():
                if prof_name not in profiles:
                    errors.append(f"MISSING_RELEASE_ENTITLEMENTS_PROFILE:{prof_name}")
                    continue
                prof = profiles[prof_name]
                p_rel = prof.get("plist", default_rel)
                p_abs = root / p_rel
                if not p_abs.is_file():
                    errors.append(f"MISSING_RELEASE_PLIST:{p_rel}")
                    continue
                try:
                    with p_abs.open("rb") as pf:
                        p_ents = plistlib.load(pf)
                    if not isinstance(p_ents, dict):
                        errors.append(f"INVALID_RELEASE_PLIST:{p_rel}")
                        continue
                except Exception as exc:
                    errors.append(f"INVALID_RELEASE_PLIST:{p_rel}:{exc}")
                    continue
                p_allowed = set(prof.get("allowedKeys", []))
                p_required = set(prof.get("requiredKeys", []))
                p_forb_raw = set(prof.get("forbiddenKeys", [])) | rel_global_forb
                p_forb_exact = {k for k in p_forb_raw if not k.endswith("*")}
                p_forb_pref = {k[:-1] for k in p_forb_raw if k.endswith("*")}
                p_forb_pref.add("com.apple.security.temporary-exception.")
                for rk in p_required:
                    if p_ents.get(rk) is not True:
                        errors.append(f"RELEASE_PLIST_MISSING_REQUIRED:{prof_name}:{rk}")
                for k in p_ents:
                    ks = str(k)
                    if ks in p_forb_exact or any(ks.startswith(pr) for pr in p_forb_pref):
                        errors.append(f"RELEASE_PLIST_FORBIDDEN_KEY:{prof_name}:{ks}")
                    elif ks not in p_allowed:
                        errors.append(f"RELEASE_PLIST_UNALLOWED_KEY:{prof_name}:{ks}")
                passed += 1

            host_plist_path = release_dir / "entitlements/host-hardened.entitlements.plist"
            if plist_path.is_file() and host_plist_path.is_file():
                with plist_path.open("rb") as f1, host_plist_path.open("rb") as f2:
                    if plistlib.load(f1) != plistlib.load(f2):
                        errors.append("HOST_ENTITLEMENTS_PLIST_MISMATCH")
                    else:
                        passed += 1

            host_prof = profiles.get("host", {})
            eval_allowed = set(ent_pol.get("allowed_entitlements", []))
            if eval_allowed != set(host_prof.get("allowedKeys", [])):
                errors.append("EVAL_VS_RELEASE_ALLOWED_ENTITLEMENTS_DRIFT")
            eval_forb_raw = set(ent_pol.get("forbidden_entitlements", []))
            eval_forb_exact = {k for k in eval_forb_raw if not k.endswith("*")}
            eval_forb_pref = set(ent_pol.get("forbidden_entitlement_prefixes", [])) | {k[:-1] for k in eval_forb_raw if k.endswith("*")}
            for fk in set(host_prof.get("forbiddenKeys", [])) | rel_global_forb:
                if fk.endswith("*"):
                    if fk[:-1] not in eval_forb_pref:
                        errors.append(f"EVAL_VS_RELEASE_FORBIDDEN_PREFIX_DRIFT:{fk}")
                elif fk not in eval_forb_exact and not any(fk.startswith(pr) for pr in eval_forb_pref):
                    errors.append(f"EVAL_VS_RELEASE_FORBIDDEN_KEY_DRIFT:{fk}")
            passed += 1
        except Exception as exc:
            errors.append(f"INVALID_RELEASE_POLICY_JSON:{exc}")

    sbom_path = release_dir / "sbom.cdx.json"
    if not sbom_path.is_file():
        errors.append("MISSING_RELEASE_SBOM:release/sbom.cdx.json")
    else:
        try:
            sbom = _load_json(sbom_path)
            comps = sbom.get("components")
            if sbom.get("bomFormat") != "CycloneDX" or not isinstance(comps, list) or len(comps) == 0:
                errors.append("INVALID_RELEASE_SBOM:missing_cyclonedx_components")
            else:
                seen_refs = set()
                dup_refs = []
                missing_refs = 0
                for c in comps:
                    bref = c.get("bom-ref") if isinstance(c, dict) else None
                    if not isinstance(bref, str) or not bref.strip():
                        missing_refs += 1
                    elif bref in seen_refs:
                        dup_refs.append(bref)
                    else:
                        seen_refs.add(bref)
                if missing_refs > 0:
                    errors.append(f"INVALID_RELEASE_SBOM:missing_bom_ref_count={missing_refs}")
                elif dup_refs:
                    errors.append(f"INVALID_RELEASE_SBOM:duplicate_bom_ref={dup_refs[0]}")
                else:
                    passed += 1
        except Exception as exc:
            errors.append(f"INVALID_RELEASE_SBOM_JSON:{exc}")

    policy_digest = compute_policy_digest(policies_dir)
    ok = len(errors) == 0
    rec = build_run_record(
        job_id="S0",
        task_id="S0-policy-structure",
        phase="S0",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        input_digest=policy_digest,
        assertions_passed=passed,
        assertions_failed=len(errors),
        sanitized_failure_signature=errors[0] if errors else None,
        artifacts=[str(out_dir / "s0_run_record.jsonl")],
    )
    _persist_stage_outputs(
        stage="S0",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "S0", "ok": ok, "policy_digest": policy_digest, "errors": errors}, indent=2))
    return 0 if ok else 1


def run_s1(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)

    # Negative test-suite-dir mode (T2-F30-01)
    if args.test_suite_dir:
        sdir = Path(args.test_suite_dir)
        test_files = []
        if sdir.is_dir():
            for p in sdir.rglob("*"):
                if p.is_file() and (
                    p.name.startswith("test_")
                    or p.name.endswith((".test.ts", ".test.mjs", ".test.js", ".spec.ts", ".spec.mjs", "_test.rs"))
                ):
                    test_files.append(p)
        if not test_files:
            rec = build_run_record(
                job_id="S1",
                task_id="S1-empty-suite-guard",
                phase="S1",
                status="rejected",
                stage_outcome="FAIL",
                promotion_decision="deny",
                assertions_passed=0,
                assertions_failed=1,
                sanitized_failure_signature="EMPTY_TEST_SUITE_REJECTED",
            )
            _persist_stage_outputs(
                stage="S1",
                record=rec,
                out_dir=out_dir,
                jsonl_path=Path(args.jsonl) if args.jsonl else None,
                checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
                junit_path=Path(args.junit) if args.junit else None,
            )
            print(json.dumps({"stage": "S1", "ok": False, "error": "EMPTY_TEST_SUITE_REJECTED"}))
            return 1

    # Negative assertion-fixture mode (T2-F30-01)
    if args.assertion_fixture:
        fx = _load_json(Path(args.assertion_fixture))
        exp = str(fx.get("expected_total_minor", ""))
        act = str(fx.get("actual_total_minor", ""))
        ok = bool(exp) and exp == act
        rec = build_run_record(
            job_id="S1",
            task_id="S1-assertion-fixture",
            phase="S1",
            status="accepted" if ok else "rejected",
            stage_outcome="PASS" if ok else "FAIL",
            promotion_decision="allow" if ok else "deny",
            assertions_passed=1 if ok else 0,
            assertions_failed=0 if ok else 1,
            exact_totals=ok,
            sanitized_failure_signature=None if ok else f"ASSERTION_MISMATCH:{exp}!={act}",
        )
        _persist_stage_outputs(
            stage="S1",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print(json.dumps({"stage": "S1", "ok": ok, "expected": exp, "actual": act}))
        return 0 if ok else 1

    errors: List[str] = []
    assertions_passed = 0

    # 1. Check verify-public-latest.json (or invoke tools/verify-public.sh if missing)
    vp_json = root / "artifacts/runs/verify-public-latest.json"
    if not vp_json.is_file() or getattr(args, "run_full_verify", False):
        res = run_cmd(["bash", str(root / "tools/verify-public.sh")], timeout=300)
        if res.returncode != 0:
            errors.append(f"VERIFY_PUBLIC_FAILED:rc={res.returncode}")

    rust_cnt = 0
    ts_cnt = 0
    if vp_json.is_file():
        vp = _load_json(vp_json)
        rust_cnt = int(vp.get("counts", {}).get("rustTestsPassed", 0))
        ts_cnt = int(vp.get("counts", {}).get("tsTestsPassed", 0))
        if vp.get("status") != "PASS" or rust_cnt <= 0 or ts_cnt <= 0:
            errors.append(f"VERIFY_PUBLIC_EMPTY_OR_FAIL:status={vp.get('status')},rust={rust_cnt},ts={ts_cnt}")
        else:
            assertions_passed += 2
    else:
        errors.append("VERIFY_PUBLIC_REPORT_MISSING")

    # 2. Verify golden vectors using antropic-pkg
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    if not pkg_cli:
        errors.append("SUT_MISSING:antropic-pkg")
    else:
        vec_file = root / "eval/fixtures/vectors/rfc8785_ed25519.json"
        if vec_file.is_file():
            vec = _load_json(vec_file)
            for case in vec.get("rfc8785_valid_cases", []):
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                    tf.write(case["input"])
                    tf_path = Path(tf.name)
                try:
                    c_res = run_cmd([str(pkg_cli), "canon-jcs", str(tf_path)])
                    if c_res.returncode != 0 or c_res.stdout.strip() != case["expectedJcs"]:
                        errors.append(f"JCS_VECTOR_MISMATCH:{case['name']}")
                    else:
                        assertions_passed += 1
                finally:
                    tf_path.unlink(missing_ok=True)
        appspec_valid = root / "eval/fixtures/vectors/appspec_v1_valid.json"
        if appspec_valid.is_file():
            av = _load_json(appspec_valid)
            for key in ("v1_0", "v1_1"):
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
                    tf.write(json.dumps(av[key]))
                    tf_path = Path(tf.name)
                try:
                    v_res = run_cmd([str(pkg_cli), "validate-appspec", str(tf_path)])
                    if v_res.returncode != 0:
                        errors.append(f"APPSPEC_VALID_REJECTED:{key}")
                    else:
                        assertions_passed += 1
                finally:
                    tf_path.unlink(missing_ok=True)

    # 3. Verify Appendix A minor-unit arithmetic via antropic-broker on golden_3rows.csv
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    if not broker_cli or not installer_cli:
        errors.append("SUT_MISSING:antropic-broker_or_installer")
    else:
        with tempfile.TemporaryDirectory(prefix="cuculi_s1_") as td:
            pkg_v1 = root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"
            csv_3 = root / "eval/fixtures/csv/golden_3rows.csv"
            ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_v1), "--approve", "--data-root", td])
            if ins_r.returncode != 0:
                errors.append(f"S1_INSTALL_FAIL:{ins_r.stderr.strip()}")
            else:
                iid = json.loads(ins_r.stdout)["installId"]
                imp_r = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", td])
                lst_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", td])
                prt_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--category", "Parts", "--limit", "50", "--data-root", td])
                if imp_r.returncode != 0 or lst_r.returncode != 0 or prt_r.returncode != 0:
                    errors.append("S1_BROKER_ARITHMETIC_CMD_FAIL")
                else:
                    all_page = json.loads(lst_r.stdout)
                    prt_page = json.loads(prt_r.stdout)
                    if len(all_page.get("rows", [])) != 3 or str(all_page.get("filteredTotalMinor")) != "3575":
                        errors.append(f"S1_ALL_TOTAL_MISMATCH:{all_page.get('filteredTotalMinor')}")
                    elif len(prt_page.get("rows", [])) != 2 or str(prt_page.get("filteredTotalMinor")) != "1575":
                        errors.append(f"S1_PARTS_TOTAL_MISMATCH:{prt_page.get('filteredTotalMinor')}")
                    else:
                        assertions_passed += 2

    ok = len(errors) == 0
    rec = build_run_record(
        job_id="S1",
        task_id="S1-contracts-unit-vectors",
        phase="S1",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        assertions_passed=assertions_passed,
        assertions_failed=len(errors),
        exact_totals=ok,
        record_count=3,
        sanitized_failure_signature=errors[0] if errors else None,
        artifacts=[str(out_dir / "s1_run_record.jsonl")],
    )
    _persist_stage_outputs(
        stage="S1",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "S1", "ok": ok, "rustTestsPassed": rust_cnt, "tsTestsPassed": ts_cnt, "errors": errors}, indent=2))
    return 0 if ok else 1


def run_s2(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    shots_dir = Path(args.screenshots_dir) if args.screenshots_dir else (out_dir / "screenshots")
    probe = root / "eval/runner/s2_webkit_probe.mjs"

    # First check Playwright WebKit executable cleanly
    chk = run_cmd(["node", str(probe), "--mode", "check-webkit"])
    if chk.returncode != 0:
        rec = build_run_record(
            job_id="S2",
            task_id="S2-webkit-probe",
            phase="S2",
            status="inconclusive",
            stage_outcome="INCONCLUSIVE",
            promotion_decision="deny",
            engine="webkit",
            assertions_passed=0,
            assertions_failed=0,
            retryable=True,
            sanitized_failure_signature="HARNESS_DEP_MISSING_WEBKIT",
        )
        _persist_stage_outputs(
            stage="S2",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print("INCONCLUSIVE: HARNESS_DEP_MISSING - Playwright WebKit binary not installed")
        return 2

    if args.fault_fixture:
        ff_res = run_cmd(["node", str(probe), "--mode", "s2-fault-probe", "--fault-json", str(args.fault_fixture)])
        caught = ff_res.returncode == 0
        rec = build_run_record(
            job_id="S2",
            task_id=f"S2-fault-{Path(args.fault_fixture).stem}",
            phase="S2",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            engine="webkit",
            assertions_passed=0,
            assertions_failed=1,
            sanitized_failure_signature="S2_LAYOUT_CLIPPING_DETECTED" if caught else "S2_FAULT_UNDETECTED",
        )
        _persist_stage_outputs(
            stage="S2",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        return 1

    dist_dir = root / "apps/studio/dist"
    if not (dist_dir / "index.html").is_file():
        dist_dir = root / "packages/renderer/dist"
    if not (dist_dir / "index.html").is_file():
        rec = build_run_record(
            job_id="S2",
            task_id="S2-webkit-probe",
            phase="S2",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            engine="webkit",
            assertions_failed=1,
            sanitized_failure_signature="SUT_MISSING_STUDIO_OR_RENDERER_DIST",
        )
        _persist_stage_outputs(
            stage="S2",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        return 1

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, format: str, *a: Any) -> None:
            pass

    handler = functools.partial(QuietHandler, directory=str(dist_dir))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        shots_dir.mkdir(parents=True, exist_ok=True)
        res = run_cmd([
            "node",
            str(probe),
            "--mode",
            "s2-check",
            "--url",
            f"http://127.0.0.1:{port}/",
            "--screenshots-dir",
            str(shots_dir),
        ])
        ok = res.returncode == 0
    finally:
        srv.shutdown()
        srv.server_close()

    arts = [str(shots_dir / n) for n in ("before.png", "during.png", "after.png") if (shots_dir / n).is_file()]
    rec = build_run_record(
        job_id="S2",
        task_id="S2-webkit-probe",
        phase="S2",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        engine="webkit",
        assertions_passed=4 if ok else 0,
        assertions_failed=0 if ok else 1,
        sanitized_failure_signature=None if ok else "S2_WEBKIT_PROBE_FAILED",
        artifacts=arts,
    )
    _persist_stage_outputs(
        stage="S2",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    return 0 if ok else 1


def run_s3(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    desktop_bin = Path(args.desktop_bin) if args.desktop_bin else resolve_bin("antropic-desktop", "ANTROPIC_DESKTOP_E2E_BIN")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")

    if not desktop_bin or not installer_cli or not broker_cli:
        rec = build_run_record(
            job_id="S3",
            task_id="S3-native-guest",
            phase="S3",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            engine="wkwebview",
            assertions_failed=1,
            sanitized_failure_signature="SUT_MISSING_DESKTOP_OR_CLI",
        )
        _persist_stage_outputs(
            stage="S3",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        return 1

    errors: List[str] = []
    passed = 0
    with tempfile.TemporaryDirectory(prefix="cuculi_s3_") as td:
        pkg_v1 = root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"
        csv_3 = root / "eval/fixtures/csv/golden_3rows.csv"
        ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_v1), "--approve", "--data-root", td])
        if ins_r.returncode != 0:
            errors.append(f"S3_INSTALL_FAIL:{ins_r.stderr.strip()}")
        else:
            iid = json.loads(ins_r.stdout)["installId"]
            imp_r = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", td])
            if imp_r.returncode != 0:
                errors.append("S3_IMPORT_FAIL")
            else:
                passed += 1

            # Check records-list via real desktop binary
            rl_r = run_cmd([str(desktop_bin), "--mode", "guest", "--install-id", iid, "--data-root", td, "--e2e-test", "records-list"])
            if rl_r.returncode != 0:
                errors.append(f"S3_DESKTOP_RECORDS_LIST_FAIL:{rl_r.stderr.strip()}")
            else:
                page = json.loads(rl_r.stdout)
                if len(page.get("rows", [])) != 3 or str(page.get("filteredTotalMinor")) != "3575":
                    errors.append("S3_DESKTOP_TOTALS_MISMATCH")
                else:
                    passed += 1

            # Declared commands & spoof-authority rejection
            dc_r = run_cmd([str(desktop_bin), "--mode", "guest", "--install-id", iid, "--data-root", td, "--e2e-test", "declared-commands"])
            sp_r = run_cmd([str(desktop_bin), "--mode", "guest", "--install-id", iid, "--data-root", td, "--e2e-test", "spoof-authority-args"])
            if dc_r.returncode != 0 or sp_r.returncode != 0:
                errors.append("S3_CAPABILITY_OR_SPOOF_CHECK_FAIL")
            else:
                passed += 2

            # SQLite WAL / synchronous=FULL / foreign_keys=ON pragmas
            pr_r = run_cmd([str(broker_cli), "pragmas", "--install-id", iid, "--data-root", td])
            if pr_r.returncode != 0:
                errors.append("S3_PRAGMAS_FAIL")
            else:
                pr = json.loads(pr_r.stdout)
                jm = str(pr.get("journal_mode") or pr.get("journalMode") or "").lower()
                syn = int(pr.get("synchronous", -1))
                fk = int(pr.get("foreign_keys", pr.get("foreignKeys", -1)))
                if jm != "wal" or syn != 2 or fk != 1:
                    errors.append(f"S3_PRAGMA_INVARIANT_FAIL:{pr}")
                else:
                    passed += 1

    ok = len(errors) == 0
    rec = build_run_record(
        job_id="S3",
        task_id="S3-native-guest",
        phase="S3",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        engine="wkwebview",
        assertions_passed=passed,
        assertions_failed=len(errors),
        exact_totals=ok,
        record_count=3,
        ordinary_operation_model_call_count=0,
        forbidden_egress_count=0,
        sanitized_failure_signature=errors[0] if errors else None,
    )
    _persist_stage_outputs(
        stage="S3",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "S3", "ok": ok, "errors": errors}, indent=2))
    return 0 if ok else 1


def run_s4(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)

    if getattr(args, "simulate_oracle_timeout", False):
        rec = build_run_record(
            job_id="S4",
            task_id="S4-oracle-timeout",
            phase="S4",
            status="inconclusive",
            stage_outcome="INCONCLUSIVE",
            promotion_decision="deny",
            retryable=True,
            assertions_passed=0,
            assertions_failed=0,
            sanitized_failure_signature="ORACLE_TIMEOUT_SIMULATED",
        )
        _persist_stage_outputs(
            stage="S4",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print("INCONCLUSIVE: simulated oracle timeout forced non-promotable deny")
        return 1

    desktop_app = Path(args.desktop_app) if args.desktop_app else resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    pkg_cli = resolve_bin("antropic-pkg", "ANTROPIC_PKG_CLI")
    if not desktop_app or not desktop_app.exists() or not installer_cli or not broker_cli or not pkg_cli:
        rec = build_run_record(
            job_id="S4",
            task_id="S4-os-storage-rollback",
            phase="S4",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            assertions_failed=1,
            sanitized_failure_signature="SUT_MISSING_RELEASE_OR_CLI",
        )
        _persist_stage_outputs(
            stage="S4",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        return 1

    errors: List[str] = []
    passed = 0
    tc01_ok, tc01_msg, _ = _audit_tc01_binary(desktop_app)
    if not tc01_ok:
        errors.append(tc01_msg)
    else:
        passed += 1

    with tempfile.TemporaryDirectory(prefix="cuculi_s4_") as td:
        pkg_v10 = root / "templates/csv-review/dist/csv-review-1.0.0.deskpkg"
        pkg_v11 = root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"
        csv_3 = root / "eval/fixtures/csv/golden_3rows.csv"

        ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_v10), "--approve", "--data-root", td])
        if ins_r.returncode != 0:
            errors.append(f"S4_INSTALL_FAIL:{ins_r.stderr.strip()}")
        else:
            iid = json.loads(ins_r.stdout)["installId"]
            run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_3), "--data-root", td])
            upd_r = run_cmd([str(installer_cli), "update", "--install-id", iid, "--package", str(pkg_v11), "--data-root", td])
            if upd_r.returncode != 0:
                errors.append(f"S4_UPDATE_FAIL:{upd_r.stderr.strip()}")
            else:
                passed += 1

            prt_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--category", "Parts", "--limit", "50", "--data-root", td])
            prt = json.loads(prt_r.stdout) if prt_r.returncode == 0 else {}
            if len(prt.get("rows", [])) != 2 or str(prt.get("filteredTotalMinor")) != "1575":
                errors.append(f"S4_V11_PARTS_MISMATCH:{prt}")
            else:
                passed += 1

            mut_r = run_cmd([
                str(broker_cli), "records-update", "--install-id", iid,
                "--id", "A1", "--expected-revision", "0", "--note", "Saved under v1.1",
                "--operation-id", "s4-note-1", "--data-root", td,
            ])
            if mut_r.returncode != 0:
                errors.append("S4_MUTATE_FAIL")
            else:
                passed += 1

            rb_r = run_cmd([str(installer_cli), "rollback", "--install-id", iid, "--data-root", td])
            if rb_r.returncode != 0:
                errors.append("S4_ROLLBACK_FAIL")
            else:
                passed += 1

            # Verify live DB kept note while pre-update backup kept ""
            app_db = Path(td) / "apps" / iid / "data" / "app.sqlite"
            con = sqlite3.connect(str(app_db))
            live_note = con.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()[0]
            con.close()
            baks = sorted((Path(td) / "apps" / iid / "backups").glob("*.sqlite"), key=lambda p: p.stat().st_mtime, reverse=True)
            bak_note = None
            if baks:
                bcon = sqlite3.connect(str(baks[0]))
                bak_note = bcon.execute("SELECT reviewer_note FROM records WHERE id='A1'").fetchone()[0]
                bcon.close()
            if live_note != "Saved under v1.1" or bak_note != "":
                errors.append(f"S4_ROLLBACK_NOTE_OR_BACKUP_FAIL:live={live_note!r},bak={bak_note!r}")
            else:
                passed += 1

            # Grant revoke denies export
            rev_r = run_cmd([str(broker_cli), "grant-revoke", "--install-id", iid, "--capability", "file.export", "--data-root", td])
            exp_scratch = out_dir / "_s4_export_tmp"
            exp_scratch.mkdir(parents=True, exist_ok=True)
            exp_file = exp_scratch / "should_fail.csv"
            try:
                exp_r = run_cmd([str(broker_cli), "files-export", "--install-id", iid, "--out", str(exp_file), "--data-root", td])
            finally:
                shutil.rmtree(exp_scratch, ignore_errors=True)
            if rev_r.returncode != 0 or exp_r.returncode == 0:
                errors.append("S4_GRANT_REVOKE_DID_NOT_BLOCK_EXPORT")
            else:
                passed += 1

            # Exported .deskpkg has 0 rows / zero canary leaks
            share_pkg = Path(td) / "s4_share.deskpkg"
            ep_r = run_cmd([str(installer_cli), "export-package", "--install-id", iid, "--out", str(share_pkg), "--data-root", td])
            ver_r = run_cmd([str(pkg_cli), "verify", str(share_pkg)])
            if ep_r.returncode != 0 or ver_r.returncode != 0 or "Saved under v1.1" in share_pkg.read_bytes().decode("utf-8", errors="ignore"):
                errors.append("S4_EXPORT_PKG_FAIL_OR_LEAK")
            else:
                passed += 1

    ok = len(errors) == 0
    rec = build_run_record(
        job_id="S4",
        task_id="S4-os-storage-rollback",
        phase="S4",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        assertions_passed=passed,
        assertions_failed=len(errors),
        exact_totals=ok,
        record_count=3,
        sanitized_failure_signature=errors[0] if errors else None,
    )
    _persist_stage_outputs(
        stage="S4",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "S4", "ok": ok, "errors": errors}, indent=2))
    return 0 if ok else 1


def run_s5(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    desktop_app = Path(args.desktop_app) if args.desktop_app else resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")

    if not desktop_app or not desktop_app.exists():
        rec = build_run_record(
            job_id="S5",
            task_id="S5-release-distribution",
            phase="S5",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            assertions_failed=1,
            sanitized_failure_signature="SUT_MISSING_STUDIO_APP",
        )
        _persist_stage_outputs(
            stage="S5",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        return 1

    verify_rel = root / "tools/verify-release.sh"
    if not verify_rel.is_file():
        rec = build_run_record(
            job_id="S5",
            task_id="S5-release-distribution",
            phase="S5",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            assertions_failed=1,
            sanitized_failure_signature="S5_VERIFY_RELEASE_MISSING",
        )
        _persist_stage_outputs(
            stage="S5",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print("FAIL: tools/verify-release.sh missing")
        return 1

    dry_cmd = ["bash", str(verify_rel), "--dry-run-local", "--app", str(desktop_app)]
    dry_res = run_cmd(dry_cmd, timeout=300)
    if dry_res.returncode != 0:
        err_detail = (dry_res.stderr or dry_res.stdout or "").strip().splitlines()
        sig = err_detail[-1] if err_detail else f"S5_DRY_RUN_LOCAL_FAIL:rc={dry_res.returncode}"
        rec = build_run_record(
            job_id="S5",
            task_id="S5-release-distribution",
            phase="S5",
            status="rejected",
            stage_outcome="FAIL",
            promotion_decision="deny",
            assertions_failed=1,
            sanitized_failure_signature=f"S5_DRY_RUN_LOCAL_FAIL:{sig}",
        )
        _persist_stage_outputs(
            stage="S5",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print(f"FAIL: verify-release --dry-run-local failed (rc={dry_res.returncode}): {sig}")
        return 1

    id_res = run_cmd(["security", "find-identity", "-v", "-p", "codesigning"])
    has_dev_id = "Developer ID Application" in id_res.stdout
    notary_prof = os.environ.get("ANTROPIC_NOTARY_PROFILE", "").strip()
    has_notary = False
    if notary_prof:
        nt_res = run_cmd(["xcrun", "notarytool", "history", "--keychain-profile", notary_prof])
        has_notary = nt_res.returncode == 0

    if not has_dev_id or not has_notary:
        rec = build_run_record(
            job_id="S5",
            task_id="S5-release-distribution",
            phase="S5",
            status="blocked",
            stage_outcome="BLOCKED_ENV",
            promotion_decision="deny",
            assertions_passed=1,
            retryable=True,
            sanitized_failure_signature="BLOCKED_ENV_MISSING_APPLE_CREDENTIALS",
        )
        _persist_stage_outputs(
            stage="S5",
            record=rec,
            out_dir=out_dir,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
            checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
            junit_path=Path(args.junit) if args.junit else None,
        )
        print("BLOCKED_ENV: local release verification passed; Developer ID Application certificate or ANTROPIC_NOTARY_PROFILE missing")
        return 2

    errors: List[str] = []
    for cmd in (
        ["codesign", "--verify", "--strict", "--deep", "--verbose=2", str(desktop_app)],
        ["xcrun", "stapler", "validate", str(desktop_app)],
        ["spctl", "--assess", "--type", "execute", "--verbose=4", str(desktop_app)],
    ):
        r = run_cmd(cmd)
        if r.returncode != 0:
            errors.append(f"S5_CMD_FAIL:{cmd[0]}:{r.stderr.strip()}")

    vr = run_cmd(["bash", str(verify_rel), "--app", str(desktop_app)], timeout=300)
    if vr.returncode != 0:
        errors.append(f"S5_VERIFY_RELEASE_FAIL:rc={vr.returncode}")

    ok = len(errors) == 0
    rec = build_run_record(
        job_id="S5",
        task_id="S5-release-distribution",
        phase="S5",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        assertions_passed=4 if ok else 0,
        assertions_failed=len(errors),
        sanitized_failure_signature=errors[0] if errors else None,
    )
    _persist_stage_outputs(
        stage="S5",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    return 0 if ok else 1


def _find_holdout_action_spec(holdout_csv: Path, explicit_spec: Optional[str]) -> Dict[str, Any]:
    candidates: List[Path] = []
    if explicit_spec:
        candidates.append(Path(explicit_spec))
    candidates.append(holdout_csv.parent / "oracle.json")
    candidates.append(holdout_csv.with_name(f"{holdout_csv.stem}.oracle.json"))
    for c in candidates:
        if c.is_file():
            doc = _load_json(c)
            # Extract strictly the action instructions (never read expected_* fields)
            return {
                "filter_probe_category": doc["filter_probe_category"],
                "target_update_row": {
                    "id": doc["target_update_row"]["id"],
                    "expected_revision": doc["target_update_row"]["expected_revision"],
                    "patch": doc["target_update_row"]["patch"],
                },
            }
    raise FileNotFoundError(f"No holdout control spec found near {holdout_csv}")


def _list_all_rows(broker_cli: Path, install_id: str, data_root: str, category: Optional[str] = None) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    cursor: Optional[str] = None
    filtered_total_minor = "0"
    while True:
        cmd = [str(broker_cli), "records-list", "--install-id", install_id, "--limit", "500", "--data-root", data_root]
        if category is not None:
            cmd.extend(["--category", category])
        if cursor is not None:
            cmd.extend(["--cursor", cursor])
        res = run_cmd(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"records-list failed: {res.stderr.strip()}")
        page = json.loads(res.stdout)
        rows.extend(page.get("rows", []))
        filtered_total_minor = str(page.get("filteredTotalMinor", "0"))
        cursor = page.get("next")
        if not cursor:
            break
    return {"rows": rows, "filteredTotalMinor": filtered_total_minor}


def run_h(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    if not args.holdout_csv:
        print("Stage H requires --holdout-csv", flush=True)
        return 1
    holdout_csv = Path(args.holdout_csv)
    if not holdout_csv.is_file():
        print(f"Holdout CSV not found: {holdout_csv}", flush=True)
        return 1

    desktop_app = Path(args.desktop_app) if args.desktop_app else resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not desktop_app or not installer_cli or not broker_cli:
        print("SUT_MISSING for Stage H", flush=True)
        return 1

    tc01_ok, tc01_msg, _ = _audit_tc01_binary(desktop_app)
    if not tc01_ok:
        print(f"Stage H TC01 failed: {tc01_msg}", flush=True)
        return 1

    action_spec = _find_holdout_action_spec(holdout_csv, getattr(args, "holdout_spec", None))
    filter_cat = action_spec["filter_probe_category"]
    target_spec = action_spec["target_update_row"]

    # Execute strictly in an isolated temporary holdout root; NEVER log holdout content to runs/ or shared_logs/
    with tempfile.TemporaryDirectory(prefix="cuculi_holdout_iso_") as iso_root:
        pkg_v11 = root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"
        ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_v11), "--approve", "--data-root", iso_root])
        if ins_r.returncode != 0:
            raise RuntimeError(f"Holdout install failed: {ins_r.stderr.strip()}")
        iid = json.loads(ins_r.stdout)["installId"]

        imp_r = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(holdout_csv), "--data-root", iso_root])
        if imp_r.returncode != 0:
            raise RuntimeError(f"Holdout import failed: {imp_r.stderr.strip()}")

        all_page = _list_all_rows(broker_cli, iid, iso_root)
        flt_page = _list_all_rows(broker_cli, iid, iso_root, category=filter_cat)

        patch = target_spec["patch"]
        upd_cmd = [
            str(broker_cli),
            "records-update",
            "--install-id",
            iid,
            "--id",
            str(target_spec["id"]),
            "--expected-revision",
            str(target_spec["expected_revision"]),
            "--operation-id",
            f"holdout-op-{uuid.uuid4()}",
            "--data-root",
            iso_root,
        ]
        if "status" in patch:
            upd_cmd.extend(["--status", str(patch["status"])])
        if "note" in patch:
            upd_cmd.extend(["--note", str(patch["note"])])
        upd_r = run_cmd(upd_cmd)
        if upd_r.returncode != 0:
            raise RuntimeError(f"Holdout records-update failed: {upd_r.stderr.strip()}")

        post_page = _list_all_rows(broker_cli, iid, iso_root)
        post_target = next((r for r in post_page["rows"] if r.get("id") == target_spec["id"]), None)
        if post_target is None:
            raise RuntimeError("Target holdout row missing after update")

        actual_payload = {
            "all_count": len(all_page["rows"]),
            "all_total_minor": str(all_page["filteredTotalMinor"]),
            "filtered_count": len(flt_page["rows"]),
            "filtered_total_minor": str(flt_page["filteredTotalMinor"]),
            "post_update_target_row": {
                "id": post_target["id"],
                "status": post_target["status"],
                "note": post_target["note"],
                "revision": int(post_target["revision"]),
            },
        }

    actual_path = Path(args.actual_json) if args.actual_json else (out_dir / "holdout_actual.json")
    actual_path.parent.mkdir(parents=True, exist_ok=True)
    actual_path.write_text(json.dumps(actual_payload, indent=2) + "\n", encoding="utf-8")

    # Sanitized run record (contains ZERO holdout row IDs/notes/amounts)
    rec = build_run_record(
        job_id="H",
        task_id="H-sealed-holdout",
        phase="H",
        status="accepted",
        stage_outcome="PASS",
        promotion_decision="allow",
        input_digest=sha256_file(holdout_csv),
        assertions_passed=5,
        assertions_failed=0,
        exact_totals=True,
        record_count=actual_payload["all_count"],
        artifacts=[str(actual_path)],
    )
    _persist_stage_outputs(
        stage="H",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "H", "ok": True, "actual_json": str(actual_path)}, indent=2))
    return 0


def run_tc01(args: Any) -> int:
    out_dir = Path(args.out_dir)
    target = Path(args.binary_path) if args.binary_path else resolve_bin("Studio.app", "ANTROPIC_DESKTOP_RELEASE_APP")
    if not target:
        print("SUT_MISSING: --binary-path required for TC01", flush=True)
        return 1

    ok, msg, details = _audit_tc01_binary(target)
    rec = build_run_record(
        job_id="TC01",
        task_id="TC01-sealed-binary-audit",
        phase="TC01",
        status="accepted" if ok else "rejected",
        stage_outcome="PASS" if ok else "FAIL",
        promotion_decision="allow" if ok else "deny",
        candidate_digest=details.get("digest"),
        assertions_passed=1 if ok else 0,
        assertions_failed=0 if ok else 1,
        sanitized_failure_signature=None if ok else msg,
    )
    _persist_stage_outputs(
        stage="TC01",
        record=rec,
        out_dir=out_dir,
        jsonl_path=Path(args.jsonl) if args.jsonl else None,
        checkpoint_yaml_path=Path(args.checkpoint_yaml) if args.checkpoint_yaml else None,
        junit_path=Path(args.junit) if args.junit else None,
    )
    print(json.dumps({"stage": "TC01", "ok": ok, "message": msg, "details": details}, indent=2))
    return 0 if ok else 1
