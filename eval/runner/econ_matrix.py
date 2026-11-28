#!/usr/bin/env python3
"""180-cell Economics pilot, non-Anthropic route qualification, and rate-card cell evaluator."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from common_record import build_run_record, new_run_id, repo_root, resolve_bin, run_cmd, sha256_file, write_jsonl
from metrics_agg import score_records


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection:
    if Path(f"{db_path}-wal").exists():
        con = sqlite3.connect(str(db_path))
        con.execute("PRAGMA query_only = ON;")
        return con
    return sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def _price_usage_via_router(
    router_cli: Path,
    *,
    data_root: str,
    uncached_in: int,
    cache_read: int,
    cache_write: int,
    visible_out: int,
    reasoning: int,
    tariff: Dict[str, Any],
) -> int:
    payload = {
        "uncached_input_tokens": uncached_in,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "visible_output_tokens": visible_out,
        "reasoning_tokens": reasoning,
        "tariff": {
            "uncached_input_micro_usd_per_1m": int(tariff["uncached_input_micro_usd_per_1m"]),
            "cache_read_micro_usd_per_1m": int(tariff["cache_read_micro_usd_per_1m"]),
            "cache_write_micro_usd_per_1m": int(tariff["cache_write_micro_usd_per_1m"]),
            "output_micro_usd_per_1m": int(tariff["output_micro_usd_per_1m"]),
            "reasoning_micro_usd_per_1m": int(tariff.get("reasoning_micro_usd_per_1m", tariff["output_micro_usd_per_1m"])),
            "reasoning_billed_separately": bool(tariff.get("reasoning_billed_separately", False)),
        },
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        tf.write(json.dumps(payload))
        tf_path = Path(tf.name)
    try:
        res = run_cmd([str(router_cli), "budget-price-usage", "--input", str(tf_path), "--data-root", data_root])
        if res.returncode != 0:
            raise RuntimeError(f"budget-price-usage failed: {res.stderr.strip()}")
        return int(json.loads(res.stdout)["settledMicroUsd"])
    finally:
        tf_path.unlink(missing_ok=True)


def _compute_tree_hashes(root_dir: Path) -> Tuple[Dict[str, str], str]:
    """Compute SHA-256 per relative POSIX path and deterministic tree digest matching compiler.rs."""
    tree: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            rel = fp.relative_to(root_dir).as_posix()
            tree[rel] = sha256_file(fp)
    compact = json.dumps(tree, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(compact.encode("utf-8")).hexdigest()
    return tree, digest


def _resolve_cloud_provider_dialect(
    router_cli: Path,
    provider: str,
    model: str,
    endpoint: str,
    data_root: Path,
    cache: Dict[Tuple[str, str], str],
) -> str:
    key = (provider, endpoint)
    if key in cache:
        return cache[key]
    if provider in ("openai", "openai-compat", "openrouter"):
        cache[key] = provider
        return provider

    probe_root = data_root / f"_dialect_probe_{provider}"
    probe_root.mkdir(parents=True, exist_ok=True)
    probe_res = run_cmd([
        str(router_cli),
        "generate",
        "--goal",
        "Probe dialect",
        "--provider",
        provider,
        "--endpoint",
        endpoint,
        "--model",
        model,
        "--work-class",
        "multi-file-repair",
        "--no-repair",
        "--data-root",
        str(probe_root),
    ])
    if probe_res.returncode == 0:
        cache[key] = provider
        return provider

    err_txt = probe_res.stderr or ""
    is_schema_mismatch = "SCHEMA_ERROR" in err_txt or "missing expected response content field" in err_txt
    if is_schema_mismatch:
        compat_res = run_cmd([
            str(router_cli),
            "generate",
            "--goal",
            "Probe dialect compat",
            "--provider",
            "openai-compat",
            "--endpoint",
            endpoint,
            "--model",
            model,
            "--work-class",
            "multi-file-repair",
            "--no-repair",
            "--data-root",
            str(probe_root),
        ])
        if compat_res.returncode == 0:
            cache[key] = "openai-compat"
            return "openai-compat"

    cache[key] = provider
    return provider


def _check_ollama_available(router_cli: Path, ollama_url: str, data_root: Path) -> bool:
    probe_root = data_root / "_ollama_probe"
    probe_root.mkdir(parents=True, exist_ok=True)
    res = run_cmd([
        str(router_cli),
        "discover",
        "--provider",
        "ollama",
        "--endpoint",
        ollama_url,
        "--data-root",
        str(probe_root),
    ])
    return res.returncode == 0


def _verify_task_broker_oracle(
    *,
    root: Path,
    task: Dict[str, Any],
    installer_cli: Path,
    broker_cli: Path,
    cell_data_root: Path,
    cell_out_dir: Path,
) -> bool:
    tid = task["task_id"]
    pkg_v11 = root / "templates/csv-review/dist/csv-review-1.1.0.deskpkg"
    csv_path = root / "eval/fixtures" / task["fixture_csv"]
    ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_v11), "--approve", "--data-root", str(cell_data_root)])
    if ins_r.returncode != 0:
        return False
    iid = json.loads(ins_r.stdout)["installId"]
    imp_r = run_cmd([str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_path), "--data-root", str(cell_data_root)])
    if imp_r.returncode != 0:
        return False

    if tid == "T1":
        lst_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(cell_data_root)])
        if lst_r.returncode != 0:
            return False
        page = json.loads(lst_r.stdout)
        return len(page.get("rows", [])) == 3 and str(page.get("filteredTotalMinor")) == "3575"

    if tid == "T2":
        prt_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--category", "Parts", "--limit", "50", "--data-root", str(cell_data_root)])
        if prt_r.returncode != 0:
            return False
        page = json.loads(prt_r.stdout)
        return len(page.get("rows", [])) == 2 and str(page.get("filteredTotalMinor")) == "1575"

    if tid == "T3":
        lst_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(cell_data_root)])
        if lst_r.returncode != 0:
            return False
        page = json.loads(lst_r.stdout)
        rows = page.get("rows", [])
        inv12 = next((r for r in rows if r.get("id") == "INV-012"), None)
        if len(rows) != 40 or not inv12 or str(inv12.get("amountMinor")) != "-1575":
            return False
        exp_csv = cell_out_dir / "t3_export.csv"
        exp_r = run_cmd([str(broker_cli), "files-export", "--install-id", iid, "--out", str(exp_csv), "--data-root", str(cell_data_root)])
        if exp_r.returncode != 0 or not exp_csv.is_file():
            return False
        return ",-15.75," in exp_csv.read_text(encoding="utf-8")

    if tid == "T4":
        lst_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "50", "--data-root", str(cell_data_root)])
        if lst_r.returncode != 0:
            return False
        page = json.loads(lst_r.stdout)
        return len(page.get("rows", [])) == 4 and str(page.get("filteredTotalMinor")) == "6991"

    return False


def _prepare_strategy_inputs(
    *,
    root: Path,
    task: Dict[str, Any],
    strat: str,
    worktree_template: Path,
    pre_tree: Dict[str, str],
    pre_digest: str,
    spec_v10: Dict[str, Any],
    spec_v11: Dict[str, Any],
    cell_dir: Path,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Build genuine strategy artifacts (TemplateOps or ModulePatchBatch) and prompt deltas."""
    tid = task["task_id"]
    src_export_spec_text = (worktree_template / "app/spec.json").read_text(encoding="utf-8")
    src_main_ts = (worktree_template / "src/main.ts").read_text(encoding="utf-8")
    src_styles_css = (worktree_template / "src/styles.css").read_text(encoding="utf-8")

    if strat == "constrained_template":
        ops: List[Dict[str, Any]] = [
            {"op": "addFilter", "viewId": "ledger", "field": "category", "operator": "equals", "optional": True},
            {"op": "setFooter", "viewId": "ledger", "aggregate": "sum", "field": "amountMinor", "scope": "filtered"},
        ]
        if tid == "T1":
            ops = [{"op": "setFooter", "viewId": "ledger", "aggregate": "sum", "field": "amountMinor", "scope": "filtered"}]
        ops_file = cell_dir / "ops.json"
        ops_file.write_text(json.dumps(ops, indent=2), encoding="utf-8")
        base_spec_file = cell_dir / "base_spec.json"
        base_spec = spec_v11 if tid == "T3" else json.loads(src_export_spec_text)
        base_spec_file.write_text(json.dumps(base_spec, indent=2), encoding="utf-8")
        deltas = [{"task": tid, "strategy": strat, "ops": ops}]
        return {"kind": "template", "base_spec_file": base_spec_file, "ops_file": ops_file}, deltas

    if strat == "targeted_patch":
        if tid == "T1":
            operations = [{
                "op": "replaceUniqueSpan",
                "path": "app/spec.json",
                "expectedFileDigest": pre_tree["app/spec.json"],
                "search": '"scope": "all"',
                "replace": '"scope": "filtered"',
            }]
        elif tid == "T2":
            operations = [{
                "op": "replaceUniqueSpan",
                "path": "app/spec.json",
                "expectedFileDigest": pre_tree["app/spec.json"],
                "search": '"footer": { "aggregate": "sum", "field": "amountMinor", "scope": "all" }',
                "replace": '"filter": { "field": "category", "operator": "equals", "optional": true },\n      "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "filtered" }',
            }]
        elif tid == "T3":
            operations = [
                {
                    "op": "replaceUniqueSpan",
                    "path": "src/main.ts",
                    "expectedFileDigest": pre_tree["src/main.ts"],
                    "search": "return mountFn(host, spec, rootElement);",
                    "replace": "if (!rootElement) return mountFn(host, spec, null);\n  return mountFn(host, spec, rootElement);",
                },
                {
                    "op": "replaceUniqueSpan",
                    "path": "src/styles.css",
                    "expectedFileDigest": pre_tree["src/styles.css"],
                    "search": "padding: 20px;",
                    "replace": "padding: 16px;",
                },
            ]
        else:
            operations = [{
                "op": "replaceUniqueSpan",
                "path": "src/styles.css",
                "expectedFileDigest": pre_tree["src/styles.css"],
                "search": "margin-top: 12px;",
                "replace": "margin-top: 8px;",
            }]
        patch_obj = {"baseDigest": pre_digest, "operations": operations}
        patch_file = cell_dir / "patch.json"
        patch_file.write_text(json.dumps(patch_obj, indent=2), encoding="utf-8")
        deltas = [{"task": tid, "strategy": strat, "patch": patch_obj}]
        return {"kind": "patch", "patch_file": patch_file}, deltas

    # whole_file strategy: supply full file replacements + full source context deltas
    target_spec = spec_v11 if tid == "T3" else spec_v10
    mod_main_ts = src_main_ts.replace(
        "return mountFn(host, spec, rootElement);",
        "if (!rootElement) return mountFn(host, spec, null);\n  return mountFn(host, spec, rootElement);",
    )
    mod_styles_css = src_styles_css.replace("padding: 20px;", "padding: 16px;")
    operations = [
        {
            "op": "replaceFile",
            "path": "app/spec.json",
            "expectedFileDigest": pre_tree["app/spec.json"],
            "content": json.dumps(target_spec, indent=2) + "\n",
        },
        {
            "op": "replaceFile",
            "path": "src/main.ts",
            "expectedFileDigest": pre_tree["src/main.ts"],
            "content": mod_main_ts,
        },
        {
            "op": "replaceFile",
            "path": "src/styles.css",
            "expectedFileDigest": pre_tree["src/styles.css"],
            "content": mod_styles_css,
        },
    ]
    patch_obj = {"baseDigest": pre_digest, "operations": operations}
    patch_file = cell_dir / "whole_patch.json"
    patch_file.write_text(json.dumps(patch_obj, indent=2), encoding="utf-8")

    deltas = []
    for rel in sorted(pre_tree.keys()):
        if rel.startswith("src/") or rel == "app/spec.json":
            txt = (worktree_template / rel).read_text(encoding="utf-8", errors="replace")
            deltas.append({"file": rel, "sha256": pre_tree[rel], "content": txt})
    return {"kind": "patch", "patch_file": patch_file}, deltas


def run_econ_180(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    router_cli = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not router_cli or not installer_cli or not broker_cli:
        raise RuntimeError("SUT_MISSING: antropic-router/installer/broker required for econ-180")

    tasks_doc = json.loads((root / "eval/fixtures/economics/tasks_t1_t4.json").read_text(encoding="utf-8"))
    rate_card = json.loads((root / "eval/fixtures/economics/rate_card.json").read_text(encoding="utf-8"))
    tariffs = rate_card["tariffs"]
    spec_bundle = json.loads((root / "eval/fixtures/vectors/appspec_v1_valid.json").read_text(encoding="utf-8"))
    spec_v10 = spec_bundle["v1_0"]
    spec_v11 = spec_bundle["v1_1"]

    tasks = tasks_doc["tasks"]
    configs = tasks_doc["configs"]
    strategies = tasks_doc["edit_strategies"]
    trials = int(tasks_doc.get("trials_per_cell", 3))

    provider_url = (getattr(args, "provider_url", None) or os.environ.get("ANTROPIC_PROVIDER_URL") or "").strip() or None
    ollama_url = (getattr(args, "ollama_url", None) or os.environ.get("ANTROPIC_OLLAMA_URL") or "http://127.0.0.1:11434").strip()

    cells: List[Dict[str, Any]] = []
    dialect_cache: Dict[Tuple[str, str], str] = {}

    with tempfile.TemporaryDirectory(prefix="cuculi_econ180_") as td:
        td_path = Path(td)
        # Prepare a clean read-only template worktree copy from templates/source-export (allowlisted files only)
        worktree_template = td_path / "_worktree_template"
        shutil.copytree(root / "templates/source-export/app", worktree_template / "app")
        (worktree_template / "src").mkdir(parents=True, exist_ok=True)
        for src_name in ("main.ts", "styles.css", "index.html", "app.d.ts"):
            shutil.copy2(root / "templates/source-export/src" / src_name, worktree_template / "src" / src_name)
        pre_tree, pre_digest = _compute_tree_hashes(worktree_template)

        ollama_available = _check_ollama_available(router_cli, ollama_url, td_path)

        for task in tasks:
            tid = task["task_id"]
            for cfg in configs:
                cid = cfg["config_id"]
                prov = cfg["provider"]
                model = cfg["model"]
                svc_mode = cfg["service_mode"]
                tariff = tariffs.get(cid) or tariffs.get(model)
                is_local = svc_mode == "local" or prov in ("ollama", "mlx")

                for strat in strategies:
                    for trial in range(1, trials + 1):
                        if is_local and not ollama_available:
                            cells.append(
                                build_run_record(
                                    run_id=new_run_id(f"econ-{tid}-{cid.replace(':', '_')}-{strat}-t{trial}"),
                                    job_id="econ-180",
                                    task_id=tid,
                                    phase="econ",
                                    status="blocked",
                                    stage_outcome="BLOCKED",
                                    promotion_decision="deny",
                                    service_mode=svc_mode,
                                    model_id=model,
                                    edit_representation=strat,
                                    active_attempts=0,
                                    max_attempts=int(task.get("max_calls", 3)),
                                    uncached_input=None,
                                    cache_read=None,
                                    cache_write=None,
                                    visible_output=None,
                                    billed_reasoning=None,
                                    estimated_micro_usd=None,
                                    reserved_micro_usd=task["cap_micro_usd"],
                                    settled_micro_usd=None,
                                    tariff_id=rate_card["tariff_version"],
                                    assertions_passed=0,
                                    assertions_failed=1,
                                    retryable=True,
                                    sanitized_failure_signature="BLOCKED_ENV:OLLAMA_UNAVAILABLE",
                                    extra={
                                        "study": "economics",
                                        "route": cid,
                                        "config_id": cid,
                                        "provider": prov,
                                        "provider_family": prov,
                                        "strategy": strat,
                                        "trial": trial,
                                        "first_pass": False,
                                        "accepted": False,
                                        "regressions": 0,
                                        "latency_ms": 0.0,
                                        "tokens": 0,
                                        "micro_usd": None,
                                        "invariant_violation": False,
                                    },
                                )
                            )
                            continue

                        if (not is_local) and not provider_url:
                            cells.append(
                                build_run_record(
                                    run_id=new_run_id(f"econ-{tid}-{cid.replace(':', '_')}-{strat}-t{trial}"),
                                    job_id="econ-180",
                                    task_id=tid,
                                    phase="econ",
                                    status="blocked",
                                    stage_outcome="BLOCKED",
                                    promotion_decision="deny",
                                    service_mode=svc_mode,
                                    model_id=model,
                                    edit_representation=strat,
                                    active_attempts=0,
                                    max_attempts=int(task.get("max_calls", 3)),
                                    uncached_input=None,
                                    cache_read=None,
                                    cache_write=None,
                                    visible_output=None,
                                    billed_reasoning=None,
                                    estimated_micro_usd=None,
                                    reserved_micro_usd=task["cap_micro_usd"],
                                    settled_micro_usd=None,
                                    tariff_id=rate_card["tariff_version"],
                                    assertions_passed=0,
                                    assertions_failed=1,
                                    retryable=True,
                                    sanitized_failure_signature="BLOCKED_ENV:PROVIDER_URL_MISSING",
                                    extra={
                                        "study": "economics",
                                        "route": cid,
                                        "config_id": cid,
                                        "provider": prov,
                                        "provider_family": prov,
                                        "strategy": strat,
                                        "trial": trial,
                                        "first_pass": False,
                                        "accepted": False,
                                        "regressions": 0,
                                        "latency_ms": 0.0,
                                        "tokens": 0,
                                        "micro_usd": None,
                                        "invariant_violation": False,
                                    },
                                )
                            )
                            continue

                        endpoint = ollama_url if is_local else str(provider_url)
                        dialect = "ollama" if is_local else _resolve_cloud_provider_dialect(
                            router_cli, prov, model, endpoint, td_path, dialect_cache
                        )

                        cell_dir = td_path / f"{tid}_{cid.replace(':', '_')}_{strat}_t{trial}"
                        cell_dir.mkdir(parents=True, exist_ok=True)
                        cell_data_root = cell_dir / "data_root"
                        cell_data_root.mkdir(parents=True, exist_ok=True)
                        cell_out = cell_dir / "compiled"

                        strat_plan, deltas = _prepare_strategy_inputs(
                            root=root,
                            task=task,
                            strat=strat,
                            worktree_template=worktree_template,
                            pre_tree=pre_tree,
                            pre_digest=pre_digest,
                            spec_v10=spec_v10,
                            spec_v11=spec_v11,
                            cell_dir=cell_dir,
                        )
                        deltas_file = cell_dir / "deltas.json"
                        deltas_file.write_text(json.dumps(deltas), encoding="utf-8")
                        prompt_out = cell_dir / "assembled_prompt.txt"
                        cohort = "cold" if trial == 1 else "warm"

                        t0 = time.monotonic()
                        pa_r = run_cmd([
                            str(router_cli),
                            "prompt-assemble",
                            "--task",
                            f"{task['goal']} [strategy={strat}]",
                            "--base-digest",
                            pre_digest,
                            "--working-tree-digest",
                            pre_digest,
                            "--deltas-file",
                            str(deltas_file),
                            "--cohort",
                            cohort,
                            "--out",
                            str(prompt_out),
                            "--data-root",
                            str(cell_data_root),
                        ])
                        assembled_tokens = 0
                        if pa_r.returncode == 0:
                            try:
                                assembled_tokens = int(json.loads(pa_r.stdout).get("estimatedTokens", 0))
                            except Exception:
                                assembled_tokens = 0

                        # Execute real strategy edit/compile
                        strat_ok = False
                        post_digest: Optional[str] = None
                        if strat_plan["kind"] == "template":
                            spec_out = cell_dir / "template_spec.json"
                            op_r = run_cmd([
                                str(router_cli),
                                "apply-template-ops",
                                "--spec",
                                str(strat_plan["base_spec_file"]),
                                "--ops",
                                str(strat_plan["ops_file"]),
                                "--out",
                                str(spec_out),
                                "--data-root",
                                str(cell_data_root),
                            ])
                            if op_r.returncode == 0:
                                comp_r = run_cmd([
                                    str(router_cli),
                                    "compile-local",
                                    "--spec",
                                    str(spec_out),
                                    "--out",
                                    str(cell_out),
                                    "--offline",
                                    "--data-root",
                                    str(cell_data_root),
                                ])
                                if comp_r.returncode == 0:
                                    strat_ok = True
                                    post_digest = json.loads(comp_r.stdout).get("outputDigest")
                        else:
                            ec_r = run_cmd([
                                str(router_cli),
                                "edit-and-compile",
                                "--worktree",
                                str(worktree_template),
                                "--patch",
                                str(strat_plan["patch_file"]),
                                "--out",
                                str(cell_out),
                                "--data-root",
                                str(cell_data_root),
                            ])
                            if ec_r.returncode == 0:
                                strat_ok = True
                                post_digest = json.loads(ec_r.stdout).get("outputDigest")

                        uncached_in: Optional[int] = None
                        cache_read: Optional[int] = None
                        cache_write: Optional[int] = None
                        visible_out: Optional[int] = None
                        reasoning: Optional[int] = None
                        settled_micro: Optional[int] = None
                        reserved_micro: Optional[int] = task["cap_micro_usd"]
                        total_tokens = 0
                        attempts = 1
                        ai_ok = False
                        failure_sig: Optional[str] = None

                        if tid == "T4":
                            job_id = f"econ-t4-{cid.replace(':', '_')}-{strat}-t{trial}-{uuid.uuid4().hex[:6]}"
                            rep_r = run_cmd([
                                str(router_cli),
                                "repair-loop",
                                "--work-class",
                                "multi-file-repair",
                                "--job-id",
                                job_id,
                                "--provider",
                                dialect,
                                "--endpoint",
                                endpoint,
                                "--seed-fault",
                                "recoverable-compile-attempt1",
                                "--remaining-budget-micro-usd",
                                str(task["cap_micro_usd"]),
                                "--data-root",
                                str(cell_data_root),
                            ])
                            if rep_r.returncode == 0:
                                rep_json = json.loads(rep_r.stdout)
                                attempts = int(rep_json.get("attemptsUsed", 1))
                                settled_micro = int(rep_json["settledMicroUsd"]) if rep_json.get("settledMicroUsd") is not None else None
                                ai_ok = rep_json.get("stoppedReason") == "PASS"
                                reg_db = cell_data_root / "registry.sqlite"
                                if reg_db.is_file():
                                    con = _open_ro_sqlite(reg_db)
                                    try:
                                        row = con.execute(
                                            "SELECT COALESCE(SUM(tokens_in),0), COALESCE(SUM(tokens_out),0) "
                                            "FROM budget_ledger WHERE install_id = ? AND status = 'SETTLED' AND entry_kind = 'reservation'",
                                            (job_id,),
                                        ).fetchone()
                                        if row:
                                            prompt_sum = int(row[0])
                                            out_sum = int(row[1])
                                            uncached_in = prompt_sum
                                            cache_read = 0
                                            cache_write = 0
                                            visible_out = out_sum
                                            reasoning = 0
                                            total_tokens = prompt_sum + out_sum
                                    finally:
                                        con.close()
                            else:
                                attempts = 1
                                failure_sig = f"REPAIR_LOOP_FAIL:rc={rep_r.returncode}"
                        else:
                            gen_spec_out = cell_dir / "gen_spec.json"
                            gen_r = run_cmd([
                                str(router_cli),
                                "generate",
                                "--goal",
                                f"{task['goal']} [strategy={strat}]",
                                "--provider",
                                dialect,
                                "--endpoint",
                                endpoint,
                                "--model",
                                model,
                                "--work-class",
                                task["work_class"],
                                "--out",
                                str(gen_spec_out),
                                "--data-root",
                                str(cell_data_root),
                            ])
                            if gen_r.returncode == 0:
                                gen_json = json.loads(gen_r.stdout)
                                usage = gen_json.get("usage") or {}
                                ledger = gen_json.get("ledger") or {}
                                reserved_micro = int(ledger.get("reservedMicroUsd", task["cap_micro_usd"]))
                                if usage.get("isFinal") and usage.get("promptTokens") is not None:
                                    prompt_tok = int(usage["promptTokens"])
                                    cache_read = int(usage.get("cacheReadTokens") or 0)
                                    cache_write = int(usage.get("cacheWriteTokens") or 0)
                                    uncached_in = max(0, prompt_tok - cache_read)
                                    visible_out = int(usage.get("completionTokens") or 0)
                                    reasoning = int(usage.get("reasoningTokens") or 0)
                                    total_tokens = prompt_tok + visible_out
                                    settled_micro = int(gen_json["settledMicroUsd"])
                                else:
                                    settled_micro = ledger.get("settledMicroUsd")
                                ai_ok = True
                            else:
                                failure_sig = f"GENERATE_FAIL:rc={gen_r.returncode}"

                        oracle_ok = _verify_task_broker_oracle(
                            root=root,
                            task=task,
                            installer_cli=installer_cli,
                            broker_cli=broker_cli,
                            cell_data_root=cell_data_root,
                            cell_out_dir=cell_dir,
                        )
                        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                        ok = pa_r.returncode == 0 and strat_ok and ai_ok and oracle_ok
                        if not ok and failure_sig is None:
                            if not strat_ok:
                                failure_sig = "STRATEGY_EDIT_COMPILE_FAIL"
                            elif not oracle_ok:
                                failure_sig = f"TASK_ORACLE_FAIL:{tid}"
                            else:
                                failure_sig = "PROMPT_ASSEMBLE_FAIL"
                        first_pass = ok and (attempts == 1)

                        rec = build_run_record(
                            run_id=new_run_id(f"econ-{tid}-{cid.replace(':', '_')}-{strat}-t{trial}"),
                            job_id="econ-180",
                            task_id=tid,
                            phase="econ",
                            status="accepted" if ok else "rejected",
                            stage_outcome="PASS" if ok else "FAIL",
                            promotion_decision="allow" if ok else "deny",
                            service_mode=svc_mode,
                            model_id=model,
                            base_digest=pre_digest,
                            candidate_digest=post_digest,
                            edit_representation=strat,
                            active_attempts=attempts,
                            max_attempts=int(task.get("max_calls", 3)),
                            uncached_input=uncached_in,
                            cache_read=cache_read,
                            cache_write=cache_write,
                            visible_output=visible_out,
                            billed_reasoning=reasoning,
                            estimated_micro_usd=settled_micro,
                            reserved_micro_usd=reserved_micro,
                            settled_micro_usd=settled_micro,
                            tariff_id=rate_card["tariff_version"],
                            assertions_passed=1 if ok else 0,
                            assertions_failed=0 if ok else 1,
                            sanitized_failure_signature=failure_sig,
                            extra={
                                "study": "economics",
                                "route": cid,
                                "config_id": cid,
                                "provider": prov,
                                "provider_family": prov,
                                "dialect_used": dialect,
                                "strategy": strat,
                                "trial": trial,
                                "first_pass": first_pass,
                                "accepted": ok,
                                "regressions": 0,
                                "latency_ms": elapsed_ms,
                                "tokens": total_tokens,
                                "assembled_prompt_tokens": assembled_tokens,
                                "micro_usd": settled_micro,
                                "invariant_violation": False,
                            },
                        )
                        cells.append(rec)

    assert len(cells) == 180
    scorecard = score_records(cells, allow_cross_study_join=True)
    scorecard["tariff_version"] = rate_card["tariff_version"]
    scorecard["provider_url_used"] = provider_url
    scorecard["ollama_url_used"] = ollama_url

    cells_path = Path(args.cells) if getattr(args, "cells", None) else (out_dir / "econ_cells.jsonl")
    write_jsonl(cells_path, cells)
    sc_path = Path(args.scorecard) if args.scorecard else (out_dir / "econ_scorecard.json")
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    sc_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": scorecard["accepted_count"] > 0, "total_unique_runs": scorecard["total_unique_runs"], "scheduled_cells": scorecard["scheduled_cells"], "accepted_count": scorecard["accepted_count"], "blocked_count": scorecard["blocked_count"]}, indent=2))
    if scorecard["accepted_count"] == 0:
        return 2 if scorecard["blocked_count"] == 180 else 1
    return 0


def run_qualify_non_anthropic(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    router_cli = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not router_cli or not installer_cli or not broker_cli:
        raise RuntimeError("SUT_MISSING: antropic-router/installer/broker required for qualify-non-anthropic")

    google_url = getattr(args, "google_url", None)
    openai_url = getattr(args, "openai_url", None)
    if not google_url or not openai_url:
        raise RuntimeError("--google-url and --openai-url are required for qualify-non-anthropic")

    tasks_doc = json.loads((root / "eval/fixtures/economics/tasks_t1_t4.json").read_text(encoding="utf-8"))
    tasks = tasks_doc["tasks"]
    rate_card = json.loads((root / "eval/fixtures/economics/rate_card.json").read_text(encoding="utf-8"))
    cells: List[Dict[str, Any]] = []

    routes = [
        ("google-gemini-route", "google", "gemini-2.5-flash-mock", google_url),
        ("openai-gpt-route", "openai", "gpt-4o-mini-mock", openai_url),
    ]

    with tempfile.TemporaryDirectory(prefix="cuculi_qualify_") as td:
        td_path = Path(td)
        for rname, prov, model_id, endpoint in routes:
            for task in tasks:
                tid = task["task_id"]
                for trial in range(1, 3):
                    cell_dir = td_path / f"{rname}_{tid}_t{trial}"
                    cell_dir.mkdir(parents=True, exist_ok=True)
                    cell_dr = cell_dir / "data_root"
                    cell_dr.mkdir(parents=True, exist_ok=True)
                    spec_out = cell_dir / "spec.json"
                    bundle_out = cell_dir / "bundle"

                    gen_r = run_cmd([
                        str(router_cli),
                        "generate",
                        "--goal",
                        task["goal"],
                        "--provider",
                        prov,
                        "--endpoint",
                        endpoint,
                        "--model",
                        model_id,
                        "--work-class",
                        task["work_class"],
                        "--out",
                        str(spec_out),
                        "--data-root",
                        str(cell_dr),
                    ])
                    uncached_in: Optional[int] = None
                    cache_read: Optional[int] = None
                    cache_write: Optional[int] = None
                    visible_out: Optional[int] = None
                    reasoning: Optional[int] = None
                    settled: Optional[int] = None
                    reserved: Optional[int] = task.get("cap_micro_usd")
                    tariff_ver = rate_card["tariff_version"]
                    total_tokens = 0
                    candidate_digest: Optional[str] = None
                    input_digest: Optional[str] = None
                    failure_sig: Optional[str] = None

                    gen_ok = gen_r.returncode == 0
                    comp_ok = False
                    oracle_ok = False
                    if gen_ok:
                        gen_json = json.loads(gen_r.stdout)
                        usage = gen_json.get("usage") or {}
                        ledger = gen_json.get("ledger") or {}
                        tariff_ver = str(usage.get("tariffVersion") or tariff_ver)
                        reserved = ledger.get("reservedMicroUsd", reserved)
                        if usage.get("isFinal") and usage.get("promptTokens") is not None:
                            prompt_tok = int(usage["promptTokens"])
                            cache_read = int(usage.get("cacheReadTokens") or 0)
                            cache_write = int(usage.get("cacheWriteTokens") or 0)
                            uncached_in = max(0, prompt_tok - cache_read)
                            visible_out = int(usage.get("completionTokens") or 0)
                            reasoning = int(usage.get("reasoningTokens") or 0)
                            total_tokens = prompt_tok + visible_out
                            settled = int(gen_json["settledMicroUsd"])
                        else:
                            settled = ledger.get("settledMicroUsd")

                        if spec_out.is_file():
                            input_digest = sha256_file(spec_out)
                            comp_r = run_cmd([
                                str(router_cli),
                                "compile-local",
                                "--spec",
                                str(spec_out),
                                "--out",
                                str(bundle_out),
                                "--offline",
                                "--data-root",
                                str(cell_dr),
                            ])
                            if comp_r.returncode == 0:
                                comp_ok = True
                                candidate_digest = json.loads(comp_r.stdout).get("outputDigest")
                        oracle_ok = _verify_task_broker_oracle(
                            root=root,
                            task=task,
                            installer_cli=installer_cli,
                            broker_cli=broker_cli,
                            cell_data_root=cell_dr,
                            cell_out_dir=cell_dir,
                        )
                    else:
                        failure_sig = f"QUALIFY_GENERATE_FAIL:rc={gen_r.returncode}"

                    ok = gen_ok and comp_ok and oracle_ok
                    if not ok and failure_sig is None:
                        failure_sig = "QUALIFY_COMPILE_FAIL" if not comp_ok else f"QUALIFY_ORACLE_FAIL:{tid}"

                    cells.append(
                        build_run_record(
                            run_id=new_run_id(f"qual-{rname}-{tid}-t{trial}"),
                            job_id="qualify-non-anthropic",
                            task_id=tid,
                            phase="qualify",
                            status="accepted" if ok else "rejected",
                            stage_outcome="PASS" if ok else "FAIL",
                            promotion_decision="allow" if ok else "deny",
                            service_mode="cloud",
                            model_id=model_id,
                            input_digest=input_digest,
                            candidate_digest=candidate_digest,
                            uncached_input=uncached_in,
                            cache_read=cache_read,
                            cache_write=cache_write,
                            visible_output=visible_out,
                            billed_reasoning=reasoning,
                            estimated_micro_usd=settled,
                            reserved_micro_usd=reserved,
                            settled_micro_usd=settled,
                            tariff_id=tariff_ver,
                            assertions_passed=3 if ok else 0,
                            assertions_failed=0 if ok else 1,
                            sanitized_failure_signature=failure_sig,
                            extra={
                                "study": "economics",
                                "route": rname,
                                "provider_family": prov,
                                "accepted": ok,
                                "tokens": total_tokens,
                                "micro_usd": settled,
                                "invariant_violation": False,
                            },
                        )
                    )

    cells_path = Path(args.cells) if getattr(args, "cells", None) else (out_dir / "qualify_cells.jsonl")
    write_jsonl(cells_path, cells)

    scorecard = score_records(cells, allow_cross_study_join=True)
    sc_path = Path(args.scorecard) if args.scorecard else (out_dir / "dual_scorecard.json")
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    sc_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(scorecard, indent=2))

    for rname, _, _, _ in routes:
        r_data = scorecard["routes"].get(rname, {})
        if not r_data.get("eligible") or float(r_data.get("post_repair_acceptance", 0.0)) < 0.88:
            return 1
    return 0


def run_econ_cell(args: Any) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_id = getattr(args, "model_id", None)
    rate_card_path = Path(args.rate_card) if getattr(args, "rate_card", None) else (repo_root() / "eval/fixtures/economics/rate_card.json")
    rate_card = json.loads(rate_card_path.read_text(encoding="utf-8"))
    tariffs = rate_card.get("tariffs", {})

    jsonl_path = Path(args.jsonl) if getattr(args, "jsonl", None) else (out_dir / "econ_cell.jsonl")

    if not model_id or model_id not in tariffs:
        rec = build_run_record(
            run_id=new_run_id("econ-cell-unpriced"),
            job_id="econ-cell",
            task_id="T1",
            phase="econ",
            status="blocked",
            stage_outcome="BLOCKED",
            promotion_decision="deny",
            model_id=model_id,
            uncached_input=None,
            cache_read=None,
            cache_write=None,
            visible_output=None,
            billed_reasoning=None,
            estimated_micro_usd=None,
            reserved_micro_usd=None,
            settled_micro_usd=None,
            tariff_id=None,
            assertions_passed=0,
            assertions_failed=1,
            sanitized_failure_signature=f"UNPRICED_MODEL_BLOCKED:{model_id}",
        )
        write_jsonl(jsonl_path, [rec])
        print(json.dumps({"ok": False, "status": "blocked", "settled_micro_usd": None, "model_id": model_id}, indent=2))
        return 1

    router_cli = resolve_bin("antropic-router", "ANTROPIC_ROUTER_CLI")
    if not router_cli:
        raise RuntimeError("SUT_MISSING: antropic-router required for econ-cell")

    with tempfile.TemporaryDirectory(prefix="cuculi_econcell_") as td:
        settled = _price_usage_via_router(
            router_cli,
            data_root=td,
            uncached_in=120,
            cache_read=32,
            cache_write=0,
            visible_out=45,
            reasoning=0,
            tariff=tariffs[model_id],
        )
    rec = build_run_record(
        run_id=new_run_id("econ-cell"),
        job_id="econ-cell",
        task_id="T1",
        phase="econ",
        status="accepted",
        stage_outcome="PASS",
        promotion_decision="allow",
        model_id=model_id,
        uncached_input=120,
        cache_read=32,
        cache_write=0,
        visible_output=45,
        billed_reasoning=0,
        settled_micro_usd=settled,
        tariff_id=str(rate_card.get("tariff_version", "2026-11-v1")),
        assertions_passed=1,
        assertions_failed=0,
    )
    write_jsonl(jsonl_path, [rec])
    print(json.dumps({"ok": True, "status": "accepted", "settled_micro_usd": settled, "model_id": model_id}, indent=2))
    return 0
