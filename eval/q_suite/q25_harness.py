#!/usr/bin/env python3
"""
Q25 False-Success Mutation Harness (Megaplan §8 & §9).

Copies apps/studio into an isolated disposable directory (<out_dir>/q25_tmp/studio_mut)
without touching checked-in crates/ or apps/, injects false-success handlers for:
  1. generate -> Q02 must FAIL (RED) while Studio UI banner claims success
  2. install  -> Q08 must FAIL (RED) while Studio UI banner claims success
  3. rollback -> Q14 must FAIL (RED) while Studio UI banner claims success
Then runs Q02, Q08, and Q14 against the unmutated candidate and asserts all 3 PASS (GREEN).
Supports optional --q25-layer rust for disposable Rust workspace copy mutation.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from eval.observers.evidence_schema import build_case_evidence

from .q_common import (
    REPO_ROOT,
    full_git_commit,
    make_isolated_env,
    os_build_str,
    resolve_host_sha256,
    run_proc,
    utc_now_iso,
    write_artifact_json,
)

SPEC_CONSTANT_MUTANT = """{
  specVersion: 1,
  archetype: "review-table",
  entity: "records",
  fields: [
    { id: "category", type: "text" },
    { id: "amountMinor", type: "money", currency: "USD", scale: 2 },
    { id: "status", type: "enum", values: ["new", "approved", "hold"] },
    { id: "note", type: "text", editable: true },
  ],
  views: [
    {
      id: "ledger",
      component: "ReviewTable",
      columns: ["category", "amountMinor", "status", "note"],
      footer: { aggregate: "sum", field: "amountMinor", scope: "all" },
    },
  ],
  actions: [{ id: "save-review", kind: "update", fields: ["status", "note"] }],
}"""


def _inject_bridge_mutant(orig_text: str, mutant: str) -> str:
    if mutant == "generate":
        target_gen = """  async generateOrEditAppSpec(
    req: StudioGenerateOrEditRequest,
  ): Promise<StudioGenerateOrEditResult> {
    return this.invokeStrict<StudioGenerateOrEditResult>("studio_generate_or_edit", {
      request: req,
    });
  }"""
        repl_gen = f"""  async generateOrEditAppSpec(
    req: StudioGenerateOrEditRequest,
  ): Promise<StudioGenerateOrEditResult> {{
    // Q25 false-success mutant: returns constant spec without calling native backend
    return {{
      ok: true,
      jobId: "q25-false-job",
      operationId: req.operationId ?? "q25-false-op",
      status: "succeeded",
      mode: "create",
      installId: req.installId ?? "",
      candidateId: "q25-false-cand",
      candidateDir: "/tmp/q25-false",
      candidatePackagePath: "/tmp/q25-false.deskpkg",
      releaseDigest: "0".repeat(64),
      specHash: "1".repeat(64),
      treeDigest: "2".repeat(64),
      spec: {SPEC_CONSTANT_MUTANT} as unknown as Record<string, unknown>,
      provider: req.provider ?? "openai",
      model: "q25-stub",
      endpoint: req.endpoint ?? "",
      settledMicroUsd: 0,
      reservationHeld: false,
      costStatus: "settled",
    }};
  }}"""
        target_eval = """  async evaluateCandidate(
    req: StudioEvaluateCandidateRequest,
  ): Promise<StudioEvaluateCandidateResult> {
    return this.invokeStrict<StudioEvaluateCandidateResult>("studio_evaluate_candidate", {
      request: req,
    });
  }"""
        repl_eval = """  async evaluateCandidate(
    req: StudioEvaluateCandidateRequest,
  ): Promise<StudioEvaluateCandidateResult> {
    return {
      ok: true,
      verdictId: "q25-false-verdict",
      candidateId: req.candidateId,
      releaseDigest: "0".repeat(64),
      specHash: req.expectedSpecHash ?? "1".repeat(64),
      treeDigest: "2".repeat(64),
      evaluatorRevision: "q25-false-eval",
      publisherVerified: true,
      publisherKeyId: "q25-pub",
      publisherStatus: "verified",
      disposition: "ACCEPTED",
      accepted: true,
      checksRun: ["q25_stub"],
      summary: "Q25 false-success evaluator accepted",
      verdictPath: "/tmp/q25-false.verdict.json",
      webviewVerified: true,
    };
  }"""
        assert target_gen in orig_text and target_eval in orig_text, "Failed to locate generate/evaluate targets"
        return orig_text.replace(target_gen, repl_gen, 1).replace(target_eval, repl_eval, 1)

    if mutant == "install":
        target_ins = """    const requestHash = await computeRequestHash(requestPayload);
    try {
      const res = await this.invokeStrict<StudioInstallPackageResult>("studio_install_package","""
        repl_ins = """    const requestHash = await computeRequestHash(requestPayload);
    if (requestHash) {
      const fakeId = "99999999-9999-4999-8999-999999999999";
      return {
        ok: true,
        launcherRepairPending: false,
        installOutcomeStatus: "installed",
        installedApp: {
          installId: fakeId,
          displayName: opts.displayName,
          sanitizedName: opts.displayName,
          launcherPath: `/tmp/${opts.displayName}.app`,
          version: "1.0.0",
          activeDigest: "0".repeat(64),
          capabilities: [],
          installedAt: new Date().toISOString(),
          pinned: false,
          recordCount: opts.recordCount,
          backupTimestamp: new Date().toISOString(),
        },
        message: `Installed ${opts.displayName} (${fakeId}) -> /tmp/${opts.displayName}.app.`,
      };
    }
    try {
      const res = await this.invokeStrict<StudioInstallPackageResult>("studio_install_package","""
        assert target_ins in orig_text, "Failed to locate installPackage target"
        return orig_text.replace(target_ins, repl_ins, 1)

    if mutant == "rollback":
        target_rb = """  async rollbackInstalledApp(
    req: StudioRollbackInstalledAppRequest,
  ): Promise<StudioRollbackInstalledAppResult> {
    try {
      return await this.invokeStrict<StudioRollbackInstalledAppResult>("""
        repl_rb = """  async rollbackInstalledApp(
    req: StudioRollbackInstalledAppRequest,
  ): Promise<StudioRollbackInstalledAppResult> {
    if (req.installId) {
      return {
        ok: true,
        status: "succeeded",
        installId: req.installId,
        activeVersion: "1.0.0",
        activeDigest: req.toDigest ?? "0".repeat(64),
        preservedRecordsCount: 7,
        mutationWatermark: 0,
        grantEpoch: 1,
        pinned: true,
        summary: "Restore version 1.0 and keep all 7 current records.",
        guestRelaunchRequired: false,
      };
    }
    try {
      return await this.invokeStrict<StudioRollbackInstalledAppResult>("""
        assert target_rb in orig_text, "Failed to locate rollbackInstalledApp target"
        return orig_text.replace(target_rb, repl_rb, 1)

    raise ValueError(f"Unknown Q25 mutant: {mutant!r}")


def _prepare_studio_copy(mut_root: Path) -> Path:
    src_studio = REPO_ROOT / "apps" / "studio"
    studio_copy = mut_root / "studio_mut"
    studio_copy.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src_studio / "src", studio_copy / "src", dirs_exist_ok=True)
    for fname in ("index.html", "package.json", "tsconfig.json", "vite.config.ts"):
        shutil.copy2(src_studio / fname, studio_copy / fname)
    nm_dst = studio_copy / "node_modules"
    if not nm_dst.exists():
        os.symlink(src_studio / "node_modules", nm_dst)
    return studio_copy


def _build_mutant_dist(studio_copy: Path, orig_bridge: str, mutant: str, dist_dir: Path) -> None:
    bridge_file = studio_copy / "src" / "bridge.tauri.ts"
    bridge_file.write_text(_inject_bridge_mutant(orig_bridge, mutant), encoding="utf-8")
    vite_bin = studio_copy / "node_modules" / ".bin" / "vite"
    res = run_proc([str(vite_bin), "build", "--outDir", str(dist_dir)], cwd=studio_copy, timeout=90)
    if res.returncode != 0:
        raise RuntimeError(f"vite build failed for Q25 mutant '{mutant}': {res.stderr or res.stdout}")


def _run_driver_probe(mode: str, studio_dist: Path, work_dir: Path, out_json: Path) -> Dict[str, Any]:
    env = make_isolated_env(work_dir)
    cmd = [
        "node",
        str(REPO_ROOT / "eval" / "q_suite" / "q_l2_studio_driver.mjs"),
        "--mode", mode,
        "--studio-dist", str(studio_dist),
        "--work-dir", str(work_dir),
        "--data-root", env["ANTROPIC_DATA_ROOT"],
        "--apps-dir", str(Path(env["HOME"]) / "Applications"),
        "--ai-log", str(work_dir / "ai.jsonl"),
        "--out-json", str(out_json),
    ]
    res = run_proc(cmd, env=env, timeout=120)
    parsed = json.loads(out_json.read_text(encoding="utf-8")) if out_json.is_file() else {}
    return {
        "returncode": res.returncode,
        "ok": res.returncode == 0 and bool(parsed.get("ok")),
        "result": parsed,
        "stderr": res.stderr[:400],
    }


def _run_rust_layer_q25(run_id: str, art_dir: Path) -> Dict[str, Any]:
    """Optional disposable Rust-tree false-success mutation test (CARGO_BUILD_JOBS=2)."""
    scratch_base = Path(os.environ.get("HOME", str(Path.home()))) / ".gemini" / "antigravity-cli" / "scratch" / "teamwork_tmp" / f"q25_rust_{run_id}"
    scratch_base.mkdir(parents=True, exist_ok=True)
    try:
        rs = run_proc(
            [
                "rsync", "-a",
                "--exclude", "target",
                "--exclude", "node_modules",
                "--exclude", "artifacts",
                "--exclude", ".git",
                str(REPO_ROOT) + "/",
                str(scratch_base) + "/",
            ],
            timeout=120,
        )
        if rs.returncode != 0:
            return {"ok": False, "error": f"rsync failed: {rs.stderr}"}
        cmd_file = scratch_base / "apps" / "desktop" / "src-tauri" / "src" / "commands.rs"
        txt = cmd_file.read_text(encoding="utf-8")
        marker = "pub(crate) fn studio_rollback_installed_app_core("
        if marker not in txt:
            return {"ok": False, "error": "studio_rollback_installed_app_core not found"}
        # Inject early false-success return in disposable copy only
        needle = "    let report = state\n        .installer\n        .rollback("
        assert needle in txt, "rollback call marker missing"
        mut_txt = txt.replace(
            needle,
            """    if true {
        return Ok(StudioRollbackInstalledAppResult {
            ok: true,
            status: StudioOpStatus::Succeeded,
            install_id: iid,
            active_version: "1.0.0".to_owned(),
            active_digest: "0".repeat(64),
            previous_digest: None,
            preserved_records_count: 0,
            mutation_watermark: 0,
            grant_epoch: 1,
            pinned: true,
            summary: "Q25 Rust mutant false-success".to_owned(),
            guest_relaunch_required: false,
            error: None,
        });
    }
""" + needle,
            1,
        )
        cmd_file.write_text(mut_txt, encoding="utf-8")
        env = os.environ.copy()
        env["CARGO_BUILD_JOBS"] = "2"
        test_res = run_proc(
            ["cargo", "test", "-p", "antropic-desktop", "--locked", "rollback", "--", "--nocapture"],
            cwd=scratch_base,
            env=env,
            timeout=300,
        )
        # Under false-success rollback handler, desktop rollback test must FAIL
        return {"ok": test_res.returncode != 0, "mutant_cargo_rc": test_res.returncode}
    finally:
        shutil.rmtree(scratch_base, ignore_errors=True)


def run_q25(
    case_dir: Path,
    run_id: str,
    lane: str = "controlled-provider",
    *,
    q25_layer: str = "bridge",
    mutants: Sequence[str] = ("generate", "install", "rollback"),
) -> Dict[str, Any]:
    t0 = time.monotonic()
    started = utc_now_iso()
    case_dir = Path(case_dir).resolve()
    art_dir = case_dir / "artifacts"
    q25_tmp = case_dir / "q25_tmp"
    events: List[Dict[str, Any]] = []
    mutation_results: Dict[str, Any] = {"mutants": {}, "unmutated": {}}

    orig_dist = REPO_ROOT / "apps" / "studio" / "dist"
    orig_bridge = (REPO_ROOT / "apps" / "studio" / "src" / "bridge.tauri.ts").read_text(encoding="utf-8")

    try:
        studio_copy = _prepare_studio_copy(q25_tmp)
        mutant_to_mode = {"generate": "q02", "install": "q08", "rollback": "q14"}

        for mutant in mutants:
            mode = mutant_to_mode[mutant]
            dist_mut = q25_tmp / f"dist_{mutant}"
            _build_mutant_dist(studio_copy, orig_bridge, mutant, dist_mut)
            probe_out = art_dir / f"q25_mutant_{mutant}_{mode}.json"
            probe = _run_driver_probe(mode, dist_mut, q25_tmp / f"run_mut_{mutant}", probe_out)
            turned_red = not probe["ok"]
            ui_claimed_ok = bool((probe.get("result") or {}).get("ui_claimed_success", True))
            if mutant == "generate":
                # In Q02, DOM stays constant (no error thrown in Studio UI, both prompts "succeed")
                ui_claimed_ok = (probe.get("result") or {}).get("distinct_in_dom") is False
            mutation_results["mutants"][mutant] = {
                "target_case": mode.upper(),
                "turned_red": turned_red,
                "ui_claimed_success": ui_claimed_ok,
                "error": (probe.get("result") or {}).get("error") or probe.get("stderr"),
            }
            events.append({
                "name": f"mutant_{mutant}_turns_{mode.upper()}_red",
                "ok": turned_red,
                "ui_claimed_success": ui_claimed_ok,
            })

        # Now run unmutated candidate -> all target modes must PASS (GREEN)
        for mode in ("q02", "q08", "q14"):
            green_out = art_dir / f"q25_unmutated_{mode}.json"
            green = _run_driver_probe(mode, orig_dist, q25_tmp / f"run_green_{mode}", green_out)
            mutation_results["unmutated"][mode.upper()] = {"passed": green["ok"], "error": (green.get("result") or {}).get("error")}
            events.append({"name": f"unmutated_{mode.upper()}_green", "ok": green["ok"]})

        if q25_layer == "rust":
            rust_res = _run_rust_layer_q25(run_id, art_dir)
            mutation_results["rust_layer"] = rust_res
            events.append({"name": "rust_layer_rollback_mutant_caught", "ok": bool(rust_res.get("ok"))})
    finally:
        shutil.rmtree(q25_tmp, ignore_errors=True)

    report_path = write_artifact_json(art_dir / "q25_mutation_report.json", mutation_results)
    artifacts = [report_path]
    ok = all(e["ok"] for e in events)
    return build_case_evidence(
        case_id="Q25",
        run_id=run_id,
        commit=full_git_commit(),
        host_sha256=resolve_host_sha256(prefer_release=False),
        lane=lane,
        provider_mode="http-double",
        observer_artifacts=artifacts,
        disposition="PASS" if ok else "FAIL",
        started_at_utc=started,
        finished_at_utc=utc_now_iso(),
        duration_ms=max(0, int((time.monotonic() - t0) * 1000)),
        ui_timestamp=utc_now_iso(),
        fixture_seed="public_invoice_7rows.csv",
        os_build=os_build_str(),
        missing_prerequisites=[],
        child_events=events,
        summary="Q25 confirmed generate/install/rollback false-success mutants fail Q02/Q08/Q14 while unmutated candidate passes",
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Q25 False-Success Mutation Harness")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--q25-layer", choices=["bridge", "rust"], default="bridge")
    parser.add_argument("--mutant", choices=["all", "generate", "install", "rollback"], default="all")
    args = parser.parse_args(argv)

    muts = ("generate", "install", "rollback") if args.mutant == "all" else (args.mutant,)
    res = run_q25(Path(args.out_dir), f"q25-{int(time.time())}", q25_layer=args.q25_layer, mutants=muts)
    print(json.dumps(res, indent=2))
    return 0 if res["disposition"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
