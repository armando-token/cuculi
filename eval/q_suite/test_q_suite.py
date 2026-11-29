#!/usr/bin/env python3
"""unittest suite for Q01-Q26 manifest, CLI flags, strict validator, and smoke runs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.observers.evidence_schema import build_case_evidence, validate_case_evidence  # noqa: E402
from eval.q_suite import q25_harness  # noqa: E402
from eval.q_suite.q_cases_l1_l3 import run_holdout_check  # noqa: E402
from eval.q_suite.run_q_suite import load_manifest, validate_manifest  # noqa: E402


class TestQSuiteUnitAndSmoke(unittest.TestCase):
    def test_manifest_completeness_q01_to_q26_and_g1_to_g8(self) -> None:
        manifest = load_manifest()
        errs = validate_manifest(manifest)
        self.assertEqual(errs, [], f"Manifest validation failed: {errs}")
        self.assertEqual(len(manifest["cases"]), 26)

    def test_cli_list_validate_and_unknown_case(self) -> None:
        r_list = subprocess.run(
            [sys.executable, "-B", "eval/q_suite/run_q_suite.py", "--list"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_list.returncode, 0, r_list.stderr)
        self.assertIn("Q01", r_list.stdout)
        self.assertIn("Q26", r_list.stdout)

        r_val = subprocess.run(
            [sys.executable, "-B", "eval/q_suite/run_q_suite.py", "--validate-only"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_val.returncode, 0, r_val.stderr)

        r_bad = subprocess.run(
            [sys.executable, "-B", "eval/q_suite/run_q_suite.py", "--case", "Q99"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 2)

    def test_strict_validator_rejections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q_val_test_") as td:
            art = Path(td) / "obs.json"
            art.write_text('{"ok": true}\n', encoding="utf-8")
            base = build_case_evidence(
                case_id="Q14",
                run_id="r1",
                commit="a" * 40,
                host_sha256="b" * 64,
                lane="sealed-macos",
                provider_mode="none-during-rollback",
                expected_active_digest="c" * 64,
                observed_active_digest="c" * 64,
                pre_rollback_business_watermark=2,
                post_rollback_business_watermark=2,
                note_hash_before="d" * 64,
                note_hash_after="d" * 64,
                row_count_after=7,
                observer_artifacts=[str(art)],
                disposition="PASS",
                started_at_utc="2026-11-28T00:00:00Z",
                finished_at_utc="2026-11-28T00:00:01Z",
                duration_ms=100,
                os_build="macOS-27.0.1",
                child_events=[{"name": "wal", "ok": True}],
            )
            self.assertEqual(validate_case_evidence(base), [])

            # Missing artifact rejected
            self.assertTrue(validate_case_evidence(dict(base, observer_artifacts=[str(Path(td) / "missing.json")])))
            # Disagreeing digest rejected
            self.assertTrue(validate_case_evidence(dict(base, observed_active_digest="f" * 64)))
            # Watermark regression rejected
            self.assertTrue(validate_case_evidence(dict(base, post_rollback_business_watermark=1)))
            # Note hash mismatch rejected
            self.assertTrue(validate_case_evidence(dict(base, note_hash_after="e" * 64)))
            # Child failure rejected
            self.assertTrue(validate_case_evidence(dict(base, child_events=[{"name": "ax", "ok": False}])))
            # Secret leak rejected
            self.assertTrue(validate_case_evidence(dict(base, summary="Bearer sk-test-secret-123456789")))
            # BLOCKED_ENV without prerequisites rejected
            blocked = build_case_evidence(
                case_id="Q21",
                run_id="r1",
                commit="a" * 40,
                host_sha256="b" * 64,
                lane="external-live",
                provider_mode="gemini-live",
                disposition="BLOCKED_ENV",
                missing_prerequisites=[],
            )
            self.assertTrue(validate_case_evidence(blocked))

            # Q14 PASS with expected_active_digest=None rejected
            self.assertTrue(validate_case_evidence(dict(base, expected_active_digest=None)))

            # external-live PASS lacking live_* child_events rejected
            fake_live_pass = build_case_evidence(
                case_id="Q21",
                run_id="r1",
                commit="a" * 40,
                host_sha256="b" * 64,
                lane="external-live",
                provider_mode="gemini+openai-live",
                observer_artifacts=[str(art)],
                disposition="PASS",
                started_at_utc="2026-11-28T00:00:00Z",
                finished_at_utc="2026-11-28T00:00:01Z",
                duration_ms=100,
                os_build="macOS-27.0.1",
                child_events=[
                    {"name": "controlled_double_google", "ok": True},
                    {"name": "controlled_double_openai", "ok": True},
                ],
            )
            self.assertTrue(validate_case_evidence(fake_live_pass))

    def test_q21_dummy_keys_fail_closed_never_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q21_dummy_") as td:
            out_dir = Path(td) / "q21_dummy_out"
            env = os.environ.copy()
            env["OPENAI_API_KEY"] = "sk-dummy-not-real-key-123456"
            env["GEMINI_API_KEY"] = "AIzaDummyNotRealKey123456"
            env.pop("GOOGLE_API_KEY", None)

            r = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "eval/q_suite/run_q_suite.py",
                    "--case",
                    "Q21",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            q21_doc = json.loads((out_dir / "cases" / "Q21.json").read_text(encoding="utf-8"))
            self.assertEqual(q21_doc["disposition"], "FAIL", q21_doc)
            raw_json = (out_dir / "cases" / "Q21.json").read_text(encoding="utf-8")
            self.assertNotIn("sk-dummy-not-real-key-123456", raw_json)
            self.assertNotIn("AIzaDummyNotRealKey123456", raw_json)

    def test_q25_rejects_turned_red_when_ui_claimed_success_false(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q25_ui_false_") as td:
            case_dir = Path(td) / "q25_case"
            with mock.patch.object(q25_harness, "_compile_mutant_pkg", return_value={
                "compiled_dir": str(case_dir / "c"),
                "pkg_path": str(case_dir / "m.deskpkg"),
                "verdict_path": str(case_dir / "m.verdict.json"),
                "release_digest": "0" * 64,
                "tree_digest": "1" * 64,
                "spec_hash": "2" * 64,
            }), mock.patch.object(q25_harness, "_prepare_studio_copy", return_value=case_dir / "studio"), \
               mock.patch.object(q25_harness, "_build_mutant_dist", return_value=None), \
               mock.patch.object(q25_harness, "_run_driver_probe", side_effect=[
                   {"returncode": 1, "ok": False, "result": {"ok": False, "ui_claimed_success": False, "distinct_in_dom": False, "error": "timeout"}, "stderr": ""},
                   {"returncode": 0, "ok": True, "result": {"ok": True}, "stderr": ""},
                   {"returncode": 0, "ok": True, "result": {"ok": True}, "stderr": ""},
                   {"returncode": 0, "ok": True, "result": {"ok": True}, "stderr": ""},
               ]):
                res = q25_harness.run_q25(case_dir, "run-ui-false", mutants=("generate",))
                self.assertEqual(res["disposition"], "FAIL", res)
                ev = next(e for e in res["child_events"] if e["name"] == "mutant_generate_turns_Q02_red")
                self.assertFalse(ev["ok"])
                self.assertFalse(ev["ui_claimed_success"])

    def test_public_csv_7rows_and_holdout_oracle(self) -> None:
        csv_p = REPO_ROOT / "eval" / "fixtures" / "csv" / "public_invoice_7rows.csv"
        self.assertTrue(csv_p.is_file())
        lines = csv_p.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 8)  # header + 7 rows
        with tempfile.TemporaryDirectory(prefix="q_holdout_") as td:
            res = run_holdout_check(Path(td), seed=20261129)
            self.assertTrue(res["ok"], res)

    def test_smoke_cases_q01_q02_q10_q14_q25_q21_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="q_smoke_suite_") as td:
            out_dir = Path(td) / "smoke_out"
            env = os.environ.copy()
            # Ensure live cloud keys are unset for deterministic BLOCKED_ENV check on Q21
            for k in ("OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
                env.pop(k, None)

            r = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "eval/q_suite/run_q_suite.py",
                    "--case",
                    "Q01,Q02,Q10,Q14,Q25,Q21",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=360,
                check=False,
            )
            if r.returncode != 0:
                diag = []
                cases_dir = out_dir / "cases"
                if cases_dir.is_dir():
                    for cp in sorted(cases_dir.glob("*.json")):
                        cd = json.loads(cp.read_text(encoding="utf-8"))
                        if cd.get("disposition") not in ("PASS", "BLOCKED_ENV"):
                            diag.append(f"{cd['case_id']}={cd['disposition']}: {cd.get('summary')} | {[e for e in cd.get('child_events', []) if not e.get('ok')]}")
                self.fail(f"Smoke suite failed:\n{r.stdout}\n{r.stderr}\n" + "\n".join(diag))

            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            by_id = {c["case_id"]: c for c in summary["cases"]}
            for pass_id in ("Q01", "Q02", "Q10", "Q14", "Q25"):
                self.assertEqual(by_id[pass_id]["disposition"], "PASS", f"{pass_id}: {by_id[pass_id]}")
            self.assertEqual(by_id["Q21"]["disposition"], "BLOCKED_ENV")

            q25_report = json.loads((out_dir / "work" / "Q25" / "artifacts" / "q25_mutation_report.json").read_text(encoding="utf-8"))
            self.assertTrue(q25_report["mutants"]["generate"]["turned_red"], q25_report)
            self.assertTrue(q25_report["mutants"]["generate"]["ui_claimed_success"], q25_report)
            self.assertIn("Q02_CONSTANT_SPEC_IN_DOM", q25_report["mutants"]["generate"]["error"])

            # Verify --validate-only passes on emitted artifacts
            rv = subprocess.run(
                [sys.executable, "-B", "eval/q_suite/run_q_suite.py", "--validate-only", "--out-dir", str(out_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)

            # Verify --require-external-gates turns Q21 BLOCKED_ENV into nonzero exit
            r_req = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "eval/q_suite/run_q_suite.py",
                    "--case",
                    "Q21",
                    "--require-external-gates",
                    "--out-dir",
                    str(Path(td) / "q21_req"),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_req.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
