# Antropic_Apps (`cuculi`) — Opaque-Box E2E Test Harness (`eval/e2e/`)

Zero-external-dependency opaque-box end-to-end verification harness covering all **33 features (`F01–F33`)**, **12 executable specifications (`TC01–TC12`)**, **Appendix A**, **Line 7 Acceptance Demo**, and **Release Gates (`G1–G8`)** across **380 discrete test cases** (`165` Tier 1 + `165` Tier 2 + `38` Tier 3 + `12` Tier 4).

---

## Quick Start

```bash
# List all 380 test cases
eval/e2e/run_e2e.sh --list

# Run full Tier 1-4 E2E suite (defaults to --tier all)
eval/e2e/run_e2e.sh

# Run progressive milestone slices as M1..M6 land
eval/e2e/run_e2e.sh --milestone M1
eval/e2e/run_e2e.sh --milestone M2
eval/e2e/run_e2e.sh --milestone M3

# Filter by tier, suite, feature, or TC spec, and emit reports
eval/e2e/run_e2e.sh --tier 1 --feature F12,F15 --json-report artifacts/e2e/summary.json --junit-report artifacts/e2e/junit.xml
eval/e2e/run_e2e.sh --tc TC02,TC04
```

---

## Runner CLI (`run_e2e.sh`)

- Prepends `PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"`.
- `--tier <1|2|3|4|all>`: Filter by tier (default: `all`).
- `--suite <name>`: Filter by suite (`tier1_contracts_pkg`/`contracts_pkg`, `tier1_storage_broker`/`storage_broker`, `tier2_webui_playwright`/`webui`, `tier3_native_installer`/`native_installer`, `tier4_release_holdout`/`release_holdout`).
- `--feature <F01..F33>`: Comma-separated feature filter.
- `--tc <TC01..TC12>`: Comma-separated executable spec filter.
- `--milestone <M1..M6>`: Cumulative milestone filter (`M1` includes `M1`; `M2` includes `M1..M2`; ... `M6` includes `M1..M6`).
- `--json-report <path>`: Write summary JSON (and sibling `run_record.jsonl`).
- `--junit-report <path>`: Write JUnit XML report.
- `--keep-tmp`: Preserve isolated per-case directories under `artifacts/e2e/<run_id>/<case_id>/` even on `PASS`.
- `--require-external-gates`: Treat `BLOCKED_ENV` verdicts as failures (nonzero exit).
- `--list`: Print matching test inventory from `manifest.json` and exit `0`.

### Pass / Fail Semantics
- **`PASS`** (exit `0`): Real built SUT executed and passed all independent oracle assertions.
- **`FAIL`** (nonzero exit): Assertion failure, crash, canary leak, missing suite script, empty suite result, or **`SUT_MISSING`** (required binary/app/asset not built yet). Never fakes or mocks missing binaries.
- **`INCONCLUSIVE`** (nonzero exit): Missing harness dependency (e.g., Playwright WebKit not installed), timeout, or suite crash without result output.
- **`BLOCKED_ENV`** (exit `0` unless `--require-external-gates`): Reserved exclusively for external credential/hardware gates:
  1. Apple `Developer ID Application` certificate & `notarytool` keychain profile (`W8`/`TC09`).
  2. Live cloud BYOK API credentials or preinstalled `ollama` model weights (`F26`).
  3. Second physical Mac for cross-machine quarantine/sharing (`TC09`).

---

## Wave 2 Suite Runner Contract

Each suite entry under `eval/e2e/suites/<suite>/run_suite.sh` is invoked by `run_e2e.sh` with:
```bash
bash suites/<suite>/run_suite.sh --cases "<id1,id2,...>" --run-id "<run_id>" --run-dir "<run_dir>" [--keep-tmp]
```
Suites source `eval/e2e/lib/common.sh` and `eval/e2e/lib/sut_discovery.sh`, call `init_case_env "<case_id>"`, check SUT entrypoints with `require_sut ...`, and emit results via `emit_pass`, `emit_fail`, `emit_inconclusive`, or `emit_blocked_env` (which writes `<run_dir>/<case_id>/result.json`). If a suite exits without writing valid `result.json` for every requested case, `run_e2e.sh` marks missing cases `FAIL` / `INCONCLUSIVE` and exits non-zero.

---

## SUT Public Interface & Discovery (`lib/sut_discovery.sh`)

`sut_discovery.sh` resolves `CUCULI_ROOT` and checks env overrides first, then canonical `PROJECT.md` workspace paths:

| Env Override | Default Canonical Workspace Path |
|---|---|
| `ANTROPIC_PKG_CLI` | `$CUCULI_ROOT/target/{release,debug}/antropic-pkg` |
| `ANTROPIC_BROKER_CLI` | `$CUCULI_ROOT/target/{release,debug}/antropic-broker` |
| `ANTROPIC_INSTALLER_CLI` | `$CUCULI_ROOT/target/{release,debug}/antropic-installer` |
| `ANTROPIC_ROUTER_CLI` | `$CUCULI_ROOT/target/{release,debug}/antropic-router` |
| `ANTROPIC_DESKTOP_E2E_BIN` | `$CUCULI_ROOT/apps/desktop/src-tauri/target/{aarch64-apple-darwin/,}debug/antropic-desktop` |
| `ANTROPIC_DESKTOP_RELEASE_APP` | `$CUCULI_ROOT/target/aarch64-apple-darwin/release/bundle/macos/Studio.app` |
| `ANTROPIC_LAUNCHER_BIN` | `$CUCULI_ROOT/target/{release,debug}/antropic-launcher` |
| `ANTROPIC_STUDIO_DIST` | `$CUCULI_ROOT/apps/studio/dist` |
| `ANTROPIC_TEMPLATE_CSV_DIR` | `$CUCULI_ROOT/templates/csv-review` |
| `ANTROPIC_TEMPLATE_SRC_DIR` | `$CUCULI_ROOT/templates/source-export` |
| `ANTROPIC_SDK_PKG` | `$CUCULI_ROOT/packages/sdk` |
| `ANTROPIC_APPSPEC_PKG` | `$CUCULI_ROOT/packages/app-spec` |
| `ANTROPIC_EVAL_RUNNER` | `$CUCULI_ROOT/eval/runner` |
| `ANTROPIC_RELEASE_DIR` | `$CUCULI_ROOT/release` |

Runtime isolation guarantees:
- `HOME` and `ANTROPIC_DATA_ROOT` are scoped per case under `artifacts/e2e/<run_id>/<case_id>/`.
- `create_isolated_keychain` / `restore_keychains` isolate macOS Keychain operations without modifying the user's `login.keychain-db`.
- `alloc_port` binds `127.0.0.1:0` ephemerally.
- `trap cleanup EXIT INT TERM` terminates tracked PIDs/process groups and cleans scratch dirs.

---

## Independent Test Doubles & Oracles

- **`lib/http_doubles.mjs`**: Standalone Node 22 ESM CLI/library (`--mode ai-provider|updater-cdn|egress-trap`) simulating Google/OpenAI/Anthropic/Ollama/MLX (`401`, `429 Retry-After`, `500`, `503`, SSE, mid-stream abort, missing `usage`), static updater CDN (`latest.json` + tarballs), and TCP/HTTP egress trap logs.
- **`lib/sqlite_oracle.py`**: Standalone Python 3.9+ `sqlite3` oracle (`verify-pragmas`, `verify-schema`, `verify-totals`, `verify-backup`, `canary-scan`) verifying WAL/integrity/FK checks, exact integer minor-unit sums per currency, Appendix A backup isolation, and recursive `.deskpkg`/SQLite/JSONL canary scanning.

---

## Tier 1–4 Coverage (380 Cases)

- **Tier 1 (`165` cases: `T1-F01-01`..`T1-F33-05`)**: 5 happy-path tests per feature across `F01–F33`.
- **Tier 2 (`165` cases: `T2-F01-01`..`T2-F33-05`)**: 5 boundary/corner-case tests per feature across `F01–F33`.
- **Tier 3 (`38` cases: `T3-01`..`T3-38`)**: Cross-feature pairwise combinations (`F01+F22` .. `F17+F23`).
- **Tier 4 (`12` cases: `T4-01`..`T4-12`)**: Full realistic end-to-end workloads (`Line 7` demo, 40-row triage, Appendix A, 7-state crash + 500-op stress, privacy/canary audit, 2-Mac sharing/rotation, source export offline build, dual provider repair, watchdog/restore, `TC09+TC10`, `S0–S5+H` & 135/180 pilots, release signing/promotion).
