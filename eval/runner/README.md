# Evaluation Runner (`eval/runner/`)

Independent staged verification, QA pilot (135-run), Economics pilot (180-cell), and multimodal referee harness for `Antropic_Apps` (`cuculi`).

## Entrypoints
- `run_pipeline.py` — Unified CLI for stages `S0–S5 + H + TC01`, `--emit-sample-artifacts`, pilots (`qa-135`, `qa-repair-30`, `qa-faults-60`, `econ-180`, `qualify-non-anthropic`, `referee-30`, `econ-cell`), `--score-only`, and `--evaluate-referee`.
- `pilot_scorer.py` — Standalone strict single-denominator scorer (`--input <jsonl> --out-json <path>`). Rejects duplicate same-study/untagged `run_id`s and `inconclusive` runs from promotion. (Only file under `eval/runner/` matching `*score*` or `*pilot*`.)

## Stages
- `S0`: Policy, lockfile, Tauri capability matrix, macOS entitlements, Cargo default features, and Sec 14 forbidden-dependency verification. Persists Common Run Record JSONL & Checkpoint YAML before `S1`.
- `S1`: Contracts, RFC 8785 JCS/Ed25519 golden vectors, `verify:public` Rust+TS inventory check, and Appendix A minor-unit arithmetic check. Emits JSONL + JUnit XML.
- `S2`: Playwright WebKit (`1024x768`, DOM geometry/hit-tests, keyboard focus, `@axe-core/playwright`, `before/during/after.png`). Emits `inconclusive` (`promotion_decision: "deny"`, exit `2`) if WebKit executable is absent.
- `S3`: Native `antropic-desktop` + `antropic-broker` guest capability isolation, spoof-authority rejection, SQLite WAL/`synchronous=FULL`/`foreign_keys=ON` pragmas, and Appendix A query check.
- `S4`: `Studio.app` sealed audit + `antropic-installer` install -> update -> note -> rollback -> backup isolation -> grant-revoke -> canary-clean `.deskpkg` export.
- `S5`: Developer ID `codesign`, `ANTROPIC_NOTARY_PROFILE`, `xcrun stapler validate`, `spctl --assess`, and `release/` verification (`BLOCKED_ENV` / exit `2` when Apple credentials are absent).
- `H`: Sealed unseen holdout (`TC12`) executed in an isolated holdout `data_root` with zero holdout strings logged to `ANTROPIC_DATA_ROOT/runs/`, `builder_inputs/`, or `shared_logs/`.
- `TC01`: Release Mach-O audit (`arm64`, zero WDIO/e2e driver symbols, no `get-task-allow`).

## Retention & Schemas
- **Common Run Record JSONL**: 6 groups (`Identity`, `Environment`, `Work`, `Economics`, `Correctness`, `Disposition`), 59 fields. Unknowns are JSON `null` (never `0` or `"null"`). `rejected`/`blocked`/`inconclusive` always force `promotion_decision: "deny"`.
- **Durable Checkpoint YAML**: 17 fields (`run_id` through `artifacts`).
- **Retention**: `common_record.prune_expired_runs` removes run artifact directories older than `14` days by default.
