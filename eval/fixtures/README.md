# Evaluation Fixtures (`eval/fixtures/`)

All files in this directory are **synthetic-only** deterministic fixtures used by the `eval/runner/` pipeline (`S0–S5`) and `eval/public/` (`TC01–TC12`).

## Separation from Private Holdout (`Stage H` / `TC12`)
- Public fixtures here (`golden_3rows.csv`, `invoice_40rows.csv`, `tricky_rfc4180.csv`, `sample_tsv.tsv`, `formula_injection.csv`, `canary_rows.csv`) are strictly synthetic and disjoint from unseen private holdout seeds (`HLD-*` datasets generated independently by `holdout_gen.py` during `Stage H`).
- `Stage H` executes in an isolated holdout `data_root` and never persists holdout CSV rows or IDs into `eval/fixtures/`, `ANTROPIC_DATA_ROOT/runs/`, `builder_inputs/`, or `shared_logs/`.

## Contents
- `csv/` — Golden 3-row (`3575` / `1575` USD minor), 40-row vendor invoice triage (incl. `-15.75` credit note), RFC 4180 BOM/CRLF/multiline CSV, TSV mapping fixture, formula injection + negative money fixture, and canary leak-guard rows.
- `vectors/` — RFC 8785 JCS + SHA-256 + Ed25519 golden vectors (`crates/contract/vectors/`) and valid/invalid `AppSpec` v1 fixtures.
- `fault_variants/` — 5 benign defect classes × 3 variants (`15` distinct variants, `4` cold runs each = `60` correlated fault executions in QA pilot).
- `economics/` — Pre-pilot `rate_card.json` (`2026-11-v1`, disjoint micro-USD per 1M token buckets) and `tasks_t1_t4.json` task specs & oracles.
