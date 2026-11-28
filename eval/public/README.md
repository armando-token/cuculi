# Public Verification Runner (`eval/public/`)

Executes `TC01–TC12` against the compiled workspace binaries (`antropic-pkg`, `antropic-broker`, `antropic-installer`, `antropic-router`, `antropic-desktop`, `Studio.app`) and `eval/runner/run_pipeline.py` inside isolated temporary `ANTROPIC_DATA_ROOT` directories.

## Usage
```bash
python3 eval/public/run_public.py --all --out-dir artifacts/runs/public_tc_check
python3 eval/public/run_public.py --tc TC01,TC05,TC11 --out-dir artifacts/runs/tc_subset
python3 eval/public/run_public.py --all --out-dir artifacts/runs/strict --require-external-gates
```

## Status Semantics
- `PASS`: All deterministic checks passed against real SUT artifacts.
- `FAIL`: Assertion or SUT failure (`SUT_MISSING` or contract violation); exits non-zero.
- `INCONCLUSIVE`: Optional harness dependency (e.g., Playwright WebKit) unavailable; exits non-zero.
- `BLOCKED_ENV`: External hardware/credential gate (`Developer ID Application`, `ANTROPIC_NOTARY_PROFILE`, `ANTROPIC_SECOND_MAC_SSH`, or `ANTROPIC_CLEAN_MAC_SSH`) is absent. Exits `0` unless `--require-external-gates` is passed (which exits non-zero).
