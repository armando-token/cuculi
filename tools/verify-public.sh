#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

cd "$REPO_ROOT"

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACTS_DIR="$REPO_ROOT/artifacts/runs"
mkdir -p "$ARTIFACTS_DIR"
REPORT_FILE="$ARTIFACTS_DIR/verify-public-$RUN_TS.json"
LATEST_FILE="$ARTIFACTS_DIR/verify-public-latest.json"

RUSTC_VER="$(rustc -V)"
CARGO_VER="$(cargo -V)"
NODE_VER="$(node --version)"
PNPM_VER="$(pnpm --version)"
GIT_HEAD="$(git rev-parse --short HEAD 2>/dev/null || echo 'uncommitted')"

echo "==> [verify-public] Environment"
echo "    repo:  $REPO_ROOT ($GIT_HEAD)"
echo "    rustc: $RUSTC_VER"
echo "    cargo: $CARGO_VER"
echo "    node:  $NODE_VER"
echo "    pnpm:  $PNPM_VER"

echo "==> [verify-public] 1/5 cargo fmt --all -- --check"
if [ ! -f "$REPO_ROOT/apps/studio/dist/index.html" ]; then
  pnpm --filter @antropic/studio build >/dev/null
fi
HAD_E2E_DESKTOP_BIN=0
if [ -x "$REPO_ROOT/target/debug/antropic-desktop" ] && grep -a -q 'e2e_test_driver' "$REPO_ROOT/target/debug/antropic-desktop" 2>/dev/null; then
  HAD_E2E_DESKTOP_BIN=1
fi
cargo fmt --all -- --check

echo "==> [verify-public] 2/5 cargo clippy --workspace --locked --all-targets -- -D warnings"
cargo clippy --workspace --locked --all-targets -- -D warnings

echo "==> [verify-public] 3/5 cargo test --workspace --locked"
CARGO_TEST_LOG="$(mktemp "$ARTIFACTS_DIR/cargo-test.XXXXXX")"
trap 'rm -f "$CARGO_TEST_LOG" "${PNPM_TEST_LOG:-}"' EXIT
cargo test --workspace --locked 2>&1 | tee "$CARGO_TEST_LOG"
if [ "$HAD_E2E_DESKTOP_BIN" = "1" ]; then
  cargo build -p antropic-desktop --features e2e --bin antropic-desktop --locked >/dev/null
fi

RUST_PASSED="$(
  node -e '
    const fs = require("fs");
    const txt = fs.readFileSync(process.argv[1], "utf8");
    const matches = [...txt.matchAll(/test result: ok\. (\d+) passed; (\d+) failed;/g)];
    if (matches.length === 0) process.exit(2);
    let passed = 0;
    for (const m of matches) {
      passed += Number(m[1]);
      if (Number(m[2]) !== 0) process.exit(3);
    }
    console.log(passed);
  ' "$CARGO_TEST_LOG"
)"
if [ "${RUST_PASSED:-0}" -le 0 ]; then
  echo "ERROR: cargo test executed 0 passing tests" >&2
  exit 1
fi

echo "==> [verify-public] 4/5 pnpm -r --if-present typecheck"
pnpm -r --if-present typecheck

echo "==> [verify-public] 5/5 pnpm -r --if-present test"
PNPM_TEST_LOG="$(mktemp "$ARTIFACTS_DIR/pnpm-test.XXXXXX")"
pnpm -r --if-present test 2>&1 | tee "$PNPM_TEST_LOG"

TS_PASSED="$(
  node -e '
    const fs = require("fs");
    const txt = fs.readFileSync(process.argv[1], "utf8").replace(/\x1b\[[0-9;]*m/g, "");
    const matches = [...txt.matchAll(/Tests\s+(\d+)\s+passed/g)];
    if (matches.length === 0) process.exit(2);
    let passed = 0;
    for (const m of matches) {
      passed += Number(m[1]);
    }
    console.log(passed);
  ' "$PNPM_TEST_LOG"
)"
if [ "${TS_PASSED:-0}" -le 0 ]; then
  echo "ERROR: pnpm test executed 0 passing tests" >&2
  exit 1
fi

node -e '
  const fs = require("fs");
  const report = {
    gate: "verify:public",
    status: "PASS",
    timestampUtc: process.argv[1],
    gitHead: process.argv[2],
    toolchain: {
      rustc: process.argv[3],
      cargo: process.argv[4],
      node: process.argv[5],
      pnpm: process.argv[6],
    },
    counts: {
      rustTestsPassed: Number(process.argv[7]),
      tsTestsPassed: Number(process.argv[8]),
    },
  };
  const body = JSON.stringify(report, null, 2) + "\n";
  fs.writeFileSync(process.argv[9], body);
  fs.writeFileSync(process.argv[10], body);
' "$RUN_TS" "$GIT_HEAD" "$RUSTC_VER" "$CARGO_VER" "$NODE_VER" "$PNPM_VER" "$RUST_PASSED" "$TS_PASSED" "$REPORT_FILE" "$LATEST_FILE"

echo "==> [verify-public] PASS (Rust tests: $RUST_PASSED, TS tests: $TS_PASSED)"
echo "    Report: $REPORT_FILE"
