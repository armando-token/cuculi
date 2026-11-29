#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

cd "$REPO_ROOT"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "BLOCKED: verify-native requires macOS arm64 (got $(uname -s)/$(uname -m))" >&2
  exit 2
fi

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACTS_DIR="$REPO_ROOT/artifacts/runs"
mkdir -p "$ARTIFACTS_DIR"
REPORT_FILE="$ARTIFACTS_DIR/verify-native-$RUN_TS.json"
LATEST_FILE="$ARTIFACTS_DIR/verify-native-latest.json"

echo "==> [verify-native] 1/5 Running Rust runtime unit & W3 offline vertical slice tests"
pnpm --filter @antropic/renderer build >/dev/null
pnpm --filter @antropic/studio build >/dev/null
cargo test -p antropic-desktop --locked

echo "==> [verify-native] 2/5 Building e2e host, launcher, and broker"
cargo build -p antropic-broker --bin antropic-broker
cargo build -p antropic-desktop --features e2e --bin antropic-desktop
cargo build -p antropic-desktop --bin antropic-launcher

echo "==> [verify-native] 3/5 Building sealed release Studio.app"
pnpm --filter @antropic/desktop exec tauri build --target aarch64-apple-darwin

RELEASE_APP="$REPO_ROOT/target/aarch64-apple-darwin/release/bundle/macos/Studio.app"
RELEASE_BIN="$RELEASE_APP/Contents/MacOS/antropic-desktop"

echo "==> [verify-native] 4/5 Running TC01 sealed binary & codesign audit"
if ! file "$RELEASE_BIN" | grep -q "arm64"; then
  echo "TC01_FAIL: Studio.app binary is not arm64" >&2
  exit 1
fi
if (otool -L "$RELEASE_BIN"; nm -gU "$RELEASE_BIN"; strings "$RELEASE_BIN") | grep -iE 'tauri[-_]plugin[-_]webdriver|wdio|WebDriverServer|withGlobalTauri|e2e_test_driver|webdriver_server|tauri_driver_e2e_port'; then
  echo "TC01_FAIL: forbidden test/WDIO/withGlobalTauri tokens found in Studio.app" >&2
  exit 1
fi
codesign --verify --strict --deep --verbose=2 "$RELEASE_APP"
ENT_OUT="$(codesign -d --entitlements :- "$RELEASE_APP" 2>&1)"
if ! echo "$ENT_OUT" | grep -q "com.apple.security"; then
  echo "TC01_FAIL: missing com.apple.security entitlements" >&2
  exit 1
fi
if echo "$ENT_OUT" | grep -q "get-task-allow"; then
  echo "TC01_FAIL: get-task-allow must not be present in release entitlements" >&2
  exit 1
fi

echo "==> [verify-native] 5/5 Running W1/W3 live native launcher + Studio-closed offline verification"
TMP_W3="$(mktemp -d "$ARTIFACTS_DIR/.w3-tmp-XXXXXX")"
trap 'rm -rf "$TMP_W3"' EXIT
export ANTROPIC_DATA_ROOT="$TMP_W3/data_root"
IID="4a8410cc-4132-47c7-8bbb-91a96b62863c"
CSV_IN="$TMP_W3/golden_3rows.csv"
cat > "$CSV_IN" <<'CSV'
id,category,amount,currency,status,note
A1,Parts,10.50,USD,new,First part
A2,Labor,20.00,USD,new,Initial labor
A3,Parts,5.25,USD,new,Second part
CSV

"$REPO_ROOT/target/debug/antropic-broker" --data-root "$ANTROPIC_DATA_ROOT" init-app --install-id "$IID" >/dev/null
"$REPO_ROOT/target/debug/antropic-broker" --data-root "$ANTROPIC_DATA_ROOT" files-import --install-id "$IID" --file "$CSV_IN" >/dev/null
"$REPO_ROOT/target/debug/antropic-launcher" --host-bin "$REPO_ROOT/target/debug/antropic-desktop" "$IID" --verify-identity "$TMP_W3/launch_id.json"
LIST_OUT="$("$REPO_ROOT/target/debug/antropic-desktop" --mode guest --install-id "$IID" --data-root "$ANTROPIC_DATA_ROOT" --e2e-test records-list)"
python3 - "$LIST_OUT" "$TMP_W3/launch_id.json" "$REPORT_FILE" "$LATEST_FILE" "$RUN_TS" <<'PY'
import json, sys

list_obj = json.loads(sys.argv[1])
launch_obj = json.load(open(sys.argv[2]))
assert len(list_obj["rows"]) == 3, f"expected 3 rows, got {len(list_obj['rows'])}"
assert list_obj["filteredTotalMinor"] == "3575", f"expected 3575, got {list_obj['filteredTotalMinor']}"
assert launch_obj["installId"] == "4a8410cc-4132-47c7-8bbb-91a96b62863c"

report = {
    "gate": "verify:native",
    "status": "PASS",
    "timestampUtc": sys.argv[5],
    "tc01Sealed": True,
    "w3VerticalSliceRows": len(list_obj["rows"]),
    "w3VerticalSliceTotalMinor": list_obj["filteredTotalMinor"],
    "launcherVerifiedInstallId": launch_obj["installId"],
}
body = json.dumps(report, indent=2) + "\n"
open(sys.argv[3], "w").write(body)
open(sys.argv[4], "w").write(body)
print(body)
PY