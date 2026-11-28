#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

if [[ "${1:-}" == "--" ]]; then
  shift
fi

APP_PATH="$REPO_ROOT/target/aarch64-apple-darwin/release/bundle/macos/Studio.app"
OUT_DIR=""
VERSION=""
BASE_URL="https://updates.antropic.invalid"
CHANNEL="private-alpha"
TAG=""
NOTES=""
SKIP_DMG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)
      APP_PATH="${2:?--app requires a path}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a directory}"
      shift 2
      ;;
    --version)
      VERSION="${2:?--version requires a SemVer string}"
      shift 2
      ;;
    --base-url)
      BASE_URL="${2:?--base-url requires a URL}"
      shift 2
      ;;
    --channel)
      CHANNEL="${2:?--channel requires staging or private-alpha}"
      shift 2
      ;;
    --tag)
      TAG="${2:?--tag requires a tag name}"
      shift 2
      ;;
    --notes)
      NOTES="${2:?--notes requires release notes}"
      shift 2
      ;;
    --skip-dmg)
      SKIP_DMG=1
      shift
      ;;
    -h|--help)
      echo "Usage: release-stage.sh [--app <Studio.app>] --out-dir <dir> --version <semver> [--base-url <url>] [--channel <private-alpha|staging>] [--tag <tag>] [--notes <str>] [--skip-dmg]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$OUT_DIR" || -z "$VERSION" ]]; then
  echo "ERROR: --out-dir and --version are required" >&2
  exit 2
fi

if ! echo "$VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: Invalid SemVer --version '$VERSION'" >&2
  exit 1
fi

if [[ "$CHANNEL" != "private-alpha" && "$CHANNEL" != "staging" ]]; then
  echo "ERROR: --channel must be 'private-alpha' or 'staging' (got '$CHANNEL')" >&2
  exit 1
fi

if [[ ! -d "$APP_PATH" ]]; then
  echo "ERROR: Studio.app bundle not found at '$APP_PATH'" >&2
  exit 1
fi

BIN_PATH="$APP_PATH/Contents/MacOS/antropic-desktop"
if [[ ! -x "$BIN_PATH" ]]; then
  BIN_PATH="$(find "$APP_PATH/Contents/MacOS" -maxdepth 1 -type f -perm +111 | head -n 1 || true)"
fi
if [[ -z "$BIN_PATH" || ! -x "$BIN_PATH" ]]; then
  echo "ERROR: Executable binary missing inside '$APP_PATH/Contents/MacOS'" >&2
  exit 1
fi

# Sealed binary & codesign audit before staging
if ! file "$BIN_PATH" | grep -q "arm64"; then
  echo "TC01_FAIL: Studio.app binary is not arm64: $BIN_PATH" >&2
  exit 1
fi
if (otool -L "$BIN_PATH" 2>/dev/null || true; nm -gU "$BIN_PATH" 2>/dev/null || true; strings "$BIN_PATH" 2>/dev/null || true) | grep -qiE 'tauri[-_]plugin[-_]webdriver|wdio|WebDriverServer|withGlobalTauri|e2e_test_driver|webdriver_server|tauri_driver_e2e_port'; then
  echo "TC01_FAIL: Forbidden test/WDIO/withGlobalTauri symbols detected in $BIN_PATH" >&2
  exit 1
fi
codesign --verify --strict --deep "$APP_PATH"
ENT_XML="$(codesign -d --entitlements - --xml "$APP_PATH" 2>/dev/null || true)"
python3 - "$ENT_XML" "$REPO_ROOT/release/entitlements/policy.json" <<'PY'
import json, plistlib, sys
xml_txt = sys.argv[1]
policy = json.load(open(sys.argv[2], "r", encoding="utf-8"))
idx = xml_txt.find("<?xml")
if idx < 0:
    raise SystemExit("TC01_FAIL: missing XML entitlements on Studio.app")
ents = plistlib.loads(xml_txt[idx:].encode("utf-8"))
host_pol = policy["profiles"]["host"]
for req in host_pol["requiredKeys"]:
    if ents.get(req) is not True:
        raise SystemExit(f"TC01_FAIL: missing required host entitlement {req}")
for k in ents:
    if k in policy["globalForbiddenKeys"] or k in host_pol["forbiddenKeys"]:
        raise SystemExit(f"TC01_FAIL: forbidden entitlement present: {k}")
    if k.startswith("com.apple.security.temporary-exception."):
        raise SystemExit(f"TC01_FAIL: forbidden temporary-exception entitlement: {k}")
    if k not in host_pol["allowedKeys"]:
        raise SystemExit(f"TC01_FAIL: unapproved host entitlement: {k}")
PY

BASE_URL="${BASE_URL%/}"
if [[ -z "$NOTES" ]]; then
  NOTES="Antropic Apps Studio ${VERSION}"
fi

STAGE_DIR="$OUT_DIR/releases/host/$VERSION/darwin-aarch64"
mkdir -p "$STAGE_DIR/notices" "$OUT_DIR/channels/staging" "$OUT_DIR/channels/$CHANNEL"

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/antropic-stage-XXXXXX")"
cleanup() {
  rm -rf "$TMP_STAGE"
}
trap cleanup EXIT

echo "==> [release-stage] Generating CycloneDX SBOM & THIRD_PARTY.txt"
bash "$SCRIPT_DIR/generate-sbom.sh" \
  --app "$APP_PATH" \
  --version "$VERSION" \
  --out "$STAGE_DIR/sbom.cdx.json" \
  --notices-dir "$STAGE_DIR/notices" >/dev/null

TAR_PATH="$STAGE_DIR/Studio.app.tar.gz"
SIG_PATH="$STAGE_DIR/Studio.app.tar.gz.sig"
DMG_PATH="$STAGE_DIR/Studio.dmg"

echo "==> [release-stage] Creating Studio.app.tar.gz"
COPYFILE_DISABLE=1 tar -C "$(dirname "$APP_PATH")" -czf "$TAR_PATH" "$(basename "$APP_PATH")"

SIGNING_MODE=""
UPDATER_PUBKEY=""

if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" || -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" ]]; then
  SIGNING_MODE="configured-key"
  if [[ -n "${TAURI_SIGNING_PUBLIC_KEY:-}" ]]; then
    UPDATER_PUBKEY="$(printf '%s' "$TAURI_SIGNING_PUBLIC_KEY" | tr -d '\r\n')"
  elif [[ -n "${TAURI_SIGNING_PRIVATE_KEY_PATH:-}" && -f "${TAURI_SIGNING_PRIVATE_KEY_PATH}.pub" ]]; then
    UPDATER_PUBKEY="$(tr -d '\r\n' < "${TAURI_SIGNING_PRIVATE_KEY_PATH}.pub")"
  else
    UPDATER_PUBKEY="$(python3 - "$REPO_ROOT/apps/desktop/src-tauri/tauri.conf.json" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    sys.exit(0)
cfg = json.loads(p.read_text(encoding="utf-8"))
pub = cfg.get("plugins", {}).get("updater", {}).get("pubkey", "")
if isinstance(pub, str):
    sys.stdout.write(pub.strip())
PY
)"
  fi
  if [[ -z "$UPDATER_PUBKEY" || "$UPDATER_PUBKEY" == "configured-external-pubkey" ]]; then
    echo "ERROR: TAURI_SIGNING_PRIVATE_KEY / TAURI_SIGNING_PRIVATE_KEY_PATH provided, but no valid updater public key was found in TAURI_SIGNING_PUBLIC_KEY, \${TAURI_SIGNING_PRIVATE_KEY_PATH}.pub, or apps/desktop/src-tauri/tauri.conf.json (plugins.updater.pubkey)" >&2
    exit 1
  fi
  node - "$UPDATER_PUBKEY" <<'NODE'
const pubStr = (process.argv[2] || "").trim();
let text = pubStr;
if (!pubStr.startsWith("untrusted comment:")) {
  text = Buffer.from(pubStr, "base64").toString("utf8");
}
const lines = text.trim().split(/\r?\n/);
if (lines.length < 2 || !lines[0].startsWith("untrusted comment:")) {
  process.stderr.write("ERROR: Invalid minisign updater public key format\n");
  process.exit(1);
}
const raw = Buffer.from(lines[1].trim(), "base64");
if (raw.length !== 42 || raw.subarray(0, 2).toString("ascii") !== "Ed") {
  process.stderr.write("ERROR: Invalid minisign updater public key header/length\n");
  process.exit(1);
}
NODE
  pnpm --filter @antropic/desktop exec tauri signer sign --app-version "$VERSION" "$TAR_PATH" >/dev/null
else
  SIGNING_MODE="rehearsal-ephemeral"
  REHEARSAL_KEY="$TMP_STAGE/rehearsal.key"
  pnpm --filter @antropic/desktop exec tauri signer generate --ci --force -p "" -w "$REHEARSAL_KEY" >/dev/null
  pnpm --filter @antropic/desktop exec tauri signer sign -f "$REHEARSAL_KEY" -p "" --app-version "$VERSION" "$TAR_PATH" >/dev/null
  UPDATER_PUBKEY="$(tr -d '\r\n' < "${REHEARSAL_KEY}.pub")"
  rm -f "$REHEARSAL_KEY" "${REHEARSAL_KEY}.pub"
fi

if [[ ! -f "$SIG_PATH" ]]; then
  echo "ERROR: Updater signature file was not created at $SIG_PATH" >&2
  exit 1
fi

SIG_INLINE="$(tr -d '\r\n' < "$SIG_PATH")"
if [[ -z "$SIG_INLINE" ]]; then
  echo "ERROR: Updater signature is empty at $SIG_PATH" >&2
  exit 1
fi

DMG_REL=""
if [[ "$SKIP_DMG" -eq 0 ]]; then
  echo "==> [release-stage] Creating Studio.dmg"
  hdiutil create -volname "Studio" -srcfolder "$APP_PATH" -ov -format UDZO "$DMG_PATH" >/dev/null
  DMG_REL="Studio.dmg"
fi

echo "==> [release-stage] Writing SHA256SUMS, staging_manifest.json, and channel feeds"
(
  cd "$STAGE_DIR"
  if [[ -n "$DMG_REL" ]]; then
    shasum -a 256 Studio.app.tar.gz Studio.app.tar.gz.sig Studio.dmg sbom.cdx.json notices/THIRD_PARTY.txt > SHA256SUMS
  else
    shasum -a 256 Studio.app.tar.gz Studio.app.tar.gz.sig sbom.cdx.json notices/THIRD_PARTY.txt > SHA256SUMS
  fi
)

GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'uncommitted')"
STAGED_AT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TAR_URL="${BASE_URL}/releases/host/${VERSION}/darwin-aarch64/Studio.app.tar.gz"

python3 - "$STAGE_DIR" "$OUT_DIR" "$VERSION" "$CHANNEL" "$GIT_COMMIT" "$TAG" "$STAGED_AT_UTC" "$SIGNING_MODE" "$UPDATER_PUBKEY" "$TAR_URL" "$SIG_INLINE" "$NOTES" "$DMG_REL" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

stage_dir = Path(sys.argv[1])
out_dir = Path(sys.argv[2])
version = sys.argv[3]
channel = sys.argv[4]
git_commit = sys.argv[5]
tag = sys.argv[6] or None
staged_at = sys.argv[7]
signing_mode = sys.argv[8]
updater_pubkey = sys.argv[9]
tar_url = sys.argv[10]
sig_inline = sys.argv[11]
notes = sys.argv[12]
dmg_rel = sys.argv[13]

def file_meta(rel_path: str):
    p = stage_dir / rel_path
    data = p.read_bytes()
    return {
        "path": rel_path,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

tar_meta = file_meta("Studio.app.tar.gz")
sig_meta = file_meta("Studio.app.tar.gz.sig")
sbom_meta = file_meta("sbom.cdx.json")
dmg_meta = file_meta(dmg_rel) if dmg_rel else None

latest_obj = {
    "version": version,
    "notes": notes,
    "pub_date": staged_at,
    "channel_seq": 1,
    "platforms": {
        "darwin-aarch64": {
            "signature": sig_inline,
            "url": tar_url,
            "sha256": tar_meta["sha256"],
        }
    },
}

manifest = {
    "schemaVersion": 1,
    "version": version,
    "channel": channel,
    "platform": "darwin-aarch64",
    "gitCommit": git_commit,
    "tag": tag,
    "stagedAtUtc": staged_at,
    "signingMode": signing_mode,
    "updaterPubkey": updater_pubkey,
    "artifacts": {
        "archive": tar_meta,
        "signature": sig_meta,
        "dmg": dmg_meta,
        "sbom": sbom_meta,
    },
    "latestJsonTemplate": latest_obj,
}

(stage_dir / "staging_manifest.json").write_text(
    json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
)
(stage_dir / "latest.json").write_text(
    json.dumps(latest_obj, indent=2) + "\n", encoding="utf-8"
)

staging_latest = out_dir / "channels" / "staging" / "latest.json"
staging_latest.parent.mkdir(parents=True, exist_ok=True)
staging_latest.write_text(json.dumps(latest_obj, indent=2) + "\n", encoding="utf-8")

# Non-clobbering write: emit target channel latest.json ONLY if it does not already exist
# (preserves pre-seeded channel pointers and channel_seq for release:promote CAS).
channel_latest = out_dir / "channels" / channel / "latest.json"
channel_latest.parent.mkdir(parents=True, exist_ok=True)
if not channel_latest.exists():
    channel_latest.write_text(json.dumps(latest_obj, indent=2) + "\n", encoding="utf-8")

print(json.dumps({
    "ok": True,
    "version": version,
    "stageDir": str(stage_dir),
    "stagingManifest": str(stage_dir / "staging_manifest.json"),
    "archiveSha256": tar_meta["sha256"],
    "signingMode": signing_mode,
}, indent=2))
PY
