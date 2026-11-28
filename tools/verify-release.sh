#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

if [[ "${1:-}" == "--" ]]; then
  shift
fi

MODE="default"
APP_PATH="$REPO_ROOT/target/aarch64-apple-darwin/release/bundle/macos/Studio.app"
DMG_PATH=""
LATEST_JSON_PATH=""
STAGED_DIR=""
PUBKEY=""
PUBKEY_EXPLICIT=0
FROM_VERSION=""
TO_VERSION=""
UPDATER_URL=""
DATA_ROOT=""
STAGE_NAME=""
SIGN_AND_NOTARIZE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run-local)
      MODE="dry-run-local"
      shift
      ;;
    --verify-latest-json)
      MODE="verify-latest-json"
      LATEST_JSON_PATH="${2:?--verify-latest-json requires a file path}"
      shift 2
      ;;
    --verify-staged-dir)
      MODE="verify-staged-dir"
      STAGED_DIR="${2:?--verify-staged-dir requires a directory}"
      shift 2
      ;;
    --rehearse-forward-update)
      MODE="rehearse-forward-update"
      shift
      ;;
    --stage)
      MODE="stage"
      STAGE_NAME="${2:?--stage requires a stage name (e.g. TC09)}"
      shift 2
      ;;
    --app)
      APP_PATH="${2:?--app requires a path}"
      shift 2
      ;;
    --dmg)
      DMG_PATH="${2:?--dmg requires a path}"
      shift 2
      ;;
    --pubkey)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --pubkey requires a public key string" >&2
        exit 2
      fi
      PUBKEY="$2"
      PUBKEY_EXPLICIT=1
      shift 2
      ;;
    --from-version)
      FROM_VERSION="${2:?--from-version requires a version}"
      shift 2
      ;;
    --to-version)
      TO_VERSION="${2:?--to-version requires a version}"
      shift 2
      ;;
    --updater-url)
      UPDATER_URL="${2:?--updater-url requires a URL}"
      shift 2
      ;;
    --data-root)
      DATA_ROOT="${2:?--data-root requires a directory}"
      shift 2
      ;;
    --sign-and-notarize)
      SIGN_AND_NOTARIZE=1
      shift
      ;;
    -h|--help)
      cat <<'HELP'
Usage: verify-release.sh [MODE] [OPTIONS]

Modes:
  --dry-run-local [--app <Studio.app>]
  --verify-latest-json <path>
  --verify-staged-dir <dir> [--pubkey <b64>]
  --rehearse-forward-update --from-version <v1> --to-version <v2> --updater-url <url> [--data-root <dir>] [--pubkey <b64>]
  --stage TC09 [--app <Studio.app>] [--dmg <Studio.dmg>]
  (default) [--app <Studio.app>] [--dmg <Studio.dmg>] [--sign-and-notarize]
HELP
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

verify_release_infra_and_entitlements() {
  local required_files=(
    "$REPO_ROOT/release/entitlements/host-hardened.entitlements.plist"
    "$REPO_ROOT/release/entitlements/guest-sandbox.entitlements.plist"
    "$REPO_ROOT/release/entitlements/launcher.entitlements.plist"
    "$REPO_ROOT/release/entitlements/policy.json"
    "$REPO_ROOT/release/channels/latest.schema.json"
    "$REPO_ROOT/release/channels/staging_manifest.schema.json"
    "$REPO_ROOT/release/channels/promotion_record.schema.json"
    "$REPO_ROOT/release/channels/promotion_record.template.json"
    "$REPO_ROOT/release/channels/staging/channel.json"
    "$REPO_ROOT/release/channels/staging/latest.template.json"
    "$REPO_ROOT/release/channels/private-alpha/channel.json"
    "$REPO_ROOT/release/channels/private-alpha/latest.template.json"
    "$REPO_ROOT/release/checklists/release-runbook.md"
    "$REPO_ROOT/release/checklists/drills.md"
    "$REPO_ROOT/release/checklists/scorecard-g1-g8.md"
    "$REPO_ROOT/release/checklists/post-alpha-gates.md"
    "$REPO_ROOT/release/sbom.cdx.json"
    "$REPO_ROOT/release/notices/THIRD_PARTY.txt"
  )
  local f
  for f in "${required_files[@]}"; do
    if [[ ! -f "$f" ]]; then
      echo "RELEASE_INFRA_MISSING: $f" >&2
      return 1
    fi
  done

  python3 - "$REPO_ROOT" <<'PY'
import json, plistlib, sys
from pathlib import Path

root = Path(sys.argv[1])
policy = json.loads((root / "release/entitlements/policy.json").read_text(encoding="utf-8"))
global_forbidden = set(policy["globalForbiddenKeys"])

for prof_name, prof in policy["profiles"].items():
    plist_path = root / prof["plist"]
    ents = plistlib.loads(plist_path.read_bytes())
    allowed = set(prof["allowedKeys"])
    required = set(prof["requiredKeys"])
    forbidden = set(prof["forbiddenKeys"]) | global_forbidden
    for rk in required:
        if ents.get(rk) is not True:
            raise SystemExit(f"ENTITLEMENTS_POLICY_FAIL ({prof_name}): missing required key {rk}")
    for k in ents:
        if k in forbidden or k.startswith("com.apple.security.temporary-exception."):
            raise SystemExit(f"ENTITLEMENTS_POLICY_FAIL ({prof_name}): forbidden key {k}")
        if k not in allowed:
            raise SystemExit(f"ENTITLEMENTS_POLICY_FAIL ({prof_name}): unallowed key {k}")

src_ents = plistlib.loads((root / "apps/desktop/src-tauri/Entitlements.plist").read_bytes())
host_ents = plistlib.loads((root / "release/entitlements/host-hardened.entitlements.plist").read_bytes())
if src_ents != host_ents:
    raise SystemExit("ENTITLEMENTS_POLICY_FAIL: host-hardened.entitlements.plist does not match apps/desktop/src-tauri/Entitlements.plist")

# Verify release/sbom.cdx.json is valid CycloneDX with non-empty components
sbom = json.loads((root / "release/sbom.cdx.json").read_text(encoding="utf-8"))
if sbom.get("bomFormat") != "CycloneDX" or len(sbom.get("components", [])) == 0:
    raise SystemExit("SBOM_INVALID: release/sbom.cdx.json missing CycloneDX components")
PY
}

audit_sealed_app() {
  local app="$1"
  if [[ ! -d "$app" ]]; then
    echo "ERROR: Studio.app not found at $app" >&2
    return 1
  fi
  local bin="$app/Contents/MacOS/antropic-desktop"
  if [[ ! -x "$bin" ]]; then
    bin="$(find "$app/Contents/MacOS" -maxdepth 1 -type f -perm +111 | head -n 1 || true)"
  fi
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    echo "TC01_FAIL: executable missing in $app/Contents/MacOS" >&2
    return 1
  fi
  if ! file "$bin" | grep -q "arm64"; then
    echo "TC01_FAIL: binary is not arm64 ($bin)" >&2
    return 1
  fi
  if (otool -L "$bin" 2>/dev/null || true; nm -gU "$bin" 2>/dev/null || true; strings "$bin" 2>/dev/null || true) | grep -qiE 'tauri[-_]plugin[-_]webdriver|wdio|WebDriverServer|withGlobalTauri|e2e_test_driver|webdriver_server|tauri_driver_e2e_port'; then
    echo "TC01_FAIL: forbidden test/WDIO/withGlobalTauri symbol found in $bin" >&2
    return 1
  fi
  codesign --verify --strict --deep --verbose=2 "$app" >/dev/null 2>&1
  local ent_xml
  ent_xml="$(codesign -d --entitlements - --xml "$app" 2>/dev/null || true)"
  python3 - "$ent_xml" "$REPO_ROOT/release/entitlements/policy.json" <<'PY'
import json, plistlib, sys
xml_txt = sys.argv[1]
policy = json.load(open(sys.argv[2], "r", encoding="utf-8"))
idx = xml_txt.find("<?xml")
if idx < 0:
    raise SystemExit("TC01_FAIL: missing signed XML entitlements on Studio.app")
ents = plistlib.loads(xml_txt[idx:].encode("utf-8"))
host_pol = policy["profiles"]["host"]
for rk in host_pol["requiredKeys"]:
    if ents.get(rk) is not True:
        raise SystemExit(f"TC01_FAIL: missing required host entitlement {rk}")
for k in ents:
    if k in policy["globalForbiddenKeys"] or k in host_pol["forbiddenKeys"]:
        raise SystemExit(f"TC01_FAIL: forbidden entitlement present on Studio.app: {k}")
    if k.startswith("com.apple.security.temporary-exception."):
        raise SystemExit(f"TC01_FAIL: forbidden temporary-exception entitlement: {k}")
    if k not in host_pol["allowedKeys"]:
        raise SystemExit(f"TC01_FAIL: unapproved entitlement on Studio.app: {k}")
PY
}

has_developer_id_cert() {
  security find-identity -v -p codesigning 2>/dev/null | grep -q "Developer ID Application"
}

has_notary_profile() {
  [[ -n "${ANTROPIC_NOTARY_PROFILE:-}" ]] && xcrun notarytool history --keychain-profile "${ANTROPIC_NOTARY_PROFILE}" >/dev/null 2>&1
}

validate_latest_json_file() {
  local latest_file="$1"
  local expected_ver="${2:-}"
  python3 - "$latest_file" "$expected_ver" <<'PY'
import json, re, sys
from pathlib import Path

p = Path(sys.argv[1])
exp_ver = sys.argv[2]
if not p.is_file():
    sys.stderr.write(f"INVALID_LATEST_JSON: file not found: {p}\n")
    sys.exit(1)
try:
    data = json.loads(p.read_text(encoding="utf-8"))
except Exception as exc:
    sys.stderr.write(f"INVALID_LATEST_JSON: JSON parse error: {exc}\n")
    sys.exit(1)
if not isinstance(data, dict):
    sys.stderr.write("INVALID_LATEST_JSON: root must be a JSON object\n")
    sys.exit(1)

ver = data.get("version")
if not isinstance(ver, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?", ver):
    sys.stderr.write(f"INVALID_LATEST_JSON: invalid SemVer version {ver!r}\n")
    sys.exit(1)
if exp_ver and ver != exp_ver:
    sys.stderr.write(f"INVALID_LATEST_JSON: version mismatch (expected {exp_ver!r}, got {ver!r})\n")
    sys.exit(1)

platforms = data.get("platforms")
if not isinstance(platforms, dict) or "darwin-aarch64" not in platforms:
    sys.stderr.write("INVALID_LATEST_JSON: missing platforms['darwin-aarch64']\n")
    sys.exit(1)

entry = platforms["darwin-aarch64"]
if not isinstance(entry, dict):
    sys.stderr.write("INVALID_LATEST_JSON: platforms['darwin-aarch64'] must be an object\n")
    sys.exit(1)

url = entry.get("url", "")
sig = entry.get("signature", "")
if not isinstance(url, str) or not re.match(r"^https?://.+", url):
    sys.stderr.write(f"INVALID_LATEST_JSON: invalid darwin-aarch64 url {url!r}\n")
    sys.exit(1)
if not isinstance(sig, str) or not sig.strip():
    sys.stderr.write("INVALID_LATEST_JSON: signature must be a non-empty inline string (rejected)\n")
    sys.exit(1)
if re.match(r"^(https?://|/|\./|\.\./)", sig.strip()) or re.search(r"\.(sig|txt|json)$", sig.strip(), re.IGNORECASE):
    sys.stderr.write(f"INVALID_LATEST_JSON: signature must be an inline string, not a URL or .sig path (rejected: {sig!r})\n")
    sys.exit(1)
PY
}

case "$MODE" in
  verify-latest-json)
    validate_latest_json_file "$LATEST_JSON_PATH"
    echo "{\"ok\":true,\"latestJson\":\"$LATEST_JSON_PATH\"}"
    exit 0
    ;;

  verify-staged-dir)
    if [[ ! -d "$STAGED_DIR" ]]; then
      echo "TAMPER_OR_MISSING: staged directory not found: $STAGED_DIR" >&2
      exit 1
    fi
    MANIFEST_FILE=""
    if [[ -f "$STAGED_DIR/staging_manifest.json" ]]; then
      MANIFEST_FILE="$STAGED_DIR/staging_manifest.json"
    else
      MANIFEST_FILE="$(find "$STAGED_DIR" -maxdepth 5 -name "staging_manifest.json" | head -n 1 || true)"
    fi
    if [[ -z "$MANIFEST_FILE" || ! -f "$MANIFEST_FILE" ]]; then
      echo "TAMPER_OR_MISSING: staging_manifest.json not found in $STAGED_DIR" >&2
      exit 1
    fi
    STAGE_SUBDIR="$(cd "$(dirname "$MANIFEST_FILE")" && pwd)"
    node - "$MANIFEST_FILE" "$STAGE_SUBDIR" "$STAGED_DIR" "$PUBKEY" "$PUBKEY_EXPLICIT" "$REPO_ROOT/apps/desktop/src-tauri/tauri.conf.json" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const manifestPath = process.argv[2];
const stageSubdir = process.argv[3];
const stagedRoot = process.argv[4];
const pubkeyOverride = process.argv[5] || "";
const pubkeyExplicit = process.argv[6] === "1";
const tauriConfPath = process.argv[7] || "";

function fail(msg) {
  process.stderr.write(`${msg}\n`);
  process.exit(1);
}

function resolveContainedPath(baseDir, relPath, label) {
  if (typeof relPath !== "string" || !relPath.trim() || path.isAbsolute(relPath)) {
    fail(`CORRUPT_MANIFEST: invalid relative path for ${label}: ${relPath}`);
  }
  const baseResolved = path.resolve(baseDir);
  const targetResolved = path.resolve(baseResolved, relPath);
  const rel = path.relative(baseResolved, targetResolved);
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    fail(`PATH_TRAVERSAL_REJECTED: ${label} path '${relPath}' escapes stage directory`);
  }
  if (fs.existsSync(baseResolved) && fs.existsSync(targetResolved)) {
    const realBase = fs.realpathSync(baseResolved);
    const realTarget = fs.realpathSync(targetResolved);
    const realRel = path.relative(realBase, realTarget);
    if (!realRel || realRel === "." || realRel.startsWith("..") || path.isAbsolute(realRel)) {
      fail(`PATH_TRAVERSAL_REJECTED: ${label} symlink '${relPath}' escapes stage directory`);
    }
  }
  return targetResolved;
}

function readTauriConfPubkey(confPath) {
  if (!confPath || !fs.existsSync(confPath)) return "";
  try {
    const cfg = JSON.parse(fs.readFileSync(confPath, "utf8"));
    const p = cfg?.plugins?.updater?.pubkey;
    return typeof p === "string" ? p.trim() : "";
  } catch {
    return "";
  }
}

function parseMinisignPubkey(pubStr) {
  if (typeof pubStr !== "string") {
    throw new Error("missing updater public key");
  }
  const trimmed = pubStr.trim();
  if (!trimmed || trimmed === "configured-external-pubkey") {
    throw new Error("missing or placeholder updater public key");
  }
  let text = trimmed;
  if (!trimmed.startsWith("untrusted comment:")) {
    text = Buffer.from(trimmed, "base64").toString("utf8");
  }
  const lines = text.trim().split(/\r?\n/);
  if (lines.length < 2 || !lines[0].startsWith("untrusted comment:")) {
    throw new Error("invalid minisign public key format");
  }
  const raw = Buffer.from(lines[1].trim(), "base64");
  if (raw.length !== 42 || raw.subarray(0, 2).toString("ascii") !== "Ed") {
    throw new Error("unexpected minisign public key header/length");
  }
  const keyId = raw.subarray(2, 10);
  const edPub = raw.subarray(10, 42);
  const keyObj = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), edPub]),
    format: "der",
    type: "spki",
  });
  return { keyId, keyObj };
}

function verifyMinisign(fileBytes, sigBase64, pubStr, expectedVersion) {
  if (typeof sigBase64 !== "string" || !sigBase64.trim()) {
    throw new Error("empty minisign signature");
  }
  const trimmedSig = sigBase64.trim();
  if (!/^[A-Za-z0-9+/=]+$/.test(trimmedSig)) {
    throw new Error("malformed minisign base64 signature");
  }
  const decoded = Buffer.from(trimmedSig, "base64").toString("utf8");
  const lines = decoded.split(/\r?\n/);
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length !== 4 || !lines[0].startsWith("untrusted comment:") || !lines[2].startsWith("trusted comment: ")) {
    throw new Error("invalid minisign signature block");
  }
  const sigStruct = Buffer.from(lines[1].trim(), "base64");
  if (sigStruct.length !== 74) {
    throw new Error("invalid minisign signature struct length");
  }
  const alg = sigStruct.subarray(0, 2).toString("ascii");
  const sigKeyId = sigStruct.subarray(2, 10);
  const sigData = sigStruct.subarray(10, 74);
  const trustedComment = lines[2].slice("trusted comment: ".length);
  const globalSig = Buffer.from(lines[3].trim(), "base64");
  if (globalSig.length !== 64) {
    throw new Error("invalid minisign global signature length");
  }

  const { keyId, keyObj } = parseMinisignPubkey(pubStr);
  if (!sigKeyId.equals(keyId)) {
    throw new Error("minisign keyId mismatch");
  }
  let payload;
  if (alg === "ED") {
    payload = crypto.createHash("blake2b512").update(fileBytes).digest();
  } else if (alg === "Ed") {
    payload = fileBytes;
  } else {
    throw new Error(`unsupported minisign algorithm '${alg}'`);
  }
  if (!crypto.verify(null, payload, keyObj, sigData)) {
    throw new Error("minisign data signature failed verification");
  }
  const globalMsg = Buffer.concat([sigData, Buffer.from(trustedComment, "utf8")]);
  if (!crypto.verify(null, globalMsg, keyObj, globalSig)) {
    throw new Error("minisign trusted comment signature failed verification");
  }
  if (expectedVersion) {
    const m = trustedComment.match(/(?:^|\t)version:([^\t]+)/);
    if (!m || m[1] !== expectedVersion) {
      throw new Error(`trusted comment version mismatch (expected ${expectedVersion}, got ${m ? m[1] : "none"})`);
    }
  }
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const artifacts = manifest.artifacts || {};
const resolvedPaths = {};
for (const key of ["archive", "signature", "sbom"]) {
  const meta = artifacts[key];
  if (!meta) fail(`CORRUPT_MANIFEST: missing artifacts.${key}`);
  const p = resolveContainedPath(stageSubdir, meta.path, `artifacts.${key}`);
  resolvedPaths[key] = p;
  if (!fs.existsSync(p)) fail(`MISSING_ARTIFACT: ${p}`);
  const buf = fs.readFileSync(p);
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  if (sha !== meta.sha256 || buf.length !== meta.bytes) {
    fail(`TAMPER_DETECTED: hash/digest mismatch on ${meta.path} (expected sha256=${meta.sha256}, actual=${sha})`);
  }
}
if (artifacts.dmg) {
  const dmgPath = resolveContainedPath(stageSubdir, artifacts.dmg.path, "artifacts.dmg");
  if (!fs.existsSync(dmgPath)) fail(`MISSING_ARTIFACT: ${dmgPath}`);
  const buf = fs.readFileSync(dmgPath);
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  if (sha !== artifacts.dmg.sha256 || buf.length !== artifacts.dmg.bytes) {
    fail(`TAMPER_DETECTED: hash/digest mismatch on ${artifacts.dmg.path}`);
  }
}

const tarBytes = fs.readFileSync(resolvedPaths.archive);
const sigInline = fs.readFileSync(resolvedPaths.signature, "utf8").trim();

const localLatest = path.join(stageSubdir, "latest.json");
if (fs.existsSync(localLatest)) {
  const lj = JSON.parse(fs.readFileSync(localLatest, "utf8"));
  if (lj?.platforms?.["darwin-aarch64"]?.signature !== sigInline) {
    fail("SIGNATURE_MISMATCH: stage latest.json inline signature does not match .sig");
  }
}

let pubkey = "";
if (pubkeyExplicit) {
  pubkey = pubkeyOverride.trim();
} else {
  const candidates = [
    manifest.updaterPubkey,
    process.env.TAURI_SIGNING_PUBLIC_KEY,
    readTauriConfPubkey(tauriConfPath),
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim() && c.trim() !== "configured-external-pubkey") {
      pubkey = c.trim();
      break;
    }
  }
}
if (!pubkey || pubkey === "configured-external-pubkey") {
  fail("SIGNATURE_MISMATCH: missing or placeholder updater public key; Ed25519 minisign verification cannot be skipped");
}
try {
  verifyMinisign(tarBytes, sigInline, pubkey, manifest.version);
} catch (err) {
  fail(`SIGNATURE_MISMATCH: ${err.message}`);
}
process.stdout.write(JSON.stringify({ ok: true, stagedDir: stagedRoot, version: manifest.version }, null, 2) + "\n");
NODE
    exit 0
    ;;

  rehearse-forward-update)
    if [[ -z "$FROM_VERSION" || -z "$TO_VERSION" || -z "$UPDATER_URL" ]]; then
      echo "ERROR: --rehearse-forward-update requires --from-version, --to-version, and --updater-url" >&2
      exit 2
    fi
    TMP_UPD="$(mktemp -d "${TMPDIR:-/tmp}/antropic-rehearse-XXXXXX")"
    trap 'rm -rf "$TMP_UPD"' EXIT

    node - "$FROM_VERSION" "$TO_VERSION" "$UPDATER_URL" "$TMP_UPD" "$PUBKEY" "$PUBKEY_EXPLICIT" "$REPO_ROOT/apps/desktop/src-tauri/tauri.conf.json" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const fromVer = process.argv[2];
const toVer = process.argv[3];
const updaterUrl = process.argv[4];
const tmpDir = process.argv[5];
const pubkeyArg = process.argv[6] || "";
const pubkeyExplicit = process.argv[7] === "1";
const tauriConfPath = process.argv[8] || "";

function parseSemver(v) {
  const m = v.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!m) throw new Error(`Invalid SemVer: ${v}`);
  return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] || ""];
}

function cmpSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  if (pa[3] === pb[3]) return 0;
  if (!pa[3]) return 1;
  if (!pb[3]) return -1;
  return pa[3] < pb[3] ? -1 : 1;
}

function readTauriConfPubkey(confPath) {
  if (!confPath || !fs.existsSync(confPath)) return "";
  try {
    const cfg = JSON.parse(fs.readFileSync(confPath, "utf8"));
    const p = cfg?.plugins?.updater?.pubkey;
    return typeof p === "string" ? p.trim() : "";
  } catch {
    return "";
  }
}

function parseMinisignPubkey(pubStr) {
  if (typeof pubStr !== "string") {
    throw new Error("missing updater public key");
  }
  const trimmed = pubStr.trim();
  if (!trimmed || trimmed === "configured-external-pubkey") {
    throw new Error("missing or placeholder updater public key");
  }
  let text = trimmed;
  if (!trimmed.startsWith("untrusted comment:")) {
    text = Buffer.from(trimmed, "base64").toString("utf8");
  }
  const lines = text.trim().split(/\r?\n/);
  if (lines.length < 2 || !lines[0].startsWith("untrusted comment:")) {
    throw new Error("invalid minisign public key format");
  }
  const raw = Buffer.from(lines[1].trim(), "base64");
  if (raw.length !== 42 || raw.subarray(0, 2).toString("ascii") !== "Ed") {
    throw new Error("unexpected minisign public key header/length");
  }
  const keyId = raw.subarray(2, 10);
  const edPub = raw.subarray(10, 42);
  const keyObj = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), edPub]),
    format: "der",
    type: "spki",
  });
  return { keyId, keyObj };
}

function verifyMinisign(fileBytes, sigBase64, pubStr, expectedVersion) {
  if (typeof sigBase64 !== "string" || !sigBase64.trim()) {
    throw new Error("empty minisign signature");
  }
  const trimmedSig = sigBase64.trim();
  if (!/^[A-Za-z0-9+/=]+$/.test(trimmedSig)) {
    throw new Error("malformed minisign base64 signature");
  }
  const decoded = Buffer.from(trimmedSig, "base64").toString("utf8");
  const lines = decoded.split(/\r?\n/);
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length !== 4 || !lines[0].startsWith("untrusted comment:") || !lines[2].startsWith("trusted comment: ")) {
    throw new Error("invalid minisign signature block");
  }
  const sigStruct = Buffer.from(lines[1].trim(), "base64");
  if (sigStruct.length !== 74) {
    throw new Error("invalid minisign signature struct length");
  }
  const alg = sigStruct.subarray(0, 2).toString("ascii");
  const sigKeyId = sigStruct.subarray(2, 10);
  const sigData = sigStruct.subarray(10, 74);
  const trustedComment = lines[2].slice("trusted comment: ".length);
  const globalSig = Buffer.from(lines[3].trim(), "base64");
  if (globalSig.length !== 64) {
    throw new Error("invalid minisign global signature length");
  }

  const { keyId, keyObj } = parseMinisignPubkey(pubStr);
  if (!sigKeyId.equals(keyId)) {
    throw new Error("minisign keyId mismatch");
  }
  let payload;
  if (alg === "ED") {
    payload = crypto.createHash("blake2b512").update(fileBytes).digest();
  } else if (alg === "Ed") {
    payload = fileBytes;
  } else {
    throw new Error(`unsupported minisign algorithm '${alg}'`);
  }
  if (!crypto.verify(null, payload, keyObj, sigData)) {
    throw new Error("minisign data signature failed verification");
  }
  const globalMsg = Buffer.concat([sigData, Buffer.from(trustedComment, "utf8")]);
  if (!crypto.verify(null, globalMsg, keyObj, globalSig)) {
    throw new Error("minisign trusted comment signature failed verification");
  }
  if (expectedVersion) {
    const m = trustedComment.match(/(?:^|\t)version:([^\t]+)/);
    if (!m || m[1] !== expectedVersion) {
      throw new Error(`trusted comment version mismatch (expected ${expectedVersion}, got ${m ? m[1] : "none"})`);
    }
  }
}

(async () => {
  if (cmpSemver(toVer, fromVer) <= 0) {
    throw new Error(`Forward update requires to-version (${toVer}) > from-version (${fromVer})`);
  }
  const resp = await fetch(updaterUrl);
  if (!resp.ok) {
    throw new Error(`Failed to fetch updater feed ${updaterUrl}: HTTP ${resp.status}`);
  }
  const latest = await resp.json();
  fs.writeFileSync(path.join(tmpDir, "latest.json"), JSON.stringify(latest, null, 2));
  if (latest.version !== toVer) {
    throw new Error(`Updater feed version mismatch: expected ${toVer}, got ${latest.version}`);
  }
  const plat = latest?.platforms?.["darwin-aarch64"];
  if (!plat?.url || !plat?.signature) {
    throw new Error("Updater feed missing platforms['darwin-aarch64'] url or inline signature");
  }
  if (/^(https?:\/\/|\/|\.\.?\/)/.test(plat.signature.trim()) || /\.(sig|txt|json)$/i.test(plat.signature.trim())) {
    throw new Error("Updater feed signature must be inline, not a URL or .sig path");
  }
  let archiveUrl = plat.url;
  const parsedFeed = new URL(updaterUrl);
  const parsedArchive = new URL(plat.url);
  if (parsedArchive.hostname.endsWith(".invalid") && (parsedFeed.hostname === "127.0.0.1" || parsedFeed.hostname === "localhost")) {
    archiveUrl = `${parsedFeed.origin}${parsedArchive.pathname}${parsedArchive.search}`;
  }
  const archResp = await fetch(archiveUrl);
  if (!archResp.ok) {
    throw new Error(`Failed to fetch updater archive ${archiveUrl}: HTTP ${archResp.status}`);
  }
  const buf = Buffer.from(await archResp.arrayBuffer());
  if (buf.length === 0) {
    throw new Error("Downloaded updater archive is empty");
  }
  const actualSha = crypto.createHash("sha256").update(buf).digest("hex");
  if (plat.sha256 && plat.sha256 !== actualSha) {
    throw new Error(`Downloaded archive sha256 mismatch: expected ${plat.sha256}, actual ${actualSha}`);
  }
  let resolvedPubkey = "";
  if (pubkeyExplicit) {
    resolvedPubkey = pubkeyArg.trim();
    if (!resolvedPubkey || resolvedPubkey === "configured-external-pubkey") {
      throw new Error("explicit --pubkey is empty or placeholder 'configured-external-pubkey'");
    }
    verifyMinisign(buf, plat.signature.trim(), resolvedPubkey, toVer);
  } else {
    const envOrConfPub = (process.env.TAURI_SIGNING_PUBLIC_KEY || "").trim() || readTauriConfPubkey(tauriConfPath);
    if (envOrConfPub) {
      verifyMinisign(buf, plat.signature.trim(), envOrConfPub, toVer);
    }
  }
  const tarOut = path.join(tmpDir, "Studio.app.tar.gz");
  fs.writeFileSync(tarOut, buf);
  console.log(JSON.stringify({
    ok: true,
    fromVersion: fromVer,
    toVersion: toVer,
    archiveBytes: buf.length,
    archiveSha256: actualSha,
    signatureVerified: Boolean(pubkeyExplicit || ((process.env.TAURI_SIGNING_PUBLIC_KEY || "").trim() || readTauriConfPubkey(tauriConfPath))),
  }));
})().catch((err) => {
  process.stderr.write(`FORWARD_UPDATE_REHEARSAL_FAILED: ${err.message}\n`);
  process.exit(1);
});
NODE

    validate_latest_json_file "$TMP_UPD/latest.json" "$TO_VERSION"
    if ! gzip -t "$TMP_UPD/Studio.app.tar.gz"; then
      echo "FORWARD_UPDATE_REHEARSAL_FAILED: downloaded tarball failed gzip -t integrity check" >&2
      exit 1
    fi
    if ! TAR_LIST="$(tar -tzf "$TMP_UPD/Studio.app.tar.gz")"; then
      echo "FORWARD_UPDATE_REHEARSAL_FAILED: downloaded tarball failed tar -tzf integrity check" >&2
      exit 1
    fi
    if ! grep -q "Studio.app/Contents/MacOS/" <<< "$TAR_LIST"; then
      echo "FORWARD_UPDATE_REHEARSAL_FAILED: downloaded tarball missing Studio.app/Contents/MacOS/" >&2
      exit 1
    fi

    # Read-only inspection of DATA_ROOT (never mutates registry.sqlite or app.sqlite)
    if [[ -n "$DATA_ROOT" && -f "$DATA_ROOT/registry.sqlite" ]]; then
      python3 - "$DATA_ROOT/registry.sqlite" "$TMP_UPD/registry_ro.sqlite" <<'PY'
import shutil, sqlite3, sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
shutil.copy2(src, dst)
for suffix in ("-wal", "-shm"):
    side = Path(str(src) + suffix)
    if side.exists():
        shutil.copy2(side, Path(str(dst) + suffix))

con = sqlite3.connect(str(dst))
rows = con.execute("SELECT install_id, active_digest FROM installs").fetchall()
print(f"Read-only registry check: {len(rows)} installed app(s) preserved")
con.close()
PY
    fi
    exit 0
    ;;

  dry-run-local)
    verify_release_infra_and_entitlements
    audit_sealed_app "$APP_PATH"
    bash "$SCRIPT_DIR/generate-sbom.sh" --app "$APP_PATH" >/dev/null
    RUNS_DIR="$REPO_ROOT/artifacts/runs"
    mkdir -p "$RUNS_DIR"
    RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
    python3 - "$RUN_TS" "$APP_PATH" "$RUNS_DIR/verify-release-latest.json" "$RUNS_DIR/verify-release-$RUN_TS.json" <<'PY'
import json, sys
report = {
    "gate": "verify:release",
    "mode": "dry-run-local",
    "status": "PASS",
    "timestampUtc": sys.argv[1],
    "appPath": sys.argv[2],
    "tc01Sealed": True,
    "entitlementsPolicyValid": True,
    "sbomGenerated": True,
}
body = json.dumps(report, indent=2) + "\n"
open(sys.argv[3], "w", encoding="utf-8").write(body)
open(sys.argv[4], "w", encoding="utf-8").write(body)
print(body)
PY
    exit 0
    ;;

  stage)
    verify_release_infra_and_entitlements
    audit_sealed_app "$APP_PATH"
    if [[ "$STAGE_NAME" == "TC09" ]]; then
      if ! has_developer_id_cert || ! has_notary_profile || [[ -z "${ANTROPIC_CLEAN_MAC_SSH:-}${ANTROPIC_CLEAN_MAC_VM:-}" ]]; then
        echo "BLOCKED_ENV: TC09 clean-Mac quarantine verification requires Developer ID Application cert, ANTROPIC_NOTARY_PROFILE, and ANTROPIC_CLEAN_MAC_SSH or ANTROPIC_CLEAN_MAC_VM" >&2
        exit 2
      fi
      xcrun stapler validate "$APP_PATH"
      spctl --assess --type execute --verbose=4 "$APP_PATH"
      if [[ -n "$DMG_PATH" ]]; then
        xcrun stapler validate "$DMG_PATH"
      fi
      if [[ -n "${ANTROPIC_CLEAN_MAC_SSH:-}" ]]; then
        ssh -o BatchMode=yes -o ConnectTimeout=10 "$ANTROPIC_CLEAN_MAC_SSH" "spctl --status"
      fi
      exit 0
    else
      echo "ERROR: Unsupported --stage '$STAGE_NAME' (expected TC09)" >&2
      exit 2
    fi
    ;;

  default)
    verify_release_infra_and_entitlements
    audit_sealed_app "$APP_PATH"
    bash "$SCRIPT_DIR/generate-sbom.sh" --app "$APP_PATH" >/dev/null

    if ! has_developer_id_cert || ! has_notary_profile; then
      echo "BLOCKED_ENV: Developer ID Application certificate and ANTROPIC_NOTARY_PROFILE are required for production signing, notarization, stapler, and Gatekeeper spctl verification" >&2
      exit 2
    fi

    if [[ "$SIGN_AND_NOTARIZE" -eq 1 ]]; then
      DEV_ID_NAME="$(security find-identity -v -p codesigning | grep "Developer ID Application" | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
      TMP_NOTARY="$(mktemp -d "${TMPDIR:-/tmp}/antropic-notary-XXXXXX")"
      trap 'rm -rf "$TMP_NOTARY"' EXIT
      # Inside-out signing: nested Mach-O binaries / .dylib / .framework deepest-first before Studio.app
      while IFS= read -r -d '' NESTED_ITEM; do
        codesign --force --sign "$DEV_ID_NAME" --options runtime --timestamp "$NESTED_ITEM"
      done < <(python3 - "$APP_PATH/Contents" <<'PY'
import os, subprocess, sys
from pathlib import Path

contents = Path(sys.argv[1])
main_bin = (contents / "MacOS" / "antropic-desktop").resolve()
launcher_bin = (contents / "MacOS" / "antropic-launcher").resolve()
bundle_exts = (".framework", ".xpc", ".appex", ".app", ".plugin", ".bundle")

macho_files = []
nested_bundles = []

for root, dirs, files in os.walk(contents):
    root_p = Path(root)
    for d in dirs:
        dp = root_p / d
        if dp.suffix.lower() in bundle_exts:
            nested_bundles.append(dp)
    for f in files:
        fp = root_p / f
        if fp.is_symlink() or not fp.is_file():
            continue
        resolved = fp.resolve()
        if resolved == main_bin or resolved == launcher_bin:
            continue
        if fp.suffix.lower() in (".dylib", ".so") or os.access(fp, os.X_OK):
            try:
                out = subprocess.check_output(["file", "-b", str(fp)], text=True, stderr=subprocess.DEVNULL)
            except Exception:
                out = ""
            if "Mach-O" in out:
                macho_files.append(fp)

macho_files.sort(key=lambda p: (-len(p.parts), str(p)))
nested_bundles.sort(key=lambda p: (-len(p.parts), str(p)))

for item in macho_files + nested_bundles:
    sys.stdout.buffer.write(str(item).encode("utf-8") + b"\x00")
PY
)
      LAUNCHER_BIN="$APP_PATH/Contents/MacOS/antropic-launcher"
      if [[ -x "$LAUNCHER_BIN" ]]; then
        codesign --force --sign "$DEV_ID_NAME" --options runtime --timestamp --entitlements "$REPO_ROOT/release/entitlements/launcher.entitlements.plist" "$LAUNCHER_BIN"
      fi
      codesign --force --sign "$DEV_ID_NAME" --options runtime --timestamp --entitlements "$REPO_ROOT/release/entitlements/host-hardened.entitlements.plist" "$APP_PATH"
      codesign --verify --strict --deep --verbose=2 "$APP_PATH"

      SIGNED_APP_ZIP="$TMP_NOTARY/Studio-signed.zip"
      ditto -c -k --keepParent "$APP_PATH" "$SIGNED_APP_ZIP"
      xcrun notarytool submit "$SIGNED_APP_ZIP" --keychain-profile "$ANTROPIC_NOTARY_PROFILE" --wait
      xcrun stapler staple "$APP_PATH"
    fi

    codesign --verify --strict --deep --verbose=2 "$APP_PATH"
    xcrun stapler validate "$APP_PATH"
    spctl --assess --type execute --verbose=4 "$APP_PATH"
    if [[ -n "$DMG_PATH" ]]; then
      if [[ "$SIGN_AND_NOTARIZE" -eq 1 ]]; then
        DEV_ID_NAME="$(security find-identity -v -p codesigning | grep "Developer ID Application" | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
        codesign --force --sign "$DEV_ID_NAME" --timestamp "$DMG_PATH"
        xcrun notarytool submit "$DMG_PATH" --keychain-profile "$ANTROPIC_NOTARY_PROFILE" --wait
        xcrun stapler staple "$DMG_PATH"
      fi
      xcrun stapler validate "$DMG_PATH"
    fi
    echo "{\"ok\":true,\"mode\":\"production\",\"status\":\"PASS\",\"appPath\":\"$APP_PATH\"}"
    exit 0
    ;;
esac
