#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

if [[ "${1:-}" == "--" ]]; then
  shift
fi

APP_PATH=""
OUT_PATH="$REPO_ROOT/artifacts/release/sbom.cdx.json"
NOTICES_DIR="$REPO_ROOT/artifacts/release/notices"
APP_VERSION=""
SYNC_RELEASE_DIR=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)
      APP_PATH="${2:?--app requires a path}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:?--out requires a path}"
      shift 2
      ;;
    --notices-dir)
      NOTICES_DIR="${2:?--notices-dir requires a directory}"
      shift 2
      ;;
    --version)
      APP_VERSION="${2:?--version requires a version}"
      shift 2
      ;;
    --sync-release-dir)
      SYNC_RELEASE_DIR=1
      shift
      ;;
    -h|--help)
      echo "Usage: generate-sbom.sh [--app <Studio.app>] [--out <path>] [--notices-dir <dir>] [--version <semver>] [--sync-release-dir]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if ! command -v syft >/dev/null 2>&1; then
  echo "BLOCKED: syft is required to generate CycloneDX SBOM (not found in PATH)" >&2
  exit 2
fi

if [[ -z "$APP_VERSION" ]]; then
  APP_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$REPO_ROOT/apps/desktop/src-tauri/tauri.conf.json")"
fi

if [[ -z "$APP_PATH" ]]; then
  DEFAULT_APP="$REPO_ROOT/target/aarch64-apple-darwin/release/bundle/macos/Studio.app"
  if [[ -d "$DEFAULT_APP" ]]; then
    APP_PATH="$DEFAULT_APP"
  fi
elif [[ ! -d "$APP_PATH" ]]; then
  echo "ERROR: Specified --app bundle does not exist: $APP_PATH" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")" "$NOTICES_DIR"

TMP_SBOM_DIR="$(mktemp -d "${TMPDIR:-/tmp}/antropic-sbom-XXXXXX")"
cleanup() {
  rm -rf "$TMP_SBOM_DIR"
}
trap cleanup EXIT

export SYFT_CHECK_FOR_APP_UPDATE=false

echo "==> [generate-sbom] Scanning Cargo.lock and pnpm-lock.yaml with syft"
syft scan -q -o cyclonedx-json "$REPO_ROOT/Cargo.lock" > "$TMP_SBOM_DIR/cargo.cdx.json"
syft scan -q -o cyclonedx-json "$REPO_ROOT/pnpm-lock.yaml" > "$TMP_SBOM_DIR/pnpm.cdx.json"

APP_CDX=""
if [[ -n "$APP_PATH" ]]; then
  echo "==> [generate-sbom] Scanning app bundle: $APP_PATH"
  APP_CDX="$TMP_SBOM_DIR/app.cdx.json"
  syft scan -q -o cyclonedx-json "$APP_PATH" > "$APP_CDX"
fi

echo "==> [generate-sbom] Collecting Rust metadata (--locked --offline --filter-platform aarch64-apple-darwin)"
cargo metadata --manifest-path "$REPO_ROOT/Cargo.toml" --format-version 1 --locked --offline --filter-platform aarch64-apple-darwin > "$TMP_SBOM_DIR/cargo_metadata.json"

NOTICES_FILE="$NOTICES_DIR/THIRD_PARTY.txt"
GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo 'uncommitted')"

python3 - "$REPO_ROOT" "$APP_VERSION" "$GIT_COMMIT" "$TMP_SBOM_DIR/cargo.cdx.json" "$TMP_SBOM_DIR/pnpm.cdx.json" "$APP_CDX" "$TMP_SBOM_DIR/cargo_metadata.json" "$OUT_PATH" "$NOTICES_FILE" <<'PY'
import glob
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

repo_root = Path(sys.argv[1])
app_version = sys.argv[2]
git_commit = sys.argv[3]
cargo_cdx_path = Path(sys.argv[4])
pnpm_cdx_path = Path(sys.argv[5])
app_cdx_path = Path(sys.argv[6]) if sys.argv[6] else None
cargo_meta_path = Path(sys.argv[7])
out_sbom_path = Path(sys.argv[8])
out_notices_path = Path(sys.argv[9])

cdx_files = [cargo_cdx_path, pnpm_cdx_path]
if app_cdx_path and app_cdx_path.is_file():
    cdx_files.append(app_cdx_path)

seen = {}
spec_version = "1.6"
for p in cdx_files:
    doc = json.loads(p.read_text(encoding="utf-8"))
    for comp in doc.get("components", []):
        key = (
            comp.get("type", ""),
            comp.get("name", ""),
            comp.get("version", ""),
            comp.get("purl", ""),
        )
        if key not in seen:
            # Strip non-deterministic file/location path noise if needed while keeping core SBOM metadata
            clean = dict(comp)
            clean.pop("bom-ref", None)
            if clean.get("purl"):
                clean["bom-ref"] = clean["purl"]
            else:
                clean["bom-ref"] = f"{clean.get('type', 'library')}:{clean.get('name', '')}@{clean.get('version', '')}"
            seen[key] = clean

components = [seen[k] for k in sorted(seen.keys())]
if not components:
    raise SystemExit("ERROR: Merged CycloneDX SBOM contains 0 components")

digest_seed = hashlib.sha256(
    json.dumps(
        [(c.get("name"), c.get("version"), c.get("purl")) for c in components],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
).hexdigest()
det_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://antropic.apps/sbom/{app_version}/{digest_seed}"))

sbom = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": spec_version,
    "serialNumber": f"urn:uuid:{det_uuid}",
    "version": 1,
    "metadata": {
        "component": {
            "bom-ref": f"com.antropic.apps.studio@{app_version}",
            "type": "application",
            "name": "Studio",
            "version": app_version,
            "description": "Antropic_Apps macOS desktop host runtime (@antropic/desktop)",
            "properties": [
                {"name": "antropic:bundleId", "value": "com.antropic.apps.studio"},
                {"name": "antropic:platform", "value": "darwin-aarch64"},
                {"name": "antropic:gitCommit", "value": git_commit},
            ],
        },
        "tools": {
            "components": [
                {"type": "application", "name": "syft", "author": "Anchore"}
            ]
        },
    },
    "components": components,
}

out_sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")

# Build deterministic THIRD_PARTY.txt notices from cargo metadata + node_modules
cargo_meta = json.loads(cargo_meta_path.read_text(encoding="utf-8"))
rust_notices = {}
for pkg in cargo_meta.get("packages", []):
    if pkg.get("source") is None:
        # workspace member
        continue
    name = pkg.get("name", "")
    ver = pkg.get("version", "")
    lic = pkg.get("license") or pkg.get("license_file") or "UNSPECIFIED"
    repo = pkg.get("repository") or pkg.get("homepage") or ""
    rust_notices[(name, ver)] = (lic, repo)

js_notices = {}
patterns = [
    str(repo_root / "node_modules" / ".pnpm" / "*" / "node_modules" / "*" / "package.json"),
    str(repo_root / "node_modules" / ".pnpm" / "*" / "node_modules" / "@*" / "*" / "package.json"),
]
for pat in patterns:
    for pkg_json in glob.glob(pat):
        try:
            d = json.loads(Path(pkg_json).read_text(encoding="utf-8"))
        except Exception:
            continue
        name = d.get("name") or ""
        ver = d.get("version") or ""
        if not name or not ver:
            continue
        lic = d.get("license") or "UNSPECIFIED"
        if isinstance(lic, dict):
            lic = lic.get("type") or "UNSPECIFIED"
        repo = d.get("repository") or d.get("homepage") or ""
        if isinstance(repo, dict):
            repo = repo.get("url") or ""
        js_notices[(name, ver)] = (str(lic), str(repo))

lines = [
    "ANTROPIC_APPS THIRD-PARTY SOFTWARE NOTICES AND INFORMATION",
    f"Product: Studio (@antropic/desktop) v{app_version}",
    "Platform: darwin-aarch64 (macOS 14.0+)",
    "",
    f"== Rust Dependencies ({len(rust_notices)}) ==",
]
for (name, ver) in sorted(rust_notices.keys()):
    lic, repo = rust_notices[(name, ver)]
    suffix = f" | {repo}" if repo else ""
    lines.append(f"- {name} {ver} ({lic}){suffix}")

lines.append("")
lines.append(f"== JavaScript / TypeScript Dependencies ({len(js_notices)}) ==")
for (name, ver) in sorted(js_notices.keys()):
    lic, repo = js_notices[(name, ver)]
    suffix = f" | {repo}" if repo else ""
    lines.append(f"- {name} {ver} ({lic}){suffix}")

lines.append("")
out_notices_path.write_text("\n".join(lines), encoding="utf-8")
print(f"SBOM generated: {out_sbom_path} ({len(components)} components)")
print(f"Notices generated: {out_notices_path} ({len(rust_notices)} Rust, {len(js_notices)} JS)")
PY

if [[ "$SYNC_RELEASE_DIR" -eq 1 ]]; then
  mkdir -p "$REPO_ROOT/release/notices"
  cp "$OUT_PATH" "$REPO_ROOT/release/sbom.cdx.json"
  cp "$NOTICES_FILE" "$REPO_ROOT/release/notices/THIRD_PARTY.txt"
  echo "==> [generate-sbom] Synced release/sbom.cdx.json and release/notices/THIRD_PARTY.txt"
fi
