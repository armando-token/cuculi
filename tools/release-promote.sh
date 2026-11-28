#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

if [[ "${1:-}" == "--" ]]; then
  shift
fi

STAGING_MANIFEST=""
CHANNEL_DIR=""
EXPECTED_SEQ=""
APPROVER="${USER:-release-operator}"
PROMOTION_RECORD=""
PUBKEY=""
PUBKEY_EXPLICIT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --staging-manifest)
      STAGING_MANIFEST="${2:?--staging-manifest requires a path}"
      shift 2
      ;;
    --channel-dir)
      CHANNEL_DIR="${2:?--channel-dir requires a directory}"
      shift 2
      ;;
    --expected-seq)
      EXPECTED_SEQ="${2:?--expected-seq requires an integer}"
      shift 2
      ;;
    --approver)
      APPROVER="${2:?--approver requires a name}"
      shift 2
      ;;
    --promotion-record)
      PROMOTION_RECORD="${2:?--promotion-record requires a path}"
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
    -h|--help)
      echo "Usage: release-promote.sh --staging-manifest <path> --channel-dir <dir> [--expected-seq <int>] [--approver <str>] [--promotion-record <path>] [--pubkey <b64>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$STAGING_MANIFEST" || -z "$CHANNEL_DIR" ]]; then
  echo "ERROR: --staging-manifest and --channel-dir are required" >&2
  exit 2
fi

if [[ ! -f "$STAGING_MANIFEST" ]]; then
  echo "ERROR: staging_manifest.json not found at $STAGING_MANIFEST" >&2
  exit 1
fi

if [[ -n "$PROMOTION_RECORD" ]]; then
  bash "$SCRIPT_DIR/release-validate-promotion.sh" --record "$PROMOTION_RECORD" >/dev/null
  python3 - "$PROMOTION_RECORD" "$STAGING_MANIFEST" "$CHANNEL_DIR" <<'PY'
import json
import sys
from pathlib import Path

record = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
channel_dir = Path(sys.argv[3]).resolve()

classification = record.get("classification")
if classification in ("hold for fix", "withdrawn"):
    sys.stderr.write(f"PROMOTION_REJECTED: promotion record classification {classification!r} cannot be promoted\n")
    sys.exit(1)

target_is_private_alpha = channel_dir.name == "private-alpha"
channel_cfg = channel_dir / "channel.json"
if channel_cfg.is_file():
    try:
        if json.loads(channel_cfg.read_text(encoding="utf-8")).get("channel") == "private-alpha":
            target_is_private_alpha = True
    except Exception:
        pass

if target_is_private_alpha and classification != "private alpha approved":
    sys.stderr.write(
        f"PROMOTION_REJECTED: channel 'private-alpha' requires classification 'private alpha approved' (got {classification!r})\n"
    )
    sys.exit(1)

art_hashes = record.get("artifact_hashes") or {}
artifacts = manifest.get("artifacts") or {}
archive_meta = artifacts.get("archive") or {}
archive_sha = archive_meta.get("sha256", "")
archive_path = archive_meta.get("path", "")
archive_name = Path(archive_path).name if archive_path else "Studio.app.tar.gz"

archive_keys = [k for k in (archive_path, archive_name, "archiveSha256", "archive_sha256", "sha256", "archive") if k]
matched_archive_key = False
for k in archive_keys:
    if k in art_hashes:
        matched_archive_key = True
        if art_hashes[k] != archive_sha:
            sys.stderr.write(
                f"PROMOTION_HASH_MISMATCH: artifact_hashes[{k!r}]={art_hashes[k]} does not match staging_manifest archive sha256={archive_sha}\n"
            )
            sys.exit(1)

if not matched_archive_key:
    sys.stderr.write(
        f"PROMOTION_HASH_MISMATCH: promotion record artifact_hashes does not bind archive hash ({archive_name} / archiveSha256 / sha256)\n"
    )
    sys.exit(1)

for art_key in ("dmg", "signature", "sbom"):
    meta = artifacts.get(art_key)
    if not isinstance(meta, dict) or not meta.get("sha256"):
        continue
    rel = meta.get("path", "")
    name = Path(rel).name if rel else ""
    for candidate_key in [k for k in (rel, name, f"{art_key}Sha256", f"{art_key}_sha256") if k]:
        if candidate_key in art_hashes and art_hashes[candidate_key] != meta["sha256"]:
            sys.stderr.write(
                f"PROMOTION_HASH_MISMATCH: artifact_hashes[{candidate_key!r}]={art_hashes[candidate_key]} does not match staging_manifest {art_key} sha256={meta['sha256']}\n"
            )
            sys.exit(1)
PY
fi

STAGE_DIR="$(cd "$(dirname "$STAGING_MANIFEST")" && pwd)"

# 1. Verify immutable staged artifacts (SHA-256 + inline signature + cryptographic Ed25519 minisign)
node - "$STAGING_MANIFEST" "$STAGE_DIR" "$PUBKEY" "$PUBKEY_EXPLICIT" "$REPO_ROOT/apps/desktop/src-tauri/tauri.conf.json" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const manifestPath = sysArg(1);
const stageDir = sysArg(2);
const pubkeyArg = sysArg(3) || "";
const pubkeyExplicit = sysArg(4) === "1";
const tauriConfPath = sysArg(5) || "";

function sysArg(n) {
  return process.argv[n + 1];
}

function fail(msg) {
  process.stderr.write(`${msg}\n`);
  process.exit(1);
}

function resolveContainedPath(baseDir, relPath, label) {
  if (typeof relPath !== "string" || !relPath.trim() || path.isAbsolute(relPath)) {
    fail(`MANIFEST_INVALID: invalid relative path for ${label}: ${relPath}`);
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

let manifest;
try {
  manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
} catch (err) {
  fail(`MANIFEST_INVALID: failed to parse ${manifestPath}: ${err.message}`);
}

const tarInfo = manifest?.artifacts?.archive;
const sigInfo = manifest?.artifacts?.signature;
if (!tarInfo?.path || !tarInfo?.sha256 || !sigInfo?.path || !sigInfo?.sha256) {
  fail("MANIFEST_INVALID: staging_manifest.json missing archive or signature metadata");
}

const tarPath = resolveContainedPath(stageDir, tarInfo.path, "artifacts.archive");
const sigPath = resolveContainedPath(stageDir, sigInfo.path, "artifacts.signature");
if (manifest?.artifacts?.dmg?.path) {
  resolveContainedPath(stageDir, manifest.artifacts.dmg.path, "artifacts.dmg");
}
if (manifest?.artifacts?.sbom?.path) {
  resolveContainedPath(stageDir, manifest.artifacts.sbom.path, "artifacts.sbom");
}
if (!fs.existsSync(tarPath) || !fs.existsSync(sigPath)) {
  fail(`ARTIFACT_MISSING: expected ${tarPath} and ${sigPath}`);
}

const tarBytes = fs.readFileSync(tarPath);
const actualTarSha = crypto.createHash("sha256").update(tarBytes).digest("hex");
if (actualTarSha !== tarInfo.sha256 || tarBytes.length !== tarInfo.bytes) {
  fail(
    `DIGEST_MISMATCH: ${tarInfo.path} tampered or rebuilt (expected sha256=${tarInfo.sha256} bytes=${tarInfo.bytes}, actual sha256=${actualTarSha} bytes=${tarBytes.length})`
  );
}

const sigBytes = fs.readFileSync(sigPath);
const actualSigSha = crypto.createHash("sha256").update(sigBytes).digest("hex");
if (actualSigSha !== sigInfo.sha256) {
  fail(`DIGEST_MISMATCH: ${sigInfo.path} hash mismatch`);
}

const sigInline = sigBytes.toString("utf8").trim();
const tmplSig = manifest?.latestJsonTemplate?.platforms?.["darwin-aarch64"]?.signature;
if (!sigInline || !tmplSig || sigInline !== tmplSig) {
  fail("SIGNATURE_MISMATCH: inline signature in latestJsonTemplate does not match Studio.app.tar.gz.sig");
}
if (/^(https?:\/\/|\/|\.\.?\/)/.test(tmplSig) || /\.(sig|txt|json)$/i.test(tmplSig)) {
  fail("SIGNATURE_INVALID: latest.json signature must be an inline signature, not a URL or file path");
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
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const keyObj = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, edPub]),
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
    throw new Error("malformed minisign signature block");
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
    throw new Error("minisign data signature verification failed");
  }
  const globalMsg = Buffer.concat([sigData, Buffer.from(trustedComment, "utf8")]);
  if (!crypto.verify(null, globalMsg, keyObj, globalSig)) {
    throw new Error("minisign trusted-comment global signature verification failed");
  }
  if (expectedVersion) {
    const m = trustedComment.match(/(?:^|\t)version:([^\t]+)/);
    if (!m || m[1] !== expectedVersion) {
      throw new Error(`trusted comment version mismatch (expected ${expectedVersion}, got ${m ? m[1] : "none"})`);
    }
  }
}

let pubkey = "";
if (pubkeyExplicit) {
  pubkey = pubkeyArg.trim();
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
  fail("SIGNATURE_VERIFICATION_FAILED: missing or placeholder updater public key; Ed25519 minisign verification cannot be skipped");
}
try {
  verifyMinisign(tarBytes, sigInline, pubkey, manifest.version);
} catch (err) {
  fail(`SIGNATURE_VERIFICATION_FAILED: ${err.message}`);
}
NODE

# 2. Acquire exclusive flock and perform atomic CAS promotion
mkdir -p "$CHANNEL_DIR"
python3 - "$STAGING_MANIFEST" "$CHANNEL_DIR" "$EXPECTED_SEQ" "$APPROVER" <<'PY'
import datetime
import fcntl
import json
import os
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
channel_dir = Path(sys.argv[2])
expected_seq_raw = sys.argv[3]
approver = sys.argv[4]

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
expected_seq = int(expected_seq_raw) if expected_seq_raw != "" else None

channel_dir.mkdir(parents=True, exist_ok=True)
lock_path = channel_dir / ".promote.lock"
latest_path = channel_dir / "latest.json"
archive_dir = channel_dir / "archive"
history_path = channel_dir / "promotion_history.jsonl"

with open(lock_path, "a+", encoding="utf-8") as lock_f:
    fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)

    prior_obj = None
    current_seq = 0
    if latest_path.exists():
        prior_text = latest_path.read_text(encoding="utf-8")
        prior_obj = json.loads(prior_text)
        current_seq = int(prior_obj.get("channel_seq", 0))

    if expected_seq is not None and current_seq != expected_seq:
        sys.stderr.write(
            f"CAS_CONFLICT: expected_seq={expected_seq} mismatch (current channel_seq={current_seq})\n"
        )
        sys.exit(1)

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    archived_path = None
    if prior_obj is not None:
        archive_dir.mkdir(parents=True, exist_ok=True)
        prior_ver = str(prior_obj.get("version", "unknown")).replace("/", "_")
        archived_path = archive_dir / f"latest-{prior_ver}-seq{current_seq}-{now_utc}.json"
        fd_arch = os.open(archived_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd_arch, (json.dumps(prior_obj, indent=2) + "\n").encode("utf-8"))
            os.fsync(fd_arch)
        finally:
            os.close(fd_arch)

    next_seq = current_seq + 1
    new_latest = dict(manifest["latestJsonTemplate"])
    new_latest["channel_seq"] = next_seq
    new_latest["promoted_at"] = now_iso
    new_latest["promoted_by"] = approver

    tmp_latest = channel_dir / f".latest.json.tmp.{os.getpid()}"
    fd_tmp = os.open(tmp_latest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd_tmp, (json.dumps(new_latest, indent=2) + "\n").encode("utf-8"))
        os.fsync(fd_tmp)
    finally:
        os.close(fd_tmp)
    os.replace(tmp_latest, latest_path)

    dir_fd = os.open(channel_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

    hist_entry = {
        "promotedAtUtc": now_iso,
        "approver": approver,
        "version": manifest["version"],
        "previousVersion": prior_obj.get("version") if prior_obj else None,
        "previousSeq": current_seq,
        "newSeq": next_seq,
        "archiveSha256": manifest["artifacts"]["archive"]["sha256"],
        "archivedPointer": str(archived_path) if archived_path else None,
        "stagingManifest": str(manifest_path),
    }
    with open(history_path, "a", encoding="utf-8") as hf:
        hf.write(json.dumps(hist_entry) + "\n")
        hf.flush()
        os.fsync(hf.fileno())

print(json.dumps({
    "ok": True,
    "version": manifest["version"],
    "channelDir": str(channel_dir),
    "channelSeq": next_seq,
    "archivedPointer": str(archived_path) if archived_path else None,
}, indent=2))
PY
