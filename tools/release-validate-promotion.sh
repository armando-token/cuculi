#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./env.sh
source "$SCRIPT_DIR/env.sh"

if [[ "${1:-}" == "--" ]]; then
  shift
fi

RECORD_PATH=""
OUT_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --record)
      RECORD_PATH="${2:?--record requires a file path}"
      shift 2
      ;;
    --out-json)
      OUT_JSON="${2:?--out-json requires a file path}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: release-validate-promotion.sh --record <path> [--out-json <path>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$RECORD_PATH" ]]; then
  echo "PROMOTION_VALIDATION_ERROR: --record <path> is required" >&2
  exit 1
fi

if [[ ! -f "$RECORD_PATH" ]]; then
  echo "PROMOTION_VALIDATION_ERROR: promotion record file not found: $RECORD_PATH" >&2
  exit 1
fi

SCHEMA_PATH="$REPO_ROOT/release/channels/promotion_record.schema.json"
if [[ ! -f "$SCHEMA_PATH" ]]; then
  echo "PROMOTION_VALIDATION_ERROR: missing schema $SCHEMA_PATH" >&2
  exit 1
fi

python3 - "$RECORD_PATH" "$SCHEMA_PATH" "$OUT_JSON" <<'PY'
import json
import re
import sys
from pathlib import Path

record_path = Path(sys.argv[1])
schema_path = Path(sys.argv[2])
out_json_path = Path(sys.argv[3]) if sys.argv[3] else None

try:
    record = json.loads(record_path.read_text(encoding="utf-8"))
except Exception as exc:
    sys.stderr.write(f"PROMOTION_VALIDATION_ERROR: invalid JSON in promotion record {record_path}: {exc}\n")
    sys.exit(1)

if not isinstance(record, dict):
    sys.stderr.write("PROMOTION_VALIDATION_ERROR: promotion record must be a JSON object\n")
    sys.exit(1)

schema = json.loads(schema_path.read_text(encoding="utf-8"))
errors = []

allowed_classifications = set(schema["properties"]["classification"]["enum"])
classification = record.get("classification")
if classification not in allowed_classifications:
    errors.append(
        f"classification must be one of {sorted(allowed_classifications)}, got {classification!r}"
    )

required_fields = [
    "classification",
    "candidate_digest",
    "artifact_hashes",
    "supported_hardware",
    "supported_os",
    "feature_flags",
    "reviewer",
    "decision_date",
    "outstanding_limitations",
    "previous_known_good",
    "rollback_owner",
    "gates",
]
for field in required_fields:
    if field not in record or record[field] is None:
        errors.append(f"promotion record missing required field '{field}'")

for non_empty_str in ("candidate_digest", "reviewer", "decision_date", "rollback_owner"):
    val = record.get(non_empty_str)
    if non_empty_str in record and (not isinstance(val, str) or not val.strip()):
        errors.append(f"promotion record field '{non_empty_str}' must be a non-empty string")

art_hashes = record.get("artifact_hashes")
if "artifact_hashes" in record:
    if not isinstance(art_hashes, dict) or not art_hashes:
        errors.append("promotion record 'artifact_hashes' must be a non-empty object of sha256 hex digests")
    else:
        for k, v in art_hashes.items():
            if not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v):
                errors.append(f"artifact_hashes[{k!r}] must be a 64-char lowercase sha256 hex digest")

for arr_field in ("supported_hardware", "supported_os"):
    val = record.get(arr_field)
    if arr_field in record and (not isinstance(val, list) or not val):
        errors.append(f"promotion record '{arr_field}' must be a non-empty list")

if "feature_flags" in record and not isinstance(record.get("feature_flags"), dict):
    errors.append("promotion record 'feature_flags' must be an object")

if "outstanding_limitations" in record and not isinstance(record.get("outstanding_limitations"), list):
    errors.append("promotion record 'outstanding_limitations' must be a list")

pkg = record.get("previous_known_good")
if "previous_known_good" in record:
    if not isinstance(pkg, dict) or not pkg.get("version") or not pkg.get("digest"):
        errors.append("promotion record 'previous_known_good' must include non-empty 'version' and 'digest'")

gates = record.get("gates")
required_gates = ["G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8"]
if not isinstance(gates, dict):
    errors.append("promotion record missing 'gates' object covering G1-G8")
else:
    extra_gates = sorted(set(gates.keys()) - set(required_gates))
    if extra_gates:
        errors.append(f"unexpected gate key(s) in promotion record gates: {', '.join(extra_gates)}")
    for gate in required_gates:
        if gate not in gates:
            errors.append(f"missing required gate {gate} in promotion record gates")
            continue
        g_obj = gates[gate]
        if not isinstance(g_obj, dict):
            errors.append(f"gate {gate} must be an object with status, owner, and evidence links (incomplete)")
            continue
        status = g_obj.get("status")
        if status not in ("pass", "fail", "blocked", "waived"):
            errors.append(f"gate {gate} has invalid status {status!r}")
        if classification == "private alpha approved" and status != "pass":
            errors.append(f"gate {gate} status is {status!r}; 'private alpha approved' requires status='pass' for all G1-G8")
        owner = g_obj.get("owner")
        if not isinstance(owner, str) or not owner.strip():
            errors.append(f"gate {gate} missing non-empty owner")
        evidence = g_obj.get("evidence")
        if not isinstance(evidence, list) or len(evidence) == 0 or any(not isinstance(e, str) or not e.strip() for e in evidence):
            errors.append(f"gate {gate} missing non-empty evidence links array")

if errors:
    sys.stderr.write("PROMOTION_VALIDATION_FAILED: incomplete or invalid promotion record:\n")
    for err in errors:
        sys.stderr.write(f"  - {err}\n")
    sys.exit(1)

summary = {
    "ok": True,
    "record": str(record_path),
    "classification": classification,
    "gatesVerified": required_gates,
}
body = json.dumps(summary, indent=2) + "\n"
if out_json_path:
    out_json_path.parent.mkdir(parents=True, exist_ok=True)
    out_json_path.write_text(body, encoding="utf-8")
sys.stdout.write(body)
PY
