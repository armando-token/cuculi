#!/usr/bin/env bash
# Master Opaque-Box E2E Runner for Antropic_Apps (cuculi)
# Supports Tiers 1-4 (380 test cases), progressive milestones M1-M6,
# Common Run Record JSONL (Megaplan Sec 9 L470), summary JSON, and JUnit XML.

set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUCULI_ROOT="${CUCULI_ROOT:-$(cd "${E2E_ROOT}/../.." && pwd)}"
MANIFEST_PATH="${E2E_ROOT}/manifest.json"

export E2E_ROOT CUCULI_ROOT

# CLI defaults
TIER="all"
SUITE_FILTER=""
FEATURE_FILTER=""
TC_FILTER=""
MILESTONE_FILTER=""
JSON_REPORT=""
JUNIT_REPORT=""
KEEP_TMP=0
REQUIRE_EXTERNAL_GATES=0
LIST_ONLY=0
Q_FILTER=""

usage() {
  cat <<'EOF'
Usage: eval/e2e/run_e2e.sh [OPTIONS]

Options:
  --tier <1|2|3|4|all>        Run specific tier or all tiers (default: all)
  --suite <name>              Filter by suite name or alias (comma-separated)
                              (tier1_contracts_pkg|contracts_pkg, tier1_storage_broker|storage_broker,
                               tier2_webui_playwright|webui, tier3_native_installer|native_installer,
                               tier4_release_holdout|release_holdout)
  --feature <F01..F33>        Filter by feature ID(s), comma-separated
  --tc <TC01..TC12>           Filter by Megaplan executable spec ID(s), comma-separated
  --q <Q01..Q26>              Dispatch Q-suite case(s) to eval/q_suite/run_q_suite.py
  --milestone <M1..M6>        Run cumulative tests expected at milestone M1..M6
  --json-report <path>        Write JSON summary report to <path>
  --junit-report <path>       Write JUnit XML report to <path>
  --keep-tmp                  Preserve per-case temporary dirs on PASS
  --require-external-gates    Treat BLOCKED_ENV (Notary/Ollama/2nd-Mac) as failure (nonzero exit)
  --list                      Print matching test inventory and exit 0
  -h, --help                  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      [[ $# -lt 2 ]] && { echo "Missing value for --tier" >&2; exit 2; }
      TIER="$2"; shift 2 ;;
    --suite)
      [[ $# -lt 2 ]] && { echo "Missing value for --suite" >&2; exit 2; }
      SUITE_FILTER="$2"; shift 2 ;;
    --feature)
      [[ $# -lt 2 ]] && { echo "Missing value for --feature" >&2; exit 2; }
      FEATURE_FILTER="$2"; shift 2 ;;
    --tc)
      [[ $# -lt 2 ]] && { echo "Missing value for --tc" >&2; exit 2; }
      TC_FILTER="$2"; shift 2 ;;
    --q)
      [[ $# -lt 2 ]] && { echo "Missing value for --q" >&2; exit 2; }
      Q_FILTER="$2"; shift 2 ;;
    --milestone)
      [[ $# -lt 2 ]] && { echo "Missing value for --milestone" >&2; exit 2; }
      MILESTONE_FILTER="$2"; shift 2 ;;
    --json-report)
      [[ $# -lt 2 ]] && { echo "Missing value for --json-report" >&2; exit 2; }
      JSON_REPORT="$2"; shift 2 ;;
    --junit-report)
      [[ $# -lt 2 ]] && { echo "Missing value for --junit-report" >&2; exit 2; }
      JUNIT_REPORT="$2"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    --require-external-gates)
      REQUIRE_EXTERNAL_GATES=1; shift ;;
    --list)
      LIST_ONLY=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -n "${Q_FILTER}" ]]; then
  q_args=(--case "${Q_FILTER}")
  if [[ "${REQUIRE_EXTERNAL_GATES}" == "1" ]]; then
    q_args+=(--require-external-gates)
  fi
  if [[ "${LIST_ONLY}" == "1" ]]; then
    q_args=(--list)
  fi
  exec python3 -B "${CUCULI_ROOT}/eval/q_suite/run_q_suite.py" "${q_args[@]}"
fi

# Validate core harness runtime dependencies
for dep in python3 node shasum; do
  if ! command -v "${dep}" >/dev/null 2>&1; then
    echo "INCONCLUSIVE: Required harness dependency missing from PATH: ${dep}" >&2
    exit 2
  fi
done

if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "FAIL: Manifest missing at ${MANIFEST_PATH}" >&2
  exit 1
fi

# Filter manifest cases via Python 3
FILTERED_JSON="$(python3 - "${MANIFEST_PATH}" "${TIER}" "${SUITE_FILTER}" "${FEATURE_FILTER}" "${TC_FILTER}" "${MILESTONE_FILTER}" <<'PY'
import json, sys

manifest_path, tier_arg, suite_arg, feat_arg, tc_arg, ms_arg = sys.argv[1:7]
with open(manifest_path, "r", encoding="utf-8") as f:
    manifest = json.load(f)

SUITE_ALIASES = {
    "contracts_pkg": "tier1_contracts_pkg",
    "tier1_contracts_pkg": "tier1_contracts_pkg",
    "storage_broker": "tier1_storage_broker",
    "tier1_storage_broker": "tier1_storage_broker",
    "webui": "tier2_webui_playwright",
    "tier2_webui_playwright": "tier2_webui_playwright",
    "native_installer": "tier3_native_installer",
    "tier3_native_installer": "tier3_native_installer",
    "release_holdout": "tier4_release_holdout",
    "tier4_release_holdout": "tier4_release_holdout",
}

MILESTONE_ORDER = {"M1": 1, "M2": 2, "M3": 3, "M4": 4, "M5": 5, "M6": 6}

if tier_arg not in ("all", "1", "2", "3", "4"):
    sys.stderr.write(f"Invalid --tier value: {tier_arg}\n")
    sys.exit(2)

suite_set = set()
if suite_arg:
    for s in suite_arg.split(","):
        s_clean = s.strip()
        if not s_clean:
            continue
        if s_clean not in SUITE_ALIASES:
            sys.stderr.write(f"Invalid --suite value: {s_clean}\n")
            sys.exit(2)
        suite_set.add(SUITE_ALIASES[s_clean])

feat_set = {x.strip().upper() for x in feat_arg.split(",") if x.strip()} if feat_arg else set()
tc_set = {x.strip().upper() for x in tc_arg.split(",") if x.strip()} if tc_arg else set()

ms_limit = None
if ms_arg:
    ms_up = ms_arg.strip().upper()
    if ms_up not in MILESTONE_ORDER:
        sys.stderr.write(f"Invalid --milestone value: {ms_arg}\n")
        sys.exit(2)
    ms_limit = MILESTONE_ORDER[ms_up]

selected = []
for c in manifest.get("cases", []):
    if tier_arg != "all" and str(c["tier"]) != tier_arg:
        continue
    if suite_set and c["suite"] not in suite_set:
        continue
    if feat_set and not (feat_set & set(c["features"])):
        continue
    if tc_set and not (tc_set & set(c.get("tcs", []))):
        continue
    if ms_limit is not None and MILESTONE_ORDER.get(c["milestone"], 99) > ms_limit:
        continue
    selected.append(c)

print(json.dumps(selected))
PY
)"

SELECTED_COUNT="$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])))' "${FILTERED_JSON}")"

if [[ "${LIST_ONLY}" == "1" ]]; then
  python3 - "${FILTERED_JSON}" <<'PY'
import json, sys
cases = json.loads(sys.argv[1])
print(f"{'ID':<12} {'Tier':<4} {'Suite':<24} {'MS':<3} {'Lvl':<3} {'Features':<16} {'TCs':<14} Description")
print("-" * 115)
for c in cases:
    feats = ",".join(c["features"][:3]) + ("+" if len(c["features"]) > 3 else "")
    tcs = ",".join(c.get("tcs", [])) or "-"
    print(f"{c['id']:<12} T{c['tier']:<3} {c['suite']:<24} {c['milestone']:<3} {c['level']:<3} {feats:<16} {tcs:<14} {c['description']}")
print(f"\nTotal matching cases: {len(cases)}")
PY
  exit 0
fi

if [[ "${SELECTED_COUNT}" -eq 0 ]]; then
  echo "FAIL: Filter matched 0 test cases in manifest (empty test set is disallowed)" >&2
  exit 1
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)_$$"
RUN_DIR="${CUCULI_ROOT}/artifacts/e2e/${RUN_ID}"
mkdir -p "${RUN_DIR}"

export E2E_RUN_ID="${RUN_ID}"
export E2E_RUN_DIR="${RUN_DIR}"
export E2E_KEEP_TMP="${KEEP_TMP}"
export E2E_MANIFEST="${MANIFEST_PATH}"

SELECTED_FILE="${RUN_DIR}/selected_cases.json"
printf '%s\n' "${FILTERED_JSON}" > "${SELECTED_FILE}"

# Collect environment metadata once for Common Run Record JSONL
OS_BUILD="$(sw_vers -productVersion 2>/dev/null || uname -r) ($(sw_vers -buildVersion 2>/dev/null || uname -m))"
DEVICE_ARCH="$(uname -m)"
RAM_BYTES="$(sysctl -n hw.memsize 2>/dev/null || echo 'null')"
GIT_COMMIT="$(git -C "${CUCULI_ROOT}" rev-parse --short HEAD 2>/dev/null || echo 'uninitialized')"

# Group selected cases by suite and execute each suite batch
SUITE_BATCHES="$(python3 - "${SELECTED_FILE}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    cases = json.load(f)

ordered_suites = []
by_suite = {}
for c in cases:
    s = c["suite"]
    if s not in by_suite:
        ordered_suites.append(s)
        by_suite[s] = {"suite": s, "script": c["script"], "ids": []}
    by_suite[s]["ids"].append(c["id"])

for s in ordered_suites:
    b = by_suite[s]
    print(f"{b['suite']}|{b['script']}|{','.join(b['ids'])}")
PY
)"

echo "=== Antropic_Apps Opaque-Box E2E Run (${RUN_ID}) ==="
echo "Selected cases: ${SELECTED_COUNT} | Run dir: ${RUN_DIR}"

while IFS='|' read -r suite_name suite_script case_csv; do
  [[ -z "${suite_name}" ]] && continue
  full_script="${E2E_ROOT}/${suite_script}"

  if [[ ! -f "${full_script}" ]]; then
    echo "[SUITE ${suite_name}] FAIL: SUT_MISSING suite script not found: ${full_script}" >&2
    python3 - "${RUN_DIR}" "${case_csv}" "${suite_script}" <<'PY'
import json, os, sys, datetime
run_dir, case_csv, script_rel = sys.argv[1:4]
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
for cid in case_csv.split(","):
    cdir = os.path.join(run_dir, cid)
    os.makedirs(cdir, exist_ok=True)
    res_path = os.path.join(cdir, "result.json")
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump({
            "case_id": cid,
            "status": "FAIL",
            "duration_ms": 0,
            "message": f"SUT_MISSING: suite script not found: {script_rel}",
            "assertions_passed": 0,
            "assertions_failed": 1,
            "timestamp": ts,
            "metrics": {},
        }, f, indent=2)
PY
    continue
  fi

  echo "[SUITE ${suite_name}] Running cases: ${case_csv}"
  suite_args=(--cases "${case_csv}" --run-id "${RUN_ID}" --run-dir "${RUN_DIR}")
  if [[ "${KEEP_TMP}" == "1" ]]; then
    suite_args+=(--keep-tmp)
  fi

  suite_rc=0
  bash "${full_script}" "${suite_args[@]}" || suite_rc=$?

  # Verify every requested case produced a non-empty valid result.json
  python3 - "${RUN_DIR}" "${case_csv}" "${suite_name}" "${suite_rc}" <<'PY'
import json, os, sys, datetime
run_dir, case_csv, suite_name, suite_rc = sys.argv[1:5]
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
for cid in case_csv.split(","):
    cdir = os.path.join(run_dir, cid)
    res_path = os.path.join(cdir, "result.json")
    valid = False
    if os.path.isfile(res_path) and os.path.getsize(res_path) > 0:
        try:
            with open(res_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("status") in ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED_ENV"):
                valid = True
        except Exception:
            valid = False
    if not valid:
        os.makedirs(cdir, exist_ok=True)
        status = "FAIL" if int(suite_rc) == 0 else "INCONCLUSIVE"
        msg = (
            f"SUITE_EMPTY_RESULT: suite '{suite_name}' exited {suite_rc} without emitting valid result.json for {cid}"
            if int(suite_rc) == 0
            else f"SUITE_ABORTED: suite '{suite_name}' exited {suite_rc} without emitting result.json for {cid}"
        )
        with open(res_path, "w", encoding="utf-8") as f:
            json.dump({
                "case_id": cid,
                "status": status,
                "duration_ms": 0,
                "message": msg,
                "assertions_passed": 0,
                "assertions_failed": 1,
                "timestamp": ts,
                "metrics": {},
            }, f, indent=2)
PY
done <<< "${SUITE_BATCHES}"

# Aggregate results -> run_record.jsonl (Megaplan Sec 9 L470), summary.json, junit.xml
SUMMARY_JSON="${RUN_DIR}/summary.json"
RUN_RECORD_JSONL="${RUN_DIR}/run_record.jsonl"
JUNIT_XML="${RUN_DIR}/junit.xml"

OVERALL_STATUS=0
python3 - "${SELECTED_FILE}" "${RUN_DIR}" "${RUN_ID}" "${OS_BUILD}" "${DEVICE_ARCH}" "${RAM_BYTES}" "${GIT_COMMIT}" "${KEEP_TMP}" "${REQUIRE_EXTERNAL_GATES}" "${RUN_RECORD_JSONL}" "${SUMMARY_JSON}" "${JUNIT_XML}" <<'PY' || OVERALL_STATUS=$?
import json, os, shutil, sys, datetime
import xml.etree.ElementTree as ET

(
    selected_file,
    run_dir,
    run_id,
    os_build,
    device_arch,
    ram_raw,
    git_commit,
    keep_tmp,
    req_ext,
    jsonl_out,
    summary_out,
    junit_out,
) = sys.argv[1:13]

ram_bytes = int(ram_raw) if ram_raw.isdigit() else None
keep_tmp_bool = keep_tmp == "1"
req_ext_bool = req_ext == "1"

with open(selected_file, "r", encoding="utf-8") as f:
    cases = json.load(f)

counts = {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0, "BLOCKED_ENV": 0}
total_duration_ms = 0
results = []

ts_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

with open(jsonl_out, "w", encoding="utf-8") as jf:
    for c in cases:
        cid = c["id"]
        cdir = os.path.join(run_dir, cid)
        res_path = os.path.join(cdir, "result.json")
        with open(res_path, "r", encoding="utf-8") as rf:
            res = json.load(rf)

        verdict = res.get("status", "FAIL")
        if verdict not in counts:
            verdict = "FAIL"
        counts[verdict] += 1
        dur_ms = int(res.get("duration_ms", 0))
        total_duration_ms += dur_ms
        metrics = res.get("metrics") or {}
        msg = res.get("message", "")

        disp_status = {
            "PASS": "accepted",
            "FAIL": "rejected",
            "INCONCLUSIVE": "inconclusive",
            "BLOCKED_ENV": "blocked",
        }[verdict]

        record = {
            "Identity": {
                "run_id": f"{run_id}_{cid}",
                "parent_id": run_id,
                "job_id": c["suite"],
                "task_id": cid,
                "suite_version": "e2e-v1",
                "fixture_version": metrics.get("fixture_version", "v1"),
                "input_digest": metrics.get("input_digest", None),
                "base_digest": metrics.get("base_digest", None),
                "candidate_digest": metrics.get("candidate_digest", None),
                "git_commit": git_commit,
                "host_version": metrics.get("host_version", None),
                "sdk_version": metrics.get("sdk_version", "1"),
            },
            "Environment": {
                "os_build": os_build,
                "device": device_arch,
                "ram": ram_bytes,
                "runner_type": f"e2e_tier{c['tier']}",
                "engine": metrics.get("engine", c["level"]),
                "service_mode": metrics.get("service_mode", None),
                "model_id": metrics.get("model_id", None),
                "model_digest": metrics.get("model_digest", None),
                "quantization": metrics.get("quantization", None),
                "hardware_context": metrics.get("hardware_context", None),
            },
            "Work": {
                "edit_representation": metrics.get("edit_representation", None),
                "prompt_template_version": metrics.get("prompt_template_version", None),
                "prompt_template_hash": metrics.get("prompt_template_hash", None),
                "seed": metrics.get("seed", None),
                "requested_capabilities": metrics.get("requested_capabilities", None),
                "allowed_capabilities": metrics.get("allowed_capabilities", None),
                "active_attempts": metrics.get("active_attempts", 1),
                "max_attempts": metrics.get("max_attempts", 1),
                "phase": "initial",
                "route_policy": metrics.get("route_policy", None),
            },
            "Economics": {
                "uncached_input": metrics.get("uncached_input", None),
                "cache_read": metrics.get("cache_read", None),
                "cache_write": metrics.get("cache_write", None),
                "visible_output": metrics.get("visible_output", None),
                "billed_reasoning": metrics.get("billed_reasoning", None),
                "currency": metrics.get("currency", "USD"),
                "estimated_micro_usd": metrics.get("estimated_micro_usd", None),
                "reserved_micro_usd": metrics.get("reserved_micro_usd", None),
                "settled_micro_usd": metrics.get("settled_micro_usd", None),
                "tariff_id": metrics.get("tariff_id", None),
                "ci_minutes": round(dur_ms / 60000.0, 6),
            },
            "Correctness": {
                "stage_outcome": verdict,
                "assertions_passed": int(res.get("assertions_passed", 0)),
                "assertions_failed": int(res.get("assertions_failed", 0)),
                "exact_totals": metrics.get("exact_totals", None),
                "record_count": metrics.get("record_count", None),
                "last_mutation_watermark": metrics.get("last_mutation_watermark", None),
                "ordinary_operation_model_call_count": metrics.get("ordinary_operation_model_call_count", None),
                "forbidden_egress_count": metrics.get("forbidden_egress_count", None),
            },
            "Disposition": {
                "status": disp_status,
                "verdict": verdict,
                "retryable": False,
                "sanitized_failure_signature": None if verdict == "PASS" else msg,
                "artifacts": [res_path],
                "promotion_decision": "allow" if verdict == "PASS" else "deny",
                "timestamp": res.get("timestamp", ts_now),
                "reviewer": "eval/e2e/run_e2e.sh",
            },
        }
        jf.write(json.dumps(record) + "\n")
        results.append({
            "id": cid,
            "tier": c["tier"],
            "suite": c["suite"],
            "features": c["features"],
            "tcs": c.get("tcs", []),
            "milestone": c["milestone"],
            "level": c["level"],
            "verdict": verdict,
            "duration_ms": dur_ms,
            "message": msg,
        })

        # Prune scratch subdirs on PASS unless --keep-tmp
        if verdict == "PASS" and not keep_tmp_bool:
            for sub in ("home", "data_root", "tmp", "xdg_config", "xdg_data", "fixtures"):
                sp = os.path.join(cdir, sub)
                if os.path.exists(sp):
                    shutil.rmtree(sp, ignore_errors=True)

passed_gate = (
    len(cases) > 0
    and counts["FAIL"] == 0
    and counts["INCONCLUSIVE"] == 0
    and (not req_ext_bool or counts["BLOCKED_ENV"] == 0)
)

summary = {
    "run_id": run_id,
    "timestamp": ts_now,
    "git_commit": git_commit,
    "total": len(cases),
    "counts": counts,
    "require_external_gates": req_ext_bool,
    "passed": passed_gate,
    "duration_ms": total_duration_ms,
    "run_record_jsonl": jsonl_out,
    "junit_xml": junit_out,
    "results": results,
}
with open(summary_out, "w", encoding="utf-8") as sf:
    json.dump(summary, sf, indent=2)

# Build JUnit XML
failures_count = counts["FAIL"] + (counts["BLOCKED_ENV"] if req_ext_bool else 0)
errors_count = counts["INCONCLUSIVE"]
skipped_count = 0 if req_ext_bool else counts["BLOCKED_ENV"]

ts_elem = ET.Element("testsuite", {
    "name": "Antropic_Apps_E2E",
    "tests": str(len(cases)),
    "failures": str(failures_count),
    "errors": str(errors_count),
    "skipped": str(skipped_count),
    "time": f"{total_duration_ms / 1000.0:.3f}",
})

for r in results:
    tc_elem = ET.SubElement(ts_elem, "testcase", {
        "classname": f"e2e.{r['suite']}.T{r['tier']}",
        "name": r["id"],
        "time": f"{r['duration_ms'] / 1000.0:.3f}",
    })
    v = r["verdict"]
    if v == "FAIL":
        f_elem = ET.SubElement(tc_elem, "failure", {"type": "AssertionOrSutFailure", "message": r["message"]})
        f_elem.text = r["message"]
    elif v == "INCONCLUSIVE":
        e_elem = ET.SubElement(tc_elem, "error", {"type": "Inconclusive", "message": r["message"]})
        e_elem.text = r["message"]
    elif v == "BLOCKED_ENV":
        if req_ext_bool:
            f_elem = ET.SubElement(tc_elem, "failure", {"type": "BlockedExternalGate", "message": r["message"]})
            f_elem.text = r["message"]
        else:
            s_elem = ET.SubElement(tc_elem, "skipped", {"message": f"BLOCKED_ENV: {r['message']}"})

tree = ET.ElementTree(ts_elem)
ET.indent(tree, space="  ")
tree.write(junit_out, encoding="utf-8", xml_declaration=True)

sys.exit(0 if passed_gate else 1)
PY

if [[ -n "${JSON_REPORT}" ]]; then
  mkdir -p "$(dirname "${JSON_REPORT}")"
  cp "${SUMMARY_JSON}" "${JSON_REPORT}"
  cp "${RUN_RECORD_JSONL}" "$(dirname "${JSON_REPORT}")/run_record.jsonl"
fi

if [[ -n "${JUNIT_REPORT}" ]]; then
  mkdir -p "$(dirname "${JUNIT_REPORT}")"
  cp "${JUNIT_XML}" "${JUNIT_REPORT}"
fi

python3 - "${SUMMARY_JSON}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    s = json.load(f)
c = s["counts"]
print("\n=== E2E Summary ===")
print(f"Total: {s['total']} | PASS: {c['PASS']} | FAIL: {c['FAIL']} | INCONCLUSIVE: {c['INCONCLUSIVE']} | BLOCKED_ENV: {c['BLOCKED_ENV']}")
print(f"JSONL: {s['run_record_jsonl']}")
print(f"Summary JSON: {sys.argv[1]}")
print(f"JUnit XML: {s['junit_xml']}")
print(f"Verdict: {'PASSED' if s['passed'] else 'FAILED'}")
PY

exit "${OVERALL_STATUS}"
