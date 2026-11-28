#!/usr/bin/env bash
# Suite D Runner: tier3_native_installer (128 opaque-box E2E test cases)
# Covers: F09, F10, F11, F14, F22, F24, F25, F26, F27, F28, F29,
#         12 Tier 3 pairs (T3-05..T3-36), and 6 Tier 4 workloads (T4-02..T4-09).
# Compatible with macOS default Bash 3.2+.

set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_ROOT="${E2E_ROOT:-$(cd "${SUITE_DIR}/../.." && pwd)}"
CUCULI_ROOT="${CUCULI_ROOT:-$(cd "${E2E_ROOT}/../.." && pwd)}"
export E2E_ROOT CUCULI_ROOT

# shellcheck source=../../lib/common.sh
source "${E2E_ROOT}/lib/common.sh"
# shellcheck source=../../lib/sut_discovery.sh
source "${E2E_ROOT}/lib/sut_discovery.sh"
# shellcheck source=helpers.sh
source "${SUITE_DIR}/helpers.sh"
# shellcheck source=cases_f09_f10_f11.sh
source "${SUITE_DIR}/cases_f09_f10_f11.sh"
# shellcheck source=cases_f14_f22.sh
source "${SUITE_DIR}/cases_f14_f22.sh"
# shellcheck source=cases_f24_f25_f26.sh
source "${SUITE_DIR}/cases_f24_f25_f26.sh"
# shellcheck source=cases_f27_f28_f29.sh
source "${SUITE_DIR}/cases_f27_f28_f29.sh"
# shellcheck source=cases_tier3.sh
source "${SUITE_DIR}/cases_tier3.sh"
# shellcheck source=cases_tier4.sh
source "${SUITE_DIR}/cases_tier4.sh"

CASES_CSV=""
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)_$$}"
RUN_DIR="${E2E_RUN_DIR:-}"
KEEP_TMP="${E2E_KEEP_TMP:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cases)
      [[ $# -lt 2 ]] && { echo "Missing value for --cases" >&2; exit 2; }
      CASES_CSV="$2"; shift 2 ;;
    --run-id)
      [[ $# -lt 2 ]] && { echo "Missing value for --run-id" >&2; exit 2; }
      RUN_ID="$2"; shift 2 ;;
    --run-dir)
      [[ $# -lt 2 ]] && { echo "Missing value for --run-dir" >&2; exit 2; }
      RUN_DIR="$2"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    -h|--help)
      echo "Usage: run_suite.sh --cases <id1,id2,...> --run-id <id> --run-dir <dir> [--keep-tmp]"
      exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2 ;;
  esac
done

if [[ -z "${RUN_DIR}" ]]; then
  RUN_DIR="${CUCULI_ROOT}/artifacts/e2e/${RUN_ID}"
fi
mkdir -p "${RUN_DIR}"

export E2E_RUN_ID="${RUN_ID}"
export E2E_RUN_DIR="${RUN_DIR}"
export E2E_KEEP_TMP="${KEEP_TMP}"

if [[ -z "${CASES_CSV}" ]]; then
  CASES_CSV="$(python3 - "${E2E_ROOT}/manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    m = json.load(f)
print(",".join(c["id"] for c in m["cases"] if c["suite"] == "tier3_native_installer"))
PY
)"
fi

dispatch_case() {
  local cid="$1"
  case "${cid}" in
    # F09 (10)
    T1-F09-01) case_T1_F09_01 ;;
    T1-F09-02) case_T1_F09_02 ;;
    T1-F09-03) case_T1_F09_03 ;;
    T1-F09-04) case_T1_F09_04 ;;
    T1-F09-05) case_T1_F09_05 ;;
    T2-F09-01) case_T2_F09_01 ;;
    T2-F09-02) case_T2_F09_02 ;;
    T2-F09-03) case_T2_F09_03 ;;
    T2-F09-04) case_T2_F09_04 ;;
    T2-F09-05) case_T2_F09_05 ;;

    # F10 (10)
    T1-F10-01) case_T1_F10_01 ;;
    T1-F10-02) case_T1_F10_02 ;;
    T1-F10-03) case_T1_F10_03 ;;
    T1-F10-04) case_T1_F10_04 ;;
    T1-F10-05) case_T1_F10_05 ;;
    T2-F10-01) case_T2_F10_01 ;;
    T2-F10-02) case_T2_F10_02 ;;
    T2-F10-03) case_T2_F10_03 ;;
    T2-F10-04) case_T2_F10_04 ;;
    T2-F10-05) case_T2_F10_05 ;;

    # F11 (10)
    T1-F11-01) case_T1_F11_01 ;;
    T1-F11-02) case_T1_F11_02 ;;
    T1-F11-03) case_T1_F11_03 ;;
    T1-F11-04) case_T1_F11_04 ;;
    T1-F11-05) case_T1_F11_05 ;;
    T2-F11-01) case_T2_F11_01 ;;
    T2-F11-02) case_T2_F11_02 ;;
    T2-F11-03) case_T2_F11_03 ;;
    T2-F11-04) case_T2_F11_04 ;;
    T2-F11-05) case_T2_F11_05 ;;

    # F14 (10)
    T1-F14-01) case_T1_F14_01 ;;
    T1-F14-02) case_T1_F14_02 ;;
    T1-F14-03) case_T1_F14_03 ;;
    T1-F14-04) case_T1_F14_04 ;;
    T1-F14-05) case_T1_F14_05 ;;
    T2-F14-01) case_T2_F14_01 ;;
    T2-F14-02) case_T2_F14_02 ;;
    T2-F14-03) case_T2_F14_03 ;;
    T2-F14-04) case_T2_F14_04 ;;
    T2-F14-05) case_T2_F14_05 ;;

    # F22 (10)
    T1-F22-01) case_T1_F22_01 ;;
    T1-F22-02) case_T1_F22_02 ;;
    T1-F22-03) case_T1_F22_03 ;;
    T1-F22-04) case_T1_F22_04 ;;
    T1-F22-05) case_T1_F22_05 ;;
    T2-F22-01) case_T2_F22_01 ;;
    T2-F22-02) case_T2_F22_02 ;;
    T2-F22-03) case_T2_F22_03 ;;
    T2-F22-04) case_T2_F22_04 ;;
    T2-F22-05) case_T2_F22_05 ;;

    # F24 (10)
    T1-F24-01) case_T1_F24_01 ;;
    T1-F24-02) case_T1_F24_02 ;;
    T1-F24-03) case_T1_F24_03 ;;
    T1-F24-04) case_T1_F24_04 ;;
    T1-F24-05) case_T1_F24_05 ;;
    T2-F24-01) case_T2_F24_01 ;;
    T2-F24-02) case_T2_F24_02 ;;
    T2-F24-03) case_T2_F24_03 ;;
    T2-F24-04) case_T2_F24_04 ;;
    T2-F24-05) case_T2_F24_05 ;;

    # F25 (10)
    T1-F25-01) case_T1_F25_01 ;;
    T1-F25-02) case_T1_F25_02 ;;
    T1-F25-03) case_T1_F25_03 ;;
    T1-F25-04) case_T1_F25_04 ;;
    T1-F25-05) case_T1_F25_05 ;;
    T2-F25-01) case_T2_F25_01 ;;
    T2-F25-02) case_T2_F25_02 ;;
    T2-F25-03) case_T2_F25_03 ;;
    T2-F25-04) case_T2_F25_04 ;;
    T2-F25-05) case_T2_F25_05 ;;

    # F26 (10)
    T1-F26-01) case_T1_F26_01 ;;
    T1-F26-02) case_T1_F26_02 ;;
    T1-F26-03) case_T1_F26_03 ;;
    T1-F26-04) case_T1_F26_04 ;;
    T1-F26-05) case_T1_F26_05 ;;
    T2-F26-01) case_T2_F26_01 ;;
    T2-F26-02) case_T2_F26_02 ;;
    T2-F26-03) case_T2_F26_03 ;;
    T2-F26-04) case_T2_F26_04 ;;
    T2-F26-05) case_T2_F26_05 ;;

    # F27 (10)
    T1-F27-01) case_T1_F27_01 ;;
    T1-F27-02) case_T1_F27_02 ;;
    T1-F27-03) case_T1_F27_03 ;;
    T1-F27-04) case_T1_F27_04 ;;
    T1-F27-05) case_T1_F27_05 ;;
    T2-F27-01) case_T2_F27_01 ;;
    T2-F27-02) case_T2_F27_02 ;;
    T2-F27-03) case_T2_F27_03 ;;
    T2-F27-04) case_T2_F27_04 ;;
    T2-F27-05) case_T2_F27_05 ;;

    # F28 (10)
    T1-F28-01) case_T1_F28_01 ;;
    T1-F28-02) case_T1_F28_02 ;;
    T1-F28-03) case_T1_F28_03 ;;
    T1-F28-04) case_T1_F28_04 ;;
    T1-F28-05) case_T1_F28_05 ;;
    T2-F28-01) case_T2_F28_01 ;;
    T2-F28-02) case_T2_F28_02 ;;
    T2-F28-03) case_T2_F28_03 ;;
    T2-F28-04) case_T2_F28_04 ;;
    T2-F28-05) case_T2_F28_05 ;;

    # F29 (10)
    T1-F29-01) case_T1_F29_01 ;;
    T1-F29-02) case_T1_F29_02 ;;
    T1-F29-03) case_T1_F29_03 ;;
    T1-F29-04) case_T1_F29_04 ;;
    T1-F29-05) case_T1_F29_05 ;;
    T2-F29-01) case_T2_F29_01 ;;
    T2-F29-02) case_T2_F29_02 ;;
    T2-F29-03) case_T2_F29_03 ;;
    T2-F29-04) case_T2_F29_04 ;;
    T2-F29-05) case_T2_F29_05 ;;

    # Tier 3 (12)
    T3-05) case_T3_05 ;;
    T3-07) case_T3_07 ;;
    T3-16) case_T3_16 ;;
    T3-18) case_T3_18 ;;
    T3-19) case_T3_19 ;;
    T3-20) case_T3_20 ;;
    T3-22) case_T3_22 ;;
    T3-25) case_T3_25 ;;
    T3-26) case_T3_26 ;;
    T3-32) case_T3_32 ;;
    T3-33) case_T3_33 ;;
    T3-36) case_T3_36 ;;

    # Tier 4 (6)
    T4-02) case_T4_02 ;;
    T4-04) case_T4_04 ;;
    T4-05) case_T4_05 ;;
    T4-07) case_T4_07 ;;
    T4-08) case_T4_08 ;;
    T4-09) case_T4_09 ;;

    *)
      emit_fail "UNKNOWN_CASE_ID: ${cid} is not handled by tier3_native_installer"
      return 1 ;;
  esac
}

suite_failures=0
IFS=',' read -r -a case_list <<< "${CASES_CSV}"
for case_id in "${case_list[@]}"; do
  case_id="$(printf '%s' "${case_id}" | tr -d '[:space:]')"
  [[ -z "${case_id}" ]] && continue

  case_rc=0
  (
    set -euo pipefail
    init_case_env "${case_id}" "${RUN_ID}"
    dispatch_case "${case_id}"
  ) || case_rc=$?

  res_file="${RUN_DIR}/${case_id}/result.json"
  if [[ ! -s "${res_file}" ]]; then
    init_case_env "${case_id}" "${RUN_ID}"
    emit_fail "CASE_CRASHED_NO_RESULT: ${case_id} exited ${case_rc} without emitting result.json"
    suite_failures=$((suite_failures + 1))
  else
    verdict="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status","FAIL"))' "${res_file}" 2>/dev/null || echo "FAIL")"
    if [[ "${verdict}" == "FAIL" || "${verdict}" == "INCONCLUSIVE" ]]; then
      suite_failures=$((suite_failures + 1))
    fi
  fi
done

if [[ "${suite_failures}" -gt 0 ]]; then
  exit 1
fi
exit 0
