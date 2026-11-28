#!/usr/bin/env bash
# Wave 2 E2E Suite E Runner: tier4_release_holdout (35 cases: F30, F31, F32, T4-01/06/10/11/12).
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
# shellcheck source=./lib_holdout.sh
source "${SUITE_DIR}/lib_holdout.sh"
# shellcheck source=./cases_f30.sh
source "${SUITE_DIR}/cases_f30.sh"
# shellcheck source=./cases_f31.sh
source "${SUITE_DIR}/cases_f31.sh"
# shellcheck source=./cases_f32.sh
source "${SUITE_DIR}/cases_f32.sh"
# shellcheck source=./cases_t4_workloads.sh
source "${SUITE_DIR}/cases_t4_workloads.sh"

ALL_SUITE_CASES="T1-F30-01,T1-F30-02,T1-F30-03,T1-F30-04,T1-F30-05,T2-F30-01,T2-F30-02,T2-F30-03,T2-F30-04,T2-F30-05,T1-F31-01,T1-F31-02,T1-F31-03,T1-F31-04,T1-F31-05,T2-F31-01,T2-F31-02,T2-F31-03,T2-F31-04,T2-F31-05,T1-F32-01,T1-F32-02,T1-F32-03,T1-F32-04,T1-F32-05,T2-F32-01,T2-F32-02,T2-F32-03,T2-F32-04,T2-F32-05,T4-01,T4-06,T4-10,T4-11,T4-12"

CASES_CSV="${ALL_SUITE_CASES}"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)_$$}"
RUN_DIR="${E2E_RUN_DIR:-${CUCULI_ROOT}/artifacts/e2e/${RUN_ID}}"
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
      echo "Usage: $0 [--cases <id1,id2,...>] [--run-id <id>] [--run-dir <dir>] [--keep-tmp]"
      exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2 ;;
  esac
done

export E2E_RUN_ID="${RUN_ID}"
export E2E_RUN_DIR="${RUN_DIR}"
export E2E_KEEP_TMP="${KEEP_TMP}"
mkdir -p "${RUN_DIR}"

dispatch_case() {
  local cid="$1"
  case "${cid}" in
    T1-F30-01) case_T1_F30_01 ;;
    T1-F30-02) case_T1_F30_02 ;;
    T1-F30-03) case_T1_F30_03 ;;
    T1-F30-04) case_T1_F30_04 ;;
    T1-F30-05) case_T1_F30_05 ;;
    T2-F30-01) case_T2_F30_01 ;;
    T2-F30-02) case_T2_F30_02 ;;
    T2-F30-03) case_T2_F30_03 ;;
    T2-F30-04) case_T2_F30_04 ;;
    T2-F30-05) case_T2_F30_05 ;;
    T1-F31-01) case_T1_F31_01 ;;
    T1-F31-02) case_T1_F31_02 ;;
    T1-F31-03) case_T1_F31_03 ;;
    T1-F31-04) case_T1_F31_04 ;;
    T1-F31-05) case_T1_F31_05 ;;
    T2-F31-01) case_T2_F31_01 ;;
    T2-F31-02) case_T2_F31_02 ;;
    T2-F31-03) case_T2_F31_03 ;;
    T2-F31-04) case_T2_F31_04 ;;
    T2-F31-05) case_T2_F31_05 ;;
    T1-F32-01) case_T1_F32_01 ;;
    T1-F32-02) case_T1_F32_02 ;;
    T1-F32-03) case_T1_F32_03 ;;
    T1-F32-04) case_T1_F32_04 ;;
    T1-F32-05) case_T1_F32_05 ;;
    T2-F32-01) case_T2_F32_01 ;;
    T2-F32-02) case_T2_F32_02 ;;
    T2-F32-03) case_T2_F32_03 ;;
    T2-F32-04) case_T2_F32_04 ;;
    T2-F32-05) case_T2_F32_05 ;;
    T4-01) case_T4_01 ;;
    T4-06) case_T4_06 ;;
    T4-10) case_T4_10 ;;
    T4-11) case_T4_11 ;;
    T4-12) case_T4_12 ;;
    *)
      emit_fail "UNKNOWN_CASE_ID: '${cid}' is not handled by tier4_release_holdout"
      return 1 ;;
  esac
}

SUITE_OVERALL_RC=0
IFS=',' read -r -a REQUESTED_CASES <<< "${CASES_CSV}"

for raw_cid in "${REQUESTED_CASES[@]}"; do
  cid="$(printf '%s' "${raw_cid}" | tr -d '[:space:]')"
  [[ -z "${cid}" ]] && continue

  case_rc=0
  (
    set -euo pipefail
    init_case_env "${cid}" "${RUN_ID}"
    dispatch_case "${cid}"
  ) || case_rc=$?

  res_file="${RUN_DIR}/${cid}/result.json"
  if [[ ! -s "${res_file}" ]]; then
    (
      init_case_env "${cid}" "${RUN_ID}"
      emit_inconclusive "Case '${cid}' aborted (exit=${case_rc}) without writing result.json"
    )
    SUITE_OVERALL_RC=1
  else
    status_val="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status","FAIL"))' "${res_file}" 2>/dev/null || echo "FAIL")"
    if [[ "${status_val}" == "FAIL" || "${status_val}" == "INCONCLUSIVE" ]]; then
      SUITE_OVERALL_RC=1
    fi
  fi
done

exit "${SUITE_OVERALL_RC}"
