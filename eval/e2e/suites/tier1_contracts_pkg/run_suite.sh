#!/usr/bin/env bash
# Wave 2 Suite A: tier1_contracts_pkg
# Covers 54 test cases: F03 (10), F05 (10), F12 (10), F13 (10), F33 (10), Tier 3 (T3-08, T3-10, T3-27, T3-34)

set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_ROOT="${E2E_ROOT:-$(cd "${SUITE_DIR}/../.." && pwd)}"
CUCULI_ROOT="${CUCULI_ROOT:-$(cd "${E2E_ROOT}/../.." && pwd)}"

# shellcheck source=../../lib/common.sh
source "${E2E_ROOT}/lib/common.sh"
# shellcheck source=../../lib/sut_discovery.sh
source "${E2E_ROOT}/lib/sut_discovery.sh"

CASES_CSV=""
RUN_ID=""
RUN_DIR=""
KEEP_TMP=0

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
    *)
      echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${CASES_CSV}" || -z "${RUN_ID}" || -z "${RUN_DIR}" ]]; then
  echo "Usage: run_suite.sh --cases <id1,id2,...> --run-id <run_id> --run-dir <run_dir> [--keep-tmp]" >&2
  exit 2
fi

export E2E_RUN_ID="${RUN_ID}"
export E2E_RUN_DIR="${RUN_DIR}"
export E2E_KEEP_TMP="${KEEP_TMP}"
export E2E_AUTO_PRUNE_CASE_DIR=1

VECTORS_DIR="${E2E_ROOT}/fixtures/golden_vectors"
TS_RUNNER="${SUITE_DIR}/ts_contract_runner.ts"
PKG_HELPER="${SUITE_DIR}/pkg_helper.py"
JITI_BIN="${CUCULI_ROOT}/packages/sdk/node_modules/.bin/jiti"

run_ts_runner() {
  if [[ ! -x "${JITI_BIN}" ]]; then
    emit_inconclusive "HARNESS_DEP_MISSING: jiti runner missing at ${JITI_BIN}"
    return 1
  fi
  "${JITI_BIN}" "${TS_RUNNER}" "$@"
}

run_pkg_helper() {
  python3 "${PKG_HELPER}" "$@"
}

# Source modular feature suites
# shellcheck source=cases_f03.sh
source "${SUITE_DIR}/cases_f03.sh"
# shellcheck source=cases_f05.sh
source "${SUITE_DIR}/cases_f05.sh"
# shellcheck source=cases_f12.sh
source "${SUITE_DIR}/cases_f12.sh"
# shellcheck source=cases_f13.sh
source "${SUITE_DIR}/cases_f13.sh"
# shellcheck source=cases_f33.sh
source "${SUITE_DIR}/cases_f33.sh"
# shellcheck source=cases_tier3.sh
source "${SUITE_DIR}/cases_tier3.sh"

dispatch_case() {
  local cid="$1"
  case "${cid}" in
    # F03 (10)
    T1-F03-01) run_T1_F03_01 ;;
    T1-F03-02) run_T1_F03_02 ;;
    T1-F03-03) run_T1_F03_03 ;;
    T1-F03-04) run_T1_F03_04 ;;
    T1-F03-05) run_T1_F03_05 ;;
    T2-F03-01) run_T2_F03_01 ;;
    T2-F03-02) run_T2_F03_02 ;;
    T2-F03-03) run_T2_F03_03 ;;
    T2-F03-04) run_T2_F03_04 ;;
    T2-F03-05) run_T2_F03_05 ;;
    # F05 (10)
    T1-F05-01) run_T1_F05_01 ;;
    T1-F05-02) run_T1_F05_02 ;;
    T1-F05-03) run_T1_F05_03 ;;
    T1-F05-04) run_T1_F05_04 ;;
    T1-F05-05) run_T1_F05_05 ;;
    T2-F05-01) run_T2_F05_01 ;;
    T2-F05-02) run_T2_F05_02 ;;
    T2-F05-03) run_T2_F05_03 ;;
    T2-F05-04) run_T2_F05_04 ;;
    T2-F05-05) run_T2_F05_05 ;;
    # F12 (10)
    T1-F12-01) run_T1_F12_01 ;;
    T1-F12-02) run_T1_F12_02 ;;
    T1-F12-03) run_T1_F12_03 ;;
    T1-F12-04) run_T1_F12_04 ;;
    T1-F12-05) run_T1_F12_05 ;;
    T2-F12-01) run_T2_F12_01 ;;
    T2-F12-02) run_T2_F12_02 ;;
    T2-F12-03) run_T2_F12_03 ;;
    T2-F12-04) run_T2_F12_04 ;;
    T2-F12-05) run_T2_F12_05 ;;
    # F13 (10)
    T1-F13-01) run_T1_F13_01 ;;
    T1-F13-02) run_T1_F13_02 ;;
    T1-F13-03) run_T1_F13_03 ;;
    T1-F13-04) run_T1_F13_04 ;;
    T1-F13-05) run_T1_F13_05 ;;
    T2-F13-01) run_T2_F13_01 ;;
    T2-F13-02) run_T2_F13_02 ;;
    T2-F13-03) run_T2_F13_03 ;;
    T2-F13-04) run_T2_F13_04 ;;
    T2-F13-05) run_T2_F13_05 ;;
    # F33 (10)
    T1-F33-01) run_T1_F33_01 ;;
    T1-F33-02) run_T1_F33_02 ;;
    T1-F33-03) run_T1_F33_03 ;;
    T1-F33-04) run_T1_F33_04 ;;
    T1-F33-05) run_T1_F33_05 ;;
    T2-F33-01) run_T2_F33_01 ;;
    T2-F33-02) run_T2_F33_02 ;;
    T2-F33-03) run_T2_F33_03 ;;
    T2-F33-04) run_T2_F33_04 ;;
    T2-F33-05) run_T2_F33_05 ;;
    # Tier 3 (4)
    T3-08) run_T3_08 ;;
    T3-10) run_T3_10 ;;
    T3-27) run_T3_27 ;;
    T3-34) run_T3_34 ;;
    *)
      emit_fail "UNKNOWN_CASE_ID: '${cid}' is not assigned to tier1_contracts_pkg"
      return 1
      ;;
  esac
}

SUITE_ANY_FAILED=0

IFS=',' read -r -a REQUESTED_CASES <<< "${CASES_CSV}"
for cid in "${REQUESTED_CASES[@]}"; do
  [[ -z "${cid}" ]] && continue
  case_rc=0
  (
    init_case_env "${cid}" "${RUN_ID}"
    dispatch_case "${cid}"
  ) || case_rc=$?

  res_file="${RUN_DIR}/${cid}/result.json"
  if [[ ! -s "${res_file}" ]]; then
    (
      init_case_env "${cid}" "${RUN_ID}"
      if [[ "${case_rc}" -eq 0 ]]; then
        emit_fail "SUITE_NO_RESULT: case ${cid} completed without writing result.json"
      else
        emit_fail "CASE_ABORTED: case ${cid} exited with status ${case_rc} before writing result.json"
      fi
    ) || true
    SUITE_ANY_FAILED=1
  else
    verdict="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("status","FAIL"))' "${res_file}" 2>/dev/null || echo "FAIL")"
    if [[ "${verdict}" != "PASS" && "${verdict}" != "BLOCKED_ENV" ]]; then
      SUITE_ANY_FAILED=1
    fi
  fi
done

exit "${SUITE_ANY_FAILED}"
