#!/usr/bin/env bash
# Suite B Entrypoint: tier1_storage_broker (92 E2E test cases)
# Protocol: run_suite.sh --cases "<id1,id2,...>" --run-id "<run_id>" --run-dir "<run_dir>" [--keep-tmp]

set -uo pipefail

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
# shellcheck source=cases_f15_f16.sh
source "${SUITE_DIR}/cases_f15_f16.sh"
# shellcheck source=cases_f17_f18.sh
source "${SUITE_DIR}/cases_f17_f18.sh"
# shellcheck source=cases_f19_f20.sh
source "${SUITE_DIR}/cases_f19_f20.sh"
# shellcheck source=cases_f21_f23.sh
source "${SUITE_DIR}/cases_f21_f23.sh"
# shellcheck source=cases_tier3_tier4.sh
source "${SUITE_DIR}/cases_tier3_tier4.sh"

CASES_CSV=""
RUN_ID=""
RUN_DIR=""
KEEP_TMP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cases)
      CASES_CSV="${2:-}"; shift 2 ;;
    --run-id)
      RUN_ID="${2:-}"; shift 2 ;;
    --run-dir)
      RUN_DIR="${2:-}"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    *)
      echo "Unknown option for tier1_storage_broker/run_suite.sh: $1" >&2
      exit 2 ;;
  esac
done

if [[ -z "${CASES_CSV}" ]]; then
  echo "Missing --cases <id1,id2,...>" >&2
  exit 2
fi

export E2E_RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)_$$}"
export E2E_RUN_DIR="${RUN_DIR:-${CUCULI_ROOT}/artifacts/e2e/${E2E_RUN_ID}}"
export E2E_KEEP_TMP="${KEEP_TMP}"
mkdir -p "${E2E_RUN_DIR}"

_case_fn_name() {
  printf 'case_%s' "$1" | tr '-' '_'
}

ANY_FAILURE=0

IFS=',' read -r -a _CASE_LIST <<< "${CASES_CSV}"
for cid in "${_CASE_LIST[@]}"; do
  [[ -z "${cid}" ]] && continue
  fn="$(_case_fn_name "${cid}")"

  if ! declare -F "${fn}" >/dev/null 2>&1; then
    (
      init_case_env "${cid}" "${E2E_RUN_ID}"
      emit_fail "UNIMPLEMENTED_CASE: No handler function '${fn}' for case '${cid}'"
    )
    ANY_FAILURE=1
    continue
  fi

  case_rc=0
  set +e
  (
    set -euo pipefail
    init_case_env "${cid}" "${E2E_RUN_ID}"
    "${fn}"
  )
  case_rc=$?

  res_file="${E2E_RUN_DIR}/${cid}/result.json"
  if [[ ! -s "${res_file}" ]]; then
    (
      init_case_env "${cid}" "${E2E_RUN_ID}"
      emit_fail "CASE_ABORTED: '${cid}' exited ${case_rc} without writing result.json"
    )
    ANY_FAILURE=1
    continue
  fi

  verdict="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "${res_file}" 2>/dev/null || echo "FAIL")"
  if [[ "${verdict}" == "FAIL" || "${verdict}" == "INCONCLUSIVE" ]]; then
    ANY_FAILURE=1
  fi
done

exit "${ANY_FAILURE}"
