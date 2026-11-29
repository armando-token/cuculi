#!/usr/bin/env bash
# Wave 2 E2E Suite C: tier2_webui_playwright (71 test cases)
# Covers:
#   F01 (Welcome & Model Setup UI): T1-F01-01..05, T2-F01-01..05
#   F02 (Create from Spreadsheet & Mapping Preview UI): T1-F02-01..05, T2-F02-01..05
#   F04 (Template & Bounded Module Edit Engine): T1-F04-01..05, T2-F04-01..05
#   F06 (Draft Preview & Semantic Diff UI): T1-F06-01..05, T2-F06-01..05
#   F07 (Bounded Repair Loop & Attempt Ledger): T1-F07-01..05, T2-F07-01..05
#   F08 (App Installation Screen & Naming UI): T1-F08-01..05, T2-F08-01..05
#   Tier 3 pairwise: T3-01, T3-02, T3-03, T3-04, T3-09, T3-17, T3-21, T3-23, T3-24, T3-31, T3-35
#
# Compatible with macOS default Bash 3.2+.

set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_ROOT="${E2E_ROOT:-$(cd "${SUITE_DIR}/../.." && pwd)}"

# shellcheck source=../../lib/common.sh
source "${E2E_ROOT}/lib/common.sh"
# shellcheck source=../../lib/sut_discovery.sh
source "${E2E_ROOT}/lib/sut_discovery.sh"

CASES_CSV=""
RUN_ID=""
RUN_DIR=""
KEEP_TMP="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cases)
      CASES_CSV="${2:-}"; shift 2 ;;
    --run-id)
      RUN_ID="${2:-}"; shift 2 ;;
    --run-dir)
      RUN_DIR="${2:-}"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP="1"; shift ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2 ;;
  esac
done

if [[ -z "${CASES_CSV}" ]]; then
  echo "Usage: run_suite.sh --cases <id1,id2,...> --run-id <run_id> --run-dir <run_dir> [--keep-tmp]" >&2
  exit 2
fi

if [[ -n "${RUN_ID}" ]]; then
  export E2E_RUN_ID="${RUN_ID}"
fi
if [[ -n "${RUN_DIR}" ]]; then
  export E2E_RUN_DIR="${RUN_DIR}"
fi
export E2E_KEEP_TMP="${KEEP_TMP}"

_run_node_spec() {
  local script_path="${1}"
  local case_id="${2}"
  local out_file="${E2E_CASE_DIR}/spec_stdout.log"
  local err_file="${E2E_CASE_DIR}/spec_stderr.log"

  local rc=0
  node "${script_path}" --case "${case_id}" >"${out_file}" 2>"${err_file}" || rc=$?

  local err_summary=""
  if [[ -s "${err_file}" ]]; then
    err_summary="$(head -n 5 "${err_file}" | tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g')"
  fi

  if [[ "${rc}" -eq 0 ]]; then
    local metrics_json=""
    metrics_json="$(python3 - "${out_file}" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip()]
    for line in reversed(lines):
        if line.startswith("{"):
            data = json.loads(line)
            print(json.dumps(data.get("metrics", {})))
            sys.exit(0)
except Exception:
    pass
print("{}")
PY
)"
    export E2E_METRICS_JSON="${metrics_json}"
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    emit_pass "OK (${case_id})"
    return 0
  elif [[ "${rc}" -eq 42 ]]; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_inconclusive "${err_summary:-HARNESS_DEP_MISSING: Playwright WebKit unavailable}"
    return 1
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "${err_summary:-Case ${case_id} failed with exit code ${rc}}"
    return 1
  fi
}

_dispatch_case() {
  local case_id="${1}"

  case "${case_id}" in
    # -----------------------------------------------------------------------
    # F01: Welcome & Model Setup UI (M5, L3)
    # -----------------------------------------------------------------------
    T1-F01-01|T1-F01-02|T1-F01-03|T1-F01-04|T1-F01-05|T2-F01-01|T2-F01-02|T2-F01-03|T2-F01-04|T2-F01-05)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_TEMPLATE_CSV_DIR || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # F02: Create from Spreadsheet & Mapping Preview UI
    # -----------------------------------------------------------------------
    T1-F02-01|T1-F02-02|T1-F02-03|T1-F02-04|T1-F02-05|T2-F02-01|T2-F02-05)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T2-F02-02|T2-F02-03|T2-F02-04)
      require_sut ANTROPIC_BROKER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # F04: Template & Bounded Module Edit Engine
    # -----------------------------------------------------------------------
    T1-F04-01)
      require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T1-F04-02|T1-F04-03|T1-F04-04|T2-F04-01|T2-F04-02|T2-F04-03|T2-F04-04|T2-F04-05)
      require_sut ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T1-F04-05)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # F06: Draft Preview & Semantic Diff UI
    # -----------------------------------------------------------------------
    T1-F06-01|T1-F06-02|T1-F06-03|T1-F06-04|T1-F06-05|T2-F06-01|T2-F06-02|T2-F06-04|T2-F06-05)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_TEMPLATE_CSV_DIR || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T2-F06-03)
      require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_TEMPLATE_CSV_DIR || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # F07: Bounded Repair Loop & Attempt Ledger
    # -----------------------------------------------------------------------
    T1-F07-01|T1-F07-02|T1-F07-03|T1-F07-04|T1-F07-05|T2-F07-01|T2-F07-02|T2-F07-03|T2-F07-04|T2-F07-05)
      require_sut ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # F08: App Installation Screen & Naming UI
    # -----------------------------------------------------------------------
    T1-F08-01|T1-F08-02|T1-F08-05)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T1-F08-03)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T2-F08-04)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T1-F08-04|T2-F08-01|T2-F08-02|T2-F08-03|T2-F08-05)
      require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    # -----------------------------------------------------------------------
    # Tier 3 Cross-Feature Pairwise Cases
    # -----------------------------------------------------------------------
    T3-01)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_TEMPLATE_CSV_DIR || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T3-02)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_BROKER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    T3-03)
      require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-04)
      require_sut ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-09)
      require_sut ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-17|T3-24)
      require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-21|T3-23)
      require_sut ANTROPIC_BROKER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-31)
      require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
      _run_node_spec "${SUITE_DIR}/cli_engine_specs.mjs" "${case_id}"
      ;;

    T3-35)
      require_sut ANTROPIC_STUDIO_BROWSER_DIST ANTROPIC_ROUTER_CLI || return 1
      _run_node_spec "${SUITE_DIR}/webui_specs.mjs" "${case_id}"
      ;;

    *)
      emit_fail "UNKNOWN_CASE_ID: ${case_id} is not assigned to tier2_webui_playwright"
      return 1
      ;;
  esac
}

SUITE_EXIT=0
OLD_IFS="${IFS}"
IFS=','
for raw_id in ${CASES_CSV}; do
  IFS="${OLD_IFS}"
  case_id="$(printf '%s' "${raw_id}" | tr -d '[:space:]')"
  [[ -z "${case_id}" ]] && continue

  # Isolate each case in a subshell so per-case HOME, ANTROPIC_DATA_ROOT, keychains, and traps stay scoped.
  case_rc=0
  (
    set -euo pipefail
    init_case_env "${case_id}" "${E2E_RUN_ID:-}"
    _dispatch_case "${case_id}"
  ) || case_rc=$?

  if [[ "${case_rc}" -ne 0 ]]; then
    SUITE_EXIT=1
  fi
done
IFS="${OLD_IFS}"

exit "${SUITE_EXIT}"
