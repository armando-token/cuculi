#!/usr/bin/env bash
# Shared opaque-box helpers for tier4_release_holdout suite.
# Compatible with macOS default Bash 3.2+.

if [[ "${_E2E_LIB_HOLDOUT_LOADED:-0}" == "1" ]]; then
  return 0
fi
_E2E_LIB_HOLDOUT_LOADED=1

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOLDOUT_ORACLE="${SUITE_DIR}/holdout_oracle.py"
SQLITE_ORACLE="${E2E_ROOT}/lib/sqlite_oracle.py"
HTTP_DOUBLES="${E2E_ROOT}/lib/http_doubles.mjs"
WEBKIT_PROBE="${SUITE_DIR}/webkit_s2_probe.mjs"
FIXTURE_GEN="${E2E_ROOT}/fixtures/generate_fixtures.py"
HOLDOUT_GEN="${E2E_ROOT}/fixtures/holdout_gen.py"
FAULT_INDEX="${E2E_ROOT}/fixtures/fault_variants/index.json"

require_harness_cmd() {
  local cmd
  for cmd in "$@"; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      emit_inconclusive "HARNESS_DEP_MISSING: required command '${cmd}' not found in PATH"
      return 1
    fi
  done
  return 0
}

# Verify eval/runner directory has runnable pipeline scripts/binaries (not empty placeholder).
resolve_eval_runner() {
  require_sut ANTROPIC_EVAL_RUNNER || return 1
  local candidate=""
  for candidate in \
    "${ANTROPIC_EVAL_RUNNER}/antropic-eval" \
    "${ANTROPIC_EVAL_RUNNER}/run_pipeline.sh" \
    "${ANTROPIC_EVAL_RUNNER}/run_pipeline.py" \
    "${ANTROPIC_EVAL_RUNNER}/run.sh" \
    "${ANTROPIC_EVAL_RUNNER}/run.py" \
    "${ANTROPIC_EVAL_RUNNER}/run.mjs" \
    "${ANTROPIC_EVAL_RUNNER}/index.mjs" \
    "${CUCULI_ROOT}/target/release/antropic-eval" \
    "${CUCULI_ROOT}/target/debug/antropic-eval"; do
    if [[ -f "${candidate}" ]]; then
      printf '%s' "${candidate}"
      return 0
    fi
  done
  emit_fail "SUT_MISSING: eval/runner exists at '${ANTROPIC_EVAL_RUNNER}' but contains no runnable pipeline entrypoint"
  return 1
}

# Verify release/ directory has non-empty release infrastructure (entitlements, scripts, checklists).
resolve_release_infra() {
  require_sut ANTROPIC_RELEASE_DIR || return 1
  local count
  count="$(find "${ANTROPIC_RELEASE_DIR}" -maxdepth 3 -type f 2>/dev/null | wc -l | tr -d ' ')"
  if [[ "${count}" -eq 0 ]]; then
    emit_fail "SUT_MISSING: release directory '${ANTROPIC_RELEASE_DIR}' contains 0 files"
    return 1
  fi
  return 0
}

# Resolve executable inside Studio.app/Contents/MacOS/
find_release_macho() {
  local app_bundle="${1:?app bundle path required}"
  local macos_dir="${app_bundle}/Contents/MacOS"
  if [[ ! -d "${macos_dir}" ]]; then
    emit_fail "SUT_MISSING: Mach-O directory missing at '${macos_dir}'"
    return 1
  fi
  local bin_path
  bin_path="$(find "${macos_dir}" -maxdepth 1 -type f -perm +111 2>/dev/null | head -n 1)"
  if [[ -z "${bin_path}" || ! -f "${bin_path}" ]]; then
    emit_fail "SUT_MISSING: executable binary missing inside '${macos_dir}'"
    return 1
  fi
  printf '%s' "${bin_path}"
  return 0
}

# Audit sealed production macOS binary using nm / otool -L / strings for TC01 compliance.
audit_release_binary_sealed() {
  local app_bundle="${1:?app bundle path required}"
  require_harness_cmd nm otool strings file codesign || return 1

  local bin_path
  bin_path="$(find_release_macho "${app_bundle}")" || return 1

  local file_out
  file_out="$(file "${bin_path}")"
  if [[ "${file_out}" != *"arm64"* ]]; then
    emit_fail "TC01_ARCH_FAIL: expected arm64 binary at '${bin_path}', got '${file_out}'"
    return 1
  fi

  local otool_out nm_out str_out forbidden_hits
  otool_out="$(otool -L "${bin_path}" 2>&1 || true)"
  nm_out="$(nm -gU "${bin_path}" 2>&1 || nm "${bin_path}" 2>&1 || true)"
  str_out="$(strings "${bin_path}" 2>&1 || true)"

  forbidden_hits="$(printf '%s\n%s\n%s\n' "${otool_out}" "${nm_out}" "${str_out}" | grep -iE 'tauri[-_]plugin[-_]webdriver|wdio|WebDriverServer|withGlobalTauri|e2e_test_driver|webdriver_server' | head -n 5 || true)"
  if [[ -n "${forbidden_hits}" ]]; then
    emit_fail "TC01_SEALED_AUDIT_FAIL: release binary '${bin_path}' contains forbidden test-driver/WDIO symbols: ${forbidden_hits}"
    return 1
  fi

  local ent_out
  ent_out="$(codesign -d --entitlements :- "${app_bundle}" 2>&1 || true)"
  if [[ "${ent_out}" == *"com.apple.security.get-task-allow"* && "${ent_out}" == *"<true/>"* ]]; then
    emit_fail "TC01_ENTITLEMENTS_FAIL: release app '${app_bundle}' has get-task-allow=true"
    return 1
  fi

  return 0
}

# Start out-of-process HTTP double and export E2E_DOUBLE_PORT & E2E_DOUBLE_PID.
start_http_double() {
  local mode="${1:?mode required}"
  local log_file="${2:?log file required}"
  shift 2

  require_harness_cmd node || return 1
  local ready_file="${E2E_CASE_DIR}/double_${mode}_$$.ready"
  rm -f "${ready_file}"

  node "${HTTP_DOUBLES}" --mode "${mode}" --port 0 --log "${log_file}" "$@" >"${ready_file}" 2>"${ready_file}.err" &
  local pid=$!
  track_pid "${pid}"

  local tries=0
  local port=""
  while [[ "${tries}" -lt 50 ]]; do
    if [[ -f "${ready_file}" ]]; then
      port="$(sed -nE 's/^READY .*port=([0-9]+).*$/\1/p' "${ready_file}" | head -n 1 || true)"
      if [[ -n "${port}" ]]; then
        break
      fi
    fi
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      local err_txt
      err_txt="$(cat "${ready_file}.err" 2>/dev/null || true)"
      emit_inconclusive "HTTP double '${mode}' exited prematurely: ${err_txt}"
      return 1
    fi
    sleep 0.1
    tries=$((tries + 1))
  done

  if [[ -z "${port}" ]]; then
    emit_inconclusive "Timed out waiting for HTTP double '${mode}' to bind ephemeral port"
    return 1
  fi

  export E2E_DOUBLE_PORT="${port}"
  export E2E_DOUBLE_PID="${pid}"
  return 0
}

make_case_fixtures() {
  require_harness_cmd python3 node || return 1
  local out_dir="${E2E_CASE_DIR}/fixtures"
  python3 "${FIXTURE_GEN}" --out-dir "${out_dir}" --kind all >/dev/null
  export E2E_CASE_FIXTURES="${out_dir}"
}

# External credential / hardware checks (never spoofed).
has_developer_id_cert() {
  if ! command -v security >/dev/null 2>&1; then
    return 1
  fi
  local ids
  ids="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  [[ "${ids}" == *"Developer ID Application"* ]]
}

has_notary_profile() {
  if [[ -z "${ANTROPIC_NOTARY_PROFILE:-}" ]]; then
    return 1
  fi
  if ! command -v xcrun >/dev/null 2>&1; then
    return 1
  fi
  xcrun notarytool history --keychain-profile "${ANTROPIC_NOTARY_PROFILE}" >/dev/null 2>&1
}

has_second_mac() {
  if [[ -z "${ANTROPIC_SECOND_MAC_SSH:-}" ]]; then
    return 1
  fi
  ssh -o BatchMode=yes -o ConnectTimeout=5 "${ANTROPIC_SECOND_MAC_SSH}" "uname -m" >/dev/null 2>&1
}

has_clean_quarantine_mac() {
  [[ -n "${ANTROPIC_CLEAN_MAC_VM:-}" || -n "${ANTROPIC_CLEAN_MAC_SSH:-}" ]]
}

# Invoke eval/runner in a standardized way; supports Rust binary, Python, Node, or shell runner.
invoke_eval_runner() {
  local runner
  runner="$(resolve_eval_runner)" || return 1
  case "${runner}" in
    *.py) python3 "${runner}" "$@" ;;
    *.mjs|*.js) node "${runner}" "$@" ;;
    *.sh) bash "${runner}" "$@" ;;
    *) "${runner}" "$@" ;;
  esac
}
