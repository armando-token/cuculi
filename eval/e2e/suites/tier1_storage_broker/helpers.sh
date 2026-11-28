#!/usr/bin/env bash
# Shared helpers for tier1_storage_broker opaque-box E2E suite.

_TB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export TB_SUITE_DIR="${_TB_DIR}"
export SQLITE_ORACLE="${E2E_ROOT}/lib/sqlite_oracle.py"
export HTTP_DOUBLES="${E2E_ROOT}/lib/http_doubles.mjs"
export FIXTURE_GEN="${E2E_ROOT}/fixtures/generate_fixtures.py"
export SDK_CONTRACT_CHECK="${TB_SUITE_DIR}/sdk_contract_check.mjs"

# Generate deterministic fixtures into a per-case directory.
# Usage: tb_gen_fixtures <kind:all|csv|deskpkg|vectors> [out_dir]
tb_gen_fixtures() {
  local kind="${1:-csv}"
  local out_dir="${2:-${E2E_CASE_DIR}/fixtures}"
  python3 "${FIXTURE_GEN}" --out-dir "${out_dir}" --kind "${kind}" >/dev/null
}

# Run sqlite_oracle.py and assert exit 0.
tb_oracle() {
  local out rc=0
  out="$(python3 "${SQLITE_ORACLE}" "$@" 2>&1)" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    emit_fail "ORACLE_FAILED ($*): ${out}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  printf '%s' "${out}"
}

# Run sqlite_oracle.py expecting non-zero exit (e.g., canary-scan catching an intentional leak).
tb_oracle_expect_fail() {
  local out rc=0
  out="$(python3 "${SQLITE_ORACLE}" "$@" 2>&1)" || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    emit_fail "ORACLE_UNEXPECTED_PASS ($*): ${out}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  printf '%s' "${out}"
}

# Run a command capturing clean stdout; fail if exit != 0 (including stderr in failure message).
tb_run_ok() {
  local err_file="${E2E_CASE_DIR}/last_cmd_stderr.log"
  local out rc=0
  out="$("$@" 2>"${err_file}")" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    local err_txt=""
    if [[ -f "${err_file}" ]]; then
      err_txt="$(cat "${err_file}")"
    fi
    emit_fail "CMD_FAILED (rc=${rc}): $* :: stdout=${out} stderr=${err_txt}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  printf '%s' "${out}"
}

# Run a command capturing stdout+stderr; fail if exit == 0.
tb_run_fail() {
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    emit_fail "CMD_UNEXPECTED_OK: $* :: ${out}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  printf '%s' "${out}"
}

# Start http_doubles.mjs in background, wait for READY line, set port var & track PID.
# Usage: tb_start_double <port_var> <log_path> <mode> [extra args...]
tb_start_double() {
  local port_var="${1:?port_var required}"
  local log_path="${2:?log_path required}"
  local mode="${3:?mode required}"
  shift 3
  local port
  port="$(alloc_port)"
  local ready_file="${E2E_CASE_DIR}/double_${mode}_${port}.ready"
  node "${HTTP_DOUBLES}" --mode "${mode}" --port "${port}" --log "${log_path}" "$@" >"${ready_file}" 2>&1 &
  local pid=$!
  track_pid "${pid}"

  local waited=0
  while [[ "${waited}" -lt 50 ]]; do
    if grep -q "READY mode=${mode}" "${ready_file}" 2>/dev/null; then
      eval "${port_var}=${port}"
      return 0
    fi
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      emit_inconclusive "HTTP double (${mode}) exited prematurely: $(cat "${ready_file}" 2>/dev/null || true)"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  emit_inconclusive "Timed out waiting for HTTP double (${mode}) on port ${port}"
  return 1
}

# Standard 3-row golden CSV path helper (after tb_gen_fixtures csv)
tb_app_db_path() {
  local install_id="${1:?install_id required}"
  printf '%s/apps/%s/data/app.sqlite' "${ANTROPIC_DATA_ROOT}" "${install_id}"
}

tb_registry_db_path() {
  printf '%s/registry.sqlite' "${ANTROPIC_DATA_ROOT}"
}

# Run sdk_contract_check.mjs using @antropic/sdk's jiti when entrypoint is TS, or node for compiled JS.
tb_run_sdk_check() {
  local jiti_bin="${ANTROPIC_SDK_PKG}/node_modules/.bin/jiti"
  if [[ -x "${jiti_bin}" ]]; then
    tb_run_ok "${jiti_bin}" "${SDK_CONTRACT_CHECK}" "$@"
  else
    tb_run_ok node --no-warnings --experimental-strip-types "${SDK_CONTRACT_CHECK}" "$@"
  fi
}
