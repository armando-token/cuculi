#!/usr/bin/env bash
# Shared opaque-box helpers for tier3_native_installer E2E suite.
# Compatible with macOS default Bash 3.2+.

if [[ "${_TIER3_HELPERS_LOADED:-0}" == "1" ]]; then
  return 0
fi
_TIER3_HELPERS_LOADED=1

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HTTP_DOUBLES_JS="${E2E_ROOT}/lib/http_doubles.mjs"
SQLITE_ORACLE_PY="${E2E_ROOT}/lib/sqlite_oracle.py"
FIXTURE_GEN_PY="${E2E_ROOT}/fixtures/generate_fixtures.py"
HOLDOUT_GEN_PY="${E2E_ROOT}/fixtures/holdout_gen.py"
STRESS_WORKER_PY="${SUITE_DIR}/stress_worker.py"

# Portable timeout runner (macOS lacks GNU timeout by default).
# Usage: run_with_timeout <seconds> <cmd...>
run_with_timeout() {
  local secs="${1:?timeout seconds required}"
  shift
  python3 - "${secs}" "$@" <<'PY'
import subprocess, sys
timeout_s = float(sys.argv[1])
cmd = sys.argv[2:]
try:
    p = subprocess.run(cmd, timeout=timeout_s)
    sys.exit(p.returncode)
except subprocess.TimeoutExpired:
    sys.stderr.write(f"TIMEOUT after {timeout_s}s: {' '.join(cmd)}\n")
    sys.exit(124)
PY
}

# Generate isolated fixtures for the active case.
# Usage: ensure_case_fixtures [all|csv|deskpkg|vectors]
ensure_case_fixtures() {
  local kind="${1:-all}"
  local fdir="${E2E_CASE_DIR}/fixtures"
  mkdir -p "${fdir}"
  python3 "${FIXTURE_GEN_PY}" --out-dir "${fdir}" --kind "${kind}" >/dev/null
  export E2E_CASE_FIXTURES="${fdir}"
}

# Start an out-of-process http_doubles.mjs server and capture its ephemeral port.
# Usage: start_http_double <mode> <log_file> [extra_args...] -> prints "<pid>:<port>"
start_http_double() {
  local mode="${1:?mode required}"
  local log_file="${2:?log_file required}"
  shift 2

  local ready_file="${E2E_CASE_DIR}/tmp/double_${mode}_$$_${RANDOM}.ready"
  mkdir -p "$(dirname "${ready_file}")" "$(dirname "${log_file}")"

  node "${HTTP_DOUBLES_JS}" --mode "${mode}" --port 0 --log "${log_file}" "$@" > "${ready_file}" 2>&1 &
  local pid=$!
  track_pid "${pid}"

  local port=""
  local waited=0
  while [[ "${waited}" -lt 50 ]]; do
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      echo "http_doubles (${mode}) exited prematurely: $(cat "${ready_file}" 2>/dev/null || true)" >&2
      return 1
    fi
    if [[ -f "${ready_file}" ]]; then
      port="$(sed -nE 's/^READY .*port=([0-9]+).*/\1/p' "${ready_file}" | head -n 1 || true)"
      if [[ -n "${port}" ]]; then
        printf '%s:%s' "${pid}" "${port}"
        return 0
      fi
    fi
    sleep 0.1
    waited=$((waited + 1))
  done

  echo "Timed out waiting for http_doubles (${mode}) READY line" >&2
  return 1
}

# Verify an egress-trap log recorded strictly 0 connections or HTTP requests.
assert_zero_egress_log() {
  local log_file="${1:?log_file required}"
  local msg="${2:-Zero external/loopback egress expected}"
  if [[ ! -f "${log_file}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  fi
  local count
  count="$(wc -l < "${log_file}" | tr -d '[:space:]')"
  if [[ "${count}" == "0" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "EGRESS_VIOLATION: ${msg} (observed ${count} events in ${log_file}: $(head -n 3 "${log_file}"))"
    return 1
  fi
}

# Verify a process RSS footprint in MiB is <= threshold.
# Usage: assert_pid_rss_le <pid> <max_mb> <label>
assert_pid_rss_le() {
  local pid="${1:?pid required}"
  local max_mb="${2:?max_mb required}"
  local label="${3:-process RSS}"
  local rss_kb
  rss_kb="$(ps -o rss= -p "${pid}" 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ -z "${rss_kb}" || ! "${rss_kb}" =~ ^[0-9]+$ ]]; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "RSS_MEASURE_FAILED: could not read RSS for pid ${pid} (${label})"
    return 1
  fi
  local rss_mb=$(( (rss_kb + 1023) / 1024 ))
  if [[ "${rss_mb}" -le "${max_mb}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "MEMORY_SLO_EXCEEDED: ${label} RSS ${rss_mb} MiB > ${max_mb} MiB"
    return 1
  fi
}

# Python sqlite_oracle wrappers
oracle_verify_pragmas() {
  assert_exit_zero python3 "${SQLITE_ORACLE_PY}" verify-pragmas "$@"
}

oracle_verify_schema() {
  assert_exit_zero python3 "${SQLITE_ORACLE_PY}" verify-schema "$@"
}

oracle_verify_totals() {
  assert_exit_zero python3 "${SQLITE_ORACLE_PY}" verify-totals "$@"
}

oracle_verify_backup() {
  assert_exit_zero python3 "${SQLITE_ORACLE_PY}" verify-backup "$@"
}

oracle_canary_scan() {
  assert_exit_zero python3 "${SQLITE_ORACLE_PY}" canary-scan "$@"
}

# Check whether live Ollama binary + at least one preloaded weight tag is present.
# Returns 0 if ready, 1 if missing (caller emits BLOCKED_ENV only after require_sut).
check_live_ollama_ready() {
  if ! command -v ollama >/dev/null 2>&1; then
    return 1
  fi
  local list_out=""
  list_out="$(run_with_timeout 5 ollama list 2>/dev/null || true)"
  if [[ -z "${list_out}" ]] || [[ "$(printf '%s\n' "${list_out}" | wc -l | tr -d '[:space:]')" -lt 2 ]]; then
    return 1
  fi
  return 0
}

# Check whether Developer ID signing + notarytool profile are configured for release gates.
check_release_notary_env() {
  if ! security find-identity -v -p codesigning 2>/dev/null | grep -q "Developer ID Application"; then
    return 1
  fi
  if [[ -z "${ANTROPIC_NOTARY_PROFILE:-}" ]]; then
    return 1
  fi
  return 0
}

# Record JSON metrics string safely for _emit_result
set_case_metrics() {
  export E2E_METRICS_JSON="${1}"
}
