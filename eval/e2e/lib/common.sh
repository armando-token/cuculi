#!/usr/bin/env bash
# Shared E2E isolation, keychain, port allocation, process tracking, emitters, and assertions.
# Compatible with macOS default Bash 3.2+.

if [[ "${_E2E_COMMON_SH_LOADED:-0}" == "1" ]]; then
  return 0
fi
_E2E_COMMON_SH_LOADED=1

# Preserve original HOME for toolchain/browser caches before per-case HOME override.
if [[ -z "${E2E_ORIG_HOME:-}" ]]; then
  export E2E_ORIG_HOME="${HOME}"
fi

# Ensure Rust, Node, and local binaries are on PATH in non-interactive shells.
export PATH="${E2E_ORIG_HOME}/.cargo/bin:${E2E_ORIG_HOME}/.local/bin:${PATH}"

# Preserve Cargo/Rustup/Playwright paths across HOME isolation.
export CARGO_HOME="${CARGO_HOME:-${E2E_ORIG_HOME}/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-${E2E_ORIG_HOME}/.rustup}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-${E2E_ORIG_HOME}/Library/Caches/ms-playwright}"

# Preserve Corepack cache & disable interactive download prompts across HOME isolation.
if [[ -z "${COREPACK_HOME:-}" ]]; then
  if [[ -d "${E2E_ORIG_HOME}/.cache/node/corepack" ]]; then
    export COREPACK_HOME="${E2E_ORIG_HOME}/.cache/node/corepack"
  elif [[ -d "${E2E_ORIG_HOME}/Library/Caches/node/corepack" ]]; then
    export COREPACK_HOME="${E2E_ORIG_HOME}/Library/Caches/node/corepack"
  else
    export COREPACK_HOME="${E2E_ORIG_HOME}/.cache/node/corepack"
  fi
else
  export COREPACK_HOME
fi
export COREPACK_ENABLE_DOWNLOAD_PROMPT="${COREPACK_ENABLE_DOWNLOAD_PROMPT:-0}"

# Resolve CUCULI_ROOT and E2E_ROOT if not already set.
_COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export E2E_ROOT="${E2E_ROOT:-$(cd "${_COMMON_DIR}/.." && pwd)}"
export CUCULI_ROOT="${CUCULI_ROOT:-$(cd "${E2E_ROOT}/../.." && pwd)}"

# Runtime state variables (per case)
E2E_CASE_ID="${E2E_CASE_ID:-}"
E2E_RUN_ID="${E2E_RUN_ID:-}"
E2E_RUN_DIR="${E2E_RUN_DIR:-}"
E2E_CASE_DIR="${E2E_CASE_DIR:-}"
E2E_PIDS_FILE="${E2E_PIDS_FILE:-}"
E2E_RESULT_FILE="${E2E_RESULT_FILE:-}"
E2E_KEYCHAIN_PATH="${E2E_KEYCHAIN_PATH:-}"
E2E_ORIG_KEYCHAINS_FILE="${E2E_ORIG_KEYCHAINS_FILE:-}"
E2E_ORIG_DEFAULT_KEYCHAIN_FILE="${E2E_ORIG_DEFAULT_KEYCHAIN_FILE:-}"
E2E_CASE_STATUS="${E2E_CASE_STATUS:-}"
E2E_CASE_START_MS="${E2E_CASE_START_MS:-0}"
E2E_ASSERTIONS_PASSED="${E2E_ASSERTIONS_PASSED:-0}"
E2E_ASSERTIONS_FAILED="${E2E_ASSERTIONS_FAILED:-0}"
E2E_KEEP_TMP="${E2E_KEEP_TMP:-0}"
E2E_CLEANUP_REGISTERED="${E2E_CLEANUP_REGISTERED:-0}"

_e2e_now_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

_e2e_now_iso() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

# Initialize per-case isolated directories and env vars.
# Usage: init_case_env <case_id> [run_id]
init_case_env() {
  local case_id="${1:?case_id is required}"
  local run_id="${2:-${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)_$$}}"

  export E2E_CASE_ID="${case_id}"
  export E2E_RUN_ID="${run_id}"
  export E2E_RUN_DIR="${E2E_RUN_DIR:-${CUCULI_ROOT}/artifacts/e2e/${E2E_RUN_ID}}"
  export E2E_CASE_DIR="${E2E_RUN_DIR}/${case_id}"

  mkdir -p "${E2E_CASE_DIR}"
  export HOME="${E2E_CASE_DIR}/home"
  export ANTROPIC_DATA_ROOT="${E2E_CASE_DIR}/data_root"
  export TMPDIR="${E2E_CASE_DIR}/tmp"
  export XDG_CONFIG_HOME="${E2E_CASE_DIR}/xdg_config"
  export XDG_DATA_HOME="${E2E_CASE_DIR}/xdg_data"
  export E2E_PIDS_FILE="${E2E_CASE_DIR}/pids.list"
  export E2E_RESULT_FILE="${E2E_CASE_DIR}/result.json"
  export E2E_KEYCHAIN_PATH="${E2E_CASE_DIR}/e2e.keychain-db"
  export E2E_ORIG_KEYCHAINS_FILE="${E2E_CASE_DIR}/orig_keychains.list"
  export E2E_ORIG_DEFAULT_KEYCHAIN_FILE="${E2E_CASE_DIR}/orig_default_keychain.txt"

  mkdir -p \
    "${HOME}/Library/Application Support" \
    "${HOME}/Applications" \
    "${ANTROPIC_DATA_ROOT}" \
    "${TMPDIR}" \
    "${XDG_CONFIG_HOME}" \
    "${XDG_DATA_HOME}"

  : > "${E2E_PIDS_FILE}"
  E2E_CASE_STATUS=""
  E2E_CASE_START_MS="$(_e2e_now_ms)"
  E2E_ASSERTIONS_PASSED=0
  E2E_ASSERTIONS_FAILED=0

  if [[ "${E2E_CLEANUP_REGISTERED}" != "1" ]]; then
    trap cleanup EXIT INT TERM
    E2E_CLEANUP_REGISTERED=1
  fi
}

# Allocate an ephemeral TCP port bound to 127.0.0.1.
alloc_port() {
  python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
'
}

# Create and activate an isolated temporary macOS keychain for this case.
# Original user keychain search list and default keychain are saved and restored by restore_keychains().
create_isolated_keychain() {
  local password="${1:-e2e-isolated-keychain-pw}"
  if [[ -z "${E2E_CASE_DIR:-}" ]]; then
    echo "create_isolated_keychain: E2E_CASE_DIR is not set (call init_case_env first)" >&2
    return 1
  fi

  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "create_isolated_keychain: macOS required" >&2
    return 1
  fi

  # Snapshot original user keychain search list & default keychain only once.
  if [[ ! -f "${E2E_ORIG_KEYCHAINS_FILE}" ]]; then
    security list-keychains -d user | sed -E 's/^[[:space:]]*"?([^"]*)"?[[:space:]]*$/\1/' | awk 'NF' > "${E2E_ORIG_KEYCHAINS_FILE}"
  fi
  if [[ ! -f "${E2E_ORIG_DEFAULT_KEYCHAIN_FILE}" ]]; then
    security default-keychain -d user 2>/dev/null | sed -E 's/^[[:space:]]*"?([^"]*)"?[[:space:]]*$/\1/' | awk 'NF' > "${E2E_ORIG_DEFAULT_KEYCHAIN_FILE}" || true
  fi

  if [[ -f "${E2E_KEYCHAIN_PATH}" ]]; then
    security delete-keychain "${E2E_KEYCHAIN_PATH}" >/dev/null 2>&1 || rm -f "${E2E_KEYCHAIN_PATH}"
  fi

  security create-keychain -p "${password}" "${E2E_KEYCHAIN_PATH}"
  security set-keychain-settings -lut 3600 "${E2E_KEYCHAIN_PATH}"
  security unlock-keychain -p "${password}" "${E2E_KEYCHAIN_PATH}"

  # Put isolated keychain first in user search list and make it default for this test.
  local kc_args=()
  kc_args+=("${E2E_KEYCHAIN_PATH}")
  while IFS= read -r line; do
    if [[ -n "${line}" && "${line}" != "${E2E_KEYCHAIN_PATH}" ]]; then
      kc_args+=("${line}")
    fi
  done < "${E2E_ORIG_KEYCHAINS_FILE}"

  security list-keychains -d user -s "${kc_args[@]}"
  security default-keychain -d user -s "${E2E_KEYCHAIN_PATH}"
  export E2E_KEYCHAIN_ACTIVE=1
}

# Restore original user keychain search list & delete isolated keychain.
restore_keychains() {
  if [[ "$(uname -s)" != "Darwin" ]]; then
    return 0
  fi

  if [[ -n "${E2E_ORIG_KEYCHAINS_FILE:-}" && -f "${E2E_ORIG_KEYCHAINS_FILE}" ]]; then
    local orig_args=()
    while IFS= read -r line; do
      if [[ -n "${line}" && "${line}" != "${E2E_KEYCHAIN_PATH:-}" ]]; then
        orig_args+=("${line}")
      fi
    done < "${E2E_ORIG_KEYCHAINS_FILE}"
    if [[ "${#orig_args[@]}" -gt 0 ]]; then
      security list-keychains -d user -s "${orig_args[@]}" >/dev/null 2>&1 || true
    fi
  fi

  if [[ -n "${E2E_ORIG_DEFAULT_KEYCHAIN_FILE:-}" && -f "${E2E_ORIG_DEFAULT_KEYCHAIN_FILE}" ]]; then
    local orig_def
    orig_def="$(head -n 1 "${E2E_ORIG_DEFAULT_KEYCHAIN_FILE}" || true)"
    if [[ -n "${orig_def}" ]]; then
      security default-keychain -d user -s "${orig_def}" >/dev/null 2>&1 || true
    fi
  fi

  if [[ -n "${E2E_KEYCHAIN_PATH:-}" && -f "${E2E_KEYCHAIN_PATH}" ]]; then
    security delete-keychain "${E2E_KEYCHAIN_PATH}" >/dev/null 2>&1 || rm -f "${E2E_KEYCHAIN_PATH}"
  fi
  export E2E_KEYCHAIN_ACTIVE=0
}

# Record a background PID for guaranteed cleanup.
track_pid() {
  local pid="${1:?pid required}"
  if [[ -n "${E2E_PIDS_FILE:-}" ]]; then
    echo "${pid}" >> "${E2E_PIDS_FILE}"
  fi
}

# Terminate tracked processes and restore keychains.
# Temp directory pruning is controlled by E2E_AUTO_PRUNE_CASE_DIR=1 and E2E_KEEP_TMP=0.
cleanup() {
  local exit_code=$?

  if [[ -n "${E2E_PIDS_FILE:-}" && -f "${E2E_PIDS_FILE}" ]]; then
    local pid
    while IFS= read -r pid; do
      [[ -z "${pid}" ]] && continue
      if kill -0 "${pid}" >/dev/null 2>&1; then
        # Attempt process group first, then direct PID
        kill -TERM "-${pid}" >/dev/null 2>&1 || kill -TERM "${pid}" >/dev/null 2>&1 || true
      fi
    done < "${E2E_PIDS_FILE}"

    sleep 0.2

    while IFS= read -r pid; do
      [[ -z "${pid}" ]] && continue
      if kill -0 "${pid}" >/dev/null 2>&1; then
        kill -KILL "-${pid}" >/dev/null 2>&1 || kill -KILL "${pid}" >/dev/null 2>&1 || true
      fi
    done < "${E2E_PIDS_FILE}"
  fi

  if [[ -n "${E2E_CASE_DIR:-}" ]]; then
    # Sweep any stray processes referencing this isolated CASE_DIR (e.g., detached WebKit/host helpers)
    pkill -TERM -f "${E2E_CASE_DIR}" >/dev/null 2>&1 || true
  fi

  restore_keychains

  if [[ "${E2E_AUTO_PRUNE_CASE_DIR:-0}" == "1" && "${E2E_KEEP_TMP:-0}" != "1" && "${E2E_CASE_STATUS:-}" == "PASS" ]]; then
    if [[ -n "${E2E_CASE_DIR:-}" && -d "${E2E_CASE_DIR}" ]]; then
      rm -rf "${E2E_CASE_DIR}/home" "${E2E_CASE_DIR}/data_root" "${E2E_CASE_DIR}/tmp" "${E2E_CASE_DIR}/xdg_config" "${E2E_CASE_DIR}/xdg_data"
    fi
  fi

  return "${exit_code}"
}

# Internal structured result writer.
_emit_result() {
  local status="${1:?status required}"
  local message="${2:-}"
  local now_ms duration_ms
  now_ms="$(_e2e_now_ms)"
  if [[ "${E2E_CASE_START_MS:-0}" -gt 0 ]]; then
    duration_ms=$((now_ms - E2E_CASE_START_MS))
  else
    duration_ms=0
  fi

  export E2E_CASE_STATUS="${status}"

  if [[ -n "${E2E_RESULT_FILE:-}" ]]; then
    python3 - "${E2E_RESULT_FILE}" "${E2E_CASE_ID:-unknown}" "${status}" "${duration_ms}" "${message}" "${E2E_ASSERTIONS_PASSED:-0}" "${E2E_ASSERTIONS_FAILED:-0}" "${E2E_METRICS_JSON:-}" <<'PY'
import json, sys, datetime
out_path, case_id, status, dur_ms, msg, passed, failed, metrics_raw = sys.argv[1:9]
metrics = {}
if metrics_raw:
    try:
        metrics = json.loads(metrics_raw)
    except Exception:
        metrics = {"raw_metrics": metrics_raw}

payload = {
    "case_id": case_id,
    "status": status,
    "duration_ms": int(dur_ms),
    "message": msg,
    "assertions_passed": int(passed),
    "assertions_failed": int(failed),
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "metrics": metrics,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
PY
  fi

  echo "E2E_RESULT|${E2E_CASE_ID:-unknown}|${status}|${duration_ms}|${message}"
}

emit_pass() {
  local msg="${1:-OK}"
  _emit_result "PASS" "${msg}"
}

emit_fail() {
  local msg="${1:-Assertion or runtime failure}"
  _emit_result "FAIL" "${msg}" >&2
}

emit_inconclusive() {
  local msg="${1:-Harness dependency missing or timeout}"
  _emit_result "INCONCLUSIVE" "${msg}" >&2
}

emit_blocked_env() {
  local msg="${1:-External hardware or credential gate missing}"
  _emit_result "BLOCKED_ENV" "${msg}" >&2
}

# Assertion helpers (never swallow failures).
assert_eq() {
  local expected="${1}"
  local actual="${2}"
  local msg="${3:-Values should be equal}"
  if [[ "${expected}" == "${actual}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_EQ_FAILED: ${msg} (expected='${expected}', actual='${actual}')"
    return 1
  fi
}

assert_ne() {
  local unexpected="${1}"
  local actual="${2}"
  local msg="${3:-Values should differ}"
  if [[ "${unexpected}" != "${actual}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_NE_FAILED: ${msg} (unexpected='${unexpected}', actual='${actual}')"
    return 1
  fi
}

assert_contains() {
  local haystack="${1}"
  local needle="${2}"
  local msg="${3:-Output should contain expected substring}"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_CONTAINS_FAILED: ${msg} (missing='${needle}')"
    return 1
  fi
}

assert_not_contains() {
  local haystack="${1}"
  local needle="${2}"
  local msg="${3:-Output must not contain forbidden substring}"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_NOT_CONTAINS_FAILED: ${msg} (found forbidden='${needle}')"
    return 1
  fi
}

assert_file_exists() {
  local path="${1}"
  local msg="${2:-File should exist}"
  if [[ -e "${path}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_FILE_EXISTS_FAILED: ${msg} (missing='${path}')"
    return 1
  fi
}

assert_exit_zero() {
  local rc=0
  "$@" || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_EXIT_ZERO_FAILED: command exited with ${rc}: $*"
    return 1
  fi
}

assert_exit_nonzero() {
  local rc=0
  "$@" || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_EXIT_NONZERO_FAILED: command unexpectedly exited 0: $*"
    return 1
  fi
}

# Usage: assert_json_jq <file_or_json_string> <jq_expr> [expected_value] [message]
# Uses jq if available, or falls back to python3 json evaluator for simple dot paths when jq absent.
assert_json_jq() {
  local target="${1:?json file or string required}"
  local expr="${2:?jq expression required}"
  local expected="${3:-__ANY_NON_EMPTY__}"
  local msg="${4:-JSON assertion}"

  if ! command -v jq >/dev/null 2>&1; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_inconclusive "HARNESS_DEP_MISSING: jq is required for assert_json_jq"
    return 1
  fi

  local actual=""
  local jq_rc=0
  if [[ -f "${target}" ]]; then
    actual="$(jq -r "${expr}" "${target}" 2>&1)" || jq_rc=$?
  else
    actual="$(printf '%s' "${target}" | jq -r "${expr}" 2>&1)" || jq_rc=$?
  fi

  if [[ "${jq_rc}" -ne 0 ]]; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_JSON_JQ_ERROR: ${msg} (expr='${expr}', err='${actual}')"
    return 1
  fi

  if [[ "${expected}" == "__ANY_NON_EMPTY__" ]]; then
    if [[ -n "${actual}" && "${actual}" != "null" ]]; then
      E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
      return 0
    else
      E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
      emit_fail "ASSERT_JSON_JQ_FAILED: ${msg} (expr='${expr}' evaluated to empty/null)"
      return 1
    fi
  elif [[ "${actual}" == "${expected}" ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
    return 0
  else
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_JSON_JQ_FAILED: ${msg} (expr='${expr}', expected='${expected}', actual='${actual}')"
    return 1
  fi
}

# Check that package.json defines <script_name> and it is NOT a BLOCKED: stub.
# Must be called directly (never wrapped inside assert_exit_nonzero).
check_root_script_ready() {
  local script_name="${1:?script name required}"
  local script_cmd
  script_cmd="$(python3 - "${CUCULI_ROOT}/package.json" "${script_name}" <<'PY'
import json, os, sys
if not os.path.isfile(sys.argv[1]):
    sys.exit(0)
with open(sys.argv[1], "r", encoding="utf-8") as f:
    pkg = json.load(f)
print(pkg.get("scripts", {}).get(sys.argv[2], ""))
PY
)"
  if [[ -z "${script_cmd}" ]]; then
    emit_fail "SUT_MISSING: root package.json missing script '${script_name}'"
    return 1
  fi
  if [[ "${script_cmd}" == *"BLOCKED:"* ]]; then
    emit_fail "SUT_MISSING: root script '${script_name}' is not implemented yet (${script_cmd})"
    return 1
  fi
  return 0
}

run_root_script_checked() {
  local script_name="${1:?script name required}"
  shift
  check_root_script_ready "${script_name}" || return 1
  if [[ $# -gt 0 ]]; then
    (cd "${CUCULI_ROOT}" && pnpm run "${script_name}" -- "$@")
  else
    (cd "${CUCULI_ROOT}" && pnpm run "${script_name}")
  fi
}

# Execute a root pnpm script expecting domain rejection (non-zero exit + expected regex).
# Rejects missing/stubbed scripts as SUT_MISSING and rejects Corepack/pnpm infra crashes.
run_root_script_expect_fail() {
  local script_name="${1:?script name required}"
  local expected_regex="${2:?expected_regex required}"
  shift 2
  check_root_script_ready "${script_name}" || return 1
  local out="" rc=0
  if [[ $# -gt 0 ]]; then
    out="$(cd "${CUCULI_ROOT}" && pnpm run "${script_name}" -- "$@" 2>&1)" || rc=$?
  else
    out="$(cd "${CUCULI_ROOT}" && pnpm run "${script_name}" 2>&1)" || rc=$?
  fi
  if [[ "${rc}" -eq 0 ]]; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_EXIT_NONZERO_FAILED: pnpm run ${script_name} unexpectedly exited 0"
    return 1
  fi
  if printf '%s' "${out}" | grep -qE 'ERR_PNPM_NO_SCRIPT|Cannot find module|COREPACK|Corepack|BLOCKED:'; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "HARNESS_OR_SUT_BROKEN: pnpm run ${script_name} failed due to infra/stub error rather than domain rejection: ${out}"
    return 1
  fi
  if ! printf '%s' "${out}" | grep -qiE "${expected_regex}"; then
    E2E_ASSERTIONS_FAILED=$((E2E_ASSERTIONS_FAILED + 1))
    emit_fail "ASSERT_ERROR_MATCH_FAILED: pnpm run ${script_name} exited ${rc} without matching /${expected_regex}/i: ${out}"
    return 1
  fi
  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  return 0
}
