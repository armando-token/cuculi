#!/usr/bin/env bash
# Opaque-box SUT artifact discovery for Antropic_Apps (cuculi).
# Resolves env overrides first, then canonical PROJECT.md workspace paths.
# Never stubs, fakes, or mocks missing binaries.

if [[ "${_E2E_SUT_DISCOVERY_SH_LOADED:-0}" == "1" ]]; then
  return 0
fi
_E2E_SUT_DISCOVERY_SH_LOADED=1

_SUT_DISC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${_SUT_DISC_DIR}/common.sh" ]]; then
  # shellcheck source=common.sh
  source "${_SUT_DISC_DIR}/common.sh"
fi

export E2E_ROOT="${E2E_ROOT:-$(cd "${_SUT_DISC_DIR}/.." && pwd)}"
export CUCULI_ROOT="${CUCULI_ROOT:-$(cd "${E2E_ROOT}/../.." && pwd)}"

_resolve_first_exec() {
  local p
  for p in "$@"; do
    if [[ -n "${p}" && -x "${p}" && -f "${p}" ]]; then
      printf '%s' "${p}"
      return 0
    fi
  done
  return 1
}

_resolve_first_dir() {
  local p
  for p in "$@"; do
    if [[ -n "${p}" && -d "${p}" ]]; then
      printf '%s' "${p}"
      return 0
    fi
  done
  return 1
}

_resolve_first_file() {
  local p
  for p in "$@"; do
    if [[ -n "${p}" && -f "${p}" ]]; then
      printf '%s' "${p}"
      return 0
    fi
  done
  return 1
}

discover_all_sut() {
  # Binary CLIs (prefer release if present, else debug, else aarch64-apple-darwin target)
  if [[ -z "${ANTROPIC_PKG_CLI:-}" ]]; then
    ANTROPIC_PKG_CLI="$(_resolve_first_exec \
      "${CUCULI_ROOT}/target/release/antropic-pkg" \
      "${CUCULI_ROOT}/target/debug/antropic-pkg" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/antropic-pkg" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-pkg" || true)"
  fi
  export ANTROPIC_PKG_CLI

  if [[ -z "${ANTROPIC_BROKER_CLI:-}" ]]; then
    ANTROPIC_BROKER_CLI="$(_resolve_first_exec \
      "${CUCULI_ROOT}/target/release/antropic-broker" \
      "${CUCULI_ROOT}/target/debug/antropic-broker" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/antropic-broker" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-broker" || true)"
  fi
  export ANTROPIC_BROKER_CLI

  if [[ -z "${ANTROPIC_INSTALLER_CLI:-}" ]]; then
    ANTROPIC_INSTALLER_CLI="$(_resolve_first_exec \
      "${CUCULI_ROOT}/target/release/antropic-installer" \
      "${CUCULI_ROOT}/target/debug/antropic-installer" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/antropic-installer" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-installer" || true)"
  fi
  export ANTROPIC_INSTALLER_CLI

  if [[ -z "${ANTROPIC_ROUTER_CLI:-}" ]]; then
    ANTROPIC_ROUTER_CLI="$(_resolve_first_exec \
      "${CUCULI_ROOT}/target/release/antropic-router" \
      "${CUCULI_ROOT}/target/debug/antropic-router" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/antropic-router" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-router" || true)"
  fi
  export ANTROPIC_ROUTER_CLI

  if [[ -z "${ANTROPIC_DESKTOP_E2E_BIN:-}" ]]; then
    ANTROPIC_DESKTOP_E2E_BIN="$(_resolve_first_exec \
      "${CUCULI_ROOT}/apps/desktop/src-tauri/target/aarch64-apple-darwin/debug/antropic-desktop" \
      "${CUCULI_ROOT}/apps/desktop/src-tauri/target/debug/antropic-desktop" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-desktop" \
      "${CUCULI_ROOT}/target/debug/antropic-desktop" \
      "${CUCULI_ROOT}/apps/desktop/src-tauri/target/debug/Studio.app/Contents/MacOS/antropic-desktop" || true)"
  fi
  export ANTROPIC_DESKTOP_E2E_BIN

  if [[ -z "${ANTROPIC_DESKTOP_RELEASE_APP:-}" ]]; then
    ANTROPIC_DESKTOP_RELEASE_APP="$(_resolve_first_dir \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/bundle/macos/Studio.app" \
      "${CUCULI_ROOT}/apps/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/Studio.app" \
      "${CUCULI_ROOT}/target/release/bundle/macos/Studio.app" \
      "${CUCULI_ROOT}/apps/desktop/src-tauri/target/release/bundle/macos/Studio.app" || true)"
  fi
  export ANTROPIC_DESKTOP_RELEASE_APP

  if [[ -z "${ANTROPIC_LAUNCHER_BIN:-}" ]]; then
    ANTROPIC_LAUNCHER_BIN="$(_resolve_first_exec \
      "${CUCULI_ROOT}/target/release/antropic-launcher" \
      "${CUCULI_ROOT}/target/debug/antropic-launcher" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/antropic-launcher" \
      "${CUCULI_ROOT}/target/aarch64-apple-darwin/debug/antropic-launcher" \
      "${ANTROPIC_DESKTOP_RELEASE_APP:+${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/Helpers/antropic-launcher}" || true)"
  fi
  export ANTROPIC_LAUNCHER_BIN

  if [[ -z "${ANTROPIC_STUDIO_DIST:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/apps/studio/dist/index.html" ]]; then
      ANTROPIC_STUDIO_DIST="${CUCULI_ROOT}/apps/studio/dist"
    else
      ANTROPIC_STUDIO_DIST=""
    fi
  fi
  export ANTROPIC_STUDIO_DIST

  if [[ -z "${ANTROPIC_STUDIO_BROWSER_DIST:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/apps/studio/dist-browser-fixture/index.html" ]]; then
      ANTROPIC_STUDIO_BROWSER_DIST="${CUCULI_ROOT}/apps/studio/dist-browser-fixture"
    else
      ANTROPIC_STUDIO_BROWSER_DIST=""
    fi
  fi
  export ANTROPIC_STUDIO_BROWSER_DIST

  if [[ -z "${ANTROPIC_TEMPLATE_CSV_DIR:-}" ]]; then
    ANTROPIC_TEMPLATE_CSV_DIR="$(_resolve_first_dir "${CUCULI_ROOT}/templates/csv-review" || true)"
  fi
  export ANTROPIC_TEMPLATE_CSV_DIR

  if [[ -z "${ANTROPIC_TEMPLATE_SRC_DIR:-}" ]]; then
    ANTROPIC_TEMPLATE_SRC_DIR="$(_resolve_first_dir "${CUCULI_ROOT}/templates/source-export" || true)"
  fi
  export ANTROPIC_TEMPLATE_SRC_DIR

  if [[ -z "${ANTROPIC_SDK_PKG:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/packages/sdk/package.json" ]]; then
      ANTROPIC_SDK_PKG="${CUCULI_ROOT}/packages/sdk"
    else
      ANTROPIC_SDK_PKG=""
    fi
  fi
  export ANTROPIC_SDK_PKG

  if [[ -z "${ANTROPIC_APPSPEC_PKG:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/packages/app-spec/package.json" ]]; then
      ANTROPIC_APPSPEC_PKG="${CUCULI_ROOT}/packages/app-spec"
    else
      ANTROPIC_APPSPEC_PKG=""
    fi
  fi
  export ANTROPIC_APPSPEC_PKG

  if [[ -z "${ANTROPIC_RENDERER_PKG:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/packages/renderer/package.json" ]]; then
      ANTROPIC_RENDERER_PKG="${CUCULI_ROOT}/packages/renderer"
    else
      ANTROPIC_RENDERER_PKG=""
    fi
  fi
  export ANTROPIC_RENDERER_PKG

  if [[ -z "${ANTROPIC_COMPONENT_REGISTRY_PKG:-}" ]]; then
    if [[ -f "${CUCULI_ROOT}/packages/component-registry/package.json" ]]; then
      ANTROPIC_COMPONENT_REGISTRY_PKG="${CUCULI_ROOT}/packages/component-registry"
    else
      ANTROPIC_COMPONENT_REGISTRY_PKG=""
    fi
  fi
  export ANTROPIC_COMPONENT_REGISTRY_PKG

  if [[ -z "${ANTROPIC_EVAL_RUNNER:-}" ]]; then
    ANTROPIC_EVAL_RUNNER="$(_resolve_first_dir "${CUCULI_ROOT}/eval/runner" || true)"
  fi
  export ANTROPIC_EVAL_RUNNER

  if [[ -z "${ANTROPIC_RELEASE_DIR:-}" ]]; then
    ANTROPIC_RELEASE_DIR="$(_resolve_first_dir "${CUCULI_ROOT}/release" || true)"
  fi
  export ANTROPIC_RELEASE_DIR
}

_sut_var_for_name() {
  case "$1" in
    ANTROPIC_PKG_CLI|pkg_cli|antropic-pkg) echo "ANTROPIC_PKG_CLI" ;;
    ANTROPIC_BROKER_CLI|broker_cli|antropic-broker) echo "ANTROPIC_BROKER_CLI" ;;
    ANTROPIC_INSTALLER_CLI|installer_cli|antropic-installer) echo "ANTROPIC_INSTALLER_CLI" ;;
    ANTROPIC_ROUTER_CLI|router_cli|antropic-router) echo "ANTROPIC_ROUTER_CLI" ;;
    ANTROPIC_DESKTOP_E2E_BIN|desktop_e2e|antropic-desktop) echo "ANTROPIC_DESKTOP_E2E_BIN" ;;
    ANTROPIC_DESKTOP_RELEASE_APP|desktop_release|Studio.app) echo "ANTROPIC_DESKTOP_RELEASE_APP" ;;
    ANTROPIC_LAUNCHER_BIN|launcher|antropic-launcher) echo "ANTROPIC_LAUNCHER_BIN" ;;
    ANTROPIC_STUDIO_DIST|studio_dist) echo "ANTROPIC_STUDIO_DIST" ;;
    ANTROPIC_STUDIO_BROWSER_DIST|studio_browser_dist) echo "ANTROPIC_STUDIO_BROWSER_DIST" ;;
    ANTROPIC_TEMPLATE_CSV_DIR|template_csv|csv-review) echo "ANTROPIC_TEMPLATE_CSV_DIR" ;;
    ANTROPIC_TEMPLATE_SRC_DIR|template_src|source-export) echo "ANTROPIC_TEMPLATE_SRC_DIR" ;;
    ANTROPIC_SDK_PKG|sdk_pkg) echo "ANTROPIC_SDK_PKG" ;;
    ANTROPIC_APPSPEC_PKG|appspec_pkg) echo "ANTROPIC_APPSPEC_PKG" ;;
    ANTROPIC_RENDERER_PKG|renderer_pkg) echo "ANTROPIC_RENDERER_PKG" ;;
    ANTROPIC_COMPONENT_REGISTRY_PKG|component_registry_pkg) echo "ANTROPIC_COMPONENT_REGISTRY_PKG" ;;
    ANTROPIC_EVAL_RUNNER|eval_runner) echo "ANTROPIC_EVAL_RUNNER" ;;
    ANTROPIC_RELEASE_DIR|release_dir) echo "ANTROPIC_RELEASE_DIR" ;;
    *) echo "$1" ;;
  esac
}

_sut_expected_hint() {
  case "$1" in
    ANTROPIC_PKG_CLI) echo "${CUCULI_ROOT}/target/{release,debug}/antropic-pkg" ;;
    ANTROPIC_BROKER_CLI) echo "${CUCULI_ROOT}/target/{release,debug}/antropic-broker" ;;
    ANTROPIC_INSTALLER_CLI) echo "${CUCULI_ROOT}/target/{release,debug}/antropic-installer" ;;
    ANTROPIC_ROUTER_CLI) echo "${CUCULI_ROOT}/target/{release,debug}/antropic-router" ;;
    ANTROPIC_DESKTOP_E2E_BIN) echo "${CUCULI_ROOT}/apps/desktop/src-tauri/target/debug/antropic-desktop" ;;
    ANTROPIC_DESKTOP_RELEASE_APP) echo "${CUCULI_ROOT}/target/aarch64-apple-darwin/release/bundle/macos/Studio.app" ;;
    ANTROPIC_LAUNCHER_BIN) echo "${CUCULI_ROOT}/target/{release,debug}/antropic-launcher" ;;
    ANTROPIC_STUDIO_DIST) echo "${CUCULI_ROOT}/apps/studio/dist/index.html" ;;
    ANTROPIC_STUDIO_BROWSER_DIST) echo "${CUCULI_ROOT}/apps/studio/dist-browser-fixture/index.html" ;;
    ANTROPIC_TEMPLATE_CSV_DIR) echo "${CUCULI_ROOT}/templates/csv-review" ;;
    ANTROPIC_TEMPLATE_SRC_DIR) echo "${CUCULI_ROOT}/templates/source-export" ;;
    ANTROPIC_SDK_PKG) echo "${CUCULI_ROOT}/packages/sdk/package.json" ;;
    ANTROPIC_APPSPEC_PKG) echo "${CUCULI_ROOT}/packages/app-spec/package.json" ;;
    ANTROPIC_RENDERER_PKG) echo "${CUCULI_ROOT}/packages/renderer/package.json" ;;
    ANTROPIC_COMPONENT_REGISTRY_PKG) echo "${CUCULI_ROOT}/packages/component-registry/package.json" ;;
    ANTROPIC_EVAL_RUNNER) echo "${CUCULI_ROOT}/eval/runner" ;;
    ANTROPIC_RELEASE_DIR) echo "${CUCULI_ROOT}/release" ;;
    *) echo "unknown" ;;
  esac
}

# Require one or more SUT artifacts. Fails explicitly with FAIL: SUT_MISSING if absent.
require_sut() {
  discover_all_sut
  local item var_name val hint ok
  for item in "$@"; do
    var_name="$(_sut_var_for_name "${item}")"
    eval "val=\${${var_name}:-}"
    ok=0

    case "${var_name}" in
      ANTROPIC_PKG_CLI|ANTROPIC_BROKER_CLI|ANTROPIC_INSTALLER_CLI|ANTROPIC_ROUTER_CLI|ANTROPIC_DESKTOP_E2E_BIN|ANTROPIC_LAUNCHER_BIN)
        if [[ -n "${val}" && -x "${val}" && -f "${val}" ]]; then
          ok=1
        fi
        ;;
      ANTROPIC_STUDIO_DIST|ANTROPIC_STUDIO_BROWSER_DIST)
        if [[ -n "${val}" && -f "${val}/index.html" ]]; then
          ok=1
        fi
        ;;
      ANTROPIC_SDK_PKG|ANTROPIC_APPSPEC_PKG|ANTROPIC_RENDERER_PKG|ANTROPIC_COMPONENT_REGISTRY_PKG)
        if [[ -n "${val}" && -f "${val}/package.json" ]]; then
          ok=1
        fi
        ;;
      ANTROPIC_DESKTOP_RELEASE_APP|ANTROPIC_TEMPLATE_CSV_DIR|ANTROPIC_TEMPLATE_SRC_DIR|ANTROPIC_EVAL_RUNNER|ANTROPIC_RELEASE_DIR)
        if [[ -n "${val}" && -d "${val}" ]]; then
          ok=1
        fi
        ;;
      *)
        if [[ -n "${val}" && -e "${val}" ]]; then
          ok=1
        fi
        ;;
    esac

    if [[ "${ok}" != "1" ]]; then
      hint="$(_sut_expected_hint "${var_name}")"
      emit_fail "SUT_MISSING: ${var_name} is missing or invalid (resolved='${val}', expected='${hint}')"
      return 1
    fi
  done
  return 0
}

# Auto-populate on source
discover_all_sut
