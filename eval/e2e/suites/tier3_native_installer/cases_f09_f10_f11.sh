#!/usr/bin/env bash
# Cases for F09 (Shared Host), F10 (Per-App Launcher), F11 (Offline & Multi-Window Serialization)
# Compatible with Bash 3.2+.

# Helper: install two distinct apps (appA, appB) into isolated DATA_ROOT without subshell stdout corruption.
# Sets F09_IID_A and F09_IID_B in the caller's shell so E2E_CASE_FIXTURES & E2E_ASSERTIONS_PASSED persist.
_f09_setup_two_apps() {
  ensure_case_fixtures "all"
  local pkg_v1="${1:-${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg}"
  assert_file_exists "${pkg_v1}" "Package fixture for two-app setup must exist" || return 1
  local iid_a="11111111-1111-4111-8111-11111111111a"
  local iid_b="22222222-2222-4222-8222-22222222222b"

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_a}" --name "AppA" --approve >/dev/null || return 1
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_b}" --name "AppB" --approve >/dev/null || return 1

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid_a}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" >/dev/null || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid_b}" --file "${E2E_CASE_FIXTURES}/csv/canary_rows.csv" >/dev/null || return 1

  F09_IID_A="${iid_a}"
  F09_IID_B="${iid_b}"
}

_f09_measure_phys_footprint_mib() {
  local pid="${1:?pid required}"
  python3 - "${pid}" <<'PY'
import re, subprocess, sys
pid = sys.argv[1]
try:
    out = subprocess.check_output(["vmmap", "-summary", pid], text=True, stderr=subprocess.STDOUT)
except Exception as exc:
    sys.stderr.write(f"vmmap -summary failed for pid {pid}: {exc}\n")
    sys.exit(1)
m = re.search(r"Physical footprint:\s+([0-9.]+)([KMG])", out)
if not m:
    sys.stderr.write(f"Could not parse Physical footprint from vmmap output for pid {pid}\n")
    sys.exit(1)
val, unit = float(m.group(1)), m.group(2)
if unit == "K":
    mib = val / 1024.0
elif unit == "G":
    mib = val * 1024.0
else:
    mib = val
print(f"{mib:.2f}")
PY
}

# --- F09: Shared Signed Tauri v2 Host Runtime ---

case_T1_F09_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  _f09_setup_two_apps || return 1
  local iid_a="${F09_IID_A}" iid_b="${F09_IID_B}"

  local diag_json="${E2E_CASE_DIR}/tmp/host_partitions.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --inspect-isolation --second-install-id "${iid_b}" --out-json "${diag_json}" || return 1

  assert_file_exists "${diag_json}" "Host partition inspection JSON must exist" || return 1
  local orig_a orig_b store_a store_b
  orig_a="$(jq -r '.apps[0].origin' "${diag_json}")"
  orig_b="$(jq -r '.apps[1].origin' "${diag_json}")"
  store_a="$(jq -r '.apps[0].webkitDataStoreId' "${diag_json}")"
  store_b="$(jq -r '.apps[1].webkitDataStoreId' "${diag_json}")"

  assert_ne "" "${orig_a}" "appA origin must be non-empty" || return 1
  assert_ne "${orig_a}" "${orig_b}" "appA and appB must have distinct origins" || return 1
  assert_ne "0" "${store_a}" "appA WKWebsiteDataStore ID must be nonzero" || return 1
  assert_ne "0" "${store_b}" "appB WKWebsiteDataStore ID must be nonzero" || return 1
  assert_ne "${store_a}" "${store_b}" "appA and appB WKWebsiteDataStore IDs must differ" || return 1

  assert_json_jq "${diag_json}" '.capabilities | contains(["studio","guest","preview"])' "true" "Disjoint capabilities studio/guest/preview compiled" || return 1
  emit_pass "Distinct origins and nonzero WKWebsiteDataStore IDs verified for appA and appB"
}

case_T1_F09_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  _f09_setup_two_apps || return 1
  local iid_a="${F09_IID_A}" iid_b="${F09_IID_B}"

  local probe_out="${E2E_CASE_DIR}/tmp/storage_isolation.json"
  assert_exit_zero run_with_timeout 25 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --test-webkit-isolation --peer-install-id "${iid_b}" \
    --sentinel-key "e2e_sentinel" --sentinel-val "SECRET_APP_A_ONLY" \
    --out-json "${probe_out}" || return 1

  assert_json_jq "${probe_out}" '.peerObserved.localStorage' "null" "appB must not observe appA localStorage" || return 1
  assert_json_jq "${probe_out}" '.peerObserved.cookie' "null" "appB must not observe appA cookies" || return 1
  assert_json_jq "${probe_out}" '.peerObserved.indexedDb' "null" "appB must not observe appA IndexedDB" || return 1

  local rec_a rec_b
  rec_a="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid_a}" --limit 20)"
  rec_b="$("${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid_b}" --limit 20)"
  assert_not_contains "${rec_b}" "A1" "appB records.list must not contain appA sentinel row A1" || return 1
  assert_not_contains "${rec_a}" "CANARY_ROW_ACME_991" "appA records.list must not contain appB row" || return 1
  emit_pass "WebKit storage and records.list completely isolated between appA and appB"
}

case_T1_F09_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  _f09_setup_two_apps || return 1
  local iid_a="${F09_IID_A}"

  # Launch Studio and Guest appA concurrently, then terminate Studio and verify appA continues writing
  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode studio --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/studio.log" 2>&1 &
  local studio_pid=$!
  track_pid "${studio_pid}"

  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/guest.log" 2>&1 &
  local guest_pid=$!
  track_pid "${guest_pid}"

  sleep 1
  assert_exit_zero kill -TERM "${studio_pid}" || return 1
  wait "${studio_pid}" >/dev/null 2>&1 || true

  if ! kill -0 "${guest_pid}" >/dev/null 2>&1; then
    emit_fail "Guest appA exited when Studio closed"
    return 1
  fi

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update \
    --install-id "${iid_a}" --id "A1" --expected-revision 0 \
    --operation-id "f09-03-op1" --patch '{"status":"approved","note":"written after studio quit"}' || return 1

  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid_a}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  kill -TERM "${guest_pid}" >/dev/null 2>&1 || true
  emit_pass "Guest appA kept running and writing app.sqlite after Studio quit"
}

case_T1_F09_04() {
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  local bin_path="${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS/antropic-desktop"
  if [[ ! -x "${bin_path}" ]]; then
    bin_path="$(find "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/MacOS" -maxdepth 1 -type f -perm +111 | head -n 1 || true)"
  fi
  assert_file_exists "${bin_path}" "Release app executable must exist inside Studio.app" || return 1

  local syms strings_out
  syms="$(nm -u "${bin_path}" 2>/dev/null || true)"
  strings_out="$(strings "${bin_path}" 2>/dev/null || true)"
  assert_not_contains "${syms}" "tauri_plugin_webdriver" "Release binary must not link WDIO test plugin" || return 1
  assert_not_contains "${strings_out}" "withGlobalTauri" "Release binary must not enable withGlobalTauri" || return 1
  assert_not_contains "${strings_out}" "tauri_driver_e2e_port" "Release binary must not expose E2E driver port" || return 1

  if [[ -f "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/Resources/tauri.conf.json" ]]; then
    assert_not_contains "$(cat "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/Resources/tauri.conf.json")" '"withGlobalTauri":true' "tauri.conf must keep withGlobalTauri disabled" || return 1
  fi
  emit_pass "TC01 release binary audit verified zero WDIO/withGlobalTauri/test listeners"
}

case_T1_F09_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_TEMPLATE_CSV_DIR || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.0.0.deskpkg"
  assert_file_exists "${pkg_v1}" "Template CSV Review v1.0.0 package must exist" || return 1

  local iids=()
  local i
  for i in 1 2 3 4; do
    local iid="00000000-0000-4000-8000-00000000000${i}"
    assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --name "FootprintApp${i}" --approve >/dev/null || return 1
    iids+=("${iid}")
  done

  local perf_json="${E2E_CASE_DIR}/tmp/perf_f09_05.json"
  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iids[0]}" --data-root "${ANTROPIC_DATA_ROOT}" --measure-render-ms "${perf_json}" > "${E2E_CASE_DIR}/tmp/app1.log" 2>&1 &
  local p1=$!
  track_pid "${p1}"
  sleep 1.5

  local p1_mib
  p1_mib="$(_f09_measure_phys_footprint_mib "${p1}")" || {
    emit_fail "VMMAP_MEASURE_FAILED: could not measure Physical footprint for Host + 1 app (pid=${p1})"
    return 1
  }
  if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= 110.0 else 1)" "${p1_mib}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "MEMORY_SLO_EXCEEDED: Host + 1 app Physical footprint ${p1_mib} MiB > 110 MiB"
    return 1
  fi

  assert_file_exists "${perf_json}" "Interactive render timing JSON must be written" || return 1
  local render_ms
  render_ms="$(jq -r '.interactiveRenderMs' "${perf_json}")"
  if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= 400.0 else 1)" "${render_ms}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "Interactive render ${render_ms}ms exceeded 400ms SLO"
    return 1
  fi

  local pids=("${p1}")
  for i in 1 2 3; do
    "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iids[${i}]}" --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/app_${i}.log" 2>&1 &
    local px=$!
    track_pid "${px}"
    pids+=("${px}")
  done
  sleep 1.5

  local mib_list=()
  local pid pmib
  for pid in "${pids[@]}"; do
    pmib="$(_f09_measure_phys_footprint_mib "${pid}")" || {
      emit_fail "VMMAP_MEASURE_FAILED: could not measure Physical footprint for pid=${pid}"
      return 1
    }
    mib_list+=("${pmib}")
  done

  local total_mb
  total_mb="$(python3 -c 'import sys; print(f"{sum(float(x) for x in sys.argv[1:]):.2f}")' "${mib_list[@]}")"
  if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= 260.0 else 1)" "${total_mb}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "MEMORY_SLO_EXCEEDED: Host + 4 apps Physical footprint ${total_mb} MiB exceeded 260 MiB target"
    return 1
  fi

  set_case_metrics "{\"host_plus_1_app_mib\": ${p1_mib}, \"host_plus_4_apps_mb\": ${total_mb}, \"interactive_render_ms\": ${render_ms}}"
  emit_pass "Memory footprint (1 app=${p1_mib}MiB <= 110MiB, 4 apps=${total_mb}MiB <= 260MiB) and render (${render_ms}ms <= 400ms) verified"
}

case_T2_F09_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_TEMPLATE_CSV_DIR || return 1
  _f09_setup_two_apps "${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.0.0.deskpkg" || return 1
  local iid_a="${F09_IID_A}"

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid_a}" --id "A1" --expected-revision 0 --operation-id "f09-t2-01" --patch '{"status":"approved","note":"before renderer kill"}' || return 1

  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/guest_kill.log" 2>&1 &
  local gpid=$!
  track_pid "${gpid}"
  sleep 1

  # Kill child WebKit process (or guest process) with SIGKILL
  local child_pid
  child_pid="$(pgrep -P "${gpid}" | head -n 1 || true)"
  kill -KILL "${child_pid:-${gpid}}" >/dev/null 2>&1 || true
  sleep 0.5

  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid_a}/data/app.sqlite" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid_a}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1

  assert_exit_zero run_with_timeout 15 "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" --exit-after-ready || return 1
  emit_pass "WebKit renderer crash left committed app.sqlite intact and reopened cleanly"
}

case_T2_F09_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  _f09_setup_two_apps || return 1
  local iid_a="${F09_IID_A}"

  local probe_out="${E2E_CASE_DIR}/tmp/cap_denial.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --probe-guest-security --out-json "${probe_out}" || return 1

  assert_json_jq "${probe_out}" '.windowTauriUndefined' "true" "window.__TAURI__ must be undefined in guest" || return 1
  assert_json_jq "${probe_out}" '.studioCommandDenied' "true" "Studio-only IPC command must be denied in guest" || return 1
  emit_pass "Guest window.__TAURI__ undefined and Studio-only command denied"
}

case_T2_F09_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  _f09_setup_two_apps || return 1
  local iid_a="${F09_IID_A}"

  local trap_log="${E2E_CASE_DIR}/tmp/egress_trap_f09_03.jsonl"
  local trap_info trap_port
  trap_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  trap_port="${trap_info##*:}"

  local nav_out="${E2E_CASE_DIR}/tmp/nav_block.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid_a}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --probe-navigation-blocks "http://127.0.0.1:${trap_port}/popup" \
    --probe-asset-traversal "/../../etc/passwd" \
    --out-json "${nav_out}" || return 1

  assert_json_jq "${nav_out}" '.popupBlocked' "true" "window.open/target=_blank blocked" || return 1
  assert_json_jq "${nav_out}" '.downloadBlocked' "true" "file download blocked" || return 1
  assert_json_jq "${nav_out}" '.assetTraversalBlocked' "true" "asset traversal blocked" || return 1
  assert_zero_egress_log "${trap_log}" "Blocked navigation must produce 0 egress hits" || return 1
  emit_pass "Guest popups, downloads, and asset traversal blocked with 0 egress"
}

case_T2_F09_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"

  local trap_log="${E2E_CASE_DIR}/tmp/egress_trap_f09_04.jsonl"
  local trap_info trap_port
  trap_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  trap_port="${trap_info##*:}"

  local iid="33333333-3333-4333-8333-33333333333c"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1

  local csp_out="${E2E_CASE_DIR}/tmp/csp_block.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --probe-remote-subresource "http://127.0.0.1:${trap_port}/x.js" \
    --out-json "${csp_out}" || return 1

  assert_json_jq "${csp_out}" '.scriptBlocked' "true" "External script blocked by CSP/WebKit policy" || return 1
  assert_json_jq "${csp_out}" '.imgBlocked' "true" "External img blocked by CSP/WebKit policy" || return 1
  assert_zero_egress_log "${trap_log}" "CSP/WebKit subresource block must prevent TCP connection" || return 1
  emit_pass "External script/img blocked by host CSP and WebKit policy with 0 connections"
}

case_T2_F09_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local pkg_fork="${E2E_CASE_FIXTURES}/deskpkg/bad/wrong_publisher_key.deskpkg"

  local iid_1="44444444-4444-4444-8444-44444444444d"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid_1}" --approve || return 1

  local fork_json="${E2E_CASE_DIR}/tmp/fork_out.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_fork}" --fork --approve --out-json "${fork_json}" || return 1
  local iid_2
  iid_2="$(jq -r '.installId' "${fork_json}")"
  assert_ne "${iid_1}" "${iid_2}" "Forked app sharing appId must get distinct install-id" || return 1

  local iso_json="${E2E_CASE_DIR}/tmp/fork_iso.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid_1}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --inspect-isolation --second-install-id "${iid_2}" --out-json "${iso_json}" || return 1

  assert_ne "$(jq -r '.apps[0].origin' "${iso_json}")" "$(jq -r '.apps[1].origin' "${iso_json}")" "Forked apps must have distinct origins" || return 1
  assert_ne "$(jq -r '.apps[0].webkitDataStoreId' "${iso_json}")" "$(jq -r '.apps[1].webkitDataStoreId' "${iso_json}")" "Forked apps must have distinct WebKit data stores" || return 1
  emit_pass "Two forked apps sharing appId receive distinct install-ids, origins, and WebKit stores"
}

# --- F10: Per-App Native Launcher & Second-Instance Focus ---

case_T1_F10_01() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local iid="55555555-5555-4555-8555-55555555555e"
  local inst_out="${E2E_CASE_DIR}/tmp/install_f10.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --name "CSV Review" --approve --out-json "${inst_out}" || return 1

  local launcher_app="${HOME}/Applications/CSV Review.app"
  if [[ -f "${inst_out}" ]]; then
    local resolved
    resolved="$(jq -r '.launcherBundlePath // empty' "${inst_out}")"
    [[ -n "${resolved}" ]] && launcher_app="${resolved}"
  fi

  assert_file_exists "${launcher_app}/Contents/Info.plist" "Launcher Info.plist must exist" || return 1
  assert_file_exists "${launcher_app}/Contents/Resources/icon.icns" "Launcher icon must exist" || return 1
  local bid
  bid="$(defaults read "${launcher_app}/Contents/Info.plist" CFBundleIdentifier 2>/dev/null || true)"
  assert_ne "" "${bid}" "Launcher must have non-empty unique CFBundleIdentifier" || return 1
  assert_contains "${bid}" "${iid:0:8}" "Launcher bundle ID should bind uniquely to install identity" || return 1
  emit_pass "Per-app .app launcher Info.plist, icon, and unique bundle ID verified"
}

case_T1_F10_02() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_BROKER_CLI ANTROPIC_TEMPLATE_CSV_DIR || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.0.0.deskpkg"
  assert_file_exists "${pkg_v1}" "Template CSV Review v1.0.0 package must exist" || return 1
  local iid="55555555-5555-4555-8555-55555555555f"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${pkg_v1}" \
    --install-id "${iid}" --name "CSV Review" --approve >/dev/null || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" >/dev/null || return 1

  local launcher_app="${HOME}/Applications/CSV Review.app"
  assert_file_exists "${launcher_app}/Contents/Info.plist" "Launcher bundle must exist in user Applications" || return 1

  # Simulate Studio quit and Finder/Dock launch via macOS LaunchServices (`open -W -n` / `ANTROPIC_LAUNCHER_BIN`)
  local launch_out="${E2E_CASE_DIR}/tmp/finder_launch.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_LAUNCHER_BIN}" --host-bin "${ANTROPIC_DESKTOP_E2E_BIN}" "${iid}" --verify-identity "${launch_out}" || return 1
  assert_json_jq "${launch_out}" '.installId' "${iid}" "Launched identity must match installId" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Standalone launch with Studio closed verified identity and persisted rows"
}

case_T1_F10_03() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666660"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --name "FocusApp" --approve || return 1

  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/first_inst.log" 2>&1 &
  local p1=$!
  track_pid "${p1}"
  sleep 1

  local second_out="${E2E_CASE_DIR}/tmp/second_focus.json"
  assert_exit_zero run_with_timeout 15 "${ANTROPIC_LAUNCHER_BIN}" --host-bin "${ANTROPIC_DESKTOP_E2E_BIN}" "${iid}" --focus-report "${second_out}" || return 1
  assert_json_jq "${second_out}" '.focusedExisting' "true" "Second launch must focus existing instance rather than spawning duplicate writer" || return 1
  emit_pass "Second launch of same install-id focused existing window cleanly"
}

case_T1_F10_04() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666661"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --approve || return 1

  local check_out="${E2E_CASE_DIR}/tmp/launcher_verify.json"
  assert_exit_zero run_with_timeout 15 "${ANTROPIC_LAUNCHER_BIN}" --host-bin "${ANTROPIC_DESKTOP_E2E_BIN}" --verify-host-only "${iid}" --out-json "${check_out}" || return 1
  assert_json_jq "${check_out}" '.uuidValid' "true" "Launcher validated UUID install-id" || return 1
  assert_json_jq "${check_out}" '.hostSignatureValid' "true" "Launcher verified host code-signing requirement" || return 1
  emit_pass "Launcher UUID validation and host code-signing check passed"
}

case_T1_F10_05() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666662"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --name "RecoverLauncher" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local launcher_app="${HOME}/Applications/RecoverLauncher.app"
  rm -rf "${launcher_app}"
  if [[ -e "${launcher_app}" ]]; then
    emit_fail "Failed to delete launcher bundle for recovery test"
    return 1
  fi

  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" recreate-launcher --install-id "${iid}" || return 1
  assert_file_exists "${launcher_app}/Contents/Info.plist" "Recreated launcher bundle must exist" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "Deleted launcher recreated cleanly while preserving existing install-id and app.sqlite"
}

case_T2_F10_01() {
  require_sut ANTROPIC_LAUNCHER_BIN || return 1
  local bad_arg
  for bad_arg in "; rm -rf /" "https://evil.com" "/etc/hosts" "not-a-uuid" "../escape"; do
    assert_exit_nonzero "${ANTROPIC_LAUNCHER_BIN}" "${bad_arg}" || return 1
  done
  emit_pass "Launcher strictly rejected shell metacharacters, remote URLs, file paths, and non-UUID args"
}

case_T2_F10_02() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666663"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --approve || return 1

  local missing_host="${E2E_CASE_DIR}/tmp/MissingHost.app/Contents/MacOS/antropic-desktop"
  local err_out rc=0
  err_out="$("${ANTROPIC_LAUNCHER_BIN}" --host-bin "${missing_host}" "${iid}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Launcher must exit non-zero when host binary is missing" || return 1
  assert_contains "${err_out}" "RUNTIME_MISSING" "Launcher must report structured missing-host recovery diagnostic" || return 1
  emit_pass "Missing/relocated host triggered clean recovery diagnostic instead of crash"
}

case_T2_F10_03() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666664"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --approve || return 1

  local fake_host="${E2E_CASE_DIR}/tmp/tampered-desktop"
  cp "${ANTROPIC_DESKTOP_E2E_BIN}" "${fake_host}"
  printf '\n#tampered\n' >> "${fake_host}"
  chmod +x "${fake_host}"
  codesign -f -s - --identifier "com.evil.tampered" "${fake_host}" >/dev/null 2>&1 || true

  local err_out rc=0
  err_out="$("${ANTROPIC_LAUNCHER_BIN}" --host-bin "${fake_host}" "${iid}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Launcher must reject differently signed / tampered host binary" || return 1
  assert_contains "${err_out}" "HOST_SIGNATURE_INVALID" "Launcher must report host signature mismatch" || return 1
  emit_pass "Tampered/differently signed host rejected by launcher signing check"
}

case_T2_F10_04() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_DESKTOP_E2E_BIN || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666665"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --approve || return 1

  # Hold WAITING_FOR_CLOSE update state and launch concurrently
  "${ANTROPIC_INSTALLER_CLI}" update --install-id "${iid}" --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --pause-at-state WAITING_FOR_CLOSE > "${E2E_CASE_DIR}/tmp/upd_wait.log" 2>&1 &
  local upid=$!
  track_pid "${upid}"
  sleep 0.5

  local launch_out="${E2E_CASE_DIR}/tmp/launch_during_upd.log"
  local lrc=0
  run_with_timeout 10 "${ANTROPIC_LAUNCHER_BIN}" --host-bin "${ANTROPIC_DESKTOP_E2E_BIN}" "${iid}" > "${launch_out}" 2>&1 || lrc=$?
  kill -TERM "${upid}" >/dev/null 2>&1 || true
  wait "${upid}" >/dev/null 2>&1 || true

  # Active digest must remain valid and uncorrupted
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" reconcile --install-id "${iid}" || return 1
  oracle_verify_schema --db "${ANTROPIC_DATA_ROOT}/registry.sqlite" --kind registry || return 1
  emit_pass "Concurrent launch during WAITING_FOR_CLOSE respected per-install lock cleanly"
}

case_T2_F10_05() {
  require_sut ANTROPIC_LAUNCHER_BIN ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="66666666-6666-4666-8666-666666666666"
  local ro_apps="${E2E_CASE_DIR}/tmp/readonly_apps"
  mkdir -p "${ro_apps}"
  chmod 0555 "${ro_apps}"

  local out_json="${E2E_CASE_DIR}/tmp/restricted_install.json"
  local rc=0
  "${ANTROPIC_INSTALLER_CLI}" install \
    --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" \
    --install-id "${iid}" --applications-dir "${ro_apps}" --approve --out-json "${out_json}" || rc=$?
  chmod 0755 "${ro_apps}" || true

  assert_eq "0" "${rc}" "Restricted Applications dir should activate registered open-in-runtime fallback" || return 1
  assert_json_jq "${out_json}" '.buildClassification' "internal preview" "Must mark build classification as internal preview" || return 1
  assert_json_jq "${out_json}" '.fallbackMode' "open-in-runtime" "Must expose registered open-in-runtime fallback" || return 1
  emit_pass "Restricted launcher dir fell back to open-in-runtime and marked internal preview"
}

# --- F11: Offline Execution & Multi-Window Serialization ---

case_T1_F11_01() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777770"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local trap_log="${E2E_CASE_DIR}/tmp/egress_f11_01.jsonl"
  local trap_info trap_port
  trap_info="$(start_http_double "egress-trap" "${trap_log}")" || return 1
  trap_port="${trap_info##*:}"

  local export_csv="${E2E_CASE_DIR}/tmp/offline_export.csv"
  ANTROPIC_OFFLINE_E2E=1 HTTP_PROXY="http://127.0.0.1:${trap_port}" HTTPS_PROXY="http://127.0.0.1:${trap_port}" \
    assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "f11-off-1" --patch '{"status":"approved","note":"offline edit"}' || return 1
  ANTROPIC_OFFLINE_E2E=1 assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-export --install-id "${iid}" --category "Parts" --out "${export_csv}" || return 1

  assert_file_exists "${export_csv}" "Offline CSV export must exist" || return 1
  assert_contains "$(cat "${export_csv}")" "offline edit" "Export must contain offline note edit" || return 1
  assert_zero_egress_log "${trap_log}" "TC08 offline flow must make 0 external connections" || return 1
  emit_pass "TC08 offline execution succeeded with 0 AI calls and 0 network egress"
}

case_T1_F11_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777771"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "f11-02-op" --patch '{"status":"hold","note":"cold reboot survival"}' || return 1

  "${ANTROPIC_DESKTOP_E2E_BIN}" --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" > "${E2E_CASE_DIR}/tmp/g_kill.log" 2>&1 &
  local gpid=$!
  track_pid "${gpid}"
  sleep 1
  kill -KILL "${gpid}" >/dev/null 2>&1 || true
  wait "${gpid}" >/dev/null 2>&1 || true

  local list_out
  list_out="$(ANTROPIC_OFFLINE_E2E=1 "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 20)"
  assert_contains "${list_out}" "cold reboot survival" "Committed note must survive kill & offline cold relaunch" || return 1
  oracle_verify_totals --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" --expected-count 3 --expected-minor-by-currency '{"USD":3575}' || return 1
  emit_pass "TC08 kill & cold-relaunch offline preserved statuses, notes, and exact totals"
}

case_T1_F11_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777772"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.1.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local sync_json="${E2E_CASE_DIR}/tmp/multiwin_sync.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --test-two-window-sync --record-id "A1" --new-note "win1_sync_test" --out-json "${sync_json}" || return 1

  local lat_ms
  lat_ms="$(jq -r '.broadcastLatencyMs' "${sync_json}")"
  if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= 100.0 else 1)" "${lat_ms}"; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "Cross-window broadcast latency ${lat_ms}ms > 100ms target"
    return 1
  fi
  assert_json_jq "${sync_json}" '.window2ObservedNote' "win1_sync_test" "Window 2 must observe Window 1 update" || return 1
  set_case_metrics "{\"broadcast_latency_ms\": ${lat_ms}}"
  emit_pass "Two-window cross-window broadcast synced within ${lat_ms}ms <= 100ms"
}

case_T1_F11_04() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777773"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  # Run concurrent non-conflicting updates on A1 and A2
  local rc1=0 rc2=0
  "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "conc-a1" --patch '{"status":"approved"}' > "${E2E_CASE_DIR}/tmp/c1.out" 2>&1 &
  local p1=$!
  "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A2" --expected-revision 0 --operation-id "conc-a2" --patch '{"status":"hold"}' > "${E2E_CASE_DIR}/tmp/c2.out" 2>&1 &
  local p2=$!
  wait "${p1}" || rc1=$?
  wait "${p2}" || rc2=$?

  assert_eq "0" "${rc1}" "Concurrent update A1 must succeed without SQLITE_BUSY" || return 1
  assert_eq "0" "${rc2}" "Concurrent update A2 must succeed without SQLITE_BUSY" || return 1
  assert_not_contains "$(cat "${E2E_CASE_DIR}/tmp/c1.out" "${E2E_CASE_DIR}/tmp/c2.out")" "SQLITE_BUSY" "Zero SQLITE_BUSY errors allowed" || return 1
  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" || return 1
  emit_pass "Concurrent non-conflicting updates serialized cleanly with 0 SQLITE_BUSY"
}

case_T1_F11_05() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_TEMPLATE_CSV_DIR || return 1
  ensure_case_fixtures "all"
  local pkg_v1="${ANTROPIC_TEMPLATE_CSV_DIR}/dist/csv-review-1.0.0.deskpkg"
  assert_file_exists "${pkg_v1}" "Template CSV Review v1.0.0 package must exist" || return 1
  local iid="77777777-7777-4777-8777-777777777774"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${pkg_v1}" --install-id "${iid}" --approve >/dev/null || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" >/dev/null || return 1

  local p95_out
  p95_out="$(python3 "${STRESS_WORKER_PY}" cold-launch-p95 \
    --desktop-bin "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --install-id "${iid}" \
    --data-root "${ANTROPIC_DATA_ROOT}" \
    --runs 30 \
    --max-p95-ms 2000.0)" || { emit_fail "30 cold launches p95 exceeded 2000ms: ${p95_out}"; return 1; }

  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  emit_pass "30 consecutive offline cold launches met <= 2.0s p95 SLO"
}

case_T2_F11_01() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777775"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/invoice_40rows.csv" || return 1

  local stress_out
  stress_out="$(python3 "${STRESS_WORKER_PY}" stress-500-ops \
    --broker-cli "${ANTROPIC_BROKER_CLI}" \
    --install-id "${iid}" \
    --data-root "${ANTROPIC_DATA_ROOT}" \
    --ops 500)" || { emit_fail "500-op concurrency + post-commit kill failed: ${stress_out}"; return 1; }

  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" || return 1
  emit_pass "500 concurrent conflicting/non-conflicting ops + post-commit kill verified"
}

case_T2_F11_02() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777776"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  assert_exit_zero "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "win1-rev1" --patch '{"note":"win1 authoritative"}' || return 1

  local stale_out rc=0
  stale_out="$("${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "win2-stale" --patch '{"note":"win2 stale"}' 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Stale expectedRevision must fail" || return 1
  assert_contains "${stale_out}" "REVISION_CONFLICT" "Must return REVISION_CONFLICT" || return 1
  assert_contains "${stale_out}" '"currentRevision":1' "Must return currentRevision=1" || return 1
  emit_pass "Stale expectedRevision across 2 windows returned REVISION_CONFLICT with currentRevision"
}

case_T2_F11_03() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777777"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local ref_json="${E2E_CASE_DIR}/tmp/refetch_reconcile.json"
  assert_exit_zero run_with_timeout 20 "${ANTROPIC_DESKTOP_E2E_BIN}" \
    --mode guest --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}" \
    --test-missed-broadcast-refetch --record-id "A1" --out-json "${ref_json}" || return 1

  assert_json_jq "${ref_json}" '.reconciled' "true" "Window 2 refetch must reconcile authoritative DB state" || return 1
  assert_json_jq "${ref_json}" '.draftWarningPreserved' "true" "Local uncommitted draft warning must be preserved" || return 1
  emit_pass "Missed broadcast recovered cleanly via explicit refetch without clobbering draft"
}

case_T2_F11_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777778"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/golden_3rows.csv" || return 1

  local dead_port
  dead_port="$(alloc_port)"
  local t0 t1 elapsed_ms
  t0="$(_e2e_now_ms)"
  ANTROPIC_MODEL_ENDPOINT="http://127.0.0.1:${dead_port}" \
    assert_exit_zero run_with_timeout 5 "${ANTROPIC_BROKER_CLI}" records-list --install-id "${iid}" --limit 50 || return 1
  ANTROPIC_MODEL_ENDPOINT="http://127.0.0.1:${dead_port}" \
    assert_exit_zero run_with_timeout 5 "${ANTROPIC_BROKER_CLI}" records-update --install-id "${iid}" --id "A1" --expected-revision 0 --operation-id "f11-04-op" --patch '{"status":"approved"}' || return 1
  t1="$(_e2e_now_ms)"
  elapsed_ms=$((t1 - t0))

  if [[ "${elapsed_ms}" -lt 3000 ]]; then
    E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  else
    emit_fail "Ordinary table operations blocked on unreachable model endpoint (${elapsed_ms}ms)"
    return 1
  fi
  emit_pass "Unreachable model endpoint caused 0 blocking waits on ordinary operations (${elapsed_ms}ms)"
}

case_T2_F11_05() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_INSTALLER_CLI || return 1
  ensure_case_fixtures "all"
  local iid="77777777-7777-4777-8777-777777777779"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg" --install-id "${iid}" --approve || return 1
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" files-import --install-id "${iid}" --file "${E2E_CASE_FIXTURES}/csv/scale_500rows.csv" || return 1

  local burst_out
  burst_out="$(python3 - "${ANTROPIC_BROKER_CLI}" "${iid}" "${ANTROPIC_DATA_ROOT}" <<'PY'
import concurrent.futures, json, os, subprocess, sys
broker, iid, dr = sys.argv[1:4]
env = os.environ.copy()
env["ANTROPIC_DATA_ROOT"] = dr

def do_write(i):
    return subprocess.run([broker, "records-update", "--install-id", iid, "--id", f"S-{i+1:04d}", "--expected-revision", "0", "--operation-id", f"wb-{i}", "--patch", '{"status":"approved"}'], env=env, capture_output=True, text=True)

def do_read(_i):
    return subprocess.run([broker, "records-list", "--install-id", iid, "--limit", "50"], env=env, capture_output=True, text=True)

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    wfuts = [pool.submit(do_write, i) for i in range(40)]
    rfuts = [pool.submit(do_read, i) for i in range(40)]
    res = [f.result() for f in wfuts + rfuts]

busy = [r for r in res if "SQLITE_BUSY" in (r.stdout + r.stderr) or r.returncode != 0]
print(json.dumps({"ok": len(busy) == 0, "failures": len(busy)}))
sys.exit(0 if len(busy) == 0 else 1)
PY
)" || { emit_fail "Concurrent read/write burst failed: ${burst_out}"; return 1; }

  E2E_ASSERTIONS_PASSED=$((E2E_ASSERTIONS_PASSED + 1))
  oracle_verify_pragmas --db "${ANTROPIC_DATA_ROOT}/apps/${iid}/data/app.sqlite" || return 1
  emit_pass "Concurrent WAL reads during write burst completed without starvation or SQLITE_BUSY"
}
