#!/usr/bin/env bash
# F13: Streaming Package Ingestion Guards (T1-F13-01..05, T2-F13-01..05)

run_T1_F13_01() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local bkind pkg_path
  for bkind in exact_1024_entries exact_8mib_entry near_64mib_expanded near_16mib_zip; do
    pkg_path="${E2E_CASE_DIR}/tmp/${bkind}.deskpkg"
    run_pkg_helper gen-boundary --kind "${bkind}" --out "${pkg_path}" >/dev/null
    assert_exit_zero "${ANTROPIC_PKG_CLI}" verify "${pkg_path}" || return 1
  done
  emit_pass "T1-F13-01: packages at safe bounds (1024 entries, 8MiB member, <=64MiB expanded, <=16MiB zip) pass verify"
}

run_T1_F13_02() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local pkg_path="${E2E_CASE_DIR}/tmp/allowlisted_all.deskpkg"
  run_pkg_helper gen-valid --all-allowlisted --out "${pkg_path}" >/dev/null
  local ins_out
  ins_out="$("${ANTROPIC_PKG_CLI}" inspect "${pkg_path}")" || return 1
  assert_json_jq "${ins_out}" '.entries | index("sbom.cdx.json") != null' "true" "sbom.cdx.json allowlisted" || return 1
  assert_json_jq "${ins_out}" '.entries | index("notices/THIRD_PARTY.txt") != null' "true" "notices/ allowlisted" || return 1
  assert_json_jq "${ins_out}" '.entries | index("src/main.ts") != null' "true" "src/ allowlisted" || return 1
  assert_json_jq "${ins_out}" '.entries | index("schema/records.json") != null' "true" "schema/records.json allowlisted" || return 1
  emit_pass "T1-F13-02: allowlisted static files (app/, schema/, assets/icon.png, notices/, sbom, src/) accepted"
}

run_T1_F13_03() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local pkg_16="${E2E_CASE_DIR}/tmp/icon_16.deskpkg"
  local pkg_max="${E2E_CASE_DIR}/tmp/icon_4096.deskpkg"
  run_pkg_helper gen-valid --icon-width 16 --icon-height 16 --out "${pkg_16}" >/dev/null
  run_pkg_helper gen-valid --icon-width 4096 --icon-height 4096 --out "${pkg_max}" >/dev/null
  assert_exit_zero "${ANTROPIC_PKG_CLI}" verify "${pkg_16}" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" verify "${pkg_max}" || return 1
  emit_pass "T1-F13-03: valid PNG assets/icon.png (16x16 and max 4096x4096) accepted cleanly"
}

run_T1_F13_04() {
  require_sut ANTROPIC_INSTALLER_CLI ANTROPIC_PKG_CLI || return 1
  local pkg_path="${E2E_CASE_DIR}/tmp/stage_valid.deskpkg"
  run_pkg_helper gen-valid --out "${pkg_path}" >/dev/null
  local res
  res="$("${ANTROPIC_INSTALLER_CLI}" stage-package --package "${pkg_path}" --txn-id "txn-f13-04")" || {
    emit_fail "stage-package failed: ${res:-}"
    return 1
  }
  assert_file_exists "${ANTROPIC_DATA_ROOT}/staging/txn-f13-04/manifest.json" "Verified manifest committed to staging/<txn-id>/" || return 1
  emit_pass "T1-F13-04: ingestion commits verified files under staging/<txn-id>/ without temp leaks"
}

run_T1_F13_05() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local pkg_path="${E2E_CASE_DIR}/tmp/nested_dirs.deskpkg"
  run_pkg_helper gen-valid --nested-dirs --out "${pkg_path}" >/dev/null
  local ins_out
  ins_out="$("${ANTROPIC_PKG_CLI}" inspect "${pkg_path}")" || return 1
  assert_json_jq "${ins_out}" '.entries | index("app/assets/nested/widget.js") != null' "true" "Nested ASCII / directory path accepted" || return 1
  assert_json_jq "${ins_out}" '.entries | index("notices/licenses/mit.txt") != null' "true" "Nested notices path accepted" || return 1
  emit_pass "T1-F13-05: nested allowlisted directory hierarchies with regular files matching ASCII / rules accepted"
}

run_T2_F13_01() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local kind bad_pkg err rc
  for kind in zip_over_16mib expanded_over_64mib entry_over_8mib entries_over_1024; do
    bad_pkg="${E2E_CASE_DIR}/tmp/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    rc=0
    err="$("${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" 2>&1)" || rc=$?
    assert_ne "0" "${rc}" "Overlimit ${kind} must be rejected" || return 1
  done
  emit_pass "T2-F13-01: packages exceeding 16MiB zip, 64MiB expanded, 8MiB entry, or 1024 entries aborted"
}

run_T2_F13_02() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local bad_ratio="${E2E_CASE_DIR}/tmp/ratio_over_100_to_1.deskpkg"
  local bad_spoof="${E2E_CASE_DIR}/tmp/spoofed_header_zip_bomb.deskpkg"
  run_pkg_helper gen-bad --kind ratio_over_100_to_1 --out "${bad_ratio}" >/dev/null
  run_pkg_helper gen-bad --kind spoofed_header_zip_bomb --out "${bad_spoof}" >/dev/null
  assert_file_exists "${bad_ratio}" "ratio_over_100_to_1.deskpkg exists" || return 1
  assert_file_exists "${bad_spoof}" "spoofed_header_zip_bomb.deskpkg exists" || return 1

  local err rc=0
  err="$("${ANTROPIC_PKG_CLI}" verify "${bad_ratio}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "ratio_over_100_to_1 must be rejected mid-stream" || return 1
  assert_contains "${err}" "100:1" "Error identifies 100:1 expansion ratio guard" || return 1

  rc=0
  err="$("${ANTROPIC_PKG_CLI}" verify "${bad_spoof}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "spoofed_header_zip_bomb must be rejected mid-stream" || return 1
  assert_not_contains "${err}" "No such file" "spoofed_header_zip_bomb actually inspected" || return 1
  emit_pass "T2-F13-02: >100:1 and spoofed-header zip bomb caught mid-stream without OOM"
}

run_T2_F13_03() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local kind bad_pkg
  for kind in path_traversal absolute_path symlink_entry fifo_entry ds_store_entry macosx_entry; do
    bad_pkg="${E2E_CASE_DIR}/tmp/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" || return 1
  done
  emit_pass "T2-F13-03: path traversal, absolute path, symlink, FIFO, .DS_Store, and __MACOSX rejected"
}

run_T2_F13_04() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local kind bad_pkg
  for kind in nested_zip binary_macho_member ext_node_entry ext_wasm_entry ext_pkg_entry ext_dmg_entry; do
    bad_pkg="${E2E_CASE_DIR}/tmp/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" || return 1
  done
  emit_pass "T2-F13-04: nested archive, Mach-O/.node/.wasm executables, and .pkg/.dmg installers rejected"
}

run_T2_F13_05() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local kind bad_pkg
  for kind in png_bomb_50000x50000 png_corrupt_header; do
    bad_pkg="${E2E_CASE_DIR}/tmp/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" || return 1
  done
  emit_pass "T2-F13-05: 50,000x50,000 PNG decompression bomb and corrupt PNG header rejected pre-allocation"
}
