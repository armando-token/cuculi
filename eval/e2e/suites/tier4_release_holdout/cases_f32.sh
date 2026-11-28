#!/usr/bin/env bash
# F32 test cases (T1-F32-01..05, T2-F32-01..05) for tier4_release_holdout.
# Compatible with macOS default Bash 3.2+.

case_T1_F32_01() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd codesign xcrun shasum nm otool strings || return 1

  # Local 10-step release verification: sealed binary, arm64, entitlements, SBOM, release scripts
  audit_release_binary_sealed "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  local sbom_path=""
  for p in \
    "${ANTROPIC_DESKTOP_RELEASE_APP}/Contents/Resources/sbom.cdx.json" \
    "${CUCULI_ROOT}/artifacts/release/sbom.cdx.json" \
    "${ANTROPIC_RELEASE_DIR}/sbom.cdx.json"; do
    if [[ -f "${p}" ]]; then
      sbom_path="${p}"
      break
    fi
  done
  if [[ -z "${sbom_path}" ]]; then
    emit_fail "Release SBOM (sbom.cdx.json) not found in bundle or release artifacts"
    return 1
  fi

  # Verify release pipeline script exists (non-stub)
  assert_exit_zero run_root_script_checked verify:release --dry-run-local || return 1

  if ! has_developer_id_cert || ! has_notary_profile; then
    emit_blocked_env "Local release bundle & 10-step scripts verified (arm64, sealed, SBOM present); Developer ID Application cert or notarytool profile missing for Apple signing/notarization"
    return 0
  fi

  assert_exit_zero run_root_script_checked verify:release || return 1
  emit_pass "10-step macOS release pipeline signed inside-out, notarized, and stapled .app, tar.gz, and DMG"
}

case_T1_F32_02() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd codesign xcrun spctl || return 1

  assert_exit_zero codesign --verify --strict --deep --verbose=2 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  local ent_out
  ent_out="$(codesign -d --entitlements :- "${ANTROPIC_DESKTOP_RELEASE_APP}" 2>&1)"
  assert_contains "${ent_out}" "com.apple.security" "Release app must carry reviewed entitlements" || return 1

  if ! has_developer_id_cert || ! has_notary_profile; then
    emit_blocked_env "Local codesign --verify --strict --deep and entitlements check passed; xcrun stapler validate and spctl --assess require Developer ID notarized bundle"
    return 0
  fi

  assert_exit_zero xcrun stapler validate "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero spctl --assess --type execute --verbose=4 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  local dmg_path
  dmg_path="$(find "${CUCULI_ROOT}/target" "${CUCULI_ROOT}/artifacts" -name "Studio*.dmg" 2>/dev/null | head -n 1 || true)"
  assert_file_exists "${dmg_path}" "Signed Studio.dmg must exist for stapler validation" || return 1
  assert_exit_zero xcrun stapler validate "${dmg_path}" || return 1

  emit_pass "codesign --verify --strict --deep, stapler validate, and spctl --assess all exited 0"
}

case_T1_F32_03() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 node shasum || return 1

  local stage_root="${E2E_CASE_DIR}/staging_cdn"
  mkdir -p "${stage_root}/releases/host/0.1.0/darwin-aarch64" "${stage_root}/channels/private-alpha"

  local cdn_log="${E2E_CASE_DIR}/cdn_stage.jsonl"
  start_http_double "updater-cdn" "${cdn_log}" --root "${stage_root}" || return 1
  local cdn_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  assert_exit_zero run_root_script_checked release:stage \
    --app "${ANTROPIC_DESKTOP_RELEASE_APP}" \
    --out-dir "${stage_root}" \
    --base-url "${cdn_url}" \
    --version "0.1.0" || return 1

  local staged_tar="${stage_root}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz"
  local staged_sig="${stage_root}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz.sig"
  local latest_json="${stage_root}/channels/private-alpha/latest.json"

  assert_file_exists "${staged_tar}" "release:stage must stage Studio.app.tar.gz" || return 1
  assert_file_exists "${staged_sig}" "release:stage must stage detached updater .sig" || return 1
  assert_file_exists "${latest_json}" "release:stage must emit staged latest.json" || return 1

  local sig_contents
  sig_contents="$(cat "${staged_sig}")"
  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-latest-json \
    --file "${latest_json}" \
    --expected-version "0.1.0" \
    --expected-sig "${sig_contents}" || return 1

  # Verify HTTP double serves identical immutable bytes
  local local_hash remote_hash
  local_hash="$(shasum -a 256 "${staged_tar}" | awk '{print $1}')"
  remote_hash="$(node -e '
    (async () => {
      const r = await fetch(process.argv[1]);
      if (!r.ok) process.exit(1);
      const buf = Buffer.from(await r.arrayBuffer());
      const h = require("node:crypto").createHash("sha256").update(buf).digest("hex");
      process.stdout.write(h);
    })();
  ' "${cdn_url}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz")"
  assert_eq "${local_hash}" "${remote_hash}" "Staged HTTP artifact SHA-256 must match exact non-rebuilt local bytes" || return 1

  emit_pass "release:stage verified immutable SHA-256 hashes and inline darwin-aarch64 updater signature"
}

case_T1_F32_04() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 shasum || return 1

  local cdn_root="${E2E_CASE_DIR}/promote_cdn"
  mkdir -p "${cdn_root}/releases/host/0.1.0/darwin-aarch64" "${cdn_root}/channels/private-alpha"

  # Seed prior channel pointer
  cat > "${cdn_root}/channels/private-alpha/latest.json" <<'EOF'
{"version":"0.0.9","channel_seq":1,"platforms":{"darwin-aarch64":{"signature":"old-sig","url":"https://example.invalid/0.0.9/Studio.app.tar.gz"}}}
EOF

  assert_exit_zero run_root_script_checked release:stage \
    --app "${ANTROPIC_DESKTOP_RELEASE_APP}" \
    --out-dir "${cdn_root}" \
    --version "0.1.0" || return 1

  local tar_before tar_after
  tar_before="$(shasum -a 256 "${cdn_root}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz" | awk '{print $1}')"
  local stage_manifest="${cdn_root}/releases/host/0.1.0/darwin-aarch64/staging_manifest.json"
  assert_file_exists "${stage_manifest}" "release:stage must emit staging_manifest.json" || return 1

  assert_exit_zero run_root_script_checked release:promote \
    --staging-manifest "${stage_manifest}" \
    --channel-dir "${cdn_root}/channels/private-alpha" \
    --expected-seq 1 || return 1

  tar_after="$(shasum -a 256 "${cdn_root}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz" | awk '{print $1}')"
  assert_eq "${tar_before}" "${tar_after}" "release:promote must NOT rebuild or mutate immutable artifact bytes" || return 1

  assert_exit_zero python3 "${HOLDOUT_ORACLE}" validate-latest-json \
    --file "${cdn_root}/channels/private-alpha/latest.json" \
    --expected-version "0.1.0" || return 1

  # Confirm prior pointer was archived
  local archived_count
  archived_count="$(find "${cdn_root}/channels/private-alpha" -name "*0.0.9*" -o -name "*archive*" -o -name "*.bak*" | wc -l | tr -d ' ')"
  if [[ "${archived_count}" -lt 1 ]]; then
    emit_fail "release:promote must archive prior channel pointer"
    return 1
  fi

  emit_pass "release:promote atomically swapped channel pointer with zero rebuild and archived prior pointer"
}

case_T1_F32_05() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP ANTROPIC_INSTALLER_CLI ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI || return 1
  require_harness_cmd python3 node security jq || return 1

  create_isolated_keychain "e2e-f32-kc" || return 1
  security add-generic-password -a "antropic-byok" -s "antropic-builder-test" -w "TEST_KEY_SURVIVES_HOST_UPDATE" "${E2E_KEYCHAIN_PATH}" >/dev/null

  make_case_fixtures || return 1
  local cdn_root="${E2E_CASE_DIR}/host_update_cdn"
  mkdir -p "${cdn_root}/releases/host/0.1.0/darwin-aarch64" "${cdn_root}/channels/private-alpha"

  assert_exit_zero run_root_script_checked release:stage \
    --app "${ANTROPIC_DESKTOP_RELEASE_APP}" \
    --out-dir "${cdn_root}" \
    --version "0.1.0" || return 1

  local cdn_log="${E2E_CASE_DIR}/host_update_cdn.jsonl"
  start_http_double "updater-cdn" "${cdn_log}" \
    --root "${cdn_root}" \
    --latest-json "${cdn_root}/channels/private-alpha/latest.json" || return 1
  local cdn_url="http://127.0.0.1:${E2E_DOUBLE_PORT}"

  # Seed an installed app in DATA_ROOT (0.0.9 host state) and verify app digest + Keychain survive host update check/rehearsal
  local app_pkg="${E2E_CASE_FIXTURES}/deskpkg/valid_minimal_v1.0.0.deskpkg"
  local inst_json="${E2E_CASE_DIR}/f32_05_inst.json"
  assert_exit_zero "${ANTROPIC_INSTALLER_CLI}" install --package "${app_pkg}" --data-root "${ANTROPIC_DATA_ROOT}" --approve --out-json "${inst_json}" || return 1
  local iid
  iid="$(jq -r '.installId // ""' "${inst_json}" 2>/dev/null)" || iid=""
  assert_ne "" "${iid}" "Installed app must return installId" || return 1

  local pre_status pre_reg_digest
  pre_status="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}")" || { emit_fail "installer status failed before host update"; return 1; }
  pre_reg_digest="$(printf '%s' "${pre_status}" | jq -r '.activeDigest // ""' 2>/dev/null)" || pre_reg_digest=""
  assert_ne "" "${pre_reg_digest}" "installer status before host update must emit activeDigest" || return 1

  # Exercise host forward-update rehearsal (0.0.9 -> 0.1.0) against local CDN double
  assert_exit_zero run_root_script_checked verify:release \
    --rehearse-forward-update \
    --from-version "0.0.9" \
    --to-version "0.1.0" \
    --updater-url "${cdn_url}/channels/private-alpha/latest.json" \
    --data-root "${ANTROPIC_DATA_ROOT}" || return 1

  local post_status post_reg_digest kc_secret
  post_status="$("${ANTROPIC_INSTALLER_CLI}" status --install-id "${iid}" --data-root "${ANTROPIC_DATA_ROOT}")" || { emit_fail "installer status failed after host update"; return 1; }
  post_reg_digest="$(printf '%s' "${post_status}" | jq -r '.activeDigest // ""' 2>/dev/null)" || post_reg_digest=""
  assert_ne "" "${post_reg_digest}" "installer status after host update must emit activeDigest" || return 1
  kc_secret="$(security find-generic-password -a "antropic-byok" -s "antropic-builder-test" -w "${E2E_KEYCHAIN_PATH}")"

  assert_eq "${pre_reg_digest}" "${post_reg_digest}" "Installed app digest in registry.sqlite must remain unchanged after host update" || return 1
  assert_eq "TEST_KEY_SURVIVES_HOST_UPDATE" "${kc_secret}" "Keychain secret must survive forward host update" || return 1

  emit_pass "Forward host update 0.0.9->0.1.0 preserved Keychain, registry.sqlite, and installed app digests"
}

case_T2_F32_01() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 || return 1

  local stage_dir="${E2E_CASE_DIR}/bad_retar"
  mkdir -p "${stage_dir}"

  assert_exit_zero run_root_script_checked release:stage \
    --app "${ANTROPIC_DESKTOP_RELEASE_APP}" \
    --out-dir "${stage_dir}" \
    --version "0.1.0" || return 1

  local staged_tar="${stage_dir}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz"
  local stage_manifest="${stage_dir}/releases/host/0.1.0/darwin-aarch64/staging_manifest.json"
  assert_file_exists "${staged_tar}" "Staged tarball must exist before re-tar negative test" || return 1

  # Re-tar from extracted app (changes gzip/tar bytes -> invalidates updater signature & manifest hash)
  local extract_dir="${E2E_CASE_DIR}/extracted_app"
  mkdir -p "${extract_dir}"
  tar -xzf "${staged_tar}" -C "${extract_dir}"
  tar -czf "${staged_tar}" -C "${extract_dir}" .

  run_root_script_expect_fail "release:promote" "signature|digest|hash|tamper|mismatch|verify" \
    --staging-manifest "${stage_manifest}" \
    --channel-dir "${stage_dir}/channels/private-alpha" || return 1

  emit_pass "Re-tarred archive after updater signing failed verifier and blocked channel promotion"
}

case_T2_F32_02() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 || return 1

  local stage_dir="${E2E_CASE_DIR}/bad_latest"
  mkdir -p "${stage_dir}"

  assert_exit_zero run_root_script_checked release:stage \
    --app "${ANTROPIC_DESKTOP_RELEASE_APP}" \
    --out-dir "${stage_dir}" \
    --version "0.1.0" || return 1

  local latest_json="${stage_dir}/channels/private-alpha/latest.json"
  local bad_url_latest="${E2E_CASE_DIR}/latest_sig_url.json"

  # Case A: Signature is a URL instead of inline signature string
  python3 - "${latest_json}" "${bad_url_latest}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["platforms"]["darwin-aarch64"]["signature"] = "https://cdn.example.invalid/Studio.app.tar.gz.sig"
json.dump(d, open(sys.argv[2], "w"), indent=2)
PY
  assert_exit_nonzero python3 "${HOLDOUT_ORACLE}" validate-latest-json --file "${bad_url_latest}" || return 1
  run_root_script_expect_fail "verify:release" "signature|url|inline|invalid|reject" --verify-latest-json "${bad_url_latest}" || return 1

  # Case B: Flip 1 byte in Studio.app.tar.gz -> verifier must reject tampered tarball
  local staged_tar="${stage_dir}/releases/host/0.1.0/darwin-aarch64/Studio.app.tar.gz"
  python3 - "${staged_tar}" <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
data[-10] ^= 0x01
open(p, "wb").write(data)
PY
  run_root_script_expect_fail "verify:release" "signature|digest|hash|tamper|mismatch|corrupt" --verify-staged-dir "${stage_dir}" || return 1

  emit_pass "Signature URL in latest.json and 1-byte tampered Studio.app.tar.gz were both rejected cleanly"
}

case_T2_F32_03() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd python3 || return 1

  local cas_dir="${E2E_CASE_DIR}/cas_race"
  mkdir -p "${cas_dir}/channels/private-alpha"
  cat > "${cas_dir}/channels/private-alpha/latest.json" <<'EOF'
{"version":"0.0.9","channel_seq":1,"platforms":{"darwin-aarch64":{"signature":"old-sig","url":"https://example.invalid/0.0.9/Studio.app.tar.gz"}}}
EOF

  mkdir -p "${cas_dir}/stage_a" "${cas_dir}/stage_b"
  assert_exit_zero run_root_script_checked release:stage --app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${cas_dir}/stage_a" --version "0.1.0" || return 1
  assert_exit_zero run_root_script_checked release:stage --app "${ANTROPIC_DESKTOP_RELEASE_APP}" --out-dir "${cas_dir}/stage_b" --version "0.1.1" || return 1

  local man_a="${cas_dir}/stage_a/releases/host/0.1.0/darwin-aarch64/staging_manifest.json"
  local man_b="${cas_dir}/stage_b/releases/host/0.1.1/darwin-aarch64/staging_manifest.json"

  check_root_script_ready "release:promote" || return 1

  local rc_a=0 rc_b=0
  (cd "${CUCULI_ROOT}" && pnpm run release:promote -- --staging-manifest "${man_a}" --channel-dir "${cas_dir}/channels/private-alpha" --expected-seq 1 >/dev/null 2>&1) &
  local pid_a=$!
  (cd "${CUCULI_ROOT}" && pnpm run release:promote -- --staging-manifest "${man_b}" --channel-dir "${cas_dir}/channels/private-alpha" --expected-seq 1 >/dev/null 2>&1) &
  local pid_b=$!

  wait "${pid_a}" || rc_a=$?
  wait "${pid_b}" || rc_b=$?

  # Exactly one must succeed (0) and the second must be rejected by CAS (!= 0)
  if [[ ("${rc_a}" -eq 0 && "${rc_b}" -ne 0) || ("${rc_a}" -ne 0 && "${rc_b}" -eq 0) ]]; then
    emit_pass "Concurrent release:promote CAS collision let first succeed and safely rejected second (rc_a=${rc_a}, rc_b=${rc_b})"
    return 0
  fi

  emit_fail "Concurrent release:promote CAS collision invariant violated (rc_a=${rc_a}, rc_b=${rc_b}; expected one 0 and one non-zero)"
  return 1
}

case_T2_F32_04() {
  require_sut ANTROPIC_DESKTOP_E2E_BIN ANTROPIC_STUDIO_DIST || return 1
  require_harness_cmd node python3 || return 1

  local cdn_log="${E2E_CASE_DIR}/cdn_503.jsonl"
  start_http_double "updater-cdn" "${cdn_log}" --scenario offline-503 || return 1
  local offline_url="http://127.0.0.1:${E2E_DOUBLE_PORT}/latest.json"

  # Launch @antropic/desktop with offline 503 updater feed and verify non-blocking startup
  local start_ms end_ms elapsed_ms
  start_ms="$(_e2e_now_ms)"
  ANTROPIC_UPDATER_URL="${offline_url}" \
    assert_exit_zero "${ANTROPIC_DESKTOP_E2E_BIN}" --mode studio --data-root "${ANTROPIC_DATA_ROOT}" --health-check-exit || return 1
  end_ms="$(_e2e_now_ms)"
  elapsed_ms=$((end_ms - start_ms))

  if [[ "${elapsed_ms}" -gt 10000 ]]; then
    emit_fail "Startup with 503 updater feed took ${elapsed_ms}ms (>10000ms), indicating blocking dependency"
    return 1
  fi

  emit_pass "Offline 503 updater feed did not block Studio startup (${elapsed_ms}ms)"
}

case_T2_F32_05() {
  resolve_release_infra || return 1
  require_sut ANTROPIC_DESKTOP_RELEASE_APP || return 1
  require_harness_cmd codesign spctl || return 1

  audit_release_binary_sealed "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  assert_exit_zero codesign --verify --strict --deep --verbose=2 "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1

  if ! has_developer_id_cert || ! has_notary_profile || ! has_clean_quarantine_mac; then
    emit_blocked_env "Local release bundle verified; TC09 clean non-admin Mac quarantined DMG Gatekeeper launch requires Developer ID notarized DMG + clean non-admin macOS environment"
    return 0
  fi

  assert_exit_zero run_root_script_checked verify:release --stage TC09 --app "${ANTROPIC_DESKTOP_RELEASE_APP}" || return 1
  emit_pass "TC09 clean-Mac quarantined DMG launch passed Gatekeeper without xattr bypass"
}
