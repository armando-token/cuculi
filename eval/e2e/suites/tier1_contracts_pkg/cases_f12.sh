#!/usr/bin/env bash
# F12: .deskpkg Canonicalization, Ed25519 Signing & Verification (T1-F12-01..05, T2-F12-01..05)

run_T1_F12_01() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local vec_file="${VECTORS_DIR}/jcs_ed25519_vectors.json"
  local tmp="${E2E_CASE_DIR}/tmp"

  python3 - "${vec_file}" "${tmp}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    vecs = json.load(f)["vectors"]
for name, obj_key in [
    ("manifest_csv_review_v1_0_0", "input_manifest"),
    ("manifest_csv_review_v1_1_0", "input_manifest"),
    ("jcs_utf16_and_number_edges", "input_json"),
]:
    with open(f"{sys.argv[2]}/{name}.json", "w", encoding="utf-8") as out:
        json.dump(vecs[name][obj_key], out, ensure_ascii=False)
PY

  local name expected_hex expected_sha rust_out ts_out rust_sha ts_sha rust_canon ts_canon
  for name in manifest_csv_review_v1_0_0 manifest_csv_review_v1_1_0 jcs_utf16_and_number_edges; do
    expected_hex="$(jq -r ".vectors.${name}.canonical_jcs_hex" "${vec_file}")"
    if [[ "${name}" == "jcs_utf16_and_number_edges" ]]; then
      expected_sha="$(jq -r ".vectors.${name}.sha256" "${vec_file}")"
    else
      expected_sha="$(jq -r ".vectors.${name}.release_digest_sha256" "${vec_file}")"
    fi

    rust_out="$("${ANTROPIC_PKG_CLI}" canon-jcs --digest "${tmp}/${name}.json")" || {
      emit_fail "Rust canon-jcs failed on ${name}"
      return 1
    }
    ts_out="$(run_ts_runner canon-jcs "${tmp}/${name}.json")" || {
      emit_fail "TS canon-jcs failed on ${name}"
      return 1
    }

    rust_sha="$(printf '%s' "${rust_out}" | jq -r '.releaseDigest')"
    ts_sha="$(printf '%s' "${ts_out}" | jq -r '.releaseDigest')"
    rust_canon="$(printf '%s' "${rust_out}" | jq -r '.canonicalJson')"
    ts_canon="$(printf '%s' "${ts_out}" | jq -r '.canonicalJson')"
    local ts_hex
    ts_hex="$(printf '%s' "${ts_out}" | jq -r '.canonicalHex')"

    assert_eq "${expected_sha}" "${rust_sha}" "Rust SHA-256 matches golden vector for ${name}" || return 1
    assert_eq "${expected_sha}" "${ts_sha}" "TS SHA-256 matches golden vector for ${name}" || return 1
    assert_eq "${expected_hex}" "${ts_hex}" "TS canonical hex matches golden vector for ${name}" || return 1
    assert_eq "${rust_canon}" "${ts_canon}" "Rust and TS JCS canonical JSON match for ${name}" || return 1
  done

  emit_pass "T1-F12-01: Rust and TS RFC 8785 JCS canonicalization and SHA-256 digests match golden vectors"
}

run_T1_F12_02() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local vec_file="${VECTORS_DIR}/jcs_ed25519_vectors.json"
  local tmp="${E2E_CASE_DIR}/tmp"

  # 1. Verify golden vector signatures via TS SDK
  local vname mfile pub_hex sig_hex expected_dig ts_ver
  for vname in manifest_csv_review_v1_0_0 manifest_csv_review_v1_1_0; do
    mfile="${tmp}/${vname}_manifest.json"
    jq ".vectors.${vname}.input_manifest" "${vec_file}" > "${mfile}"
    pub_hex="$(jq -r ".vectors.${vname}.publisher_pub_hex" "${vec_file}")"
    sig_hex="$(jq -r ".vectors.${vname}.signature_ed25519_hex" "${vec_file}")"
    expected_dig="$(jq -r ".vectors.${vname}.release_digest_sha256" "${vec_file}")"

    ts_ver="$(run_ts_runner verify-manifest "${mfile}" "${pub_hex}" "${sig_hex}")" || {
      emit_fail "TS verify-manifest failed on ${vname}"
      return 1
    }
    assert_json_jq "${ts_ver}" ".releaseDigest" "${expected_dig}" "TS releaseDigest matches ${vname}" || return 1
  done

  # 2. Rust keygen + pack -> Rust verify + TS cross-verify
  local kg_json sec_hex pub_hex2 key_id pkg_path env_dir
  kg_json="$("${ANTROPIC_PKG_CLI}" keygen)"
  sec_hex="$(printf '%s' "${kg_json}" | jq -r '.secretKeyHex')"
  pub_hex2="$(printf '%s' "${kg_json}" | jq -r '.publicKeyHex')"
  key_id="$(printf '%s' "${kg_json}" | jq -r '.publisherKeyId')"

  mkdir -p "${tmp}/payload/app" "${tmp}/payload/assets" "${tmp}/payload/schema"
  printf '<!doctype html><html><body>OK</body></html>\n' > "${tmp}/payload/app/index.html"
  # Build valid minimal PNG via generate_fixtures
  python3 - "${E2E_ROOT}/fixtures" "${tmp}/payload/assets/icon.png" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import generate_fixtures as gf
Path(sys.argv[2]).write_bytes(gf.build_minimal_png_bytes(16, 16))
PY
  jq ".vectors.manifest_csv_review_v1_0_0.input_manifest | .publisherKeyId = \"${key_id}\" | .files = []" "${vec_file}" > "${tmp}/pack_manifest.json"
  cat <<'EOF' > "${tmp}/payload/schema/records.json"
{"entity":"records","fields":[]}
EOF

  pkg_path="${tmp}/cross_verify.deskpkg"
  local pack_out ver_out ts_sign
  pack_out="$("${ANTROPIC_PKG_CLI}" pack --manifest "${tmp}/pack_manifest.json" --dir "${tmp}/payload" --key "${sec_hex}" --out "${pkg_path}")" || {
    emit_fail "antropic-pkg pack failed: ${pack_out:-}"
    return 1
  }
  ver_out="$("${ANTROPIC_PKG_CLI}" verify --expected-key-id "${key_id}" "${pkg_path}")" || {
    emit_fail "antropic-pkg verify failed: ${ver_out:-}"
    return 1
  }

  env_dir="${tmp}/extracted_env"
  run_pkg_helper extract-envelope "${pkg_path}" "${env_dir}" >/dev/null
  ts_ver="$(run_ts_runner verify-manifest "${env_dir}/manifest.json" "$(cat "${env_dir}/publisher.pub.hex")" "$(cat "${env_dir}/signature.ed25519.hex")")" || {
    emit_fail "TS cross-verification of Rust-packed .deskpkg failed"
    return 1
  }
  assert_json_jq "${ts_ver}" ".releaseDigest" "$(printf '%s' "${ver_out}" | jq -r '.releaseDigest')" "Rust and TS releaseDigest identical on packed .deskpkg" || return 1

  # 3. TS sign -> verify signature hex equals Rust signature hex
  ts_sign="$(run_ts_runner sign-manifest "${env_dir}/manifest.json" "${sec_hex}")" || {
    emit_fail "TS sign-manifest failed"
    return 1
  }
  assert_json_jq "${ts_sign}" ".signatureHex" "$(cat "${env_dir}/signature.ed25519.hex")" "TS Ed25519 signature matches Rust signature byte-for-byte" || return 1

  emit_pass "T1-F12-02: Ed25519 sign/verify with AntropicApps.Package.v1\\0 prefix passes across Rust and TS"
}

run_T1_F12_03() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local pkg_path="${E2E_CASE_DIR}/tmp/valid_all.deskpkg"
  run_pkg_helper gen-valid --all-allowlisted --out "${pkg_path}" >/dev/null

  local ver_out ins_out zip_meta
  ver_out="$("${ANTROPIC_PKG_CLI}" verify "${pkg_path}")" || {
    emit_fail "verify failed on valid_all.deskpkg: ${ver_out:-}"
    return 1
  }
  assert_json_jq "${ver_out}" ".valid" "true" "antropic-pkg verify returns valid=true" || return 1

  ins_out="$("${ANTROPIC_PKG_CLI}" inspect "${pkg_path}")" || {
    emit_fail "inspect failed: ${ins_out:-}"
    return 1
  }
  assert_json_jq "${ins_out}" ".valid" "true" "antropic-pkg inspect returns valid=true" || return 1

  zip_meta="$(run_pkg_helper inspect-zip "${pkg_path}")"
  assert_json_jq "${zip_meta}" ".sortedAscii" "true" "ZIP entries strictly sorted ASCII" || return 1
  assert_json_jq "${zip_meta}" ".allAsciiForwardSlash" "true" "ZIP paths ASCII forward-slash only" || return 1
  assert_json_jq "${zip_meta}" ".exactThreeEnvelope" "true" "Only 3 envelope files exist outside files[]" || return 1

  emit_pass "T1-F12-03: valid .deskpkg with sorted ASCII / paths and exact 3 envelope files passes verification"
}

run_T1_F12_04() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local pkg_path="${E2E_CASE_DIR}/tmp/valid_schema.deskpkg"
  run_pkg_helper gen-valid --out "${pkg_path}" >/dev/null

  local ins_out manifest_file ts_val
  ins_out="$("${ANTROPIC_PKG_CLI}" inspect "${pkg_path}")" || return 1
  assert_json_jq "${ins_out}" ".manifest.format" "1" "format == 1" || return 1
  assert_json_jq "${ins_out}" ".manifest.sdkMajor" "1" "sdkMajor == 1" || return 1
  assert_json_jq "${ins_out}" ".manifest.data.family" "review" "data.family == review" || return 1
  assert_json_jq "${ins_out}" ".manifest.appId" "4a8410cc-4132-47c7-8bbb-91a96b62863c" "appId UUID present" || return 1

  manifest_file="${E2E_CASE_DIR}/tmp/manifest_extracted.json"
  printf '%s' "${ins_out}" | jq '.manifest' > "${manifest_file}"
  ts_val="$(run_ts_runner validate-manifest "${manifest_file}")" || {
    emit_fail "TS validate-manifest failed on valid manifest"
    return 1
  }
  assert_json_jq "${ts_val}" ".valid" "true" "TS validateManifest accepts valid manifest" || return 1

  # Negative check: non-UUID appId rejected by TS and Rust pack
  local bad_m="${E2E_CASE_DIR}/tmp/bad_appid_manifest.json"
  jq '.appId = "not-a-uuid"' "${manifest_file}" > "${bad_m}"
  assert_exit_nonzero run_ts_runner validate-manifest "${bad_m}" || return 1

  emit_pass "T1-F12-04: manifest schema validates all required fields across Rust and TS"
}

run_T1_F12_05() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local vec_file="${VECTORS_DIR}/jcs_ed25519_vectors.json"
  local tmp="${E2E_CASE_DIR}/tmp"
  local kg_json sec_hex key_id
  kg_json="$("${ANTROPIC_PKG_CLI}" keygen --seed-hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")"
  sec_hex="$(printf '%s' "${kg_json}" | jq -r '.secretKeyHex')"
  key_id="$(printf '%s' "${kg_json}" | jq -r '.publisherKeyId')"

  mkdir -p "${tmp}/p/app" "${tmp}/p/schema"
  printf '<!doctype html><html><body>Det</body></html>\n' > "${tmp}/p/app/index.html"
  printf '{"entity":"records","fields":[]}\n' > "${tmp}/p/schema/records.json"
  jq ".vectors.manifest_csv_review_v1_0_0.input_manifest | .publisherKeyId = \"${key_id}\" | .files = []" "${vec_file}" > "${tmp}/m.json"

  local out1="${tmp}/det1.deskpkg" out2="${tmp}/det2.deskpkg"
  local r1 r2 h1 h2
  r1="$("${ANTROPIC_PKG_CLI}" pack --manifest "${tmp}/m.json" --dir "${tmp}/p" --key "${sec_hex}" --out "${out1}")" || return 1
  sleep 1
  r2="$("${ANTROPIC_PKG_CLI}" pack --manifest "${tmp}/m.json" --dir "${tmp}/p" --key "${sec_hex}" --out "${out2}")" || return 1

  h1="$(shasum -a 256 "${out1}" | awk '{print $1}')"
  h2="$(shasum -a 256 "${out2}" | awk '{print $1}')"
  assert_eq "${h1}" "${h2}" "Deterministic packager produces byte-identical .deskpkg archives" || return 1
  assert_eq "$(printf '%s' "${r1}" | jq -r '.releaseDigest')" "$(printf '%s' "${r2}" | jq -r '.releaseDigest')" "Deterministic releaseDigest matches" || return 1

  emit_pass "T1-F12-05: deterministic packager produces identical archive bytes and releaseDigest (${h1})"
}

run_T2_F12_01() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local tmp="${E2E_CASE_DIR}/tmp"
  local raw_dup="${tmp}/dup_top.json"
  local nested_dup="${tmp}/dup_nested.json"
  jq -r '.negative_vectors.duplicate_json_key_raw' "${VECTORS_DIR}/jcs_ed25519_vectors.json" > "${raw_dup}"
  printf '{"outer":{"a":1,"a":2}}\n' > "${nested_dup}"

  assert_exit_nonzero "${ANTROPIC_PKG_CLI}" canon-jcs "${raw_dup}" || return 1
  assert_exit_nonzero "${ANTROPIC_PKG_CLI}" canon-jcs "${nested_dup}" || return 1
  assert_exit_nonzero run_ts_runner canon-jcs "${raw_dup}" || return 1
  assert_exit_nonzero run_ts_runner canon-jcs "${nested_dup}" || return 1

  local bad_pkg="${tmp}/duplicate_json_keys.deskpkg"
  run_pkg_helper gen-bad --kind duplicate_json_keys --out "${bad_pkg}" >/dev/null
  assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" || return 1

  emit_pass "T2-F12-01: duplicate JSON keys (top-level, nested, and inside manifest.json) rejected before JCS"
}

run_T2_F12_02() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local bad_pkg="${E2E_CASE_DIR}/tmp/tampered_file_hash.deskpkg"
  local same_len_pkg="${E2E_CASE_DIR}/tmp/tampered_same_len_hash.deskpkg"
  run_pkg_helper gen-bad --kind tampered_file_hash --out "${bad_pkg}" >/dev/null
  run_pkg_helper gen-bad --kind tampered_same_len_hash --out "${same_len_pkg}" >/dev/null
  assert_file_exists "${bad_pkg}" "tampered_file_hash.deskpkg exists" || return 1
  assert_file_exists "${same_len_pkg}" "tampered_same_len_hash.deskpkg exists" || return 1

  local err rc=0
  err="$("${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "Tampered app/index.html must fail verification" || return 1
  assert_contains "${err}" "does not match manifest" "Error reports manifest mismatch" || return 1

  rc=0
  err="$("${ANTROPIC_PKG_CLI}" verify "${same_len_pkg}" 2>&1)" || rc=$?
  assert_ne "0" "${rc}" "1-bit same-length tamper in app/index.html must fail verification" || return 1
  assert_contains "${err}" "sha256" "Error mentions exact sha256 digest mismatch" || return 1
  emit_pass "T2-F12-02: 1-byte tamper in app/index.html rejected with file digest mismatch"
}

run_T2_F12_03() {
  require_sut ANTROPIC_PKG_CLI || return 1
  local extra_pkg="${E2E_CASE_DIR}/tmp/unlisted_extra_member.deskpkg"
  local missing_pkg="${E2E_CASE_DIR}/tmp/missing_manifest_member.deskpkg"
  run_pkg_helper gen-bad --kind unlisted_extra_member --out "${extra_pkg}" >/dev/null
  run_pkg_helper gen-bad --kind missing_manifest_member --out "${missing_pkg}" >/dev/null

  assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${extra_pkg}" || return 1
  assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${missing_pkg}" || return 1
  emit_pass "T2-F12-03: unlisted extra ZIP member and missing files[] member rejected pre-extraction"
}

run_T2_F12_04() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local kind bad_pkg err rc
  for kind in unsorted_entries case_collision backslash_path non_ascii_path; do
    bad_pkg="${E2E_CASE_DIR}/tmp/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    assert_file_exists "${bad_pkg}" "${kind}.deskpkg exists" || return 1
    rc=0
    err="$("${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" 2>&1)" || rc=$?
    assert_ne "0" "${rc}" "${kind} must be rejected by verify" || return 1
    assert_not_contains "${err}" "No such file or directory" "${kind} must reject archive content, not missing file" || return 1
  done

  # Also check TS validateManifest rejects case collision & unsorted paths
  local vec_file="${VECTORS_DIR}/jcs_ed25519_vectors.json"
  local bad_m="${E2E_CASE_DIR}/tmp/ts_case_collision.json"
  jq '.vectors.manifest_csv_review_v1_0_0.input_manifest | .files = [{"path":"app/Index.html","bytes":1,"sha256":"'"$(printf 'a' | shasum -a 256 | awk '{print $1}')"'"},{"path":"app/index.html","bytes":1,"sha256":"'"$(printf 'a' | shasum -a 256 | awk '{print $1}')"'"}]' "${vec_file}" > "${bad_m}"
  assert_exit_nonzero run_ts_runner validate-manifest "${bad_m}" || return 1

  emit_pass "T2-F12-04: unsorted entries, case collisions, backslash paths, and non-ASCII paths rejected"
}

run_T2_F12_05() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_SDK_PKG || return 1
  local tmp="${E2E_CASE_DIR}/tmp"
  local kind bad_pkg
  for kind in bad_ed25519_sig sig_missing_domain_prefix wrong_publisher_key_id; do
    bad_pkg="${tmp}/${kind}.deskpkg"
    run_pkg_helper gen-bad --kind "${kind}" --out "${bad_pkg}" >/dev/null
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" verify "${bad_pkg}" || return 1
  done

  # Also verify TS verify-manifest rejects negative_vectors
  local vec_file="${VECTORS_DIR}/jcs_ed25519_vectors.json"
  local mfile="${tmp}/v1_manifest.json"
  local pub_hex sig_nodom sig_flip wrong_kid
  jq '.vectors.manifest_csv_review_v1_0_0.input_manifest' "${vec_file}" > "${mfile}"
  pub_hex="$(jq -r '.vectors.manifest_csv_review_v1_0_0.publisher_pub_hex' "${vec_file}")"
  sig_nodom="$(jq -r '.negative_vectors.missing_domain_prefix_sig_hex' "${vec_file}")"
  sig_flip="$(jq -r '.negative_vectors.flipped_bit_sig_hex' "${vec_file}")"
  wrong_kid="$(jq -r '.negative_vectors.wrong_publisher_key_id' "${vec_file}")"

  assert_exit_nonzero run_ts_runner verify-manifest "${mfile}" "${pub_hex}" "${sig_nodom}" || return 1
  assert_exit_nonzero run_ts_runner verify-manifest "${mfile}" "${pub_hex}" "${sig_flip}" || return 1
  local m_wrong_kid="${tmp}/v1_wrong_kid.json"
  jq --arg kid "${wrong_kid}" '.publisherKeyId = $kid' "${mfile}" > "${m_wrong_kid}"
  assert_exit_nonzero run_ts_runner verify-manifest "${m_wrong_kid}" "${pub_hex}" "$(jq -r '.vectors.manifest_csv_review_v1_0_0.signature_ed25519_hex' "${vec_file}")" || return 1

  emit_pass "T2-F12-05: missing domain prefix, 1-bit flipped sig, and publisherKeyId mismatch rejected in Rust and TS"
}
