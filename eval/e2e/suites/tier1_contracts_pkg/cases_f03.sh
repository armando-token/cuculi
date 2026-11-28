#!/usr/bin/env bash
# F03: Schema-Constrained AppSpec Generation (T1-F03-01..05, T2-F03-01..05)

_extract_appspec_fixture() {
  local src_file="$1"
  local selector="$2"
  local out_file="$3"
  python3 - "${src_file}" "${selector}" "${out_file}" <<'PY'
import json, sys
src, sel, out = sys.argv[1:4]
with open(src, "r", encoding="utf-8") as f:
    data = json.load(f)
if isinstance(data.get("cases"), dict):
    obj = data["cases"][sel]
else:
    obj = next(c["spec"] for c in data["cases"] if c["id"] == sel)
with open(out, "w", encoding="utf-8") as f:
    json.dump(obj, f, indent=2)
PY
}

run_T1_F03_01() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local spec_json="${E2E_CASE_DIR}/tmp/csv_review_v1_0.json"
  _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_valid.json" "csv_review_v1_0" "${spec_json}"

  local rust_out ts_out
  rust_out="$("${ANTROPIC_PKG_CLI}" validate-appspec "${spec_json}")" || {
    emit_fail "Rust antropic-pkg validate-appspec failed on valid csv_review_v1_0: ${rust_out:-}"
    return 1
  }
  assert_json_jq "${rust_out}" ".valid" "true" "Rust validator accepts csv_review_v1_0" || return 1
  assert_json_jq "${rust_out}" ".fieldCount" "4" "Rust fieldCount == 4" || return 1
  assert_json_jq "${rust_out}" ".viewCount" "1" "Rust viewCount == 1" || return 1
  assert_json_jq "${rust_out}" ".actionCount" "1" "Rust actionCount == 1" || return 1

  ts_out="$(run_ts_runner validate-appspec "${spec_json}")" || {
    emit_fail "TS @antropic/app-spec validate-appspec failed on valid csv_review_v1_0: ${ts_out:-}"
    return 1
  }
  assert_json_jq "${ts_out}" ".valid" "true" "TS validator accepts csv_review_v1_0" || return 1
  assert_json_jq "${ts_out}" ".schemaValid" "true" "TS JSON Schema accepts csv_review_v1_0" || return 1
  assert_json_jq "${ts_out}" ".fieldCount" "4" "TS fieldCount == 4" || return 1
  assert_json_jq "${ts_out}" ".viewCount" "1" "TS viewCount == 1" || return 1
  assert_json_jq "${ts_out}" ".actionCount" "1" "TS actionCount == 1" || return 1

  emit_pass "T1-F03-01: golden CSV Review v1.0 AppSpec validated identically by Rust and TS"
}

run_T1_F03_02() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local spec_json="${E2E_CASE_DIR}/tmp/csv_review_v1_1.json"
  _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_valid.json" "csv_review_v1_1" "${spec_json}"

  local rust_out ts_out
  rust_out="$("${ANTROPIC_PKG_CLI}" validate-appspec "${spec_json}")" || {
    emit_fail "Rust antropic-pkg validate-appspec failed on csv_review_v1_1: ${rust_out:-}"
    return 1
  }
  assert_json_jq "${rust_out}" ".valid" "true" "Rust validator accepts csv_review_v1_1" || return 1

  ts_out="$(run_ts_runner validate-appspec "${spec_json}")" || {
    emit_fail "TS validator failed on csv_review_v1_1: ${ts_out:-}"
    return 1
  }
  assert_json_jq "${ts_out}" ".valid" "true" "TS validator accepts csv_review_v1_1" || return 1
  assert_json_jq "${ts_out}" ".spec.views[0].filter.field" "category" "Filter field == category" || return 1
  assert_json_jq "${ts_out}" ".spec.views[0].filter.operator" "equals" "Filter operator == equals" || return 1
  assert_json_jq "${ts_out}" ".spec.views[0].footer.scope" "filtered" "Footer scope == filtered" || return 1

  emit_pass "T1-F03-02: golden CSV Review v1.1 AppSpec (filter+footer) validated by Rust and TS"
}

run_T1_F03_03() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local port provider_pid out_spec
  port="$(alloc_port)"
  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode ai-provider --provider openai --port "${port}" >"${E2E_CASE_DIR}/tmp/provider.log" 2>&1 &
  provider_pid=$!
  track_pid "${provider_pid}"
  sleep 0.3

  out_spec="${E2E_CASE_DIR}/tmp/generated_spec.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate \
    --provider openai \
    --endpoint "http://127.0.0.1:${port}" \
    --goal "Turn supplier CSV into offline review table with category filter and filtered sum" \
    --out "${out_spec}" || return 1

  assert_file_exists "${out_spec}" "Generated AppSpec JSON written" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${out_spec}" || return 1
  assert_exit_zero run_ts_runner validate-appspec "${out_spec}" || return 1
  emit_pass "T1-F03-03: Builder generated schema-valid AppSpec v1"
}

run_T1_F03_04() {
  require_sut ANTROPIC_ROUTER_CLI ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local port_g port_o pid_g pid_o spec_g spec_o
  port_g="$(alloc_port)"
  port_o="$(alloc_port)"
  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode ai-provider --provider google --port "${port_g}" >"${E2E_CASE_DIR}/tmp/google.log" 2>&1 &
  pid_g=$!; track_pid "${pid_g}"
  node "${E2E_ROOT}/lib/http_doubles.mjs" --mode ai-provider --provider openai --port "${port_o}" >"${E2E_CASE_DIR}/tmp/openai.log" 2>&1 &
  pid_o=$!; track_pid "${pid_o}"
  sleep 0.3

  spec_g="${E2E_CASE_DIR}/tmp/spec_google.json"
  spec_o="${E2E_CASE_DIR}/tmp/spec_openai.json"
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --provider google --endpoint "http://127.0.0.1:${port_g}" --goal "CSV Review ledger" --out "${spec_g}" || return 1
  assert_exit_zero "${ANTROPIC_ROUTER_CLI}" generate --provider openai --endpoint "http://127.0.0.1:${port_o}" --goal "CSV Review ledger" --out "${spec_o}" || return 1

  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${spec_g}" || return 1
  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${spec_o}" || return 1
  assert_exit_zero run_ts_runner validate-appspec "${spec_g}" || return 1
  assert_exit_zero run_ts_runner validate-appspec "${spec_o}" || return 1
  emit_pass "T1-F03-04: Google and OpenAI providers both normalize to schema-valid AppSpec v1"
}

run_T1_F03_05() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG ANTROPIC_SDK_PKG || return 1
  local spec_json="${E2E_CASE_DIR}/tmp/csv_review_v1_0.json"
  _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_valid.json" "csv_review_v1_0" "${spec_json}"

  assert_exit_zero "${ANTROPIC_PKG_CLI}" validate-appspec "${spec_json}" || return 1
  local ts_spec ts_sdk
  ts_spec="$(run_ts_runner validate-appspec "${spec_json}")" || {
    emit_fail "TS AppSpec validation failed: ${ts_spec:-}"
    return 1
  }
  assert_json_jq "${ts_spec}" ".spec.fields[1].currency" "USD" "Money field currency is USD" || return 1
  assert_json_jq "${ts_spec}" ".spec.fields[1].scale" "2" "Money field scale is 2" || return 1
  assert_json_jq "${ts_spec}" '.spec.fields[2].values | join(",")' "new,approved,hold" "Enum values match DesktopHostV1 Status" || return 1

  ts_sdk="$(run_ts_runner validate-sdk-contract)" || {
    emit_fail "TS SDK contract validation failed: ${ts_sdk:-}"
    return 1
  }
  assert_json_jq "${ts_sdk}" ".bigMinor" "9007199254740993" "SDK preserves exact decimal minor units beyond MAX_SAFE_INTEGER" || return 1
  emit_pass "T1-F03-05: money USD scale=2 and enum [new,approved,hold] map cleanly to DesktopHostV1 SDK"
}

run_T2_F03_01() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local case_id bad_json rust_err ts_err
  for case_id in unknown_view_column unknown_filter_field; do
    bad_json="${E2E_CASE_DIR}/tmp/${case_id}.json"
    _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_invalid.json" "${case_id}" "${bad_json}"

    local rc=0
    rust_err="$("${ANTROPIC_PKG_CLI}" validate-appspec "${bad_json}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      emit_fail "Rust antropic-pkg unexpectedly accepted ${case_id}"
      return 1
    fi
    assert_contains "${rust_err}" "unknown field" "Rust error identifies unknown field for ${case_id}" || return 1

    rc=0
    ts_err="$(run_ts_runner validate-appspec "${bad_json}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      emit_fail "TS @antropic/app-spec unexpectedly accepted ${case_id}"
      return 1
    fi
    assert_contains "${ts_err}" "unknown field" "TS error identifies unknown field for ${case_id}" || return 1
  done
  emit_pass "T2-F03-01: unknown view column & filter field rejected by Rust and TS"
}

run_T2_F03_02() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local case_id bad_json rust_err ts_err
  for case_id in disallowed_action_shell_exec disallowed_component; do
    bad_json="${E2E_CASE_DIR}/tmp/${case_id}.json"
    _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_invalid.json" "${case_id}" "${bad_json}"

    local rc=0
    rust_err="$("${ANTROPIC_PKG_CLI}" validate-appspec "${bad_json}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      emit_fail "Rust unexpectedly accepted ${case_id}"
      return 1
    fi

    rc=0
    ts_err="$(run_ts_runner validate-appspec "${bad_json}" 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      emit_fail "TS unexpectedly accepted ${case_id}"
      return 1
    fi
  done
  emit_pass "T2-F03-02: unsupported action kind (shell_exec) and component rejected by Rust and TS"
}

run_T2_F03_03() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local case_id bad_json rc
  for case_id in invalid_money_scale negative_money_scale duplicate_field_id; do
    bad_json="${E2E_CASE_DIR}/tmp/${case_id}.json"
    _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_invalid.json" "${case_id}" "${bad_json}"
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" validate-appspec "${bad_json}" || return 1
    assert_exit_nonzero run_ts_runner validate-appspec "${bad_json}" || return 1
  done

  # Also test duplicate view id and duplicate action id
  python3 - "${VECTORS_DIR}/appspec_v1_valid.json" "${E2E_CASE_DIR}/tmp" <<'PY'
import json, sys, copy
src, out_dir = sys.argv[1:3]
with open(src, "r", encoding="utf-8") as f:
    base = json.load(f)["cases"]["csv_review_v1_0"]

dup_view = copy.deepcopy(base)
dup_view["views"].append(copy.deepcopy(dup_view["views"][0]))
with open(f"{out_dir}/dup_view.json", "w", encoding="utf-8") as f:
    json.dump(dup_view, f)

dup_act = copy.deepcopy(base)
dup_act["actions"].append(copy.deepcopy(dup_act["actions"][0]))
with open(f"{out_dir}/dup_act.json", "w", encoding="utf-8") as f:
    json.dump(dup_act, f)
PY

  for extra_case in dup_view dup_act; do
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" validate-appspec "${E2E_CASE_DIR}/tmp/${extra_case}.json" || return 1
    assert_exit_nonzero run_ts_runner validate-appspec "${E2E_CASE_DIR}/tmp/${extra_case}.json" || return 1
  done

  emit_pass "T2-F03-03: unsupported money scales and duplicate field/view/action IDs rejected by Rust and TS"
}

run_T2_F03_04() {
  require_sut ANTROPIC_PKG_CLI ANTROPIC_APPSPEC_PKG || return 1
  local case_id bad_json
  for case_id in wrong_spec_version wrong_entity; do
    bad_json="${E2E_CASE_DIR}/tmp/${case_id}.json"
    _extract_appspec_fixture "${VECTORS_DIR}/appspec_v1_invalid.json" "${case_id}" "${bad_json}"
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" validate-appspec "${bad_json}" || return 1
    assert_exit_nonzero run_ts_runner validate-appspec "${bad_json}" || return 1
  done

  python3 - "${VECTORS_DIR}/appspec_v1_valid.json" "${E2E_CASE_DIR}/tmp" <<'PY'
import json, sys, copy
src, out_dir = sys.argv[1:3]
with open(src, "r", encoding="utf-8") as f:
    base = json.load(f)["cases"]["csv_review_v1_0"]

v0 = copy.deepcopy(base); v0["specVersion"] = 0
with open(f"{out_dir}/spec_v0.json", "w", encoding="utf-8") as f: json.dump(v0, f)

no_ent = copy.deepcopy(base); del no_ent["entity"]
with open(f"{out_dir}/no_entity.json", "w", encoding="utf-8") as f: json.dump(no_ent, f)
PY

  for extra_case in spec_v0 no_entity; do
    assert_exit_nonzero "${ANTROPIC_PKG_CLI}" validate-appspec "${E2E_CASE_DIR}/tmp/${extra_case}.json" || return 1
    assert_exit_nonzero run_ts_runner validate-appspec "${E2E_CASE_DIR}/tmp/${extra_case}.json" || return 1
  done

  emit_pass "T2-F03-04: unsupported specVersion (0, 99) and invalid/missing entity rejected by Rust and TS"
}

run_T2_F03_05() {
  require_sut ANTROPIC_BROKER_CLI ANTROPIC_PKG_CLI || return 1
  local spec_json="${E2E_CASE_DIR}/tmp/editable_money_spec.json"
  python3 - "${VECTORS_DIR}/appspec_v1_valid.json" "${spec_json}" <<'PY'
import json, sys
src, out = sys.argv[1:3]
with open(src, "r", encoding="utf-8") as f:
    spec = json.load(f)["cases"]["csv_review_v1_0"]
# UI marks category editable:true while actions omit category
spec["fields"][0]["editable"] = True
with open(out, "w", encoding="utf-8") as f:
    json.dump(spec, f)
PY
  local install_id="4a8410cc-4132-47c7-8bbb-91a96b62863c"
  assert_exit_zero "${ANTROPIC_BROKER_CLI}" init-app --install-id "${install_id}" --spec "${spec_json}" || return 1
  assert_exit_nonzero "${ANTROPIC_BROKER_CLI}" records-update \
    --install-id "${install_id}" \
    --id "A1" \
    --expected-revision 0 \
    --operation-id "op-disallowed-field" \
    --patch '{"category":"Tampered"}' || return 1
  emit_pass "T2-F03-05: broker independently enforces write restriction regardless of UI editable flag"
}
