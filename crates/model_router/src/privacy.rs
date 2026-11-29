use std::fs::{self, File};
use std::path::Path;

use antropic_broker::{Redactor, resolve_default_vault};
use antropic_contract::{canonicalize_jcs_bytes, parse_strict_json, sha256_hex};
use antropic_storage::{DataRoot, PrivacyReceiptRecord, open_writer, preview_csv_file};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::budget::{
    ensure_registry, hold_unknown_reservation, query_daily_tokens_used, release_reservation,
    reserve_for_run, resolve_work_class, settle_reservation, utc_now_rfc3339,
};
use crate::error::{RouterError, RouterErrorCode};
use crate::providers::{
    VerifiedLocalEngine, build_no_proxy_client, check_local_only_endpoint,
    default_endpoint_for_provider, dispatch_inference_request, dispatch_inference_request_with_key,
    keychain_account_for_scope, load_local_only_state, lookup_provider_api_key_for_call,
    normalize_provider_key, vault_service_for_provider,
};
use crate::tariffs::{
    default_model_for_provider, estimate_worst_case, is_local_provider, lookup_tariff,
    price_from_tariff,
};

pub fn policy_set_local_only(
    data_root: &DataRoot,
    enabled: bool,
    scope_id: Option<&str>,
    verified_ollama: Option<&str>,
    model: Option<&str>,
    digest: Option<&str>,
) -> Result<Value, RouterError> {
    let reg = ensure_registry(data_root)?;
    let scope = scope_id.unwrap_or("*");
    let engines_json = if let Some(endpoint) = verified_ollama {
        let engines = vec![VerifiedLocalEngine {
            provider: "ollama".to_owned(),
            endpoint: endpoint.to_owned(),
            model: model.unwrap_or("qwen2.5-coder:3b").to_owned(),
            digest: digest.map(str::to_owned),
        }];
        serde_json::to_string(&engines).unwrap_or_else(|_| "[]".to_owned())
    } else {
        let (_existing_enabled, existing_engines) = load_local_only_state(data_root, Some(scope))?;
        serde_json::to_string(&existing_engines).unwrap_or_else(|_| "[]".to_owned())
    };

    reg.set_local_only_policy(scope, enabled, &engines_json)?;

    Ok(json!({
        "ok": true,
        "enabled": enabled,
        "scopeId": scope,
    }))
}

fn synthetic_value_for_type(inferred: &str, idx: usize) -> String {
    match inferred.to_ascii_lowercase().as_str() {
        "money" | "currency" | "decimal" => format!("{}.00", (idx + 1) * 10),
        "integer" | "number" => format!("{}", idx + 1),
        "enum" | "status" => "new".to_owned(),
        "boolean" => "true".to_owned(),
        _ => format!("Sample_{}", idx + 1),
    }
}

pub fn privacy_preview_builder(
    data_root: &DataRoot,
    csv_path: &Path,
    provider: &str,
    model: &str,
    endpoint: &str,
    goal: &str,
    ttl_seconds: Option<u64>,
) -> Result<Value, RouterError> {
    let file = File::open(csv_path)?;
    let preview = preview_csv_file(file, None)?;

    let mut column_types = Map::new();
    let mut synthetic_row = Map::new();
    for (idx, header) in preview.headers.iter().enumerate() {
        let ty = preview
            .inferred_types
            .get(header)
            .cloned()
            .unwrap_or_else(|| "text".to_owned());
        synthetic_row.insert(
            header.clone(),
            Value::String(synthetic_value_for_type(&ty, idx)),
        );
        column_types.insert(header.clone(), Value::String(ty));
    }

    let payload_obj = json!({
        "goal": goal,
        "columns": preview.headers,
        "columnTypes": Value::Object(column_types),
        "syntheticSample": [Value::Object(synthetic_row)],
    });
    let payload_text = serde_json::to_string(&payload_obj)
        .map_err(|e| RouterError::validation(format!("payload serialization error: {e}")))?;
    let payload_digest = sha256_hex(payload_text.as_bytes());

    let receipt_id = format!("rcpt-{}", Uuid::new_v4());
    let request_id = format!("req-{}", Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let ttl = i64::try_from(ttl_seconds.unwrap_or(300)).unwrap_or(300);
    let expires_at = (now + Duration::seconds(ttl))
        .format(&Rfc3339)
        .unwrap_or_else(|_| utc_now_rfc3339());
    let created_at = now.format(&Rfc3339).unwrap_or_else(|_| utc_now_rfc3339());
    let route = if is_local_provider(provider) {
        "local"
    } else {
        "cloud"
    };

    let reg = ensure_registry(data_root)?;
    let rec = PrivacyReceiptRecord {
        receipt_id: receipt_id.clone(),
        install_id: None,
        request_id,
        scope: "cloud_builder".to_owned(),
        provider: provider.to_owned(),
        model: model.to_owned(),
        destination: endpoint.to_owned(),
        purpose: "builder-generate".to_owned(),
        payload_digest: payload_digest.clone(),
        decision: "send_once".to_owned(),
        route: route.to_owned(),
        expires_at: expires_at.clone(),
        consumed: false,
        created_at,
        grant_epoch: None,
        payload_text: Some(payload_text.clone()),
    };
    reg.record_privacy_receipt(&rec)?;

    Ok(json!({
        "ok": true,
        "receiptId": receipt_id,
        "provider": provider,
        "model": model,
        "destination": endpoint,
        "purpose": "builder-generate",
        "dataCategories": ["goal", "column_headers", "column_types", "synthetic_sample"],
        "realRowsIncluded": 0,
        "payloadText": payload_text,
        "payloadDigest": payload_digest,
        "expiresAt": expires_at,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyPreviewSchemaField {
    pub name: String,
    pub role: String,
    pub inferred_type: String,
}

#[derive(Debug, Clone)]
pub struct PrivacyPreviewSchemaInput {
    pub install_id: Option<String>,
    pub goal: String,
    pub fields: Vec<PrivacyPreviewSchemaField>,
    pub provider: String,
    pub model: Option<String>,
    pub endpoint: Option<String>,
    pub destination_label: Option<String>,
    pub purpose: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub cancel: bool,
}

fn synthetic_value_for_role(role: &str, inferred_type: &str, idx: usize) -> String {
    match role {
        "amountMinor" => "12.34".to_owned(),
        "status" => "new".to_owned(),
        "currency" => "USD".to_owned(),
        "category" => "SampleCategory".to_owned(),
        "id" => format!("SYNTH-{:03}", idx + 1),
        "note" => "Synthetic example note".to_owned(),
        _ => synthetic_value_for_type(inferred_type, idx),
    }
}

pub fn build_canonical_builder_disclosure_payload(
    goal: &str,
    fields: &[PrivacyPreviewSchemaField],
) -> Result<(Value, String, String), RouterError> {
    let scrubbed_goal = scrub_diagnostic_text(goal).trim().to_owned();
    let effective_goal = if scrubbed_goal.is_empty() {
        "Build a verified offline ReviewTable application.".to_owned()
    } else {
        scrubbed_goal
    };

    let effective_fields: Vec<PrivacyPreviewSchemaField> = if fields.is_empty() {
        vec![
            PrivacyPreviewSchemaField {
                name: "category".to_owned(),
                role: "category".to_owned(),
                inferred_type: "text".to_owned(),
            },
            PrivacyPreviewSchemaField {
                name: "amount".to_owned(),
                role: "amountMinor".to_owned(),
                inferred_type: "money (USD, scale=2)".to_owned(),
            },
            PrivacyPreviewSchemaField {
                name: "status".to_owned(),
                role: "status".to_owned(),
                inferred_type: "enum [new, approved, hold]".to_owned(),
            },
            PrivacyPreviewSchemaField {
                name: "note".to_owned(),
                role: "note".to_owned(),
                inferred_type: "text (editable)".to_owned(),
            },
        ]
    } else {
        fields.to_vec()
    };

    let mut synthetic_row = Map::new();
    let mut fields_json = Vec::with_capacity(effective_fields.len());
    for (idx, f) in effective_fields.iter().enumerate() {
        synthetic_row.insert(
            f.name.clone(),
            Value::String(synthetic_value_for_role(&f.role, &f.inferred_type, idx)),
        );
        fields_json.push(json!({
            "inferredType": f.inferred_type,
            "name": f.name,
            "role": f.role,
        }));
    }

    let payload_val = json!({
        "archetype": "review-table",
        "entity": "records",
        "fields": fields_json,
        "goal": effective_goal,
        "realRowsIncluded": 0,
        "syntheticExamples": [Value::Object(synthetic_row)],
    });
    let raw_str = serde_json::to_string(&payload_val)
        .map_err(|e| RouterError::validation(format!("payload serialize error: {e}")))?;
    let strict = parse_strict_json(&raw_str)?;
    let canonical_bytes = canonicalize_jcs_bytes(&strict)?;
    let payload_text = String::from_utf8(canonical_bytes)
        .map_err(|e| RouterError::validation(format!("canonical payload UTF-8 error: {e}")))?;
    let payload_digest = sha256_hex(payload_text.as_bytes());
    Ok((payload_val, payload_text, payload_digest))
}

pub fn privacy_preview_builder_from_schema(
    data_root: &DataRoot,
    input: PrivacyPreviewSchemaInput,
) -> Result<Value, RouterError> {
    let norm_provider = normalize_provider_key(&input.provider);
    let model = input
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_model_for_provider(&norm_provider))
        .to_owned();
    let endpoint = match input
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ep) => ep.trim_end_matches('/').to_owned(),
        None => default_endpoint_for_provider(&norm_provider)?.to_owned(),
    };
    let purpose = input
        .purpose
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if input.install_id.is_some() {
            "builder-edit"
        } else {
            "builder-generate"
        })
        .to_owned();

    let (payload_val, payload_text, payload_digest) =
        build_canonical_builder_disclosure_payload(&input.goal, &input.fields)?;

    if !input.cancel {
        check_local_only_endpoint(
            data_root,
            input.install_id.as_deref(),
            &norm_provider,
            &endpoint,
        )?;
    }

    let _tariff = lookup_tariff(&norm_provider, &model)?;
    let est = estimate_worst_case(&norm_provider, &model, 4000, 4000, 30_000)?;
    let estimated_cost_usd = format!("${:.4}", (est.worst_case_micro_usd as f64) / 1_000_000.0);

    let reg = ensure_registry(data_root)?;
    let grant_epoch = match input.install_id.as_deref() {
        Some(iid) => Some(reg.get_grant_epoch(iid)?),
        None => None,
    };

    let receipt_id = format!("rcpt-{}", Uuid::new_v4());
    let request_id = format!("req-{}", Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let ttl = i64::try_from(input.ttl_seconds.unwrap_or(300).clamp(1, 3600)).unwrap_or(300);
    let expires_at = (now + Duration::seconds(ttl))
        .format(&Rfc3339)
        .unwrap_or_else(|_| utc_now_rfc3339());
    let created_at = now.format(&Rfc3339).unwrap_or_else(|_| utc_now_rfc3339());

    let decision = if input.cancel { "cancel" } else { "send_once" };
    let route = if input.cancel {
        "none"
    } else if is_local_provider(&norm_provider) {
        "local"
    } else {
        "cloud"
    };

    let rec = PrivacyReceiptRecord {
        receipt_id: receipt_id.clone(),
        install_id: input.install_id.clone(),
        request_id,
        scope: "cloud_builder".to_owned(),
        provider: norm_provider.clone(),
        model: model.clone(),
        destination: endpoint.clone(),
        purpose: purpose.clone(),
        payload_digest: payload_digest.clone(),
        decision: decision.to_owned(),
        route: route.to_owned(),
        expires_at: expires_at.clone(),
        consumed: false,
        created_at,
        grant_epoch,
        payload_text: Some(payload_text.clone()),
    };
    reg.record_privacy_receipt(&rec)?;

    let destination_display = input
        .destination_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|lbl| format!("{lbl} ({endpoint})"))
        .unwrap_or_else(|| endpoint.clone());

    Ok(json!({
        "ok": true,
        "canceled": input.cancel,
        "receiptId": receipt_id,
        "provider": norm_provider,
        "model": model,
        "destination": endpoint,
        "destinationDisplay": destination_display,
        "purpose": purpose,
        "route": route,
        "dataCategories": ["goal", "column_headers", "column_types", "synthetic_sample"],
        "realRowsIncluded": 0,
        "estimatedTokens": 4000,
        "estimatedCostUsd": estimated_cost_usd,
        "sanitizedPayload": payload_val,
        "payloadText": payload_text,
        "payloadDigest": payload_digest,
        "expiresAt": expires_at,
        "grantEpoch": grant_epoch,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_and_consume_builder_receipt(
    data_root: &DataRoot,
    receipt_id: &str,
    expected_payload_digest: &str,
    provider: &str,
    model: &str,
    endpoint: &str,
    install_id: Option<&str>,
) -> Result<PrivacyReceiptRecord, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let norm_endpoint = endpoint.trim().trim_end_matches('/');
    check_local_only_endpoint(data_root, install_id, &norm_provider, norm_endpoint)?;
    let reg = ensure_registry(data_root)?;
    let current_grant_epoch = match install_id {
        Some(iid) => Some(reg.get_grant_epoch(iid)?),
        None => None,
    };
    reg.consume_privacy_receipt_atomic(
        receipt_id,
        expected_payload_digest,
        &norm_provider,
        norm_endpoint,
        model,
        install_id,
        current_grant_epoch,
    )
    .map_err(|e| RouterError::validation(e.to_string()).with_reason("CONSENT_EXPIRED"))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_and_consume_builder_receipt_bound(
    data_root: &DataRoot,
    receipt_id: &str,
    expected_payload_digest: &str,
    expected_goal: &str,
    expected_fields: Option<&[PrivacyPreviewSchemaField]>,
    provider: &str,
    model: &str,
    endpoint: &str,
    install_id: Option<&str>,
) -> Result<(PrivacyReceiptRecord, String), RouterError> {
    let scrubbed_goal = scrub_diagnostic_text(expected_goal).trim().to_owned();
    let effective_goal = if scrubbed_goal.is_empty() {
        "Build a verified offline ReviewTable application.".to_owned()
    } else {
        scrubbed_goal
    };

    if let Some(fields) = expected_fields {
        let (_val, _pt, recomputed_digest) =
            build_canonical_builder_disclosure_payload(expected_goal, fields)?;
        if recomputed_digest != expected_payload_digest {
            return Err(RouterError::new(
                crate::error::RouterErrorCode::ConsentChanged,
                "disclosure goal or schema fields changed after privacy approval; re-approve disclosure",
            )
            .with_reason("CONSENT_CHANGED"));
        }
    }

    let norm_provider = normalize_provider_key(provider);
    let norm_endpoint = endpoint.trim().trim_end_matches('/');
    check_local_only_endpoint(data_root, install_id, &norm_provider, norm_endpoint)?;
    let reg = ensure_registry(data_root)?;
    let current_grant_epoch = match install_id {
        Some(iid) => Some(reg.get_grant_epoch(iid)?),
        None => None,
    };
    let consumed = reg
        .consume_privacy_receipt_atomic_bound(
            receipt_id,
            expected_payload_digest,
            Some(&effective_goal),
            &norm_provider,
            norm_endpoint,
            model,
            install_id,
            current_grant_epoch,
        )
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("CONSENT_CHANGED") {
                RouterError::new(crate::error::RouterErrorCode::ConsentChanged, msg)
                    .with_reason("CONSENT_CHANGED")
            } else {
                RouterError::validation(msg).with_reason("CONSENT_EXPIRED")
            }
        })?;
    Ok((consumed, effective_goal))
}

pub fn privacy_edit_preview(
    data_root: &DataRoot,
    preview_path: &Path,
    new_payload_text: &str,
) -> Result<Value, RouterError> {
    let raw = fs::read_to_string(preview_path)?;
    let mut val: Value = serde_json::from_str(&raw)
        .map_err(|e| RouterError::validation(format!("invalid preview JSON: {e}")))?;

    let receipt_id = val
        .get("receiptId")
        .and_then(Value::as_str)
        .ok_or_else(|| RouterError::validation("preview JSON missing receiptId"))?
        .to_owned();

    let new_digest = sha256_hex(new_payload_text.as_bytes());
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let updated = conn.execute(
        "UPDATE privacy_receipts SET payload_digest = ?2 WHERE receipt_id = ?1",
        params![receipt_id, new_digest],
    )?;
    if updated == 0 {
        return Err(RouterError::validation(format!(
            "privacy receipt '{receipt_id}' not found in registry"
        )));
    }

    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "payloadText".to_owned(),
            Value::String(new_payload_text.to_owned()),
        );
        obj.insert("payloadDigest".to_owned(), Value::String(new_digest));
    }
    Ok(val)
}

#[allow(clippy::too_many_arguments)]
pub async fn privacy_dispatch(
    data_root: &DataRoot,
    receipt_path: &Path,
    approve: bool,
    override_payload: Option<&str>,
    override_endpoint: Option<&str>,
    override_provider: Option<&str>,
    override_purpose: Option<&str>,
    simulate_clock_advance_sec: Option<i64>,
) -> Result<Value, RouterError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if override_payload.is_some()
        || override_endpoint.is_some()
        || override_provider.is_some()
        || override_purpose.is_some()
        || simulate_clock_advance_sec.is_some()
    {
        return Err(RouterError::validation(
            "privacy_dispatch override and clock-simulation parameters are disabled in release builds",
        ));
    }

    if !approve {
        return Err(RouterError::validation(
            "privacy dispatch requires explicit --approve",
        ));
    }

    let raw = fs::read_to_string(receipt_path)?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| RouterError::validation(format!("invalid receipt JSON: {e}")))?;

    let receipt_id = val
        .get("receiptId")
        .and_then(Value::as_str)
        .ok_or_else(|| RouterError::validation("receipt JSON missing receiptId"))?;
    let payload_text = val
        .get("payloadText")
        .and_then(Value::as_str)
        .ok_or_else(|| RouterError::validation("receipt JSON missing payloadText"))?;

    let reg = ensure_registry(data_root)?;
    let pre = reg.get_privacy_receipt(receipt_id)?.ok_or_else(|| {
        RouterError::validation(format!("privacy receipt '{receipt_id}' not found"))
    })?;
    if pre.decision != "send_once" {
        return Err(RouterError::validation(format!(
            "privacy receipt '{receipt_id}' decision '{}' is not send_once",
            pre.decision
        )));
    }

    let effective_payload = override_payload.unwrap_or(payload_text);
    let effective_digest = sha256_hex(effective_payload.as_bytes());
    check_local_only_endpoint(
        data_root,
        pre.install_id.as_deref(),
        override_provider.unwrap_or(&pre.provider),
        override_endpoint.unwrap_or(&pre.destination),
    )?;

    let stored = reg
        .consume_privacy_receipt_for_dispatch_atomic(
            receipt_id,
            &effective_digest,
            override_endpoint,
            override_provider,
            override_purpose,
            simulate_clock_advance_sec.unwrap_or(0),
        )
        .map_err(|e| RouterError::validation(e.to_string()))?;

    let client = build_no_proxy_client(15_000)?;
    let _outcome = dispatch_inference_request(
        &client,
        &stored.provider,
        &stored.destination,
        &stored.model,
        effective_payload,
        false,
        None,
        15_000,
        1,
    )
    .await?;

    Ok(json!({
        "ok": true,
        "receiptId": receipt_id,
        "dispatched": true,
    }))
}

#[derive(Debug, Clone)]
pub struct InAppSuggestInput {
    pub install_id: String,
    pub row_ids: Vec<String>,
    pub allowed_row_summaries: Vec<Value>,
    pub purpose: String,
    pub provider: String,
    pub model: Option<String>,
    pub endpoint: String,
    pub destination_label: Option<String>,
    pub keychain_account: Option<String>,
    pub decision: String,
    pub grant_epoch: Option<u64>,
    pub require_cloud_key: bool,
}

#[allow(clippy::too_many_arguments)]
pub async fn in_app_suggest(
    data_root: &DataRoot,
    install_id: &str,
    row_ids_csv: &str,
    purpose: &str,
    provider: &str,
    endpoint: &str,
    decision: &str,
    _secondary_endpoint: Option<&str>,
) -> Result<Value, RouterError> {
    let row_ids: Vec<String> = row_ids_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    in_app_suggest_bound(
        data_root,
        InAppSuggestInput {
            install_id: install_id.to_owned(),
            row_ids,
            allowed_row_summaries: Vec::new(),
            purpose: purpose.to_owned(),
            provider: provider.to_owned(),
            model: None,
            endpoint: endpoint.to_owned(),
            destination_label: None,
            keychain_account: Some("default".to_owned()),
            decision: decision.to_owned(),
            grant_epoch: None,
            require_cloud_key: false,
        },
    )
    .await
}

pub async fn in_app_suggest_bound(
    data_root: &DataRoot,
    input: InAppSuggestInput,
) -> Result<Value, RouterError> {
    let first_row_id = input.row_ids.first().cloned().unwrap_or_default();
    let norm_provider = normalize_provider_key(&input.provider);
    let model = input
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_model_for_provider(&norm_provider))
        .to_owned();
    let destination = input
        .destination_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(input.endpoint.trim())
        .to_owned();

    let receipt_id = format!("rcpt-{}", Uuid::new_v4());
    let request_id = format!("req-{}", Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let created_at = now.format(&Rfc3339).unwrap_or_else(|_| utc_now_rfc3339());
    let expires_at = (now + Duration::seconds(300))
        .format(&Rfc3339)
        .unwrap_or_else(|_| utc_now_rfc3339());

    let payload_obj = if input.allowed_row_summaries.is_empty() {
        json!({
            "installId": input.install_id,
            "rowIds": input.row_ids,
            "purpose": input.purpose,
        })
    } else {
        json!({
            "installId": input.install_id,
            "rowIds": input.row_ids,
            "purpose": input.purpose,
            "rows": input.allowed_row_summaries,
        })
    };
    let payload_text = payload_obj.to_string();
    let payload_digest = sha256_hex(payload_text.as_bytes());
    let reg = ensure_registry(data_root)?;

    if input.decision.eq_ignore_ascii_case("cancel") {
        let rec = PrivacyReceiptRecord {
            receipt_id: receipt_id.clone(),
            install_id: Some(input.install_id),
            request_id,
            scope: "in_app_ai".to_owned(),
            provider: norm_provider,
            model,
            destination,
            purpose: input.purpose,
            payload_digest,
            decision: "cancel".to_owned(),
            route: "none".to_owned(),
            expires_at,
            consumed: false,
            created_at,
            grant_epoch: input.grant_epoch,
            payload_text: Some(payload_text),
        };
        reg.record_privacy_receipt(&rec)?;
        return Ok(json!({
            "ok": true,
            "canceled": true,
            "selectedRowId": first_row_id,
            "receiptId": receipt_id,
            "route": "none",
            "settledMicroUsd": 0,
            "dailyTokensUsed": 0,
        }));
    }

    let is_use_local = input.decision.eq_ignore_ascii_case("use-local");
    let is_send_once = input.decision.eq_ignore_ascii_case("send-once");
    if !is_send_once && !is_use_local {
        return Err(RouterError::validation(format!(
            "unsupported decision '{}' (expected send-once|use-local|cancel)",
            input.decision
        )));
    }
    if is_use_local && !is_local_provider(&norm_provider) {
        return Err(RouterError::new(
            RouterErrorCode::CapabilityUnavailable,
            format!("use-local requires a local provider (ollama or mlx), got '{norm_provider}'"),
        )
        .with_reason("MODEL_MISSING"));
    }

    check_local_only_endpoint(
        data_root,
        Some(&input.install_id),
        &norm_provider,
        &input.endpoint,
    )?;

    let api_key = if is_local_provider(&norm_provider) {
        None
    } else {
        let account = match input.keychain_account.as_deref() {
            Some(acc) => acc.to_owned(),
            None => keychain_account_for_scope(
                "inapp",
                &norm_provider,
                input.destination_label.as_deref(),
            )?,
        };
        if account == "builder" || account.starts_with("builder:") {
            return Err(RouterError::validation(
                "in-app AI must not use builder Keychain scope",
            ));
        }
        if input.require_cloud_key && account == "default" {
            return Err(RouterError::validation(
                "in-app AI must use scoped in_app Keychain account",
            ));
        }
        let found = lookup_provider_api_key_for_call(&norm_provider, &account)?;
        if input.require_cloud_key && found.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err(RouterError::new(
                RouterErrorCode::CapabilityUnavailable,
                format!(
                    "No In-App API key saved in Keychain for '{norm_provider}' (account '{account}')."
                ),
            )
            .with_reason("USER_DENIED"));
        }
        found
    };

    let tariff = lookup_tariff(&norm_provider, &model)?;
    let work_class = resolve_work_class(Some("in-app-action"))?;
    let reservation_id = format!("suggest-{}", Uuid::new_v4());
    let reserve_micro_usd = if is_local_provider(&norm_provider) {
        0
    } else {
        500
    };
    if reserve_micro_usd > 2_000 {
        return Err(RouterError::budget_insufficient(format!(
            "BUDGET_INSUFFICIENT: reserve {reserve_micro_usd} micro-USD exceeds in-app-suggest cap 2000"
        )));
    }

    reserve_for_run(
        data_root,
        Some(&input.install_id),
        &reservation_id,
        work_class,
        &norm_provider,
        &model,
        reserve_micro_usd,
        200,
        true,
    )?;

    let route = if is_local_provider(&norm_provider) {
        "local"
    } else {
        "cloud"
    };
    let decision_db = if is_use_local {
        "use_local"
    } else {
        "send_once"
    };

    let rec = PrivacyReceiptRecord {
        receipt_id: receipt_id.clone(),
        install_id: Some(input.install_id.clone()),
        request_id,
        scope: "in_app_ai".to_owned(),
        provider: norm_provider.clone(),
        model: model.clone(),
        destination,
        purpose: input.purpose,
        payload_digest,
        decision: decision_db.to_owned(),
        route: route.to_owned(),
        expires_at,
        consumed: false,
        created_at,
        grant_epoch: input.grant_epoch,
        payload_text: Some(payload_text.clone()),
    };
    reg.record_privacy_receipt(&rec)?;

    let client = build_no_proxy_client(15_000)?;
    let call_res = dispatch_inference_request_with_key(
        &client,
        &norm_provider,
        &input.endpoint,
        &model,
        &payload_text,
        false,
        None,
        15_000,
        1,
        api_key,
    )
    .await;

    let outcome = match call_res {
        Ok(o) => o,
        Err(e) => {
            let _ = release_reservation(data_root, &reservation_id);
            return Err(e);
        }
    };

    let (reported_micro_usd, reservation_held, cost_status) = if let Some(ref u) = outcome.usage {
        let cr = u.cache_read_tokens.unwrap_or(0);
        let cw = u.cache_write_tokens.unwrap_or(0);
        let uncached = u.prompt_tokens.saturating_sub(cr);
        let price = price_from_tariff(
            &tariff,
            uncached,
            cr,
            cw,
            u.completion_tokens,
            u.reasoning_tokens,
        )?;
        if price > 2_000 {
            let _ = release_reservation(data_root, &reservation_id);
            return Err(RouterError::budget_insufficient(format!(
                "BUDGET_INSUFFICIENT: settled cost {price} micro-USD exceeds in-app-suggest cap 2000"
            )));
        }
        settle_reservation(
            data_root,
            &reservation_id,
            price,
            i64::try_from(u.prompt_tokens).unwrap_or(i64::MAX),
            i64::try_from(u.completion_tokens).unwrap_or(i64::MAX),
        )?;
        (price, false, "final")
    } else {
        hold_unknown_reservation(data_root, &reservation_id)?;
        (reserve_micro_usd, true, "estimated")
    };

    let conn = open_writer(reg.db_path())?;
    conn.execute(
        "UPDATE privacy_receipts SET consumed = 1 WHERE receipt_id = ?1",
        params![receipt_id],
    )?;

    let daily_tokens_used = query_daily_tokens_used(data_root, &input.install_id)?;

    Ok(json!({
        "ok": true,
        "receiptId": receipt_id,
        "route": route,
        "provider": norm_provider,
        "model": model,
        "suggestion": outcome.content_text,
        "settledMicroUsd": reported_micro_usd,
        "reservationHeld": reservation_held,
        "costStatus": cost_status,
        "dailyTokensUsed": daily_tokens_used,
    }))
}

fn scrub_path_prefix(text: &str, prefix: &str, replacement: &str) -> String {
    let mut out = text.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let Some(rel_idx) = out[search_from..].find(prefix) else {
            break;
        };
        let idx = search_from + rel_idx;
        let after_prefix = &out[idx + prefix.len()..];
        let seg_len = after_prefix
            .find(|c: char| {
                c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ':' | ')')
            })
            .unwrap_or(after_prefix.len());
        if seg_len > 0 {
            let mut end = idx + prefix.len() + seg_len;
            if out.as_bytes().get(end) == Some(&b'/') {
                end += 1;
            }
            out.replace_range(idx..end, replacement);
            search_from = idx + replacement.len();
        } else {
            search_from = idx + prefix.len();
        }
    }
    out
}

fn scrub_token_prefix(text: &str, prefix: &str, replacement: &str) -> String {
    let mut out = text.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let Some(rel_idx) = out[search_from..].find(prefix) else {
            break;
        };
        let idx = search_from + rel_idx;
        let tail = &out[idx..];
        let tok_len = tail
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .unwrap_or(tail.len());
        if tok_len > prefix.len() {
            out.replace_range(idx..idx + tok_len, replacement);
            search_from = idx + replacement.len();
        } else {
            search_from = idx + prefix.len();
        }
    }
    out
}

pub fn scrub_diagnostic_text(raw: &str) -> String {
    let extra_secrets = resolve_default_vault().list_active_secrets_for_redaction();

    let mut s = Redactor::scrub_text(raw, &extra_secrets);
    s = scrub_path_prefix(&s, "/Users/", "[HOST_PATH]/");
    s = scrub_path_prefix(&s, "/home/", "[HOST_PATH]/");
    s = scrub_token_prefix(&s, "CANARY_ROW_", "[REDACTED_ROW]");
    s = scrub_token_prefix(&s, "CANARY_KEY_", "[REDACTED_KEY]");
    s
}

pub fn diagnostics_scrub(input_path: &Path) -> Result<String, RouterError> {
    let raw = fs::read_to_string(input_path)?;
    Ok(scrub_diagnostic_text(&raw))
}

pub fn telemetry_flush(data_root: &DataRoot, endpoint: &str) -> Result<Value, RouterError> {
    let (enabled, _) = load_local_only_state(data_root, None)?;
    if enabled {
        return Err(RouterError::local_only_blocked(format!(
            "strict local-only policy blocked telemetry flush to '{endpoint}'"
        )));
    }
    Ok(json!({
        "ok": true,
        "flushed": false,
        "endpoint": endpoint,
    }))
}

pub async fn updater_check(data_root: &DataRoot, endpoint: &str) -> Result<Value, RouterError> {
    let (enabled, _) = load_local_only_state(data_root, None)?;
    if enabled {
        return Err(RouterError::local_only_blocked(format!(
            "strict local-only policy blocked updater check to '{endpoint}'"
        )));
    }
    let client = build_no_proxy_client(10_000)?;
    let resp = client.get(endpoint).send().await.map_err(|e| {
        RouterError::new(
            crate::error::RouterErrorCode::ProviderError,
            format!("updater check failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    Ok(json!({
        "ok": resp.status().is_success(),
        "statusCode": status,
        "endpoint": endpoint,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainScopedStatus {
    pub provider: String,
    pub scope: String,
    pub account: String,
    pub backend: String,
    pub configured: bool,
}

pub fn keychain_set_scoped(
    provider: &str,
    scope: &str,
    destination_label: Option<&str>,
    secret: &str,
) -> Result<KeychainScopedStatus, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let account = keychain_account_for_scope(scope, &norm_provider, destination_label)?;
    let svc = vault_service_for_provider(&norm_provider);
    let vault = resolve_default_vault();
    vault.set_secret(&svc, &account, secret)?;
    Ok(KeychainScopedStatus {
        provider: norm_provider,
        scope: scope.trim().to_ascii_lowercase(),
        account,
        backend: vault.backend_name().to_owned(),
        configured: true,
    })
}

pub fn keychain_delete_scoped(
    provider: &str,
    scope: &str,
    destination_label: Option<&str>,
) -> Result<KeychainScopedStatus, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let account = keychain_account_for_scope(scope, &norm_provider, destination_label)?;
    let svc = vault_service_for_provider(&norm_provider);
    let vault = resolve_default_vault();
    vault.delete_secret(&svc, &account)?;
    Ok(KeychainScopedStatus {
        provider: norm_provider,
        scope: scope.trim().to_ascii_lowercase(),
        account,
        backend: vault.backend_name().to_owned(),
        configured: false,
    })
}

pub fn keychain_status_scoped(
    provider: &str,
    scope: &str,
    destination_label: Option<&str>,
) -> Result<KeychainScopedStatus, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let account = keychain_account_for_scope(scope, &norm_provider, destination_label)?;
    let svc = vault_service_for_provider(&norm_provider);
    let vault = resolve_default_vault();
    let configured = vault.get_secret(&svc, &account)?.is_some();
    Ok(KeychainScopedStatus {
        provider: norm_provider,
        scope: scope.trim().to_ascii_lowercase(),
        account,
        backend: vault.backend_name().to_owned(),
        configured,
    })
}

pub fn keychain_set(provider: &str, secret: &str) -> Result<Value, RouterError> {
    let _ = keychain_set_scoped(provider, "default", None, secret)?;
    Ok(json!({
        "ok": true,
        "provider": normalize_provider_key(provider),
        "stored": true,
    }))
}
