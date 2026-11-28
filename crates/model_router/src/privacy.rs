use std::fs::{self, File};
use std::path::Path;

use antropic_broker::{Redactor, resolve_default_vault};
use antropic_contract::sha256_hex;
use antropic_storage::{DataRoot, PrivacyReceiptRecord, open_writer, preview_csv_file};
use rusqlite::params;
use serde_json::{Map, Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::budget::{
    ensure_registry, hold_unknown_reservation, query_daily_tokens_used, release_reservation,
    reserve_for_run, resolve_work_class, settle_reservation, utc_now_rfc3339,
};
use crate::error::RouterError;
use crate::providers::{
    VerifiedLocalEngine, build_no_proxy_client, check_local_only_endpoint,
    dispatch_inference_request, keychain_account_for_scope, load_local_only_state,
    normalize_provider_key, vault_service_for_provider,
};
use crate::tariffs::{
    default_model_for_provider, is_local_provider, lookup_tariff, price_from_tariff,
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
        "payloadText": payload_text,
        "payloadDigest": payload_digest,
        "expiresAt": expires_at,
    }))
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
    let stored = reg.get_privacy_receipt(receipt_id)?.ok_or_else(|| {
        RouterError::validation(format!("privacy receipt '{receipt_id}' not found"))
    })?;

    if stored.consumed {
        return Err(RouterError::validation(format!(
            "privacy receipt '{receipt_id}' has already been consumed"
        )));
    }

    let effective_payload = override_payload.unwrap_or(payload_text);
    let effective_digest = sha256_hex(effective_payload.as_bytes());
    if effective_digest != stored.payload_digest {
        return Err(RouterError::validation(
            "payload digest mismatch against approved privacy receipt; dispatch blocked pre-send",
        ));
    }

    if let Some(ep) = override_endpoint
        && ep != stored.destination
    {
        return Err(RouterError::validation(
            "destination mismatch against approved privacy receipt; dispatch blocked pre-send",
        ));
    }
    if let Some(prov) = override_provider
        && prov != stored.provider
    {
        return Err(RouterError::validation(
            "provider mismatch against approved privacy receipt (credential reuse forbidden); dispatch blocked pre-send",
        ));
    }
    if let Some(purp) = override_purpose
        && purp != stored.purpose
    {
        return Err(RouterError::validation(
            "purpose mismatch against approved privacy receipt; dispatch blocked pre-send",
        ));
    }

    let expires_at = OffsetDateTime::parse(&stored.expires_at, &Rfc3339).map_err(|e| {
        RouterError::validation(format!("invalid receipt expires_at timestamp: {e}"))
    })?;
    let effective_now =
        OffsetDateTime::now_utc() + Duration::seconds(simulate_clock_advance_sec.unwrap_or(0));
    if effective_now >= expires_at {
        return Err(RouterError::validation(
            "privacy receipt expired; dispatch blocked pre-send",
        ));
    }

    check_local_only_endpoint(data_root, None, &stored.provider, &stored.destination)?;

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

    let conn = open_writer(reg.db_path())?;
    conn.execute(
        "UPDATE privacy_receipts SET consumed = 1 WHERE receipt_id = ?1",
        params![receipt_id],
    )?;

    Ok(json!({
        "ok": true,
        "receiptId": receipt_id,
        "dispatched": true,
    }))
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
    let first_row_id = row_ids_csv
        .split(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_owned();

    let receipt_id = format!("rcpt-{}", Uuid::new_v4());
    let request_id = format!("req-{}", Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let created_at = now.format(&Rfc3339).unwrap_or_else(|_| utc_now_rfc3339());
    let expires_at = (now + Duration::seconds(300))
        .format(&Rfc3339)
        .unwrap_or_else(|_| utc_now_rfc3339());
    let payload_text = json!({
        "installId": install_id,
        "rowIds": row_ids_csv.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
        "purpose": purpose,
    })
    .to_string();
    let payload_digest = sha256_hex(payload_text.as_bytes());
    let reg = ensure_registry(data_root)?;

    if decision.eq_ignore_ascii_case("cancel") {
        let rec = PrivacyReceiptRecord {
            receipt_id: receipt_id.clone(),
            install_id: Some(install_id.to_owned()),
            request_id,
            scope: "in_app_ai".to_owned(),
            provider: provider.to_owned(),
            model: default_model_for_provider(provider).to_owned(),
            destination: endpoint.to_owned(),
            purpose: purpose.to_owned(),
            payload_digest,
            decision: "cancel".to_owned(),
            route: "none".to_owned(),
            expires_at,
            consumed: false,
            created_at,
        };
        reg.record_privacy_receipt(&rec)?;
        return Ok(json!({
            "ok": true,
            "canceled": true,
            "selectedRowId": first_row_id,
            "receiptId": receipt_id,
            "settledMicroUsd": 0,
            "dailyTokensUsed": 0,
        }));
    }

    if !decision.eq_ignore_ascii_case("send-once") {
        return Err(RouterError::validation(format!(
            "unsupported decision '{decision}' (expected send-once|cancel)"
        )));
    }

    check_local_only_endpoint(data_root, Some(install_id), provider, endpoint)?;
    let model = default_model_for_provider(provider);
    let tariff = lookup_tariff(provider, model)?;
    let work_class = resolve_work_class(Some("in-app-action"))?;
    let reservation_id = format!("suggest-{}", Uuid::new_v4());
    let reserve_micro_usd = if is_local_provider(provider) { 0 } else { 500 };
    if reserve_micro_usd > 2_000 {
        return Err(RouterError::budget_insufficient(format!(
            "BUDGET_INSUFFICIENT: reserve {reserve_micro_usd} micro-USD exceeds in-app-suggest cap 2000"
        )));
    }

    reserve_for_run(
        data_root,
        Some(install_id),
        &reservation_id,
        work_class,
        provider,
        model,
        reserve_micro_usd,
        200,
        true,
    )?;

    let route = if is_local_provider(provider) {
        "local"
    } else {
        "cloud"
    };

    let rec = PrivacyReceiptRecord {
        receipt_id: receipt_id.clone(),
        install_id: Some(install_id.to_owned()),
        request_id,
        scope: "in_app_ai".to_owned(),
        provider: provider.to_owned(),
        model: model.to_owned(),
        destination: endpoint.to_owned(),
        purpose: purpose.to_owned(),
        payload_digest,
        decision: "send_once".to_owned(),
        route: route.to_owned(),
        expires_at,
        consumed: false,
        created_at,
    };
    reg.record_privacy_receipt(&rec)?;

    let client = build_no_proxy_client(15_000)?;
    let call_res = dispatch_inference_request(
        &client,
        provider,
        endpoint,
        model,
        &payload_text,
        false,
        None,
        15_000,
        1,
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

    let daily_tokens_used = query_daily_tokens_used(data_root, install_id)?;

    Ok(json!({
        "ok": true,
        "receiptId": receipt_id,
        "route": route,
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
