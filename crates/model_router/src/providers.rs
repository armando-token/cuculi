use std::env;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use antropic_broker::resolve_default_vault;
use antropic_contract::{AppSpecV1, parse_and_validate_app_spec};
use antropic_storage::{DataRoot, open_writer};
use futures_util::StreamExt;
use reqwest::Client;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::sleep;
use url::{Host, Url};
use uuid::Uuid;

use crate::budget::{
    LedgerSummary, ensure_registry, hold_unknown_reservation, release_reservation, reserve_for_run,
    resolve_work_class, settle_reservation,
};
use crate::error::RouterError;
use crate::tariffs::{
    TARIFF_VERSION, default_model_for_provider, estimate_worst_case, is_cloud_provider,
    is_local_provider, lookup_tariff, price_from_tariff,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedLocalEngine {
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedUsage {
    pub is_final: bool,
    pub provider_request_id: String,
    pub tariff_version: String,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateResult {
    pub ok: bool,
    pub output: AppSpecV1,
    pub usage: NormalizedUsage,
    pub settled_micro_usd: i64,
    pub reservation_held: bool,
    pub cost_status: String,
    pub disposition: String,
    pub ledger: LedgerSummary,
}

#[derive(Debug, Clone)]
pub struct GenerateOptions {
    pub goal: String,
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub app_id: Option<String>,
    pub base_spec: Option<AppSpecV1>,
    pub base_digest: Option<String>,
    pub work_class: Option<String>,
    pub deadline_ms: Option<u64>,
    pub max_attempts: u32,
    pub no_repair: bool,
    pub stream: bool,
    pub cancel_after_ms: Option<u64>,
    pub keychain_account: Option<String>,
}

pub fn default_endpoint_for_provider(provider: &str) -> Result<&'static str, RouterError> {
    match normalize_provider_key(provider).as_str() {
        "openai" => Ok("https://api.openai.com"),
        "google" => Ok("https://generativelanguage.googleapis.com"),
        "anthropic" => Ok("https://api.anthropic.com"),
        "openrouter" => Ok("https://openrouter.ai/api"),
        "ollama" => Ok("http://127.0.0.1:11434"),
        "mlx" => Ok("http://127.0.0.1:8080"),
        "openai-compat" => Err(RouterError::validation(
            "openai-compat provider requires an explicit endpoint URL",
        )),
        other => Err(RouterError::validation(format!(
            "unknown provider '{other}' has no default endpoint"
        ))),
    }
}

fn bound_diagnostic_msg(raw: &str) -> String {
    let scrubbed = crate::privacy::scrub_diagnostic_text(raw);
    let trimmed = scrubbed.trim();
    if trimmed.len() <= 512 {
        return trimmed.to_owned();
    }
    let mut end = 509;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

#[derive(Debug, Clone)]
pub struct RawUsageCounts {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub reasoning_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct ProviderCallOutcome {
    pub content_text: String,
    pub provider_request_id: String,
    pub usage: Option<RawUsageCounts>,
    pub attempts_made: u32,
}

pub fn normalize_provider_key(provider: &str) -> String {
    let lower = provider.trim().to_ascii_lowercase();
    match lower.as_str() {
        "openai-compatible" | "openai_compatible" | "openai_compat" => "openai-compat".to_owned(),
        _ => lower,
    }
}

pub fn vault_service_for_provider(provider: &str) -> String {
    format!("antropic.provider.{}", normalize_provider_key(provider))
}

pub fn keychain_account_for_scope(
    scope: &str,
    provider: &str,
    destination_label: Option<&str>,
) -> Result<String, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let norm_scope = scope.trim().to_ascii_lowercase();
    let dest = destination_label.map(str::trim).unwrap_or("");
    if norm_provider == "openai-compat" && norm_scope != "default" && dest.is_empty() {
        return Err(RouterError::validation(
            "custom openai-compatible provider requires non-empty destinationLabel",
        ));
    }
    match norm_scope.as_str() {
        "builder" => {
            if norm_provider == "openai-compat" {
                Ok(format!("builder:{dest}"))
            } else {
                Ok("builder".to_owned())
            }
        }
        "inapp" | "in_app" | "in-app" => {
            if norm_provider == "openai-compat" {
                Ok(format!("in_app:{dest}"))
            } else {
                Ok("in_app".to_owned())
            }
        }
        "default" => Ok("default".to_owned()),
        other => Err(RouterError::validation(format!(
            "invalid keychain scope '{other}' (expected builder|inapp)"
        ))),
    }
}

pub fn is_isolated_vault_active() -> bool {
    env::var_os("ANTROPIC_VAULT_FILE").is_some_and(|v| !v.is_empty())
        || env::var("ANTROPIC_KEYCHAIN_MODE")
            .map(|m| m.eq_ignore_ascii_case("file"))
            .unwrap_or(false)
        || env::var_os("ANTROPIC_KEYCHAIN_PATH").is_some_and(|v| !v.is_empty())
        || env::var("E2E_KEYCHAIN_ACTIVE").as_deref() == Ok("1")
}

pub fn lookup_provider_api_key_strict(
    provider: &str,
    account: &str,
) -> Result<Option<String>, RouterError> {
    let svc = vault_service_for_provider(provider);
    let vault = resolve_default_vault();
    vault.get_secret(&svc, account).map_err(RouterError::from)
}

pub fn lookup_provider_api_key(provider: &str) -> Option<String> {
    lookup_provider_api_key_strict(provider, "default")
        .ok()
        .flatten()
}

pub fn lookup_provider_api_key_for_call(
    provider: &str,
    account: &str,
) -> Result<Option<String>, RouterError> {
    let norm = normalize_provider_key(provider);
    if is_local_provider(&norm) {
        match lookup_provider_api_key_strict(&norm, account) {
            Ok(opt) => Ok(opt),
            Err(err) if err.code() == crate::error::RouterErrorCode::CapabilityUnavailable => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    } else {
        lookup_provider_api_key_strict(&norm, account)
    }
}

pub fn build_no_proxy_client(timeout_ms: u64) -> Result<Client, RouterError> {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(timeout_ms.max(1)))
        .build()
        .map_err(|e| RouterError::validation(format!("failed to construct HTTP client: {e}")))
}

pub fn load_local_only_state(
    data_root: &DataRoot,
    scope: Option<&str>,
) -> Result<(bool, Vec<VerifiedLocalEngine>), RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let scope_key = scope.unwrap_or("*");

    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT enabled, verified_local_engines_json FROM local_only_policy WHERE scope_id = ?1",
            params![scope_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let (enabled, raw_json) = if let Some(pair) = row {
        (pair.0 != 0, pair.1)
    } else if scope_key != "*" {
        let global: Option<(i64, String)> = conn
            .query_row(
                "SELECT enabled, verified_local_engines_json FROM local_only_policy WHERE scope_id = '*'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match global {
            Some((en, j)) => (en != 0, j),
            None => (false, "[]".to_owned()),
        }
    } else {
        (false, "[]".to_owned())
    };

    let engines: Vec<VerifiedLocalEngine> = serde_json::from_str(&raw_json).unwrap_or_default();
    Ok((enabled, engines))
}

fn normalize_url_base(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

pub fn check_local_only_endpoint(
    data_root: &DataRoot,
    scope: Option<&str>,
    provider: &str,
    endpoint: &str,
) -> Result<(), RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let (enabled, engines) = load_local_only_state(data_root, scope)?;
    if !enabled {
        return Ok(());
    }
    if is_cloud_provider(&norm_provider) {
        return Err(RouterError::local_only_unverified(format!(
            "strict local-only policy blocks cloud provider '{provider}'"
        )));
    }
    let norm_ep = normalize_url_base(endpoint);
    if norm_provider == "openai-compat" {
        let is_verified = engines
            .iter()
            .any(|e| normalize_url_base(&e.endpoint) == norm_ep);
        if !is_verified {
            return Err(RouterError::local_only_unverified(format!(
                "endpoint '{endpoint}' is unverified under strict local-only policy"
            )));
        }
    } else if is_local_provider(&norm_provider) {
        let parsed = Url::parse(endpoint).map_err(|e| {
            RouterError::local_only_unverified(format!(
                "invalid local endpoint URL '{endpoint}' under strict local-only policy: {e}"
            ))
        })?;
        let is_loopback_host = match parsed.host() {
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
            Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
            None => false,
        };
        if parsed.scheme() != "http" || !is_loopback_host {
            return Err(RouterError::local_only_unverified(format!(
                "non-loopback or non-http local endpoint '{endpoint}' blocked under strict local-only policy"
            )));
        }
        if !engines.is_empty()
            && !engines
                .iter()
                .any(|e| normalize_url_base(&e.endpoint) == norm_ep)
        {
            return Err(RouterError::local_only_unverified(format!(
                "local endpoint '{endpoint}' does not match verified local engine pin"
            )));
        }
    } else {
        return Err(RouterError::local_only_unverified(format!(
            "unrecognized provider '{provider}' blocked under strict local-only policy"
        )));
    }
    Ok(())
}

pub async fn discover_models(
    data_root: &DataRoot,
    provider: &str,
    endpoint: &str,
) -> Result<Value, RouterError> {
    discover_models_for_account(data_root, provider, endpoint, "default", None).await
}

pub async fn discover_models_for_account(
    data_root: &DataRoot,
    provider: &str,
    endpoint: &str,
    account: &str,
    pending_secret: Option<&str>,
) -> Result<Value, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    check_local_only_endpoint(data_root, None, &norm_provider, endpoint)?;
    let client = build_no_proxy_client(15_000)?;
    let base = normalize_url_base(endpoint);
    let url = if norm_provider == "ollama" {
        format!("{base}/api/tags")
    } else if norm_provider == "google" {
        format!("{base}/v1beta/models")
    } else {
        format!("{base}/v1/models")
    };

    let api_key = match pending_secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(secret) => Some(secret.to_owned()),
        None => lookup_provider_api_key_for_call(&norm_provider, account)?,
    };

    let mut req = client.get(&url);
    if let Some(key) = api_key {
        req = apply_auth_header(req, &norm_provider, &key);
    }

    let resp = req.send().await.map_err(|e| {
        RouterError::new(
            crate::error::RouterErrorCode::ProviderError,
            format!("discover request failed: {e}"),
        )
        .with_retryable(true)
    })?;
    let status = resp.status().as_u16();
    if status == 401 || status == 403 {
        return Err(RouterError::settings_repair(format!(
            "provider authentication failed with HTTP {status}"
        )));
    }
    if !resp.status().is_success() {
        return Err(RouterError::new(
            crate::error::RouterErrorCode::ProviderError,
            format!("discover failed with HTTP {status}"),
        ));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RouterError::schema_error(format!("invalid discover JSON response: {e}")))?;

    let models: Vec<Value> = if let Some(arr) = body.get("models").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(arr) = body.get("data").and_then(Value::as_array) {
        arr.clone()
    } else {
        Vec::new()
    };

    Ok(json!({
        "ok": true,
        "status": "probed",
        "provider": norm_provider,
        "endpoint": endpoint,
        "models": models,
    }))
}

pub async fn probe_endpoint(
    data_root: &DataRoot,
    provider: &str,
    endpoint: &str,
) -> Result<Value, RouterError> {
    probe_endpoint_for_account(data_root, provider, endpoint, "default", None).await
}

pub async fn probe_endpoint_for_account(
    data_root: &DataRoot,
    provider: &str,
    endpoint: &str,
    account: &str,
    pending_secret: Option<&str>,
) -> Result<Value, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let disc =
        discover_models_for_account(data_root, &norm_provider, endpoint, account, pending_secret)
            .await?;
    let model = disc
        .get("models")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|m| {
            m.get("id")
                .or_else(|| m.get("name"))
                .and_then(Value::as_str)
        })
        .unwrap_or_else(|| default_model_for_provider(&norm_provider))
        .to_owned();

    let api_key = match pending_secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(secret) => Some(secret.to_owned()),
        None => lookup_provider_api_key_for_call(&norm_provider, account)?,
    };

    let client = build_no_proxy_client(15_000)?;
    let _outcome = dispatch_inference_request_with_key(
        &client,
        &norm_provider,
        endpoint,
        &model,
        "probe capabilities",
        false,
        None,
        10_000,
        1,
        api_key,
    )
    .await?;

    Ok(json!({
        "ok": true,
        "qualified": true,
        "provider": norm_provider,
        "endpoint": endpoint,
        "model": model,
        "capabilities": {
            "schema": true,
            "patch": true,
            "cancel": true,
            "usage": true,
        }
    }))
}

fn apply_auth_header(
    req: reqwest::RequestBuilder,
    provider: &str,
    api_key: &str,
) -> reqwest::RequestBuilder {
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => req
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01"),
        "google" => req.header("x-goog-api-key", api_key),
        _ => req.bearer_auth(api_key),
    }
}

pub fn inference_endpoint_url(provider: &str, base_endpoint: &str, model: &str) -> String {
    let base = normalize_url_base(base_endpoint);
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => format!("{base}/v1/messages"),
        "google" => format!("{base}/v1beta/models/{model}:generateContent"),
        "ollama" => format!("{base}/api/chat"),
        _ => format!("{base}/v1/chat/completions"),
    }
}

pub fn build_provider_request_body(
    provider: &str,
    model: &str,
    prompt: &str,
    stream: bool,
) -> Value {
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => json!({
            "model": model,
            "max_tokens": 2048,
            "stream": stream,
            "messages": [{"role": "user", "content": prompt}],
        }),
        "google" => json!({
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        }),
        "ollama" => json!({
            "model": model,
            "stream": stream,
            "messages": [{"role": "user", "content": prompt}],
        }),
        _ => json!({
            "model": model,
            "stream": stream,
            "messages": [{"role": "user", "content": prompt}],
        }),
    }
}

fn parse_usage_from_body(provider: &str, body: &Value) -> Option<RawUsageCounts> {
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => {
            let u = body.get("usage")?;
            let inp = u.get("input_tokens").and_then(Value::as_u64)?;
            let out = u.get("output_tokens").and_then(Value::as_u64)?;
            let cache_read = u.get("cache_read_input_tokens").and_then(Value::as_u64);
            let cache_write = u.get("cache_creation_input_tokens").and_then(Value::as_u64);
            Some(RawUsageCounts {
                prompt_tokens: inp,
                completion_tokens: out,
                cache_read_tokens: cache_read,
                cache_write_tokens: cache_write,
                reasoning_tokens: 0,
            })
        }
        "google" => {
            let u = body.get("usageMetadata")?;
            let inp = u.get("promptTokenCount").and_then(Value::as_u64)?;
            let out = u.get("candidatesTokenCount").and_then(Value::as_u64)?;
            let cache_read = u.get("cachedContentTokenCount").and_then(Value::as_u64);
            Some(RawUsageCounts {
                prompt_tokens: inp,
                completion_tokens: out,
                cache_read_tokens: cache_read,
                cache_write_tokens: None,
                reasoning_tokens: 0,
            })
        }
        "ollama" => {
            let inp = body.get("prompt_eval_count").and_then(Value::as_u64)?;
            let out = body.get("eval_count").and_then(Value::as_u64)?;
            Some(RawUsageCounts {
                prompt_tokens: inp,
                completion_tokens: out,
                cache_read_tokens: None,
                cache_write_tokens: None,
                reasoning_tokens: 0,
            })
        }
        _ => {
            let u = body.get("usage")?;
            let inp = u.get("prompt_tokens").and_then(Value::as_u64)?;
            let out = u.get("completion_tokens").and_then(Value::as_u64)?;
            let cache_read = u
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64);
            let reasoning = u
                .get("completion_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(RawUsageCounts {
                prompt_tokens: inp,
                completion_tokens: out,
                cache_read_tokens: cache_read,
                cache_write_tokens: Some(0),
                reasoning_tokens: reasoning,
            })
        }
    }
}

fn extract_content_from_body(provider: &str, body: &Value) -> Option<String> {
    match provider.to_ascii_lowercase().as_str() {
        "anthropic" => body
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        "google" => body
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("content"))
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        "ollama" => body
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => body
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_inference_request(
    client: &Client,
    provider: &str,
    endpoint: &str,
    model: &str,
    prompt: &str,
    stream: bool,
    cancel_after_ms: Option<u64>,
    deadline_ms: u64,
    max_attempts: u32,
) -> Result<ProviderCallOutcome, RouterError> {
    let norm_provider = normalize_provider_key(provider);
    let api_key = lookup_provider_api_key_for_call(&norm_provider, "default")?;
    dispatch_inference_request_with_key(
        client,
        &norm_provider,
        endpoint,
        model,
        prompt,
        stream,
        cancel_after_ms,
        deadline_ms,
        max_attempts,
        api_key,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_inference_request_with_key(
    client: &Client,
    provider: &str,
    endpoint: &str,
    model: &str,
    prompt: &str,
    stream: bool,
    cancel_after_ms: Option<u64>,
    deadline_ms: u64,
    max_attempts: u32,
    api_key: Option<String>,
) -> Result<ProviderCallOutcome, RouterError> {
    let url = inference_endpoint_url(provider, endpoint, model);
    let body_json = build_provider_request_body(provider, model, prompt, stream);
    let start = Instant::now();
    let request_deadline = start + Duration::from_millis(deadline_ms.max(1));
    let max_attempts = max_attempts.max(1);

    for attempt in 1..=max_attempts {
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms >= deadline_ms {
            return Err(RouterError::validation(
                "request deadline exceeded before attempt",
            ));
        }
        let remaining_ms = deadline_ms.saturating_sub(elapsed_ms).max(1);

        let mut req = client.post(&url).json(&body_json);
        if let Some(ref k) = api_key {
            req = apply_auth_header(req, provider, k);
        }

        let resp = match tokio::time::timeout(Duration::from_millis(remaining_ms), req.send()).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let is_timeout = e.is_timeout();
                let now_elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let rem = deadline_ms.saturating_sub(now_elapsed);
                if attempt < max_attempts && rem > 0 {
                    let wait_ms = 50u64.min(rem);
                    if wait_ms > 0 {
                        sleep(Duration::from_millis(wait_ms)).await;
                    }
                    continue;
                }
                let mut err = RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    bound_diagnostic_msg(&format!("provider transport error: {e}")),
                )
                .with_retryable(true);
                if is_timeout {
                    err = err.with_reason("TIMEOUT");
                }
                return Err(err);
            }
            Err(_) => {
                return Err(RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    format!("provider request timed out after {deadline_ms}ms deadline"),
                )
                .with_retryable(true)
                .with_reason("TIMEOUT"));
            }
        };

        let status = resp.status().as_u16();
        let header_req_id = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if status == 401 || status == 403 {
            return Err(RouterError::settings_repair(format!(
                "provider returned HTTP {status}; check API key settings"
            )));
        }

        if status == 429 {
            let retry_after_secs = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(1);
            let wait_ms = retry_after_secs.saturating_mul(1000).saturating_add(25);
            let now_elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let rem = deadline_ms.saturating_sub(now_elapsed);
            if wait_ms > rem || attempt >= max_attempts {
                return Err(RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    format!(
                        "HTTP 429 rate limited (Retry-After {wait_ms}ms exceeds remaining deadline {rem}ms)"
                    ),
                )
                .with_retryable(true)
                .with_reason("RATE_LIMITED"));
            }
            sleep(Duration::from_millis(wait_ms)).await;
            continue;
        }

        if status >= 500 {
            if attempt < max_attempts {
                let backoff_ms = 50u64.saturating_mul(u64::from(attempt));
                let now_elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let rem = deadline_ms.saturating_sub(now_elapsed);
                if backoff_ms < rem {
                    sleep(Duration::from_millis(backoff_ms)).await;
                }
                continue;
            }
            return Err(RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                format!("provider returned HTTP {status} after {attempt} attempts"),
            )
            .with_retryable(true));
        }

        if !resp.status().is_success() {
            return Err(RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                format!("provider returned unexpected HTTP {status}"),
            ));
        }

        let is_sse = stream
            || resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("text/event-stream"));

        if is_sse {
            let outcome = read_sse_stream(
                resp,
                header_req_id,
                cancel_after_ms,
                request_deadline,
                attempt,
            )
            .await?;
            return Ok(outcome);
        }

        let body_elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if body_elapsed >= deadline_ms {
            return Err(RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                format!("provider body read timed out after {deadline_ms}ms deadline"),
            )
            .with_retryable(true)
            .with_reason("TIMEOUT"));
        }
        let body_rem_ms = deadline_ms.saturating_sub(body_elapsed).max(1);
        let text = match tokio::time::timeout(Duration::from_millis(body_rem_ms), resp.text()).await
        {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                let is_timeout = e.is_timeout();
                let mut err = RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    bound_diagnostic_msg(&format!("failed to read provider body: {e}")),
                );
                if is_timeout {
                    err = err.with_retryable(true).with_reason("TIMEOUT");
                }
                return Err(err);
            }
            Err(_) => {
                return Err(RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    format!("provider body read timed out after {deadline_ms}ms deadline"),
                )
                .with_retryable(true)
                .with_reason("TIMEOUT"));
            }
        };
        let body: Value = serde_json::from_str(&text).map_err(|e| {
            RouterError::schema_error(bound_diagnostic_msg(&format!(
                "provider returned invalid JSON: {e}"
            )))
        })?;

        let usage = parse_usage_from_body(provider, &body);
        let content_text = extract_content_from_body(provider, &body).ok_or_else(|| {
            RouterError::schema_error("provider JSON missing expected response content field")
                .with_billed_usage(usage.clone())
        })?;
        let provider_request_id = header_req_id
            .or_else(|| body.get("id").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| format!("req-{}", Uuid::new_v4()));

        return Ok(ProviderCallOutcome {
            content_text,
            provider_request_id,
            usage,
            attempts_made: attempt,
        });
    }

    Err(RouterError::new(
        crate::error::RouterErrorCode::ProviderError,
        "provider attempts exhausted",
    ))
}

async fn read_sse_stream(
    resp: reqwest::Response,
    header_req_id: Option<String>,
    cancel_after_ms: Option<u64>,
    request_deadline: Instant,
    attempt: u32,
) -> Result<ProviderCallOutcome, RouterError> {
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut content = String::new();
    let mut saw_done = false;
    let mut usage: Option<RawUsageCounts> = None;
    let mut body_id: Option<String> = None;

    let cancel_dl = cancel_after_ms.map(|ms| Instant::now() + Duration::from_millis(ms));

    loop {
        let now = Instant::now();
        if let Some(cdl) = cancel_dl
            && now >= cdl
        {
            return Err(RouterError::stream_canceled(
                "SSE stream canceled after cancel-after-ms deadline",
            ));
        }
        if now >= request_deadline {
            return Err(RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                "SSE stream exceeded request deadline",
            )
            .with_retryable(true));
        }
        let timeout_dur = match cancel_dl {
            Some(cdl) => cdl
                .saturating_duration_since(now)
                .min(request_deadline.saturating_duration_since(now)),
            None => request_deadline.saturating_duration_since(now),
        };
        let next_chunk = match tokio::time::timeout(timeout_dur, stream.next()).await {
            Ok(item) => item,
            Err(_) => {
                if cancel_dl.is_some_and(|cdl| Instant::now() >= cdl) {
                    return Err(RouterError::stream_canceled(
                        "SSE stream canceled via abort timer",
                    ));
                }
                return Err(RouterError::new(
                    crate::error::RouterErrorCode::ProviderError,
                    "SSE stream timed out waiting for chunk",
                )
                .with_retryable(true));
            }
        };

        match next_chunk {
            Some(Ok(bytes)) => {
                let s = String::from_utf8_lossy(&bytes);
                buf.push_str(&s);
                if buf.contains("\r\n") {
                    buf = buf.replace("\r\n", "\n");
                }
                while let Some(pos) = buf.find("\n\n") {
                    let frame = buf[..pos].to_owned();
                    buf.drain(..pos + 2);
                    for line in frame.lines() {
                        let line = line.trim();
                        if let Some(data) = line.strip_prefix("data:") {
                            let data = data.trim();
                            if data == "[DONE]" {
                                saw_done = true;
                                continue;
                            }
                            if let Ok(val) = serde_json::from_str::<Value>(data) {
                                if body_id.is_none() {
                                    body_id =
                                        val.get("id").and_then(Value::as_str).map(str::to_owned);
                                }
                                if let Some(delta) = val
                                    .get("choices")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(|c| c.get("delta"))
                                    .and_then(|d| d.get("content"))
                                    .and_then(Value::as_str)
                                {
                                    content.push_str(delta);
                                }
                                if let Some(u) = parse_usage_from_body("openai", &val) {
                                    usage = Some(u);
                                }
                            }
                        }
                    }
                }
                if saw_done {
                    break;
                }
            }
            Some(Err(e)) => {
                return Err(RouterError::stream_canceled(format!(
                    "SSE stream aborted mid-stream: {e}"
                )));
            }
            None => break,
        }
    }

    if !saw_done {
        return Err(RouterError::stream_canceled(
            "SSE stream ended without [DONE] sentinel",
        ));
    }

    let provider_request_id = header_req_id
        .or(body_id)
        .unwrap_or_else(|| format!("req-{}", Uuid::new_v4()));

    Ok(ProviderCallOutcome {
        content_text: content,
        provider_request_id,
        usage,
        attempts_made: attempt,
    })
}

pub fn strip_markdown_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let after_lang = if let Some(nl) = after_open.find('\n') {
            &after_open[nl + 1..]
        } else {
            after_open
        };
        if let Some(before_close) = after_lang.strip_suffix("```") {
            return before_close.trim();
        }
    }
    trimmed
}

pub fn normalize_app_spec_json(raw_text: &str) -> Result<AppSpecV1, RouterError> {
    let cleaned = strip_markdown_fences(raw_text);
    let mut val: Value = serde_json::from_str(cleaned).map_err(|e| {
        RouterError::schema_error(format!("provider output is not valid AppSpec JSON: {e}"))
    })?;

    if let Some(obj) = val.as_object_mut()
        && let Some(fields) = obj.get_mut("fields").and_then(Value::as_array_mut)
    {
        for field in fields {
            if let Some(fobj) = field.as_object_mut() {
                if !fobj.contains_key("type")
                    && let Some(kind_val) = fobj.remove("kind")
                {
                    fobj.insert("type".to_owned(), kind_val);
                }
                fobj.remove("label");
            }
        }
    }

    let normalized_str = serde_json::to_string(&val).map_err(|e| {
        RouterError::schema_error(format!("failed to serialize normalized spec: {e}"))
    })?;
    parse_and_validate_app_spec(&normalized_str)
        .map_err(|e| RouterError::schema_error(format!("AppSpec validation failed: {e}")))
}

pub async fn generate_appspec(
    data_root: &DataRoot,
    opts: GenerateOptions,
) -> Result<GenerateResult, RouterError> {
    let (local_only, engines) = load_local_only_state(data_root, opts.app_id.as_deref())?;

    let (provider, endpoint, model) =
        if local_only && opts.provider.is_none() && opts.endpoint.is_none() {
            let eng = engines.first().ok_or_else(|| {
                RouterError::local_only_unverified(
                    "strict local-only policy enabled with no verified local engine configured",
                )
            })?;
            (
                eng.provider.clone(),
                eng.endpoint.clone(),
                opts.model.clone().unwrap_or_else(|| eng.model.clone()),
            )
        } else {
            let p = normalize_provider_key(opts.provider.as_deref().unwrap_or("openai"));
            let ep = match opts
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ep) => ep.to_owned(),
                None => default_endpoint_for_provider(&p)?.to_owned(),
            };
            let m = opts
                .model
                .clone()
                .unwrap_or_else(|| default_model_for_provider(&p).to_owned());
            (p, ep, m)
        };

    check_local_only_endpoint(data_root, opts.app_id.as_deref(), &provider, &endpoint)?;

    let account = opts.keychain_account.as_deref().unwrap_or("default");
    let api_key = lookup_provider_api_key_for_call(&provider, account)?;

    let tariff = lookup_tariff(&provider, &model)?;
    let work_class = resolve_work_class(opts.work_class.as_deref())?;
    let deadline_ms = opts.deadline_ms.unwrap_or(work_class.deadline_ms);

    let est = estimate_worst_case(&provider, &model, 4000, 4000, deadline_ms)?;
    let reserve_micro_usd = est.worst_case_micro_usd;
    if ((is_cloud_provider(&provider) || !is_local_provider(&provider))
        && work_class.cap_micro_usd == 0)
        || (work_class.cap_micro_usd == 0 && reserve_micro_usd > 0)
    {
        return Err(RouterError::budget_insufficient(
            "BUDGET_INSUFFICIENT: strict-local work-class allows 0 external micro-USD",
        ));
    }
    if reserve_micro_usd > work_class.cap_micro_usd {
        return Err(RouterError::budget_insufficient(format!(
            "BUDGET_INSUFFICIENT: worst-case estimate {reserve_micro_usd} exceeds work-class cap {}",
            work_class.cap_micro_usd
        )));
    }

    let reservation_id = format!("gen-{}", Uuid::new_v4());
    reserve_for_run(
        data_root,
        opts.app_id.as_deref(),
        &reservation_id,
        work_class,
        &provider,
        &model,
        reserve_micro_usd,
        4000,
        false,
    )?;

    let client = build_no_proxy_client(deadline_ms.max(1))?;
    let prompt = if let Some(ref base_spec) = opts.base_spec {
        let base_json = serde_json::to_string(base_spec).unwrap_or_default();
        let digest_label = opts.base_digest.as_deref().unwrap_or("unknown");
        format!(
            "Edit an existing AppSpecV1 JSON document (specVersion=1, archetype=review-table, entity=records, baseDigest={digest_label}) according to goal: {}\nBase AppSpecV1 JSON:\n{base_json}",
            opts.goal
        )
    } else {
        format!(
            "Generate an AppSpecV1 JSON document (specVersion=1, archetype=review-table, entity=records) for goal: {}",
            opts.goal
        )
    };

    let call_res = dispatch_inference_request_with_key(
        &client,
        &provider,
        &endpoint,
        &model,
        &prompt,
        opts.stream,
        opts.cancel_after_ms,
        deadline_ms,
        if opts.no_repair { 1 } else { opts.max_attempts },
        api_key,
    )
    .await;

    let outcome = match call_res {
        Ok(o) => o,
        Err(e) => {
            if let Some(ref raw_u) = e.0.billed_usage {
                let cache_read = raw_u.cache_read_tokens.unwrap_or(0);
                let cache_write = raw_u.cache_write_tokens.unwrap_or(0);
                let uncached = raw_u.prompt_tokens.saturating_sub(cache_read);
                match price_from_tariff(
                    &tariff,
                    uncached,
                    cache_read,
                    cache_write,
                    raw_u.completion_tokens,
                    raw_u.reasoning_tokens,
                ) {
                    Ok(settled) => {
                        let _ = settle_reservation(
                            data_root,
                            &reservation_id,
                            settled,
                            i64::try_from(raw_u.prompt_tokens).unwrap_or(i64::MAX),
                            i64::try_from(raw_u.completion_tokens).unwrap_or(i64::MAX),
                        );
                    }
                    Err(_) => {
                        let _ = hold_unknown_reservation(data_root, &reservation_id);
                    }
                }
            } else if e.is_canceled() {
                let _ = hold_unknown_reservation(data_root, &reservation_id);
            } else {
                let _ = release_reservation(data_root, &reservation_id);
            }
            return Err(e);
        }
    };

    // Settle or hold confirmed upstream billing BEFORE validating/normalizing AppSpec output!
    let (settled_micro_usd, reservation_held, cost_status, norm_usage, ledger) =
        if let Some(raw_u) = outcome.usage {
            let cache_read = raw_u.cache_read_tokens.unwrap_or(0);
            let cache_write = raw_u.cache_write_tokens.unwrap_or(0);
            let uncached = raw_u.prompt_tokens.saturating_sub(cache_read);
            let settled = price_from_tariff(
                &tariff,
                uncached,
                cache_read,
                cache_write,
                raw_u.completion_tokens,
                raw_u.reasoning_tokens,
            )?;
            settle_reservation(
                data_root,
                &reservation_id,
                settled,
                i64::try_from(raw_u.prompt_tokens).unwrap_or(i64::MAX),
                i64::try_from(raw_u.completion_tokens).unwrap_or(i64::MAX),
            )?;
            (
                settled,
                false,
                "final".to_owned(),
                NormalizedUsage {
                    is_final: true,
                    provider_request_id: outcome.provider_request_id,
                    tariff_version: TARIFF_VERSION.to_owned(),
                    cache_read_tokens: raw_u.cache_read_tokens,
                    cache_write_tokens: raw_u.cache_write_tokens,
                    prompt_tokens: Some(raw_u.prompt_tokens),
                    completion_tokens: Some(raw_u.completion_tokens),
                    reasoning_tokens: Some(raw_u.reasoning_tokens),
                },
                LedgerSummary {
                    reserved_micro_usd: reserve_micro_usd,
                    settled_micro_usd: Some(settled),
                },
            )
        } else {
            hold_unknown_reservation(data_root, &reservation_id)?;
            (
                reserve_micro_usd,
                true,
                "estimated".to_owned(),
                NormalizedUsage {
                    is_final: false,
                    provider_request_id: outcome.provider_request_id,
                    tariff_version: TARIFF_VERSION.to_owned(),
                    cache_read_tokens: None,
                    cache_write_tokens: None,
                    prompt_tokens: None,
                    completion_tokens: None,
                    reasoning_tokens: None,
                },
                LedgerSummary {
                    reserved_micro_usd: reserve_micro_usd,
                    settled_micro_usd: None,
                },
            )
        };

    let spec = normalize_app_spec_json(&outcome.content_text)?;

    Ok(GenerateResult {
        ok: true,
        output: spec,
        usage: norm_usage,
        settled_micro_usd,
        reservation_held,
        cost_status,
        disposition: "ACCEPTED".to_owned(),
        ledger,
    })
}

pub fn serialize_normalized_usage_map(u: &NormalizedUsage) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("isFinal".to_owned(), Value::Bool(u.is_final));
    m.insert(
        "providerRequestId".to_owned(),
        Value::String(u.provider_request_id.clone()),
    );
    m.insert(
        "tariffVersion".to_owned(),
        Value::String(u.tariff_version.clone()),
    );
    m.insert(
        "cacheReadTokens".to_owned(),
        u.cache_read_tokens.map(Value::from).unwrap_or(Value::Null),
    );
    m.insert(
        "cacheWriteTokens".to_owned(),
        u.cache_write_tokens.map(Value::from).unwrap_or(Value::Null),
    );
    m
}
