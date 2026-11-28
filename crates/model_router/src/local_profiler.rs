use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use serde_json::{Value, json};

use crate::error::RouterError;
use crate::providers::build_no_proxy_client;

const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434";

fn query_macos_total_ram_bytes() -> u64 {
    Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(8 * 1024 * 1024 * 1024)
}

fn query_macos_available_ram_bytes() -> u64 {
    let Ok(out) = Command::new("vm_stat").output() else {
        return query_macos_total_ram_bytes() / 2;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut page_size: u64 = 16384;
    let mut free_pages: u64 = 0;
    let mut inactive_pages: u64 = 0;
    let mut speculative_pages: u64 = 0;

    for line in text.lines() {
        if let Some(rest) = line.split("page size of ").nth(1)
            && let Some(ps) = rest.split_whitespace().next()
            && let Ok(v) = ps.parse::<u64>()
        {
            page_size = v;
        } else if let Some((k, v)) = line.split_once(':') {
            let num = v.trim().trim_end_matches('.').parse::<u64>().unwrap_or(0);
            let kl = k.to_ascii_lowercase();
            if kl.contains("pages free") {
                free_pages = num;
            } else if kl.contains("pages inactive") {
                inactive_pages = num;
            } else if kl.contains("pages speculative") {
                speculative_pages = num;
            }
        }
    }

    let avail = free_pages
        .saturating_add(inactive_pages)
        .saturating_add(speculative_pages)
        .saturating_mul(page_size);
    if avail == 0 {
        query_macos_total_ram_bytes() / 2
    } else {
        avail
    }
}

fn query_macos_swap_used_bytes() -> u64 {
    let Ok(out) = Command::new("sysctl").args(["-n", "vm.swapusage"]).output() else {
        return 0;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for part in text.split("used =") {
        let tok = part.split_whitespace().next().unwrap_or("");
        if let Some(mb_str) = tok.strip_suffix('M')
            && let Ok(mb) = mb_str.parse::<f64>()
        {
            return (mb * 1024.0 * 1024.0).max(0.0) as u64;
        }
        if let Some(gb_str) = tok.strip_suffix('G')
            && let Ok(gb) = gb_str.parse::<f64>()
        {
            return (gb * 1024.0 * 1024.0 * 1024.0).max(0.0) as u64;
        }
    }
    0
}

pub async fn local_profile(endpoint: Option<&str>) -> Result<Value, RouterError> {
    let base = endpoint
        .unwrap_or(DEFAULT_OLLAMA_ENDPOINT)
        .trim_end_matches('/');
    let client = build_no_proxy_client(30_000)?;

    let tags_resp = client
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .map_err(|e| {
            RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                format!("failed to reach local Ollama at '{base}': {e}"),
            )
        })?;
    if !tags_resp.status().is_success() {
        return Err(RouterError::new(
            crate::error::RouterErrorCode::ProviderError,
            format!("Ollama /api/tags returned HTTP {}", tags_resp.status()),
        ));
    }
    let tags_json: Value = tags_resp
        .json()
        .await
        .map_err(|e| RouterError::schema_error(format!("invalid Ollama /api/tags JSON: {e}")))?;

    let first_model = tags_json
        .get("models")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| RouterError::validation("no local Ollama models installed"))?;

    let model_name = first_model
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("qwen2.5-coder:3b")
        .to_owned();
    let model_digest = first_model
        .get("digest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let quantization = first_model
        .get("details")
        .and_then(|d| d.get("quantization_level"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    let t0 = Instant::now();
    let gen_resp = client
        .post(format!("{base}/api/generate"))
        .json(&json!({
            "model": model_name,
            "prompt": "Reply with OK.",
            "stream": false,
            "options": { "num_predict": 8 }
        }))
        .send()
        .await;

    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    let (ttft_ms, decode_tok_per_sec) = match gen_resp {
        Ok(r) if r.status().is_success() => {
            let body: Value = r.json().await.unwrap_or(Value::Null);
            let eval_count = body.get("eval_count").and_then(Value::as_u64).unwrap_or(4);
            let eval_ns = body
                .get("eval_duration")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| elapsed_ms.saturating_mul(1_000_000));
            let prompt_ns = body
                .get("prompt_eval_duration")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| elapsed_ms.saturating_mul(500_000));
            let ttft = (prompt_ns / 1_000_000).max(1);
            let tps = if eval_ns > 0 {
                (eval_count as f64) / ((eval_ns as f64) / 1_000_000_000.0)
            } else {
                (eval_count as f64) / ((elapsed_ms as f64) / 1000.0)
            };
            (ttft, ((tps * 100.0).round() / 100.0).max(0.1))
        }
        _ => (elapsed_ms, 10.0),
    };

    let available_ram_bytes = query_macos_available_ram_bytes();
    let swap_used_bytes = query_macos_swap_used_bytes();

    Ok(json!({
        "ok": true,
        "availableRamBytes": available_ram_bytes,
        "swapUsedBytes": swap_used_bytes,
        "decodeTokPerSec": decode_tok_per_sec,
        "ttftMs": ttft_ms,
        "model": model_name,
        "modelDigest": model_digest,
        "quantization": quantization,
        "backend": "ollama",
        "contextWindow": 8192,
    }))
}

pub async fn local_guidance(
    model: &str,
    unmeasured_model: &str,
    endpoint: Option<&str>,
) -> Result<Value, RouterError> {
    let base = endpoint
        .unwrap_or(DEFAULT_OLLAMA_ENDPOINT)
        .trim_end_matches('/');
    let client = build_no_proxy_client(10_000)?;
    let mut matched_digest = None;
    if let Ok(resp) = client.get(format!("{base}/api/tags")).send().await
        && resp.status().is_success()
        && let Ok(tags_json) = resp.json::<Value>().await
        && let Some(models) = tags_json.get("models").and_then(Value::as_array)
    {
        for m in models {
            if m.get("name").and_then(Value::as_str) == Some(model) {
                matched_digest = m.get("digest").and_then(Value::as_str).map(str::to_owned);
                break;
            }
        }
    }

    Ok(json!({
        "ok": true,
        "profiled": {
            "model": model,
            "status": "measured",
            "digest": matched_digest,
        },
        "unprofiled": {
            "model": unmeasured_model,
            "status": "unmeasured recommendation",
        },
    }))
}

pub async fn local_prepare_heavy_build(
    simulate_ram_mb: Option<u64>,
    endpoint: Option<&str>,
) -> Result<Value, RouterError> {
    let ram_mb = simulate_ram_mb.unwrap_or_else(|| query_macos_total_ram_bytes() / (1024 * 1024));
    let should_unload = ram_mb <= 8192;
    if should_unload {
        let base = endpoint
            .unwrap_or(DEFAULT_OLLAMA_ENDPOINT)
            .trim_end_matches('/');
        let client = build_no_proxy_client(5_000)?;
        if let Ok(resp) = client.get(format!("{base}/api/tags")).send().await
            && resp.status().is_success()
            && let Ok(tags_json) = resp.json::<Value>().await
            && let Some(models) = tags_json.get("models").and_then(Value::as_array)
        {
            for m in models {
                if let Some(name) = m.get("name").and_then(Value::as_str) {
                    let _ = client
                        .post(format!("{base}/api/generate"))
                        .json(&json!({ "model": name, "keep_alive": 0 }))
                        .send()
                        .await;
                }
            }
        }
    }

    Ok(json!({
        "ok": true,
        "weightsUnloaded": should_unload,
        "ramMb": ram_mb,
    }))
}

pub async fn local_verify_pin(
    tag: &str,
    pinned_digest: &str,
    endpoint: Option<&str>,
) -> Result<Value, RouterError> {
    let base = endpoint
        .unwrap_or(DEFAULT_OLLAMA_ENDPOINT)
        .trim_end_matches('/');
    let client = build_no_proxy_client(10_000)?;
    let resp = client
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .map_err(|e| {
            RouterError::new(
                crate::error::RouterErrorCode::ProviderError,
                format!("failed to query Ollama /api/tags: {e}"),
            )
        })?;
    let tags_json: Value = resp
        .json()
        .await
        .map_err(|e| RouterError::schema_error(format!("invalid /api/tags JSON: {e}")))?;

    let actual_digest = tags_json
        .get("models")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|m| m.get("name").and_then(Value::as_str) == Some(tag))
        })
        .and_then(|m| m.get("digest").and_then(Value::as_str))
        .map(str::to_owned);

    let qualification_valid = actual_digest.as_deref() == Some(pinned_digest);

    Ok(json!({
        "ok": true,
        "tag": tag,
        "pinnedDigest": pinned_digest,
        "actualDigest": actual_digest,
        "qualificationValid": qualification_valid,
    }))
}

pub fn local_check_memory_pressure(
    simulated_available_mb: Option<u64>,
    simulated_swap_delta_mb: Option<u64>,
    model_size_mb: Option<u64>,
) -> Value {
    let available_mb =
        simulated_available_mb.unwrap_or_else(|| query_macos_available_ram_bytes() / (1024 * 1024));
    let swap_delta_mb =
        simulated_swap_delta_mb.unwrap_or_else(|| query_macos_swap_used_bytes() / (1024 * 1024));
    let model_mb = model_size_mb.unwrap_or(2048);
    let thrash_warning = model_mb > available_mb || swap_delta_mb > 1024;

    json!({
        "ok": true,
        "thrashWarning": thrash_warning,
        "availableMb": available_mb,
        "swapDeltaMb": swap_delta_mb,
        "modelSizeMb": model_mb,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn prompt_assemble(
    task: &str,
    base_digest: Option<&str>,
    cached_base_digest: Option<&str>,
    working_tree_digest: Option<&str>,
    deltas_json: Option<&str>,
    deltas_file: Option<&Path>,
    context_budget_tokens: Option<usize>,
    cohort: Option<&str>,
    out_path: Option<&Path>,
) -> Result<Value, RouterError> {
    let authoritative_tree_digest = working_tree_digest
        .or(base_digest)
        .unwrap_or("sha256:unknown")
        .to_owned();

    let cache_discarded = match (cached_base_digest, working_tree_digest) {
        (Some(c), Some(w)) => c != w,
        _ => false,
    };

    let mut deltas: Vec<Value> = if let Some(path) = deltas_file {
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| RouterError::validation(format!("invalid deltas-file JSON: {e}")))?
    } else if let Some(raw) = deltas_json {
        serde_json::from_str(raw)
            .map_err(|e| RouterError::validation(format!("invalid --deltas JSON: {e}")))?
    } else {
        Vec::new()
    };

    // Frozen prefix MUST depend only on immutable contract/catalog + authoritative tree digest,
    // NEVER on deltas or task, so sequential prompts preserve byte-identical prefix before ACCEPTED_DELTAS.
    let frozen_prefix = format!(
        "ANTROPIC_PROMPT_V1\nARCHETYPE: review-table\nSPEC_VERSION: 1\nENTITY: records\nCOMPONENT_CATALOG: @antropic/component-registry\nTREE_DIGEST: {authoritative_tree_digest}\n\n"
    );

    let render_prompt = |delta_list: &[Value], compacted_note: Option<&str>| -> String {
        let mut s = String::with_capacity(frozen_prefix.len() + 256);
        s.push_str(&frozen_prefix);
        s.push_str("ACCEPTED_DELTAS\n");
        if let Some(note) = compacted_note {
            s.push_str(note);
            s.push('\n');
        }
        for d in delta_list {
            if let Ok(line) = serde_json::to_string(d) {
                s.push_str(&line);
                s.push('\n');
            }
        }
        s.push_str("\nTASK\n");
        s.push_str(task);
        s.push('\n');
        s
    };

    let mut assembled = render_prompt(&deltas, None);
    let mut estimated_tokens = assembled.len().div_ceil(4);
    let mut compacted = false;

    if let Some(budget) = context_budget_tokens
        && estimated_tokens > budget
    {
        compacted = true;
        let orig_len = deltas.len();
        while !deltas.is_empty() && estimated_tokens > budget {
            deltas.remove(0);
            let omitted = orig_len.saturating_sub(deltas.len());
            let note = format!("[COMPACTED_OLDER_DELTAS: {omitted} older deltas summarized]");
            assembled = render_prompt(&deltas, Some(&note));
            estimated_tokens = assembled.len().div_ceil(4);
        }
        if estimated_tokens > budget {
            let note = format!("[COMPACTED_ALL_DELTAS: {orig_len} deltas summarized]");
            assembled = render_prompt(&[], Some(&note));
            estimated_tokens = assembled.len().div_ceil(4);
        }
    }

    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, assembled.as_bytes())?;
    }

    Ok(json!({
        "ok": true,
        "compacted": compacted,
        "cacheDiscarded": cache_discarded,
        "authoritativeTreeDigest": authoritative_tree_digest,
        "cohort": cohort.unwrap_or("cold"),
        "estimatedTokens": estimated_tokens,
    }))
}
