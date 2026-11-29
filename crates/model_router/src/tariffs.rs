use serde::{Deserialize, Serialize};

use crate::error::RouterError;

pub const TARIFF_VERSION: &str = "2026-11-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelTariff {
    pub uncached_input_micro_usd_per_1m: u64,
    pub cache_read_micro_usd_per_1m: u64,
    pub cache_write_micro_usd_per_1m: u64,
    pub output_micro_usd_per_1m: u64,
    pub reasoning_micro_usd_per_1m: u64,
    pub reasoning_billed_separately: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisjointUsageInput {
    pub uncached_input_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    pub visible_output_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
    pub tariff: DisjointTariffInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisjointTariffInput {
    pub uncached_input_micro_usd_per_1m: u64,
    #[serde(default)]
    pub cache_read_micro_usd_per_1m: u64,
    #[serde(default)]
    pub cache_write_micro_usd_per_1m: u64,
    pub output_micro_usd_per_1m: u64,
    #[serde(default)]
    pub reasoning_micro_usd_per_1m: u64,
    #[serde(default)]
    pub reasoning_billed_separately: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateResult {
    pub assumes_cache_miss: bool,
    pub worst_case_micro_usd: i64,
    pub fits_deadline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PricedUsageResult {
    pub settled_micro_usd: i64,
    pub cache_read_tokens_billed: u64,
}

pub fn default_model_for_provider(provider: &str) -> &'static str {
    match provider.to_ascii_lowercase().as_str() {
        "google" => "gemini-2.5-flash",
        "anthropic" => "claude-3-5-sonnet",
        "ollama" => "qwen2.5-coder:3b",
        "mlx" => "mlx-community/qwen2.5-coder-3b",
        "openai" | "openai-compat" | "openrouter" => "gpt-4o-mini",
        _ => "gpt-4o-mini",
    }
}

pub fn is_cloud_provider(provider: &str) -> bool {
    matches!(
        provider.to_ascii_lowercase().as_str(),
        "openai" | "google" | "anthropic" | "openrouter"
    )
}

pub fn is_local_provider(provider: &str) -> bool {
    matches!(provider.to_ascii_lowercase().as_str(), "ollama" | "mlx")
}

pub fn lookup_tariff(provider: &str, model: &str) -> Result<ModelTariff, RouterError> {
    let p = provider.to_ascii_lowercase();
    let m = model.to_ascii_lowercase();

    if p == "ollama" || p == "mlx" {
        return Ok(ModelTariff {
            uncached_input_micro_usd_per_1m: 0,
            cache_read_micro_usd_per_1m: 0,
            cache_write_micro_usd_per_1m: 0,
            output_micro_usd_per_1m: 0,
            reasoning_micro_usd_per_1m: 0,
            reasoning_billed_separately: false,
        });
    }

    match m.as_str() {
        "gpt-4o-mini-mock"
        | "gpt-4o-mini"
        | "gpt-4.1-mini"
        | "gpt-4.1-nano"
        | "gpt-5-mini"
        | "o4-mini"
        | "gemini-2.5-flash-mock"
        | "gemini-2.5-flash"
        | "gemini-2.0-flash" => Ok(ModelTariff {
            uncached_input_micro_usd_per_1m: 150_000,
            cache_read_micro_usd_per_1m: 75_000,
            cache_write_micro_usd_per_1m: 150_000,
            output_micro_usd_per_1m: 600_000,
            reasoning_micro_usd_per_1m: 600_000,
            reasoning_billed_separately: false,
        }),
        "gemini-2.5-pro" => Ok(ModelTariff {
            uncached_input_micro_usd_per_1m: 1_250_000,
            cache_read_micro_usd_per_1m: 312_500,
            cache_write_micro_usd_per_1m: 1_250_000,
            output_micro_usd_per_1m: 10_000_000,
            reasoning_micro_usd_per_1m: 10_000_000,
            reasoning_billed_separately: false,
        }),
        "gpt-4o" | "gpt-4.1" | "gpt-5" | "o3-mini" | "gpt-6.2-sol" | "gemini-4-hydrogen" => {
            Ok(ModelTariff {
                uncached_input_micro_usd_per_1m: 2_500_000,
                cache_read_micro_usd_per_1m: 1_250_000,
                cache_write_micro_usd_per_1m: 2_500_000,
                output_micro_usd_per_1m: 10_000_000,
                reasoning_micro_usd_per_1m: 10_000_000,
                reasoning_billed_separately: false,
            })
        }
        "claude-3-5-haiku" => Ok(ModelTariff {
            uncached_input_micro_usd_per_1m: 800_000,
            cache_read_micro_usd_per_1m: 80_000,
            cache_write_micro_usd_per_1m: 1_000_000,
            output_micro_usd_per_1m: 4_000_000,
            reasoning_micro_usd_per_1m: 4_000_000,
            reasoning_billed_separately: false,
        }),
        "claude-sonnet-mock"
        | "claude-sonnet-5-5"
        | "claude-3-5-sonnet"
        | "claude-3-7-sonnet"
        | "claude-sonnet-4-0"
        | "claude-sonnet-4-20250514" => Ok(ModelTariff {
            uncached_input_micro_usd_per_1m: 3_000_000,
            cache_read_micro_usd_per_1m: 300_000,
            cache_write_micro_usd_per_1m: 3_750_000,
            output_micro_usd_per_1m: 15_000_000,
            reasoning_micro_usd_per_1m: 15_000_000,
            reasoning_billed_separately: false,
        }),
        _ => {
            if is_cloud_provider(&p) || p == "openai-compat" {
                Err(RouterError::blocked_unpriced(format!(
                    "model '{model}' on provider '{provider}' has no verified tariff; run is BLOCKED"
                )))
            } else {
                Err(RouterError::blocked_unpriced(format!(
                    "unknown provider/model '{provider}/{model}'"
                )))
            }
        }
    }
}

pub fn estimate_worst_case(
    provider: &str,
    model: &str,
    prompt_tokens: u64,
    max_output_tokens: u64,
    deadline_ms: u64,
) -> Result<EstimateResult, RouterError> {
    let tariff = lookup_tariff(provider, model)?;
    let num = u128::from(prompt_tokens)
        .saturating_mul(u128::from(tariff.uncached_input_micro_usd_per_1m))
        .saturating_add(
            u128::from(max_output_tokens)
                .saturating_mul(u128::from(tariff.output_micro_usd_per_1m)),
        );
    let worst_u128 = num.div_ceil(1_000_000);
    let worst_case_micro_usd = i64::try_from(worst_u128)
        .map_err(|_| RouterError::validation("estimated micro-USD overflowed i64"))?;
    Ok(EstimateResult {
        assumes_cache_miss: true,
        worst_case_micro_usd,
        fits_deadline: deadline_ms > 0,
    })
}

pub fn price_disjoint_usage(input: &DisjointUsageInput) -> Result<PricedUsageResult, RouterError> {
    let t = &input.tariff;
    let mut sum_pico: u128 = 0;
    sum_pico = sum_pico.saturating_add(
        u128::from(input.uncached_input_tokens)
            .saturating_mul(u128::from(t.uncached_input_micro_usd_per_1m)),
    );
    sum_pico = sum_pico.saturating_add(
        u128::from(input.cache_read_tokens)
            .saturating_mul(u128::from(t.cache_read_micro_usd_per_1m)),
    );
    sum_pico = sum_pico.saturating_add(
        u128::from(input.cache_write_tokens)
            .saturating_mul(u128::from(t.cache_write_micro_usd_per_1m)),
    );
    sum_pico = sum_pico.saturating_add(
        u128::from(input.visible_output_tokens)
            .saturating_mul(u128::from(t.output_micro_usd_per_1m)),
    );
    if t.reasoning_billed_separately {
        sum_pico = sum_pico.saturating_add(
            u128::from(input.reasoning_tokens)
                .saturating_mul(u128::from(t.reasoning_micro_usd_per_1m)),
        );
    }

    let settled_u128 = sum_pico.div_ceil(1_000_000);
    let settled_micro_usd = i64::try_from(settled_u128)
        .map_err(|_| RouterError::validation("settled micro-USD overflowed i64"))?;
    Ok(PricedUsageResult {
        settled_micro_usd,
        cache_read_tokens_billed: input.cache_read_tokens,
    })
}

pub fn price_from_tariff(
    tariff: &ModelTariff,
    uncached_input_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    visible_output_tokens: u64,
    reasoning_tokens: u64,
) -> Result<i64, RouterError> {
    let input = DisjointUsageInput {
        uncached_input_tokens,
        cache_read_tokens,
        cache_write_tokens,
        visible_output_tokens,
        reasoning_tokens,
        tariff: DisjointTariffInput {
            uncached_input_micro_usd_per_1m: tariff.uncached_input_micro_usd_per_1m,
            cache_read_micro_usd_per_1m: tariff.cache_read_micro_usd_per_1m,
            cache_write_micro_usd_per_1m: tariff.cache_write_micro_usd_per_1m,
            output_micro_usd_per_1m: tariff.output_micro_usd_per_1m,
            reasoning_micro_usd_per_1m: tariff.reasoning_micro_usd_per_1m,
            reasoning_billed_separately: tariff.reasoning_billed_separately,
        },
    };
    Ok(price_disjoint_usage(&input)?.settled_micro_usd)
}
