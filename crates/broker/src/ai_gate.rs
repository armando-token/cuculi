use std::thread;
use std::time::{Duration, Instant};

use antropic_contract::{
    AiRoute, AiSuggestRequest, AiSuggestResult, Capability, DesktopHostErrorReason, sha256_hex,
};
use antropic_storage::{AppDatabase, RegistryDb};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::auth::{BrokerCommand, authenticate_caller, is_window_open};
use crate::error::BrokerError;
use crate::grants::{CancellationRegistry, authorize_command, recheck_at_irreversible_boundary};

#[derive(Debug, Clone)]
pub struct AiSuggestOptions {
    pub request: AiSuggestRequest,
    pub requested_route: Option<AiRoute>,
    pub receipt_id: Option<String>,
    pub expected_epoch: Option<u64>,
    pub delay_ms: u64,
    pub window_label: Option<String>,
    pub origin: Option<String>,
}

pub fn execute_ai_suggest(
    registry: &RegistryDb,
    app_db: &AppDatabase,
    cancel_reg: &CancellationRegistry,
    install_id: &str,
    opts: &AiSuggestOptions,
) -> Result<AiSuggestResult, BrokerError> {
    opts.request.validate()?;

    if let Some(ref wlabel) = opts.window_label {
        let _ = authenticate_caller(
            registry,
            wlabel,
            install_id,
            opts.origin.as_deref(),
            &BrokerCommand::AiSuggest,
        )?;
    }

    let token = authorize_command(
        registry,
        cancel_reg,
        install_id,
        Capability::AiSuggest,
        "*",
        opts.expected_epoch,
        opts.window_label.as_deref(),
    )?;

    let local_only = registry.get_local_only_policy(install_id)?;
    let route = opts.requested_route.unwrap_or(AiRoute::Local);

    if local_only && route == AiRoute::Cloud {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::Offline,
            message: "strict local-only policy blocks cloud AI route".to_owned(),
        });
    }

    // Verify all requested rows exist in app.sqlite (and gather minimal anomaly heuristic without leaking raw fields)
    let mut negative_count = 0usize;
    let mut missing_rows = Vec::new();
    for rid in &opts.request.row_ids {
        match app_db.get_record(rid)? {
            Some(row) => {
                if row.amount_minor.starts_with('-') {
                    negative_count += 1;
                }
            }
            None => missing_rows.push(rid.clone()),
        }
    }
    if !missing_rows.is_empty() {
        return Err(BrokerError::invalid_data(format!(
            "ai.suggest referenced unknown rowIds: {}",
            missing_rows.join(", ")
        )));
    }

    let payload_digest = sha256_hex(opts.request.row_ids.join(",").as_bytes());
    let receipt_id = if route == AiRoute::Cloud {
        let rid = opts
            .receipt_id
            .as_deref()
            .ok_or_else(|| BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: "cloud AI route requires an explicit privacy receipt".to_owned(),
            })?;
        let receipt = registry.get_privacy_receipt(rid)?.ok_or_else(|| {
            BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: format!("privacy receipt '{rid}' not found"),
            }
        })?;
        if receipt.decision == "cancel" {
            return Err(BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message: "privacy receipt was canceled by user".to_owned(),
            });
        }
        if let Ok(exp) = OffsetDateTime::parse(&receipt.expires_at, &Rfc3339)
            && exp <= OffsetDateTime::now_utc()
        {
            return Err(BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::ConsentExpired,
                message: format!("privacy receipt '{rid}' expired"),
            });
        }
        if receipt.payload_digest != payload_digest {
            return Err(BrokerError::invalid_data(
                "privacy receipt payloadDigest does not match current request",
            ));
        }
        rid.to_owned()
    } else {
        opts.receipt_id
            .clone()
            .unwrap_or_else(|| format!("rcpt-local-{}", uuid::Uuid::new_v4()))
    };

    // Reserve minimal in-app budget slot (2000 micro-USD cap / token check)
    let day_bucket = OffsetDateTime::now_utc().date().to_string();
    let res_id = format!("res-{}", uuid::Uuid::new_v4());
    let est_tokens = i64::try_from(opts.request.row_ids.len() * 64).unwrap_or(64);
    registry
        .check_and_reserve_ai_budget(install_id, &res_id, 2_000, est_tokens, &day_bucket)
        .map_err(|e| BrokerError::BudgetInsufficient {
            reason: DesktopHostErrorReason::QuotaExceeded,
            message: e.to_string(),
        })?;

    if opts.delay_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(opts.delay_ms);
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(remaining.min(Duration::from_millis(20)));
            recheck_at_irreversible_boundary(registry, &token)?;
            if let Some(ref wlabel) = opts.window_label
                && !is_window_open(registry, wlabel)?
            {
                return Err(BrokerError::CapabilityUnavailable {
                    reason: DesktopHostErrorReason::CapabilityRevoked,
                    message: format!("window '{wlabel}' closed mid-flight; reply dropped"),
                });
            }
        }
    }

    // Final irreversible-boundary recheck before returning suggestion.
    recheck_at_irreversible_boundary(registry, &token)?;
    if let Some(ref wlabel) = opts.window_label
        && !is_window_open(registry, wlabel)?
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: format!("window '{wlabel}' closed before reply delivery"),
        });
    }

    let suggestion = if negative_count > 0 {
        format!(
            "Reviewed {} row(s): detected {negative_count} negative credit/refund entry; verify invoice before approval.",
            opts.request.row_ids.len()
        )
    } else {
        format!(
            "Reviewed {} row(s): amounts and statuses fall within expected range.",
            opts.request.row_ids.len()
        )
    };

    let result = AiSuggestResult {
        suggestion,
        route,
        receipt_id,
    };
    result.validate()?;
    Ok(result)
}
