use antropic_storage::{DataRoot, open_writer};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::budget::{
    ensure_registry, release_reservation, reserve_for_run, resolve_work_class, settle_reservation,
    utc_now_rfc3339,
};
use crate::error::{RouterError, RouterErrorCode};
use crate::providers::{
    build_no_proxy_client, check_local_only_endpoint, default_endpoint_for_provider,
    dispatch_inference_request_with_key, lookup_provider_api_key_strict, normalize_app_spec_json,
    normalize_provider_key,
};
use crate::tariffs::{
    default_model_for_provider, estimate_worst_case, is_cloud_provider, is_local_provider,
    lookup_tariff, price_from_tariff,
};

#[derive(Debug, Clone)]
pub struct RepairJobRow {
    pub job_id: String,
    pub work_class: String,
    pub base_digest: Option<String>,
    pub attempts_used: u32,
    pub settled_micro_usd: i64,
    pub consent_revoked: bool,
    pub last_failure_sig: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct RepairLoopOptions {
    pub work_class: Option<String>,
    pub job_id: Option<String>,
    pub max_steps_this_run: Option<u32>,
    pub resume: bool,
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub seed_fault: Option<String>,
    pub simulate_infra_flake: bool,
    pub mock_response_kind: Option<String>,
    pub remaining_budget_micro_usd: Option<i64>,
    pub distinct_failures: bool,
    pub keychain_account: Option<String>,
}

fn load_repair_job(
    conn: &rusqlite::Connection,
    job_id: &str,
) -> Result<Option<RepairJobRow>, RouterError> {
    conn.query_row(
        "SELECT job_id, work_class, base_digest, attempts_used, settled_micro_usd,
                consent_revoked, last_failure_sig, status
         FROM repair_jobs WHERE job_id = ?1",
        params![job_id],
        |r| {
            let attempts_i64: i64 = r.get(3)?;
            Ok(RepairJobRow {
                job_id: r.get(0)?,
                work_class: r.get(1)?,
                base_digest: r.get(2)?,
                attempts_used: u32::try_from(attempts_i64.max(0)).unwrap_or(u32::MAX),
                settled_micro_usd: r.get(4)?,
                consent_revoked: r.get::<_, i64>(5)? != 0,
                last_failure_sig: r.get(6)?,
                status: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(RouterError::from)
}

fn save_repair_job(conn: &rusqlite::Connection, job: &RepairJobRow) -> Result<(), RouterError> {
    let now = utc_now_rfc3339();
    conn.execute(
        "INSERT INTO repair_jobs (
            job_id, work_class, base_digest, attempts_used, settled_micro_usd,
            consent_revoked, last_failure_sig, status, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(job_id) DO UPDATE SET
            work_class = excluded.work_class,
            base_digest = excluded.base_digest,
            attempts_used = excluded.attempts_used,
            settled_micro_usd = excluded.settled_micro_usd,
            consent_revoked = excluded.consent_revoked,
            last_failure_sig = excluded.last_failure_sig,
            status = excluded.status,
            updated_at = excluded.updated_at",
        params![
            job.job_id,
            job.work_class,
            job.base_digest,
            i64::from(job.attempts_used),
            job.settled_micro_usd,
            i64::from(job.consent_revoked),
            job.last_failure_sig,
            job.status,
            now
        ],
    )?;
    Ok(())
}

pub fn repair_init(
    data_root: &DataRoot,
    job_id: &str,
    base_digest: Option<&str>,
    work_class: Option<&str>,
) -> Result<Value, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let wc = work_class.unwrap_or("template-edit").to_owned();
    let job = RepairJobRow {
        job_id: job_id.to_owned(),
        work_class: wc,
        base_digest: base_digest.map(str::to_owned),
        attempts_used: 0,
        settled_micro_usd: 0,
        consent_revoked: false,
        last_failure_sig: None,
        status: "OPEN".to_owned(),
    };
    save_repair_job(&conn, &job)?;
    Ok(json!({
        "ok": true,
        "jobId": job_id,
    }))
}

pub fn repair_record_attempt(
    data_root: &DataRoot,
    job_id: &str,
    micro_usd: i64,
    failure_sig: &str,
) -> Result<Value, RouterError> {
    if micro_usd < 0 {
        return Err(RouterError::validation("micro-usd cannot be negative"));
    }
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let mut job = load_repair_job(&conn, job_id)?
        .ok_or_else(|| RouterError::validation(format!("repair job '{job_id}' does not exist")))?;
    job.attempts_used = job.attempts_used.saturating_add(1);
    job.settled_micro_usd = job.settled_micro_usd.saturating_add(micro_usd);
    job.last_failure_sig = Some(failure_sig.to_owned());
    save_repair_job(&conn, &job)?;
    Ok(json!({
        "ok": true,
        "attemptsUsed": job.attempts_used,
        "settledMicroUsd": job.settled_micro_usd,
    }))
}

pub fn revoke_ai_consent(data_root: &DataRoot, job_id: &str) -> Result<Value, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let mut job = load_repair_job(&conn, job_id)?.unwrap_or_else(|| RepairJobRow {
        job_id: job_id.to_owned(),
        work_class: "standard-template".to_owned(),
        base_digest: None,
        attempts_used: 0,
        settled_micro_usd: 0,
        consent_revoked: false,
        last_failure_sig: None,
        status: "CONSENT_REVOKED".to_owned(),
    });
    job.consent_revoked = true;
    job.status = "CONSENT_REVOKED".to_owned();
    save_repair_job(&conn, &job)?;
    Ok(json!({
        "ok": true,
        "jobId": job_id,
        "consentRevoked": true,
    }))
}

pub fn rebase_repair_job(
    data_root: &DataRoot,
    job_id: &str,
    _base_digest: Option<&str>,
    active_base_digest: &str,
) -> Result<Value, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let mut job = load_repair_job(&conn, job_id)?
        .ok_or_else(|| RouterError::validation(format!("repair job '{job_id}' does not exist")))?;
    job.base_digest = Some(active_base_digest.to_owned());
    save_repair_job(&conn, &job)?;
    Ok(json!({
        "ok": true,
        "jobId": job.job_id,
        "rebasedOnto": active_base_digest,
        "attemptsUsed": job.attempts_used,
        "settledMicroUsd": job.settled_micro_usd,
    }))
}

pub async fn run_repair_loop(
    data_root: &DataRoot,
    opts: RepairLoopOptions,
) -> Result<Value, RouterError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if opts.mock_response_kind.is_some() || opts.seed_fault.is_some() || opts.simulate_infra_flake {
        return Err(RouterError::validation(
            "repair simulation flags are disabled in release builds",
        ));
    }

    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;

    let job_id = opts
        .job_id
        .clone()
        .unwrap_or_else(|| format!("repair-{}", Uuid::new_v4()));

    let mut job = if opts.resume {
        load_repair_job(&conn, &job_id)?.unwrap_or_else(|| RepairJobRow {
            job_id: job_id.clone(),
            work_class: opts
                .work_class
                .clone()
                .unwrap_or_else(|| "standard-template".to_owned()),
            base_digest: None,
            attempts_used: 0,
            settled_micro_usd: 0,
            consent_revoked: false,
            last_failure_sig: None,
            status: "OPEN".to_owned(),
        })
    } else {
        let wc = opts
            .work_class
            .clone()
            .unwrap_or_else(|| "standard-template".to_owned());
        let row = RepairJobRow {
            job_id: job_id.clone(),
            work_class: wc,
            base_digest: None,
            attempts_used: 0,
            settled_micro_usd: 0,
            consent_revoked: false,
            last_failure_sig: None,
            status: "OPEN".to_owned(),
        };
        save_repair_job(&conn, &row)?;
        row
    };

    if job.consent_revoked {
        return Err(RouterError::new(
            RouterErrorCode::ConsentChanged,
            "CONSENT_CHANGED: AI consent was revoked before repair attempt",
        ));
    }

    if let Some(ref kind) = opts.mock_response_kind {
        return match kind.as_str() {
            "empty-diff" => Err(RouterError::new(
                RouterErrorCode::EmptyDiff,
                "EMPTY_DIFF: model produced an empty diff",
            )),
            "disallowed-path" => Err(RouterError::new(
                RouterErrorCode::DisallowedPath,
                "DISALLOWED_PATH: model attempted edit to a disallowed path",
            )),
            "unsupported-capability" => Err(RouterError::new(
                RouterErrorCode::UnsupportedCapability,
                "UNSUPPORTED_CAPABILITY: model requested an unsupported capability",
            )),
            other => Err(RouterError::validation(format!(
                "unknown mock-response-kind '{other}'"
            ))),
        };
    }

    let wc_name = opts
        .work_class
        .clone()
        .unwrap_or_else(|| job.work_class.clone());
    let wc_spec = resolve_work_class(Some(&wc_name))?;

    let provider = normalize_provider_key(&opts.provider.clone().unwrap_or_else(|| {
        if wc_spec.cap_micro_usd == 0 {
            "ollama".to_owned()
        } else {
            "openai".to_owned()
        }
    }));
    let endpoint = match opts
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ep) => ep.to_owned(),
        None => default_endpoint_for_provider(&provider)?.to_owned(),
    };
    let model = default_model_for_provider(&provider).to_owned();

    check_local_only_endpoint(data_root, None, &provider, &endpoint)?;
    let account = opts.keychain_account.as_deref().unwrap_or("default");
    let api_key = if is_local_provider(&provider) {
        match lookup_provider_api_key_strict(&provider, account) {
            Ok(k) => k,
            Err(e) if e.code() == RouterErrorCode::CapabilityUnavailable => None,
            Err(e) => return Err(e),
        }
    } else {
        lookup_provider_api_key_strict(&provider, account)?
    };
    let tariff = lookup_tariff(&provider, &model)?;
    let est = estimate_worst_case(&provider, &model, 1000, 500, wc_spec.deadline_ms)?;
    let call_est = est.worst_case_micro_usd;

    if ((is_cloud_provider(&provider) || !is_local_provider(&provider))
        && wc_spec.cap_micro_usd == 0)
        || (wc_spec.cap_micro_usd == 0 && call_est > 0)
    {
        return Err(RouterError::budget_insufficient(
            "BUDGET_INSUFFICIENT: strict-local work-class allows 0 external micro-USD",
        ));
    }

    if let Some(rem) = opts.remaining_budget_micro_usd
        && rem < call_est
    {
        return Err(RouterError::budget_insufficient(format!(
            "BUDGET_INSUFFICIENT: remaining budget {rem} < estimated repair call cost {call_est}"
        )));
    }

    if job.attempts_used >= wc_spec.max_calls {
        return Err(RouterError::new(
            RouterErrorCode::MaxAttempts,
            format!(
                "MAX_ATTEMPTS: {}/{} attempts exhausted",
                job.attempts_used, wc_spec.max_calls
            ),
        ));
    }

    let client = build_no_proxy_client(wc_spec.deadline_ms.max(1))?;
    let max_steps = opts.max_steps_this_run.unwrap_or(wc_spec.max_calls);
    let mut steps_this_run: u32 = 0;

    loop {
        if job.consent_revoked {
            return Err(RouterError::new(
                RouterErrorCode::ConsentChanged,
                "CONSENT_CHANGED: AI consent revoked",
            ));
        }
        if job.attempts_used >= wc_spec.max_calls {
            job.status = "MAX_ATTEMPTS".to_owned();
            save_repair_job(&conn, &job)?;
            return Err(RouterError::new(
                RouterErrorCode::MaxAttempts,
                format!(
                    "MAX_ATTEMPTS: {}/{} attempts exhausted",
                    job.attempts_used, wc_spec.max_calls
                ),
            ));
        }
        if steps_this_run >= max_steps {
            save_repair_job(&conn, &job)?;
            return Err(RouterError::validation(format!(
                "repair loop paused after max-steps-this-run={max_steps} at attemptsUsed={}",
                job.attempts_used
            )));
        }
        if job.settled_micro_usd.saturating_add(call_est) > wc_spec.cap_micro_usd {
            return Err(RouterError::budget_insufficient(format!(
                "BUDGET_INSUFFICIENT: job settled {} + {call_est} exceeds work-class cap {}",
                job.settled_micro_usd, wc_spec.cap_micro_usd
            )));
        }
        if let Some(rem) = opts.remaining_budget_micro_usd
            && job.settled_micro_usd.saturating_add(call_est) > rem
        {
            return Err(RouterError::budget_insufficient(
                "BUDGET_INSUFFICIENT: remaining budget exhausted",
            ));
        }

        let res_id = format!(
            "repair-{}-{}-{}",
            job.job_id,
            job.attempts_used + 1,
            Uuid::new_v4()
        );
        reserve_for_run(
            data_root,
            Some(&job.job_id),
            &res_id,
            wc_spec,
            &provider,
            &model,
            call_est,
            1000,
            false,
        )?;

        let http_retries = if opts.simulate_infra_flake { 3 } else { 1 };
        let prompt = format!(
            "Repair candidate for work-class={} attempt={}",
            wc_name,
            job.attempts_used + 1
        );
        let call_res = dispatch_inference_request_with_key(
            &client,
            &provider,
            &endpoint,
            &model,
            &prompt,
            false,
            None,
            wc_spec.deadline_ms,
            http_retries,
            api_key.clone(),
        )
        .await;

        let next_attempt = job.attempts_used + 1;
        match call_res {
            Ok(outcome) => {
                let (call_cost, tok_in, tok_out) = if let Some(ref u) = outcome.usage {
                    let cr = u.cache_read_tokens.unwrap_or(0);
                    let cw = u.cache_write_tokens.unwrap_or(0);
                    let uncached = u.prompt_tokens.saturating_sub(cr);
                    let p = if is_local_provider(&provider) {
                        0
                    } else {
                        price_from_tariff(
                            &tariff,
                            uncached,
                            cr,
                            cw,
                            u.completion_tokens,
                            u.reasoning_tokens,
                        )?
                    };
                    (
                        p,
                        i64::try_from(u.prompt_tokens).unwrap_or(i64::MAX),
                        i64::try_from(u.completion_tokens).unwrap_or(i64::MAX),
                    )
                } else {
                    (
                        if is_local_provider(&provider) {
                            0
                        } else {
                            call_est
                        },
                        120,
                        45,
                    )
                };

                settle_reservation(data_root, &res_id, call_cost, tok_in, tok_out)?;

                let seeded_fail_attempt1 = job.attempts_used == 0
                    && matches!(
                        opts.seed_fault.as_deref(),
                        Some("recoverable-compile-attempt1" | "multi-file-compile-attempt1")
                    );

                if seeded_fail_attempt1 {
                    let sig = if opts.distinct_failures {
                        format!("SEEDED_COMPILE_ERR_{next_attempt}")
                    } else {
                        "SEEDED_COMPILE_ERR".to_owned()
                    };
                    job.attempts_used = next_attempt;
                    job.settled_micro_usd = job.settled_micro_usd.saturating_add(call_cost);
                    job.last_failure_sig = Some(sig);
                    steps_this_run += 1;
                    save_repair_job(&conn, &job)?;
                    continue;
                }

                match normalize_app_spec_json(&outcome.content_text) {
                    Ok(_spec) => {
                        job.attempts_used = next_attempt;
                        job.settled_micro_usd = job.settled_micro_usd.saturating_add(call_cost);
                        job.status = "PASS".to_owned();
                        save_repair_job(&conn, &job)?;
                        return Ok(json!({
                            "ok": true,
                            "jobId": job.job_id,
                            "attemptsUsed": job.attempts_used,
                            "stoppedReason": "PASS",
                            "settledMicroUsd": job.settled_micro_usd,
                        }));
                    }
                    Err(_schema_err) => {
                        let sig = if opts.distinct_failures {
                            format!("SCHEMA_ERROR_ATTEMPT_{next_attempt}")
                        } else {
                            "SCHEMA_ERROR".to_owned()
                        };
                        let is_repeat = job.last_failure_sig.as_deref() == Some(sig.as_str());
                        job.attempts_used = next_attempt;
                        job.settled_micro_usd = job.settled_micro_usd.saturating_add(call_cost);
                        job.last_failure_sig = Some(sig);
                        steps_this_run += 1;
                        if is_repeat {
                            job.status = "REPEAT_FAILURE".to_owned();
                            save_repair_job(&conn, &job)?;
                            return Err(RouterError::new(
                                RouterErrorCode::RepeatFailure,
                                "REPEAT_FAILURE: two consecutive identical schema failures",
                            ));
                        }
                        save_repair_job(&conn, &job)?;
                    }
                }
            }
            Err(err) => {
                if err.code() == RouterErrorCode::SettingsRepair {
                    let _ = release_reservation(data_root, &res_id);
                    return Err(err);
                }

                let call_cost = if is_local_provider(&provider) {
                    0
                } else {
                    call_est
                };
                settle_reservation(data_root, &res_id, call_cost, 120, 0)?;

                let raw_sig = err.code().as_str();
                let sig = if opts.distinct_failures {
                    format!("{raw_sig}_ATTEMPT_{next_attempt}")
                } else {
                    raw_sig.to_owned()
                };
                let is_repeat = job.last_failure_sig.as_deref() == Some(sig.as_str());
                job.attempts_used = next_attempt;
                job.settled_micro_usd = job.settled_micro_usd.saturating_add(call_cost);
                job.last_failure_sig = Some(sig);
                steps_this_run += 1;

                if is_repeat {
                    job.status = "REPEAT_FAILURE".to_owned();
                    save_repair_job(&conn, &job)?;
                    return Err(RouterError::new(
                        RouterErrorCode::RepeatFailure,
                        "REPEAT_FAILURE: two consecutive identical failure signatures",
                    ));
                }
                save_repair_job(&conn, &job)?;
            }
        }
    }
}
