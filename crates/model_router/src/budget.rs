use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use antropic_storage::{DataRoot, RegistryDb, open_writer};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::error::RouterError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkClassSpec {
    pub db_work_class: &'static str,
    pub cap_micro_usd: i64,
    pub deadline_ms: u64,
    pub max_calls: u32,
}

pub fn resolve_work_class(raw: Option<&str>) -> Result<WorkClassSpec, RouterError> {
    let cls = raw.unwrap_or("template-edit").to_ascii_lowercase();
    match cls.as_str() {
        "template-edit" | "small-edit" | "standard-template" | "builder_template" => {
            Ok(WorkClassSpec {
                db_work_class: "builder_template",
                cap_micro_usd: 60_000,
                deadline_ms: 90_000,
                max_calls: 3,
            })
        }
        "multi-file-repair" | "builder_multifile" => Ok(WorkClassSpec {
            db_work_class: "builder_multifile",
            cap_micro_usd: 150_000,
            deadline_ms: 180_000,
            max_calls: 3,
        }),
        "strict-local" | "builder_local" => Ok(WorkClassSpec {
            db_work_class: "builder_local",
            cap_micro_usd: 0,
            deadline_ms: 300_000,
            max_calls: 3,
        }),
        "in-app-action" | "in_app_action" => Ok(WorkClassSpec {
            db_work_class: "in_app_action",
            cap_micro_usd: 2_000,
            deadline_ms: 15_000,
            max_calls: 2,
        }),
        "eval-trajectory" | "eval_trajectory" => Ok(WorkClassSpec {
            db_work_class: "eval_trajectory",
            cap_micro_usd: 150_000,
            deadline_ms: 300_000,
            max_calls: 3,
        }),
        other => Err(RouterError::validation(format!(
            "unsupported work-class '{other}'"
        ))),
    }
}

pub fn utc_now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

pub fn today_utc_bucket() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}

pub fn ensure_registry(data_root: &DataRoot) -> Result<RegistryDb, RouterError> {
    RegistryDb::open(data_root).map_err(RouterError::from)
}

pub fn seed_balance(data_root: &DataRoot, app_id: &str, micro_usd: i64) -> Result<(), RouterError> {
    if micro_usd < 0 {
        return Err(RouterError::validation(
            "seeded micro-USD cannot be negative",
        ));
    }
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let now = utc_now_rfc3339();
    let day = today_utc_bucket();
    let res_id = format!("seed-{}", Uuid::new_v4());
    conn.execute(
        "INSERT INTO budget_ledger (
            reservation_id, install_id, entry_kind, work_class, provider, model,
            balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
            tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
        ) VALUES (?1, ?2, 'credit', 'seed', 'system', 'seed', ?3, 0, 0, 0, 0, 1, 'SETTLED', ?4, ?5, ?5)",
        params![res_id, app_id, micro_usd, day, now],
    )?;
    Ok(())
}

pub fn seed_daily_tokens(
    data_root: &DataRoot,
    install_id: &str,
    tokens: i64,
) -> Result<(), RouterError> {
    if tokens < 0 {
        return Err(RouterError::validation("seeded tokens cannot be negative"));
    }
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let now = utc_now_rfc3339();
    let day = today_utc_bucket();
    let res_id = format!("tokseed-{}", Uuid::new_v4());
    conn.execute(
        "INSERT INTO budget_ledger (
            reservation_id, install_id, entry_kind, work_class, provider, model,
            balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
            tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
        ) VALUES (?1, ?2, 'daily_token_seed', 'seed', 'system', 'seed', 0, 0, 0, ?3, 0, 1, 'SETTLED', ?4, ?5, ?5)",
        params![res_id, install_id, tokens, day, now],
    )?;
    Ok(())
}

fn query_balance_summary(
    conn: &rusqlite::Connection,
    app_id: &str,
) -> Result<(bool, i64, i64), RouterError> {
    let (credit_count, total_credits): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(balance_delta_micro_usd), 0)
         FROM budget_ledger
         WHERE install_id = ?1 AND entry_kind = 'credit'",
        params![app_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let total_encumbered: i64 = conn.query_row(
        "SELECT COALESCE(SUM(
            CASE
                WHEN entry_kind = 'reservation' AND status IN ('RESERVED', 'HELD_UNKNOWN') THEN reserved_micro_usd
                WHEN entry_kind = 'reservation' AND status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                ELSE 0
            END
        ), 0)
         FROM budget_ledger
         WHERE install_id = ?1",
        params![app_id],
        |r| r.get(0),
    )?;

    Ok((credit_count > 0, total_credits, total_encumbered))
}

pub fn available_micro_usd(data_root: &DataRoot, app_id: &str) -> Result<i64, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let (_has_credits, credits, encumbered) = query_balance_summary(&conn, app_id)?;
    Ok(credits.saturating_sub(encumbered))
}

pub fn reserve_strict(
    data_root: &DataRoot,
    app_id: &str,
    job_id: &str,
    micro_usd: i64,
) -> Result<(), RouterError> {
    if micro_usd < 0 {
        return Err(RouterError::validation(
            "reservation amount cannot be negative",
        ));
    }
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), RouterError> {
        let (_has_credits, credits, encumbered) = query_balance_summary(&conn, app_id)?;
        let available = credits.saturating_sub(encumbered);
        if available < micro_usd {
            return Err(RouterError::budget_insufficient(format!(
                "BUDGET_INSUFFICIENT: available {available} micro-USD < requested {micro_usd} micro-USD"
            )));
        }
        let now = utc_now_rfc3339();
        let day = today_utc_bucket();
        conn.execute(
            "INSERT INTO budget_ledger (
                reservation_id, install_id, entry_kind, work_class, provider, model,
                balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
                tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
            ) VALUES (?1, ?2, 'reservation', 'builder_template', 'router', 'reserve', 0, ?3, NULL, 0, 0, 0, 'RESERVED', ?4, ?5, ?5)",
            params![job_id, app_id, micro_usd, day, now],
        )?;
        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn reserve_for_run(
    data_root: &DataRoot,
    app_id: Option<&str>,
    reservation_id: &str,
    work_class: WorkClassSpec,
    provider: &str,
    model: &str,
    reserve_micro_usd: i64,
    estimated_tokens: i64,
    enforce_daily_token_cap: bool,
) -> Result<(), RouterError> {
    if reserve_micro_usd < 0 || estimated_tokens < 0 {
        return Err(RouterError::validation("budget values cannot be negative"));
    }
    if reserve_micro_usd > work_class.cap_micro_usd {
        return Err(RouterError::budget_insufficient(format!(
            "BUDGET_INSUFFICIENT: requested {reserve_micro_usd} exceeds work-class cap {}",
            work_class.cap_micro_usd
        )));
    }
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), RouterError> {
        let day = today_utc_bucket();
        if let Some(aid) = app_id {
            let (has_credits, credits, encumbered) = query_balance_summary(&conn, aid)?;
            if has_credits {
                let available = credits.saturating_sub(encumbered);
                if available < reserve_micro_usd {
                    return Err(RouterError::budget_insufficient(format!(
                        "BUDGET_INSUFFICIENT: app '{aid}' available {available} < {reserve_micro_usd}"
                    )));
                }
            } else if reserve_micro_usd > work_class.cap_micro_usd {
                return Err(RouterError::budget_insufficient(format!(
                    "BUDGET_INSUFFICIENT: requested {reserve_micro_usd} exceeds cap {}",
                    work_class.cap_micro_usd
                )));
            }

            if enforce_daily_token_cap {
                let seeded: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(tokens_in), 0) FROM budget_ledger
                     WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'daily_token_seed'",
                    params![aid, day],
                    |r| r.get(0),
                )?;
                let used: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) FROM budget_ledger
                     WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'reservation'
                       AND status IN ('RESERVED', 'SETTLED', 'HELD_UNKNOWN')",
                    params![aid, day],
                    |r| r.get(0),
                )?;
                let daily_cap: i64 = 100_000;
                if seeded.saturating_add(used).saturating_add(estimated_tokens) > daily_cap {
                    return Err(RouterError::budget_insufficient(format!(
                        "BUDGET_INSUFFICIENT: daily token cap ({daily_cap}) exceeded for app '{aid}'"
                    )));
                }
            }
        }

        let now = utc_now_rfc3339();
        conn.execute(
            "INSERT INTO budget_ledger (
                reservation_id, install_id, entry_kind, work_class, provider, model,
                balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
                tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
            ) VALUES (?1, ?2, 'reservation', ?3, ?4, ?5, 0, ?6, NULL, 0, 0, 0, 'RESERVED', ?7, ?8, ?8)",
            params![
                reservation_id,
                app_id,
                work_class.db_work_class,
                provider,
                model,
                reserve_micro_usd,
                day,
                now
            ],
        )?;
        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

pub fn settle_reservation(
    data_root: &DataRoot,
    reservation_id: &str,
    settled_micro_usd: i64,
    tokens_in: i64,
    tokens_out: i64,
) -> Result<(), RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let now = utc_now_rfc3339();
    conn.execute(
        "UPDATE budget_ledger
         SET status = 'SETTLED',
             settled_micro_usd = ?2,
             tokens_in = ?3,
             tokens_out = ?4,
             usage_known = 1,
             updated_at = ?5
         WHERE reservation_id = ?1",
        params![
            reservation_id,
            settled_micro_usd.max(0),
            tokens_in.max(0),
            tokens_out.max(0),
            now
        ],
    )?;
    Ok(())
}

pub fn hold_unknown_reservation(
    data_root: &DataRoot,
    reservation_id: &str,
) -> Result<(), RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let now = utc_now_rfc3339();
    conn.execute(
        "UPDATE budget_ledger
         SET status = 'HELD_UNKNOWN',
             usage_known = 0,
             updated_at = ?2
         WHERE reservation_id = ?1",
        params![reservation_id, now],
    )?;
    Ok(())
}

pub fn release_reservation(data_root: &DataRoot, reservation_id: &str) -> Result<(), RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let now = utc_now_rfc3339();
    conn.execute(
        "UPDATE budget_ledger
         SET status = 'RELEASED',
             settled_micro_usd = 0,
             updated_at = ?2
         WHERE reservation_id = ?1",
        params![reservation_id, now],
    )?;
    Ok(())
}

pub fn query_daily_tokens_used(data_root: &DataRoot, install_id: &str) -> Result<i64, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let day = today_utc_bucket();
    let seeded: i64 = conn.query_row(
        "SELECT COALESCE(SUM(tokens_in), 0) FROM budget_ledger
         WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'daily_token_seed'",
        params![install_id, day],
        |r| r.get(0),
    )?;
    let used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) FROM budget_ledger
         WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'reservation'
           AND status IN ('RESERVED', 'SETTLED', 'HELD_UNKNOWN')",
        params![install_id, day],
        |r| r.get(0),
    )?;
    Ok(seeded.saturating_add(used))
}

#[derive(Debug, Clone, Deserialize)]
struct TrajectoryRecord {
    run_id: String,
    strategy: String,
    status: String,
    #[serde(default)]
    settled_micro_usd: i64,
    #[serde(default)]
    eval_micro_usd: i64,
    #[serde(default)]
    invariant_violation: bool,
}

#[derive(Debug, Default)]
struct StrategyAgg {
    total_runs: u64,
    accepted_runs: u64,
    total_upstream_micro_usd: i64,
    total_eval_micro_usd: i64,
    ineligible: bool,
}

fn ratio_json_value(numerator: i64, denominator: u64) -> Option<f64> {
    if denominator == 0 {
        return None;
    }
    let ratio = (numerator as f64) / (denominator as f64);
    Some((ratio * 1_000_000.0).round() / 1_000_000.0)
}

fn number_or_null(numerator: i64, denominator: u64) -> Value {
    if denominator == 0 {
        return Value::Null;
    }
    let den_i64 = i64::try_from(denominator).unwrap_or(i64::MAX);
    if numerator % den_i64 == 0 {
        Value::Number(Number::from(numerator / den_i64))
    } else if let Some(num) = ratio_json_value(numerator, denominator).and_then(Number::from_f64) {
        Value::Number(num)
    } else {
        Value::Null
    }
}

pub fn compute_economics_scorecard(input_path: &Path) -> Result<Value, RouterError> {
    let raw = fs::read_to_string(input_path)?;
    let mut seen_run_ids = HashSet::new();
    let mut by_strategy: BTreeMap<String, StrategyAgg> = BTreeMap::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: TrajectoryRecord = serde_json::from_str(trimmed).map_err(|e| {
            RouterError::validation(format!("invalid trajectory JSON at line {}: {e}", idx + 1))
        })?;
        if !seen_run_ids.insert(rec.run_id) {
            continue;
        }
        let agg = by_strategy.entry(rec.strategy).or_default();
        agg.total_runs += 1;
        agg.total_upstream_micro_usd = agg
            .total_upstream_micro_usd
            .saturating_add(rec.settled_micro_usd);
        agg.total_eval_micro_usd = agg.total_eval_micro_usd.saturating_add(rec.eval_micro_usd);
        if rec.status.eq_ignore_ascii_case("accepted") {
            agg.accepted_runs += 1;
        }
        if rec.invariant_violation || rec.status.eq_ignore_ascii_case("unsupported") {
            agg.ineligible = true;
        }
    }

    let mut strat_map = Map::new();
    for (name, agg) in &by_strategy {
        let e2e_total = agg
            .total_upstream_micro_usd
            .saturating_add(agg.total_eval_micro_usd);
        let mut obj = Map::new();
        obj.insert("totalRuns".to_owned(), Value::from(agg.total_runs));
        obj.insert("acceptedRuns".to_owned(), Value::from(agg.accepted_runs));
        obj.insert(
            "upstreamCostPerAcceptedMicroUsd".to_owned(),
            number_or_null(agg.total_upstream_micro_usd, agg.accepted_runs),
        );
        obj.insert(
            "e2eCostPerAcceptedMicroUsd".to_owned(),
            number_or_null(e2e_total, agg.accepted_runs),
        );
        obj.insert("eligible".to_owned(), Value::Bool(!agg.ineligible));
        strat_map.insert(name.clone(), Value::Object(obj));
    }

    let paired_saving = match (
        by_strategy.get("full_file"),
        by_strategy.get("targeted_patch"),
    ) {
        (Some(full), Some(targ)) => {
            match (
                ratio_json_value(full.total_upstream_micro_usd, full.accepted_runs),
                ratio_json_value(targ.total_upstream_micro_usd, targ.accepted_runs),
            ) {
                (Some(f_cost), Some(t_cost)) if f_cost > 0.0 => {
                    let saving = 1.0 - (t_cost / f_cost);
                    let rounded = (saving * 1_000_000.0).round() / 1_000_000.0;
                    Number::from_f64(rounded)
                        .map(Value::Number)
                        .unwrap_or(Value::Null)
                }
                _ => Value::Null,
            }
        }
        _ => Value::Null,
    };

    let mut out = Map::new();
    out.insert("ok".to_owned(), Value::Bool(true));
    out.insert("byStrategy".to_owned(), Value::Object(strat_map));
    out.insert("pairedEditSaving".to_owned(), paired_saving);
    Ok(Value::Object(out))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerSummary {
    pub reserved_micro_usd: i64,
    pub settled_micro_usd: Option<i64>,
}
