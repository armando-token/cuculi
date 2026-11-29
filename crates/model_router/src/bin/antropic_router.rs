#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use antropic_model_router::budget::{
    available_micro_usd, compute_economics_scorecard, reserve_strict, seed_balance,
    seed_daily_tokens,
};
use antropic_model_router::compiler::{
    apply_module_edit_worktree, apply_template_ops, compile_local, edit_and_compile,
    sign_candidate, sign_preview_verdict,
};
use antropic_model_router::error::RouterError;
use antropic_model_router::local_profiler::{
    local_check_memory_pressure, local_guidance, local_prepare_heavy_build, local_profile,
    local_verify_pin, prompt_assemble,
};
use antropic_model_router::privacy::{
    diagnostics_scrub, in_app_suggest, keychain_set, policy_set_local_only, privacy_dispatch,
    privacy_edit_preview, privacy_preview_builder, telemetry_flush, updater_check,
};
use antropic_model_router::providers::{
    GenerateOptions, discover_models, generate_appspec, probe_endpoint,
};
use antropic_model_router::repair::{
    RepairLoopOptions, rebase_repair_job, repair_init, repair_record_attempt, revoke_ai_consent,
    run_repair_loop,
};
use antropic_model_router::tariffs::{
    DisjointUsageInput, estimate_worst_case, price_disjoint_usage,
};
use antropic_storage::DataRoot;
use clap::{ArgAction, Parser, Subcommand};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "antropic-router",
    about = "Antropic_Apps Model Router, Compiler, Budget Ledger & Privacy CLI"
)]
struct Cli {
    #[arg(long, global = true)]
    data_root: Option<PathBuf>,

    #[arg(long, global = true)]
    out_json: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Discover {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        endpoint: String,
    },
    Probe {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        endpoint: String,
    },
    Estimate {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        prompt_tokens: u64,
        #[arg(long)]
        max_output_tokens: u64,
        #[arg(long)]
        deadline_ms: u64,
    },
    Generate {
        #[arg(long)]
        goal: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        app_id: Option<String>,
        #[arg(long)]
        work_class: Option<String>,
        #[arg(long)]
        deadline_ms: Option<u64>,
        #[arg(long, default_value_t = 3)]
        max_attempts: u32,
        #[arg(long)]
        no_repair: bool,
        #[arg(long)]
        stream: bool,
        #[arg(long)]
        cancel_after_ms: Option<u64>,
        #[arg(long)]
        telemetry_url: Option<String>,
        #[arg(long)]
        updater_url: Option<String>,
        #[arg(long)]
        track_economics: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    ApplyTemplateOps {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        ops: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    ApplyModuleEdit {
        #[arg(long)]
        worktree: Option<PathBuf>,
        #[arg(long)]
        patch: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        job_id: Option<String>,
        #[arg(long)]
        base_digest: Option<String>,
        #[arg(long)]
        active_base_digest: Option<String>,
        #[arg(long)]
        rebase: bool,
    },
    CompileLocal {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        src_dir: Option<PathBuf>,
        #[arg(long)]
        catalog_dir: Option<PathBuf>,
        #[arg(long)]
        expected_catalog_digest: Option<String>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        write_receipt: bool,
    },
    EditAndCompile {
        #[arg(long)]
        worktree: PathBuf,
        #[arg(long)]
        patch: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    SignPreviewVerdict {
        #[arg(long)]
        pkg: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    SignCandidate {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    RepairInit {
        #[arg(long)]
        job_id: String,
        #[arg(long)]
        base_digest: Option<String>,
        #[arg(long)]
        work_class: Option<String>,
    },
    RepairRecordAttempt {
        #[arg(long)]
        job_id: String,
        #[arg(long)]
        micro_usd: i64,
        #[arg(long)]
        failure_sig: String,
    },
    RevokeAiConsent {
        #[arg(long)]
        job_id: String,
    },
    RepairLoop {
        #[arg(long)]
        work_class: Option<String>,
        #[arg(long)]
        job_id: Option<String>,
        #[arg(long)]
        max_steps_this_run: Option<u32>,
        #[arg(long)]
        resume: bool,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        seed_fault: Option<String>,
        #[arg(long)]
        simulate_infra_flake: bool,
        #[arg(long)]
        mock_response_kind: Option<String>,
        #[arg(long)]
        remaining_budget_micro_usd: Option<i64>,
        #[arg(long)]
        distinct_failures: bool,
    },
    InAppSuggest {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        row_ids: String,
        #[arg(long)]
        purpose: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        secondary_endpoint: Option<String>,
    },
    PrivacyPreviewBuilder {
        #[arg(long)]
        csv: PathBuf,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        ttl_seconds: Option<u64>,
    },
    PrivacyEditPreview {
        #[arg(long)]
        preview: PathBuf,
        #[arg(long)]
        new_payload_text: String,
    },
    PrivacyDispatch {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        override_payload: Option<String>,
        #[arg(long)]
        override_endpoint: Option<String>,
        #[arg(long)]
        override_provider: Option<String>,
        #[arg(long)]
        override_purpose: Option<String>,
        #[arg(long)]
        simulate_clock_advance_sec: Option<i64>,
    },
    PolicySetLocalOnly {
        #[arg(long, action = ArgAction::Set)]
        enabled: bool,
        #[arg(long)]
        scope_id: Option<String>,
        #[arg(long)]
        verified_ollama: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        digest: Option<String>,
    },
    BudgetSeedBalance {
        #[arg(long)]
        app_id: String,
        #[arg(long)]
        micro_usd: i64,
    },
    BudgetSeedDailyTokens {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        tokens: i64,
    },
    BudgetReserve {
        #[arg(long)]
        app_id: String,
        #[arg(long)]
        job_id: String,
        #[arg(long)]
        micro_usd: i64,
    },
    BudgetAvailable {
        #[arg(long)]
        app_id: String,
    },
    BudgetPriceUsage {
        #[arg(long)]
        input: PathBuf,
    },
    LocalProfile {
        #[arg(long)]
        endpoint: Option<String>,
    },
    LocalGuidance {
        #[arg(long)]
        model: String,
        #[arg(long)]
        unmeasured_model: String,
        #[arg(long)]
        endpoint: Option<String>,
    },
    LocalPrepareHeavyBuild {
        #[arg(long)]
        simulate_ram_mb: Option<u64>,
        #[arg(long)]
        endpoint: Option<String>,
    },
    LocalVerifyPin {
        #[arg(long)]
        tag: String,
        #[arg(long)]
        pinned_digest: String,
        #[arg(long)]
        endpoint: Option<String>,
    },
    LocalCheckMemoryPressure {
        #[arg(long)]
        simulated_available_mb: Option<u64>,
        #[arg(long)]
        simulated_swap_delta_mb: Option<u64>,
        #[arg(long)]
        model_size_mb: Option<u64>,
    },
    PromptAssemble {
        #[arg(long)]
        task: String,
        #[arg(long)]
        base_digest: Option<String>,
        #[arg(long)]
        cached_base_digest: Option<String>,
        #[arg(long)]
        working_tree_digest: Option<String>,
        #[arg(long)]
        deltas: Option<String>,
        #[arg(long)]
        deltas_file: Option<PathBuf>,
        #[arg(long)]
        context_budget_tokens: Option<usize>,
        #[arg(long)]
        cohort: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    EconomicsScorecard {
        #[arg(long)]
        input: PathBuf,
    },
    DiagnosticsScrub {
        #[arg(long)]
        input: PathBuf,
    },
    TelemetryFlush {
        #[arg(long)]
        endpoint: String,
    },
    UpdaterCheck {
        #[arg(long)]
        endpoint: String,
    },
    KeychainSet {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        secret: String,
    },
}

enum OutputMode {
    Json(Value),
    RawText {
        stdout: String,
        out_json_payload: Value,
    },
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    let fallback_out_json = extract_out_json_arg(&raw_args);

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(c) => c,
        Err(e) => {
            if e.use_stderr() {
                let err = RouterError::validation(e.to_string());
                let payload = err.to_error_json(None);
                let json_str = serde_json::to_string_pretty(&payload)
                    .unwrap_or_else(|_| "{\"ok\":false,\"code\":\"VALIDATION_ERROR\"}".to_owned());
                if let Some(ref p) = fallback_out_json {
                    let _ = write_text_file(p, &format!("{json_str}\n"));
                }
                eprintln!("{json_str}");
                process::exit(1);
            } else {
                let _ = e.print();
                process::exit(0);
            }
        }
    };

    let out_json_path = cli.out_json.clone().or(fallback_out_json);

    match execute_cli(cli) {
        Ok(OutputMode::Json(val)) => {
            let pretty =
                serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{\"ok\":true}".to_owned());
            if let Some(ref p) = out_json_path
                && let Err(e) = write_text_file(p, &format!("{pretty}\n"))
            {
                eprintln!("failed to write --out-json: {e}");
                process::exit(1);
            }
            println!("{pretty}");
        }
        Ok(OutputMode::RawText {
            stdout,
            out_json_payload,
        }) => {
            if let Some(ref p) = out_json_path {
                let pretty = serde_json::to_string_pretty(&out_json_payload)
                    .unwrap_or_else(|_| "{}".to_owned());
                if let Err(e) = write_text_file(p, &format!("{pretty}\n")) {
                    eprintln!("failed to write --out-json: {e}");
                    process::exit(1);
                }
            }
            println!("{stdout}");
        }
        Err(err) => {
            let payload = err.to_error_json(None);
            let pretty = serde_json::to_string_pretty(&payload)
                .unwrap_or_else(|_| "{\"ok\":false,\"code\":\"VALIDATION_ERROR\"}".to_owned());
            if let Some(ref p) = out_json_path {
                let _ = write_text_file(p, &format!("{pretty}\n"));
            }
            eprintln!("{pretty}");
            process::exit(1);
        }
    }
}

fn execute_cli(cli: Cli) -> Result<OutputMode, RouterError> {
    let data_root = DataRoot::resolve(cli.data_root.as_deref())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| RouterError::validation(format!("failed to create async runtime: {e}")))?;

    match cli.command {
        Commands::Discover { provider, endpoint } => {
            let v = rt.block_on(discover_models(&data_root, &provider, &endpoint))?;
            Ok(OutputMode::Json(v))
        }
        Commands::Probe { provider, endpoint } => {
            let v = rt.block_on(probe_endpoint(&data_root, &provider, &endpoint))?;
            Ok(OutputMode::Json(v))
        }
        Commands::Estimate {
            provider,
            model,
            prompt_tokens,
            max_output_tokens,
            deadline_ms,
        } => {
            let res = estimate_worst_case(
                &provider,
                &model,
                prompt_tokens,
                max_output_tokens,
                deadline_ms,
            )?;
            Ok(OutputMode::Json(json!({
                "ok": true,
                "assumesCacheMiss": res.assumes_cache_miss,
                "worstCaseMicroUsd": res.worst_case_micro_usd,
                "fitsDeadline": res.fits_deadline,
            })))
        }
        Commands::Generate {
            goal,
            provider,
            endpoint,
            model,
            app_id,
            work_class,
            deadline_ms,
            max_attempts,
            no_repair,
            stream,
            cancel_after_ms,
            telemetry_url: _telemetry_url,
            updater_url: _updater_url,
            track_economics: _track_economics,
            out,
        } => {
            let res = rt.block_on(generate_appspec(
                &data_root,
                GenerateOptions {
                    goal,
                    provider,
                    endpoint,
                    model,
                    app_id,
                    base_spec: None,
                    base_digest: None,
                    work_class,
                    deadline_ms,
                    max_attempts,
                    no_repair,
                    stream,
                    cancel_after_ms,
                    keychain_account: None,
                },
            ))?;
            if let Some(ref spec_out) = out {
                let raw_spec = serde_json::to_string_pretty(&res.output).map_err(|e| {
                    RouterError::validation(format!("failed to serialize AppSpec: {e}"))
                })?;
                write_text_file(spec_out, &format!("{raw_spec}\n"))?;
            }
            let val = serde_json::to_value(&res).map_err(|e| {
                RouterError::validation(format!("failed to serialize GenerateResult: {e}"))
            })?;
            Ok(OutputMode::Json(val))
        }
        Commands::ApplyTemplateOps { spec, ops, out } => {
            let v = apply_template_ops(&spec, &ops, &out)?;
            Ok(OutputMode::Json(v))
        }
        Commands::ApplyModuleEdit {
            worktree,
            patch,
            out,
            job_id,
            base_digest,
            active_base_digest,
            rebase,
        } => {
            if rebase {
                let jid = job_id
                    .ok_or_else(|| RouterError::validation("--job-id is required with --rebase"))?;
                let active = active_base_digest.ok_or_else(|| {
                    RouterError::validation("--active-base-digest is required with --rebase")
                })?;
                let v = rebase_repair_job(&data_root, &jid, base_digest.as_deref(), &active)?;
                Ok(OutputMode::Json(v))
            } else {
                let wt = worktree.ok_or_else(|| {
                    RouterError::validation("--worktree is required when --rebase is not set")
                })?;
                let pt = patch.ok_or_else(|| {
                    RouterError::validation("--patch is required when --rebase is not set")
                })?;
                let od = out.ok_or_else(|| {
                    RouterError::validation("--out is required when --rebase is not set")
                })?;
                let v = apply_module_edit_worktree(&wt, &pt, &od)?;
                Ok(OutputMode::Json(v))
            }
        }
        Commands::CompileLocal {
            spec,
            out,
            src_dir,
            catalog_dir,
            expected_catalog_digest,
            offline: _offline,
            write_receipt,
        } => {
            let v = compile_local(
                &data_root,
                &spec,
                &out,
                src_dir.as_deref(),
                catalog_dir.as_deref(),
                expected_catalog_digest.as_deref(),
                write_receipt,
            )?;
            Ok(OutputMode::Json(v))
        }
        Commands::EditAndCompile {
            worktree,
            patch,
            out,
        } => {
            let v = edit_and_compile(&data_root, &worktree, &patch, &out)?;
            Ok(OutputMode::Json(v))
        }
        Commands::SignPreviewVerdict { pkg, out } => {
            let v = sign_preview_verdict(&pkg, &out)?;
            Ok(OutputMode::Json(v))
        }
        Commands::SignCandidate { dir, digest, out } => {
            let v = sign_candidate(&data_root, &dir, digest.as_deref(), &out)?;
            Ok(OutputMode::Json(v))
        }
        Commands::RepairInit {
            job_id,
            base_digest,
            work_class,
        } => {
            let v = repair_init(
                &data_root,
                &job_id,
                base_digest.as_deref(),
                work_class.as_deref(),
            )?;
            Ok(OutputMode::Json(v))
        }
        Commands::RepairRecordAttempt {
            job_id,
            micro_usd,
            failure_sig,
        } => {
            let v = repair_record_attempt(&data_root, &job_id, micro_usd, &failure_sig)?;
            Ok(OutputMode::Json(v))
        }
        Commands::RevokeAiConsent { job_id } => {
            let v = revoke_ai_consent(&data_root, &job_id)?;
            Ok(OutputMode::Json(v))
        }
        Commands::RepairLoop {
            work_class,
            job_id,
            max_steps_this_run,
            resume,
            provider,
            endpoint,
            seed_fault,
            simulate_infra_flake,
            mock_response_kind,
            remaining_budget_micro_usd,
            distinct_failures,
        } => {
            let v = rt.block_on(run_repair_loop(
                &data_root,
                RepairLoopOptions {
                    work_class,
                    job_id,
                    max_steps_this_run,
                    resume,
                    provider,
                    endpoint,
                    seed_fault,
                    simulate_infra_flake,
                    mock_response_kind,
                    remaining_budget_micro_usd,
                    distinct_failures,
                    keychain_account: None,
                },
            ))?;
            Ok(OutputMode::Json(v))
        }
        Commands::InAppSuggest {
            install_id,
            row_ids,
            purpose,
            provider,
            endpoint,
            decision,
            secondary_endpoint,
        } => {
            let v = rt.block_on(in_app_suggest(
                &data_root,
                &install_id,
                &row_ids,
                &purpose,
                &provider,
                &endpoint,
                &decision,
                secondary_endpoint.as_deref(),
            ))?;
            Ok(OutputMode::Json(v))
        }
        Commands::PrivacyPreviewBuilder {
            csv,
            provider,
            model,
            endpoint,
            goal,
            ttl_seconds,
        } => {
            let v = privacy_preview_builder(
                &data_root,
                &csv,
                &provider,
                &model,
                &endpoint,
                &goal,
                ttl_seconds,
            )?;
            Ok(OutputMode::Json(v))
        }
        Commands::PrivacyEditPreview {
            preview,
            new_payload_text,
        } => {
            let v = privacy_edit_preview(&data_root, &preview, &new_payload_text)?;
            Ok(OutputMode::Json(v))
        }
        Commands::PrivacyDispatch {
            receipt,
            approve,
            override_payload,
            override_endpoint,
            override_provider,
            override_purpose,
            simulate_clock_advance_sec,
        } => {
            let v = rt.block_on(privacy_dispatch(
                &data_root,
                &receipt,
                approve,
                override_payload.as_deref(),
                override_endpoint.as_deref(),
                override_provider.as_deref(),
                override_purpose.as_deref(),
                simulate_clock_advance_sec,
            ))?;
            Ok(OutputMode::Json(v))
        }
        Commands::PolicySetLocalOnly {
            enabled,
            scope_id,
            verified_ollama,
            model,
            digest,
        } => {
            let v = policy_set_local_only(
                &data_root,
                enabled,
                scope_id.as_deref(),
                verified_ollama.as_deref(),
                model.as_deref(),
                digest.as_deref(),
            )?;
            Ok(OutputMode::Json(v))
        }
        Commands::BudgetSeedBalance { app_id, micro_usd } => {
            seed_balance(&data_root, &app_id, micro_usd)?;
            Ok(OutputMode::Json(json!({
                "ok": true,
                "appId": app_id,
                "seededMicroUsd": micro_usd,
            })))
        }
        Commands::BudgetSeedDailyTokens { install_id, tokens } => {
            seed_daily_tokens(&data_root, &install_id, tokens)?;
            Ok(OutputMode::Json(json!({
                "ok": true,
                "installId": install_id,
                "tokens": tokens,
            })))
        }
        Commands::BudgetReserve {
            app_id,
            job_id,
            micro_usd,
        } => {
            reserve_strict(&data_root, &app_id, &job_id, micro_usd)?;
            Ok(OutputMode::Json(json!({
                "ok": true,
                "reservationId": job_id,
                "reservedMicroUsd": micro_usd,
            })))
        }
        Commands::BudgetAvailable { app_id } => {
            let avail = available_micro_usd(&data_root, &app_id)?;
            Ok(OutputMode::RawText {
                stdout: avail.to_string(),
                out_json_payload: json!({
                    "ok": true,
                    "appId": app_id,
                    "availableMicroUsd": avail,
                }),
            })
        }
        Commands::BudgetPriceUsage { input } => {
            let raw = fs::read_to_string(&input)?;
            let parsed: DisjointUsageInput = serde_json::from_str(&raw)
                .map_err(|e| RouterError::validation(format!("invalid usage input JSON: {e}")))?;
            let priced = price_disjoint_usage(&parsed)?;
            Ok(OutputMode::Json(json!({
                "ok": true,
                "settledMicroUsd": priced.settled_micro_usd,
                "cacheReadTokensBilled": priced.cache_read_tokens_billed,
            })))
        }
        Commands::LocalProfile { endpoint } => {
            let v = rt.block_on(local_profile(endpoint.as_deref()))?;
            Ok(OutputMode::Json(v))
        }
        Commands::LocalGuidance {
            model,
            unmeasured_model,
            endpoint,
        } => {
            let v = rt.block_on(local_guidance(
                &model,
                &unmeasured_model,
                endpoint.as_deref(),
            ))?;
            Ok(OutputMode::Json(v))
        }
        Commands::LocalPrepareHeavyBuild {
            simulate_ram_mb,
            endpoint,
        } => {
            let v = rt.block_on(local_prepare_heavy_build(
                simulate_ram_mb,
                endpoint.as_deref(),
            ))?;
            Ok(OutputMode::Json(v))
        }
        Commands::LocalVerifyPin {
            tag,
            pinned_digest,
            endpoint,
        } => {
            let v = rt.block_on(local_verify_pin(&tag, &pinned_digest, endpoint.as_deref()))?;
            Ok(OutputMode::Json(v))
        }
        Commands::LocalCheckMemoryPressure {
            simulated_available_mb,
            simulated_swap_delta_mb,
            model_size_mb,
        } => {
            let v = local_check_memory_pressure(
                simulated_available_mb,
                simulated_swap_delta_mb,
                model_size_mb,
            );
            Ok(OutputMode::Json(v))
        }
        Commands::PromptAssemble {
            task,
            base_digest,
            cached_base_digest,
            working_tree_digest,
            deltas,
            deltas_file,
            context_budget_tokens,
            cohort,
            out,
        } => {
            let v = prompt_assemble(
                &task,
                base_digest.as_deref(),
                cached_base_digest.as_deref(),
                working_tree_digest.as_deref(),
                deltas.as_deref(),
                deltas_file.as_deref(),
                context_budget_tokens,
                cohort.as_deref(),
                out.as_deref(),
            )?;
            Ok(OutputMode::Json(v))
        }
        Commands::EconomicsScorecard { input } => {
            let v = compute_economics_scorecard(&input)?;
            Ok(OutputMode::Json(v))
        }
        Commands::DiagnosticsScrub { input } => {
            let scrubbed = diagnostics_scrub(&input)?;
            Ok(OutputMode::RawText {
                stdout: scrubbed.clone(),
                out_json_payload: json!({
                    "ok": true,
                    "scrubbedText": scrubbed,
                }),
            })
        }
        Commands::TelemetryFlush { endpoint } => {
            let v = telemetry_flush(&data_root, &endpoint)?;
            Ok(OutputMode::Json(v))
        }
        Commands::UpdaterCheck { endpoint } => {
            let v = rt.block_on(updater_check(&data_root, &endpoint))?;
            Ok(OutputMode::Json(v))
        }
        Commands::KeychainSet { provider, secret } => {
            let v = keychain_set(&provider, &secret)?;
            Ok(OutputMode::Json(v))
        }
    }
}

fn extract_out_json_arg(args: &[String]) -> Option<PathBuf> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out-json" {
            return args.get(i + 1).map(PathBuf::from);
        }
        if let Some(rest) = args[i].strip_prefix("--out-json=") {
            return Some(PathBuf::from(rest));
        }
        i += 1;
    }
    None
}

fn write_text_file(path: &Path, content: &str) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    Ok(())
}
