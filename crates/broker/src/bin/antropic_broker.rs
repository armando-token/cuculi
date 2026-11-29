#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use antropic_broker::{
    AiSuggestOptions, BrokerError, BrokerService, DEFAULT_ACCOUNT, DEFAULT_RETENTION_DAYS,
    WindowRole, parse_guest_payload,
};
use antropic_contract::desktop_host::{AiSuggestPurpose, AiSuggestRequest, ReviewPatch};
use antropic_contract::{AiRoute, RecordsListRequest, RecordsUpdateRequest, Status};
use antropic_storage::{CsvColumnMapping, GrantScopeState};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "antropic-broker",
    about = "Antropic_Apps Storage & Security Broker CLI"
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
    InitApp {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        capabilities: Option<String>,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long)]
        publisher_key_id: Option<String>,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        app_id: Option<String>,
    },
    CsvPreview {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        delimiter: Option<String>,
    },
    FilesImport {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        delimiter: Option<String>,
        #[arg(long)]
        mapping_json: Option<PathBuf>,
        #[arg(long)]
        fault_kill_at_row: Option<usize>,
        #[arg(long)]
        window_label: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    FilesExport {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        stale_handle: Option<String>,
        #[arg(long)]
        window_label: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    RecordsList {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        window_label: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        raw_json: Option<String>,
    },
    RecordsUpdate {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        expected_revision: Option<i64>,
        #[arg(long)]
        operation_id: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        patch: Option<String>,
        #[arg(long)]
        raw_json: Option<String>,
        #[arg(long)]
        simulate_post_commit_kill: bool,
        #[arg(long)]
        window_label: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    AiSuggest {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        row_ids: String,
        #[arg(long, default_value = "review-anomaly")]
        purpose: String,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long)]
        route: Option<String>,
        #[arg(long)]
        receipt_id: Option<String>,
        #[arg(long)]
        expected_epoch: Option<u64>,
        #[arg(long)]
        window_label: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    Pragmas {
        #[arg(long)]
        install_id: String,
    },
    Backup {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        simulate_disk_full: bool,
    },
    VerifyBackupFile {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        path: PathBuf,
    },
    LockAcquire {
        #[arg(long)]
        install_id: String,
    },
    LockRelease {
        #[arg(long)]
        install_id: String,
    },
    RecoverCheck {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        simulate_disk_full: bool,
    },
    OpenWindow {
        #[arg(long)]
        window_label: String,
        #[arg(long)]
        install_id: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        role: Option<String>,
    },
    CloseWindow {
        #[arg(long)]
        window_label: String,
    },
    InvokeAsWindow {
        #[arg(long)]
        window_label: String,
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        command: String,
        #[arg(long)]
        expected_epoch: Option<u64>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        payload: Option<String>,
    },
    GrantStatus {
        #[arg(long)]
        install_id: String,
    },
    GrantSet {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        state: String,
        #[arg(long, default_value = "*")]
        scope: String,
    },
    GrantRevoke {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        note_prior_tx: bool,
        #[arg(long)]
        scope: Option<String>,
    },
    VaultSet {
        #[arg(long)]
        service: String,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        secret: String,
    },
    VaultGet {
        #[arg(long)]
        service: String,
        #[arg(long)]
        account: Option<String>,
    },
    DiagLog {
        #[arg(long, default_value = "default-run")]
        run_id: String,
        #[arg(long, alias = "event-kind", default_value = "broker.event")]
        event: String,
        #[arg(long)]
        install_id: Option<String>,
        #[arg(long)]
        message: Option<String>,
        #[arg(long, alias = "metadata-json")]
        payload_json: Option<String>,
        #[arg(long)]
        canary: Option<String>,
    },
    DiagPrune {
        #[arg(long, alias = "max-age-days", default_value_t = DEFAULT_RETENTION_DAYS)]
        retention_days: u64,
        #[arg(long)]
        now_epoch_s: Option<u64>,
    },
    DiagExport {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        canary: Option<String>,
    },
    Uninstall {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        delete_data: bool,
    },
    PolicyLocalOnly {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        enable: Option<bool>,
    },
    GrantInherit {
        #[arg(long)]
        install_id: String,
        #[arg(long)]
        mode: String,
        #[arg(long)]
        from_digest: String,
        #[arg(long)]
        to_digest: String,
        #[arg(long)]
        capabilities: String,
        #[arg(long, default_value = "*")]
        scope: String,
    },
    CanaryScan {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "")]
        canary: String,
    },
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    let fallback_out_json = extract_out_json_arg(&raw_args);
    let request_id = format!("req-{}", Uuid::new_v4());

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                process::exit(0);
            }
            let broker_err = BrokerError::invalid_data(err.to_string());
            emit_error_and_exit(&broker_err, &request_id, fallback_out_json.as_deref());
        }
    };

    let out_json_path = cli.out_json.clone().or(fallback_out_json);
    match execute_cli(cli) {
        Ok(val) => {
            let serialized = match serde_json::to_string(&val) {
                Ok(s) => s,
                Err(e) => {
                    let berr = BrokerError::invalid_data(format!("output serialize error: {e}"));
                    emit_error_and_exit(&berr, &request_id, out_json_path.as_deref());
                }
            };
            if let Some(ref path) = out_json_path
                && let Err(e) = write_json_file(path, &serialized)
            {
                let berr = BrokerError::from(e);
                emit_error_and_exit(&berr, &request_id, None);
            }
            println!("{serialized}");
        }
        Err(err) => {
            emit_error_and_exit(&err, &request_id, out_json_path.as_deref());
        }
    }
}

fn emit_error_and_exit(err: &BrokerError, request_id: &str, out_json: Option<&Path>) -> ! {
    let host_err = err.to_desktop_host_error(request_id);
    let json_str = serde_json::to_string(&host_err).unwrap_or_else(|_| {
        format!(
            r#"{{"code":"STORAGE_ERROR","retryable":false,"requestId":"{request_id}","message":"error serialization failed"}}"#
        )
    });
    if let Some(path) = out_json {
        let _ = write_json_file(path, &json_str);
    }
    eprintln!("{json_str}");
    process::exit(1);
}

fn execute_cli(cli: Cli) -> Result<Value, BrokerError> {
    let svc = BrokerService::open(cli.data_root.as_deref())?;

    match cli.command {
        Commands::InitApp {
            install_id,
            capabilities,
            epoch,
            spec,
            publisher_key_id,
            digest,
            app_id,
        } => {
            let rep = svc.init_app(
                &install_id,
                capabilities.as_deref(),
                epoch,
                spec.as_deref(),
                publisher_key_id.as_deref(),
                digest.as_deref(),
                app_id.as_deref(),
            )?;
            to_value(rep)
        }
        Commands::CsvPreview { file, delimiter } => {
            let delim_byte = parse_delimiter(delimiter.as_deref())?;
            let rep = svc.csv_preview(&file, delim_byte)?;
            if !rep.ok {
                return Err(BrokerError::invalid_data(rep.errors.join("; ")));
            }
            Ok(json!({
                "ok": rep.ok,
                "delimiter": rep.delimiter,
                "headers": rep.headers,
                "rows": rep.preview_rows,
                "previewRows": rep.preview_rows,
                "inferredTypes": rep.inferred_types,
                "rowCount": rep.row_count,
                "warnings": rep.warnings,
                "errors": rep.errors,
            }))
        }
        Commands::FilesImport {
            install_id,
            file,
            delimiter,
            mapping_json,
            fault_kill_at_row,
            window_label,
            origin,
        } => {
            let delim_byte = parse_delimiter(delimiter.as_deref())?;
            let mapping: Option<CsvColumnMapping> = match mapping_json {
                Some(p) => {
                    let raw = fs::read_to_string(&p)?;
                    Some(serde_json::from_str(&raw).map_err(|e| {
                        BrokerError::invalid_data(format!("invalid mapping JSON: {e}"))
                    })?)
                }
                None => None,
            };
            let res = svc.files_import(
                &install_id,
                &file,
                delim_byte,
                mapping.as_ref(),
                fault_kill_at_row,
                window_label.as_deref(),
                origin.as_deref(),
            )?;
            to_value(res)
        }
        Commands::FilesExport {
            install_id,
            out,
            category,
            stale_handle,
            window_label,
            origin,
        } => {
            let res = svc.files_export(
                &install_id,
                &out,
                category.as_deref(),
                stale_handle.as_deref(),
                window_label.as_deref(),
                origin.as_deref(),
            )?;
            to_value(res)
        }
        Commands::RecordsList {
            install_id,
            limit,
            category,
            cursor,
            window_label,
            origin,
            raw_json,
        } => {
            let page = if let Some(raw) = raw_json {
                svc.records_list_raw(
                    &install_id,
                    &raw,
                    window_label.as_deref(),
                    origin.as_deref(),
                )?
            } else {
                let req = RecordsListRequest {
                    category,
                    filter_field: None,
                    filter_value: None,
                    cursor,
                    limit: limit.unwrap_or(50),
                };
                svc.records_list(
                    &install_id,
                    &req,
                    window_label.as_deref(),
                    origin.as_deref(),
                )?
            };
            to_value(page)
        }
        Commands::RecordsUpdate {
            install_id,
            id,
            expected_revision,
            operation_id,
            status,
            note,
            patch,
            raw_json,
            simulate_post_commit_kill,
            window_label,
            origin,
        } => {
            let row = if let Some(raw) = raw_json {
                svc.records_update_raw(
                    &install_id,
                    &raw,
                    window_label.as_deref(),
                    origin.as_deref(),
                )?
            } else {
                let rec_id = id.ok_or_else(|| {
                    BrokerError::invalid_data("records-update requires --id or --raw-json")
                })?;
                let exp_rev_i64 = expected_revision.ok_or_else(|| {
                    BrokerError::invalid_data(
                        "records-update requires --expected-revision or --raw-json",
                    )
                })?;
                if exp_rev_i64 < 0 {
                    return Err(BrokerError::invalid_data(
                        "expected-revision cannot be negative",
                    ));
                }
                let exp_rev = u64::try_from(exp_rev_i64)
                    .map_err(|_| BrokerError::invalid_data("invalid expected-revision"))?;
                let op_id = operation_id.ok_or_else(|| {
                    BrokerError::invalid_data(
                        "records-update requires --operation-id or --raw-json",
                    )
                })?;

                let parsed_patch: ReviewPatch = if let Some(patch_raw) = patch {
                    parse_guest_payload(&patch_raw)?
                } else {
                    let parsed_status = status.as_deref().map(parse_cli_status).transpose()?;
                    ReviewPatch {
                        status: parsed_status,
                        note,
                    }
                };
                let req = RecordsUpdateRequest {
                    id: rec_id,
                    expected_revision: exp_rev,
                    patch: parsed_patch,
                    operation_id: op_id,
                };
                svc.records_update(
                    &install_id,
                    &req,
                    window_label.as_deref(),
                    origin.as_deref(),
                )?
            };

            if simulate_post_commit_kill {
                return Err(BrokerError::Storage {
                    reason: None,
                    retryable: true,
                    message: "simulated post-commit kill before acknowledgement".to_owned(),
                });
            }

            to_value(row)
        }
        Commands::AiSuggest {
            install_id,
            row_ids,
            purpose,
            delay_ms,
            route,
            receipt_id,
            expected_epoch,
            window_label,
            origin,
        } => {
            let parsed_purpose = match purpose.as_str() {
                "review-anomaly" => AiSuggestPurpose::ReviewAnomaly,
                other => {
                    return Err(BrokerError::invalid_data(format!(
                        "unsupported ai.suggest purpose '{other}'"
                    )));
                }
            };
            let parsed_route = match route.as_deref() {
                None => None,
                Some("local") => Some(AiRoute::Local),
                Some("cloud") => Some(AiRoute::Cloud),
                Some(other) => {
                    return Err(BrokerError::invalid_data(format!(
                        "invalid ai.suggest route '{other}' (expected local|cloud)"
                    )));
                }
            };
            let ids: Vec<String> = row_ids
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_owned())
                .collect();
            let opts = AiSuggestOptions {
                request: AiSuggestRequest {
                    purpose: parsed_purpose,
                    row_ids: ids,
                },
                requested_route: parsed_route,
                receipt_id,
                expected_epoch,
                delay_ms,
                window_label,
                origin,
            };
            let res = svc.ai_suggest(&install_id, &opts)?;
            to_value(res)
        }
        Commands::Pragmas { install_id } => {
            let p = svc.inspect_pragmas(&install_id)?;
            Ok(json!({
                "installId": install_id,
                "sqlite_version": p.sqlite_version,
                "sqlite_version_number": p.sqlite_version_number,
                "sqlite_source_id": p.sqlite_source_id,
                "journal_mode": p.journal_mode,
                "synchronous": p.synchronous,
                "foreign_keys": p.foreign_keys,
                "busy_timeout": p.busy_timeout_ms,
                "user_version": p.user_version,
                "wal_reset_fix_verified": p.wal_reset_fix_verified,
            }))
        }
        Commands::Backup {
            install_id,
            out,
            verify,
            simulate_disk_full,
        } => {
            let rep = svc.backup_app(&install_id, out.as_deref(), verify, simulate_disk_full)?;
            Ok(json!({
                "installId": install_id,
                "checkpointId": rep.checkpoint_id,
                "backupPath": rep.path,
                "sha256": rep.sha256,
                "watermarkSeq": rep.mutation_watermark,
                "watermark": rep.mutation_watermark,
                "bytes": rep.size_bytes,
                "userVersion": rep.user_version,
                "rowCount": rep.row_count,
                "totalsByCurrency": rep.totals_by_currency,
                "verified": rep.verified,
            }))
        }
        Commands::VerifyBackupFile { install_id, path } => {
            let rep = svc.verify_backup_file(&install_id, &path)?;
            Ok(json!({
                "valid": rep.valid,
                "installId": install_id,
                "path": rep.path,
                "userVersion": rep.user_version,
                "integrityOk": rep.integrity_ok,
                "foreignKeyOk": rep.foreign_key_ok,
                "watermarkSeq": rep.mutation_watermark,
                "watermark": rep.mutation_watermark,
                "rowCount": rep.row_count,
                "totalsByCurrency": rep.totals_by_currency,
            }))
        }
        Commands::LockAcquire { install_id } => {
            let lease = svc.lock_acquire(&install_id)?;
            let lock_path = svc.data_root().lock_file_path(&install_id)?;
            Ok(json!({
                "acquired": true,
                "installId": lease.install_id,
                "lockPath": lock_path,
                "pid": lease.pid,
                "acquiredAt": lease.acquired_at,
            }))
        }
        Commands::LockRelease { install_id } => {
            let _released = svc.lock_release(&install_id)?;
            Ok(json!({
                "released": true,
                "installId": install_id,
            }))
        }
        Commands::RecoverCheck {
            install_id,
            simulate_disk_full,
        } => {
            let rep = svc.recover_check(&install_id, simulate_disk_full)?;
            to_value(rep)
        }
        Commands::OpenWindow {
            window_label,
            install_id,
            origin,
            role,
        } => {
            let parsed_role = role.as_deref().map(WindowRole::parse).transpose()?;
            let session = svc.open_window_session(
                &window_label,
                parsed_role,
                install_id.as_deref(),
                origin.as_deref(),
            )?;
            Ok(json!({
                "ok": true,
                "opened": true,
                "windowLabel": session.window_label,
                "role": session.role,
                "installId": session.install_id,
                "origin": session.registered_origin,
                "windowEpoch": session.window_epoch,
            }))
        }
        Commands::CloseWindow { window_label } => {
            let _closed = svc.close_window_session(&window_label)?;
            Ok(json!({
                "ok": true,
                "closed": true,
                "windowLabel": window_label,
            }))
        }
        Commands::InvokeAsWindow {
            window_label,
            install_id,
            command,
            expected_epoch,
            origin,
            payload,
        } => svc.invoke_as_window(
            &window_label,
            &install_id,
            &command,
            expected_epoch,
            origin.as_deref(),
            payload.as_deref(),
        ),
        Commands::GrantStatus { install_id } => {
            let rep = svc.grant_status(&install_id)?;
            let grants_json: Vec<Value> = rep
                .grants
                .into_iter()
                .map(|g| {
                    json!({
                        "installId": g.install_id,
                        "publisherKeyId": g.publisher_key_id,
                        "digest": g.digest,
                        "capability": g.capability,
                        "scope": g.constrained_scope,
                        "state": g.state,
                        "grantEpoch": g.grant_epoch,
                        "updatedAt": g.updated_at,
                    })
                })
                .collect();
            Ok(json!({
                "installId": rep.install_id,
                "epoch": rep.epoch,
                "grantEpoch": rep.grant_epoch,
                "grants": grants_json,
            }))
        }
        Commands::GrantSet {
            install_id,
            capability,
            state,
            scope,
        } => {
            let parsed_state = GrantScopeState::parse(&state)?;
            let epoch = svc.grant_set(&install_id, &capability, &scope, parsed_state)?;
            Ok(json!({
                "ok": true,
                "installId": install_id,
                "capability": capability,
                "scope": scope,
                "state": parsed_state,
                "epoch": epoch,
                "grantEpoch": epoch,
            }))
        }
        Commands::GrantRevoke {
            install_id,
            capability,
            note_prior_tx,
            scope,
        } => {
            let rep =
                svc.grant_revoke(&install_id, &capability, scope.as_deref(), note_prior_tx)?;
            Ok(json!({
                "ok": true,
                "installId": rep.install_id,
                "capability": rep.capability,
                "state": rep.state,
                "epoch": rep.grant_epoch,
                "grantEpoch": rep.grant_epoch,
                "priorTransmissionsRecallable": false,
                "priorTransmissionsNotRecallable": rep.prior_transmissions_not_recallable,
                "notice": rep.notice,
            }))
        }
        Commands::VaultSet {
            service,
            account,
            secret,
        } => {
            let acct = account.as_deref().unwrap_or(DEFAULT_ACCOUNT);
            svc.vault_set(&service, Some(acct), &secret)?;
            Ok(json!({
                "ok": true,
                "stored": true,
                "service": service,
                "account": acct,
            }))
        }
        Commands::VaultGet { service, account } => {
            let acct = account.as_deref().unwrap_or(DEFAULT_ACCOUNT);
            let secret = svc.vault_get(&service, Some(acct))?;
            match secret {
                Some(s) => Ok(json!({
                    "found": true,
                    "service": service,
                    "account": acct,
                    "secret": s,
                })),
                None => Ok(json!({
                    "found": false,
                    "service": service,
                    "account": acct,
                })),
            }
        }
        Commands::DiagLog {
            run_id,
            event,
            install_id,
            message,
            payload_json,
            canary,
        } => {
            let mut metadata = match payload_json {
                Some(raw) => serde_json::from_str::<Value>(&raw).map_err(|e| {
                    BrokerError::invalid_data(format!("invalid --payload-json: {e}"))
                })?,
                None => json!({}),
            };
            if let Some(msg) = message
                && let Some(obj) = metadata.as_object_mut()
            {
                obj.insert("message".to_owned(), Value::String(msg));
            }
            let canaries = split_csv(canary.as_deref());
            let log_path =
                svc.diag_log(&run_id, &event, install_id.as_deref(), metadata, &canaries)?;
            Ok(json!({
                "ok": true,
                "logged": true,
                "runId": run_id,
                "logPath": log_path,
            }))
        }
        Commands::DiagPrune {
            retention_days,
            now_epoch_s,
        } => {
            let rep = svc.diag_prune(retention_days, now_epoch_s)?;
            to_value(rep)
        }
        Commands::DiagExport {
            out,
            run_id,
            canary,
        } => {
            let canaries = split_csv(canary.as_deref());
            let rep = svc.diag_export(run_id.as_deref(), &out, &canaries)?;
            to_value(rep)
        }
        Commands::Uninstall {
            install_id,
            delete_data,
        } => {
            let rep = svc.uninstall(&install_id, delete_data)?;
            to_value(rep)
        }
        Commands::PolicyLocalOnly { install_id, enable } => {
            let local_only = match enable {
                Some(val) => svc.set_local_only(&install_id, val)?,
                None => svc.get_local_only(&install_id)?,
            };
            Ok(json!({
                "ok": true,
                "installId": install_id,
                "localOnly": local_only,
            }))
        }
        Commands::GrantInherit {
            install_id,
            mode,
            from_digest,
            to_digest,
            capabilities,
            scope,
        } => {
            let requested: Vec<(String, String)> = split_csv(Some(capabilities.as_str()))
                .into_iter()
                .map(|c| (c, scope.clone()))
                .collect();
            let rep = match mode.as_str() {
                "update" => {
                    svc.grant_inherit_update(&install_id, &from_digest, &to_digest, &requested)?
                }
                "rollback" => {
                    svc.grant_inherit_rollback(&install_id, &from_digest, &to_digest, &requested)?
                }
                other => {
                    return Err(BrokerError::invalid_data(format!(
                        "invalid grant-inherit mode '{other}' (expected update|rollback)"
                    )));
                }
            };
            Ok(json!({
                "ok": true,
                "installId": rep.install_id,
                "mode": rep.mode,
                "epoch": rep.grant_epoch,
                "grantEpoch": rep.grant_epoch,
                "grants": rep.grants,
            }))
        }
        Commands::CanaryScan { file, canary } => {
            let canaries = split_csv(if canary.is_empty() {
                None
            } else {
                Some(canary.as_str())
            });
            let rep = svc.canary_scan(&file, &canaries)?;
            Ok(json!({
                "ok": true,
                "clean": rep.clean,
                "scannedBytes": rep.scanned_bytes,
            }))
        }
    }
}

fn to_value<T: Serialize>(v: T) -> Result<Value, BrokerError> {
    serde_json::to_value(v)
        .map_err(|e| BrokerError::invalid_data(format!("JSON serialization error: {e}")))
}

use serde::Serialize;

fn parse_delimiter(raw: Option<&str>) -> Result<Option<u8>, BrokerError> {
    match raw {
        None => Ok(None),
        Some(s) => match s {
            "," => Ok(Some(b',')),
            "\t" | "\\t" | "tab" | "TAB" => Ok(Some(b'\t')),
            ";" => Ok(Some(b';')),
            "|" => Ok(Some(b'|')),
            other if other.len() == 1 && other.is_ascii() => Ok(Some(other.as_bytes()[0])),
            other => Err(BrokerError::invalid_data(format!(
                "unsupported CSV delimiter '{other}'"
            ))),
        },
    }
}

fn parse_cli_status(s: &str) -> Result<Status, BrokerError> {
    match s.to_ascii_lowercase().as_str() {
        "new" => Ok(Status::New),
        "approved" => Ok(Status::Approved),
        "hold" => Ok(Status::Hold),
        other => Err(BrokerError::invalid_data(format!(
            "invalid status '{other}' (expected new|approved|hold)"
        ))),
    }
}

fn split_csv(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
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

fn write_json_file(path: &Path, content: &str) -> Result<(), std::io::Error> {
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
    writeln!(f, "{content}")?;
    f.sync_all()?;
    Ok(())
}
