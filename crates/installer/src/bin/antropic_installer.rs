#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use antropic_contract::read_and_verify_deskpkg_file;
use antropic_installer::compat::validate_compatibility_against_copy;
use antropic_installer::db::InstallerRegistry;
use antropic_installer::error::InstallerError;
use antropic_installer::export::{export_package, export_source};
use antropic_installer::reconcile::reconcile_installs;
use antropic_installer::recovery::{
    create_checkpoint_for_install, delete_app_data, recreate_launcher_with_options,
    reindex_runtime, restore_backup, restore_external_backup, rollback_code_only,
    selective_repair_inspect, uninstall_app, write_atomic_bytes,
};
use antropic_installer::retention::{DEFAULT_MAX_CHECKPOINTS, prune_install_artifacts};
use antropic_installer::tx::{
    InstallRequest, UpdateRequest, inspect_import, install_package, sign_and_install_dir,
    stage_package, update_package,
};
use antropic_installer::watchdog::record_watchdog_crash;
use antropic_storage::DataRoot;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "antropic-installer",
    version,
    about = "Antropic Apps transactional installer, recovery, retention, and 3-way export CLI"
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
    StagePackage(StagePackageArgs),
    InspectImport(InspectImportArgs),
    Install(InstallArgs),
    Update(UpdateArgs),
    CheckCompatibility(CheckCompatibilityArgs),
    Rollback(RollbackArgs),
    Reconcile(ReconcileArgs),
    Status(StatusArgs),
    WatchdogCrash(WatchdogCrashArgs),
    Pin(PinArgs),
    Checkpoint(CheckpointArgs),
    Retain(RetainArgs),
    RestoreBackup(RestoreBackupArgs),
    RestoreExternalBackup(RestoreExternalBackupArgs),
    ExportPackage(ExportPackageArgs),
    ExportSource(ExportSourceArgs),
    RecordValidationReceipt(RecordValidationReceiptArgs),
    SignAndInstall(SignAndInstallArgs),
    ShareDisclosure,
    Uninstall(UninstallArgs),
    DeleteAppData(DeleteAppDataArgs),
    UninstallStudio,
    ReindexRuntime,
    RecreateLauncher(RecreateLauncherArgs),
    SelectiveRepairInspect(SelectiveRepairInspectArgs),
    SessionHoldLease(SessionHoldLeaseArgs),
}

#[derive(Debug, Args)]
struct StagePackageArgs {
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    txn_id: String,
}

#[derive(Debug, Args)]
struct InspectImportArgs {
    #[arg(long)]
    package: PathBuf,
}

#[derive(Debug, Args)]
struct InstallArgs {
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    install_id: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
    #[arg(long)]
    verdict: Option<PathBuf>,
    #[arg(long)]
    expected_base_digest: Option<String>,
    #[arg(long)]
    capabilities: Option<String>,
    #[arg(long)]
    approve: bool,
    #[arg(long)]
    reject: bool,
    #[arg(long)]
    non_interactive: bool,
    #[arg(long)]
    fork: bool,
    #[arg(long)]
    rotation_proof: Option<PathBuf>,
    #[arg(long)]
    confirm_rotation: bool,
    #[arg(long)]
    rebind_retained_data: bool,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    host_version: Option<String>,
    #[arg(long)]
    host_bin: Option<PathBuf>,
    #[arg(long)]
    launcher_bin: Option<PathBuf>,
    #[arg(long)]
    simulate_free_bytes: Option<u64>,
    #[arg(long)]
    pause_at_state: Option<String>,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    expected_base_digest: Option<String>,
    #[arg(long)]
    verdict: Option<PathBuf>,
    #[arg(long)]
    approve: bool,
    #[arg(long)]
    deny_new_caps: bool,
    #[arg(long)]
    rotation_proof: Option<PathBuf>,
    #[arg(long)]
    confirm_rotation: bool,
    #[arg(long)]
    host_bin: Option<PathBuf>,
    #[arg(long)]
    drain_timeout_ms: Option<u64>,
    #[arg(long)]
    storage_ceiling_bytes: Option<u64>,
    #[arg(long)]
    pause_at_state: Option<String>,
    #[arg(long)]
    simulate_open_window: bool,
    #[arg(long)]
    simulate_incompatible_migration: bool,
    #[arg(long)]
    simulate_free_bytes_shortfall: Option<u64>,
    #[arg(long)]
    host_version: Option<String>,
}

#[derive(Debug, Args)]
struct CheckCompatibilityArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    simulate_incompatible_migration: bool,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    to_digest: Option<String>,
    #[arg(long)]
    no_pin: bool,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    simulate_forward_schema_version: Option<u32>,
}

#[derive(Debug, Args)]
struct ReconcileArgs {
    #[arg(long)]
    install_id: Option<String>,
    #[arg(long)]
    simulate_disk_full: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long)]
    install_id: String,
}

#[derive(Debug, Args)]
struct WatchdogCrashArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    digest: String,
    #[arg(long)]
    uptime_ms: u64,
}

#[derive(Debug, Args)]
struct PinArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    digest: Option<String>,
    #[arg(long)]
    version: Option<String>,
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Debug, Args)]
struct CheckpointArgs {
    #[arg(long)]
    install_id: String,
}

#[derive(Debug, Args)]
struct RetainArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long, default_value_t = 2)]
    keep_previous: usize,
    #[arg(long, default_value_t = DEFAULT_MAX_CHECKPOINTS)]
    max_checkpoints: usize,
    #[arg(long)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Args)]
struct RestoreBackupArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    backup: PathBuf,
    #[arg(long)]
    simulate_disk_full: bool,
}

#[derive(Debug, Args)]
struct RestoreExternalBackupArgs {
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    backup: PathBuf,
    #[arg(long)]
    approve: bool,
    #[arg(long)]
    install_id: Option<String>,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ExportPackageArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    preview_json: Option<PathBuf>,
    #[arg(long)]
    extra_source: Option<PathBuf>,
    #[arg(long = "canary")]
    canaries: Vec<String>,
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    include_src: bool,
    #[arg(long)]
    preview_only: bool,
}

#[derive(Debug, Args)]
struct ExportSourceArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long = "canary")]
    canaries: Vec<String>,
}

#[derive(Debug, Args)]
struct RecordValidationReceiptArgs {
    #[arg(long)]
    digest: String,
    #[arg(long)]
    summary: Option<String>,
}

#[derive(Debug, Args)]
struct SignAndInstallArgs {
    #[arg(long)]
    dir: PathBuf,
    #[arg(long)]
    keychain_locked: bool,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    install_id: Option<String>,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    delete_data: bool,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DeleteAppDataArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    confirm_delete_data: bool,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RecreateLauncherArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    applications_dir: Option<PathBuf>,
    #[arg(long)]
    launcher_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SelectiveRepairInspectArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    from_seq: i64,
    #[arg(long)]
    to_seq: i64,
}

#[derive(Debug, Args)]
struct SessionHoldLeaseArgs {
    #[arg(long)]
    install_id: String,
    #[arg(long)]
    digest: String,
    #[arg(long)]
    duration_ms: u64,
}

fn default_data_root() -> Result<PathBuf, InstallerError> {
    if let Some(p) = std::env::var_os("ANTROPIC_DATA_ROOT")
        && !p.is_empty()
    {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| {
        InstallerError::InvalidInput("HOME and ANTROPIC_DATA_ROOT are not set".to_owned())
    })?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("AntropicApps"))
}

fn write_out_json_if_requested(
    out_json: Option<&Path>,
    value: &Value,
) -> Result<(), InstallerError> {
    if let Some(path) = out_json {
        let rendered = serde_json::to_string_pretty(value)
            .map_err(|e| InstallerError::InvalidInput(format!("json serialize failed: {e}")))?;
        write_atomic_bytes(path, format!("{rendered}\n").as_bytes())?;
    }
    Ok(())
}

fn dispatch(cli: &Cli) -> Result<Value, InstallerError> {
    let data_root_path = match &cli.data_root {
        Some(p) => p.clone(),
        None => default_data_root()?,
    };
    let data_root = DataRoot::from_path(&data_root_path)?;

    match &cli.command {
        Commands::InspectImport(args) => {
            let report = inspect_import(&args.package)?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::StagePackage(args) => {
            let report = stage_package(&data_root, &args.package, &args.txn_id)?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Install(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let req = InstallRequest {
                package_path: args.package.clone(),
                install_id: args.install_id.clone(),
                display_name: args.name.clone(),
                applications_dir: args.applications_dir.clone(),
                verdict_path: args.verdict.clone(),
                expected_base_digest: args.expected_base_digest.clone(),
                capabilities_csv: args.capabilities.clone(),
                approve: args.approve,
                reject: args.reject,
                non_interactive: args.non_interactive,
                fork: args.fork,
                rotation_proof_path: args.rotation_proof.clone(),
                confirm_rotation: args.confirm_rotation,
                rebind_retained_data: args.rebind_retained_data,
                offline: args.offline,
                host_version: args.host_version.clone(),
                host_bin: args.host_bin.clone(),
                launcher_bin: args.launcher_bin.clone(),
                simulate_free_bytes: args.simulate_free_bytes,
                pause_at_state: args.pause_at_state.clone(),
            };
            let outcome = install_package(&data_root, &reg, &req)?;
            serde_json::to_value(outcome).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Update(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let req = UpdateRequest {
                install_id: args.install_id.clone(),
                package_path: args.package.clone(),
                expected_base_digest: args.expected_base_digest.clone(),
                verdict_path: args.verdict.clone(),
                approve: args.approve,
                deny_new_caps: args.deny_new_caps,
                rotation_proof_path: args.rotation_proof.clone(),
                confirm_rotation: args.confirm_rotation,
                host_bin: args.host_bin.clone(),
                drain_timeout_ms: args.drain_timeout_ms,
                storage_ceiling_bytes: args.storage_ceiling_bytes,
                pause_at_state: args.pause_at_state.clone(),
                simulate_open_window: args.simulate_open_window,
                simulate_incompatible_migration: args.simulate_incompatible_migration,
                simulate_free_bytes_shortfall: args.simulate_free_bytes_shortfall,
                host_version: args.host_version.clone(),
            };
            let outcome = update_package(&data_root, &reg, &req)?;
            serde_json::to_value(outcome).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::CheckCompatibility(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let existing = reg.get_install(&args.install_id)?;
            let verified = read_and_verify_deskpkg_file(&args.package)?;
            let tmp_txn = format!("compat-{}", Uuid::new_v4());
            let staged = stage_package(&data_root, &args.package, &tmp_txn)?;
            let res = validate_compatibility_against_copy(
                &data_root,
                &args.install_id,
                existing.as_ref(),
                &verified,
                &staged.staged_dir,
                args.simulate_incompatible_migration,
            );
            let _ = fs::remove_dir_all(&staged.staged_dir);
            let report = res?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Rollback(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = rollback_code_only(
                &data_root,
                &reg,
                &args.install_id,
                args.to_digest.as_deref(),
                !args.no_pin,
                args.reason.as_deref(),
                args.simulate_forward_schema_version,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Reconcile(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = reconcile_installs(
                &data_root,
                &reg,
                args.install_id.as_deref(),
                args.simulate_disk_full,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Status(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let install = reg.get_install(&args.install_id)?.ok_or_else(|| {
                InstallerError::NotFound(format!("install '{}' not found", args.install_id))
            })?;
            let pins = reg.list_pinned_digests(&args.install_id)?;
            let blocked = reg.list_blocked_digests(&args.install_id)?;
            let all_grants = reg.list_grants(&args.install_id)?;
            let grants: Vec<_> = match install.active_digest.as_deref() {
                Some(active_dig) => all_grants
                    .into_iter()
                    .filter(|g| g.digest == active_dig)
                    .collect(),
                None => all_grants,
            };
            let mode = if install.install_state == "ACTIVE" {
                "NORMAL"
            } else {
                install.install_state.as_str()
            };
            Ok(json!({
                "ok": true,
                "installId": install.install_id,
                "appId": install.app_id,
                "name": install.display_name,
                "activeVersion": install.active_version,
                "activeDigest": install.active_digest,
                "previousDigest": install.previous_digest,
                "publisherKeyId": install.publisher_key_id,
                "installState": install.install_state,
                "mode": mode,
                "pinnedDigests": pins,
                "blockedDigests": blocked,
                "grants": grants,
            }))
        }
        Commands::WatchdogCrash(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = record_watchdog_crash(
                &data_root,
                &reg,
                &args.install_id,
                &args.digest,
                args.uptime_ms,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::Pin(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let _install = reg.get_install(&args.install_id)?.ok_or_else(|| {
                InstallerError::NotFound(format!("install '{}' not found", args.install_id))
            })?;
            let (digest, version) = match (&args.digest, &args.version) {
                (Some(d), ver_opt) => {
                    let vdir = data_root.app_version_dir(&args.install_id, d)?;
                    let v = if let Some(v) = ver_opt {
                        v.clone()
                    } else if vdir.join("manifest.json").is_file() {
                        let raw = fs::read_to_string(vdir.join("manifest.json"))?;
                        let val: Value = serde_json::from_str(&raw)
                            .map_err(|e| InstallerError::InvalidPackage(e.to_string()))?;
                        val.get("version")
                            .and_then(|s| s.as_str())
                            .unwrap_or("0.0.0")
                            .to_owned()
                    } else {
                        "0.0.0".to_owned()
                    };
                    (d.clone(), v)
                }
                (None, Some(v)) => {
                    let d = reg
                        .find_digest_for_version(&data_root, &args.install_id, v)?
                        .ok_or_else(|| {
                            InstallerError::NotFound(format!(
                                "no installed version '{v}' found for install '{}'",
                                args.install_id
                            ))
                        })?;
                    (d, v.clone())
                }
                (None, None) => {
                    return Err(InstallerError::InvalidInput(
                        "pin requires --digest or --version".to_owned(),
                    ));
                }
            };
            let rec = reg.pin_digest(
                &args.install_id,
                &digest,
                &version,
                args.reason.as_deref().unwrap_or("user-pin"),
            )?;
            Ok(json!({
                "ok": true,
                "installId": rec.install_id,
                "pinnedDigest": rec.digest,
                "version": rec.version,
                "reason": rec.reason,
                "pinnedAt": rec.pinned_at,
            }))
        }
        Commands::Checkpoint(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let receipt = create_checkpoint_for_install(&data_root, &reg, &args.install_id)?;
            Ok(json!({
                "ok": true,
                "installId": args.install_id,
                "backupId": receipt.checkpoint_id,
                "backupPath": receipt.path,
                "rowCount": receipt.row_count,
                "watermarkSeq": receipt.mutation_watermark,
                "sha256": receipt.sha256,
            }))
        }
        Commands::Retain(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = prune_install_artifacts(
                &data_root,
                &reg,
                &args.install_id,
                args.keep_previous,
                args.max_checkpoints,
                args.max_bytes,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::RestoreBackup(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = restore_backup(
                &data_root,
                &reg,
                &args.install_id,
                &args.backup,
                args.simulate_disk_full,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::RestoreExternalBackup(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let outcome = restore_external_backup(
                &data_root,
                &reg,
                &args.package,
                &args.backup,
                args.approve,
                args.install_id.as_deref(),
                args.applications_dir.as_deref(),
            )?;
            serde_json::to_value(outcome).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::ExportPackage(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = export_package(
                &data_root,
                &reg,
                &args.install_id,
                &args.out,
                args.preview_json.as_deref(),
                args.extra_source.as_deref(),
                &args.canaries,
                args.key.as_deref(),
                args.include_src,
                args.preview_only,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::ExportSource(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = export_source(
                &data_root,
                &reg,
                &args.install_id,
                &args.out_dir,
                &args.canaries,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::RecordValidationReceipt(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let _ = args.summary.as_deref();
            let receipt_id = reg.record_validation_receipt(&args.digest)?;
            Ok(json!({
                "ok": true,
                "receiptId": receipt_id,
                "digest": args.digest,
            }))
        }
        Commands::SignAndInstall(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let outcome = sign_and_install_dir(
                &data_root,
                &reg,
                &args.dir,
                args.keychain_locked,
                args.name.as_deref(),
                args.install_id.as_deref(),
                args.applications_dir.as_deref(),
            )?;
            serde_json::to_value(outcome).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::ShareDisclosure => Ok(json!({
            "ok": true,
            "requiresCompatibleRuntime": true,
            "recipientChoosesOwnModel": true,
            "exportsBusinessRows": false,
            "exportsSecretsOrKeys": false,
            "summary": "Shared .deskpkg and source exports include app structure only and require a compatible Antropic Apps runtime; recipients bring and configure their own AI model and credentials.",
        })),
        Commands::Uninstall(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = uninstall_app(
                &data_root,
                &reg,
                &args.install_id,
                args.delete_data,
                args.applications_dir.as_deref(),
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::DeleteAppData(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = delete_app_data(
                &data_root,
                &reg,
                &args.install_id,
                args.confirm_delete_data,
                args.applications_dir.as_deref(),
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::UninstallStudio => {
            let reg = InstallerRegistry::open(&data_root)?;
            let installs = reg.list_all_installs()?;
            let mut preserved_ids = Vec::new();
            for inst in installs {
                if data_root.app_db_path(&inst.install_id)?.exists() {
                    preserved_ids.push(inst.install_id);
                }
            }
            Ok(json!({
                "ok": true,
                "runtimeDependencyExplained": true,
                "userStoresPreserved": true,
                "preservedInstallCount": preserved_ids.len(),
                "preservedInstallIds": preserved_ids,
                "message": "Installed .app launchers depend on the Antropic Apps runtime; uninstalling Studio leaves all user-owned app.sqlite stores intact.",
            }))
        }
        Commands::ReindexRuntime => {
            let reg = InstallerRegistry::open(&data_root)?;
            let indexed = reindex_runtime(&data_root, &reg)?;
            Ok(json!({
                "ok": true,
                "indexedCount": indexed.len(),
                "installIds": indexed,
            }))
        }
        Commands::RecreateLauncher(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = recreate_launcher_with_options(
                &reg,
                &args.install_id,
                args.applications_dir.as_deref(),
                args.launcher_bin.as_deref(),
                Some(data_root.root()),
                None,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::SelectiveRepairInspect(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let report = selective_repair_inspect(
                &data_root,
                &reg,
                &args.install_id,
                args.from_seq,
                args.to_seq,
            )?;
            serde_json::to_value(report).map_err(|e| InstallerError::InvalidInput(e.to_string()))
        }
        Commands::SessionHoldLease(args) => {
            let reg = InstallerRegistry::open(&data_root)?;
            let lease_id = reg.acquire_session_lease(
                &args.install_id,
                &args.digest,
                std::process::id(),
                args.duration_ms.saturating_add(5_000),
            )?;
            thread::sleep(Duration::from_millis(args.duration_ms));
            let _ = reg.release_session_lease(&lease_id);
            Ok(json!({
                "ok": true,
                "leaseId": lease_id,
                "installId": args.install_id,
                "digest": args.digest,
                "durationMs": args.duration_ms,
            }))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let request_id = format!("req-{}", Uuid::new_v4());

    match dispatch(&cli) {
        Ok(val) => {
            if let Err(err) = write_out_json_if_requested(cli.out_json.as_deref(), &val) {
                let err_json = err.to_error_json(&request_id);
                eprintln!("{err_json}");
                return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(1));
            }
            if let Ok(line) = serde_json::to_string_pretty(&val) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let err_json = err.to_error_json(&request_id);
            let _ = write_out_json_if_requested(cli.out_json.as_deref(), &err_json);
            if let Ok(line) = serde_json::to_string(&err_json) {
                eprintln!("{line}");
            } else {
                eprintln!("{{\"code\":\"{}\",\"message\":\"{}\"}}", err.code(), err);
            }
            ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(1))
        }
    }
}
