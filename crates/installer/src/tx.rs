use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use antropic_contract::{
    Capability, PackageManifest, VerifiedPackage, build_deskpkg, parse_and_validate_app_spec,
    read_and_verify_deskpkg_file, sha256_hex,
};
use antropic_storage::{
    AppDatabase, DataRoot, LockMode, TxState, create_verified_backup, parse_capability_str,
    try_acquire_lock,
};
use ed25519_dalek::SigningKey;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::compat::validate_compatibility_against_copy;
use crate::db::{
    InstallerRegistry, build_grant_entries_for_install, compute_grant_entries_for_update,
};
use crate::error::InstallerError;
use crate::preflight::{
    DEFAULT_HOST_VERSION, DEFAULT_WORKSPACE_BYTES, check_free_space, check_host_compatibility,
    check_same_volume,
};
use crate::reconcile::format_tx_journal_entry;
use crate::recovery::{
    AppBundleOptions, LauncherBundleOutcome, create_app_bundle_with_options,
    default_applications_dir, write_atomic_bytes,
};
use crate::retention::check_storage_ceiling;
use crate::trust::{TrustDecision, TrustOptions, resolve_install_trust, resolve_update_trust};
use crate::watchdog::HEALTH_WINDOW_MS;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectImportReport {
    pub ok: bool,
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub publisher_key_id: String,
    pub release_digest: String,
    pub capabilities: Vec<Capability>,
    pub manifest: PackageManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagePackageReport {
    pub ok: bool,
    pub txn_id: String,
    pub staged_dir: PathBuf,
    pub release_digest: String,
    pub app_id: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbationReport {
    pub writes_paused: bool,
    pub external_actions_disabled: bool,
    pub lifecycle_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOutcome {
    pub ok: bool,
    pub install_id: String,
    pub app_id: String,
    pub name: String,
    pub active_version: String,
    pub active_digest: String,
    pub previous_digest: Option<String>,
    pub is_same_publisher_update: bool,
    pub launcher_bundle_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_classification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_mode: Option<String>,
    pub grant_epoch: u64,
    pub states_visited: Vec<String>,
    pub probation: ProbationReport,
    pub committed_cas: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_pending_capabilities: Option<Vec<String>>,
    pub mutation_watermark: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub package_path: PathBuf,
    pub install_id: Option<String>,
    pub display_name: Option<String>,
    pub applications_dir: Option<PathBuf>,
    pub verdict_path: Option<PathBuf>,
    pub expected_base_digest: Option<String>,
    pub capabilities_csv: Option<String>,
    pub approve: bool,
    pub reject: bool,
    pub non_interactive: bool,
    pub fork: bool,
    pub rotation_proof_path: Option<PathBuf>,
    pub confirm_rotation: bool,
    pub rebind_retained_data: bool,
    pub offline: bool,
    pub host_version: Option<String>,
    pub host_bin: Option<PathBuf>,
    pub launcher_bin: Option<PathBuf>,
    pub simulate_free_bytes: Option<u64>,
    pub pause_at_state: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateRequest {
    pub install_id: String,
    pub package_path: PathBuf,
    pub expected_base_digest: Option<String>,
    pub verdict_path: Option<PathBuf>,
    pub approve: bool,
    pub deny_new_caps: bool,
    pub rotation_proof_path: Option<PathBuf>,
    pub confirm_rotation: bool,
    pub host_bin: Option<PathBuf>,
    pub drain_timeout_ms: Option<u64>,
    pub storage_ceiling_bytes: Option<u64>,
    pub pause_at_state: Option<String>,
    pub simulate_open_window: bool,
    pub simulate_incompatible_migration: bool,
    pub simulate_free_bytes_shortfall: Option<u64>,
    pub host_version: Option<String>,
}

pub fn inspect_import(package_path: &Path) -> Result<InspectImportReport, InstallerError> {
    let verified = read_and_verify_deskpkg_file(package_path)?;
    Ok(InspectImportReport {
        ok: true,
        app_id: verified.manifest.app_id.clone(),
        name: verified.manifest.name.clone(),
        version: verified.manifest.version.clone(),
        publisher_key_id: verified.manifest.publisher_key_id.clone(),
        release_digest: verified.release_digest,
        capabilities: verified.manifest.capabilities.clone(),
        manifest: verified.manifest,
    })
}

pub fn stage_package(
    data_root: &DataRoot,
    package_path: &Path,
    txn_id: &str,
) -> Result<StagePackageReport, InstallerError> {
    let staged_dir = data_root.staging_txn_dir(txn_id)?;
    let tmp_dir = data_root
        .staging_dir()
        .join(format!(".tmp-{txn_id}-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    let res = (|| -> Result<StagePackageReport, InstallerError> {
        let verified = read_and_verify_deskpkg_file(package_path)?;
        fs::create_dir_all(&tmp_dir)?;
        write_verified_package_tree(&tmp_dir, &verified)?;
        if staged_dir.exists() {
            fs::remove_dir_all(&staged_dir)?;
        }
        fs::rename(&tmp_dir, &staged_dir)?;
        Ok(StagePackageReport {
            ok: true,
            txn_id: txn_id.to_owned(),
            staged_dir,
            release_digest: verified.release_digest,
            app_id: verified.manifest.app_id,
            version: verified.manifest.version,
        })
    })();

    if res.is_err() && tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    res
}

pub fn install_package(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    req: &InstallRequest,
) -> Result<InstallOutcome, InstallerError> {
    let _ = req.offline;
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if req.simulate_free_bytes.is_some() || req.pause_at_state.is_some() {
        return Err(InstallerError::InvalidInput(
            "simulation and pause_at_state flags are disabled in release builds".to_owned(),
        ));
    }
    if req.reject {
        return Err(InstallerError::UserRejected(
            "user rejected package import".to_owned(),
        ));
    }

    let verified = read_and_verify_deskpkg_file(&req.package_path)?;
    check_verdict_if_present(req.verdict_path.as_deref(), &verified)?;

    let host_ver = req.host_version.as_deref().unwrap_or(DEFAULT_HOST_VERSION);
    check_host_compatibility(&verified.manifest, host_ver)?;

    let trust = resolve_install_trust(
        reg,
        &verified,
        &TrustOptions {
            requested_install_id: req.install_id.as_deref(),
            approve: req.approve,
            reject: req.reject,
            non_interactive: req.non_interactive,
            fork: req.fork,
            rebind_retained_data: req.rebind_retained_data,
            rotation_proof_path: req.rotation_proof_path.as_deref(),
            confirm_rotation: req.confirm_rotation,
        },
    )?;

    let is_rebind_decision = matches!(trust, TrustDecision::RebindRetained { .. });
    match trust {
        TrustDecision::SamePublisherUpdate { install_id, .. } => {
            let prev_launcher_path = reg
                .get_install(&install_id)?
                .and_then(|i| i.launcher_path)
                .map(PathBuf::from);
            let upd = update_package(
                data_root,
                reg,
                &UpdateRequest {
                    install_id: install_id.clone(),
                    package_path: req.package_path.clone(),
                    expected_base_digest: req.expected_base_digest.clone(),
                    verdict_path: req.verdict_path.clone(),
                    approve: req.approve || !req.non_interactive,
                    deny_new_caps: false,
                    rotation_proof_path: req.rotation_proof_path.clone(),
                    confirm_rotation: req.confirm_rotation,
                    host_bin: req.host_bin.clone(),
                    drain_timeout_ms: None,
                    storage_ceiling_bytes: None,
                    pause_at_state: req.pause_at_state.clone(),
                    simulate_open_window: false,
                    simulate_incompatible_migration: false,
                    simulate_free_bytes_shortfall: None,
                    host_version: req.host_version.clone(),
                },
            )?;
            let inst = reg.get_install(&install_id)?;
            let name = inst
                .as_ref()
                .map(|i| i.display_name.clone())
                .unwrap_or_else(|| verified.manifest.name.clone());
            let (launcher_bundle_path, build_classification, fallback_mode) =
                project_launcher_after_commit(
                    data_root,
                    reg,
                    &install_id,
                    &name,
                    prev_launcher_path.as_deref(),
                    req.applications_dir.as_deref(),
                    req.launcher_bin.as_deref(),
                    req.host_bin.as_deref(),
                );
            Ok(InstallOutcome {
                is_same_publisher_update: true,
                launcher_bundle_path,
                build_classification,
                fallback_mode,
                ..upd
            })
        }
        TrustDecision::KeyRotatedUpdate { install_id, .. } => {
            let prev_launcher_path = reg
                .get_install(&install_id)?
                .and_then(|i| i.launcher_path)
                .map(PathBuf::from);
            let upd = update_package(
                data_root,
                reg,
                &UpdateRequest {
                    install_id: install_id.clone(),
                    package_path: req.package_path.clone(),
                    expected_base_digest: req.expected_base_digest.clone(),
                    verdict_path: req.verdict_path.clone(),
                    approve: req.approve || !req.non_interactive,
                    deny_new_caps: false,
                    rotation_proof_path: req.rotation_proof_path.clone(),
                    confirm_rotation: req.confirm_rotation,
                    host_bin: req.host_bin.clone(),
                    drain_timeout_ms: None,
                    storage_ceiling_bytes: None,
                    pause_at_state: req.pause_at_state.clone(),
                    simulate_open_window: false,
                    simulate_incompatible_migration: false,
                    simulate_free_bytes_shortfall: None,
                    host_version: req.host_version.clone(),
                },
            )?;
            let inst = reg.get_install(&install_id)?;
            let name = inst
                .as_ref()
                .map(|i| i.display_name.clone())
                .unwrap_or_else(|| verified.manifest.name.clone());
            let (launcher_bundle_path, build_classification, fallback_mode) =
                project_launcher_after_commit(
                    data_root,
                    reg,
                    &install_id,
                    &name,
                    prev_launcher_path.as_deref(),
                    req.applications_dir.as_deref(),
                    req.launcher_bin.as_deref(),
                    req.host_bin.as_deref(),
                );
            Ok(InstallOutcome {
                is_same_publisher_update: true,
                launcher_bundle_path,
                build_classification,
                fallback_mode,
                ..upd
            })
        }
        TrustDecision::FirstImport { install_id }
        | TrustDecision::RebindRetained { install_id }
        | TrustDecision::ForkedNewInstall { install_id } => {
            let is_fork = req.fork;
            let is_rebind = req.rebind_retained_data || is_rebind_decision;
            let parsed_caps_override = parse_caps_override(req.capabilities_csv.as_deref())?;
            execute_fresh_install(
                data_root,
                reg,
                &verified,
                &install_id,
                req,
                parsed_caps_override.as_deref(),
                is_fork,
                is_rebind,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_fresh_install(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    verified: &VerifiedPackage,
    install_id: &str,
    req: &InstallRequest,
    caps_override: Option<&[Capability]>,
    is_fork: bool,
    is_rebind: bool,
) -> Result<InstallOutcome, InstallerError> {
    let display_name = req
        .display_name
        .clone()
        .unwrap_or_else(|| verified.manifest.name.clone());
    let spec_json = extract_validated_spec_json(verified)?;
    let expanded_bytes = verified.files.values().map(|v| v.len() as u64).sum::<u64>();
    let txn_id = format!("txn-{}", Uuid::new_v4());
    let staging_dir = data_root.staging_txn_dir(&txn_id)?;

    let mut states_visited = Vec::new();
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;

    let res = (|| -> Result<InstallOutcome, InstallerError> {
        data_root.ensure_app_layout(install_id)?;
        check_same_volume(&data_root.staging_dir(), &data_root.apps_dir())?;

        // 1. RECEIVED_VERIFIED
        fs::create_dir_all(&staging_dir)?;
        write_verified_package_tree(&staging_dir, verified)?;
        reg.create_installing_placeholder(
            install_id,
            &verified.manifest,
            &display_name,
            spec_json.as_deref(),
        )?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            install_id,
            TxState::ReceivedVerified,
            None,
            &verified.release_digest,
            None,
            None,
            Some(0),
            None,
            None,
        ))?;
        states_visited.push("RECEIVED_VERIFIED".to_owned());
        if should_pause_immediate(req.pause_at_state.as_deref(), "RECEIVED_VERIFIED") {
            return Err(InstallerError::PausedAtState(
                "paused at RECEIVED_VERIFIED during install".to_owned(),
            ));
        }

        // 2. WAITING_FOR_CLOSE
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            install_id,
            TxState::WaitingForClose,
            None,
            &verified.release_digest,
            None,
            None,
            Some(0),
            None,
            None,
        ))?;
        states_visited.push("WAITING_FOR_CLOSE".to_owned());
        if should_pause_immediate(req.pause_at_state.as_deref(), "WAITING_FOR_CLOSE") {
            return Err(InstallerError::PausedAtState(
                "paused at WAITING_FOR_CLOSE during install".to_owned(),
            ));
        }

        // 3. CHECKPOINTED (Preflight space + backup/init check)
        let _space = check_free_space(
            data_root,
            if is_rebind { Some(install_id) } else { None },
            expanded_bytes,
            DEFAULT_WORKSPACE_BYTES,
            req.simulate_free_bytes,
            None,
        )?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            install_id,
            TxState::Checkpointed,
            None,
            &verified.release_digest,
            None,
            None,
            Some(0),
            None,
            None,
        ))?;
        states_visited.push("CHECKPOINTED".to_owned());
        if should_pause_immediate(req.pause_at_state.as_deref(), "CHECKPOINTED") {
            return Err(InstallerError::PausedAtState(
                "paused at CHECKPOINTED during install".to_owned(),
            ));
        }

        // 4. COMPATIBILITY_CHECKED
        let compat = validate_compatibility_against_copy(
            data_root,
            install_id,
            None,
            verified,
            &staging_dir,
            false,
        )?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            install_id,
            TxState::CompatibilityChecked,
            None,
            &verified.release_digest,
            None,
            None,
            Some(0),
            Some(&compat.migration_id),
            None,
        ))?;
        states_visited.push("COMPATIBILITY_CHECKED".to_owned());
        if should_pause_immediate(req.pause_at_state.as_deref(), "COMPATIBILITY_CHECKED") {
            return Err(InstallerError::PausedAtState(
                "paused at COMPATIBILITY_CHECKED during install".to_owned(),
            ));
        }

        // 5. PROBATION
        let version_dir = data_root.app_version_dir(install_id, &verified.release_digest)?;
        materialize_immutable_version(&staging_dir, &version_dir)?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            install_id,
            TxState::Probation,
            None,
            &verified.release_digest,
            None,
            None,
            Some(0),
            Some(&compat.migration_id),
            None,
        ))?;
        states_visited.push("PROBATION".to_owned());
        let probation = run_probation_checks(
            data_root,
            &version_dir,
            &req.package_path,
            req.host_bin.as_deref(),
        )?;
        if should_pause_immediate(req.pause_at_state.as_deref(), "PROBATION") {
            return Err(InstallerError::PausedAtState(
                "paused at PROBATION during install".to_owned(),
            ));
        }

        // 6. Initialize app.sqlite (unless rebinding existing data) & COMMITTED CAS
        let app_db = AppDatabase::open(data_root, install_id)?;
        let snap = app_db.compute_totals_snapshot()?;
        write_app_schema_meta(&app_db, &compat.migration_id, verified)?;

        // Forked installs inherit 0 granted capabilities (all start pending unless explicitly overridden)
        let all_pending = is_fork && caps_override.is_none();
        let grant_entries =
            build_grant_entries_for_install(&verified.manifest, caps_override, all_pending);
        let pub_hex = hex::encode(verified.publisher_pubkey);
        let grant_epoch = reg.commit_activation_tx(&crate::db::CommitActivationParams {
            txn_id: &txn_id,
            install_id,
            expected_old_digest: None,
            new_digest: &verified.release_digest,
            display_name: &display_name,
            manifest: &verified.manifest,
            publisher_pubkey_hex: &pub_hex,
            spec_json: spec_json.as_deref(),
            mutation_watermark: snap.mutation_watermark,
            migration_id: Some(&compat.migration_id),
            grant_entries: &grant_entries,
            rotation: None,
        })?;
        states_visited.push("COMMITTED".to_owned());

        let _ = fs::remove_dir_all(&staging_dir);
        if should_pause_immediate(req.pause_at_state.as_deref(), "COMMITTED") {
            return Err(InstallerError::PausedAtState(
                "paused at COMMITTED during install".to_owned(),
            ));
        }

        let existing_launcher_path = reg
            .get_install(install_id)?
            .and_then(|i| i.launcher_path)
            .map(PathBuf::from);
        let (launcher_bundle_path, build_classification, fallback_mode) =
            project_launcher_after_commit(
                data_root,
                reg,
                install_id,
                &display_name,
                existing_launcher_path.as_deref(),
                req.applications_dir.as_deref(),
                req.launcher_bin.as_deref(),
                req.host_bin.as_deref(),
            );

        Ok(InstallOutcome {
            ok: true,
            install_id: install_id.to_owned(),
            app_id: verified.manifest.app_id.clone(),
            name: display_name,
            active_version: verified.manifest.version.clone(),
            active_digest: verified.release_digest.clone(),
            previous_digest: None,
            is_same_publisher_update: false,
            launcher_bundle_path,
            build_classification,
            fallback_mode,
            grant_epoch,
            states_visited: states_visited.clone(),
            probation,
            committed_cas: true,
            new_pending_capabilities: None,
            mutation_watermark: Some(snap.mutation_watermark),
        })
    })();

    if let Err(ref err) = res
        && !matches!(err, InstallerError::PausedAtState(_))
        && !states_visited.iter().any(|s| s == "COMMITTED")
    {
        if !states_visited.is_empty() {
            let _ = reg.upsert_tx_journal(&format_tx_journal_entry(
                &txn_id,
                install_id,
                TxState::Aborted,
                None,
                &verified.release_digest,
                None,
                None,
                None,
                None,
                Some(&err.to_string()),
            ));
        }
        let _ = fs::remove_dir_all(&staging_dir);
        let _ = reg.delete_incomplete_install(install_id);
        if !is_rebind
            && let Ok(app_root) = data_root.app_root_dir(install_id)
            && app_root.exists()
        {
            let _ = fs::remove_dir_all(&app_root);
        }
    }

    let _ = lock.release();
    res
}

#[allow(clippy::too_many_arguments)]
fn project_launcher_after_commit(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    display_name: &str,
    existing_launcher_path: Option<&Path>,
    req_apps_dir: Option<&Path>,
    req_launcher_bin: Option<&Path>,
    req_host_bin: Option<&Path>,
) -> (Option<PathBuf>, Option<String>, Option<String>) {
    let apps_dir = match req_apps_dir {
        Some(p) => p.to_path_buf(),
        None => match default_applications_dir() {
            Ok(p) => p,
            Err(_) => {
                let _ = reg.registry().set_launcher_path(install_id, None);
                return (
                    None,
                    Some("internal preview".to_owned()),
                    Some("open-in-runtime".to_owned()),
                );
            }
        },
    };
    let outcome = create_app_bundle_with_options(
        &apps_dir,
        install_id,
        display_name,
        &AppBundleOptions {
            explicit_launcher_bin: req_launcher_bin,
            data_root: Some(data_root.root()),
            host_bin: req_host_bin,
            icon_icns_bytes: None,
            existing_launcher_path,
            ..AppBundleOptions::default()
        },
    );
    match outcome {
        Ok(LauncherBundleOutcome::Created(p)) => {
            let _ = reg
                .registry()
                .set_launcher_path(install_id, Some(&p.to_string_lossy()));
            (Some(p), None, None)
        }
        Ok(LauncherBundleOutcome::FallbackOpenInRuntime) | Err(_) => {
            let _ = reg.registry().set_launcher_path(install_id, None);
            (
                None,
                Some("internal preview".to_owned()),
                Some("open-in-runtime".to_owned()),
            )
        }
    }
}

pub fn update_package(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    req: &UpdateRequest,
) -> Result<InstallOutcome, InstallerError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if req.pause_at_state.is_some()
        || req.simulate_open_window
        || req.simulate_incompatible_migration
        || req.simulate_free_bytes_shortfall.is_some()
    {
        return Err(InstallerError::InvalidInput(
            "simulation and pause_at_state flags are disabled in release builds".to_owned(),
        ));
    }
    let verified = read_and_verify_deskpkg_file(&req.package_path)?;
    check_verdict_if_present(req.verdict_path.as_deref(), &verified)?;
    let host_ver = req.host_version.as_deref().unwrap_or(DEFAULT_HOST_VERSION);
    check_host_compatibility(&verified.manifest, host_ver)?;

    let expected_base = req
        .expected_base_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix("sha256:").unwrap_or(s));

    // Check blocked_digests BEFORE starting transaction
    if let Some(blocked) = reg.is_digest_blocked(&req.install_id, &verified.release_digest)? {
        return Err(InstallerError::DigestBlocked(format!(
            "DIGEST_BLOCKED: digest '{}' is blocked ({})",
            blocked.digest, blocked.reason
        )));
    }

    let install = reg.get_install(&req.install_id)?.ok_or_else(|| {
        InstallerError::NotFound(format!("install '{}' not found", req.install_id))
    })?;

    let trust = resolve_update_trust(
        reg,
        &install,
        &verified,
        req.rotation_proof_path.as_deref(),
        req.confirm_rotation,
    )?;

    let (old_digest, rotation_rec) = match trust {
        TrustDecision::SamePublisherUpdate { old_digest, .. } => (old_digest, None),
        TrustDecision::KeyRotatedUpdate {
            old_digest,
            rotation,
            ..
        } => (old_digest, Some(*rotation)),
        _ => {
            return Err(InstallerError::PublisherKeyMismatch(
                "PUBLISHER_KEY_MISMATCH: invalid update trust decision".to_owned(),
            ));
        }
    };

    if let Some(exp) = expected_base
        && old_digest != exp
    {
        return Err(InstallerError::CasConflict(format!(
            "CAS_CONFLICT: active_digest '{old_digest}' != expected_base_digest '{exp}'"
        )));
    }

    // Idempotent coalesce when target release digest is already active and no test/override flags are set
    if old_digest == verified.release_digest
        && rotation_rec.is_none()
        && req.pause_at_state.is_none()
        && !req.simulate_open_window
        && !req.simulate_incompatible_migration
        && req.simulate_free_bytes_shortfall.is_none()
        && req.host_version.is_none()
        && !req.deny_new_caps
    {
        let epoch = reg.registry().get_grant_epoch(&req.install_id)?;
        let mutation_watermark = if data_root
            .app_db_path(&req.install_id)
            .is_ok_and(|p| p.exists())
        {
            Some(
                AppDatabase::open(data_root, &req.install_id)?
                    .compute_totals_snapshot()?
                    .mutation_watermark,
            )
        } else {
            Some(0)
        };
        return Ok(InstallOutcome {
            ok: true,
            install_id: req.install_id.clone(),
            app_id: verified.manifest.app_id.clone(),
            name: install.display_name,
            active_version: install.active_version.unwrap_or(verified.manifest.version),
            active_digest: old_digest,
            previous_digest: install.previous_digest,
            is_same_publisher_update: true,
            launcher_bundle_path: None,
            build_classification: None,
            fallback_mode: None,
            grant_epoch: epoch,
            states_visited: vec!["RECEIVED_VERIFIED".to_owned(), "COMMITTED".to_owned()],
            probation: ProbationReport {
                writes_paused: true,
                external_actions_disabled: true,
                lifecycle_ready: true,
            },
            committed_cas: false,
            new_pending_capabilities: None,
            mutation_watermark,
        });
    }

    // Coalesce check: if an active non-terminal txn targets the same digest, reuse txn_id
    let existing_tx = reg.latest_tx_journal(&req.install_id)?;
    let txn_id = match existing_tx {
        Some(ref tx)
            if !matches!(
                tx.state,
                TxState::Committed | TxState::PinnedBlocked | TxState::Aborted
            ) && tx.new_digest == verified.release_digest =>
        {
            tx.txn_id.clone()
        }
        _ => format!("txn-{}", Uuid::new_v4()),
    };

    let expanded_bytes = verified.files.values().map(|v| v.len() as u64).sum::<u64>();
    let staging_dir = data_root.staging_txn_dir(&txn_id)?;
    let spec_json = extract_validated_spec_json(&verified)?;

    // Check grant inheritance & --deny-new-caps BEFORE mutating anything
    let existing_grants = reg.list_grants(&req.install_id)?;
    let (grant_entries, new_pending_caps) = compute_grant_entries_for_update(
        &existing_grants,
        &install.publisher_key_id,
        &old_digest,
        &verified.manifest,
    );
    if req.deny_new_caps && !new_pending_caps.is_empty() {
        return Err(InstallerError::ApprovalRequired(format!(
            "APPROVAL_REQUIRED: new capabilities denied ({})",
            new_pending_caps.join(", ")
        )));
    }

    let mut states_visited = Vec::new();
    let mut lock_guard: Option<antropic_storage::InstallLockGuard> = None;

    let res = (|| -> Result<InstallOutcome, InstallerError> {
        data_root.ensure_app_layout(&req.install_id)?;
        check_same_volume(&data_root.staging_dir(), &data_root.apps_dir())?;

        // 1. RECEIVED_VERIFIED
        fs::create_dir_all(&staging_dir)?;
        write_verified_package_tree(&staging_dir, &verified)?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            &req.install_id,
            TxState::ReceivedVerified,
            Some(&old_digest),
            &verified.release_digest,
            None,
            None,
            None,
            None,
            None,
        ))?;
        states_visited.push("RECEIVED_VERIFIED".to_owned());
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "RECEIVED_VERIFIED")?;

        // 2. WAITING_FOR_CLOSE (drain active sessions & acquire ExclusiveMaintenance lock)
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            &req.install_id,
            TxState::WaitingForClose,
            Some(&old_digest),
            &verified.release_digest,
            None,
            None,
            None,
            None,
            None,
        ))?;
        states_visited.push("WAITING_FOR_CLOSE".to_owned());

        let lock = await_quiescence_and_lock(
            data_root,
            reg,
            &req.install_id,
            req.drain_timeout_ms.unwrap_or(500),
            req.simulate_open_window,
        )?;
        lock_guard = Some(lock);
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "WAITING_FOR_CLOSE")?;

        // Re-verify active digest under ExclusiveMaintenance lock BEFORE checkpointing or materializing
        let locked_install = reg.get_install(&req.install_id)?.ok_or_else(|| {
            InstallerError::NotFound(format!("install '{}' not found", req.install_id))
        })?;
        let locked_active = locked_install.active_digest.as_deref().unwrap_or("");
        if locked_active != old_digest || expected_base.is_some_and(|exp| locked_active != exp) {
            return Err(InstallerError::CasConflict(format!(
                "CAS_CONFLICT: active_digest '{locked_active}' changed concurrently (expected '{old_digest}')"
            )));
        }

        // 3. CHECKPOINTED (Preflight space + storage ceiling + Online Backup)
        let _space = check_free_space(
            data_root,
            Some(&req.install_id),
            expanded_bytes,
            DEFAULT_WORKSPACE_BYTES,
            None,
            req.simulate_free_bytes_shortfall,
        )?;

        if let Some(ceiling) = req.storage_ceiling_bytes {
            check_storage_ceiling(data_root, reg, &req.install_id, expanded_bytes, ceiling)?;
        }

        let app_db = AppDatabase::open(data_root, &req.install_id)?;
        let pre_snap = app_db.compute_totals_snapshot()?;
        let ckpt_id = format!("pre-upd-{}", Uuid::new_v4());
        let ckpt_path = data_root.app_backup_path(&req.install_id, &ckpt_id)?;
        let receipt = create_verified_backup(&app_db, &ckpt_path, &ckpt_id, true)?;
        reg.registry()
            .record_backup_receipt(&req.install_id, &receipt)?;

        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            &req.install_id,
            TxState::Checkpointed,
            Some(&old_digest),
            &verified.release_digest,
            Some(&ckpt_id),
            Some(&receipt.sha256),
            Some(pre_snap.mutation_watermark),
            None,
            None,
        ))?;
        states_visited.push("CHECKPOINTED".to_owned());
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "CHECKPOINTED")?;

        // 4. COMPATIBILITY_CHECKED (run on isolated DB copy before touching live DB)
        let compat = validate_compatibility_against_copy(
            data_root,
            &req.install_id,
            Some(&install),
            &verified,
            &staging_dir,
            req.simulate_incompatible_migration,
        )?;
        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            &req.install_id,
            TxState::CompatibilityChecked,
            Some(&old_digest),
            &verified.release_digest,
            Some(&ckpt_id),
            Some(&receipt.sha256),
            Some(pre_snap.mutation_watermark),
            Some(&compat.migration_id),
            None,
        ))?;
        states_visited.push("COMPATIBILITY_CHECKED".to_owned());
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "COMPATIBILITY_CHECKED")?;

        // 5. PROBATION (writes paused, external actions disabled, verify host/candidate)
        let version_dir = data_root.app_version_dir(&req.install_id, &verified.release_digest)?;
        materialize_immutable_version(&staging_dir, &version_dir)?;

        reg.upsert_tx_journal(&format_tx_journal_entry(
            &txn_id,
            &req.install_id,
            TxState::Probation,
            Some(&old_digest),
            &verified.release_digest,
            Some(&ckpt_id),
            Some(&receipt.sha256),
            Some(pre_snap.mutation_watermark),
            Some(&compat.migration_id),
            None,
        ))?;
        states_visited.push("PROBATION".to_owned());
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "PROBATION")?;

        let probation = run_probation_checks(
            data_root,
            &version_dir,
            &req.package_path,
            req.host_bin.as_deref(),
        )?;

        if req.pause_at_state.as_deref() == Some("PINNED_BLOCKED") {
            reg.upsert_tx_journal(&format_tx_journal_entry(
                &txn_id,
                &req.install_id,
                TxState::PinnedBlocked,
                Some(&old_digest),
                &verified.release_digest,
                Some(&ckpt_id),
                Some(&receipt.sha256),
                Some(pre_snap.mutation_watermark),
                Some(&compat.migration_id),
                Some("paused at PINNED_BLOCKED"),
            ))?;
            maybe_pause_for_kill(req.pause_at_state.as_deref(), "PINNED_BLOCKED")?;
        }

        // 6. COMMITTED (apply additive schema_meta on live DB + single registry.sqlite CAS tx)
        write_app_schema_meta(&app_db, &compat.migration_id, &verified)?;
        let post_snap = app_db.compute_totals_snapshot()?;
        if post_snap.row_count != pre_snap.row_count
            || post_snap.totals_by_currency != pre_snap.totals_by_currency
        {
            return Err(InstallerError::CompatibilityFailed(
                "COMPATIBILITY_FAILED: live app.sqlite totals altered unexpectedly during update"
                    .to_owned(),
            ));
        }

        let pub_hex = hex::encode(verified.publisher_pubkey);
        let grant_epoch = reg.commit_activation_tx(&crate::db::CommitActivationParams {
            txn_id: &txn_id,
            install_id: &req.install_id,
            expected_old_digest: Some(&old_digest),
            new_digest: &verified.release_digest,
            display_name: &install.display_name,
            manifest: &verified.manifest,
            publisher_pubkey_hex: &pub_hex,
            spec_json: spec_json.as_deref(),
            mutation_watermark: post_snap.mutation_watermark,
            migration_id: Some(&compat.migration_id),
            grant_entries: &grant_entries,
            rotation: rotation_rec.as_ref(),
        })?;
        states_visited.push("COMMITTED".to_owned());
        maybe_pause_for_kill(req.pause_at_state.as_deref(), "COMMITTED")?;

        let _ = fs::remove_dir_all(&staging_dir);

        Ok(InstallOutcome {
            ok: true,
            install_id: req.install_id.clone(),
            app_id: verified.manifest.app_id.clone(),
            name: install.display_name,
            active_version: verified.manifest.version.clone(),
            active_digest: verified.release_digest.clone(),
            previous_digest: Some(old_digest.clone()),
            is_same_publisher_update: true,
            launcher_bundle_path: None,
            build_classification: None,
            fallback_mode: None,
            grant_epoch,
            states_visited: states_visited.clone(),
            probation,
            committed_cas: true,
            new_pending_capabilities: if new_pending_caps.is_empty() {
                None
            } else {
                Some(new_pending_caps)
            },
            mutation_watermark: Some(post_snap.mutation_watermark),
        })
    })();

    if let Err(ref err) = res {
        let already_committed = states_visited.iter().any(|s| s == "COMMITTED");
        if !already_committed {
            let _ = reg.upsert_tx_journal(&format_tx_journal_entry(
                &txn_id,
                &req.install_id,
                TxState::Aborted,
                Some(&old_digest),
                &verified.release_digest,
                None,
                None,
                None,
                None,
                Some(&err.to_string()),
            ));
        }
        let _ = fs::remove_dir_all(&staging_dir);
    }

    if let Some(lock) = lock_guard {
        let _ = lock.release();
    }

    res
}

pub fn sign_and_install_dir(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    dir: &Path,
    keychain_locked: bool,
    display_name: Option<&str>,
    install_id: Option<&str>,
    applications_dir: Option<&Path>,
) -> Result<InstallOutcome, InstallerError> {
    if keychain_locked || std::env::var("ANTROPIC_KEYCHAIN_LOCKED").as_deref() == Ok("1") {
        return Err(InstallerError::KeychainLocked(
            "KEYCHAIN_LOCKED: cannot sign candidate package while OS Keychain is locked".to_owned(),
        ));
    }

    if !dir.is_dir() {
        return Err(InstallerError::NotFound(format!(
            "candidate directory '{}' not found",
            dir.display()
        )));
    }

    let manifest_template = build_manifest_from_dir(dir, display_name)?;
    let mut payload_files = std::collections::BTreeMap::new();
    collect_dir_payload(dir, dir, &mut payload_files)?;

    let mut seed = [0u8; 32];
    let mut urand = File::open("/dev/urandom")?;
    urand.read_exact(&mut seed)?;
    let signing_key = SigningKey::from_bytes(&seed);

    let (zip_bytes, _) = build_deskpkg(&manifest_template, &signing_key, &payload_files)?;
    let tmp_pkg = data_root
        .staging_dir()
        .join(format!("signed-cand-{}.deskpkg", Uuid::new_v4()));
    fs::create_dir_all(data_root.staging_dir())?;
    {
        let mut f = File::create(&tmp_pkg)?;
        f.write_all(&zip_bytes)?;
        f.sync_all()?;
    }

    let install_res = install_package(
        data_root,
        reg,
        &InstallRequest {
            package_path: tmp_pkg.clone(),
            install_id: install_id.map(str::to_owned),
            display_name: display_name.map(str::to_owned),
            applications_dir: applications_dir.map(Path::to_path_buf),
            verdict_path: None,
            expected_base_digest: None,
            capabilities_csv: None,
            approve: true,
            reject: false,
            non_interactive: false,
            fork: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            rebind_retained_data: false,
            offline: true,
            host_version: None,
            host_bin: None,
            launcher_bin: None,
            simulate_free_bytes: None,
            pause_at_state: None,
        },
    );

    let _ = fs::remove_file(&tmp_pkg);
    install_res
}

fn await_quiescence_and_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    drain_timeout_ms: u64,
    simulate_open_window: bool,
) -> Result<antropic_storage::InstallLockGuard, InstallerError> {
    if simulate_open_window {
        thread::sleep(Duration::from_millis(25.min(drain_timeout_ms)));
    }
    let deadline = Instant::now() + Duration::from_millis(drain_timeout_ms.max(50));
    loop {
        let open_windows = reg.list_open_windows_for_install(install_id)?;
        if open_windows.is_empty() {
            match try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance) {
                Ok(guard) => return Ok(guard),
                Err(antropic_storage::StorageError::LockHeld(msg)) => {
                    if Instant::now() >= deadline {
                        return Err(InstallerError::LockHeld(msg));
                    }
                }
                Err(e) => return Err(InstallerError::Storage(e)),
            }
        } else if Instant::now() >= deadline {
            return Err(InstallerError::SessionActive(format!(
                "SESSION_ACTIVE: {} open window session(s) did not close within {}ms",
                open_windows.len(),
                drain_timeout_ms
            )));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn run_probation_checks(
    data_root: &DataRoot,
    version_dir: &Path,
    package_path: &Path,
    host_bin: Option<&Path>,
) -> Result<ProbationReport, InstallerError> {
    let manifest_raw = fs::read_to_string(version_dir.join("manifest.json"))?;
    let (manifest, _): (PackageManifest, _) =
        antropic_contract::parse_and_validate_manifest(&manifest_raw)?;
    let entry_path = version_dir.join(&manifest.entry);
    if !entry_path.is_file() {
        return Err(InstallerError::ProbationFailed(format!(
            "PROBATION_FAILED: entry '{}' missing in extracted version",
            manifest.entry
        )));
    }

    let spec_path = version_dir.join("app").join("spec.json");
    if spec_path.is_file() {
        let spec_raw = fs::read_to_string(&spec_path)?;
        let _ = parse_and_validate_app_spec(&spec_raw)?;
    }

    if let Some(host) = host_bin {
        if !host.is_file() {
            return Err(InstallerError::ProbationFailed(format!(
                "PROBATION_FAILED: host binary '{}' not found",
                host.display()
            )));
        }
        let start = Instant::now();
        // `--health-check-exit` is intentionally `#[cfg(feature = "e2e")]`-only on
        // `antropic-desktop` so the sealed release CLI stays minimal; Studio passes
        // `host_bin: None` after `studio_evaluate_candidate_core`, while CLI/E2E
        // probation passes an e2e-enabled host binary.
        let output = Command::new(host)
            .args([
                "--mode",
                "preview",
                "--candidate",
                &package_path.to_string_lossy(),
                "--data-root",
                &data_root.root().to_string_lossy(),
                "--health-check-exit",
            ])
            .output()
            .map_err(|e| {
                InstallerError::ProbationFailed(format!(
                    "PROBATION_FAILED: failed invoking host binary: {e}"
                ))
            })?;
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !output.status.success() {
            return Err(InstallerError::ProbationFailed(format!(
                "PROBATION_FAILED: host preview check failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        if elapsed_ms > HEALTH_WINDOW_MS {
            return Err(InstallerError::ProbationFailed(format!(
                "PROBATION_FAILED: host probation exceeded {}ms health window ({elapsed_ms}ms)",
                HEALTH_WINDOW_MS
            )));
        }
    }

    Ok(ProbationReport {
        writes_paused: true,
        external_actions_disabled: true,
        lifecycle_ready: true,
    })
}

fn check_verdict_if_present(
    verdict_path: Option<&Path>,
    verified: &VerifiedPackage,
) -> Result<(), InstallerError> {
    let Some(vp) = verdict_path else {
        return Ok(());
    };
    let raw = fs::read_to_string(vp)?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| InstallerError::InvalidInput(format!("invalid verdict JSON: {e}")))?;
    let digest = val
        .get("releaseDigest")
        .or_else(|| val.get("digest"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            InstallerError::InvalidInput("verdict JSON missing releaseDigest/digest".to_owned())
        })?;
    if digest != verified.release_digest {
        return Err(InstallerError::InvalidPackage(format!(
            "verdict digest '{}' does not match candidate releaseDigest '{}'",
            digest, verified.release_digest
        )));
    }
    let accepted = val
        .get("accepted")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            InstallerError::UserRejected("preview verdict missing accepted=true".to_owned())
        })?;
    if !accepted {
        return Err(InstallerError::UserRejected(
            "preview verdict marked accepted=false".to_owned(),
        ));
    }
    if let Some(disp) = val.get("disposition").and_then(|v| v.as_str())
        && disp != "ACCEPTED"
    {
        return Err(InstallerError::UserRejected(format!(
            "behavioral verdict disposition '{disp}' is not ACCEPTED"
        )));
    }
    if let Some(rev) = val.get("evaluatorRevision")
        && rev.as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err(InstallerError::InvalidInput(
            "behavioral verdict evaluatorRevision must be non-empty".to_owned(),
        ));
    }
    Ok(())
}

fn write_verified_package_tree(
    dir: &Path,
    verified: &VerifiedPackage,
) -> Result<(), InstallerError> {
    fs::create_dir_all(dir)?;
    write_atomic_bytes(
        &dir.join("manifest.json"),
        &verified.canonical_manifest_bytes,
    )?;
    let meta_inf = dir.join("META-INF");
    fs::create_dir_all(&meta_inf)?;
    write_atomic_bytes(&meta_inf.join("publisher.pub"), &verified.publisher_pubkey)?;
    write_atomic_bytes(&meta_inf.join("signature.ed25519"), &verified.signature)?;
    for (rel_path, bytes) in &verified.files {
        let dest = dir.join(rel_path);
        write_atomic_bytes(&dest, bytes)?;
    }
    Ok(())
}

fn materialize_immutable_version(
    staging_dir: &Path,
    version_dir: &Path,
) -> Result<(), InstallerError> {
    if version_dir.is_dir() && version_dir.join("manifest.json").is_file() {
        return Ok(());
    }
    if let Some(parent) = version_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_ver = version_dir.with_extension(format!("ver.tmp.{}", std::process::id()));
    if tmp_ver.exists() {
        fs::remove_dir_all(&tmp_ver)?;
    }
    copy_dir_all(staging_dir, &tmp_ver)?;
    if version_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_ver);
        return Ok(());
    }
    fs::rename(&tmp_ver, version_dir)?;
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), InstallerError> {
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_all(&p, &target)?;
        } else if p.is_file() {
            let bytes = fs::read(&p)?;
            write_atomic_bytes(&target, &bytes)?;
        }
    }
    Ok(())
}

fn write_app_schema_meta(
    app_db: &AppDatabase,
    migration_id: &str,
    verified: &VerifiedPackage,
) -> Result<(), InstallerError> {
    let schema_json = verified
        .files
        .get("schema/records.json")
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("{}");
    let conn = app_db.writer_lock()?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), InstallerError> {
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('migration_id', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![migration_id],
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_data_family', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![verified.manifest.data.family],
        )?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_records_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![schema_json],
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

fn extract_validated_spec_json(
    verified: &VerifiedPackage,
) -> Result<Option<String>, InstallerError> {
    let Some(bytes) = verified.files.get("app/spec.json") else {
        return Ok(None);
    };
    let s = std::str::from_utf8(bytes)
        .map_err(|e| InstallerError::InvalidPackage(format!("app/spec.json not UTF-8: {e}")))?;
    let _ = parse_and_validate_app_spec(s)?;
    Ok(Some(s.to_owned()))
}

fn parse_caps_override(csv: Option<&str>) -> Result<Option<Vec<Capability>>, InstallerError> {
    let Some(raw) = csv else {
        return Ok(None);
    };
    let mut caps = Vec::new();
    for part in raw.split(',').filter(|s| !s.trim().is_empty()) {
        caps.push(parse_capability_str(part)?);
    }
    Ok(Some(caps))
}

fn should_pause_immediate(pause_at: Option<&str>, current: &str) -> bool {
    pause_at == Some(current)
}

fn maybe_pause_for_kill(pause_at: Option<&str>, current: &str) -> Result<(), InstallerError> {
    if pause_at == Some(current) {
        // Hold lock and stay alive briefly so external SIGKILL/SIGTERM test harnesses observe state
        thread::sleep(Duration::from_secs(12));
        return Err(InstallerError::PausedAtState(format!(
            "paused at {current}"
        )));
    }
    Ok(())
}

fn build_manifest_from_dir(
    dir: &Path,
    display_name: Option<&str>,
) -> Result<PackageManifest, InstallerError> {
    let manifest_path = dir.join("manifest.json");
    if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)?;
        let m: PackageManifest = serde_json::from_str(&raw)
            .map_err(|e| InstallerError::InvalidPackage(format!("invalid manifest.json: {e}")))?;
        return Ok(m);
    }
    let tpl_path = dir.join("manifest.template.json");
    if tpl_path.is_file() {
        let raw = fs::read_to_string(&tpl_path)?;
        let m: PackageManifest = serde_json::from_str(&raw).map_err(|e| {
            InstallerError::InvalidPackage(format!("invalid manifest.template.json: {e}"))
        })?;
        return Ok(m);
    }
    Ok(PackageManifest {
        format: 1,
        app_id: Uuid::new_v4().hyphenated().to_string(),
        name: display_name.unwrap_or("Draft App").to_owned(),
        version: "1.0.0".to_owned(),
        host_range: ">=0.1.0 <0.2.0".to_owned(),
        sdk_major: 1,
        entry: "app/index.html".to_owned(),
        publisher_key_id: sha256_hex(b"placeholder"),
        data: antropic_contract::DataCompatibility {
            family: "review".to_owned(),
            min_read: 1,
            write_version: 1,
        },
        capabilities: vec![Capability::RecordsRead, Capability::RecordsWrite],
        files: Vec::new(),
    })
}

fn collect_dir_payload(
    root: &Path,
    current: &Path,
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<(), InstallerError> {
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(InstallerError::InvalidPackage(format!(
                "symlink forbidden in candidate dir: '{}'",
                p.display()
            )));
        }
        if ft.is_dir() {
            collect_dir_payload(root, &p, out)?;
        } else if ft.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| InstallerError::InvalidInput(e.to_string()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if matches!(
                rel_str.as_str(),
                "manifest.json"
                    | "manifest.template.json"
                    | "META-INF/publisher.pub"
                    | "META-INF/signature.ed25519"
            ) {
                continue;
            }
            out.insert(rel_str, fs::read(&p)?);
        }
    }
    Ok(())
}
