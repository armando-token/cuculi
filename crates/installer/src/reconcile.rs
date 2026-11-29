use std::fs;
use std::path::PathBuf;

use antropic_storage::{
    DataRoot, InstallRecord, LockMode, TxJournalEntry, TxState, try_acquire_lock,
    validate_digest_hex, verify_backup_file,
};
use nix::sys::signal::kill;
use nix::unistd::Pid;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::db::{InstallerRegistry, utc_now_rfc3339};
use crate::error::InstallerError;
use crate::recovery::{
    default_applications_dir, find_existing_bundle_for_install, read_plist_string_value,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReport {
    pub ok: bool,
    pub mode: String,
    pub reconciled_installs: Vec<String>,
    pub cleaned_staging_dirs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn reconcile_installs(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: Option<&str>,
    simulate_disk_full: bool,
) -> Result<ReconcileReport, InstallerError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if simulate_disk_full {
        return Err(InstallerError::InvalidInput(
            "simulate_disk_full is disabled in release builds".to_owned(),
        ));
    }
    if let Some(iid) = install_id {
        let single = reconcile_single_install(data_root, reg, iid, simulate_disk_full)?;
        let cleaned = cleanup_orphaned_staging_for_install(data_root, reg, iid)?;
        return Ok(ReconcileReport {
            ok: true,
            mode: single.mode,
            reconciled_installs: vec![iid.to_owned()],
            cleaned_staging_dirs: single.cleaned_staging_dirs + cleaned,
            reason: single.reason,
        });
    }

    let installs = reg.list_all_installs()?;
    let mut reconciled = Vec::new();
    let mut overall_mode = "NORMAL".to_owned();
    let mut reasons = Vec::new();

    for inst in installs {
        let rep = reconcile_single_install(data_root, reg, &inst.install_id, simulate_disk_full)?;
        if rep.mode == "READ_ONLY_RECOVERY" {
            overall_mode = "READ_ONLY_RECOVERY".to_owned();
        }
        if let Some(r) = rep.reason {
            reasons.push(format!("{}: {r}", inst.install_id));
        }
        reconciled.push(inst.install_id);
    }

    let cleaned = cleanup_orphaned_staging(data_root, reg)?;

    Ok(ReconcileReport {
        ok: true,
        mode: overall_mode,
        reconciled_installs: reconciled,
        cleaned_staging_dirs: cleaned,
        reason: if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        },
    })
}

fn reconcile_single_install(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    simulate_disk_full: bool,
) -> Result<ReconcileReport, InstallerError> {
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = reconcile_under_lock(data_root, reg, install_id, simulate_disk_full);
    let _ = lock.release();
    res
}

fn reconcile_under_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    simulate_disk_full: bool,
) -> Result<ReconcileReport, InstallerError> {
    if simulate_disk_full {
        return Ok(ReconcileReport {
            ok: true,
            mode: "READ_ONLY_RECOVERY".to_owned(),
            reconciled_installs: vec![install_id.to_owned()],
            cleaned_staging_dirs: 0,
            reason: Some("DISK_FULL during reconciliation".to_owned()),
        });
    }

    let install_opt = reg.get_install(install_id)?;
    let latest_tx = find_priority_tx_journal(reg, install_id)?;

    let Some(install) = install_opt else {
        if let Some(mut tx) = latest_tx
            && !is_terminal_state(tx.state)
        {
            tx.state = TxState::Aborted;
            tx.error_detail = Some("aborted orphaned transaction".to_owned());
            tx.updated_at = utc_now_rfc3339();
            reg.upsert_tx_journal(&tx)?;
            cleanup_txn_staging(data_root, &tx.txn_id);
        }
        return Ok(ReconcileReport {
            ok: true,
            mode: "NORMAL".to_owned(),
            reconciled_installs: vec![install_id.to_owned()],
            cleaned_staging_dirs: 0,
            reason: None,
        });
    };

    // 1. Interrupted first install (INSTALLING or no active_digest yet)
    if install.install_state == "INSTALLING" || install.active_digest.is_none() {
        if let Some(mut tx) = latest_tx
            && !is_terminal_state(tx.state)
        {
            tx.state = TxState::Aborted;
            tx.error_detail = Some("first install interrupted before COMMITTED".to_owned());
            tx.updated_at = utc_now_rfc3339();
            reg.upsert_tx_journal(&tx)?;
            cleanup_txn_staging(data_root, &tx.txn_id);
        }
        remove_launcher_if_matching(&install);
        let app_root = data_root.app_root_dir(install_id)?;
        if app_root.exists() {
            let _ = fs::remove_dir_all(&app_root);
        }
        reg.delete_incomplete_install(install_id)?;
        return Ok(ReconcileReport {
            ok: true,
            mode: "NORMAL".to_owned(),
            reconciled_installs: vec![install_id.to_owned()],
            cleaned_staging_dirs: 1,
            reason: Some("cleaned interrupted first install".to_owned()),
        });
    }

    if install.install_state == "READ_ONLY_RECOVERY" {
        return Ok(ReconcileReport {
            ok: true,
            mode: "READ_ONLY_RECOVERY".to_owned(),
            reconciled_installs: vec![install_id.to_owned()],
            cleaned_staging_dirs: 0,
            reason: Some("install_state is READ_ONLY_RECOVERY".to_owned()),
        });
    }

    // 2. Verify live app.sqlite integrity & schema bounds when ACTIVE
    let app_db_path = data_root.app_db_path(install_id)?;
    let mut live_watermark: Option<i64> = None;
    if install.install_state == "ACTIVE" {
        if !app_db_path.exists() {
            reg.registry()
                .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
            return Ok(ReconcileReport {
                ok: true,
                mode: "READ_ONLY_RECOVERY".to_owned(),
                reconciled_installs: vec![install_id.to_owned()],
                cleaned_staging_dirs: 0,
                reason: Some("app.sqlite missing for active install".to_owned()),
            });
        }
        match verify_backup_file(&app_db_path, None, None) {
            Ok(rep) => {
                live_watermark = Some(rep.mutation_watermark);
                if rep.user_version < install.schema_min_read
                    || rep.user_version > install.schema_write_version
                {
                    reg.registry()
                        .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
                    return Ok(ReconcileReport {
                        ok: true,
                        mode: "READ_ONLY_RECOVERY".to_owned(),
                        reconciled_installs: vec![install_id.to_owned()],
                        cleaned_staging_dirs: 0,
                        reason: Some(format!(
                            "app.sqlite user_version {} outside [{}, {}]",
                            rep.user_version, install.schema_min_read, install.schema_write_version
                        )),
                    });
                }
            }
            Err(err) => {
                reg.registry()
                    .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
                return Ok(ReconcileReport {
                    ok: true,
                    mode: "READ_ONLY_RECOVERY".to_owned(),
                    reconciled_installs: vec![install_id.to_owned()],
                    cleaned_staging_dirs: 0,
                    reason: Some(format!("app.sqlite integrity check failed: {err}")),
                });
            }
        }
    }

    // 3. Reconcile tx_journal vs installs + app.sqlite watermark
    let mut cleaned_staging = 0usize;
    if let Some(mut tx) = latest_tx {
        if let Some(expected_wm) = tx.mutation_watermark
            && let Some(live_wm) = live_watermark
            && live_wm < expected_wm
        {
            reg.registry()
                .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
            return Ok(ReconcileReport {
                ok: true,
                mode: "READ_ONLY_RECOVERY".to_owned(),
                reconciled_installs: vec![install_id.to_owned()],
                cleaned_staging_dirs: 0,
                reason: Some(format!(
                    "evidence disagreement: tx_journal watermark {expected_wm} > app.sqlite watermark {live_wm}"
                )),
            });
        }

        if tx.state == TxState::Probation {
            let valid_staging = data_root
                .staging_txn_dir(&tx.txn_id)
                .map(|d| d.join("manifest.json").is_file())
                .unwrap_or(false);
            let valid_digest = validate_digest_hex(&tx.new_digest).is_ok();
            let active_matches_old = install.active_digest.as_deref() == tx.old_digest.as_deref();

            // Unverified/external PROBATION journal disagreement -> READ_ONLY_RECOVERY
            if !valid_digest || !valid_staging || !active_matches_old {
                reg.registry()
                    .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
                return Ok(ReconcileReport {
                    ok: true,
                    mode: "READ_ONLY_RECOVERY".to_owned(),
                    reconciled_installs: vec![install_id.to_owned()],
                    cleaned_staging_dirs: 0,
                    reason: Some(
                        "evidence disagreement between tx_journal (PROBATION), registry active_digest, and app.sqlite"
                            .to_owned(),
                    ),
                });
            }
        }

        if !is_terminal_state(tx.state) {
            tx.state = TxState::Aborted;
            tx.error_detail = Some("reconciled interrupted pre-commit update".to_owned());
            tx.updated_at = utc_now_rfc3339();
            reg.upsert_tx_journal(&tx)?;
            if cleanup_txn_staging(data_root, &tx.txn_id) {
                cleaned_staging += 1;
            }
        } else if cleanup_txn_staging(data_root, &tx.txn_id) {
            cleaned_staging += 1;
        }
    }

    Ok(ReconcileReport {
        ok: true,
        mode: "NORMAL".to_owned(),
        reconciled_installs: vec![install_id.to_owned()],
        cleaned_staging_dirs: cleaned_staging,
        reason: None,
    })
}

fn is_terminal_state(state: TxState) -> bool {
    matches!(
        state,
        TxState::Committed | TxState::PinnedBlocked | TxState::Aborted
    )
}

fn find_priority_tx_journal(
    reg: &InstallerRegistry,
    install_id: &str,
) -> Result<Option<TxJournalEntry>, InstallerError> {
    let conn = reg.open_conn()?;
    let entry: Option<TxJournalEntry> = conn
        .query_row(
            "SELECT txn_id, state, old_digest, new_digest, checkpoint_id, checkpoint_sha256,
                    mutation_watermark, migration_id, error_detail, created_at, updated_at
             FROM tx_journal
             WHERE install_id = ?1
               AND state NOT IN ('COMMITTED', 'PINNED_BLOCKED', 'ABORTED')
               AND rowid > COALESCE(
                   (SELECT MAX(rowid) FROM tx_journal WHERE install_id = ?1 AND state = 'COMMITTED'),
                   0
               )
             ORDER BY rowid DESC LIMIT 1",
            params![install_id],
            |r| {
                let state_str: String = r.get(1)?;
                let state = match state_str.as_str() {
                    "RECEIVED_VERIFIED" => TxState::ReceivedVerified,
                    "WAITING_FOR_CLOSE" => TxState::WaitingForClose,
                    "CHECKPOINTED" => TxState::Checkpointed,
                    "COMPATIBILITY_CHECKED" => TxState::CompatibilityChecked,
                    "PROBATION" => TxState::Probation,
                    "COMMITTED" => TxState::Committed,
                    "PINNED_BLOCKED" => TxState::PinnedBlocked,
                    _ => TxState::Aborted,
                };
                Ok(TxJournalEntry {
                    txn_id: r.get(0)?,
                    install_id: install_id.to_owned(),
                    state,
                    old_digest: r.get(2)?,
                    new_digest: r.get(3)?,
                    checkpoint_id: r.get(4)?,
                    checkpoint_sha256: r.get(5)?,
                    mutation_watermark: r.get(6)?,
                    migration_id: r.get(7)?,
                    error_detail: r.get(8)?,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            },
        )
        .optional()?;
    if entry.is_some() {
        return Ok(entry);
    }
    reg.latest_tx_journal(install_id)
}

fn cleanup_txn_staging(data_root: &DataRoot, txn_id: &str) -> bool {
    if let Ok(dir) = data_root.staging_txn_dir(txn_id)
        && dir.exists()
    {
        return fs::remove_dir_all(&dir).is_ok();
    }
    false
}

fn cleanup_orphaned_staging_for_install(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
) -> Result<usize, InstallerError> {
    let conn = reg.open_conn()?;
    let mut stmt = conn.prepare("SELECT txn_id FROM tx_journal WHERE install_id = ?1")?;
    let mut rows = stmt.query(params![install_id])?;
    let mut cleaned = 0usize;
    while let Some(r) = rows.next()? {
        let txn_id: String = r.get(0)?;
        if cleanup_txn_staging(data_root, &txn_id) {
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

fn cleanup_orphaned_staging(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
) -> Result<usize, InstallerError> {
    let staging = data_root.staging_dir();
    if !staging.is_dir() {
        return Ok(0);
    }
    let conn = reg.open_conn().ok();
    let mut cleaned = 0usize;
    for entry_res in fs::read_dir(&staging)? {
        let entry = entry_res?;
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(".tmp-txn-") {
            if let Some(pid_str) = name.rsplit('-').next()
                && let Ok(pid) = pid_str.parse::<i32>()
                && pid > 0
                && kill(Pid::from_raw(pid), None).is_ok()
            {
                continue;
            }
            if fs::remove_dir_all(&p).is_ok() {
                cleaned += 1;
            }
        } else if name.starts_with("txn-") {
            if let Some(ref c) = conn
                && let Ok(Some(inst_id)) = c
                    .query_row(
                        "SELECT install_id FROM tx_journal
                         WHERE txn_id = ?1 AND state NOT IN ('COMMITTED', 'PINNED_BLOCKED', 'ABORTED')
                         LIMIT 1",
                        params![name],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
            {
                match try_acquire_lock(data_root, &inst_id, LockMode::ExclusiveMaintenance) {
                    Ok(guard) => {
                        let _ = guard.release();
                    }
                    Err(_) => continue,
                }
            }
            if fs::remove_dir_all(&p).is_ok() {
                cleaned += 1;
            }
        }
    }
    Ok(cleaned)
}

fn remove_launcher_if_matching(install: &InstallRecord) {
    let candidate = install
        .launcher_path
        .as_deref()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            default_applications_dir()
                .ok()
                .and_then(|apps| find_existing_bundle_for_install(&apps, &install.install_id))
        });
    let Some(bundle) = candidate else {
        return;
    };
    if !bundle.is_dir() {
        return;
    }
    let plist_path = bundle.join("Contents").join("Info.plist");
    if read_plist_string_value(&plist_path, "AntropicInstallId").as_deref()
        == Some(install.install_id.as_str())
    {
        let _ = fs::remove_dir_all(&bundle);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn format_tx_journal_entry(
    txn_id: &str,
    install_id: &str,
    state: TxState,
    old_digest: Option<&str>,
    new_digest: &str,
    checkpoint_id: Option<&str>,
    checkpoint_sha256: Option<&str>,
    mutation_watermark: Option<i64>,
    migration_id: Option<&str>,
    error_detail: Option<&str>,
) -> TxJournalEntry {
    let now = utc_now_rfc3339();
    TxJournalEntry {
        txn_id: txn_id.to_owned(),
        install_id: install_id.to_owned(),
        state,
        old_digest: old_digest.map(str::to_owned),
        new_digest: new_digest.to_owned(),
        checkpoint_id: checkpoint_id.map(str::to_owned),
        checkpoint_sha256: checkpoint_sha256.map(str::to_owned),
        mutation_watermark,
        migration_id: migration_id.map(str::to_owned),
        error_detail: error_detail.map(str::to_owned),
        created_at: now.clone(),
        updated_at: now,
    }
}
