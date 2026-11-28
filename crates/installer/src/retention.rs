use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use antropic_contract::parse_and_validate_manifest;
use antropic_storage::{DataRoot, LockMode, try_acquire_lock};
use serde::{Deserialize, Serialize};

use crate::db::InstallerRegistry;
use crate::error::InstallerError;

pub const DEFAULT_KEEP_PREVIOUS_VERSIONS: usize = 2;
pub const DEFAULT_MAX_CHECKPOINTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    pub ok: bool,
    pub install_id: String,
    pub pruned_count: usize,
    pub pruned_versions: Vec<String>,
    pub pruned_checkpoints: Vec<String>,
    pub retained_versions: Vec<String>,
    pub retained_checkpoints: Vec<String>,
    pub total_bytes_after: u64,
}

pub fn check_storage_ceiling(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    additional_bytes: u64,
    max_bytes: u64,
) -> Result<(), InstallerError> {
    let report = prune_under_lock(
        data_root,
        reg,
        install_id,
        DEFAULT_KEEP_PREVIOUS_VERSIONS,
        DEFAULT_MAX_CHECKPOINTS,
        None,
    )?;
    let projected = report.total_bytes_after.saturating_add(additional_bytes);
    if projected > max_bytes {
        return Err(InstallerError::StorageCeilingConflict(format!(
            "STORAGE_CEILING_CONFLICT: required storage {projected} bytes exceeds configured ceiling {max_bytes} bytes while pinned/recovery artifacts cannot be deleted"
        )));
    }
    Ok(())
}

pub fn prune_install_artifacts(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    keep_previous_versions: usize,
    max_checkpoints: usize,
    max_bytes: Option<u64>,
) -> Result<RetentionReport, InstallerError> {
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = prune_under_lock(
        data_root,
        reg,
        install_id,
        keep_previous_versions,
        max_checkpoints,
        max_bytes,
    );
    let _ = lock.release();
    res
}

pub(crate) fn prune_under_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    keep_previous_versions: usize,
    max_checkpoints: usize,
    max_bytes: Option<u64>,
) -> Result<RetentionReport, InstallerError> {
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

    let mut protected_digests: HashSet<String> = HashSet::new();
    if let Some(ref active) = install.active_digest {
        protected_digests.insert(active.clone());
    }
    for pin in reg.list_pinned_digests(install_id)? {
        protected_digests.insert(pin.digest);
    }
    for leased in reg.active_session_leased_digests(install_id)? {
        protected_digests.insert(leased);
    }

    let blocked_set: HashSet<String> = reg
        .list_blocked_digests(install_id)?
        .into_iter()
        .map(|b| b.digest)
        .collect();

    let versions_dir = data_root.app_versions_dir(install_id)?;
    let mut prior_candidates: Vec<(u128, String)> = Vec::new();
    let mut all_version_dirs: Vec<(String, PathBuf)> = Vec::new();

    if versions_dir.is_dir() {
        for entry_res in fs::read_dir(&versions_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(digest) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                continue;
            };
            all_version_dirs.push((digest.clone(), path.clone()));

            if protected_digests.contains(&digest) || blocked_set.contains(&digest) {
                continue;
            }
            if is_version_compatible_manifest(
                &path,
                &install.data_family,
                install.schema_write_version,
            ) {
                let is_prev = install.previous_digest.as_deref() == Some(digest.as_str());
                let mtime = dir_mtime_nanos(&path);
                let sort_score = if is_prev { u128::MAX } else { mtime };
                prior_candidates.push((sort_score, digest));
            }
        }
    }

    prior_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, dig) in prior_candidates.into_iter().take(keep_previous_versions) {
        protected_digests.insert(dig);
    }

    let mut pruned_versions = Vec::new();
    let mut retained_versions = Vec::new();
    for (digest, path) in &all_version_dirs {
        if protected_digests.contains(digest) {
            retained_versions.push(digest.clone());
        } else {
            fs::remove_dir_all(path)?;
            pruned_versions.push(digest.clone());
        }
    }

    // Backups retention (keep latest max_checkpoints, always >= 1 if any exist + rescue snapshots)
    let backups_dir = data_root.app_backups_dir(install_id)?;
    let mut checkpoints: Vec<(u128, String, PathBuf)> = Vec::new();
    let mut rescues: Vec<(String, PathBuf)> = Vec::new();

    if backups_dir.is_dir() {
        for entry_res in fs::read_dir(&backups_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("sqlite") {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned();
            if name.starts_with("rescue-") {
                rescues.push((name, path));
            } else {
                checkpoints.push((dir_mtime_nanos(&path), name, path));
            }
        }
    }

    checkpoints.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let keep_n = max_checkpoints.max(1);
    let mut pruned_checkpoints = Vec::new();
    let mut retained_checkpoints = Vec::new();
    let mut keep_paths = HashSet::new();

    for (idx, (_, name, path)) in checkpoints.into_iter().enumerate() {
        if idx < keep_n {
            keep_paths.insert(path.to_string_lossy().into_owned());
            retained_checkpoints.push(name);
        } else {
            fs::remove_file(&path)?;
            pruned_checkpoints.push(name);
        }
    }
    for (name, path) in rescues {
        keep_paths.insert(path.to_string_lossy().into_owned());
        retained_checkpoints.push(name);
    }

    reg.prune_backup_receipts_not_in(install_id, &keep_paths)?;

    let total_bytes_after = dir_size_bytes(&versions_dir) + dir_size_bytes(&backups_dir);
    if let Some(ceiling) = max_bytes
        && total_bytes_after > ceiling
    {
        return Err(InstallerError::StorageCeilingConflict(format!(
            "STORAGE_CEILING_CONFLICT: retained pinned/active/recovery artifacts require {total_bytes_after} bytes which exceeds max_bytes={ceiling}"
        )));
    }

    let pruned_count = pruned_versions.len() + pruned_checkpoints.len();
    Ok(RetentionReport {
        ok: true,
        install_id: install_id.to_owned(),
        pruned_count,
        pruned_versions,
        pruned_checkpoints,
        retained_versions,
        retained_checkpoints,
        total_bytes_after,
    })
}

fn is_version_compatible_manifest(version_dir: &Path, family: &str, max_write_ver: u32) -> bool {
    let manifest_path = version_dir.join("manifest.json");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return true;
    };
    let Ok((manifest, _)) = parse_and_validate_manifest(&raw) else {
        return false;
    };
    manifest.data.family == family && manifest.data.min_read <= max_write_ver
}

fn dir_mtime_nanos(path: &Path) -> u128 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}
