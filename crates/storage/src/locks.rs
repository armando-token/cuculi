use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::StorageError;
use crate::paths::{DataRoot, create_private_dir, validate_safe_id};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockMode {
    SharedSession,
    ExclusiveMaintenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockLeaseInfo {
    pub install_id: String,
    pub pid: u32,
    pub mode: LockMode,
    pub acquired_at: String,
    pub cli_lease: bool,
}

#[derive(Debug)]
pub struct InstallLockGuard {
    file: File,
    lock_path: PathBuf,
    lease_path: PathBuf,
    lease_written: bool,
}

impl InstallLockGuard {
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn lease_path(&self) -> &Path {
        &self.lease_path
    }

    pub fn release(mut self) -> Result<(), StorageError> {
        if self.lease_written {
            let _ = fs::remove_file(&self.lease_path);
            self.lease_written = false;
        }
        self.file.unlock()?;
        Ok(())
    }
}

impl Drop for InstallLockGuard {
    fn drop(&mut self) {
        if self.lease_written {
            let _ = fs::remove_file(&self.lease_path);
        }
        let _ = self.file.unlock();
    }
}

pub fn try_acquire_lock(
    data_root: &DataRoot,
    install_id: &str,
    mode: LockMode,
) -> Result<InstallLockGuard, StorageError> {
    validate_safe_id(install_id, "install_id")?;
    create_private_dir(&data_root.locks_dir())?;
    let lock_path = data_root.lock_file_path(install_id)?;
    let lease_path = data_root.lock_lease_path(install_id)?;

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;

    let lock_res = match mode {
        LockMode::ExclusiveMaintenance => file.try_lock(),
        LockMode::SharedSession => file.try_lock_shared(),
    };

    match lock_res {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(StorageError::LockHeld(format!(
                "advisory lock for '{install_id}' is held by another live process"
            )));
        }
        Err(TryLockError::Error(e)) => return Err(StorageError::Io(e)),
    }

    // If an explicit CLI lease is active, exclusive lock cannot proceed.
    if mode == LockMode::ExclusiveMaintenance
        && let Some(existing) = read_lease(&lease_path)?
        && existing.cli_lease
    {
        let _ = file.unlock();
        return Err(StorageError::LockHeld(format!(
            "advisory CLI lease for '{install_id}' is currently held (pid {})",
            existing.pid
        )));
    }

    let lease_written = if mode == LockMode::ExclusiveMaintenance {
        let lease = LockLeaseInfo {
            install_id: install_id.to_owned(),
            pid: process::id(),
            mode,
            acquired_at: utc_now_rfc3339(),
            cli_lease: false,
        };
        write_lease_atomic(&lease_path, &lease)?;
        true
    } else {
        false
    };

    Ok(InstallLockGuard {
        file,
        lock_path,
        lease_path,
        lease_written,
    })
}

pub fn acquire_cli_lease(
    data_root: &DataRoot,
    install_id: &str,
) -> Result<LockLeaseInfo, StorageError> {
    validate_safe_id(install_id, "install_id")?;
    create_private_dir(&data_root.locks_dir())?;
    let lock_path = data_root.lock_file_path(install_id)?;
    let lease_path = data_root.lock_lease_path(install_id)?;

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;

    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(StorageError::LockHeld(format!(
                "advisory lock for '{install_id}' is held by an active OS process"
            )));
        }
        Err(TryLockError::Error(e)) => return Err(StorageError::Io(e)),
    }

    if let Some(existing) = read_lease(&lease_path)?
        && existing.cli_lease
    {
        let _ = file.unlock();
        return Err(StorageError::LockHeld(format!(
            "advisory lock for '{install_id}' already acquired (pid {})",
            existing.pid
        )));
    }

    let lease = LockLeaseInfo {
        install_id: install_id.to_owned(),
        pid: process::id(),
        mode: LockMode::ExclusiveMaintenance,
        acquired_at: utc_now_rfc3339(),
        cli_lease: true,
    };
    write_lease_atomic(&lease_path, &lease)?;
    file.unlock()?;
    Ok(lease)
}

pub fn release_cli_lease(data_root: &DataRoot, install_id: &str) -> Result<bool, StorageError> {
    validate_safe_id(install_id, "install_id")?;
    let lock_path = data_root.lock_file_path(install_id)?;
    let lease_path = data_root.lock_lease_path(install_id)?;

    if lock_path.exists() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
            }
            Err(TryLockError::WouldBlock) => {
                return Err(StorageError::LockHeld(format!(
                    "cannot release lock for '{install_id}': held by another live OS process"
                )));
            }
            Err(TryLockError::Error(e)) => return Err(StorageError::Io(e)),
        }
    }

    if lease_path.exists() {
        fs::remove_file(&lease_path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn inspect_lock(
    data_root: &DataRoot,
    install_id: &str,
) -> Result<Option<LockLeaseInfo>, StorageError> {
    validate_safe_id(install_id, "install_id")?;
    let lease_path = data_root.lock_lease_path(install_id)?;
    read_lease(&lease_path)
}

fn read_lease(lease_path: &Path) -> Result<Option<LockLeaseInfo>, StorageError> {
    if !lease_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(lease_path)?;
    match serde_json::from_str::<LockLeaseInfo>(&raw) {
        Ok(info) => Ok(Some(info)),
        Err(_) => Ok(None),
    }
}

fn write_lease_atomic(lease_path: &Path, lease: &LockLeaseInfo) -> Result<(), StorageError> {
    let tmp = lease_path.with_extension(format!("lease.tmp.{}", process::id()));
    let json = serde_json::to_vec_pretty(lease)
        .map_err(|e| StorageError::InvalidData(format!("failed to serialize lock lease: {e}")))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(&json)?;
    f.sync_all()?;
    fs::rename(&tmp, lease_path)?;
    Ok(())
}

pub(crate) fn utc_now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}
