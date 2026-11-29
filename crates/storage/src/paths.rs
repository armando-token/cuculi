use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRoot {
    root: PathBuf,
}

impl DataRoot {
    /// Resolves `DATA_ROOT` in order:
    /// 1. Explicit `override_root` (e.g. `--data-root`)
    /// 2. `ANTROPIC_DATA_ROOT` environment variable (if non-empty)
    /// 3. `$HOME/Library/Application Support/AntropicApps`
    pub fn resolve(override_root: Option<&Path>) -> Result<Self, StorageError> {
        let raw_root = if let Some(p) = override_root {
            if p.as_os_str().is_empty() {
                return Err(StorageError::InvalidData(
                    "override data-root path cannot be empty".to_owned(),
                ));
            }
            p.to_path_buf()
        } else if let Some(env_val) = env::var_os("ANTROPIC_DATA_ROOT")
            && !env_val.is_empty()
        {
            PathBuf::from(env_val)
        } else {
            let home = env::var_os("HOME").ok_or_else(|| {
                StorageError::InvalidData(
                    "neither ANTROPIC_DATA_ROOT nor HOME is set to resolve DATA_ROOT".to_owned(),
                )
            })?;
            if home.is_empty() {
                return Err(StorageError::InvalidData(
                    "HOME cannot be empty when resolving DATA_ROOT".to_owned(),
                ));
            }
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("AntropicApps")
        };

        let abs_root = if raw_root.is_absolute() {
            raw_root
        } else {
            env::current_dir()?.join(raw_root)
        };

        Ok(Self { root: abs_root })
    }

    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        Self::resolve(Some(&path.into()))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_layout(&self) -> Result<(), StorageError> {
        create_private_dir(&self.root)?;
        create_private_dir(&self.apps_dir())?;
        create_private_dir(&self.staging_dir())?;
        create_private_dir(&self.candidates_dir())?;
        create_private_dir(&self.locks_dir())?;
        create_private_dir(&self.runs_dir())?;
        Ok(())
    }

    pub fn ensure_app_layout(&self, install_id: &str) -> Result<(), StorageError> {
        self.ensure_layout()?;
        create_private_dir(&self.app_root_dir(install_id)?)?;
        create_private_dir(&self.app_versions_dir(install_id)?)?;
        create_private_dir(&self.app_data_dir(install_id)?)?;
        create_private_dir(&self.app_backups_dir(install_id)?)?;
        Ok(())
    }

    pub fn registry_db_path(&self) -> PathBuf {
        self.root.join("registry.sqlite")
    }

    pub fn apps_dir(&self) -> PathBuf {
        self.root.join("apps")
    }

    pub fn app_root_dir(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(install_id, "install_id")?;
        Ok(self.apps_dir().join(install_id))
    }

    pub fn app_versions_dir(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        Ok(self.app_root_dir(install_id)?.join("versions"))
    }

    pub fn app_version_dir(&self, install_id: &str, digest: &str) -> Result<PathBuf, StorageError> {
        validate_digest_hex(digest)?;
        Ok(self.app_versions_dir(install_id)?.join(digest))
    }

    pub fn app_data_dir(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        Ok(self.app_root_dir(install_id)?.join("data"))
    }

    pub fn app_db_path(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        Ok(self.app_data_dir(install_id)?.join("app.sqlite"))
    }

    pub fn app_backups_dir(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        Ok(self.app_root_dir(install_id)?.join("backups"))
    }

    pub fn app_backup_path(
        &self,
        install_id: &str,
        checkpoint_id: &str,
    ) -> Result<PathBuf, StorageError> {
        validate_safe_id(checkpoint_id, "checkpoint_id")?;
        Ok(self
            .app_backups_dir(install_id)?
            .join(format!("{checkpoint_id}.sqlite")))
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    pub fn candidates_dir(&self) -> PathBuf {
        self.root.join("candidates")
    }

    pub fn candidate_dir(&self, candidate_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(candidate_id, "candidate_id")?;
        Ok(self.candidates_dir().join(candidate_id))
    }

    pub fn staging_txn_dir(&self, txn_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(txn_id, "txn_id")?;
        Ok(self.staging_dir().join(txn_id))
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    pub fn lock_file_path(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(install_id, "install_id")?;
        Ok(self.locks_dir().join(install_id))
    }

    pub fn lock_lease_path(&self, install_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(install_id, "install_id")?;
        Ok(self.locks_dir().join(format!("{install_id}.lease")))
    }

    pub fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    pub fn run_dir(&self, run_id: &str) -> Result<PathBuf, StorageError> {
        validate_safe_id(run_id, "run_id")?;
        Ok(self.runs_dir().join(run_id))
    }
}

pub fn validate_safe_id(id: &str, label: &str) -> Result<(), StorageError> {
    if id.is_empty() || id.len() > 128 {
        return Err(StorageError::InvalidData(format!(
            "{label} must be 1..=128 bytes"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StorageError::InvalidData(format!(
            "{label} '{id}' contains disallowed characters (only [A-Za-z0-9_-] allowed)"
        )));
    }
    Ok(())
}

pub fn validate_digest_hex(digest: &str) -> Result<(), StorageError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StorageError::InvalidData(format!(
            "digest '{digest}' must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

pub fn create_private_dir(path: &Path) -> Result<(), StorageError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)?;
        if meta.is_dir() {
            let perms = fs::Permissions::from_mode(0o700);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}
