use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use antropic_contract::DesktopHostErrorReason;
use nix::sys::statvfs::statvfs;

use crate::error::BrokerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerOp {
    Import,
    Export,
}

#[derive(Debug, Clone)]
pub struct PickerHandle {
    pub handle_id: String,
    pub install_id: String,
    pub op: PickerOp,
    pub raw_path: PathBuf,
    pub canonical_path: PathBuf,
    pub expected_dev_ino: Option<(u64, u64)>,
    pub parent_dev_ino: (u64, u64),
    pub grant_epoch: u64,
    pub consumed: bool,
    pub stale: bool,
}

const SENSITIVE_OS_PREFIXES: &[&str] = &[
    "/System",
    "/Library",
    "/etc",
    "/private/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/dev",
    "/proc",
    "/private/var/db",
    "/private/var/root",
    "/var/root",
    "/cores",
];

const SENSITIVE_HOME_REL_PREFIXES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".config/gh",
    ".antropic",
    "Library/Keychains",
    "Library/Cookies",
    "Library/Safari",
    "Library/Mail",
    "Library/Messages",
    "Library/Preferences",
    "Library/Application Support/AntropicApps",
];

const BUNDLE_DIR_EXTENSIONS: &[&str] = &[
    ".app",
    ".scptd",
    ".workflow",
    ".action",
    ".framework",
    ".bundle",
    ".kext",
    ".plugin",
];

const EXECUTABLE_EXPORT_EXTENSIONS: &[&str] = &[
    ".app",
    ".sh",
    ".command",
    ".dmg",
    ".pkg",
    ".mpkg",
    ".scpt",
    ".applescript",
    ".osa",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".exe",
    ".msi",
    ".dylib",
    ".so",
    ".dll",
    ".node",
    ".wasm",
    ".py",
    ".rb",
    ".pl",
    ".jar",
    ".oap",
    ".gapp",
    ".genapp",
    ".deskpkg",
    ".sqlite",
    ".db",
];

pub fn is_sensitive_path(path: &Path, data_root: &Path, home: Option<&Path>) -> bool {
    let abs = if path.is_absolute() {
        normalize_lexical(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        normalize_lexical(&cwd.join(path))
    } else {
        normalize_lexical(path)
    };

    let mut check_paths = vec![abs.clone()];
    if let Ok(canon) = fs::canonicalize(&abs) {
        check_paths.push(canon);
    } else if let Some(parent) = abs.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && let Some(name) = abs.file_name()
    {
        check_paths.push(canon_parent.join(name));
    }

    let canon_data_root = fs::canonicalize(data_root).unwrap_or_else(|_| data_root.to_path_buf());
    let canon_home = home.map(|h| fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));

    for candidate in &check_paths {
        if candidate == Path::new("/") {
            return true;
        }
        if candidate.starts_with(data_root) || candidate.starts_with(&canon_data_root) {
            return true;
        }
        for prefix in SENSITIVE_OS_PREFIXES {
            if candidate.starts_with(Path::new(prefix)) {
                return true;
            }
        }
        if let Some(h) = home {
            if candidate == h {
                return true;
            }
            for rel in SENSITIVE_HOME_REL_PREFIXES {
                if candidate.starts_with(h.join(rel)) {
                    return true;
                }
            }
        }
        if let Some(ref ch) = canon_home {
            if candidate == ch {
                return true;
            }
            for rel in SENSITIVE_HOME_REL_PREFIXES {
                if candidate.starts_with(ch.join(rel)) {
                    return true;
                }
            }
        }
    }

    false
}

pub fn validate_export_destination(path: &Path) -> Result<(), BrokerError> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let lower = seg.to_string_lossy().to_ascii_lowercase();
            for ext in BUNDLE_DIR_EXTENSIONS {
                if lower.ends_with(ext) {
                    return Err(BrokerError::Validation {
                        reason: DesktopHostErrorReason::InvalidData,
                        message: format!(
                            "export destination cannot target or traverse bundle '{lower}'"
                        ),
                    });
                }
            }
        }
    }

    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| BrokerError::invalid_data("export path must include a filename"))?;
    let lower_name = file_name.to_ascii_lowercase();
    for ext in EXECUTABLE_EXPORT_EXTENSIONS {
        if lower_name.ends_with(ext) {
            return Err(BrokerError::Validation {
                reason: DesktopHostErrorReason::InvalidData,
                message: format!("refusing executable/restricted export extension '{ext}'"),
            });
        }
    }
    Ok(())
}

pub fn issue_import_handle(
    install_id: &str,
    raw_path: &Path,
    data_root: &Path,
    home: Option<&Path>,
    grant_epoch: u64,
) -> Result<PickerHandle, BrokerError> {
    validate_raw_path_syntax(raw_path)?;
    let meta = fs::symlink_metadata(raw_path).map_err(|e| {
        BrokerError::invalid_data(format!(
            "cannot access selected import path '{}': {e}",
            raw_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: format!(
                "symlinks are forbidden for import: '{}'",
                raw_path.display()
            ),
        });
    }
    if !meta.file_type().is_file() {
        return Err(BrokerError::invalid_data(format!(
            "selected import path '{}' is not a regular file",
            raw_path.display()
        )));
    }

    let canonical_path = fs::canonicalize(raw_path)?;
    if is_sensitive_path(raw_path, data_root, home)
        || is_sensitive_path(&canonical_path, data_root, home)
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: format!(
                "access to sensitive path '{}' is denied",
                raw_path.display()
            ),
        });
    }

    let parent = canonical_path
        .parent()
        .ok_or_else(|| BrokerError::invalid_data("import path has no parent directory"))?;
    let parent_meta = fs::metadata(parent)?;
    let canon_meta = fs::metadata(&canonical_path)?;

    Ok(PickerHandle {
        handle_id: format!("pick-in-{}", uuid::Uuid::new_v4()),
        install_id: install_id.to_owned(),
        op: PickerOp::Import,
        raw_path: raw_path.to_path_buf(),
        canonical_path,
        expected_dev_ino: Some((canon_meta.dev(), canon_meta.ino())),
        parent_dev_ino: (parent_meta.dev(), parent_meta.ino()),
        grant_epoch,
        consumed: false,
        stale: false,
    })
}

pub fn open_import_handle(
    handle: &mut PickerHandle,
    current_grant_epoch: u64,
) -> Result<File, BrokerError> {
    if handle.op != PickerOp::Import {
        return Err(BrokerError::invalid_data("picker handle is not for import"));
    }
    if handle.stale || handle.consumed {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::ConsentExpired,
            message: "picker handle is stale or already consumed".to_owned(),
        });
    }
    if handle.grant_epoch != current_grant_epoch {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: "grant epoch changed since picker selection".to_owned(),
        });
    }
    handle.consumed = true;

    let lmeta = fs::symlink_metadata(&handle.raw_path)?;
    if lmeta.file_type().is_symlink() {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: "symlink substitution detected before open".to_owned(),
        });
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&handle.raw_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                BrokerError::Validation {
                    reason: DesktopHostErrorReason::InvalidData,
                    message: "kernel O_NOFOLLOW rejected symlink at import target".to_owned(),
                }
            } else {
                BrokerError::from(e)
            }
        })?;

    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(BrokerError::invalid_data(
            "opened target is not a regular file",
        ));
    }
    if let Some((exp_dev, exp_ino)) = handle.expected_dev_ino
        && (opened_meta.dev(), opened_meta.ino()) != (exp_dev, exp_ino)
    {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: "TOCTOU violation: selected file was replaced before open".to_owned(),
        });
    }
    let now_canon = fs::canonicalize(&handle.raw_path)?;
    if now_canon != handle.canonical_path {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: "TOCTOU violation: canonical path changed before open".to_owned(),
        });
    }

    Ok(file)
}

pub fn issue_export_handle(
    install_id: &str,
    raw_path: &Path,
    data_root: &Path,
    home: Option<&Path>,
    grant_epoch: u64,
    stale_handle_id: Option<&str>,
) -> Result<PickerHandle, BrokerError> {
    if let Some(stale_id) = stale_handle_id
        && !stale_id.is_empty()
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::ConsentExpired,
            message: format!("export picker handle '{stale_id}' is stale or already consumed"),
        });
    }

    validate_raw_path_syntax(raw_path)?;
    validate_export_destination(raw_path)?;

    if let Ok(lmeta) = fs::symlink_metadata(raw_path)
        && lmeta.file_type().is_symlink()
    {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: format!("export target '{}' is a symlink", raw_path.display()),
        });
    }

    let parent = raw_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        BrokerError::invalid_data(format!(
            "export parent directory '{}' does not exist: {e}",
            parent.display()
        ))
    })?;
    let file_name = raw_path
        .file_name()
        .ok_or_else(|| BrokerError::invalid_data("export path must have a file name"))?;
    let canonical_path = canon_parent.join(file_name);

    validate_export_destination(&canonical_path)?;
    if is_sensitive_path(raw_path, data_root, home)
        || is_sensitive_path(&canonical_path, data_root, home)
    {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: format!(
                "export to sensitive path '{}' is denied",
                raw_path.display()
            ),
        });
    }

    let parent_meta = fs::metadata(&canon_parent)?;
    Ok(PickerHandle {
        handle_id: format!("pick-out-{}", uuid::Uuid::new_v4()),
        install_id: install_id.to_owned(),
        op: PickerOp::Export,
        raw_path: raw_path.to_path_buf(),
        canonical_path,
        expected_dev_ino: None,
        parent_dev_ino: (parent_meta.dev(), parent_meta.ino()),
        grant_epoch,
        consumed: false,
        stale: false,
    })
}

pub fn open_export_handle(
    handle: &mut PickerHandle,
    current_grant_epoch: u64,
    required_free_bytes: u64,
) -> Result<File, BrokerError> {
    if handle.op != PickerOp::Export {
        return Err(BrokerError::invalid_data("picker handle is not for export"));
    }
    if handle.stale || handle.consumed {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::ConsentExpired,
            message: "export picker handle is stale or already consumed".to_owned(),
        });
    }
    if handle.grant_epoch != current_grant_epoch {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::CapabilityRevoked,
            message: "grant epoch changed since export picker selection".to_owned(),
        });
    }
    handle.consumed = true;

    let parent = handle
        .canonical_path
        .parent()
        .ok_or_else(|| BrokerError::invalid_data("missing parent for export handle"))?;
    let vfs = statvfs(parent).map_err(|e| BrokerError::Storage {
        reason: None,
        retryable: false,
        message: format!("statvfs failed for '{}': {e}", parent.display()),
    })?;
    let avail_bytes = u64::from(vfs.blocks_available()) * vfs.fragment_size();
    if avail_bytes < required_free_bytes {
        return Err(BrokerError::Storage {
            reason: Some(DesktopHostErrorReason::DiskFull),
            retryable: true,
            message: format!(
                "insufficient disk space for export: {avail_bytes} bytes available, need {required_free_bytes}"
            ),
        });
    }

    if let Ok(lmeta) = fs::symlink_metadata(&handle.raw_path)
        && lmeta.file_type().is_symlink()
    {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: "symlink detected at export destination".to_owned(),
        });
    }

    let canon_parent_now = fs::canonicalize(
        handle
            .raw_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    let parent_meta_now = fs::metadata(&canon_parent_now)?;
    if (parent_meta_now.dev(), parent_meta_now.ino()) != handle.parent_dev_ino {
        return Err(BrokerError::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: "TOCTOU violation: export parent directory changed before open".to_owned(),
        });
    }

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&handle.raw_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                BrokerError::Validation {
                    reason: DesktopHostErrorReason::InvalidData,
                    message: "kernel O_NOFOLLOW rejected symlink at export target".to_owned(),
                }
            } else {
                BrokerError::from(e)
            }
        })?;

    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(BrokerError::invalid_data(
            "export target is not a regular file",
        ));
    }

    Ok(file)
}

fn validate_raw_path_syntax(path: &Path) -> Result<(), BrokerError> {
    let s = path.to_string_lossy();
    if s.is_empty() || s.contains('\0') {
        return Err(BrokerError::invalid_data(
            "path cannot be empty or contain NUL",
        ));
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}
