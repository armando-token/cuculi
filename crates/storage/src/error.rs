use antropic_contract::{DesktopHostError, DesktopHostErrorCode, DesktopHostErrorReason};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("revision conflict: current revision is {current_revision}")]
    RevisionConflict { current_revision: u64 },

    #[error("operation conflict: {0}")]
    OperationConflict(String),

    #[error("disk full: {0}")]
    DiskFull(String),

    #[error("invalid data: {0}")]
    InvalidData(String),

    #[error("numeric overflow: {0}")]
    NumericOverflow(String),

    #[error("database busy: {0}")]
    Busy(String),

    #[error("storage corruption: {0}")]
    Corruption(String),

    #[error("CSV limit exceeded: {0}")]
    CsvLimitExceeded(String),

    #[error("advisory lock held: {0}")]
    LockHeld(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("mutex lock poisoned: {0}")]
    LockPoisoned(String),

    #[error("contract error: {0}")]
    Contract(#[from] antropic_contract::ContractError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

impl StorageError {
    pub fn is_disk_full(&self) -> bool {
        match self {
            Self::DiskFull(_) => true,
            Self::Io(e) => e.raw_os_error() == Some(libc_enospc()),
            Self::Sqlite(rusqlite::Error::SqliteFailure(err, _)) => {
                err.code == rusqlite::ErrorCode::DiskFull
            }
            _ => false,
        }
    }

    pub fn to_desktop_host_error(&self, request_id: &str) -> DesktopHostError {
        let req_id = if request_id.is_empty() {
            "req-storage"
        } else {
            request_id
        };
        match self {
            Self::RevisionConflict { current_revision } => DesktopHostError {
                code: DesktopHostErrorCode::RevisionConflict,
                retryable: true,
                request_id: req_id.to_owned(),
                current_revision: Some(*current_revision),
                reason: None,
                message: Some(self.to_string()),
            },
            Self::OperationConflict(msg) => DesktopHostError {
                code: DesktopHostErrorCode::OperationConflict,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: None,
                message: Some(msg.clone()),
            },
            Self::DiskFull(msg) => DesktopHostError {
                code: DesktopHostErrorCode::StorageError,
                retryable: true,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(DesktopHostErrorReason::DiskFull),
                message: Some(msg.clone()),
            },
            Self::InvalidData(msg)
            | Self::NumericOverflow(msg)
            | Self::CsvLimitExceeded(msg)
            | Self::NotFound(msg) => DesktopHostError {
                code: DesktopHostErrorCode::ValidationError,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(DesktopHostErrorReason::InvalidData),
                message: Some(msg.clone()),
            },
            Self::Contract(err) => {
                let reason = match err {
                    antropic_contract::ContractError::ForbiddenAuthority(_) => {
                        DesktopHostErrorReason::ForbiddenAuthority
                    }
                    antropic_contract::ContractError::UnsupportedSdkMajor { .. }
                    | antropic_contract::ContractError::UnsupportedPackageFormat { .. }
                    | antropic_contract::ContractError::UnsupportedSpecVersion { .. } => {
                        DesktopHostErrorReason::UnsupportedVersion
                    }
                    _ => DesktopHostErrorReason::InvalidData,
                };
                DesktopHostError {
                    code: DesktopHostErrorCode::ValidationError,
                    retryable: false,
                    request_id: req_id.to_owned(),
                    current_revision: None,
                    reason: Some(reason),
                    message: Some(err.to_string()),
                }
            }
            Self::Busy(msg) | Self::LockHeld(msg) => DesktopHostError {
                code: DesktopHostErrorCode::StorageError,
                retryable: true,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: None,
                message: Some(msg.clone()),
            },
            Self::Corruption(msg) | Self::LockPoisoned(msg) => DesktopHostError {
                code: DesktopHostErrorCode::StorageError,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(DesktopHostErrorReason::InvalidData),
                message: Some(msg.clone()),
            },
            Self::Io(err) => {
                let is_full = err.raw_os_error() == Some(libc_enospc());
                DesktopHostError {
                    code: DesktopHostErrorCode::StorageError,
                    retryable: is_full,
                    request_id: req_id.to_owned(),
                    current_revision: None,
                    reason: if is_full {
                        Some(DesktopHostErrorReason::DiskFull)
                    } else {
                        None
                    },
                    message: Some(err.to_string()),
                }
            }
            Self::Sqlite(err) => {
                let is_full = matches!(
                    err,
                    rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull
                );
                let is_busy = matches!(
                    err,
                    rusqlite::Error::SqliteFailure(f, _)
                        if f.code == rusqlite::ErrorCode::DatabaseBusy
                            || f.code == rusqlite::ErrorCode::DatabaseLocked
                );
                DesktopHostError {
                    code: DesktopHostErrorCode::StorageError,
                    retryable: is_full || is_busy,
                    request_id: req_id.to_owned(),
                    current_revision: None,
                    reason: if is_full {
                        Some(DesktopHostErrorReason::DiskFull)
                    } else {
                        None
                    },
                    message: Some(err.to_string()),
                }
            }
        }
    }
}

#[cfg(unix)]
fn libc_enospc() -> i32 {
    28
}

#[cfg(not(unix))]
fn libc_enospc() -> i32 {
    -1
}
