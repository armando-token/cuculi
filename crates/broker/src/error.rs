use antropic_contract::{
    ContractError, DesktopHostError, DesktopHostErrorCode, DesktopHostErrorReason,
};
use antropic_storage::StorageError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("validation error ({reason:?}): {message}")]
    Validation {
        reason: DesktopHostErrorReason,
        message: String,
    },

    #[error("forbidden authority parameter: {key}")]
    ForbiddenAuthority { key: String },

    #[error("operation conflict: {message}")]
    OperationConflict { message: String },

    #[error("revision conflict (currentRevision={current_revision}): {message}")]
    RevisionConflict {
        current_revision: u64,
        message: String,
    },

    #[error("capability unavailable ({reason:?}): {message}")]
    CapabilityUnavailable {
        reason: DesktopHostErrorReason,
        message: String,
    },

    #[error("budget insufficient ({reason:?}): {message}")]
    BudgetInsufficient {
        reason: DesktopHostErrorReason,
        message: String,
    },

    #[error("storage error: {message}")]
    Storage {
        reason: Option<DesktopHostErrorReason>,
        retryable: bool,
        message: String,
    },
}

impl BrokerError {
    pub fn invalid_data(message: impl Into<String>) -> Self {
        Self::Validation {
            reason: DesktopHostErrorReason::InvalidData,
            message: message.into(),
        }
    }

    pub fn capability_unavailable(
        reason: DesktopHostErrorReason,
        message: impl Into<String>,
    ) -> Self {
        Self::CapabilityUnavailable {
            reason,
            message: message.into(),
        }
    }

    pub fn to_desktop_host_error(&self, request_id: &str) -> DesktopHostError {
        let req_id = if request_id.is_empty() {
            "req-broker"
        } else {
            request_id
        };
        let err = match self {
            Self::Validation { reason, message } => DesktopHostError {
                code: DesktopHostErrorCode::ValidationError,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(*reason),
                message: Some(message.clone()),
            },
            Self::ForbiddenAuthority { key } => DesktopHostError {
                code: DesktopHostErrorCode::ValidationError,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(DesktopHostErrorReason::ForbiddenAuthority),
                message: Some(format!("guest payload cannot supply authority key '{key}'")),
            },
            Self::OperationConflict { message } => DesktopHostError {
                code: DesktopHostErrorCode::OperationConflict,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: None,
                message: Some(message.clone()),
            },
            Self::RevisionConflict {
                current_revision,
                message,
            } => DesktopHostError {
                code: DesktopHostErrorCode::RevisionConflict,
                retryable: true,
                request_id: req_id.to_owned(),
                current_revision: Some(*current_revision),
                reason: None,
                message: Some(message.clone()),
            },
            Self::CapabilityUnavailable { reason, message } => DesktopHostError {
                code: DesktopHostErrorCode::CapabilityUnavailable,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(*reason),
                message: Some(message.clone()),
            },
            Self::BudgetInsufficient { reason, message } => DesktopHostError {
                code: DesktopHostErrorCode::BudgetInsufficient,
                retryable: false,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: Some(*reason),
                message: Some(message.clone()),
            },
            Self::Storage {
                reason,
                retryable,
                message,
            } => DesktopHostError {
                code: DesktopHostErrorCode::StorageError,
                retryable: *retryable,
                request_id: req_id.to_owned(),
                current_revision: None,
                reason: *reason,
                message: Some(message.clone()),
            },
        };
        debug_assert!(err.validate().is_ok());
        err
    }
}

impl From<ContractError> for BrokerError {
    fn from(err: ContractError) -> Self {
        match err {
            ContractError::ForbiddenAuthority(key) => Self::ForbiddenAuthority { key },
            ContractError::UnsupportedSdkMajor { .. }
            | ContractError::UnsupportedPackageFormat { .. }
            | ContractError::UnsupportedSpecVersion { .. } => Self::Validation {
                reason: DesktopHostErrorReason::UnsupportedVersion,
                message: err.to_string(),
            },
            other => Self::Validation {
                reason: DesktopHostErrorReason::InvalidData,
                message: other.to_string(),
            },
        }
    }
}

impl From<StorageError> for BrokerError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::RevisionConflict { current_revision } => Self::RevisionConflict {
                current_revision,
                message: format!("revision conflict: current revision is {current_revision}"),
            },
            StorageError::OperationConflict(message) => Self::OperationConflict { message },
            StorageError::DiskFull(message) => Self::Storage {
                reason: Some(DesktopHostErrorReason::DiskFull),
                retryable: true,
                message,
            },
            StorageError::InvalidData(message)
            | StorageError::NumericOverflow(message)
            | StorageError::CsvLimitExceeded(message)
            | StorageError::NotFound(message) => Self::Validation {
                reason: DesktopHostErrorReason::InvalidData,
                message,
            },
            StorageError::Contract(c) => Self::from(c),
            StorageError::Busy(message) | StorageError::LockHeld(message) => Self::Storage {
                reason: None,
                retryable: true,
                message,
            },
            StorageError::Corruption(message) | StorageError::LockPoisoned(message) => {
                Self::Storage {
                    reason: Some(DesktopHostErrorReason::InvalidData),
                    retryable: false,
                    message,
                }
            }
            StorageError::Io(_) | StorageError::Sqlite(_) => {
                let d = err.to_desktop_host_error("req-storage");
                Self::Storage {
                    reason: d.reason,
                    retryable: d.retryable,
                    message: d.message.unwrap_or_else(|| err.to_string()),
                }
            }
        }
    }
}

impl From<std::io::Error> for BrokerError {
    fn from(err: std::io::Error) -> Self {
        Self::from(StorageError::Io(err))
    }
}
