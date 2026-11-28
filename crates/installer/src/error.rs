use antropic_broker::BrokerError;
use antropic_contract::ContractError;
use antropic_storage::StorageError;
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InstallerError {
    #[error("VALIDATION_ERROR: {0}")]
    InvalidInput(String),

    #[error("INVALID_PACKAGE: {0}")]
    InvalidPackage(String),

    #[error("USER_REJECTED: {0}")]
    UserRejected(String),

    #[error("APPROVAL_REQUIRED: {0}")]
    ApprovalRequired(String),

    #[error("PUBLISHER_KEY_MISMATCH: {0}")]
    PublisherKeyMismatch(String),

    #[error("KEY_ROTATION_INVALID: {0}")]
    KeyRotationInvalid(String),

    #[error("DIGEST_BLOCKED: {0}")]
    DigestBlocked(String),

    #[error("COMPATIBILITY_ERROR: {0}")]
    HostCompatibility(String),

    #[error("DISK_SPACE_INSUFFICIENT: {0}")]
    DiskSpaceInsufficient(String),

    #[error("STORAGE_CEILING_CONFLICT: {0}")]
    StorageCeilingConflict(String),

    #[error("LOCK_HELD: {0}")]
    LockHeld(String),

    #[error("SESSION_ACTIVE: {0}")]
    SessionActive(String),

    #[error("COMPATIBILITY_FAILED: {0}")]
    CompatibilityFailed(String),

    #[error("PROBATION_FAILED: {0}")]
    ProbationFailed(String),

    #[error("CAS_CONFLICT: {0}")]
    CasConflict(String),

    #[error("READ_ONLY_RECOVERY: {0}")]
    ReadOnlyRecovery(String),

    #[error("CANARY_LEAK_DETECTED: {0}")]
    CanaryLeakDetected(String),

    #[error("KEYCHAIN_LOCKED: {0}")]
    KeychainLocked(String),

    #[error("PAUSED_AT_STATE: {0}")]
    PausedAtState(String),

    #[error("NOT_FOUND: {0}")]
    NotFound(String),

    #[error("STORAGE_ERROR: {0}")]
    Storage(#[from] StorageError),

    #[error("SQLITE_ERROR: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("BROKER_ERROR: {0}")]
    Broker(#[from] BrokerError),

    #[error("CONTRACT_ERROR: {0}")]
    Contract(#[from] ContractError),

    #[error("IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
}

impl InstallerError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "VALIDATION_ERROR",
            Self::InvalidPackage(_) => "INVALID_PACKAGE",
            Self::UserRejected(_) => "USER_REJECTED",
            Self::ApprovalRequired(_) => "APPROVAL_REQUIRED",
            Self::PublisherKeyMismatch(_) => "PUBLISHER_KEY_MISMATCH",
            Self::KeyRotationInvalid(_) => "KEY_ROTATION_INVALID",
            Self::DigestBlocked(_) => "DIGEST_BLOCKED",
            Self::HostCompatibility(_) => "COMPATIBILITY_ERROR",
            Self::DiskSpaceInsufficient(_) => "DISK_SPACE_INSUFFICIENT",
            Self::StorageCeilingConflict(_) => "STORAGE_CEILING_CONFLICT",
            Self::LockHeld(_) => "LOCK_HELD",
            Self::SessionActive(_) => "SESSION_ACTIVE",
            Self::CompatibilityFailed(_) => "COMPATIBILITY_FAILED",
            Self::ProbationFailed(_) => "PROBATION_FAILED",
            Self::CasConflict(_) => "CAS_CONFLICT",
            Self::ReadOnlyRecovery(_) => "READ_ONLY_RECOVERY",
            Self::CanaryLeakDetected(_) => "CANARY_LEAK_DETECTED",
            Self::KeychainLocked(_) => "KEYCHAIN_LOCKED",
            Self::PausedAtState(_) => "PAUSED_AT_STATE",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Storage(StorageError::DiskFull(_)) => "DISK_SPACE_INSUFFICIENT",
            Self::Storage(StorageError::LockHeld(_)) => "LOCK_HELD",
            Self::Storage(_) | Self::Sqlite(_) => "STORAGE_ERROR",
            Self::Broker(_) => "BROKER_ERROR",
            Self::Contract(_) => "CONTRACT_ERROR",
            Self::Io(_) => "IO_ERROR",
        }
    }

    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::LockHeld(_)
                | Self::SessionActive(_)
                | Self::DiskSpaceInsufficient(_)
                | Self::StorageCeilingConflict(_)
                | Self::Storage(
                    StorageError::Busy(_) | StorageError::LockHeld(_) | StorageError::DiskFull(_)
                )
        )
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidInput(_) | Self::InvalidPackage(_) | Self::Contract(_) => 2,
            Self::UserRejected(_) => 3,
            Self::ApprovalRequired(_) => 4,
            Self::PublisherKeyMismatch(_) => 5,
            Self::KeyRotationInvalid(_) => 6,
            Self::DigestBlocked(_) => 7,
            Self::HostCompatibility(_) | Self::CompatibilityFailed(_) => 8,
            Self::DiskSpaceInsufficient(_) => 9,
            Self::StorageCeilingConflict(_) => 10,
            Self::LockHeld(_) | Self::SessionActive(_) => 11,
            Self::ProbationFailed(_) => 12,
            Self::CasConflict(_) => 13,
            Self::ReadOnlyRecovery(_) => 14,
            Self::CanaryLeakDetected(_) => 15,
            Self::KeychainLocked(_) => 16,
            Self::PausedAtState(_) => 17,
            Self::NotFound(_) => 18,
            Self::Storage(_) | Self::Sqlite(_) | Self::Broker(_) | Self::Io(_) => 1,
        }
    }

    pub fn to_error_json(&self, request_id: &str) -> Value {
        let mut obj = json!({
            "ok": false,
            "code": self.code(),
            "retryable": self.retryable(),
            "requestId": request_id,
            "reason": self.code(),
            "message": self.to_string(),
        });
        if matches!(self, Self::ReadOnlyRecovery(_))
            && let Some(map) = obj.as_object_mut()
        {
            map.insert(
                "mode".to_owned(),
                Value::String("READ_ONLY_RECOVERY".to_owned()),
            );
        }
        obj
    }
}
