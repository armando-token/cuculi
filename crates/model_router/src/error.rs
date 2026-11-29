use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouterErrorCode {
    ValidationError,
    CapabilityUnavailable,
    BudgetInsufficient,
    StorageError,
    SettingsRepair,
    SchemaError,
    LocalOnlyBlocked,
    CasConflict,
    RepeatFailure,
    ConsentChanged,
    MaxAttempts,
    EmptyDiff,
    DisallowedPath,
    UnsupportedCapability,
    ProviderError,
}

impl RouterErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ValidationError => "VALIDATION_ERROR",
            Self::CapabilityUnavailable => "CAPABILITY_UNAVAILABLE",
            Self::BudgetInsufficient => "BUDGET_INSUFFICIENT",
            Self::StorageError => "STORAGE_ERROR",
            Self::SettingsRepair => "SETTINGS_REPAIR",
            Self::SchemaError => "SCHEMA_ERROR",
            Self::LocalOnlyBlocked => "LOCAL_ONLY_BLOCKED",
            Self::CasConflict => "CAS_CONFLICT",
            Self::RepeatFailure => "REPEAT_FAILURE",
            Self::ConsentChanged => "CONSENT_CHANGED",
            Self::MaxAttempts => "MAX_ATTEMPTS",
            Self::EmptyDiff => "EMPTY_DIFF",
            Self::DisallowedPath => "DISALLOWED_PATH",
            Self::UnsupportedCapability => "UNSUPPORTED_CAPABILITY",
            Self::ProviderError => "PROVIDER_ERROR",
        }
    }
}

#[derive(Debug)]
pub struct RouterErrorDetails {
    pub code: RouterErrorCode,
    pub retryable: bool,
    pub reason: Option<String>,
    pub error_category: Option<String>,
    pub disposition: Option<String>,
    pub canceled: Option<bool>,
    pub reservation_held: Option<bool>,
    pub verification_status: Option<String>,
    pub billed_usage: Option<crate::providers::RawUsageCounts>,
    pub message: String,
}

#[derive(Debug, Error)]
#[error("{}", .0.message)]
pub struct RouterError(pub Box<RouterErrorDetails>);

impl RouterError {
    pub fn new(code: RouterErrorCode, message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code,
            retryable: false,
            reason: None,
            error_category: None,
            disposition: None,
            canceled: None,
            reservation_held: None,
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(RouterErrorCode::ValidationError, message)
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::new(RouterErrorCode::StorageError, message)
    }

    pub fn budget_insufficient(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::BudgetInsufficient,
            retryable: false,
            reason: Some("BUDGET_INSUFFICIENT".to_owned()),
            error_category: None,
            disposition: Some("BLOCKED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn blocked_unpriced(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::ValidationError,
            retryable: false,
            reason: Some("UNPRICED_MODEL".to_owned()),
            error_category: None,
            disposition: Some("BLOCKED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn settings_repair(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::SettingsRepair,
            retryable: false,
            reason: Some("AUTH_FAILED".to_owned()),
            error_category: Some("SETTINGS_REPAIR".to_owned()),
            disposition: Some("BLOCKED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn schema_error(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::SchemaError,
            retryable: false,
            reason: Some("SCHEMA_INVALID".to_owned()),
            error_category: Some("SCHEMA_ERROR".to_owned()),
            disposition: Some("REJECTED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn stream_canceled(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::ValidationError,
            retryable: false,
            reason: Some("STREAM_CANCELED".to_owned()),
            error_category: None,
            disposition: Some("CANCELED".to_owned()),
            canceled: Some(true),
            reservation_held: Some(true),
            verification_status: None,
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn local_only_unverified(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::CapabilityUnavailable,
            retryable: false,
            reason: Some("OFFLINE".to_owned()),
            error_category: None,
            disposition: Some("BLOCKED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: Some("unverified".to_owned()),
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn local_only_blocked(message: impl Into<String>) -> Self {
        Self(Box::new(RouterErrorDetails {
            code: RouterErrorCode::LocalOnlyBlocked,
            retryable: false,
            reason: Some("OFFLINE".to_owned()),
            error_category: None,
            disposition: Some("BLOCKED".to_owned()),
            canceled: None,
            reservation_held: None,
            verification_status: Some("unverified".to_owned()),
            billed_usage: None,
            message: message.into(),
        }))
    }

    pub fn with_retryable(mut self, val: bool) -> Self {
        self.0.retryable = val;
        self
    }

    pub fn with_reason(mut self, r: impl Into<String>) -> Self {
        self.0.reason = Some(r.into());
        self
    }

    pub fn with_billed_usage(mut self, usage: Option<crate::providers::RawUsageCounts>) -> Self {
        self.0.billed_usage = usage;
        self
    }

    pub fn code(&self) -> RouterErrorCode {
        self.0.code
    }

    pub fn is_canceled(&self) -> bool {
        self.0.canceled == Some(true)
    }

    pub fn to_error_json(&self, request_id: Option<&str>) -> Value {
        let req_id = request_id
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("req-{}", Uuid::new_v4()));

        let d = &self.0;
        let mut map = Map::new();
        map.insert("ok".to_owned(), Value::Bool(false));
        map.insert("code".to_owned(), Value::String(d.code.as_str().to_owned()));
        map.insert("retryable".to_owned(), Value::Bool(d.retryable));
        map.insert("requestId".to_owned(), Value::String(req_id));
        if let Some(ref r) = d.reason {
            map.insert("reason".to_owned(), Value::String(r.clone()));
        }
        if let Some(ref ec) = d.error_category {
            map.insert("errorCategory".to_owned(), Value::String(ec.clone()));
        }
        if let Some(ref disp) = d.disposition {
            map.insert("disposition".to_owned(), Value::String(disp.clone()));
        }
        if let Some(c) = d.canceled {
            map.insert("canceled".to_owned(), Value::Bool(c));
        }
        if let Some(rh) = d.reservation_held {
            map.insert("reservationHeld".to_owned(), Value::Bool(rh));
        }
        if let Some(ref vs) = d.verification_status {
            map.insert("verificationStatus".to_owned(), Value::String(vs.clone()));
        }
        map.insert("message".to_owned(), Value::String(d.message.clone()));
        Value::Object(map)
    }
}

impl From<antropic_contract::ContractError> for RouterError {
    fn from(err: antropic_contract::ContractError) -> Self {
        Self::validation(err.to_string())
    }
}

impl From<antropic_storage::StorageError> for RouterError {
    fn from(err: antropic_storage::StorageError) -> Self {
        Self::storage(err.to_string())
    }
}

fn desktop_reason_str(reason: antropic_contract::DesktopHostErrorReason) -> &'static str {
    use antropic_contract::DesktopHostErrorReason as R;
    match reason {
        R::Offline => "OFFLINE",
        R::UserDenied => "USER_DENIED",
        R::ConsentExpired => "CONSENT_EXPIRED",
        R::ModelMissing => "MODEL_MISSING",
        R::CapabilityRevoked => "CAPABILITY_REVOKED",
        R::QuotaExceeded => "QUOTA_EXCEEDED",
        R::DiskFull => "DISK_FULL",
        R::InvalidData => "INVALID_DATA",
        R::ForbiddenAuthority => "FORBIDDEN_AUTHORITY",
        R::UnsupportedVersion => "UNSUPPORTED_VERSION",
    }
}

impl From<antropic_broker::BrokerError> for RouterError {
    fn from(err: antropic_broker::BrokerError) -> Self {
        use antropic_broker::BrokerError as B;
        match err {
            B::CapabilityUnavailable { reason, message } => Self(Box::new(RouterErrorDetails {
                code: RouterErrorCode::CapabilityUnavailable,
                retryable: false,
                reason: Some(desktop_reason_str(reason).to_owned()),
                error_category: Some("CAPABILITY_UNAVAILABLE".to_owned()),
                disposition: Some("BLOCKED".to_owned()),
                canceled: None,
                reservation_held: None,
                verification_status: None,
                billed_usage: None,
                message,
            })),
            B::BudgetInsufficient { reason, message } => {
                Self::budget_insufficient(message).with_reason(desktop_reason_str(reason))
            }
            B::Storage {
                retryable, message, ..
            } => Self::storage(message).with_retryable(retryable),
            B::OperationConflict { message } => Self::new(RouterErrorCode::CasConflict, message),
            B::RevisionConflict { message, .. } => {
                Self::new(RouterErrorCode::CasConflict, message).with_retryable(true)
            }
            B::Validation { reason, message } => {
                Self::validation(message).with_reason(desktop_reason_str(reason))
            }
            B::ForbiddenAuthority { key } => {
                Self::validation(format!("guest payload cannot supply authority key '{key}'"))
                    .with_reason("FORBIDDEN_AUTHORITY")
            }
        }
    }
}

impl From<rusqlite::Error> for RouterError {
    fn from(err: rusqlite::Error) -> Self {
        Self::storage(err.to_string())
    }
}

impl From<std::io::Error> for RouterError {
    fn from(err: std::io::Error) -> Self {
        Self::storage(err.to_string())
    }
}
