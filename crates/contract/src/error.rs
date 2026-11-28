use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),

    #[error("duplicate JSON key: {0}")]
    DuplicateJsonKey(String),

    #[error("non-finite JSON number")]
    NonFiniteNumber,

    #[error("unsupported package format: expected {expected}, got {actual}")]
    UnsupportedPackageFormat { expected: u32, actual: u32 },

    #[error("unsupported SDK major version: expected {expected}, got {actual}")]
    UnsupportedSdkMajor { expected: u32, actual: u32 },

    #[error("unsupported AppSpec version: expected {expected}, got {actual}")]
    UnsupportedSpecVersion { expected: u32, actual: u32 },

    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    #[error("invalid AppSpec: {0}")]
    InvalidAppSpec(String),

    #[error("invalid DesktopHost payload: {0}")]
    InvalidDesktopHost(String),

    #[error("forbidden authority parameter: {0}")]
    ForbiddenAuthority(String),

    #[error("invalid cryptographic key or signature: {0}")]
    InvalidCrypto(String),

    #[error("key rotation rejected: {0}")]
    InvalidKeyRotation(String),

    #[error("invalid package extension: {0}")]
    InvalidExtension(String),

    #[error("package limit exceeded ({limit}): {detail}")]
    PackageLimitExceeded { limit: &'static str, detail: String },

    #[error("invalid package member path '{path}': {reason}")]
    InvalidMemberPath { path: String, reason: String },

    #[error("disallowed package content '{path}': {reason}")]
    DisallowedContent { path: String, reason: String },

    #[error("invalid image asset '{path}': {reason}")]
    InvalidImage { path: String, reason: String },

    #[error("invalid package archive: {0}")]
    InvalidArchive(String),
}
