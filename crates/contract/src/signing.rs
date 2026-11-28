use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ContractError;
use crate::json_jcs::{canonicalize_jcs_bytes, parse_strict_json, strict_to_serde_value};

pub const PACKAGE_SIGNING_DOMAIN: &[u8] = b"AntropicApps.Package.v1\0";
pub const KEY_ROTATION_SIGNING_DOMAIN: &[u8] = b"AntropicApps.KeyRotation.v1\0";
pub const KEY_ROTATION_FORMAT_VERSION: u32 = 1;

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

pub fn publisher_key_id(pubkey: &[u8; 32]) -> String {
    sha256_hex(pubkey)
}

pub fn sign_package_manifest(
    canonical_manifest_bytes: &[u8],
    signing_key: &SigningKey,
) -> [u8; 64] {
    let mut msg = Vec::with_capacity(PACKAGE_SIGNING_DOMAIN.len() + canonical_manifest_bytes.len());
    msg.extend_from_slice(PACKAGE_SIGNING_DOMAIN);
    msg.extend_from_slice(canonical_manifest_bytes);
    signing_key.sign(&msg).to_bytes()
}

pub fn verify_package_manifest(
    canonical_manifest_bytes: &[u8],
    pubkey_bytes: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), ContractError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| ContractError::InvalidCrypto(format!("invalid Ed25519 public key: {e}")))?;
    let signature = Signature::from_bytes(sig_bytes);
    let mut msg = Vec::with_capacity(PACKAGE_SIGNING_DOMAIN.len() + canonical_manifest_bytes.len());
    msg.extend_from_slice(PACKAGE_SIGNING_DOMAIN);
    msg.extend_from_slice(canonical_manifest_bytes);
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|e| ContractError::InvalidCrypto(format!("manifest signature failed: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyRotationStatement {
    pub format: u32,
    pub app_id: String,
    pub new_key: String,
    pub sequence: u64,
    pub effective_release: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedKeyRotation {
    pub statement: KeyRotationStatement,
    pub app_uuid: Uuid,
    pub new_pubkey: [u8; 32],
    pub new_publisher_key_id: String,
    pub effective_version: semver::Version,
    pub canonical_bytes: Vec<u8>,
}

impl KeyRotationStatement {
    pub fn validate(&self) -> Result<(Uuid, [u8; 32], semver::Version), ContractError> {
        if self.format != KEY_ROTATION_FORMAT_VERSION {
            return Err(ContractError::InvalidKeyRotation(format!(
                "unsupported key rotation format: expected {}, got {}",
                KEY_ROTATION_FORMAT_VERSION, self.format
            )));
        }

        let app_uuid = Uuid::parse_str(&self.app_id)
            .map_err(|e| ContractError::InvalidKeyRotation(format!("invalid appId UUID: {e}")))?;
        if self.app_id != app_uuid.hyphenated().to_string() {
            return Err(ContractError::InvalidKeyRotation(
                "appId must be canonical lowercase hyphenated UUID".to_owned(),
            ));
        }

        if !is_lowercase_hex(&self.new_key, 64) {
            return Err(ContractError::InvalidKeyRotation(
                "newKey must be 64 lowercase hex characters (raw 32-byte Ed25519 public key)"
                    .to_owned(),
            ));
        }
        let decoded = hex::decode(&self.new_key).map_err(|e| {
            ContractError::InvalidKeyRotation(format!("invalid newKey hex encoding: {e}"))
        })?;
        let new_pubkey: [u8; 32] = decoded
            .try_into()
            .map_err(|_| ContractError::InvalidKeyRotation("newKey must be 32 bytes".to_owned()))?;
        VerifyingKey::from_bytes(&new_pubkey).map_err(|e| {
            ContractError::InvalidKeyRotation(format!("newKey is not a valid Ed25519 key: {e}"))
        })?;

        if self.sequence < 1 {
            return Err(ContractError::InvalidKeyRotation(
                "sequence must be >= 1".to_owned(),
            ));
        }

        let effective_version = semver::Version::parse(&self.effective_release).map_err(|e| {
            ContractError::InvalidKeyRotation(format!("invalid effectiveRelease SemVer: {e}"))
        })?;

        Ok((app_uuid, new_pubkey, effective_version))
    }
}

pub fn sign_key_rotation(
    statement: &KeyRotationStatement,
    old_signing_key: &SigningKey,
) -> Result<(Vec<u8>, [u8; 64]), ContractError> {
    let _ = statement.validate()?;
    let json =
        serde_json::to_string(statement).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
    let strict = parse_strict_json(&json)?;
    let canonical_bytes = canonicalize_jcs_bytes(&strict)?;
    let mut msg = Vec::with_capacity(KEY_ROTATION_SIGNING_DOMAIN.len() + canonical_bytes.len());
    msg.extend_from_slice(KEY_ROTATION_SIGNING_DOMAIN);
    msg.extend_from_slice(&canonical_bytes);
    let sig = old_signing_key.sign(&msg).to_bytes();
    Ok((canonical_bytes, sig))
}

pub fn verify_key_rotation(
    raw_json: &str,
    old_pubkey_bytes: &[u8; 32],
    sig_bytes: &[u8; 64],
    expected_app_id: Option<Uuid>,
    last_sequence: Option<u64>,
    target_release: Option<&semver::Version>,
) -> Result<VerifiedKeyRotation, ContractError> {
    let strict = parse_strict_json(raw_json)?;
    let canonical_bytes = canonicalize_jcs_bytes(&strict)?;
    let serde_val = strict_to_serde_value(&strict)?;
    let statement: KeyRotationStatement = serde_json::from_value(serde_val)
        .map_err(|e| ContractError::InvalidKeyRotation(format!("schema error: {e}")))?;
    let (app_uuid, new_pubkey, effective_version) = statement.validate()?;

    let old_key = VerifyingKey::from_bytes(old_pubkey_bytes)
        .map_err(|e| ContractError::InvalidCrypto(format!("invalid old Ed25519 key: {e}")))?;
    let signature = Signature::from_bytes(sig_bytes);
    let mut msg = Vec::with_capacity(KEY_ROTATION_SIGNING_DOMAIN.len() + canonical_bytes.len());
    msg.extend_from_slice(KEY_ROTATION_SIGNING_DOMAIN);
    msg.extend_from_slice(&canonical_bytes);
    old_key.verify_strict(&msg, &signature).map_err(|e| {
        ContractError::InvalidKeyRotation(format!("old-key rotation signature failed: {e}"))
    })?;

    if let Some(expected_app) = expected_app_id
        && app_uuid != expected_app
    {
        return Err(ContractError::InvalidKeyRotation(format!(
            "rotation appId mismatch: expected {expected_app}, got {app_uuid}"
        )));
    }

    if let Some(prev_seq) = last_sequence
        && statement.sequence <= prev_seq
    {
        return Err(ContractError::InvalidKeyRotation(format!(
            "non-monotonic rotation sequence: got {}, must be > {}",
            statement.sequence, prev_seq
        )));
    }

    if let Some(target_ver) = target_release
        && target_ver < &effective_version
    {
        return Err(ContractError::InvalidKeyRotation(format!(
            "target release {target_ver} precedes rotation effectiveRelease {effective_version}"
        )));
    }

    let new_publisher_key_id = publisher_key_id(&new_pubkey);
    Ok(VerifiedKeyRotation {
        statement,
        app_uuid,
        new_pubkey,
        new_publisher_key_id,
        effective_version,
        canonical_bytes,
    })
}

pub(crate) fn is_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
