use std::fs;
use std::path::Path;

use antropic_contract::{VerifiedKeyRotation, VerifiedPackage, verify_key_rotation};
use antropic_storage::InstallRecord;
use serde::Deserialize;
use uuid::Uuid;

use crate::db::{InstallerRegistry, PublisherRotationRecord, utc_now_rfc3339};
use crate::error::InstallerError;

#[derive(Debug, Clone)]
pub enum TrustDecision {
    FirstImport {
        install_id: String,
    },
    RebindRetained {
        install_id: String,
    },
    SamePublisherUpdate {
        install_id: String,
        old_digest: String,
    },
    KeyRotatedUpdate {
        install_id: String,
        old_digest: String,
        rotation: Box<PublisherRotationRecord>,
    },
    ForkedNewInstall {
        install_id: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TrustOptions<'a> {
    pub requested_install_id: Option<&'a str>,
    pub approve: bool,
    pub reject: bool,
    pub non_interactive: bool,
    pub fork: bool,
    pub rebind_retained_data: bool,
    pub rotation_proof_path: Option<&'a Path>,
    pub confirm_rotation: bool,
}

#[derive(Debug, Deserialize)]
struct RotationProofFile {
    statement: serde_json::Value,
    signature_ed25519_hex: String,
}

pub fn resolve_install_trust(
    reg: &InstallerRegistry,
    pkg: &VerifiedPackage,
    opts: &TrustOptions<'_>,
) -> Result<TrustDecision, InstallerError> {
    if opts.reject {
        return Err(InstallerError::UserRejected(
            "user rejected package import".to_owned(),
        ));
    }

    if opts.fork {
        if opts.non_interactive && !opts.approve {
            return Err(InstallerError::ApprovalRequired(
                "APPROVAL_REQUIRED: explicit user approval required to fork package".to_owned(),
            ));
        }
        let new_iid = match opts.requested_install_id {
            Some(req_id) => {
                if reg.get_install(req_id)?.is_some() {
                    Uuid::new_v4().hyphenated().to_string()
                } else {
                    req_id.to_owned()
                }
            }
            None => Uuid::new_v4().hyphenated().to_string(),
        };
        return Ok(TrustDecision::ForkedNewInstall {
            install_id: new_iid,
        });
    }

    // Check if an explicit --install-id already exists
    let target_existing: Option<InstallRecord> = if let Some(req_id) = opts.requested_install_id {
        reg.get_install(req_id)?
    } else {
        // Otherwise look up existing non-uninstalled install sharing the same appId
        reg.find_installs_by_app_id(&pkg.manifest.app_id)?
            .into_iter()
            .find(|r| r.install_state != "UNINSTALLED" && r.active_digest.is_some())
    };

    let Some(existing) = target_existing else {
        if opts.non_interactive && !opts.approve {
            return Err(InstallerError::ApprovalRequired(
                "APPROVAL_REQUIRED: first import of unknown publisher requires explicit approval"
                    .to_owned(),
            ));
        }
        let iid = opts
            .requested_install_id
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().hyphenated().to_string());
        return Ok(TrustDecision::FirstImport { install_id: iid });
    };

    if existing.install_state == "UNINSTALLED" {
        if !opts.rebind_retained_data && opts.non_interactive && !opts.approve {
            return Err(InstallerError::ApprovalRequired(
                "APPROVAL_REQUIRED: explicit approval required to reinstall".to_owned(),
            ));
        }
        return verify_existing_publisher_or_rotation(reg, &existing, pkg, opts, true);
    }

    verify_existing_publisher_or_rotation(reg, &existing, pkg, opts, false)
}

pub fn resolve_update_trust(
    reg: &InstallerRegistry,
    install: &InstallRecord,
    pkg: &VerifiedPackage,
    rotation_proof_path: Option<&Path>,
    confirm_rotation: bool,
) -> Result<TrustDecision, InstallerError> {
    let opts = TrustOptions {
        requested_install_id: Some(&install.install_id),
        approve: true,
        reject: false,
        non_interactive: false,
        fork: false,
        rebind_retained_data: false,
        rotation_proof_path,
        confirm_rotation,
    };
    verify_existing_publisher_or_rotation(reg, install, pkg, &opts, false)
}

fn verify_existing_publisher_or_rotation(
    reg: &InstallerRegistry,
    existing: &InstallRecord,
    pkg: &VerifiedPackage,
    opts: &TrustOptions<'_>,
    is_rebind: bool,
) -> Result<TrustDecision, InstallerError> {
    if existing.app_id != pkg.manifest.app_id {
        return Err(InstallerError::PublisherKeyMismatch(format!(
            "PUBLISHER_KEY_MISMATCH: candidate appId '{}' does not match installed '{}'",
            pkg.manifest.app_id, existing.app_id
        )));
    }

    let pin = reg.get_publisher_pin(&existing.install_id)?;
    let pinned_key_id = pin
        .as_ref()
        .map(|p| p.publisher_key_id.as_str())
        .unwrap_or(existing.publisher_key_id.as_str());

    if pinned_key_id == pkg.manifest.publisher_key_id {
        if is_rebind {
            return Ok(TrustDecision::RebindRetained {
                install_id: existing.install_id.clone(),
            });
        }
        let old_digest = existing.active_digest.clone().ok_or_else(|| {
            InstallerError::CasConflict(format!(
                "install '{}' has no active digest to update",
                existing.install_id
            ))
        })?;
        return Ok(TrustDecision::SamePublisherUpdate {
            install_id: existing.install_id.clone(),
            old_digest,
        });
    }

    // Publisher key differs: check for old-key-signed rotation proof + confirmation
    if let Some(proof_path) = opts.rotation_proof_path {
        if !opts.confirm_rotation {
            return Err(InstallerError::KeyRotationInvalid(
                "KEY_ROTATION_INVALID: rotation requires explicit --confirm-rotation".to_owned(),
            ));
        }
        let pin_rec = pin.ok_or_else(|| {
            InstallerError::KeyRotationInvalid(
                "KEY_ROTATION_INVALID: missing pinned old public key".to_owned(),
            )
        })?;
        let rot_record = verify_rotation_proof_file(
            reg,
            &existing.install_id,
            &pin_rec.publisher_key_id,
            &pin_rec.publisher_pubkey_hex,
            pkg,
            proof_path,
        )?;

        if is_rebind {
            return Ok(TrustDecision::RebindRetained {
                install_id: existing.install_id.clone(),
            });
        }
        let old_digest = existing.active_digest.clone().ok_or_else(|| {
            InstallerError::CasConflict(format!(
                "install '{}' has no active digest to update",
                existing.install_id
            ))
        })?;
        return Ok(TrustDecision::KeyRotatedUpdate {
            install_id: existing.install_id.clone(),
            old_digest,
            rotation: Box::new(rot_record),
        });
    }

    Err(InstallerError::PublisherKeyMismatch(format!(
        "PUBLISHER_KEY_MISMATCH: installed publisherKeyId '{}' does not match candidate '{}' (only Fork or Cancel permitted without valid rotation proof)",
        pinned_key_id, pkg.manifest.publisher_key_id
    )))
}

pub fn verify_rotation_proof_file(
    reg: &InstallerRegistry,
    install_id: &str,
    old_publisher_key_id: &str,
    old_pubkey_hex: &str,
    pkg: &VerifiedPackage,
    proof_path: &Path,
) -> Result<PublisherRotationRecord, InstallerError> {
    let raw = fs::read_to_string(proof_path).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!(
            "KEY_ROTATION_INVALID: failed reading rotation proof '{}': {e}",
            proof_path.display()
        ))
    })?;
    let proof: RotationProofFile = serde_json::from_str(&raw).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!(
            "KEY_ROTATION_INVALID: invalid rotation proof JSON: {e}"
        ))
    })?;

    let stmt_raw = serde_json::to_string(&proof.statement).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!(
            "KEY_ROTATION_INVALID: statement serialize: {e}"
        ))
    })?;

    let old_pub_vec = hex::decode(old_pubkey_hex.trim()).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: old pubkey hex: {e}"))
    })?;
    let old_pubkey: [u8; 32] = old_pub_vec.try_into().map_err(|_| {
        InstallerError::KeyRotationInvalid(
            "KEY_ROTATION_INVALID: old pubkey must be 32 bytes".to_owned(),
        )
    })?;

    let sig_vec = hex::decode(proof.signature_ed25519_hex.trim()).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: signature hex: {e}"))
    })?;
    let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
        InstallerError::KeyRotationInvalid(
            "KEY_ROTATION_INVALID: rotation signature must be 64 bytes".to_owned(),
        )
    })?;

    let expected_app_uuid = Uuid::parse_str(&pkg.manifest.app_id).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: invalid appId: {e}"))
    })?;
    let target_ver = semver::Version::parse(&pkg.manifest.version).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: invalid version: {e}"))
    })?;
    let last_seq = reg.last_rotation_sequence(install_id)?;

    let verified: VerifiedKeyRotation = verify_key_rotation(
        &stmt_raw,
        &old_pubkey,
        &sig_bytes,
        Some(expected_app_uuid),
        last_seq,
        Some(&target_ver),
    )
    .map_err(|e| InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: {e}")))?;

    if verified.new_publisher_key_id != pkg.manifest.publisher_key_id {
        return Err(InstallerError::KeyRotationInvalid(format!(
            "KEY_ROTATION_INVALID: rotation newKeyId '{}' does not match candidate publisherKeyId '{}'",
            verified.new_publisher_key_id, pkg.manifest.publisher_key_id
        )));
    }

    let jcs_json = String::from_utf8(verified.canonical_bytes).map_err(|e| {
        InstallerError::KeyRotationInvalid(format!("KEY_ROTATION_INVALID: utf8 error: {e}"))
    })?;

    Ok(PublisherRotationRecord {
        install_id: install_id.to_owned(),
        app_id: pkg.manifest.app_id.clone(),
        old_publisher_key_id: old_publisher_key_id.to_owned(),
        new_publisher_key_id: verified.new_publisher_key_id,
        new_pubkey_hex: hex::encode(verified.new_pubkey),
        sequence: verified.statement.sequence,
        effective_release: verified.statement.effective_release,
        statement_jcs_json: jcs_json,
        signature_hex: hex::encode(sig_bytes),
        confirmed_at: utc_now_rfc3339(),
    })
}
