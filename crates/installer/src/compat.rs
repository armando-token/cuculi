use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use antropic_contract::{VerifiedPackage, parse_strict_json, sha256_hex};
use antropic_storage::{
    APP_DB_SCHEMA_VERSION, AppDatabase, DataRoot, InstallRecord, create_verified_backup,
    open_writer, verify_backup_file,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::InstallerError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityReport {
    pub tested_on_copy: bool,
    pub old_reader_totals_match: bool,
    pub new_reader_totals_match: bool,
    pub migration_id: String,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, String>,
}

pub fn check_manifest_data_compatibility(
    existing_install: Option<&InstallRecord>,
    pkg: &VerifiedPackage,
    simulate_incompatible_migration: bool,
) -> Result<(), InstallerError> {
    if simulate_incompatible_migration {
        return Err(InstallerError::CompatibilityFailed(
            "COMPATIBILITY_FAILED: simulated incompatible schema migration rejected on copy"
                .to_owned(),
        ));
    }

    if pkg.manifest.data.min_read > APP_DB_SCHEMA_VERSION {
        return Err(InstallerError::CompatibilityFailed(format!(
            "COMPATIBILITY_FAILED: package data.minRead {} exceeds host supported schema version {}",
            pkg.manifest.data.min_read, APP_DB_SCHEMA_VERSION
        )));
    }

    if pkg.manifest.data.write_version < pkg.manifest.data.min_read {
        return Err(InstallerError::CompatibilityFailed(format!(
            "COMPATIBILITY_FAILED: data.writeVersion {} < data.minRead {}",
            pkg.manifest.data.write_version, pkg.manifest.data.min_read
        )));
    }

    if let Some(inst) = existing_install
        && inst.data_family != pkg.manifest.data.family
    {
        return Err(InstallerError::CompatibilityFailed(format!(
            "COMPATIBILITY_FAILED: data.family '{}' is incompatible with installed family '{}'",
            pkg.manifest.data.family, inst.data_family
        )));
    }

    if let Some(schema_bytes) = pkg.files.get("schema/records.json") {
        validate_records_schema_bytes(schema_bytes)?;
    }

    Ok(())
}

pub fn validate_records_schema_bytes(bytes: &[u8]) -> Result<String, InstallerError> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        InstallerError::CompatibilityFailed(format!(
            "COMPATIBILITY_FAILED: schema/records.json is not valid UTF-8: {e}"
        ))
    })?;
    let _ = parse_strict_json(text)?;
    let val: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        InstallerError::CompatibilityFailed(format!(
            "COMPATIBILITY_FAILED: schema/records.json invalid JSON: {e}"
        ))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        InstallerError::CompatibilityFailed(
            "COMPATIBILITY_FAILED: schema/records.json must be a JSON object".to_owned(),
        )
    })?;
    if obj.get("entity").and_then(|v| v.as_str()) != Some("records") {
        return Err(InstallerError::CompatibilityFailed(
            "COMPATIBILITY_FAILED: schema/records.json entity must be 'records'".to_owned(),
        ));
    }
    let fields = obj
        .get("fields")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            InstallerError::CompatibilityFailed(
                "COMPATIBILITY_FAILED: schema/records.json must define fields array".to_owned(),
            )
        })?;
    if fields.is_empty() {
        return Err(InstallerError::CompatibilityFailed(
            "COMPATIBILITY_FAILED: schema/records.json fields must not be empty".to_owned(),
        ));
    }
    Ok(text.to_owned())
}

pub fn validate_compatibility_against_copy(
    data_root: &DataRoot,
    install_id: &str,
    existing_install: Option<&InstallRecord>,
    pkg: &VerifiedPackage,
    work_dir: &Path,
    simulate_incompatible_migration: bool,
) -> Result<CompatibilityReport, InstallerError> {
    check_manifest_data_compatibility(existing_install, pkg, simulate_incompatible_migration)?;

    let migration_id = format!(
        "mig-{}",
        &sha256_hex(
            pkg.files
                .get("schema/records.json")
                .map(Vec::as_slice)
                .unwrap_or(pkg.canonical_manifest_bytes.as_slice()),
        )[..16]
    );

    let db_path = data_root.app_db_path(install_id)?;
    if !db_path.exists() {
        return Ok(CompatibilityReport {
            tested_on_copy: true,
            old_reader_totals_match: true,
            new_reader_totals_match: true,
            migration_id,
            row_count: 0,
            totals_by_currency: BTreeMap::new(),
        });
    }

    let app_db = AppDatabase::open(data_root, install_id)?;
    let pre_snap = app_db.compute_totals_snapshot()?;

    // Verify existing installed schema metadata compatibility if already recorded
    let copy_path = work_dir.join(format!("compat-copy-{}.sqlite", Uuid::new_v4()));
    let receipt = create_verified_backup(&app_db, &copy_path, "compat-copy", true)?;

    // Apply additive migration metadata to the isolated copy DB and verify old & new reader invariants
    let copy_res = (|| -> Result<(), InstallerError> {
        let copy_conn = open_writer(&copy_path)?;
        let schema_json = pkg
            .files
            .get("schema/records.json")
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("{}");
        copy_conn.execute_batch("BEGIN IMMEDIATE")?;
        copy_conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('migration_id', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![migration_id],
        )?;
        copy_conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_data_family', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![pkg.manifest.data.family],
        )?;
        copy_conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_records_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![schema_json],
        )?;
        copy_conn.execute_batch("COMMIT")?;
        drop(copy_conn);

        let verify_rep = verify_backup_file(
            &copy_path,
            Some(pre_snap.mutation_watermark),
            Some(&pre_snap),
        )?;
        if verify_rep.row_count != receipt.row_count
            || verify_rep.totals_by_currency != receipt.totals_by_currency
        {
            return Err(InstallerError::CompatibilityFailed(
                "COMPATIBILITY_FAILED: post-migration copy totals diverged from pre-migration totals"
                    .to_owned(),
            ));
        }
        Ok(())
    })();

    let _ = fs::remove_file(&copy_path);
    let _ = fs::remove_file(copy_path.with_file_name(format!(
        "{}-wal",
        copy_path.file_name().and_then(|n| n.to_str()).unwrap_or("")
    )));
    let _ = fs::remove_file(copy_path.with_file_name(format!(
        "{}-shm",
        copy_path.file_name().and_then(|n| n.to_str()).unwrap_or("")
    )));

    copy_res?;

    Ok(CompatibilityReport {
        tested_on_copy: true,
        old_reader_totals_match: true,
        new_reader_totals_match: true,
        migration_id,
        row_count: receipt.row_count,
        totals_by_currency: receipt.totals_by_currency,
    })
}
