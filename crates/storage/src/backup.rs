use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Duration;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::app_db::{
    APP_DB_SCHEMA_VERSION, AppDatabase, AppTotalsSnapshot, compute_totals_snapshot_conn,
};
use crate::error::StorageError;
use crate::paths::DataRoot;
use crate::registry::RegistryDb;
use crate::sqlite_env::open_readonly;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupReceipt {
    pub checkpoint_id: String,
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub mutation_watermark: i64,
    pub user_version: u32,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, String>,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerifyReport {
    pub valid: bool,
    pub path: PathBuf,
    pub user_version: u32,
    pub integrity_ok: bool,
    pub foreign_key_ok: bool,
    pub mutation_watermark: i64,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryInspection {
    pub install_id: String,
    pub mode: String,
    pub integrity_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_verified_backup: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable_watermark: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn create_verified_backup(
    app_db: &AppDatabase,
    out_path: &Path,
    checkpoint_id: &str,
    verify: bool,
) -> Result<BackupReceipt, StorageError> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = out_path.with_extension(format!("sqlite.tmp.{}", process::id()));
    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }

    let live_snapshot: AppTotalsSnapshot = {
        let writer = app_db.writer_lock()?;
        let snapshot = compute_totals_snapshot_conn(&writer)?;

        let mut dst_conn = Connection::open(&tmp_path)?;
        dst_conn.execute_batch("PRAGMA synchronous = FULL;")?;
        {
            let backup = rusqlite::backup::Backup::new(&writer, &mut dst_conn)?;
            backup.run_to_completion(100, Duration::from_millis(5), None)?;
        }
        dst_conn
            .close()
            .map_err(|(_, err)| StorageError::Sqlite(err))?;

        snapshot
    };

    // fsync temp backup file before verification and atomic rename
    {
        let f = File::open(&tmp_path)?;
        f.sync_all()?;
    }

    let verify_res = verify_backup_file(
        &tmp_path,
        Some(live_snapshot.mutation_watermark),
        Some(&live_snapshot),
    );
    if let Err(err) = verify_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let (sha256, size_bytes) = hash_file_sha256(&tmp_path)?;
    fs::rename(&tmp_path, out_path)?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_f) = File::open(parent)
    {
        let _ = dir_f.sync_all();
    }

    Ok(BackupReceipt {
        checkpoint_id: checkpoint_id.to_owned(),
        path: out_path.to_path_buf(),
        sha256,
        size_bytes,
        mutation_watermark: live_snapshot.mutation_watermark,
        user_version: live_snapshot.user_version,
        row_count: live_snapshot.row_count,
        totals_by_currency: totals_to_strings(&live_snapshot.totals_by_currency),
        verified: verify || true,
    })
}

pub fn totals_to_strings(map: &BTreeMap<String, i64>) -> BTreeMap<String, String> {
    map.iter()
        .map(|(cur, amt)| (cur.clone(), amt.to_string()))
        .collect()
}

pub fn compute_records_content_digest(conn: &Connection) -> Result<String, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT id, COALESCE(external_id, ''), category, amount_minor, currency, review_status, reviewer_note, revision
         FROM records
         ORDER BY id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut hasher = Sha256::new();
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let ext: String = r.get(1)?;
        let cat: String = r.get(2)?;
        let amt: i64 = r.get(3)?;
        let cur: String = r.get(4)?;
        let status: String = r.get(5)?;
        let note: String = r.get(6)?;
        let rev: i64 = r.get(7)?;
        for s in [&id, &ext, &cat, &cur, &status, &note] {
            hasher.update(s.len().to_le_bytes());
            hasher.update(s.as_bytes());
        }
        hasher.update(amt.to_le_bytes());
        hasher.update(rev.to_le_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_backup_for_install(
    data_root: &DataRoot,
    registry: &RegistryDb,
    install_id: &str,
    path: &Path,
) -> Result<BackupVerifyReport, StorageError> {
    let report = verify_backup_file(path, None, None)?;
    let (sha256, _size) = hash_file_sha256(path)?;

    if let Some(receipt) = registry.find_backup_receipt_by_sha256(install_id, &sha256)? {
        if report.mutation_watermark != receipt.watermark_seq {
            return Err(StorageError::Corruption(format!(
                "backup watermark {} does not match recorded receipt {}",
                report.mutation_watermark, receipt.watermark_seq
            )));
        }
        if report.row_count != receipt.row_count {
            return Err(StorageError::Corruption(format!(
                "backup row_count {} does not match recorded receipt {}",
                report.row_count, receipt.row_count
            )));
        }
        if report.totals_by_currency != receipt.totals_by_currency {
            return Err(StorageError::Corruption(
                "backup totals_by_currency do not match recorded receipt".to_owned(),
            ));
        }
        return Ok(report);
    }

    let live_db_path = data_root.app_db_path(install_id)?;
    if live_db_path.exists() {
        let wal_path = PathBuf::from(format!("{}-wal", live_db_path.display()));
        if wal_path.exists()
            && fs::metadata(&wal_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false)
        {
            return Err(StorageError::Corruption(
                "backup file has no verified online backup receipt while live app.sqlite has uncheckpointed WAL data".to_owned(),
            ));
        }

        let live_conn = open_readonly(&live_db_path)?;
        live_conn.execute_batch("BEGIN DEFERRED")?;
        let live_check = (|| -> Result<(AppTotalsSnapshot, String), StorageError> {
            let snap = compute_totals_snapshot_conn(&live_conn)?;
            let digest = compute_records_content_digest(&live_conn)?;
            Ok((snap, digest))
        })();
        let _ = live_conn.execute_batch("ROLLBACK");
        let (live_snap, live_digest) = live_check?;

        let bk_conn = open_readonly(path)?;
        let bk_digest = compute_records_content_digest(&bk_conn)?;

        if report.mutation_watermark != live_snap.mutation_watermark
            || report.row_count != live_snap.row_count
            || report.totals_by_currency != totals_to_strings(&live_snap.totals_by_currency)
            || bk_digest != live_digest
        {
            return Err(StorageError::Corruption(
                "unregistered backup file does not match live app.sqlite state".to_owned(),
            ));
        }
    }

    Ok(report)
}

pub fn verify_backup_file(
    path: &Path,
    expected_watermark: Option<i64>,
    expected_totals: Option<&AppTotalsSnapshot>,
) -> Result<BackupVerifyReport, StorageError> {
    if !path.exists() {
        return Err(StorageError::NotFound(format!(
            "backup file '{}' not found",
            path.display()
        )));
    }

    let conn = open_readonly(path)?;
    let integrity_rows: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA integrity_check")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(r.get::<_, String>(0)?);
        }
        out
    };
    let integrity_ok = integrity_rows.len() == 1
        && integrity_rows
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("ok"));
    if !integrity_ok {
        return Err(StorageError::Corruption(format!(
            "backup integrity_check failed: {}",
            integrity_rows.join("; ")
        )));
    }

    let fk_count: usize = {
        let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let mut rows = stmt.query([])?;
        let mut count = 0usize;
        while rows.next()?.is_some() {
            count += 1;
        }
        count
    };
    if fk_count > 0 {
        return Err(StorageError::Corruption(format!(
            "backup foreign_key_check found {fk_count} violations"
        )));
    }

    let snapshot = compute_totals_snapshot_conn(&conn)?;
    if snapshot.user_version < 1 || snapshot.user_version > APP_DB_SCHEMA_VERSION {
        return Err(StorageError::Corruption(format!(
            "backup user_version {} is invalid",
            snapshot.user_version
        )));
    }

    if let Some(exp_wm) = expected_watermark
        && snapshot.mutation_watermark != exp_wm
    {
        return Err(StorageError::Corruption(format!(
            "backup mutation watermark {} != expected {}",
            snapshot.mutation_watermark, exp_wm
        )));
    }

    if let Some(exp) = expected_totals {
        if snapshot.user_version != exp.user_version {
            return Err(StorageError::Corruption(format!(
                "backup user_version {} != expected {}",
                snapshot.user_version, exp.user_version
            )));
        }
        if snapshot.row_count != exp.row_count {
            return Err(StorageError::Corruption(format!(
                "backup row_count {} != expected {}",
                snapshot.row_count, exp.row_count
            )));
        }
        if snapshot.totals_by_currency != exp.totals_by_currency {
            return Err(StorageError::Corruption(
                "backup per-currency totals do not match live database".to_owned(),
            ));
        }
    }

    Ok(BackupVerifyReport {
        valid: true,
        path: path.to_path_buf(),
        user_version: snapshot.user_version,
        integrity_ok: true,
        foreign_key_ok: true,
        mutation_watermark: snapshot.mutation_watermark,
        row_count: snapshot.row_count,
        totals_by_currency: totals_to_strings(&snapshot.totals_by_currency),
    })
}

pub fn find_latest_verified_backup(
    data_root: &DataRoot,
    install_id: &str,
) -> Result<Option<(PathBuf, i64)>, StorageError> {
    let backups_dir = data_root.app_backups_dir(install_id)?;
    if !backups_dir.exists() {
        return Ok(None);
    }
    let mut candidates: Vec<(i64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(&backups_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("sqlite")
            && let Ok(rep) = verify_backup_file(&p, None, None)
        {
            candidates.push((rep.mutation_watermark, p));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(candidates.pop().map(|(wm, p)| (p, wm)))
}

pub fn hash_file_sha256(path: &Path) -> Result<(String, u64), StorageError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    Ok((hex::encode(hasher.finalize()), total))
}
