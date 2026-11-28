use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;

pub const MIN_SQLITE_VERSION_NUMBER: i32 = 3_051_000;
pub const DEFAULT_BUSY_TIMEOUT_MS: i64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqliteBuildInfo {
    pub libversion: String,
    pub version_number: i32,
    pub source_id: String,
    pub wal_reset_fix_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectivePragmas {
    pub journal_mode: String,
    pub synchronous: i64,
    pub foreign_keys: i64,
    pub busy_timeout_ms: i64,
    pub user_version: u32,
    pub sqlite_version: String,
    pub sqlite_version_number: i32,
    pub sqlite_source_id: String,
    pub wal_reset_fix_verified: bool,
}

pub fn linked_sqlite_info() -> Result<SqliteBuildInfo, StorageError> {
    let libversion = rusqlite::version().to_owned();
    let version_number = rusqlite::version_number();
    let conn = Connection::open_in_memory()?;
    let source_id: String = conn.query_row("SELECT sqlite_source_id()", [], |r| r.get(0))?;
    let wal_reset_fix_verified = version_number >= MIN_SQLITE_VERSION_NUMBER;

    if !wal_reset_fix_verified {
        return Err(StorageError::Corruption(format!(
            "linked SQLite version {libversion} ({version_number}) is below required floor {MIN_SQLITE_VERSION_NUMBER}"
        )));
    }

    Ok(SqliteBuildInfo {
        libversion,
        version_number,
        source_id,
        wal_reset_fix_verified,
    })
}

pub fn open_writer(path: &Path) -> Result<Connection, StorageError> {
    let _ = linked_sqlite_info()?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.execute_batch(&format!(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};
        PRAGMA temp_store = MEMORY;
        "
    ))?;
    let effective = verify_effective_pragmas(&conn)?;
    if !effective.journal_mode.eq_ignore_ascii_case("wal") {
        return Err(StorageError::Corruption(format!(
            "expected journal_mode=wal, got '{}'",
            effective.journal_mode
        )));
    }
    if effective.synchronous != 2 {
        return Err(StorageError::Corruption(format!(
            "expected synchronous=FULL (2), got {}",
            effective.synchronous
        )));
    }
    if effective.foreign_keys != 1 {
        return Err(StorageError::Corruption(format!(
            "expected foreign_keys=ON (1), got {}",
            effective.foreign_keys
        )));
    }
    Ok(conn)
}

pub fn open_readonly(path: &Path) -> Result<Connection, StorageError> {
    let _ = linked_sqlite_info()?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.execute_batch(&format!(
        "
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};
        PRAGMA query_only = ON;
        PRAGMA temp_store = MEMORY;
        "
    ))?;
    Ok(conn)
}

pub fn verify_effective_pragmas(conn: &Connection) -> Result<EffectivePragmas, StorageError> {
    let build = linked_sqlite_info()?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    let busy_timeout_ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
    let user_version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;

    Ok(EffectivePragmas {
        journal_mode,
        synchronous,
        foreign_keys,
        busy_timeout_ms,
        user_version,
        sqlite_version: build.libversion,
        sqlite_version_number: build.version_number,
        sqlite_source_id: build.source_id,
        wal_reset_fix_verified: build.wal_reset_fix_verified,
    })
}
