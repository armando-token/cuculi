use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use antropic_contract::{
    MAX_SAFE_INTEGER, Page, RecordsListRequest, RecordsUpdateRequest, Row, Status, sha256_hex,
    validate_iso4217_currency,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::cursor::{SortKey, decode_cursor_filtered, encode_cursor_filtered};
use crate::error::StorageError;
use crate::locks::utc_now_rfc3339;
use crate::money::CurrencyAccumulator;
use crate::paths::{DataRoot, validate_safe_id};
use crate::sqlite_env::{EffectivePragmas, open_readonly, open_writer, verify_effective_pragmas};

pub const APP_DB_SCHEMA_VERSION: u32 = 1;
const MAX_READER_POOL: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOutcome {
    pub row: Row,
    pub mutation_seq: i64,
    pub committed_at: String,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationRecord {
    pub seq: i64,
    pub operation_id: String,
    pub input_hash: String,
    pub record_id: String,
    pub revision: u64,
    pub kind: String,
    pub committed_at: String,
    pub delta_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTotalsSnapshot {
    pub user_version: u32,
    pub mutation_watermark: i64,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeedRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub category: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: Status,
    pub note: String,
    pub source_fields_json: String,
}

pub struct AppDatabase {
    install_id: String,
    db_path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
}

impl AppDatabase {
    pub fn open(data_root: &DataRoot, install_id: &str) -> Result<Self, StorageError> {
        data_root.ensure_app_layout(install_id)?;
        let db_path = data_root.app_db_path(install_id)?;
        Self::open_path(install_id.to_owned(), db_path)
    }

    pub fn open_path(install_id: String, db_path: PathBuf) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let writer = open_writer(&db_path)?;
        migrate_app_schema(&writer)?;
        Ok(Self {
            install_id,
            db_path,
            writer: Mutex::new(writer),
            readers: Mutex::new(Vec::with_capacity(MAX_READER_POOL)),
        })
    }

    pub fn install_id(&self) -> &str {
        &self.install_id
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn writer_lock(&self) -> Result<MutexGuard<'_, Connection>, StorageError> {
        self.writer
            .lock()
            .map_err(|_| StorageError::LockPoisoned("app.sqlite writer mutex poisoned".to_owned()))
    }

    fn checkout_reader(&self) -> Result<Connection, StorageError> {
        {
            let mut pool = self.readers.lock().map_err(|_| {
                StorageError::LockPoisoned("app.sqlite reader pool mutex poisoned".to_owned())
            })?;
            if let Some(conn) = pool.pop() {
                return Ok(conn);
            }
        }
        open_readonly(&self.db_path)
    }

    fn return_reader(&self, conn: Connection) {
        if let Ok(mut pool) = self.readers.lock()
            && pool.len() < MAX_READER_POOL
        {
            pool.push(conn);
        }
    }

    pub fn inspect_pragmas(&self) -> Result<EffectivePragmas, StorageError> {
        let guard = self.writer_lock()?;
        verify_effective_pragmas(&guard)
    }

    pub fn records_list(&self, req: &RecordsListRequest) -> Result<Page, StorageError> {
        req.validate()?;
        let filter = req.resolved_filter()?;
        let cursor_key = match req.cursor.as_deref() {
            Some(tok) => Some(decode_cursor_filtered(tok, &self.install_id, filter)?),
            None => None,
        };

        let reader = self.checkout_reader()?;
        let res = records_list_with_conn(&reader, &self.install_id, req, cursor_key.as_ref());
        self.return_reader(reader);
        res
    }

    pub fn records_update(
        &self,
        req: &RecordsUpdateRequest,
    ) -> Result<UpdateOutcome, StorageError> {
        req.validate()?;
        let input_hash = canonical_update_input_hash(req)?;
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;

        let tx_res = (|| -> Result<UpdateOutcome, StorageError> {
            // 1. Check operationId deduplication first.
            let existing_op: Option<(i64, String, String, String)> = conn
                .query_row(
                    "SELECT seq, input_hash, committed_at, delta_json FROM mutations WHERE operation_id = ?1",
                    params![req.operation_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            if let Some((seq, stored_hash, committed_at, delta_json)) = existing_op {
                if stored_hash != input_hash {
                    return Err(StorageError::OperationConflict(format!(
                        "operationId '{}' already used with a different payload",
                        req.operation_id
                    )));
                }
                let parsed: serde_json::Value = serde_json::from_str(&delta_json).map_err(|e| {
                    StorageError::Corruption(format!("corrupt mutation delta_json: {e}"))
                })?;
                let after_val = parsed.get("after").cloned().ok_or_else(|| {
                    StorageError::Corruption("mutation delta_json missing 'after' row".to_owned())
                })?;
                let row: Row = serde_json::from_value(after_val).map_err(|e| {
                    StorageError::Corruption(format!("corrupt 'after' row in delta_json: {e}"))
                })?;
                return Ok(UpdateOutcome {
                    row,
                    mutation_seq: seq,
                    committed_at,
                    deduplicated: true,
                });
            }

            // 2. Fetch current record for expectedRevision CAS.
            let current: Option<(String, i64, String, String, String, i64)> = conn
                .query_row(
                    "SELECT category, amount_minor, currency, review_status, reviewer_note, revision FROM records WHERE id = ?1",
                    params![req.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;

            let Some((category, amount_minor, currency, cur_status_str, cur_note, cur_rev_i64)) =
                current
            else {
                return Err(StorageError::NotFound(format!(
                    "record '{}' not found",
                    req.id
                )));
            };

            let cur_rev = u64::try_from(cur_rev_i64).map_err(|_| {
                StorageError::Corruption(format!("negative revision in DB for '{}'", req.id))
            })?;

            if cur_rev != req.expected_revision {
                return Err(StorageError::RevisionConflict {
                    current_revision: cur_rev,
                });
            }

            let cur_status = parse_status_str(&cur_status_str)?;
            let new_rev = cur_rev
                .checked_add(1)
                .ok_or_else(|| StorageError::NumericOverflow("revision overflow".to_owned()))?;
            if new_rev > MAX_SAFE_INTEGER {
                return Err(StorageError::NumericOverflow(
                    "revision exceeds MAX_SAFE_INTEGER".to_owned(),
                ));
            }
            let new_rev_i64 = i64::try_from(new_rev).map_err(|_| {
                StorageError::NumericOverflow("revision exceeds signed i64".to_owned())
            })?;

            let new_status = req.patch.status.unwrap_or(cur_status);
            let new_note = req.patch.note.clone().unwrap_or_else(|| cur_note.clone());
            let committed_at = utc_now_rfc3339();

            let before_row = Row {
                id: req.id.clone(),
                category: category.clone(),
                amount_minor: amount_minor.to_string(),
                currency: currency.clone(),
                status: cur_status,
                note: cur_note,
                revision: cur_rev,
            };
            let after_row = Row {
                id: req.id.clone(),
                category,
                amount_minor: amount_minor.to_string(),
                currency,
                status: new_status,
                note: new_note.clone(),
                revision: new_rev,
            };
            after_row.validate()?;

            let changed = conn.execute(
                "UPDATE records SET review_status = ?1, reviewer_note = ?2, revision = ?3, updated_at = ?4 WHERE id = ?5 AND revision = ?6",
                params![
                    status_to_str(new_status),
                    new_note,
                    new_rev_i64,
                    committed_at,
                    req.id,
                    cur_rev_i64,
                ],
            )?;
            if changed != 1 {
                return Err(StorageError::RevisionConflict {
                    current_revision: cur_rev,
                });
            }

            let delta_json = serde_json::json!({
                "before": before_row,
                "patch": req.patch,
                "after": after_row,
            })
            .to_string();

            conn.execute(
                "INSERT INTO mutations (operation_id, input_hash, record_id, revision, kind, committed_at, delta_json) VALUES (?1, ?2, ?3, ?4, 'update', ?5, ?6)",
                params![
                    req.operation_id,
                    input_hash,
                    req.id,
                    new_rev_i64,
                    committed_at,
                    delta_json,
                ],
            )?;
            let mutation_seq = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO schema_meta (key, value) VALUES ('last_mutation_seq', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![mutation_seq.to_string()],
            )?;

            Ok(UpdateOutcome {
                row: after_row,
                mutation_seq,
                committed_at,
                deduplicated: false,
            })
        })();

        match tx_res {
            Ok(outcome) => {
                if outcome.deduplicated {
                    let _ = conn.execute_batch("ROLLBACK");
                } else {
                    conn.execute_batch("COMMIT")?;
                }
                Ok(outcome)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn seed_records(&self, rows: &[SeedRecord]) -> Result<Vec<Row>, StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<Vec<Row>, StorageError> {
            let now = utc_now_rfc3339();
            let mut out = Vec::with_capacity(rows.len());
            let max_sort: i64 = conn.query_row(
                "SELECT COALESCE(MAX(sort_order), 0) FROM records",
                [],
                |r| r.get(0),
            )?;

            for (idx, item) in rows.iter().enumerate() {
                validate_iso4217_currency(&item.currency)?;
                let sort_order = max_sort + i64::try_from(idx + 1).unwrap_or(i64::MAX);
                conn.execute(
                    "INSERT INTO records (id, external_id, batch_id, sort_order, source_fields_json, category, amount_minor, currency, review_status, reviewer_note, revision, updated_at) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10)",
                    params![
                        item.id,
                        item.external_id,
                        sort_order,
                        item.source_fields_json,
                        item.category,
                        item.amount_minor,
                        item.currency,
                        status_to_str(item.status),
                        item.note,
                        now,
                    ],
                )?;

                let row = Row {
                    id: item.id.clone(),
                    category: item.category.clone(),
                    amount_minor: item.amount_minor.to_string(),
                    currency: item.currency.clone(),
                    status: item.status,
                    note: item.note.clone(),
                    revision: 0,
                };
                row.validate()?;
                out.push(row);
            }
            Ok(out)
        })();

        match res {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn prevalidate_seed_batch_at_path(
        db_path: &Path,
        rows: &[SeedRecord],
        batch_id: &str,
    ) -> Result<(), StorageError> {
        prevalidate_seed_batch_at_path(db_path, rows, batch_id)
    }

    pub fn seed_records_with_batch(
        &self,
        rows: &[SeedRecord],
        batch_id: &str,
    ) -> Result<Vec<Row>, StorageError> {
        let input_hash = validate_and_hash_seed_batch(rows, batch_id)?;
        let mapping_hash = sha256_hex(b"studio-seed-batch-v1");

        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(Vec<Row>, bool), StorageError> {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT input_hash FROM import_batches WHERE batch_id = ?1",
                    params![batch_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(prev_hash) = existing {
                if prev_hash == input_hash {
                    return Ok((Vec::new(), true));
                }
                return Err(StorageError::OperationConflict(format!(
                    "import batch_id '{batch_id}' already exists with a different payload"
                )));
            }

            let now = utc_now_rfc3339();
            let row_count_i64 = i64::try_from(rows.len())
                .map_err(|_| StorageError::NumericOverflow("row_count overflow".to_owned()))?;
            conn.execute(
                "INSERT INTO import_batches (batch_id, input_hash, mapping_hash, row_count, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![batch_id, input_hash, mapping_hash, row_count_i64, now],
            )?;

            let mut out = Vec::with_capacity(rows.len());
            let max_sort: i64 = conn.query_row(
                "SELECT COALESCE(MAX(sort_order), 0) FROM records",
                [],
                |r| r.get(0),
            )?;

            for (idx, item) in rows.iter().enumerate() {
                let sort_order = max_sort + i64::try_from(idx + 1).unwrap_or(i64::MAX);
                conn.execute(
                    "INSERT INTO records (id, external_id, batch_id, sort_order, source_fields_json, category, amount_minor, currency, review_status, reviewer_note, revision, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11)",
                    params![
                        item.id,
                        item.external_id,
                        batch_id,
                        sort_order,
                        item.source_fields_json,
                        item.category,
                        item.amount_minor,
                        item.currency,
                        status_to_str(item.status),
                        item.note,
                        now,
                    ],
                )?;

                out.push(Row {
                    id: item.id.clone(),
                    category: item.category.clone(),
                    amount_minor: item.amount_minor.to_string(),
                    currency: item.currency.clone(),
                    status: item.status,
                    note: item.note.clone(),
                    revision: 0,
                });
            }
            Ok((out, false))
        })();

        match res {
            Ok((v, deduplicated)) => {
                if deduplicated {
                    let _ = conn.execute_batch("ROLLBACK");
                } else {
                    conn.execute_batch("COMMIT")?;
                }
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn get_record(&self, id: &str) -> Result<Option<Row>, StorageError> {
        let reader = self.checkout_reader()?;
        let res = reader
            .query_row(
                "SELECT id, category, amount_minor, currency, review_status, reviewer_note, revision FROM records WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?;
        self.return_reader(reader);

        match res {
            None => Ok(None),
            Some((id, category, amount_minor, currency, status_str, note, rev_i64)) => {
                let status = parse_status_str(&status_str)?;
                let revision = u64::try_from(rev_i64)
                    .map_err(|_| StorageError::Corruption("negative revision".to_owned()))?;
                Ok(Some(Row {
                    id,
                    category,
                    amount_minor: amount_minor.to_string(),
                    currency,
                    status,
                    note,
                    revision,
                }))
            }
        }
    }

    pub fn mutations_since(&self, last_seq: i64) -> Result<Vec<MutationRecord>, StorageError> {
        let reader = self.checkout_reader()?;
        let res = (|| -> Result<Vec<MutationRecord>, StorageError> {
            let mut stmt = reader.prepare(
                "SELECT seq, operation_id, input_hash, record_id, revision, kind, committed_at, delta_json FROM mutations WHERE seq > ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![last_seq], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (
                    seq,
                    operation_id,
                    input_hash,
                    record_id,
                    rev_i64,
                    kind,
                    committed_at,
                    delta_json,
                ) = item?;
                let revision = u64::try_from(rev_i64)
                    .map_err(|_| StorageError::Corruption("negative revision".to_owned()))?;
                out.push(MutationRecord {
                    seq,
                    operation_id,
                    input_hash,
                    record_id,
                    revision,
                    kind,
                    committed_at,
                    delta_json,
                });
            }
            Ok(out)
        })();
        self.return_reader(reader);
        res
    }

    pub fn compute_totals_snapshot(&self) -> Result<AppTotalsSnapshot, StorageError> {
        let reader = self.checkout_reader()?;
        let res = (|| -> Result<AppTotalsSnapshot, StorageError> {
            reader.execute_batch("BEGIN DEFERRED")?;
            let inner = compute_totals_snapshot_conn(&reader);
            let _ = reader.execute_batch("ROLLBACK");
            inner
        })();
        self.return_reader(reader);
        res
    }

    pub fn get_view_pref(&self, key: &str) -> Result<Option<String>, StorageError> {
        let reader = self.checkout_reader()?;
        let res = reader
            .query_row(
                "SELECT value_json FROM view_prefs WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(StorageError::from);
        self.return_reader(reader);
        res
    }

    pub fn set_view_pref(&self, key: &str, value_json: &str) -> Result<(), StorageError> {
        let _: serde_json::Value = serde_json::from_str(value_json)
            .map_err(|e| StorageError::InvalidData(format!("view_pref invalid JSON: {e}")))?;
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        conn.execute(
            "INSERT INTO view_prefs (key, value_json, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, now],
        )?;
        Ok(())
    }
}

pub(crate) fn compute_totals_snapshot_conn(
    conn: &Connection,
) -> Result<AppTotalsSnapshot, StorageError> {
    let user_version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mutation_watermark: i64 =
        conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM mutations", [], |r| {
            r.get(0)
        })?;
    let mut stmt = conn.prepare("SELECT currency, amount_minor FROM records")?;
    let mut rows = stmt.query([])?;
    let mut acc = CurrencyAccumulator::new();
    let mut row_count: u64 = 0;
    while let Some(r) = rows.next()? {
        let currency: String = r.get(0)?;
        let amount_minor: i64 = r.get(1)?;
        acc.add(&currency, amount_minor)?;
        row_count = row_count.saturating_add(1);
    }
    Ok(AppTotalsSnapshot {
        user_version,
        mutation_watermark,
        row_count,
        totals_by_currency: acc.into_map(),
    })
}

fn records_list_with_conn(
    conn: &Connection,
    install_id: &str,
    req: &RecordsListRequest,
    cursor: Option<&SortKey>,
) -> Result<Page, StorageError> {
    let filter = req.resolved_filter()?;
    conn.execute_batch("BEGIN DEFERRED")?;
    let res = (|| -> Result<Page, StorageError> {
        let fetch_limit = i64::from(req.limit) + 1;
        let mut page_rows: Vec<(SortKey, Row)> = Vec::new();

        match (filter, cursor) {
            (Some(("category", cat)), Some(cur)) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     WHERE category = ?1 AND (sort_order > ?2 OR (sort_order = ?2 AND id > ?3))
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?4",
                )?;
                let mut qrows = stmt.query(params![cat, cur.sort_order, cur.id, fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
            (Some(("category", cat)), None) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     WHERE category = ?1
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?2",
                )?;
                let mut qrows = stmt.query(params![cat, fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
            (Some(("status", st)), Some(cur)) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     WHERE review_status = ?1 AND (sort_order > ?2 OR (sort_order = ?2 AND id > ?3))
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?4",
                )?;
                let mut qrows = stmt.query(params![st, cur.sort_order, cur.id, fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
            (Some(("status", st)), None) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     WHERE review_status = ?1
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?2",
                )?;
                let mut qrows = stmt.query(params![st, fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
            (Some((other, _)), _) => {
                return Err(StorageError::InvalidData(format!(
                    "unsupported filterField '{other}'"
                )));
            }
            (None, Some(cur)) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     WHERE (sort_order > ?1 OR (sort_order = ?1 AND id > ?2))
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?3",
                )?;
                let mut qrows = stmt.query(params![cur.sort_order, cur.id, fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT sort_order, id, category, amount_minor, currency, review_status, reviewer_note, revision
                     FROM records
                     ORDER BY sort_order ASC, id ASC
                     LIMIT ?1",
                )?;
                let mut qrows = stmt.query(params![fetch_limit])?;
                while let Some(r) = qrows.next()? {
                    page_rows.push(extract_row(r)?);
                }
            }
        }

        let limit_usize = usize::try_from(req.limit).unwrap_or(500);
        let has_next = page_rows.len() > limit_usize;
        if has_next {
            page_rows.truncate(limit_usize);
        }

        let next = if has_next {
            page_rows
                .last()
                .map(|(sk, _)| encode_cursor_filtered(install_id, filter, sk))
                .transpose()?
        } else {
            None
        };

        // Compute exact filtered totals across the ENTIRE filtered result set in the same snapshot.
        let mut acc = CurrencyAccumulator::new();
        match filter {
            Some(("category", cat)) => {
                let mut stmt =
                    conn.prepare("SELECT currency, amount_minor FROM records WHERE category = ?1")?;
                let mut trows = stmt.query(params![cat])?;
                while let Some(r) = trows.next()? {
                    let cur: String = r.get(0)?;
                    let amt: i64 = r.get(1)?;
                    acc.add(&cur, amt)?;
                }
            }
            Some(("status", st)) => {
                let mut stmt = conn.prepare(
                    "SELECT currency, amount_minor FROM records WHERE review_status = ?1",
                )?;
                let mut trows = stmt.query(params![st])?;
                while let Some(r) = trows.next()? {
                    let cur: String = r.get(0)?;
                    let amt: i64 = r.get(1)?;
                    acc.add(&cur, amt)?;
                }
            }
            Some((other, _)) => {
                return Err(StorageError::InvalidData(format!(
                    "unsupported filterField '{other}'"
                )));
            }
            None => {
                let mut stmt = conn.prepare("SELECT currency, amount_minor FROM records")?;
                let mut trows = stmt.query([])?;
                while let Some(r) = trows.next()? {
                    let cur: String = r.get(0)?;
                    let amt: i64 = r.get(1)?;
                    acc.add(&cur, amt)?;
                }
            }
        }

        let (filtered_total_minor, filtered_totals_by_currency) = if page_rows.is_empty() {
            ("0".to_owned(), Some(BTreeMap::new()))
        } else {
            acc.to_page_totals()
        };
        let rows: Vec<Row> = page_rows.into_iter().map(|(_, r)| r).collect();
        let page = Page {
            rows,
            next,
            filtered_total_minor,
            filtered_totals_by_currency,
        };
        page.validate()?;
        Ok(page)
    })();
    let _ = conn.execute_batch("ROLLBACK");
    res
}

fn extract_row(r: &rusqlite::Row<'_>) -> Result<(SortKey, Row), StorageError> {
    let sort_order: i64 = r.get(0)?;
    let id: String = r.get(1)?;
    let category: String = r.get(2)?;
    let amount_minor: i64 = r.get(3)?;
    let currency: String = r.get(4)?;
    let status_str: String = r.get(5)?;
    let note: String = r.get(6)?;
    let rev_i64: i64 = r.get(7)?;
    let status = parse_status_str(&status_str)?;
    let revision = u64::try_from(rev_i64)
        .map_err(|_| StorageError::Corruption("negative revision in records".to_owned()))?;
    let row = Row {
        id: id.clone(),
        category,
        amount_minor: amount_minor.to_string(),
        currency,
        status,
        note,
        revision,
    };
    row.validate()?;
    Ok((SortKey { sort_order, id }, row))
}

fn canonical_update_input_hash(req: &RecordsUpdateRequest) -> Result<String, StorageError> {
    let status_val = req
        .patch
        .status
        .map(|s| serde_json::Value::String(status_to_str(s).to_owned()))
        .unwrap_or(serde_json::Value::Null);
    let note_val = req
        .patch
        .note
        .as_ref()
        .map(|n| serde_json::Value::String(n.clone()))
        .unwrap_or(serde_json::Value::Null);
    let canonical = serde_json::json!({
        "expectedRevision": req.expected_revision,
        "id": req.id,
        "patch": {
            "note": note_val,
            "status": status_val,
        }
    });
    let serialized = serde_json::to_string(&canonical).map_err(|e| {
        StorageError::InvalidData(format!("failed to serialize update input hash: {e}"))
    })?;
    Ok(sha256_hex(serialized.as_bytes()))
}

pub(crate) fn status_to_str(status: Status) -> &'static str {
    match status {
        Status::New => "new",
        Status::Approved => "approved",
        Status::Hold => "hold",
    }
}

pub(crate) fn parse_status_str(s: &str) -> Result<Status, StorageError> {
    match s.to_ascii_lowercase().as_str() {
        "new" => Ok(Status::New),
        "approved" => Ok(Status::Approved),
        "hold" => Ok(Status::Hold),
        other => Err(StorageError::InvalidData(format!(
            "invalid review status '{other}' (expected 'new', 'approved', or 'hold')"
        ))),
    }
}

pub(crate) fn migrate_app_schema(conn: &Connection) -> Result<(), StorageError> {
    let current_ver: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current_ver > APP_DB_SCHEMA_VERSION {
        return Err(StorageError::InvalidData(format!(
            "unsupported forward app.sqlite schema version {current_ver} (max supported {APP_DB_SCHEMA_VERSION})"
        )));
    }
    if current_ver == APP_DB_SCHEMA_VERSION {
        // Ensure tables exist cleanly in case of empty schema.
        ensure_app_tables(conn)?;
        return Ok(());
    }

    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), StorageError> {
        ensure_app_tables(conn)?;
        conn.execute_batch(&format!("PRAGMA user_version = {APP_DB_SCHEMA_VERSION};"))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn validate_and_hash_seed_batch(
    rows: &[SeedRecord],
    batch_id: &str,
) -> Result<String, StorageError> {
    validate_safe_id(batch_id, "batch_id")?;
    let mut seen_ids = HashSet::with_capacity(rows.len());
    let mut seen_external_ids = HashSet::with_capacity(rows.len());
    for item in rows {
        if !seen_ids.insert(item.id.as_str()) {
            return Err(StorageError::InvalidData(format!(
                "duplicate record id '{}' in seed batch",
                item.id
            )));
        }
        if let Some(ref ext) = item.external_id
            && !seen_external_ids.insert(ext.as_str())
        {
            return Err(StorageError::InvalidData(format!(
                "duplicate external_id '{}' in seed batch",
                ext
            )));
        }
        validate_iso4217_currency(&item.currency)?;
        let row = Row {
            id: item.id.clone(),
            category: item.category.clone(),
            amount_minor: item.amount_minor.to_string(),
            currency: item.currency.clone(),
            status: item.status,
            note: item.note.clone(),
            revision: 0,
        };
        row.validate()?;
    }
    let input_bytes = serde_json::to_vec(rows)
        .map_err(|e| StorageError::InvalidData(format!("seed_records serialize: {e}")))?;
    Ok(sha256_hex(&input_bytes))
}

pub fn prevalidate_seed_batch_at_path(
    db_path: &Path,
    rows: &[SeedRecord],
    batch_id: &str,
) -> Result<(), StorageError> {
    let input_hash = validate_and_hash_seed_batch(rows, batch_id)?;
    if !db_path.is_file() {
        return Ok(());
    }
    let conn = open_readonly(db_path)?;
    let existing: Option<String> = conn
        .query_row(
            "SELECT input_hash FROM import_batches WHERE batch_id = ?1",
            params![batch_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(prev_hash) = existing {
        if prev_hash == input_hash {
            return Ok(());
        }
        return Err(StorageError::OperationConflict(format!(
            "import batch_id '{batch_id}' already exists with a different payload"
        )));
    }
    for item in rows {
        let id_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM records WHERE id = ?1 LIMIT 1",
                params![item.id],
                |r| r.get(0),
            )
            .optional()?;
        if id_exists.is_some() {
            return Err(StorageError::InvalidData(format!(
                "record id '{}' already exists in app database",
                item.id
            )));
        }
        if let Some(ref ext) = item.external_id {
            let ext_exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM records WHERE external_id = ?1 LIMIT 1",
                    params![ext],
                    |r| r.get(0),
                )
                .optional()?;
            if ext_exists.is_some() {
                return Err(StorageError::InvalidData(format!(
                    "external_id '{ext}' already exists in app database"
                )));
            }
        }
    }
    Ok(())
}

fn ensure_app_tables(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS import_batches (
            batch_id TEXT PRIMARY KEY,
            input_hash TEXT NOT NULL,
            mapping_hash TEXT NOT NULL,
            row_count INTEGER NOT NULL CHECK (row_count >= 0),
            created_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_import_batches_hashes
            ON import_batches(input_hash, mapping_hash);

        CREATE TABLE IF NOT EXISTS records (
            id TEXT PRIMARY KEY,
            external_id TEXT UNIQUE,
            batch_id TEXT REFERENCES import_batches(batch_id) ON DELETE SET NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            source_fields_json TEXT NOT NULL DEFAULT '{}',
            category TEXT NOT NULL,
            amount_minor INTEGER NOT NULL,
            currency TEXT NOT NULL CHECK (length(currency) = 3),
            review_status TEXT NOT NULL DEFAULT 'new' CHECK (review_status IN ('new', 'approved', 'hold')),
            reviewer_note TEXT NOT NULL DEFAULT '',
            revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
            updated_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_records_sort ON records(sort_order, id);
        CREATE INDEX IF NOT EXISTS idx_records_category_sort ON records(category, sort_order, id);
        CREATE INDEX IF NOT EXISTS idx_records_status_sort ON records(review_status, sort_order, id);
        CREATE INDEX IF NOT EXISTS idx_records_batch ON records(batch_id);

        CREATE TABLE IF NOT EXISTS mutations (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL UNIQUE,
            input_hash TEXT NOT NULL,
            record_id TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK (revision >= 0),
            kind TEXT NOT NULL CHECK (kind IN ('insert', 'update', 'import', 'repair')),
            committed_at TEXT NOT NULL,
            delta_json TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_mutations_record ON mutations(record_id, seq);

        CREATE TABLE IF NOT EXISTS view_prefs (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        ",
    )?;
    Ok(())
}
