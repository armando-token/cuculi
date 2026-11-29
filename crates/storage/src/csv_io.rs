use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Write};

use antropic_contract::{
    FilesExportViewResult, FilesImportTableResult, Row, Status, parse_minor_units, sha256_hex,
    validate_iso4217_currency,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::app_db::{AppDatabase, parse_status_str, status_to_str};
use crate::error::StorageError;
use crate::locks::utc_now_rfc3339;
use crate::money::{format_minor_units, parse_decimal_to_minor_units};

pub const MAX_CSV_FILE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_CSV_ROWS: usize = 10_000;
pub const MAX_CSV_CELL_BYTES: usize = 65_536;
const PREVIEW_ROW_LIMIT: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CsvColumnMapping {
    #[serde(default, alias = "id")]
    pub id_column: Option<String>,
    #[serde(default, alias = "externalId")]
    pub external_id_column: Option<String>,
    #[serde(default, alias = "category")]
    pub category_column: Option<String>,
    #[serde(default, alias = "amount")]
    pub amount_column: Option<String>,
    #[serde(default, alias = "amountMinor")]
    pub amount_minor_column: Option<String>,
    #[serde(default, alias = "currency")]
    pub currency_column: Option<String>,
    #[serde(default, alias = "status")]
    pub status_column: Option<String>,
    #[serde(default, alias = "note")]
    pub note_column: Option<String>,
    #[serde(default)]
    pub default_currency: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreview {
    pub ok: bool,
    pub delimiter: String,
    pub headers: Vec<String>,
    pub inferred_types: BTreeMap<String, String>,
    pub preview_rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportReport {
    pub batch_id: String,
    pub rows: u64,
    pub input_hash: String,
    pub mapping_hash: String,
    pub first_mutation_seq: i64,
    pub last_mutation_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvExportReport {
    pub written: u64,
}

pub fn preview_csv_file(
    file: File,
    delimiter_override: Option<u8>,
) -> Result<CsvPreview, StorageError> {
    let mut parsed = parse_csv_stream(file, delimiter_override, true)?;
    let mut inferred_types = BTreeMap::new();
    for (idx, header) in parsed.headers.iter().enumerate() {
        let mut col_samples: Vec<&str> = Vec::new();
        for row in parsed.rows.iter().take(50) {
            if let Some(cell) = row.get(idx) {
                col_samples.push(cell.as_str());
            }
        }
        inferred_types.insert(header.clone(), infer_column_type(header, &col_samples));
    }

    for (row_idx, row) in parsed.rows.iter().enumerate() {
        let row_num = row_idx + 2;
        for (col_idx, header) in parsed.headers.iter().enumerate() {
            let Some(raw_cell) = row.get(col_idx) else {
                continue;
            };
            let cell = raw_cell.trim();
            let h_lower = header.trim().to_ascii_lowercase();
            match h_lower.as_str() {
                "amount" | "amount_usd" | "amountusd" | "total" | "price" => {
                    if let Err(e) = parse_decimal_to_minor_units(cell) {
                        parsed
                            .errors
                            .push(format!("row {row_num}, col {}: {e}", col_idx + 1));
                    }
                }
                "amount_minor" | "amountminor" => {
                    if let Err(e) = parse_minor_units(cell) {
                        parsed.errors.push(format!(
                            "row {row_num}, col {}: invalid amount_minor '{cell}': {e}",
                            col_idx + 1
                        ));
                    }
                }
                "currency" | "curr" => {
                    let upper = cell.to_ascii_uppercase();
                    if let Err(e) = validate_iso4217_currency(&upper) {
                        parsed.errors.push(format!(
                            "row {row_num}, col {}: invalid currency '{cell}': {e}",
                            col_idx + 1
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    let preview_rows: Vec<Vec<String>> = parsed
        .rows
        .iter()
        .take(PREVIEW_ROW_LIMIT)
        .cloned()
        .collect();

    Ok(CsvPreview {
        ok: parsed.errors.is_empty(),
        delimiter: delimiter_display(parsed.delimiter),
        headers: parsed.headers,
        inferred_types,
        preview_rows,
        row_count: parsed.rows.len(),
        warnings: parsed.warnings,
        errors: parsed.errors,
    })
}

pub fn import_csv_to_app(
    app_db: &AppDatabase,
    file: File,
    delimiter_override: Option<u8>,
    mapping: Option<&CsvColumnMapping>,
    fault_kill_at_row: Option<usize>,
) -> Result<CsvImportReport, StorageError> {
    let parsed = parse_csv_stream(file, delimiter_override, false)?;
    if !parsed.errors.is_empty() {
        return Err(StorageError::InvalidData(parsed.errors.join("; ")));
    }
    if parsed.rows.is_empty() {
        return Err(StorageError::InvalidData(
            "CSV contains header only and 0 data rows".to_owned(),
        ));
    }

    let resolved_map = resolve_mapping(&parsed.headers, mapping)?;
    let mapping_json = serde_json::to_string(&resolved_map)
        .map_err(|e| StorageError::InvalidData(format!("mapping serialize error: {e}")))?;
    let mapping_hash = sha256_hex(mapping_json.as_bytes());

    let mut seen_external_ids: HashSet<String> = HashSet::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut staged_rows: Vec<ValidatedImportRow> = Vec::with_capacity(parsed.rows.len());

    let batch_id = format!("batch-{}", uuid::Uuid::new_v4());
    for (row_idx, cells) in parsed.rows.iter().enumerate() {
        let row_num = row_idx + 2; // 1-based line number (header is line 1)
        if cells.len() != parsed.headers.len() {
            return Err(StorageError::InvalidData(format!(
                "row {row_num}: expected {} columns, found {}",
                parsed.headers.len(),
                cells.len()
            )));
        }

        let id = if let Some(col_idx) = resolved_map.id_idx {
            let val = cells[col_idx].trim();
            if val.is_empty() || val.len() > 256 {
                return Err(StorageError::InvalidData(format!(
                    "row {row_num}, col {}: id must be 1..=256 bytes",
                    col_idx + 1
                )));
            }
            if !seen_ids.insert(val.to_owned()) {
                return Err(StorageError::InvalidData(format!(
                    "row {row_num}, col {}: duplicate id '{val}'",
                    col_idx + 1
                )));
            }
            val.to_owned()
        } else {
            format!("rec-{}-{:05}", &batch_id[..14], row_idx + 1)
        };

        let external_id = if let Some(col_idx) = resolved_map.external_id_idx {
            let val = cells[col_idx].trim();
            if val.is_empty() {
                None
            } else {
                if !seen_external_ids.insert(val.to_owned()) {
                    return Err(StorageError::InvalidData(format!(
                        "row {row_num}, col {}: duplicate external_id '{val}' in CSV",
                        col_idx + 1
                    )));
                }
                Some(val.to_owned())
            }
        } else {
            None
        };

        let category_col = resolved_map.category_idx.ok_or_else(|| {
            StorageError::InvalidData("missing required 'category' column mapping".to_owned())
        })?;
        let category = cells[category_col].trim().to_owned();
        if category.is_empty() || category.len() > 256 {
            return Err(StorageError::InvalidData(format!(
                "row {row_num}, col {}: category must be 1..=256 bytes",
                category_col + 1
            )));
        }

        let amount_minor = if let Some(minor_col) = resolved_map.amount_minor_idx {
            let raw = cells[minor_col].trim();
            parse_minor_units(raw).map_err(|e| {
                StorageError::InvalidData(format!(
                    "row {row_num}, col {}: invalid amount_minor '{raw}': {e}",
                    minor_col + 1
                ))
            })?
        } else if let Some(amt_col) = resolved_map.amount_idx {
            let raw = cells[amt_col].trim();
            parse_decimal_to_minor_units(raw).map_err(|e| {
                StorageError::InvalidData(format!("row {row_num}, col {}: {e}", amt_col + 1))
            })?
        } else {
            return Err(StorageError::InvalidData(
                "missing required 'amount' or 'amount_minor' column mapping".to_owned(),
            ));
        };

        let currency = if let Some(cur_col) = resolved_map.currency_idx {
            let raw = cells[cur_col].trim().to_ascii_uppercase();
            validate_iso4217_currency(&raw).map_err(|e| {
                StorageError::InvalidData(format!("row {row_num}, col {}: {e}", cur_col + 1))
            })?;
            raw
        } else {
            let default_cur = resolved_map
                .default_currency
                .as_deref()
                .unwrap_or("USD")
                .to_ascii_uppercase();
            validate_iso4217_currency(&default_cur)?;
            default_cur
        };

        let status = if let Some(st_col) = resolved_map.status_idx {
            let raw = cells[st_col].trim();
            if raw.is_empty() {
                Status::New
            } else {
                parse_status_str(raw).map_err(|e| {
                    StorageError::InvalidData(format!("row {row_num}, col {}: {e}", st_col + 1))
                })?
            }
        } else {
            Status::New
        };

        let note = if let Some(note_col) = resolved_map.note_idx {
            let raw = &cells[note_col];
            if raw.len() > antropic_contract::desktop_host::MAX_NOTE_BYTES {
                return Err(StorageError::InvalidData(format!(
                    "row {row_num}, col {}: note exceeds 65536 bytes",
                    note_col + 1
                )));
            }
            raw.clone()
        } else {
            String::new()
        };

        let mut source_fields = BTreeMap::new();
        for (idx, h) in parsed.headers.iter().enumerate() {
            source_fields.insert(h.clone(), cells[idx].clone());
        }
        let source_fields_json = serde_json::to_string(&source_fields)
            .map_err(|e| StorageError::InvalidData(format!("source_fields JSON error: {e}")))?;

        staged_rows.push(ValidatedImportRow {
            id,
            external_id,
            category,
            amount_minor,
            currency,
            status,
            note,
            source_fields_json,
        });
    }

    let conn = app_db.writer_lock()?;
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let tx_res = (|| -> Result<CsvImportReport, StorageError> {
        let existing_batch: Option<String> = conn
            .query_row(
                "SELECT batch_id FROM import_batches WHERE input_hash = ?1 AND mapping_hash = ?2 LIMIT 1",
                params![parsed.input_hash, mapping_hash],
                |r| r.get(0),
            )
            .optional()?;
        if existing_batch.is_some() {
            return Err(StorageError::InvalidData(
                "duplicate import batch: identical file and mapping already imported".to_owned(),
            ));
        }

        let now = utc_now_rfc3339();
        let row_count_i64 = i64::try_from(staged_rows.len())
            .map_err(|_| StorageError::NumericOverflow("row count overflow".to_owned()))?;
        conn.execute(
            "INSERT INTO import_batches (batch_id, input_hash, mapping_hash, row_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                batch_id,
                parsed.input_hash,
                mapping_hash,
                row_count_i64,
                now
            ],
        )?;

        let max_sort: i64 = conn.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM records",
            [],
            |r| r.get(0),
        )?;

        for (idx, row) in staged_rows.iter().enumerate() {
            if let Some(kill_at) = fault_kill_at_row
                && idx + 1 >= kill_at
            {
                return Err(StorageError::Corruption(format!(
                    "simulated fault-kill-at-row triggered at row {}",
                    idx + 1
                )));
            }

            let id_exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM records WHERE id = ?1 LIMIT 1",
                    params![&row.id],
                    |r| r.get(0),
                )
                .optional()?;
            if id_exists.is_some() {
                return Err(StorageError::InvalidData(format!(
                    "row {}: id '{}' already exists in database",
                    idx + 2,
                    row.id
                )));
            }

            if let Some(ref ext_id) = row.external_id {
                let exists: Option<String> = conn
                    .query_row(
                        "SELECT id FROM records WHERE external_id = ?1",
                        params![ext_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_some() {
                    return Err(StorageError::InvalidData(format!(
                        "row {}: external_id '{ext_id}' already exists in database",
                        idx + 2
                    )));
                }
            }

            let sort_order = max_sort + i64::try_from(idx + 1).unwrap_or(i64::MAX);
            conn.execute(
                "INSERT INTO records (id, external_id, batch_id, sort_order, source_fields_json, category, amount_minor, currency, review_status, reviewer_note, revision, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11)",
                params![
                    row.id,
                    row.external_id,
                    batch_id,
                    sort_order,
                    row.source_fields_json,
                    row.category,
                    row.amount_minor,
                    row.currency,
                    status_to_str(row.status),
                    row.note,
                    now,
                ],
            )?;

            let contract_row = Row {
                id: row.id.clone(),
                category: row.category.clone(),
                amount_minor: row.amount_minor.to_string(),
                currency: row.currency.clone(),
                status: row.status,
                note: row.note.clone(),
                revision: 0,
            };
            contract_row.validate()?;
        }

        let result_check = FilesImportTableResult {
            batch_id: batch_id.clone(),
            rows: u64::try_from(staged_rows.len()).unwrap_or(0),
            canceled: None,
        };
        result_check.validate()?;

        Ok(CsvImportReport {
            batch_id,
            rows: result_check.rows,
            input_hash: parsed.input_hash,
            mapping_hash,
            first_mutation_seq: 0,
            last_mutation_seq: 0,
        })
    })();

    match tx_res {
        Ok(report) => {
            conn.execute_batch("COMMIT")?;
            Ok(report)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

pub fn export_app_view_csv(
    app_db: &AppDatabase,
    out_file: File,
    category: Option<&str>,
) -> Result<CsvExportReport, StorageError> {
    export_app_view_csv_filtered(app_db, out_file, category.map(|_| "category"), category)
}

pub fn export_app_view_csv_filtered(
    app_db: &AppDatabase,
    mut out_file: File,
    filter_field: Option<&str>,
    filter_value: Option<&str>,
) -> Result<CsvExportReport, StorageError> {
    let resolved_filter = match (filter_field, filter_value) {
        (None, None) => None,
        (Some(f), Some(v)) => {
            if v.is_empty() || v.len() > 256 {
                return Err(StorageError::InvalidData(
                    "export filterValue must be 1..=256 bytes".to_owned(),
                ));
            }
            match f {
                "category" => Some(("category", v)),
                "status" => {
                    if !matches!(v, "new" | "approved" | "hold") {
                        return Err(StorageError::InvalidData(format!(
                            "invalid export status filter '{v}'"
                        )));
                    }
                    Some(("status", v))
                }
                other => {
                    return Err(StorageError::InvalidData(format!(
                        "unsupported export filterField '{other}'"
                    )));
                }
            }
        }
        _ => {
            return Err(StorageError::InvalidData(
                "export filterField and filterValue must be provided together".to_owned(),
            ));
        }
    };

    let conn = app_db.writer_lock()?;
    let mut rows_to_write: Vec<ExportRow> = Vec::new();
    match resolved_filter {
        Some(("category", cat)) => {
            let mut stmt = conn.prepare(
                "SELECT id, COALESCE(external_id, ''), category, amount_minor, currency, review_status, reviewer_note, revision
                 FROM records WHERE category = ?1 ORDER BY sort_order ASC, id ASC",
            )?;
            let mut qrows = stmt.query(params![cat])?;
            while let Some(r) = qrows.next()? {
                rows_to_write.push(extract_export_row(r)?);
            }
        }
        Some(("status", st)) => {
            let mut stmt = conn.prepare(
                "SELECT id, COALESCE(external_id, ''), category, amount_minor, currency, review_status, reviewer_note, revision
                 FROM records WHERE review_status = ?1 ORDER BY sort_order ASC, id ASC",
            )?;
            let mut qrows = stmt.query(params![st])?;
            while let Some(r) = qrows.next()? {
                rows_to_write.push(extract_export_row(r)?);
            }
        }
        _ => {
            let mut stmt = conn.prepare(
                "SELECT id, COALESCE(external_id, ''), category, amount_minor, currency, review_status, reviewer_note, revision
                 FROM records ORDER BY sort_order ASC, id ASC",
            )?;
            let mut qrows = stmt.query([])?;
            while let Some(r) = qrows.next()? {
                rows_to_write.push(extract_export_row(r)?);
            }
        }
    }
    drop(conn);

    let mut wtr = csv::WriterBuilder::new().from_writer(Vec::new());
    wtr.write_record([
        "id",
        "external_id",
        "category",
        "amount",
        "amount_minor",
        "currency",
        "status",
        "note",
        "revision",
    ])
    .map_err(|e| StorageError::InvalidData(format!("CSV export header error: {e}")))?;

    for row in &rows_to_write {
        let amount_dec = format_minor_units(row.amount_minor);
        let amount_minor_str = row.amount_minor.to_string();
        let rev_str = row.revision.to_string();
        wtr.write_record([
            neutralize_csv_text_cell(&row.id),
            neutralize_csv_text_cell(&row.external_id),
            neutralize_csv_text_cell(&row.category),
            amount_dec,
            amount_minor_str,
            row.currency.clone(),
            neutralize_csv_text_cell(&row.status),
            neutralize_csv_text_cell(&row.note),
            rev_str,
        ])
        .map_err(|e| StorageError::InvalidData(format!("CSV export write error: {e}")))?;
    }

    let bytes = wtr
        .into_inner()
        .map_err(|e| StorageError::InvalidData(format!("CSV writer flush error: {e}")))?;
    out_file.write_all(&bytes)?;
    out_file.sync_all()?;

    let written = u64::try_from(rows_to_write.len()).unwrap_or(0);
    let check = FilesExportViewResult {
        written,
        canceled: None,
    };
    check.validate()?;
    Ok(CsvExportReport { written })
}

pub fn neutralize_csv_text_cell(cell: &str) -> String {
    let trimmed = cell.trim_start_matches(' ');
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || trimmed.starts_with(['=', '+', '-', '@', '\t', '\r'])
    {
        format!("'{cell}")
    } else {
        cell.to_owned()
    }
}

struct ParsedCsvData {
    delimiter: u8,
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    input_hash: String,
    warnings: Vec<String>,
    errors: Vec<String>,
}

struct ValidatedImportRow {
    id: String,
    external_id: Option<String>,
    category: String,
    amount_minor: i64,
    currency: String,
    status: Status,
    note: String,
    source_fields_json: String,
}

struct ExportRow {
    id: String,
    external_id: String,
    category: String,
    amount_minor: i64,
    currency: String,
    status: String,
    note: String,
    revision: i64,
}

fn extract_export_row(r: &rusqlite::Row<'_>) -> Result<ExportRow, StorageError> {
    Ok(ExportRow {
        id: r.get(0)?,
        external_id: r.get(1)?,
        category: r.get(2)?,
        amount_minor: r.get(3)?,
        currency: r.get(4)?,
        status: r.get(5)?,
        note: r.get(6)?,
        revision: r.get(7)?,
    })
}

fn parse_csv_stream(
    file: File,
    delimiter_override: Option<u8>,
    collect_warnings: bool,
) -> Result<ParsedCsvData, StorageError> {
    let meta = file.metadata()?;
    if meta.len() > u64::try_from(MAX_CSV_FILE_BYTES).unwrap_or(u64::MAX) {
        return Err(StorageError::CsvLimitExceeded(format!(
            "CSV file size {} bytes exceeds 10 MiB ({MAX_CSV_FILE_BYTES} bytes) limit",
            meta.len()
        )));
    }

    let mut raw_bytes = Vec::new();
    let mut limited = BufReader::new(file).take(u64::try_from(MAX_CSV_FILE_BYTES + 1).unwrap_or(0));
    limited.read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() > MAX_CSV_FILE_BYTES {
        return Err(StorageError::CsvLimitExceeded(format!(
            "CSV stream exceeds 10 MiB ({MAX_CSV_FILE_BYTES} bytes) limit"
        )));
    }

    let input_hash = sha256_hex(&raw_bytes);
    let content = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&raw_bytes);

    let delimiter = delimiter_override.unwrap_or_else(|| sniff_delimiter(content));
    validate_rfc4180_quote_parity(content, delimiter)?;
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .buffer_capacity(64 * 1024)
        .from_reader(content);

    let mut byte_rec = csv::ByteRecord::new();
    let mut headers: Option<Vec<String>> = None;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut seen_headers: HashSet<String> = HashSet::new();

    let mut record_idx = 0usize;
    while reader
        .read_byte_record(&mut byte_rec)
        .map_err(|e| StorageError::InvalidData(format!("CSV parse error: {e}")))?
    {
        record_idx += 1;
        let mut row_cells = Vec::with_capacity(byte_rec.len());
        for (col_idx, field) in byte_rec.iter().enumerate() {
            if field.len() > MAX_CSV_CELL_BYTES {
                return Err(StorageError::CsvLimitExceeded(format!(
                    "row {record_idx}, col {}: cell size {} bytes exceeds 64 KiB ({MAX_CSV_CELL_BYTES}) limit",
                    col_idx + 1,
                    field.len()
                )));
            }
            let s = std::str::from_utf8(field).map_err(|e| {
                StorageError::InvalidData(format!(
                    "row {record_idx}, col {}: invalid UTF-8 at byte {}: {e}",
                    col_idx + 1,
                    e.valid_up_to()
                ))
            })?;
            row_cells.push(s.to_owned());
        }

        if headers.is_none() {
            for (col_idx, h) in row_cells.iter().enumerate() {
                let trimmed = h.trim();
                if trimmed.is_empty() {
                    errors.push(format!(
                        "row 1, col {}: header name cannot be empty",
                        col_idx + 1
                    ));
                } else if !seen_headers.insert(trimmed.to_ascii_lowercase()) {
                    errors.push(format!(
                        "row 1, col {}: duplicate header '{trimmed}'",
                        col_idx + 1
                    ));
                }
            }
            headers = Some(row_cells.into_iter().map(|s| s.trim().to_owned()).collect());
            continue;
        }

        if rows.len() >= MAX_CSV_ROWS {
            return Err(StorageError::CsvLimitExceeded(format!(
                "CSV row count exceeds maximum of {MAX_CSV_ROWS} data rows"
            )));
        }

        if let Some(ref hdrs) = headers
            && row_cells.len() != hdrs.len()
        {
            errors.push(format!(
                "row {record_idx}: expected {} columns, found {}",
                hdrs.len(),
                row_cells.len()
            ));
        }

        if collect_warnings {
            for (col_idx, cell) in row_cells.iter().enumerate() {
                let t = cell.trim();
                if (t.contains(',') || t.contains('_')) && looks_like_numeric_with_sep(t) {
                    warnings.push(format!(
                        "row {record_idx}, col {}: locale-ambiguous number '{t}' requires explicit mapping decision",
                        col_idx + 1
                    ));
                }
            }
        }

        rows.push(row_cells);
    }

    let headers = headers.ok_or_else(|| {
        StorageError::InvalidData("CSV input is empty (no header row)".to_owned())
    })?;

    Ok(ParsedCsvData {
        delimiter,
        headers,
        rows,
        input_hash,
        warnings,
        errors,
    })
}

fn validate_rfc4180_quote_parity(content: &[u8], delimiter: u8) -> Result<(), StorageError> {
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut i = 0usize;
    while i < content.len() {
        let b = content[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < content.len() && content[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_quotes = false;
                at_field_start = false;
            }
        } else if at_field_start && b == b'"' {
            in_quotes = true;
            at_field_start = false;
        } else {
            at_field_start = b == delimiter || b == b'\n' || b == b'\r';
        }
        i += 1;
    }
    if in_quotes {
        return Err(StorageError::InvalidData(
            "unclosed quoted field at EOF".to_owned(),
        ));
    }
    Ok(())
}

fn sniff_delimiter(content: &[u8]) -> u8 {
    let mut in_quotes = false;
    let mut commas = 0usize;
    let mut tabs = 0usize;
    for &b in content {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if b == b'\n' || b == b'\r' {
                break;
            } else if b == b',' {
                commas += 1;
            } else if b == b'\t' {
                tabs += 1;
            }
        }
    }
    if tabs > commas { b'\t' } else { b',' }
}

fn delimiter_display(d: u8) -> String {
    if d == b'\t' {
        "\t".to_owned()
    } else {
        char::from(d).to_string()
    }
}

fn looks_like_numeric_with_sep(s: &str) -> bool {
    let stripped = s.strip_prefix('-').unwrap_or(s);
    !stripped.is_empty()
        && stripped.bytes().any(|b| b.is_ascii_digit())
        && stripped
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b',' || b == b'.' || b == b'_')
}

fn infer_column_type(header: &str, samples: &[&str]) -> String {
    let lower = header.to_ascii_lowercase();
    if lower.contains("minor") || lower == "revision" {
        return "integer".to_owned();
    }
    if lower.contains("amount") || lower == "total" || lower == "price" {
        return "money".to_owned();
    }
    if lower == "status" || lower == "review_status" || lower == "reviewstatus" {
        return "enum".to_owned();
    }
    if !samples.is_empty()
        && samples
            .iter()
            .all(|s| !s.trim().is_empty() && parse_decimal_to_minor_units(s).is_ok())
    {
        return "money".to_owned();
    }
    "text".to_owned()
}

#[derive(Debug, Serialize)]
struct ResolvedMapping {
    id_idx: Option<usize>,
    external_id_idx: Option<usize>,
    category_idx: Option<usize>,
    amount_idx: Option<usize>,
    amount_minor_idx: Option<usize>,
    currency_idx: Option<usize>,
    status_idx: Option<usize>,
    note_idx: Option<usize>,
    default_currency: Option<String>,
}

fn resolve_mapping(
    headers: &[String],
    explicit: Option<&CsvColumnMapping>,
) -> Result<ResolvedMapping, StorageError> {
    let find_col =
        |target: Option<&str>, aliases: &[&str]| -> Result<Option<usize>, StorageError> {
            if let Some(name) = target {
                let found = headers
                    .iter()
                    .position(|h| h.eq_ignore_ascii_case(name.trim()));
                if found.is_none() {
                    return Err(StorageError::InvalidData(format!(
                        "mapped column '{name}' not found in CSV headers"
                    )));
                }
                return Ok(found);
            }
            Ok(headers
                .iter()
                .position(|h| aliases.iter().any(|a| h.eq_ignore_ascii_case(a))))
        };

    let m = explicit.cloned().unwrap_or_default();
    let id_idx = find_col(m.id_column.as_deref(), &["id", "row_id", "rowid"])?;
    let external_id_idx = find_col(
        m.external_id_column.as_deref(),
        &["external_id", "externalid"],
    )?;
    let category_idx = find_col(m.category_column.as_deref(), &["category", "cat"])?;
    let amount_minor_idx = find_col(
        m.amount_minor_column.as_deref(),
        &["amount_minor", "amountminor"],
    )?;
    let amount_idx = find_col(
        m.amount_column.as_deref(),
        &["amount", "amount_usd", "amountusd", "total", "price"],
    )?;
    let currency_idx = find_col(m.currency_column.as_deref(), &["currency", "curr"])?;
    let status_idx = find_col(
        m.status_column.as_deref(),
        &["status", "review_status", "reviewstatus"],
    )?;
    let note_idx = find_col(
        m.note_column.as_deref(),
        &["note", "reviewer_note", "reviewernote", "notes"],
    )?;

    if category_idx.is_none() {
        return Err(StorageError::InvalidData(
            "CSV must include a 'category' column or explicit categoryColumn mapping".to_owned(),
        ));
    }
    if amount_minor_idx.is_none() && amount_idx.is_none() {
        return Err(StorageError::InvalidData(
            "CSV must include an 'amount' or 'amount_minor' column".to_owned(),
        ));
    }

    Ok(ResolvedMapping {
        id_idx,
        external_id_idx,
        category_idx,
        amount_idx,
        amount_minor_idx,
        currency_idx,
        status_idx,
        note_idx,
        default_currency: m.default_currency,
    })
}
