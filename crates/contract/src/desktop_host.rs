use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::ContractError;
use crate::json_jcs::{StrictJsonValue, parse_strict_json, strict_to_serde_value};

pub const SDK_MAJOR_VERSION: u32 = 1;
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
pub const MAX_LIST_LIMIT: u32 = 500;
pub const MAX_NOTE_BYTES: usize = 65_536;
pub const MAX_AI_ROW_IDS: usize = 100;

pub const FORBIDDEN_AUTHORITY_KEYS: &[&str] = &[
    "appId",
    "providerUrl",
    "url",
    "sql",
    "path",
    "filePath",
    "grantScope",
    "scope",
    "windowLabel",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    New,
    Approved,
    Hold,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Row {
    pub id: String,
    pub category: String,
    pub amount_minor: String,
    pub currency: String,
    pub status: Status,
    pub note: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Page {
    pub rows: Vec<Row>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    pub filtered_total_minor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered_totals_by_currency: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordsListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordsUpdateRequest {
    pub id: String,
    pub expected_revision: u64,
    pub patch: ReviewPatch,
    pub operation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilesImportTableResult {
    pub batch_id: String,
    pub rows: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canceled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilesExportViewRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilesExportViewResult {
    pub written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canceled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiSuggestPurpose {
    #[serde(rename = "review-anomaly")]
    ReviewAnomaly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiSuggestRequest {
    pub purpose: AiSuggestPurpose,
    pub row_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiRoute {
    Local,
    Cloud,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiSuggestResult {
    pub suggestion: String,
    pub route: AiRoute,
    pub receipt_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionHandshake {
    pub sdk_major: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DesktopHostErrorCode {
    OperationConflict,
    RevisionConflict,
    CapabilityUnavailable,
    BudgetInsufficient,
    ValidationError,
    StorageError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DesktopHostErrorReason {
    Offline,
    UserDenied,
    ConsentExpired,
    ModelMissing,
    CapabilityRevoked,
    QuotaExceeded,
    DiskFull,
    InvalidData,
    ForbiddenAuthority,
    UnsupportedVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DesktopHostError {
    pub code: DesktopHostErrorCode,
    pub retryable: bool,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<DesktopHostErrorReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Validates a signed base-10 integer string (`^-?(0|[1-9][0-9]*)$`, excluding `"-0"`)
/// and parses it as `i64`.
pub fn parse_minor_units(s: &str) -> Result<i64, ContractError> {
    if s.is_empty() || s == "-0" {
        return Err(ContractError::InvalidDesktopHost(format!(
            "invalid minor-unit integer string '{s}'"
        )));
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ContractError::InvalidDesktopHost(format!(
            "invalid minor-unit integer string '{s}'"
        )));
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return Err(ContractError::InvalidDesktopHost(format!(
            "leading zeros forbidden in minor-unit integer string '{s}'"
        )));
    }
    s.parse::<i64>().map_err(|e| {
        ContractError::InvalidDesktopHost(format!(
            "minor-unit integer '{s}' out of signed 64-bit range: {e}"
        ))
    })
}

pub fn validate_iso4217_currency(currency: &str) -> Result<(), ContractError> {
    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ContractError::InvalidDesktopHost(format!(
            "currency '{currency}' must be a 3-letter uppercase ISO-4217 code"
        )));
    }
    Ok(())
}

pub fn check_no_forbidden_authority_keys(value: &StrictJsonValue) -> Result<(), ContractError> {
    match value {
        StrictJsonValue::Object(entries) => {
            for (k, v) in entries {
                if FORBIDDEN_AUTHORITY_KEYS.contains(&k.as_str()) {
                    return Err(ContractError::ForbiddenAuthority(k.clone()));
                }
                check_no_forbidden_authority_keys(v)?;
            }
        }
        StrictJsonValue::Array(items) => {
            for item in items {
                check_no_forbidden_authority_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn parse_strict_host_payload<T: for<'de> Deserialize<'de>>(
    raw_json: &str,
) -> Result<T, ContractError> {
    let strict = parse_strict_json(raw_json)?;
    check_no_forbidden_authority_keys(&strict)?;
    let serde_val = strict_to_serde_value(&strict)?;
    serde_json::from_value(serde_val).map_err(|e| ContractError::InvalidDesktopHost(e.to_string()))
}

impl VersionHandshake {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.sdk_major != SDK_MAJOR_VERSION {
            return Err(ContractError::UnsupportedSdkMajor {
                expected: SDK_MAJOR_VERSION,
                actual: self.sdk_major,
            });
        }
        Ok(())
    }
}

fn resolve_filter_fields<'a>(
    ctx: &str,
    category: Option<&'a str>,
    filter_field: Option<&'a str>,
    filter_value: Option<&'a str>,
) -> Result<Option<(&'a str, &'a str)>, ContractError> {
    if filter_field.is_some() ^ filter_value.is_some() {
        return Err(ContractError::InvalidDesktopHost(format!(
            "{ctx} filterField and filterValue must be provided together"
        )));
    }
    if category.is_some() && filter_field.is_some() {
        return Err(ContractError::InvalidDesktopHost(format!(
            "{ctx} cannot specify both category and filterField"
        )));
    }
    if let Some(cat) = category {
        if cat.is_empty() || cat.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(format!(
                "{ctx} category must be 1..=256 bytes"
            )));
        }
        return Ok(Some(("category", cat)));
    }
    if let (Some(field), Some(val)) = (filter_field, filter_value) {
        if val.is_empty() || val.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(format!(
                "{ctx} filterValue must be 1..=256 bytes"
            )));
        }
        match field {
            "category" => return Ok(Some(("category", val))),
            "status" => {
                if !matches!(val, "new" | "approved" | "hold") {
                    return Err(ContractError::InvalidDesktopHost(format!(
                        "{ctx} status filterValue '{val}' must be one of new|approved|hold"
                    )));
                }
                return Ok(Some(("status", val)));
            }
            other => {
                return Err(ContractError::InvalidDesktopHost(format!(
                    "{ctx} unknown filterField '{other}' (expected category|status)"
                )));
            }
        }
    }
    Ok(None)
}

impl RecordsListRequest {
    pub fn resolved_filter(&self) -> Result<Option<(&str, &str)>, ContractError> {
        resolve_filter_fields(
            "records.list",
            self.category.as_deref(),
            self.filter_field.as_deref(),
            self.filter_value.as_deref(),
        )
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        if self.limit == 0 || self.limit > MAX_LIST_LIMIT {
            return Err(ContractError::InvalidDesktopHost(format!(
                "records.list limit {} must be in 1..={MAX_LIST_LIMIT}",
                self.limit
            )));
        }
        let _ = self.resolved_filter()?;
        if let Some(cur) = &self.cursor
            && (cur.is_empty() || cur.len() > 1024)
        {
            return Err(ContractError::InvalidDesktopHost(
                "records.list cursor must be 1..=1024 bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

impl RecordsUpdateRequest {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.id.is_empty() || self.id.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(
                "records.update id must be 1..=256 bytes".to_owned(),
            ));
        }
        if self.expected_revision > MAX_SAFE_INTEGER {
            return Err(ContractError::InvalidDesktopHost(
                "records.update expectedRevision exceeds MAX_SAFE_INTEGER".to_owned(),
            ));
        }
        if self.operation_id.is_empty() || self.operation_id.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(
                "records.update operationId must be 1..=256 bytes".to_owned(),
            ));
        }
        if self.patch.status.is_none() && self.patch.note.is_none() {
            return Err(ContractError::InvalidDesktopHost(
                "records.update patch must specify at least status or note".to_owned(),
            ));
        }
        if let Some(note) = &self.patch.note
            && note.len() > MAX_NOTE_BYTES
        {
            return Err(ContractError::InvalidDesktopHost(format!(
                "records.update note exceeds {MAX_NOTE_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

impl FilesExportViewRequest {
    pub fn resolved_filter(&self) -> Result<Option<(&str, &str)>, ContractError> {
        resolve_filter_fields(
            "files.exportView",
            self.category.as_deref(),
            self.filter_field.as_deref(),
            self.filter_value.as_deref(),
        )
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        let _ = self.resolved_filter()?;
        Ok(())
    }
}

impl AiSuggestRequest {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.row_ids.is_empty() || self.row_ids.len() > MAX_AI_ROW_IDS {
            return Err(ContractError::InvalidDesktopHost(format!(
                "ai.suggest rowIds length must be in 1..={MAX_AI_ROW_IDS}"
            )));
        }
        let mut seen = HashSet::new();
        for rid in &self.row_ids {
            if rid.is_empty() || rid.len() > 256 {
                return Err(ContractError::InvalidDesktopHost(
                    "ai.suggest rowId must be 1..=256 bytes".to_owned(),
                ));
            }
            if !seen.insert(rid.as_str()) {
                return Err(ContractError::InvalidDesktopHost(format!(
                    "ai.suggest contains duplicate rowId '{rid}'"
                )));
            }
        }
        Ok(())
    }
}

impl Row {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.id.is_empty() || self.id.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(
                "Row id must be 1..=256 bytes".to_owned(),
            ));
        }
        if self.category.is_empty() || self.category.len() > 256 {
            return Err(ContractError::InvalidDesktopHost(
                "Row category must be 1..=256 bytes".to_owned(),
            ));
        }
        let _ = parse_minor_units(&self.amount_minor)?;
        validate_iso4217_currency(&self.currency)?;
        if self.note.len() > MAX_NOTE_BYTES {
            return Err(ContractError::InvalidDesktopHost(format!(
                "Row note exceeds {MAX_NOTE_BYTES} bytes"
            )));
        }
        if self.revision > MAX_SAFE_INTEGER {
            return Err(ContractError::InvalidDesktopHost(
                "Row revision exceeds MAX_SAFE_INTEGER".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Page {
    pub fn validate(&self) -> Result<(), ContractError> {
        let mut row_currencies: HashSet<&str> = HashSet::new();
        for row in &self.rows {
            row.validate()?;
            row_currencies.insert(row.currency.as_str());
        }
        if let Some(next) = &self.next
            && next.is_empty()
        {
            return Err(ContractError::InvalidDesktopHost(
                "Page next cursor cannot be empty when present".to_owned(),
            ));
        }
        let _ = parse_minor_units(&self.filtered_total_minor)?;
        if row_currencies.len() > 1 && self.filtered_totals_by_currency.is_none() {
            return Err(ContractError::InvalidDesktopHost(
                "mixed-currency Page rows require filteredTotalsByCurrency".to_owned(),
            ));
        }
        if let Some(by_cur) = &self.filtered_totals_by_currency {
            for (cur, val) in by_cur {
                validate_iso4217_currency(cur)?;
                let _ = parse_minor_units(val)?;
            }
            if self.rows.is_empty() && !by_cur.is_empty() {
                return Err(ContractError::InvalidDesktopHost(
                    "empty Page rows require empty filteredTotalsByCurrency".to_owned(),
                ));
            }
            for cur in &row_currencies {
                if !by_cur.contains_key(*cur) {
                    return Err(ContractError::InvalidDesktopHost(format!(
                        "filteredTotalsByCurrency missing currency '{cur}' present in rows"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl FilesImportTableResult {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.canceled == Some(true) {
            if !self.batch_id.is_empty() || self.rows != 0 {
                return Err(ContractError::InvalidDesktopHost(
                    "canceled files.importTable result must have empty batchId and rows == 0"
                        .to_owned(),
                ));
            }
        } else if self.batch_id.is_empty() {
            return Err(ContractError::InvalidDesktopHost(
                "non-canceled files.importTable result must have non-empty batchId".to_owned(),
            ));
        }
        Ok(())
    }
}

impl FilesExportViewResult {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.canceled == Some(true) && self.written != 0 {
            return Err(ContractError::InvalidDesktopHost(
                "canceled files.exportView result must have written == 0".to_owned(),
            ));
        }
        Ok(())
    }
}

impl AiSuggestResult {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.suggestion.is_empty() {
            return Err(ContractError::InvalidDesktopHost(
                "ai.suggest suggestion must be non-empty".to_owned(),
            ));
        }
        if self.receipt_id.is_empty() {
            return Err(ContractError::InvalidDesktopHost(
                "ai.suggest receiptId must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }
}

impl DesktopHostError {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.request_id.is_empty() {
            return Err(ContractError::InvalidDesktopHost(
                "DesktopHostError requestId must be non-empty".to_owned(),
            ));
        }
        match self.code {
            DesktopHostErrorCode::RevisionConflict => {
                let rev = self.current_revision.ok_or_else(|| {
                    ContractError::InvalidDesktopHost(
                        "REVISION_CONFLICT error must include currentRevision".to_owned(),
                    )
                })?;
                if rev > MAX_SAFE_INTEGER {
                    return Err(ContractError::InvalidDesktopHost(
                        "currentRevision exceeds MAX_SAFE_INTEGER".to_owned(),
                    ));
                }
            }
            _ => {
                if self.current_revision.is_some() {
                    return Err(ContractError::InvalidDesktopHost(
                        "currentRevision is only valid for REVISION_CONFLICT".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}
