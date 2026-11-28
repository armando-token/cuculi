use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use antropic_contract::DesktopHostErrorReason;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::BrokerError;
use crate::vault::KeychainVault;

pub const DEFAULT_RETENTION_DAYS: u64 = 14;

const ALLOWLISTED_DIAGNOSTIC_KEYS: &[&str] = &[
    "timestampUtc",
    "runId",
    "eventKind",
    "event",
    "stage",
    "digest",
    "status",
    "code",
    "reason",
    "errorCode",
    "errorCategory",
    "errorReason",
    "installId",
    "windowLabel",
    "command",
    "requestId",
    "grantEpoch",
    "epoch",
    "durationMs",
    "outcome",
    "route",
    "provider",
    "model",
    "purpose",
    "rowCount",
    "rows",
    "written",
    "batchId",
    "revision",
    "currentRevision",
    "watermarkSeq",
    "mode",
    "valid",
    "acquired",
    "released",
    "ok",
    "clean",
    "prunedRunIds",
    "retainedRunIds",
    "maxAgeDays",
    "canaryScanPassed",
    "lines",
    "exported",
    "deleted",
    "dataDeleted",
    "uninstalled",
    "localOnly",
    "capability",
    "state",
    "priorTransmissionsRecallable",
    "verified",
    "bytes",
    "sha256",
    "backupPath",
    "service",
    "account",
    "stored",
    "found",
];

const SCALAR_ALLOWLISTED_DIAGNOSTIC_KEYS: &[&str] = &[
    "rows",
    "rowCount",
    "written",
    "lines",
    "bytes",
    "revision",
    "currentRevision",
    "watermarkSeq",
    "durationMs",
    "grantEpoch",
    "epoch",
    "maxAgeDays",
    "ok",
    "clean",
    "valid",
    "verified",
    "acquired",
    "released",
    "exported",
    "deleted",
    "dataDeleted",
    "uninstalled",
    "localOnly",
    "stored",
    "found",
    "canaryScanPassed",
    "priorTransmissionsRecallable",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticEvent {
    pub timestamp_utc: String,
    pub run_id: String,
    pub event_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_epoch: Option<u64>,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunMetadata {
    pub run_id: String,
    pub created_at_utc: String,
    pub created_at_epoch_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneReport {
    pub ok: bool,
    pub pruned_run_ids: Vec<String>,
    pub retained_run_ids: Vec<String>,
    pub max_age_days: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagExportReport {
    pub ok: bool,
    pub exported: bool,
    pub out: PathBuf,
    pub lines: usize,
    pub canary_scan_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanaryScanReport {
    pub clean: bool,
    pub scanned_bytes: usize,
}

pub struct Redactor;

impl Redactor {
    pub fn scrub_text(input: &str, extra_canaries: &[String]) -> String {
        let mut out = input.to_owned();
        let mut sorted_canaries: Vec<&str> = extra_canaries
            .iter()
            .map(String::as_str)
            .filter(|c| !c.is_empty())
            .collect();
        sorted_canaries.sort_by_key(|c| std::cmp::Reverse(c.len()));
        for canary in sorted_canaries {
            if out.contains(canary) {
                out = out.replace(canary, "[REDACTED_CANARY]");
            }
        }
        if let Some(home) = env::var_os("HOME") {
            let home_str = home.to_string_lossy();
            if home_str.len() > 1 && out.contains(home_str.as_ref()) {
                out = out.replace(home_str.as_ref(), "$HOME");
            }
        }
        scrub_bearer_tokens(&mut out);
        scrub_pem_blocks(&mut out);
        for prefix in &["sk-", "AIza", "ghp_", "xoxb-"] {
            let mut search_from = 0usize;
            while search_from < out.len() {
                let Some(rel_idx) = out[search_from..].find(prefix) else {
                    break;
                };
                let idx = search_from + rel_idx;
                let tail = &out[idx..];
                let end_rel = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                    .unwrap_or(tail.len());
                if end_rel > prefix.len() {
                    let replacement = "[REDACTED_SECRET]";
                    out.replace_range(idx..idx + end_rel, replacement);
                    search_from = idx + replacement.len();
                } else {
                    search_from = idx + prefix.len();
                }
            }
        }
        out
    }

    pub fn scrub_json(value: &mut Value, extra_canaries: &[String]) {
        match value {
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if SCALAR_ALLOWLISTED_DIAGNOSTIC_KEYS.contains(&k.as_str()) {
                        if !(v.is_number() || v.is_boolean() || v.is_null()) {
                            *v = Value::String("[REDACTED]".to_owned());
                        }
                    } else if (k == "metadata" && v.is_object())
                        || ALLOWLISTED_DIAGNOSTIC_KEYS.contains(&k.as_str())
                    {
                        Self::scrub_json(v, extra_canaries);
                    } else {
                        *v = Value::String("[REDACTED]".to_owned());
                    }
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    Self::scrub_json(item, extra_canaries);
                }
            }
            Value::String(s) => {
                *s = Self::scrub_text(s, extra_canaries);
            }
            _ => {}
        }
    }
}

pub struct CanaryGuard;

impl CanaryGuard {
    pub fn scan_for_leaks(content: &str, canaries: &[&str]) -> Result<(), BrokerError> {
        for canary in canaries {
            if !canary.is_empty() && content.contains(canary) {
                return Err(BrokerError::Validation {
                    reason: DesktopHostErrorReason::InvalidData,
                    message: "canary leak detected: sensitive marker present in output".to_owned(),
                });
            }
        }

        if has_secret_token(content, "sk-", 10)
            || has_secret_token(content, "AIza", 16)
            || has_secret_token(content, "ghp_", 10)
            || has_secret_token(content, "xoxb-", 8)
            || has_bearer_token(content)
            || (content.contains("-----BEGIN ") && content.contains("PRIVATE KEY-----"))
        {
            return Err(BrokerError::Validation {
                reason: DesktopHostErrorReason::InvalidData,
                message: "raw credential pattern detected in output".to_owned(),
            });
        }

        Ok(())
    }
}

fn find_bearer_prefix(haystack: &str, allow_json_escapes: bool) -> Option<(usize, usize)> {
    let bytes = haystack.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    for i in 0..=bytes.len() - 7 {
        if bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            if matches!(bytes[i + 6], b' ' | b'\t' | b'\r' | b'\n') {
                return Some((i, 7));
            }
            if allow_json_escapes
                && i + 7 < bytes.len()
                && bytes[i + 6] == b'\\'
                && matches!(bytes[i + 7], b't' | b'r' | b'n')
            {
                return Some((i, 8));
            }
        }
    }
    None
}

fn scrub_bearer_tokens(out: &mut String) {
    let mut search_from = 0usize;
    while search_from + 7 <= out.len() {
        let Some((rel_idx, prefix_len)) = find_bearer_prefix(&out[search_from..], false) else {
            break;
        };
        let idx = search_from + rel_idx;
        if idx > 0 {
            let prev = out.as_bytes()[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                search_from = idx + prefix_len;
                continue;
            }
        }
        let mut tok_start = idx + prefix_len;
        while tok_start < out.len()
            && matches!(out.as_bytes()[tok_start], b' ' | b'\t' | b'\r' | b'\n')
        {
            tok_start += 1;
        }
        let tail = &out[tok_start..];
        let end_rel = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ';'))
            .unwrap_or(tail.len());
        if end_rel > 0 {
            let tok = &tail[..end_rel];
            if tok == "[REDACTED_SECRET]" || tok == "[REDACTED]" {
                search_from = tok_start + end_rel;
            } else {
                let replacement = "Bearer [REDACTED_SECRET]";
                out.replace_range(idx..tok_start + end_rel, replacement);
                search_from = idx + replacement.len();
            }
        } else {
            search_from = tok_start;
        }
    }
}

fn scrub_pem_blocks(out: &mut String) {
    let mut search_from = 0usize;
    while search_from < out.len() {
        let Some(rel_idx) = out[search_from..].find("-----BEGIN") else {
            break;
        };
        let idx = search_from + rel_idx;
        let tail = &out[idx..];
        let end_rel = if let Some(end_pos) = tail.find("-----END") {
            if let Some(close_rel) = tail[end_pos + 8..].find("-----") {
                end_pos + 8 + close_rel + 5
            } else {
                tail.len()
            }
        } else if let Some(hdr_close) = tail[10..].find("-----") {
            let after_hdr = 10 + hdr_close + 5;
            let rest = &tail[after_hdr..];
            let extra = rest.find(['"', '\'', ',', '}']).unwrap_or(rest.len());
            after_hdr + extra
        } else {
            tail.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                .unwrap_or(tail.len())
        };
        if end_rel > "-----BEGIN".len() {
            let replacement = "[REDACTED_SECRET]";
            out.replace_range(idx..idx + end_rel, replacement);
            search_from = idx + replacement.len();
        } else {
            search_from = idx + "-----BEGIN".len();
        }
    }
}

fn has_bearer_token(content: &str) -> bool {
    let mut search_from = 0usize;
    while search_from + 7 <= content.len() {
        let Some((rel_idx, prefix_len)) = find_bearer_prefix(&content[search_from..], true) else {
            break;
        };
        let idx = search_from + rel_idx;
        if idx > 0 {
            let prev = content.as_bytes()[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                search_from = idx + prefix_len;
                continue;
            }
        }
        let mut tok_start = idx + prefix_len;
        while tok_start < content.len() {
            let bytes = content.as_bytes();
            if matches!(bytes[tok_start], b' ' | b'\t' | b'\r' | b'\n') {
                tok_start += 1;
            } else if tok_start + 1 < bytes.len()
                && bytes[tok_start] == b'\\'
                && matches!(bytes[tok_start + 1], b't' | b'r' | b'n')
            {
                tok_start += 2;
            } else {
                break;
            }
        }
        let tail = &content[tok_start..];
        let tail_bytes = tail.as_bytes();
        let mut tok_len = 0usize;
        while tok_len < tail_bytes.len() {
            let b = tail_bytes[tok_len];
            if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b'}' | b';') {
                break;
            }
            if b == b'\\'
                && tok_len + 1 < tail_bytes.len()
                && matches!(tail_bytes[tok_len + 1], b'n' | b'r' | b't' | b'"' | b'\\')
            {
                break;
            }
            tok_len += 1;
        }
        let tok = &tail[..tok_len];
        if tok == "[REDACTED_SECRET]" || tok == "[REDACTED]" {
            search_from = tok_start + tok_len;
            continue;
        }
        if tok_len >= 6 {
            return true;
        }
        search_from = tok_start + tok_len;
    }
    false
}

fn has_secret_token(content: &str, prefix: &str, min_tail_len: usize) -> bool {
    let mut search_from = 0;
    while let Some(pos) = content[search_from..].find(prefix) {
        let start = search_from + pos + prefix.len();
        let tail_len = content[start..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            .count();
        if tail_len >= min_tail_len {
            return true;
        }
        search_from = start;
    }
    false
}

pub struct DiagnosticLogger {
    runs_dir: PathBuf,
}

impl DiagnosticLogger {
    pub fn new(runs_dir: PathBuf) -> Self {
        Self { runs_dir }
    }

    pub fn log_event(
        &self,
        mut event: DiagnosticEvent,
        vault: Option<&dyn KeychainVault>,
        extra_canaries: &[String],
    ) -> Result<PathBuf, BrokerError> {
        antropic_storage::validate_safe_id(&event.run_id, "run_id")?;
        let run_dir = self.runs_dir.join(&event.run_id);
        fs::create_dir_all(&run_dir)?;

        let meta_path = run_dir.join("metadata.json");
        if !meta_path.exists() {
            let now_s = current_epoch_seconds();
            let meta = RunMetadata {
                run_id: event.run_id.clone(),
                created_at_utc: utc_now_rfc3339(),
                created_at_epoch_s: now_s,
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|e| BrokerError::invalid_data(format!("metadata JSON error: {e}")))?;
            fs::write(&meta_path, meta_bytes)?;
        }

        let mut all_canaries: Vec<String> = extra_canaries.to_vec();
        if let Some(v) = vault {
            all_canaries.extend(v.list_active_secrets_for_redaction());
        }

        Redactor::scrub_json(&mut event.metadata, &all_canaries);
        if let Some(ref mut id) = event.install_id {
            *id = Redactor::scrub_text(id, &all_canaries);
        }

        let mut serialized = serde_json::to_value(&event)
            .map_err(|e| BrokerError::invalid_data(format!("diag event JSON error: {e}")))?;
        Redactor::scrub_json(&mut serialized, &all_canaries);
        let line = serde_json::to_string(&serialized)
            .map_err(|e| BrokerError::invalid_data(format!("diag line serialize error: {e}")))?;

        let log_path = run_dir.join("events.jsonl");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(log_path)
    }
}

pub fn prune_diagnostics(
    runs_dir: &Path,
    max_age_days: u64,
    now_epoch_s: Option<u64>,
) -> Result<PruneReport, BrokerError> {
    let now_s = now_epoch_s.unwrap_or_else(current_epoch_seconds);
    let max_age_secs = max_age_days.saturating_mul(86_400);
    let mut pruned_run_ids = Vec::new();
    let mut retained_run_ids = Vec::new();

    if !runs_dir.exists() {
        return Ok(PruneReport {
            ok: true,
            pruned_run_ids,
            retained_run_ids,
            max_age_days,
        });
    }

    for entry in fs::read_dir(runs_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let run_id = entry.file_name().to_string_lossy().into_owned();
        let created_s = read_run_created_epoch(&path)?;
        if now_s.saturating_sub(created_s) > max_age_secs {
            fs::remove_dir_all(&path)?;
            pruned_run_ids.push(run_id);
        } else {
            retained_run_ids.push(run_id);
        }
    }

    pruned_run_ids.sort();
    retained_run_ids.sort();

    Ok(PruneReport {
        ok: true,
        pruned_run_ids,
        retained_run_ids,
        max_age_days,
    })
}

pub fn export_diagnostics(
    runs_dir: &Path,
    run_id_filter: Option<&str>,
    out_path: &Path,
    extra_canaries: &[String],
    vault: Option<&dyn KeychainVault>,
) -> Result<DiagExportReport, BrokerError> {
    let mut collected_lines: Vec<String> = Vec::new();

    if let Some(rid) = run_id_filter {
        antropic_storage::validate_safe_id(rid, "run_id")?;
        let log_path = runs_dir.join(rid).join("events.jsonl");
        if log_path.exists() {
            let raw = fs::read_to_string(&log_path)?;
            for line in raw.lines() {
                if !line.trim().is_empty() {
                    collected_lines.push(line.to_owned());
                }
            }
        }
    } else if runs_dir.exists() {
        let mut run_dirs: Vec<PathBuf> = fs::read_dir(runs_dir)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        run_dirs.sort();
        for dir in run_dirs {
            let log_path = dir.join("events.jsonl");
            if log_path.exists() {
                let raw = fs::read_to_string(&log_path)?;
                for line in raw.lines() {
                    if !line.trim().is_empty() {
                        collected_lines.push(line.to_owned());
                    }
                }
            }
        }
    }

    let mut all_canaries: Vec<String> = extra_canaries.to_vec();
    if let Some(v) = vault {
        all_canaries.extend(v.list_active_secrets_for_redaction());
    }
    let canary_refs: Vec<&str> = all_canaries.iter().map(String::as_str).collect();

    let joined = collected_lines.join("\n");
    CanaryGuard::scan_for_leaks(&joined, &canary_refs)?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_path)?;
    if !joined.is_empty() {
        writeln!(f, "{joined}")?;
    }
    f.sync_all()?;

    Ok(DiagExportReport {
        ok: true,
        exported: true,
        out: out_path.to_path_buf(),
        lines: collected_lines.len(),
        canary_scan_passed: true,
    })
}

pub fn scan_file_for_canaries(
    file_path: &Path,
    extra_canaries: &[String],
    vault: Option<&dyn KeychainVault>,
) -> Result<CanaryScanReport, BrokerError> {
    let content = fs::read_to_string(file_path)?;
    let mut all_canaries: Vec<String> = extra_canaries.to_vec();
    if let Some(v) = vault {
        all_canaries.extend(v.list_active_secrets_for_redaction());
    }
    let refs: Vec<&str> = all_canaries.iter().map(String::as_str).collect();
    CanaryGuard::scan_for_leaks(&content, &refs)?;
    Ok(CanaryScanReport {
        clean: true,
        scanned_bytes: content.len(),
    })
}

fn read_run_created_epoch(run_dir: &Path) -> Result<u64, BrokerError> {
    let meta_path = run_dir.join("metadata.json");
    if meta_path.exists()
        && let Ok(raw) = fs::read_to_string(&meta_path)
        && let Ok(meta) = serde_json::from_str::<RunMetadata>(&raw)
    {
        return Ok(meta.created_at_epoch_s);
    }
    let dir_meta = fs::metadata(run_dir)?;
    let mtime = dir_meta.modified().unwrap_or(UNIX_EPOCH);
    Ok(mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0))
}

fn current_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn utc_now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}
