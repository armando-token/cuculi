use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use antropic_contract::{Capability, sha256_hex};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::backup::{
    BackupReceipt, BackupVerifyReport, find_latest_verified_backup, verify_backup_file,
};
use crate::error::StorageError;
use crate::locks::utc_now_rfc3339;
use crate::paths::{DataRoot, validate_digest_hex, validate_safe_id};
use crate::sqlite_env::open_writer;

pub const REGISTRY_SCHEMA_VERSION: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantScopeState {
    Granted,
    Revoked,
    Pending,
}

impl GrantScopeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Revoked => "revoked",
            Self::Pending => "pending",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StorageError> {
        match s.to_ascii_lowercase().as_str() {
            "granted" => Ok(Self::Granted),
            "revoked" => Ok(Self::Revoked),
            "pending" => Ok(Self::Pending),
            other => Err(StorageError::InvalidData(format!(
                "invalid grant state '{other}' (expected granted|revoked|pending)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TxState {
    ReceivedVerified,
    WaitingForClose,
    Checkpointed,
    CompatibilityChecked,
    Probation,
    Committed,
    PinnedBlocked,
    Aborted,
}

impl TxState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReceivedVerified => "RECEIVED_VERIFIED",
            Self::WaitingForClose => "WAITING_FOR_CLOSE",
            Self::Checkpointed => "CHECKPOINTED",
            Self::CompatibilityChecked => "COMPATIBILITY_CHECKED",
            Self::Probation => "PROBATION",
            Self::Committed => "COMMITTED",
            Self::PinnedBlocked => "PINNED_BLOCKED",
            Self::Aborted => "ABORTED",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StorageError> {
        match s {
            "RECEIVED_VERIFIED" => Ok(Self::ReceivedVerified),
            "WAITING_FOR_CLOSE" => Ok(Self::WaitingForClose),
            "CHECKPOINTED" => Ok(Self::Checkpointed),
            "COMPATIBILITY_CHECKED" => Ok(Self::CompatibilityChecked),
            "PROBATION" => Ok(Self::Probation),
            "COMMITTED" => Ok(Self::Committed),
            "PINNED_BLOCKED" => Ok(Self::PinnedBlocked),
            "ABORTED" => Ok(Self::Aborted),
            other => Err(StorageError::InvalidData(format!(
                "invalid tx_journal state '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallRecord {
    pub install_id: String,
    pub app_id: String,
    pub display_name: String,
    pub publisher_key_id: String,
    pub active_digest: Option<String>,
    pub previous_digest: Option<String>,
    pub active_version: Option<String>,
    pub data_family: String,
    pub schema_min_read: u32,
    pub schema_write_version: u32,
    pub origin: String,
    pub webkit_store_id: i64,
    pub install_state: String,
    pub capabilities: Vec<Capability>,
    pub spec_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub uninstalled_at: Option<String>,
    pub launcher_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherPinRecord {
    pub install_id: String,
    pub app_id: String,
    pub publisher_key_id: String,
    pub publisher_pubkey_hex: String,
    pub source_label: String,
    pub approved_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRecord {
    pub install_id: String,
    pub publisher_key_id: String,
    pub digest: String,
    pub capability: String,
    pub constrained_scope: String,
    pub state: GrantScopeState,
    pub grant_epoch: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowSessionRecord {
    pub window_label: String,
    pub role: String,
    pub install_id: Option<String>,
    pub registered_origin: String,
    pub window_epoch: u64,
    pub is_open: bool,
    pub opened_at: String,
    pub closed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxJournalEntry {
    pub txn_id: String,
    pub install_id: String,
    pub state: TxState,
    pub old_digest: Option<String>,
    pub new_digest: String,
    pub checkpoint_id: Option<String>,
    pub checkpoint_sha256: Option<String>,
    pub mutation_watermark: Option<i64>,
    pub migration_id: Option<String>,
    pub error_detail: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetReservation {
    pub reservation_id: String,
    pub install_id: Option<String>,
    pub work_class: String,
    pub provider: String,
    pub model: String,
    pub reserved_micro_usd: i64,
    pub status: String,
    pub day_bucket_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalOnlyPolicyRecord {
    pub scope_id: String,
    pub enabled: bool,
    pub verified_local_engines_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InAppAiConfigRecord {
    pub scope_id: String,
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    pub destination_label: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyReceiptRecord {
    pub receipt_id: String,
    pub install_id: Option<String>,
    pub request_id: String,
    pub scope: String,
    pub provider: String,
    pub model: String,
    pub destination: String,
    pub purpose: String,
    pub payload_digest: String,
    pub decision: String,
    pub route: String,
    pub expires_at: String,
    pub consumed: bool,
    pub created_at: String,
    #[serde(default)]
    pub grant_epoch: Option<u64>,
    #[serde(default)]
    pub payload_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralVerdictRecord {
    pub verdict_id: String,
    pub candidate_id: String,
    pub release_digest: String,
    pub spec_hash: String,
    pub tree_digest: String,
    pub evaluator_revision: String,
    pub checks_run_json: String,
    pub disposition: String,
    pub accepted: bool,
    pub summary: String,
    #[serde(default)]
    pub verdict_path: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerationJobRecord {
    pub job_id: String,
    pub caller_label: String,
    pub operation_id: String,
    pub draft_id: String,
    pub request_hash: String,
    pub status: String,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub base_digest: Option<String>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub candidate_path: Option<String>,
    #[serde(default)]
    pub release_digest: Option<String>,
    #[serde(default)]
    pub spec_hash: Option<String>,
    #[serde(default)]
    pub result_json: Option<String>,
    #[serde(default)]
    pub error_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordedBackupReceipt {
    pub install_id: String,
    pub checkpoint_path: String,
    pub sha256: String,
    pub watermark_seq: i64,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationReceiptRecord {
    pub receipt_id: String,
    pub digest: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioOperationRecord {
    pub caller_label: String,
    pub operation_id: String,
    pub op_kind: String,
    pub request_hash: String,
    pub status: String,
    pub install_id: Option<String>,
    pub result_json: Option<String>,
    pub error_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioOpBeginOutcome {
    Accepted,
    Replay(StudioOperationRecord),
    Conflict {
        existing_request_hash: String,
        existing_status: String,
    },
}

pub struct InitAppParams<'a> {
    pub install_id: &'a str,
    pub app_id: &'a str,
    pub display_name: &'a str,
    pub publisher_key_id: &'a str,
    pub publisher_pubkey_hex: &'a str,
    pub active_digest: &'a str,
    pub active_version: &'a str,
    pub data_family: &'a str,
    pub capabilities: &'a [Capability],
    pub initial_epoch: u64,
    pub spec_json: Option<&'a str>,
}

pub struct RegistryDb {
    db_path: PathBuf,
    writer: Mutex<Connection>,
}

impl RegistryDb {
    pub fn open(data_root: &DataRoot) -> Result<Self, StorageError> {
        data_root.ensure_layout()?;
        let db_path = data_root.registry_db_path();
        Self::open_path(db_path)
    }

    pub fn open_path(db_path: PathBuf) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let writer = open_writer(&db_path)?;
        migrate_registry_schema(&writer)?;
        Ok(Self {
            db_path,
            writer: Mutex::new(writer),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn writer_lock(&self) -> Result<MutexGuard<'_, Connection>, StorageError> {
        self.writer
            .lock()
            .map_err(|_| StorageError::LockPoisoned("registry.sqlite mutex poisoned".to_owned()))
    }

    pub fn init_app(&self, params_in: &InitAppParams<'_>) -> Result<InstallRecord, StorageError> {
        validate_safe_id(params_in.install_id, "install_id")?;
        validate_digest_hex(params_in.publisher_key_id)?;
        validate_digest_hex(params_in.active_digest)?;
        if let Some(spec) = params_in.spec_json {
            let _ = antropic_contract::parse_and_validate_app_spec(spec)?;
        }

        let origin = format!("antropic-app://{}.localhost", params_in.install_id);
        let caps_json = serde_json::to_string(params_in.capabilities)
            .map_err(|e| StorageError::InvalidData(format!("capabilities serialize error: {e}")))?;
        let epoch = params_in.initial_epoch.max(1);
        let epoch_i64 = i64::try_from(epoch)
            .map_err(|_| StorageError::NumericOverflow("grant epoch overflow".to_owned()))?;

        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<InstallRecord, StorageError> {
            let now = utc_now_rfc3339();
            let next_store_id: i64 = conn.query_row(
                "SELECT COALESCE(MAX(webkit_store_id), 0) + 1 FROM installs",
                [],
                |r| r.get(0),
            )?;

            conn.execute(
                "INSERT INTO installs (
                    install_id, app_id, display_name, publisher_key_id,
                    active_digest, previous_digest, active_version, data_family,
                    schema_min_read, schema_write_version, origin, webkit_store_id,
                    install_state, capabilities_json, spec_json, created_at, updated_at, uninstalled_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, 1, 1, ?8, ?9, 'ACTIVE', ?10, ?11, ?12, ?12, NULL)
                ON CONFLICT(install_id) DO UPDATE SET
                    app_id = excluded.app_id,
                    display_name = excluded.display_name,
                    publisher_key_id = excluded.publisher_key_id,
                    active_digest = excluded.active_digest,
                    active_version = excluded.active_version,
                    data_family = excluded.data_family,
                    install_state = 'ACTIVE',
                    capabilities_json = excluded.capabilities_json,
                    spec_json = excluded.spec_json,
                    updated_at = excluded.updated_at,
                    uninstalled_at = NULL",
                params![
                    params_in.install_id,
                    params_in.app_id,
                    params_in.display_name,
                    params_in.publisher_key_id,
                    params_in.active_digest,
                    params_in.active_version,
                    params_in.data_family,
                    origin,
                    next_store_id,
                    caps_json,
                    params_in.spec_json,
                    now,
                ],
            )?;

            conn.execute(
                "INSERT INTO publisher_pins (install_id, app_id, publisher_key_id, publisher_pubkey_hex, source_label, approved_at)
                 VALUES (?1, ?2, ?3, ?4, 'local', ?5)
                 ON CONFLICT(install_id) DO UPDATE SET
                    publisher_key_id = excluded.publisher_key_id,
                    publisher_pubkey_hex = excluded.publisher_pubkey_hex",
                params![
                    params_in.install_id,
                    params_in.app_id,
                    params_in.publisher_key_id,
                    params_in.publisher_pubkey_hex,
                    now,
                ],
            )?;

            conn.execute(
                "INSERT INTO grant_epochs (install_id, current_epoch, last_revoked_capability, updated_at)
                 VALUES (?1, ?2, NULL, ?3)
                 ON CONFLICT(install_id) DO UPDATE SET
                    current_epoch = excluded.current_epoch,
                    updated_at = excluded.updated_at",
                params![params_in.install_id, epoch_i64, now],
            )?;

            for cap in params_in.capabilities {
                let cap_str = capability_to_str(*cap);
                conn.execute(
                    "INSERT INTO grant_ledger (install_id, publisher_key_id, digest, capability, constrained_scope, state, grant_epoch, updated_at)
                     VALUES (?1, ?2, ?3, ?4, '*', 'granted', ?5, ?6)
                     ON CONFLICT(install_id, publisher_key_id, digest, capability, constrained_scope) DO UPDATE SET
                        state = 'granted',
                        grant_epoch = excluded.grant_epoch,
                        updated_at = excluded.updated_at",
                    params![
                        params_in.install_id,
                        params_in.publisher_key_id,
                        params_in.active_digest,
                        cap_str,
                        epoch_i64,
                        now,
                    ],
                )?;
            }

            get_install_conn(&conn, params_in.install_id)?.ok_or_else(|| {
                StorageError::Corruption("failed to read back initialized install".to_owned())
            })
        })();

        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn get_install(&self, install_id: &str) -> Result<Option<InstallRecord>, StorageError> {
        let conn = self.writer_lock()?;
        get_install_conn(&conn, install_id)
    }

    pub fn get_publisher_pin(
        &self,
        install_id: &str,
    ) -> Result<Option<PublisherPinRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT install_id, app_id, publisher_key_id, publisher_pubkey_hex, source_label, approved_at
             FROM publisher_pins WHERE install_id = ?1",
            params![install_id],
            |r| {
                Ok(PublisherPinRecord {
                    install_id: r.get(0)?,
                    app_id: r.get(1)?,
                    publisher_key_id: r.get(2)?,
                    publisher_pubkey_hex: r.get(3)?,
                    source_label: r.get(4)?,
                    approved_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn update_active_version(
        &self,
        install_id: &str,
        expected_active_digest: Option<&str>,
        new_digest: &str,
        new_version: &str,
    ) -> Result<(), StorageError> {
        validate_digest_hex(new_digest)?;
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let changed = if let Some(exp) = expected_active_digest {
            conn.execute(
                "UPDATE installs SET previous_digest = active_digest, active_digest = ?1, active_version = ?2, updated_at = ?3
                 WHERE install_id = ?4 AND active_digest = ?5",
                params![new_digest, new_version, now, install_id, exp],
            )?
        } else {
            conn.execute(
                "UPDATE installs SET previous_digest = active_digest, active_digest = ?1, active_version = ?2, updated_at = ?3
                 WHERE install_id = ?4",
                params![new_digest, new_version, now, install_id],
            )?
        };
        if changed != 1 {
            return Err(StorageError::NotFound(format!(
                "install '{install_id}' not found or active_digest CAS mismatch"
            )));
        }
        Ok(())
    }

    pub fn set_install_state(&self, install_id: &str, state: &str) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let changed = conn.execute(
            "UPDATE installs SET install_state = ?1, updated_at = ?2 WHERE install_id = ?3",
            params![state, now, install_id],
        )?;
        if changed != 1 {
            return Err(StorageError::NotFound(format!(
                "install '{install_id}' not found"
            )));
        }
        Ok(())
    }

    pub fn set_launcher_path(
        &self,
        install_id: &str,
        launcher_path: Option<&str>,
    ) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let changed = conn.execute(
            "UPDATE installs SET launcher_path = ?1, updated_at = ?2 WHERE install_id = ?3",
            params![launcher_path, now, install_id],
        )?;
        if changed != 1 {
            return Err(StorageError::NotFound(format!(
                "install '{install_id}' not found"
            )));
        }
        Ok(())
    }

    pub fn mark_uninstalled(&self, install_id: &str) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), StorageError> {
            let now = utc_now_rfc3339();
            let changed = conn.execute(
                "UPDATE installs SET install_state = 'UNINSTALLED', uninstalled_at = ?1, updated_at = ?1 WHERE install_id = ?2",
                params![now, install_id],
            )?;
            if changed != 1 {
                return Err(StorageError::NotFound(format!(
                    "install '{install_id}' not found"
                )));
            }
            conn.execute(
                "UPDATE window_sessions SET is_open = 0, closed_at = ?1 WHERE install_id = ?2 AND is_open = 1",
                params![now, install_id],
            )?;
            conn.execute(
                "UPDATE grant_ledger SET state = 'revoked', updated_at = ?1 WHERE install_id = ?2",
                params![now, install_id],
            )?;
            conn.execute(
                "UPDATE grant_epochs SET current_epoch = current_epoch + 1, updated_at = ?1 WHERE install_id = ?2",
                params![now, install_id],
            )?;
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

    // --- Window sessions ---

    pub fn open_window(
        &self,
        window_label: &str,
        role: &str,
        install_id: Option<&str>,
        registered_origin: &str,
    ) -> Result<WindowSessionRecord, StorageError> {
        if window_label.is_empty()
            || window_label.len() > 128
            || window_label.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidData(
                "window_label must be 1..=128 non-control characters".to_owned(),
            ));
        }
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        conn.execute(
            "INSERT INTO window_sessions (window_label, role, install_id, registered_origin, window_epoch, is_open, opened_at, closed_at)
             VALUES (?1, ?2, ?3, ?4, 1, 1, ?5, NULL)
             ON CONFLICT(window_label) DO UPDATE SET
                role = excluded.role,
                install_id = excluded.install_id,
                registered_origin = excluded.registered_origin,
                window_epoch = window_sessions.window_epoch + 1,
                is_open = 1,
                opened_at = excluded.opened_at,
                closed_at = NULL",
            params![window_label, role, install_id, registered_origin, now],
        )?;
        get_window_conn(&conn, window_label)?
            .ok_or_else(|| StorageError::Corruption("failed to load window session".to_owned()))
    }

    pub fn close_window(&self, window_label: &str) -> Result<bool, StorageError> {
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let changed = conn.execute(
            "UPDATE window_sessions SET is_open = 0, closed_at = ?1 WHERE window_label = ?2 AND is_open = 1",
            params![now, window_label],
        )?;
        Ok(changed > 0)
    }

    pub fn get_window(
        &self,
        window_label: &str,
    ) -> Result<Option<WindowSessionRecord>, StorageError> {
        let conn = self.writer_lock()?;
        get_window_conn(&conn, window_label)
    }

    // --- Grants & Grant Epochs ---

    pub fn get_grant_epoch(&self, install_id: &str) -> Result<u64, StorageError> {
        let conn = self.writer_lock()?;
        let epoch_opt: Option<i64> = conn
            .query_row(
                "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                params![install_id],
                |r| r.get(0),
            )
            .optional()?;
        match epoch_opt {
            Some(v) => u64::try_from(v)
                .map_err(|_| StorageError::Corruption("negative grant_epoch".to_owned())),
            None => Err(StorageError::NotFound(format!(
                "grant epoch not initialized for '{install_id}'"
            ))),
        }
    }

    pub fn list_grants(&self, install_id: &str) -> Result<Vec<GrantRecord>, StorageError> {
        let conn = self.writer_lock()?;
        list_grants_conn(&conn, install_id)
    }

    pub fn set_grant(
        &self,
        install_id: &str,
        publisher_key_id: &str,
        digest: &str,
        capability: &str,
        scope: &str,
        state: GrantScopeState,
    ) -> Result<u64, StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<u64, StorageError> {
            let now = utc_now_rfc3339();
            let cur_epoch: i64 = conn
                .query_row(
                    "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                    params![install_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("install '{install_id}' not initialized"))
                })?;

            let new_epoch = if state == GrantScopeState::Revoked {
                let next = cur_epoch + 1;
                conn.execute(
                    "UPDATE grant_epochs SET current_epoch = ?1, last_revoked_capability = ?2, updated_at = ?3 WHERE install_id = ?4",
                    params![next, capability, now, install_id],
                )?;
                next
            } else {
                cur_epoch
            };

            conn.execute(
                "INSERT INTO grant_ledger (install_id, publisher_key_id, digest, capability, constrained_scope, state, grant_epoch, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(install_id, publisher_key_id, digest, capability, constrained_scope) DO UPDATE SET
                    state = excluded.state,
                    grant_epoch = excluded.grant_epoch,
                    updated_at = excluded.updated_at",
                params![
                    install_id,
                    publisher_key_id,
                    digest,
                    capability,
                    scope,
                    state.as_str(),
                    new_epoch,
                    now,
                ],
            )?;

            u64::try_from(new_epoch)
                .map_err(|_| StorageError::Corruption("negative grant epoch".to_owned()))
        })();
        match res {
            Ok(ep) => {
                conn.execute_batch("COMMIT")?;
                Ok(ep)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn revoke_grant(
        &self,
        install_id: &str,
        capability: &str,
        scope: Option<&str>,
    ) -> Result<u64, StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<u64, StorageError> {
            let now = utc_now_rfc3339();
            let cur_epoch: i64 = conn
                .query_row(
                    "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                    params![install_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("install '{install_id}' not initialized"))
                })?;
            let new_epoch = cur_epoch + 1;

            conn.execute(
                "UPDATE grant_epochs SET current_epoch = ?1, last_revoked_capability = ?2, updated_at = ?3 WHERE install_id = ?4",
                params![new_epoch, capability, now, install_id],
            )?;

            let updated = if let Some(sc) = scope {
                conn.execute(
                    "UPDATE grant_ledger SET state = 'revoked', grant_epoch = ?1, updated_at = ?2
                     WHERE install_id = ?3 AND capability = ?4 AND constrained_scope = ?5",
                    params![new_epoch, now, install_id, capability, sc],
                )?
            } else {
                conn.execute(
                    "UPDATE grant_ledger SET state = 'revoked', grant_epoch = ?1, updated_at = ?2
                     WHERE install_id = ?3 AND capability = ?4",
                    params![new_epoch, now, install_id, capability],
                )?
            };

            if updated == 0 {
                // Insert explicit revocation record on active digest so future checks/rollbacks see revocation.
                let inst = get_install_conn(&conn, install_id)?.ok_or_else(|| {
                    StorageError::NotFound(format!("install '{install_id}' not found"))
                })?;
                let active_digest = inst.active_digest.unwrap_or_else(|| "0".repeat(64));
                conn.execute(
                    "INSERT INTO grant_ledger (install_id, publisher_key_id, digest, capability, constrained_scope, state, grant_epoch, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'revoked', ?6, ?7)",
                    params![
                        install_id,
                        inst.publisher_key_id,
                        active_digest,
                        capability,
                        scope.unwrap_or("*"),
                        new_epoch,
                        now,
                    ],
                )?;
            }

            u64::try_from(new_epoch)
                .map_err(|_| StorageError::Corruption("negative grant epoch".to_owned()))
        })();
        match res {
            Ok(ep) => {
                conn.execute_batch("COMMIT")?;
                Ok(ep)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn upsert_grants_and_bump_epoch(
        &self,
        install_id: &str,
        entries: &[(&str, &str, &str, &str, GrantScopeState)],
    ) -> Result<(u64, Vec<GrantRecord>), StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(u64, Vec<GrantRecord>), StorageError> {
            let now = utc_now_rfc3339();
            let cur_epoch: i64 = conn
                .query_row(
                    "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                    params![install_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("install '{install_id}' not initialized"))
                })?;
            let new_epoch = cur_epoch + 1;
            conn.execute(
                "UPDATE grant_epochs SET current_epoch = ?1, updated_at = ?2 WHERE install_id = ?3",
                params![new_epoch, now, install_id],
            )?;

            for (pub_id, digest, cap, scope, st) in entries {
                conn.execute(
                    "INSERT INTO grant_ledger (install_id, publisher_key_id, digest, capability, constrained_scope, state, grant_epoch, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(install_id, publisher_key_id, digest, capability, constrained_scope) DO UPDATE SET
                        state = excluded.state,
                        grant_epoch = excluded.grant_epoch,
                        updated_at = excluded.updated_at",
                    params![
                        install_id,
                        pub_id,
                        digest,
                        cap,
                        scope,
                        st.as_str(),
                        new_epoch,
                        now,
                    ],
                )?;
            }

            let grants = list_grants_conn(&conn, install_id)?;
            let ep_u64 = u64::try_from(new_epoch)
                .map_err(|_| StorageError::Corruption("negative grant epoch".to_owned()))?;
            Ok((ep_u64, grants))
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

    // --- Local-only policy, privacy receipts, budget ledger & tx_journal ---

    pub fn set_local_only_policy(
        &self,
        scope_id: &str,
        enabled: bool,
        verified_local_engines_json: &str,
    ) -> Result<LocalOnlyPolicyRecord, StorageError> {
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        conn.execute(
            "INSERT INTO local_only_policy (scope_id, enabled, verified_local_engines_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scope_id) DO UPDATE SET
                enabled = excluded.enabled,
                verified_local_engines_json = excluded.verified_local_engines_json,
                updated_at = excluded.updated_at",
            params![scope_id, i64::from(enabled), verified_local_engines_json, now],
        )?;
        Ok(LocalOnlyPolicyRecord {
            scope_id: scope_id.to_owned(),
            enabled,
            verified_local_engines_json: verified_local_engines_json.to_owned(),
            updated_at: now,
        })
    }

    pub fn get_local_only_policy(&self, install_id: &str) -> Result<bool, StorageError> {
        let conn = self.writer_lock()?;
        let specific: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM local_only_policy WHERE scope_id = ?1",
                params![install_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(v) = specific {
            return Ok(v != 0);
        }
        let global: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM local_only_policy WHERE scope_id = '*'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(global.unwrap_or(0) != 0)
    }

    pub fn set_in_app_ai_config(
        &self,
        scope_id: &str,
        provider: &str,
        model: &str,
        endpoint: &str,
        destination_label: &str,
    ) -> Result<InAppAiConfigRecord, StorageError> {
        let scope = scope_id.trim();
        if scope.is_empty() {
            return Err(StorageError::InvalidData(
                "in_app_ai_config scope_id cannot be empty".to_owned(),
            ));
        }
        let norm_provider = provider.trim().to_ascii_lowercase();
        let allowed_providers = ["off", "ollama", "mlx", "openai", "google", "openai-compat"];
        if !allowed_providers.contains(&norm_provider.as_str()) {
            return Err(StorageError::InvalidData(format!(
                "unsupported in-app AI provider '{}'",
                provider
            )));
        }
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let norm_model = model.trim().to_owned();
        let norm_endpoint = endpoint.trim().to_owned();
        let norm_dest = destination_label.trim().to_owned();
        conn.execute(
            "INSERT INTO in_app_ai_config (scope_id, provider, model, endpoint, destination_label, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope_id) DO UPDATE SET
                provider = excluded.provider,
                model = excluded.model,
                endpoint = excluded.endpoint,
                destination_label = excluded.destination_label,
                updated_at = excluded.updated_at",
            params![
                scope,
                norm_provider,
                norm_model,
                norm_endpoint,
                norm_dest,
                now
            ],
        )?;
        Ok(InAppAiConfigRecord {
            scope_id: scope.to_owned(),
            provider: norm_provider,
            model: norm_model,
            endpoint: norm_endpoint,
            destination_label: norm_dest,
            updated_at: now,
        })
    }

    pub fn get_in_app_ai_config(
        &self,
        install_id: Option<&str>,
    ) -> Result<Option<InAppAiConfigRecord>, StorageError> {
        let conn = self.writer_lock()?;
        let fetch = |scope: &str| -> Result<Option<InAppAiConfigRecord>, StorageError> {
            conn.query_row(
                "SELECT scope_id, provider, model, endpoint, destination_label, updated_at
                 FROM in_app_ai_config WHERE scope_id = ?1",
                params![scope],
                |r| {
                    Ok(InAppAiConfigRecord {
                        scope_id: r.get(0)?,
                        provider: r.get(1)?,
                        model: r.get(2)?,
                        endpoint: r.get(3)?,
                        destination_label: r.get(4)?,
                        updated_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
        };

        if let Some(iid) = install_id
            && !iid.trim().is_empty()
            && let Some(specific) = fetch(iid.trim())?
        {
            return Ok(Some(specific));
        }
        fetch("*")
    }

    pub fn record_privacy_receipt(&self, rec: &PrivacyReceiptRecord) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        let grant_epoch_i64 = rec
            .grant_epoch
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::NumericOverflow("grant_epoch exceeds i64".to_owned()))?;
        conn.execute(
            "INSERT INTO privacy_receipts (
                receipt_id, install_id, request_id, scope, provider, model, destination,
                purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch, payload_text
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
            ON CONFLICT(receipt_id) DO UPDATE SET
                decision = excluded.decision,
                consumed = excluded.consumed,
                grant_epoch = excluded.grant_epoch,
                payload_text = COALESCE(excluded.payload_text, privacy_receipts.payload_text)",
            params![
                rec.receipt_id,
                rec.install_id,
                rec.request_id,
                rec.scope,
                rec.provider,
                rec.model,
                rec.destination,
                rec.purpose,
                rec.payload_digest,
                rec.decision,
                rec.route,
                rec.expires_at,
                i64::from(rec.consumed),
                rec.created_at,
                grant_epoch_i64,
                rec.payload_text,
            ],
        )?;
        Ok(())
    }

    pub fn get_privacy_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<PrivacyReceiptRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT receipt_id, install_id, request_id, scope, provider, model, destination,
                    purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch, payload_text
             FROM privacy_receipts WHERE receipt_id = ?1",
            params![receipt_id],
            |r| {
                let ge: Option<i64> = r.get(14)?;
                Ok(PrivacyReceiptRecord {
                    receipt_id: r.get(0)?,
                    install_id: r.get(1)?,
                    request_id: r.get(2)?,
                    scope: r.get(3)?,
                    provider: r.get(4)?,
                    model: r.get(5)?,
                    destination: r.get(6)?,
                    purpose: r.get(7)?,
                    payload_digest: r.get(8)?,
                    decision: r.get(9)?,
                    route: r.get(10)?,
                    expires_at: r.get(11)?,
                    consumed: r.get::<_, i64>(12)? != 0,
                    created_at: r.get(13)?,
                    grant_epoch: ge.and_then(|v| u64::try_from(v).ok()),
                    payload_text: r.get(15)?,
                })
            },
        )
        .optional()
        .map_err(StorageError::from)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_privacy_receipt_atomic(
        &self,
        receipt_id: &str,
        expected_payload_digest: &str,
        expected_provider: &str,
        expected_destination: &str,
        expected_model: &str,
        expected_install_id: Option<&str>,
        current_grant_epoch: Option<u64>,
    ) -> Result<PrivacyReceiptRecord, StorageError> {
        self.consume_privacy_receipt_atomic_bound(
            receipt_id,
            expected_payload_digest,
            None,
            expected_provider,
            expected_destination,
            expected_model,
            expected_install_id,
            current_grant_epoch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_privacy_receipt_atomic_bound(
        &self,
        receipt_id: &str,
        expected_payload_digest: &str,
        expected_goal: Option<&str>,
        expected_provider: &str,
        expected_destination: &str,
        expected_model: &str,
        expected_install_id: Option<&str>,
        current_grant_epoch: Option<u64>,
    ) -> Result<PrivacyReceiptRecord, StorageError> {
        use time::OffsetDateTime;
        use time::format_description::well_known::Rfc3339;

        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<PrivacyReceiptRecord, StorageError> {
            let stored = conn
                .query_row(
                    "SELECT receipt_id, install_id, request_id, scope, provider, model, destination,
                            purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch, payload_text
                     FROM privacy_receipts WHERE receipt_id = ?1",
                    params![receipt_id],
                    |r| {
                        let ge: Option<i64> = r.get(14)?;
                        Ok(PrivacyReceiptRecord {
                            receipt_id: r.get(0)?,
                            install_id: r.get(1)?,
                            request_id: r.get(2)?,
                            scope: r.get(3)?,
                            provider: r.get(4)?,
                            model: r.get(5)?,
                            destination: r.get(6)?,
                            purpose: r.get(7)?,
                            payload_digest: r.get(8)?,
                            decision: r.get(9)?,
                            route: r.get(10)?,
                            expires_at: r.get(11)?,
                            consumed: r.get::<_, i64>(12)? != 0,
                            created_at: r.get(13)?,
                            grant_epoch: ge.and_then(|v| u64::try_from(v).ok()),
                            payload_text: r.get(15)?,
                        })
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("privacy receipt '{receipt_id}' not found"))
                })?;

            if stored.decision != "send_once" {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' decision '{}' is not send_once",
                    stored.decision
                )));
            }
            if stored.consumed {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' has already been consumed"
                )));
            }
            if stored.payload_digest != expected_payload_digest {
                return Err(StorageError::InvalidData(
                    "CONSENT_CHANGED: payload digest mismatch against approved privacy receipt"
                        .to_owned(),
                ));
            }
            if let Some(exp_goal) = expected_goal {
                let pt = stored.payload_text.as_deref().ok_or_else(|| {
                    StorageError::InvalidData(
                        "CONSENT_CHANGED: approved privacy receipt missing canonical payload_text; re-approve disclosure".to_owned(),
                    )
                })?;
                if sha256_hex(pt.as_bytes()) != stored.payload_digest {
                    return Err(StorageError::InvalidData(
                        "CONSENT_CHANGED: stored privacy receipt payload_text digest mismatch"
                            .to_owned(),
                    ));
                }
                let pt_val: serde_json::Value = serde_json::from_str(pt).map_err(|e| {
                    StorageError::InvalidData(format!(
                        "CONSENT_CHANGED: stored privacy receipt payload_text invalid JSON: {e}"
                    ))
                })?;
                if pt_val.get("goal").and_then(|v| v.as_str()) != Some(exp_goal) {
                    return Err(StorageError::InvalidData(
                        "CONSENT_CHANGED: goal changed since privacy disclosure was approved"
                            .to_owned(),
                    ));
                }
            }
            if !stored.provider.eq_ignore_ascii_case(expected_provider) {
                return Err(StorageError::InvalidData(
                    "CONSENT_CHANGED: provider mismatch against approved privacy receipt"
                        .to_owned(),
                ));
            }
            let norm_stored_dest = stored.destination.trim_end_matches('/');
            let norm_exp_dest = expected_destination.trim_end_matches('/');
            if norm_stored_dest != norm_exp_dest {
                return Err(StorageError::InvalidData(
                    "CONSENT_CHANGED: destination mismatch against approved privacy receipt"
                        .to_owned(),
                ));
            }
            if stored.model != expected_model {
                return Err(StorageError::InvalidData(
                    "CONSENT_CHANGED: model mismatch against approved privacy receipt".to_owned(),
                ));
            }
            if stored.install_id.as_deref() != expected_install_id {
                return Err(StorageError::InvalidData(
                    "CONSENT_CHANGED: install_id mismatch against approved privacy receipt"
                        .to_owned(),
                ));
            }
            if expected_install_id.is_some() && stored.grant_epoch != current_grant_epoch {
                return Err(StorageError::InvalidData(
                    "grant epoch changed since privacy disclosure was approved".to_owned(),
                ));
            }

            let expires_at = OffsetDateTime::parse(&stored.expires_at, &Rfc3339).map_err(|e| {
                StorageError::InvalidData(format!("invalid receipt expires_at: {e}"))
            })?;
            if OffsetDateTime::now_utc() >= expires_at {
                return Err(StorageError::InvalidData(
                    "privacy receipt expired; re-approve disclosure before dispatch".to_owned(),
                ));
            }

            let changed = conn.execute(
                "UPDATE privacy_receipts SET consumed = 1 WHERE receipt_id = ?1 AND consumed = 0",
                params![receipt_id],
            )?;
            if changed != 1 {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' could not be consumed atomically"
                )));
            }

            let mut out = stored;
            out.consumed = true;
            Ok(out)
        })();

        match res {
            Ok(out) => {
                conn.execute_batch("COMMIT")?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_privacy_receipt_for_dispatch_atomic(
        &self,
        receipt_id: &str,
        expected_payload_digest: &str,
        override_endpoint: Option<&str>,
        override_provider: Option<&str>,
        override_purpose: Option<&str>,
        clock_advance_sec: i64,
    ) -> Result<PrivacyReceiptRecord, StorageError> {
        use time::format_description::well_known::Rfc3339;
        use time::{Duration, OffsetDateTime};

        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<PrivacyReceiptRecord, StorageError> {
            let stored = conn
                .query_row(
                    "SELECT receipt_id, install_id, request_id, scope, provider, model, destination,
                            purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch, payload_text
                     FROM privacy_receipts WHERE receipt_id = ?1",
                    params![receipt_id],
                    |r| {
                        let ge: Option<i64> = r.get(14)?;
                        Ok(PrivacyReceiptRecord {
                            receipt_id: r.get(0)?,
                            install_id: r.get(1)?,
                            request_id: r.get(2)?,
                            scope: r.get(3)?,
                            provider: r.get(4)?,
                            model: r.get(5)?,
                            destination: r.get(6)?,
                            purpose: r.get(7)?,
                            payload_digest: r.get(8)?,
                            decision: r.get(9)?,
                            route: r.get(10)?,
                            expires_at: r.get(11)?,
                            consumed: r.get::<_, i64>(12)? != 0,
                            created_at: r.get(13)?,
                            grant_epoch: ge.and_then(|v| u64::try_from(v).ok()),
                            payload_text: r.get(15)?,
                        })
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    StorageError::NotFound(format!("privacy receipt '{receipt_id}' not found"))
                })?;

            if stored.decision != "send_once" {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' decision '{}' is not send_once",
                    stored.decision
                )));
            }
            if stored.consumed {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' has already been consumed"
                )));
            }
            if stored.payload_digest != expected_payload_digest {
                return Err(StorageError::InvalidData(
                    "payload digest mismatch against approved privacy receipt; dispatch blocked pre-send".to_owned(),
                ));
            }
            if let Some(ep) = override_endpoint
                && ep != stored.destination
            {
                return Err(StorageError::InvalidData(
                    "destination mismatch against approved privacy receipt; dispatch blocked pre-send".to_owned(),
                ));
            }
            if let Some(prov) = override_provider
                && prov != stored.provider
            {
                return Err(StorageError::InvalidData(
                    "provider mismatch against approved privacy receipt (credential reuse forbidden); dispatch blocked pre-send".to_owned(),
                ));
            }
            if let Some(purp) = override_purpose
                && purp != stored.purpose
            {
                return Err(StorageError::InvalidData(
                    "purpose mismatch against approved privacy receipt; dispatch blocked pre-send"
                        .to_owned(),
                ));
            }

            let expires_at = OffsetDateTime::parse(&stored.expires_at, &Rfc3339).map_err(|e| {
                StorageError::InvalidData(format!("invalid receipt expires_at timestamp: {e}"))
            })?;
            let effective_now = OffsetDateTime::now_utc() + Duration::seconds(clock_advance_sec);
            if effective_now >= expires_at {
                return Err(StorageError::InvalidData(
                    "privacy receipt expired; dispatch blocked pre-send".to_owned(),
                ));
            }

            let changed = conn.execute(
                "UPDATE privacy_receipts SET consumed = 1 WHERE receipt_id = ?1 AND consumed = 0",
                params![receipt_id],
            )?;
            if changed != 1 {
                return Err(StorageError::InvalidData(format!(
                    "privacy receipt '{receipt_id}' could not be consumed atomically"
                )));
            }

            let mut out = stored;
            out.consumed = true;
            Ok(out)
        })();

        match res {
            Ok(out) => {
                conn.execute_batch("COMMIT")?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn check_and_reserve_ai_budget(
        &self,
        install_id: &str,
        reservation_id: &str,
        max_micro_usd: i64,
        estimated_tokens: i64,
        day_bucket_utc: &str,
    ) -> Result<(), StorageError> {
        if max_micro_usd < 0 || estimated_tokens < 0 {
            return Err(StorageError::InvalidData(
                "budget reservation cannot be negative".to_owned(),
            ));
        }
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), StorageError> {
            // Check seeded daily token budget if any 'daily_token_seed' entry exists for today.
            let seed_tokens: Option<i64> = conn
                .query_row(
                    "SELECT COALESCE(SUM(tokens_in), 0) FROM budget_ledger
                     WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'daily_token_seed'",
                    params![install_id, day_bucket_utc],
                    |r| r.get(0),
                )
                .optional()?;

            let seeded = seed_tokens.unwrap_or(0);
            let used_tokens: i64 = conn.query_row(
                "SELECT COALESCE(SUM(tokens_in + tokens_out), 0) FROM budget_ledger
                 WHERE install_id = ?1 AND day_bucket_utc = ?2 AND entry_kind = 'reservation' AND status IN ('RESERVED', 'SETTLED', 'HELD_UNKNOWN')",
                params![install_id, day_bucket_utc],
                |r| r.get(0),
            )?;
            let daily_cap: i64 = 100_000;
            if seeded
                .saturating_add(used_tokens)
                .saturating_add(estimated_tokens)
                > daily_cap
            {
                return Err(StorageError::InvalidData(
                    "daily token quota exceeded".to_owned(),
                ));
            }

            let now = utc_now_rfc3339();
            conn.execute(
                "INSERT INTO budget_ledger (
                    reservation_id, install_id, entry_kind, work_class, provider, model,
                    balance_delta_micro_usd, reserved_micro_usd, settled_micro_usd,
                    tokens_in, tokens_out, usage_known, status, day_bucket_utc, created_at, updated_at
                ) VALUES (?1, ?2, 'reservation', 'in_app_action', 'local', 'broker', 0, ?3, NULL, ?4, 0, 0, 'RESERVED', ?5, ?6, ?6)",
                params![
                    reservation_id,
                    install_id,
                    max_micro_usd,
                    estimated_tokens,
                    day_bucket_utc,
                    now,
                ],
            )?;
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

    pub fn upsert_tx_journal(&self, entry: &TxJournalEntry) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        conn.execute(
            "INSERT INTO tx_journal (
                txn_id, install_id, state, old_digest, new_digest,
                checkpoint_id, checkpoint_sha256, mutation_watermark, migration_id,
                error_detail, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(txn_id) DO UPDATE SET
                state = excluded.state,
                checkpoint_id = excluded.checkpoint_id,
                checkpoint_sha256 = excluded.checkpoint_sha256,
                mutation_watermark = excluded.mutation_watermark,
                migration_id = excluded.migration_id,
                error_detail = excluded.error_detail,
                updated_at = excluded.updated_at",
            params![
                entry.txn_id,
                entry.install_id,
                entry.state.as_str(),
                entry.old_digest,
                entry.new_digest,
                entry.checkpoint_id,
                entry.checkpoint_sha256,
                entry.mutation_watermark,
                entry.migration_id,
                entry.error_detail,
                entry.created_at,
                entry.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn latest_tx_journal(
        &self,
        install_id: &str,
    ) -> Result<Option<TxJournalEntry>, StorageError> {
        let conn = self.writer_lock()?;
        let row = conn
            .query_row(
                "SELECT txn_id, install_id, state, old_digest, new_digest, checkpoint_id, checkpoint_sha256,
                        mutation_watermark, migration_id, error_detail, created_at, updated_at
                 FROM tx_journal WHERE install_id = ?1 ORDER BY updated_at DESC, rowid DESC LIMIT 1",
                params![install_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                    ))
                },
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((
                txn_id,
                install_id,
                state_str,
                old_digest,
                new_digest,
                checkpoint_id,
                checkpoint_sha256,
                mutation_watermark,
                migration_id,
                error_detail,
                created_at,
                updated_at,
            )) => Ok(Some(TxJournalEntry {
                txn_id,
                install_id,
                state: TxState::parse(&state_str)?,
                old_digest,
                new_digest,
                checkpoint_id,
                checkpoint_sha256,
                mutation_watermark,
                migration_id,
                error_detail,
                created_at,
                updated_at,
            })),
        }
    }

    pub fn record_backup_receipt(
        &self,
        install_id: &str,
        receipt: &BackupReceipt,
    ) -> Result<(), StorageError> {
        validate_safe_id(install_id, "install_id")?;
        let totals_json = serde_json::to_string(&receipt.totals_by_currency)
            .map_err(|e| StorageError::InvalidData(format!("totals_json serialize error: {e}")))?;
        let row_count_i64 = i64::try_from(receipt.row_count)
            .map_err(|_| StorageError::NumericOverflow("row_count exceeds i64".to_owned()))?;
        let checkpoint_path = receipt.path.to_string_lossy().into_owned();
        let now = utc_now_rfc3339();
        let conn = self.writer_lock()?;
        conn.execute(
            "INSERT INTO backup_receipts (
                install_id, checkpoint_path, sha256, watermark_seq, row_count, totals_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                install_id,
                checkpoint_path,
                receipt.sha256,
                receipt.mutation_watermark,
                row_count_i64,
                totals_json,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn find_backup_receipt_by_sha256(
        &self,
        install_id: &str,
        sha256: &str,
    ) -> Result<Option<RecordedBackupReceipt>, StorageError> {
        validate_safe_id(install_id, "install_id")?;
        let conn = self.writer_lock()?;
        let row = conn
            .query_row(
                "SELECT install_id, checkpoint_path, sha256, watermark_seq, row_count, totals_json, created_at
                 FROM backup_receipts
                 WHERE install_id = ?1 AND sha256 = ?2
                 ORDER BY receipt_id DESC LIMIT 1",
                params![install_id, sha256],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((
                install_id,
                checkpoint_path,
                sha256,
                watermark_seq,
                row_count_i64,
                totals_json,
                created_at,
            )) => {
                let row_count = u64::try_from(row_count_i64).map_err(|_| {
                    StorageError::Corruption("negative backup row_count".to_owned())
                })?;
                let totals_by_currency: BTreeMap<String, String> =
                    serde_json::from_str(&totals_json).map_err(|e| {
                        StorageError::Corruption(format!("corrupt backup totals_json: {e}"))
                    })?;
                Ok(Some(RecordedBackupReceipt {
                    install_id,
                    checkpoint_path,
                    sha256,
                    watermark_seq,
                    row_count,
                    totals_by_currency,
                    created_at,
                }))
            }
        }
    }

    pub fn list_all_installs(&self) -> Result<Vec<InstallRecord>, StorageError> {
        let conn = self.writer_lock()?;
        let mut stmt = conn
            .prepare("SELECT install_id FROM installs ORDER BY created_at ASC, install_id ASC")?;
        let mut rows = stmt.query([])?;
        let mut ids = Vec::new();
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, String>(0)?);
        }
        drop(rows);
        drop(stmt);

        let mut out = Vec::with_capacity(ids.len());
        for iid in ids {
            if let Some(rec) = get_install_conn(&conn, &iid)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn list_pinned_digests(&self, install_id: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.writer_lock()?;
        let mut stmt = conn.prepare(
            "SELECT digest FROM pinned_digests WHERE install_id = ?1 ORDER BY pinned_at DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(r.get(0)?);
        }
        Ok(out)
    }

    pub fn list_backup_receipts(
        &self,
        install_id: &str,
    ) -> Result<Vec<RecordedBackupReceipt>, StorageError> {
        validate_safe_id(install_id, "install_id")?;
        let conn = self.writer_lock()?;
        let mut stmt = conn.prepare(
            "SELECT install_id, checkpoint_path, sha256, watermark_seq, row_count, totals_json, created_at
             FROM backup_receipts
             WHERE install_id = ?1
             ORDER BY receipt_id DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let row_count_i64: i64 = r.get(4)?;
            let row_count = u64::try_from(row_count_i64)
                .map_err(|_| StorageError::Corruption("negative backup row_count".to_owned()))?;
            let totals_json: String = r.get(5)?;
            let totals_by_currency: BTreeMap<String, String> = serde_json::from_str(&totals_json)
                .map_err(|e| {
                StorageError::Corruption(format!("corrupt backup totals_json: {e}"))
            })?;
            out.push(RecordedBackupReceipt {
                install_id: r.get(0)?,
                checkpoint_path: r.get(1)?,
                sha256: r.get(2)?,
                watermark_seq: r.get(3)?,
                row_count,
                totals_by_currency,
                created_at: r.get(6)?,
            });
        }
        Ok(out)
    }

    pub fn list_privacy_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<PrivacyReceiptRecord>, StorageError> {
        let conn = self.writer_lock()?;
        let lim = i64::try_from(limit.min(500)).unwrap_or(500);
        let mut stmt = conn.prepare(
            "SELECT receipt_id, install_id, request_id, scope, provider, model, destination,
                    purpose, payload_digest, decision, route, expires_at, consumed, created_at, grant_epoch, payload_text
             FROM privacy_receipts
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![lim])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let ge: Option<i64> = r.get(14)?;
            out.push(PrivacyReceiptRecord {
                receipt_id: r.get(0)?,
                install_id: r.get(1)?,
                request_id: r.get(2)?,
                scope: r.get(3)?,
                provider: r.get(4)?,
                model: r.get(5)?,
                destination: r.get(6)?,
                purpose: r.get(7)?,
                payload_digest: r.get(8)?,
                decision: r.get(9)?,
                route: r.get(10)?,
                expires_at: r.get(11)?,
                consumed: r.get::<_, i64>(12)? != 0,
                created_at: r.get(13)?,
                grant_epoch: ge.and_then(|v| u64::try_from(v).ok()),
                payload_text: r.get(15)?,
            });
        }
        Ok(out)
    }

    pub fn list_validation_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<ValidationReceiptRecord>, StorageError> {
        let conn = self.writer_lock()?;
        let lim = i64::try_from(limit.min(500)).unwrap_or(500);
        let mut stmt = conn.prepare(
            "SELECT receipt_id, digest, created_at
             FROM validation_receipts
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![lim])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(ValidationReceiptRecord {
                receipt_id: r.get(0)?,
                digest: r.get(1)?,
                created_at: r.get(2)?,
            });
        }
        Ok(out)
    }

    pub fn begin_or_replay_studio_op(
        &self,
        caller_label: &str,
        operation_id: &str,
        op_kind: &str,
        request_hash: &str,
    ) -> Result<StudioOpBeginOutcome, StorageError> {
        if caller_label.trim().is_empty() || operation_id.trim().is_empty() {
            return Err(StorageError::InvalidData(
                "caller_label and operation_id must be non-empty".to_owned(),
            ));
        }
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<StudioOpBeginOutcome, StorageError> {
            if let Some(existing) = get_studio_op_conn(&conn, caller_label, operation_id)? {
                if existing.request_hash != request_hash {
                    return Ok(StudioOpBeginOutcome::Conflict {
                        existing_request_hash: existing.request_hash,
                        existing_status: existing.status,
                    });
                }
                return Ok(StudioOpBeginOutcome::Replay(existing));
            }
            let now = utc_now_rfc3339();
            conn.execute(
                "INSERT INTO studio_operations (
                    caller_label, operation_id, op_kind, request_hash, status,
                    install_id, result_json, error_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 'running', NULL, NULL, NULL, ?5, ?5)",
                params![caller_label, operation_id, op_kind, request_hash, now],
            )?;
            Ok(StudioOpBeginOutcome::Accepted)
        })();
        match res {
            Ok(out) => {
                conn.execute_batch("COMMIT")?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn complete_studio_op(
        &self,
        caller_label: &str,
        operation_id: &str,
        status: &str,
        install_id: Option<&str>,
        result_json: Option<&str>,
        error_json: Option<&str>,
    ) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        let now = utc_now_rfc3339();
        let changed = conn.execute(
            "UPDATE studio_operations
             SET status = ?1, install_id = COALESCE(?2, install_id),
                 result_json = ?3, error_json = ?4, updated_at = ?5
             WHERE caller_label = ?6 AND operation_id = ?7",
            params![
                status,
                install_id,
                result_json,
                error_json,
                now,
                caller_label,
                operation_id,
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::NotFound(format!(
                "studio_operation ({caller_label}, {operation_id}) not found"
            )));
        }
        Ok(())
    }

    pub fn cancel_studio_op(
        &self,
        caller_label: &str,
        operation_id: &str,
    ) -> Result<Option<StudioOperationRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<Option<StudioOperationRecord>, StorageError> {
            let now = utc_now_rfc3339();
            conn.execute(
                "UPDATE studio_operations
                 SET status = 'canceled', updated_at = ?1
                 WHERE caller_label = ?2 AND operation_id = ?3 AND status IN ('accepted', 'running')",
                params![now, caller_label, operation_id],
            )?;
            get_studio_op_conn(&conn, caller_label, operation_id)
        })();
        match res {
            Ok(out) => {
                conn.execute_batch("COMMIT")?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn get_studio_op(
        &self,
        caller_label: &str,
        operation_id: &str,
    ) -> Result<Option<StudioOperationRecord>, StorageError> {
        let conn = self.writer_lock()?;
        get_studio_op_conn(&conn, caller_label, operation_id)
    }

    pub fn record_behavioral_verdict(
        &self,
        rec: &BehavioralVerdictRecord,
    ) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        conn.execute(
            "INSERT INTO behavioral_verdicts (
                verdict_id, candidate_id, release_digest, spec_hash, tree_digest,
                evaluator_revision, checks_run_json, disposition, accepted,
                summary, verdict_path, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(verdict_id) DO UPDATE SET
                disposition = excluded.disposition,
                accepted = excluded.accepted,
                summary = excluded.summary,
                verdict_path = excluded.verdict_path",
            params![
                rec.verdict_id,
                rec.candidate_id,
                rec.release_digest,
                rec.spec_hash,
                rec.tree_digest,
                rec.evaluator_revision,
                rec.checks_run_json,
                rec.disposition,
                i64::from(rec.accepted),
                rec.summary,
                rec.verdict_path,
                rec.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_latest_accepted_verdict_for_digest(
        &self,
        release_digest: &str,
        evaluator_revision: &str,
    ) -> Result<Option<BehavioralVerdictRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT verdict_id, candidate_id, release_digest, spec_hash, tree_digest,
                    evaluator_revision, checks_run_json, disposition, accepted,
                    summary, verdict_path, created_at
             FROM behavioral_verdicts
             WHERE release_digest = ?1 AND evaluator_revision = ?2 AND accepted = 1 AND disposition = 'ACCEPTED'
             ORDER BY created_at DESC, rowid DESC LIMIT 1",
            params![release_digest, evaluator_revision],
            |r| {
                Ok(BehavioralVerdictRecord {
                    verdict_id: r.get(0)?,
                    candidate_id: r.get(1)?,
                    release_digest: r.get(2)?,
                    spec_hash: r.get(3)?,
                    tree_digest: r.get(4)?,
                    evaluator_revision: r.get(5)?,
                    checks_run_json: r.get(6)?,
                    disposition: r.get(7)?,
                    accepted: r.get::<_, i64>(8)? != 0,
                    summary: r.get(9)?,
                    verdict_path: r.get(10)?,
                    created_at: r.get(11)?,
                })
            },
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn upsert_generation_job(&self, rec: &GenerationJobRecord) -> Result<(), StorageError> {
        let conn = self.writer_lock()?;
        conn.execute(
            "INSERT INTO generation_jobs (
                job_id, caller_label, operation_id, draft_id, request_hash, status,
                install_id, base_digest, receipt_id, candidate_id, candidate_path,
                release_digest, spec_hash, result_json, error_json, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(job_id) DO UPDATE SET
                status = excluded.status,
                candidate_id = COALESCE(excluded.candidate_id, generation_jobs.candidate_id),
                candidate_path = COALESCE(excluded.candidate_path, generation_jobs.candidate_path),
                release_digest = COALESCE(excluded.release_digest, generation_jobs.release_digest),
                spec_hash = COALESCE(excluded.spec_hash, generation_jobs.spec_hash),
                result_json = COALESCE(excluded.result_json, generation_jobs.result_json),
                error_json = COALESCE(excluded.error_json, generation_jobs.error_json),
                updated_at = excluded.updated_at",
            params![
                rec.job_id,
                rec.caller_label,
                rec.operation_id,
                rec.draft_id,
                rec.request_hash,
                rec.status,
                rec.install_id,
                rec.base_digest,
                rec.receipt_id,
                rec.candidate_id,
                rec.candidate_path,
                rec.release_digest,
                rec.spec_hash,
                rec.result_json,
                rec.error_json,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_generation_job_by_id(
        &self,
        job_id: &str,
    ) -> Result<Option<GenerationJobRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT job_id, caller_label, operation_id, draft_id, request_hash, status,
                    install_id, base_digest, receipt_id, candidate_id, candidate_path,
                    release_digest, spec_hash, result_json, error_json, created_at, updated_at
             FROM generation_jobs WHERE job_id = ?1",
            params![job_id],
            map_generation_job_row,
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn get_generation_job_by_op(
        &self,
        caller_label: &str,
        operation_id: &str,
    ) -> Result<Option<GenerationJobRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT job_id, caller_label, operation_id, draft_id, request_hash, status,
                    install_id, base_digest, receipt_id, candidate_id, candidate_path,
                    release_digest, spec_hash, result_json, error_json, created_at, updated_at
             FROM generation_jobs WHERE caller_label = ?1 AND operation_id = ?2",
            params![caller_label, operation_id],
            map_generation_job_row,
        )
        .optional()
        .map_err(StorageError::from)
    }

    pub fn get_generation_job_by_candidate_id(
        &self,
        candidate_id: &str,
    ) -> Result<Option<GenerationJobRecord>, StorageError> {
        let conn = self.writer_lock()?;
        conn.query_row(
            "SELECT job_id, caller_label, operation_id, draft_id, request_hash, status,
                    install_id, base_digest, receipt_id, candidate_id, candidate_path,
                    release_digest, spec_hash, result_json, error_json, created_at, updated_at
             FROM generation_jobs WHERE candidate_id = ?1
             ORDER BY updated_at DESC, rowid DESC LIMIT 1",
            params![candidate_id],
            map_generation_job_row,
        )
        .optional()
        .map_err(StorageError::from)
    }
}

fn map_generation_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GenerationJobRecord> {
    Ok(GenerationJobRecord {
        job_id: r.get(0)?,
        caller_label: r.get(1)?,
        operation_id: r.get(2)?,
        draft_id: r.get(3)?,
        request_hash: r.get(4)?,
        status: r.get(5)?,
        install_id: r.get(6)?,
        base_digest: r.get(7)?,
        receipt_id: r.get(8)?,
        candidate_id: r.get(9)?,
        candidate_path: r.get(10)?,
        release_digest: r.get(11)?,
        spec_hash: r.get(12)?,
        result_json: r.get(13)?,
        error_json: r.get(14)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

pub fn inspect_recovery_state(
    data_root: &DataRoot,
    registry: &RegistryDb,
    install_id: &str,
    simulate_disk_full: bool,
) -> Result<crate::backup::RecoveryInspection, StorageError> {
    validate_safe_id(install_id, "install_id")?;
    let latest_backup = find_latest_verified_backup(data_root, install_id)?;
    let (last_verified_backup, backup_watermark) = match latest_backup {
        Some((p, wm)) => (Some(p), Some(wm)),
        None => (None, None),
    };

    if simulate_disk_full {
        return Ok(crate::backup::RecoveryInspection {
            install_id: install_id.to_owned(),
            mode: "READ_ONLY_RECOVERY".to_owned(),
            integrity_ok: false,
            last_verified_backup,
            recoverable_watermark: backup_watermark,
            reason: Some("DISK_FULL: insufficient space for safe recovery write".to_owned()),
        });
    }

    let install = registry.get_install(install_id)?;
    if let Some(ref inst) = install
        && inst.install_state == "READ_ONLY_RECOVERY"
    {
        return Ok(crate::backup::RecoveryInspection {
            install_id: install_id.to_owned(),
            mode: "READ_ONLY_RECOVERY".to_owned(),
            integrity_ok: false,
            last_verified_backup,
            recoverable_watermark: backup_watermark,
            reason: Some("registry install_state is READ_ONLY_RECOVERY".to_owned()),
        });
    }

    let db_path = data_root.app_db_path(install_id)?;
    if !db_path.exists() {
        return Ok(crate::backup::RecoveryInspection {
            install_id: install_id.to_owned(),
            mode: "READ_ONLY_RECOVERY".to_owned(),
            integrity_ok: false,
            last_verified_backup,
            recoverable_watermark: backup_watermark,
            reason: Some("app.sqlite missing; recovery needed".to_owned()),
        });
    }

    let verify_res: Result<BackupVerifyReport, StorageError> =
        verify_backup_file(&db_path, None, None);
    let live_report = match verify_res {
        Ok(rep) => rep,
        Err(err) => {
            return Ok(crate::backup::RecoveryInspection {
                install_id: install_id.to_owned(),
                mode: "READ_ONLY_RECOVERY".to_owned(),
                integrity_ok: false,
                last_verified_backup,
                recoverable_watermark: backup_watermark,
                reason: Some(format!("app.sqlite failed integrity check: {err}")),
            });
        }
    };

    if let Some(ref inst) = install
        && (live_report.user_version < inst.schema_min_read
            || live_report.user_version > inst.schema_write_version)
    {
        return Ok(crate::backup::RecoveryInspection {
            install_id: install_id.to_owned(),
            mode: "READ_ONLY_RECOVERY".to_owned(),
            integrity_ok: true,
            last_verified_backup,
            recoverable_watermark: backup_watermark.or(Some(live_report.mutation_watermark)),
            reason: Some(format!(
                "schema version {} incompatible with active app [{}, {}]",
                live_report.user_version, inst.schema_min_read, inst.schema_write_version
            )),
        });
    }

    if let Some(tx) = registry.latest_tx_journal(install_id)?
        && let Some(expected_wm) = tx.mutation_watermark
        && tx.state == TxState::Committed
        && live_report.mutation_watermark < expected_wm
    {
        return Ok(crate::backup::RecoveryInspection {
            install_id: install_id.to_owned(),
            mode: "READ_ONLY_RECOVERY".to_owned(),
            integrity_ok: true,
            last_verified_backup,
            recoverable_watermark: backup_watermark,
            reason: Some(format!(
                "evidence disagreement: tx_journal watermark {} > live app.sqlite watermark {}",
                expected_wm, live_report.mutation_watermark
            )),
        });
    }

    Ok(crate::backup::RecoveryInspection {
        install_id: install_id.to_owned(),
        mode: "NORMAL".to_owned(),
        integrity_ok: true,
        last_verified_backup,
        recoverable_watermark: Some(live_report.mutation_watermark),
        reason: None,
    })
}

pub fn default_publisher_key_id() -> String {
    sha256_hex(b"antropic-local-default-publisher")
}

pub fn default_digest_hex() -> String {
    sha256_hex(b"antropic-local-default-digest")
}

pub fn capability_to_str(cap: Capability) -> &'static str {
    match cap {
        Capability::RecordsRead => "records.read",
        Capability::RecordsWrite => "records.write",
        Capability::FileImport => "file.import",
        Capability::FileExport => "file.export",
        Capability::AiSuggest => "ai.suggest",
    }
}

pub fn parse_capability_str(s: &str) -> Result<Capability, StorageError> {
    match s.trim() {
        "records.read" => Ok(Capability::RecordsRead),
        "records.write" => Ok(Capability::RecordsWrite),
        "file.import" => Ok(Capability::FileImport),
        "file.export" => Ok(Capability::FileExport),
        "ai.suggest" => Ok(Capability::AiSuggest),
        other => Err(StorageError::InvalidData(format!(
            "unknown capability '{other}'"
        ))),
    }
}

fn get_install_conn(
    conn: &Connection,
    install_id: &str,
) -> Result<Option<InstallRecord>, StorageError> {
    let row = conn
        .query_row(
            "SELECT install_id, app_id, display_name, publisher_key_id,
                    active_digest, previous_digest, active_version, data_family,
                    schema_min_read, schema_write_version, origin, webkit_store_id,
                    install_state, capabilities_json, spec_json, created_at, updated_at, uninstalled_at,
                    launcher_path
             FROM installs WHERE install_id = ?1",
            params![install_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, u32>(8)?,
                    r.get::<_, u32>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, Option<String>>(14)?,
                    r.get::<_, String>(15)?,
                    r.get::<_, String>(16)?,
                    r.get::<_, Option<String>>(17)?,
                    r.get::<_, Option<String>>(18)?,
                ))
            },
        )
        .optional()?;

    match row {
        None => Ok(None),
        Some((
            install_id,
            app_id,
            display_name,
            publisher_key_id,
            active_digest,
            previous_digest,
            active_version,
            data_family,
            schema_min_read,
            schema_write_version,
            origin,
            webkit_store_id,
            install_state,
            capabilities_json,
            spec_json,
            created_at,
            updated_at,
            uninstalled_at,
            launcher_path,
        )) => {
            let capabilities: Vec<Capability> = serde_json::from_str(&capabilities_json)
                .map_err(|e| StorageError::Corruption(format!("corrupt capabilities_json: {e}")))?;
            Ok(Some(InstallRecord {
                install_id,
                app_id,
                display_name,
                publisher_key_id,
                active_digest,
                previous_digest,
                active_version,
                data_family,
                schema_min_read,
                schema_write_version,
                origin,
                webkit_store_id,
                install_state,
                capabilities,
                spec_json,
                created_at,
                updated_at,
                uninstalled_at,
                launcher_path,
            }))
        }
    }
}

fn get_window_conn(
    conn: &Connection,
    window_label: &str,
) -> Result<Option<WindowSessionRecord>, StorageError> {
    let row = conn
        .query_row(
            "SELECT window_label, role, install_id, registered_origin, window_epoch, is_open, opened_at, closed_at
             FROM window_sessions WHERE window_label = ?1",
            params![window_label],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?;

    match row {
        None => Ok(None),
        Some((
            window_label,
            role,
            install_id,
            registered_origin,
            window_epoch_i64,
            is_open_i64,
            opened_at,
            closed_at,
        )) => {
            let window_epoch = u64::try_from(window_epoch_i64)
                .map_err(|_| StorageError::Corruption("negative window_epoch".to_owned()))?;
            Ok(Some(WindowSessionRecord {
                window_label,
                role,
                install_id,
                registered_origin,
                window_epoch,
                is_open: is_open_i64 != 0,
                opened_at,
                closed_at,
            }))
        }
    }
}

fn list_grants_conn(conn: &Connection, install_id: &str) -> Result<Vec<GrantRecord>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT install_id, publisher_key_id, digest, capability, constrained_scope, state, grant_epoch, updated_at
         FROM grant_ledger WHERE install_id = ?1 ORDER BY capability ASC, constrained_scope ASC, digest ASC",
    )?;
    let mut rows = stmt.query(params![install_id])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let state_str: String = r.get(5)?;
        let epoch_i64: i64 = r.get(6)?;
        out.push(GrantRecord {
            install_id: r.get(0)?,
            publisher_key_id: r.get(1)?,
            digest: r.get(2)?,
            capability: r.get(3)?,
            constrained_scope: r.get(4)?,
            state: GrantScopeState::parse(&state_str)?,
            grant_epoch: u64::try_from(epoch_i64)
                .map_err(|_| StorageError::Corruption("negative grant_epoch".to_owned()))?,
            updated_at: r.get(7)?,
        });
    }
    Ok(out)
}

fn get_studio_op_conn(
    conn: &Connection,
    caller_label: &str,
    operation_id: &str,
) -> Result<Option<StudioOperationRecord>, StorageError> {
    conn.query_row(
        "SELECT caller_label, operation_id, op_kind, request_hash, status,
                install_id, result_json, error_json, created_at, updated_at
         FROM studio_operations
         WHERE caller_label = ?1 AND operation_id = ?2",
        params![caller_label, operation_id],
        |r| {
            Ok(StudioOperationRecord {
                caller_label: r.get(0)?,
                operation_id: r.get(1)?,
                op_kind: r.get(2)?,
                request_hash: r.get(3)?,
                status: r.get(4)?,
                install_id: r.get(5)?,
                result_json: r.get(6)?,
                error_json: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(StorageError::from)
}

fn migrate_registry_schema(conn: &Connection) -> Result<(), StorageError> {
    let current_ver: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current_ver > REGISTRY_SCHEMA_VERSION {
        return Err(StorageError::InvalidData(format!(
            "unsupported forward registry.sqlite schema version {current_ver}"
        )));
    }
    if current_ver == REGISTRY_SCHEMA_VERSION {
        return Ok(());
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res = (|| -> Result<(), StorageError> {
        if current_ver == 0 {
            ensure_v1_tables(conn)?;
            ensure_v2_tables(conn)?;
            ensure_v3_tables(conn)?;
            ensure_v4_tables(conn)?;
            ensure_v5_tables(conn)?;
            ensure_v6_tables(conn)?;
        } else if current_ver == 1 {
            ensure_v2_tables(conn)?;
            ensure_v3_tables(conn)?;
            ensure_v4_tables(conn)?;
            ensure_v5_tables(conn)?;
            ensure_v6_tables(conn)?;
        } else if current_ver == 2 {
            ensure_v3_tables(conn)?;
            ensure_v4_tables(conn)?;
            ensure_v5_tables(conn)?;
            ensure_v6_tables(conn)?;
        } else if current_ver == 3 {
            ensure_v4_tables(conn)?;
            ensure_v5_tables(conn)?;
            ensure_v6_tables(conn)?;
        } else if current_ver == 4 {
            ensure_v5_tables(conn)?;
            ensure_v6_tables(conn)?;
        } else if current_ver == 5 {
            ensure_v6_tables(conn)?;
        }
        conn.execute_batch(&format!("PRAGMA user_version = {REGISTRY_SCHEMA_VERSION};"))?;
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

fn ensure_v1_tables(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS installs (
            install_id TEXT PRIMARY KEY,
            app_id TEXT NOT NULL,
            display_name TEXT NOT NULL,
            publisher_key_id TEXT NOT NULL,
            active_digest TEXT,
            previous_digest TEXT,
            active_version TEXT,
            data_family TEXT NOT NULL,
            schema_min_read INTEGER NOT NULL DEFAULT 1,
            schema_write_version INTEGER NOT NULL DEFAULT 1,
            origin TEXT NOT NULL UNIQUE,
            webkit_store_id INTEGER NOT NULL UNIQUE CHECK (webkit_store_id > 0),
            install_state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (install_state IN ('INSTALLING', 'ACTIVE', 'READ_ONLY_RECOVERY', 'UNINSTALLED')),
            capabilities_json TEXT NOT NULL DEFAULT '[]',
            spec_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            uninstalled_at TEXT
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_installs_app_id ON installs(app_id);

        CREATE TABLE IF NOT EXISTS publisher_pins (
            install_id TEXT PRIMARY KEY REFERENCES installs(install_id) ON DELETE CASCADE,
            app_id TEXT NOT NULL,
            publisher_key_id TEXT NOT NULL,
            publisher_pubkey_hex TEXT NOT NULL,
            source_label TEXT NOT NULL DEFAULT 'local',
            approved_at TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS publisher_rotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            install_id TEXT NOT NULL REFERENCES installs(install_id) ON DELETE CASCADE,
            app_id TEXT NOT NULL,
            old_publisher_key_id TEXT NOT NULL,
            new_publisher_key_id TEXT NOT NULL,
            new_pubkey_hex TEXT NOT NULL,
            sequence INTEGER NOT NULL CHECK (sequence >= 1),
            effective_release TEXT NOT NULL,
            statement_jcs_json TEXT NOT NULL,
            signature_hex TEXT NOT NULL,
            confirmed_at TEXT NOT NULL,
            UNIQUE (install_id, sequence)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS blocked_digests (
            install_id TEXT NOT NULL REFERENCES installs(install_id) ON DELETE CASCADE,
            digest TEXT NOT NULL,
            reason TEXT NOT NULL,
            crash_count INTEGER NOT NULL DEFAULT 0,
            first_crash_at TEXT,
            blocked_at TEXT NOT NULL,
            PRIMARY KEY (install_id, digest)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS pinned_digests (
            install_id TEXT NOT NULL REFERENCES installs(install_id) ON DELETE CASCADE,
            digest TEXT NOT NULL,
            version TEXT NOT NULL,
            reason TEXT NOT NULL,
            pinned_at TEXT NOT NULL,
            PRIMARY KEY (install_id, digest)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS grant_ledger (
            install_id TEXT NOT NULL REFERENCES installs(install_id) ON DELETE CASCADE,
            publisher_key_id TEXT NOT NULL,
            digest TEXT NOT NULL,
            capability TEXT NOT NULL,
            constrained_scope TEXT NOT NULL DEFAULT '*',
            state TEXT NOT NULL CHECK (state IN ('granted', 'revoked', 'pending')),
            grant_epoch INTEGER NOT NULL CHECK (grant_epoch >= 1),
            updated_at TEXT NOT NULL,
            PRIMARY KEY (install_id, publisher_key_id, digest, capability, constrained_scope)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_grant_ledger_lookup ON grant_ledger(install_id, digest, state);

        CREATE TABLE IF NOT EXISTS grant_epochs (
            install_id TEXT PRIMARY KEY REFERENCES installs(install_id) ON DELETE CASCADE,
            current_epoch INTEGER NOT NULL DEFAULT 1 CHECK (current_epoch >= 1),
            last_revoked_capability TEXT,
            updated_at TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS tx_journal (
            txn_id TEXT PRIMARY KEY,
            install_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('RECEIVED_VERIFIED','WAITING_FOR_CLOSE','CHECKPOINTED','COMPATIBILITY_CHECKED','PROBATION','COMMITTED','PINNED_BLOCKED','ABORTED')),
            old_digest TEXT,
            new_digest TEXT NOT NULL,
            checkpoint_id TEXT,
            checkpoint_sha256 TEXT,
            mutation_watermark INTEGER,
            migration_id TEXT,
            error_detail TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_tx_journal_install ON tx_journal(install_id, updated_at);

        CREATE TABLE IF NOT EXISTS budget_ledger (
            reservation_id TEXT PRIMARY KEY,
            install_id TEXT,
            entry_kind TEXT NOT NULL DEFAULT 'reservation' CHECK (entry_kind IN ('credit', 'reservation', 'daily_token_seed')),
            work_class TEXT NOT NULL CHECK (work_class IN ('builder_template','builder_multifile','builder_local','in_app_action','eval_trajectory','seed')),
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            balance_delta_micro_usd INTEGER NOT NULL DEFAULT 0,
            reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
            settled_micro_usd INTEGER CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
            tokens_in INTEGER NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
            tokens_out INTEGER NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
            usage_known INTEGER NOT NULL DEFAULT 0 CHECK (usage_known IN (0, 1)),
            status TEXT NOT NULL CHECK (status IN ('RESERVED','SETTLED','RELEASED','HELD_UNKNOWN')),
            day_bucket_utc TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_budget_ledger_day ON budget_ledger(install_id, day_bucket_utc, status);

        CREATE TABLE IF NOT EXISTS local_only_policy (
            scope_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
            verified_local_engines_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS privacy_receipts (
            receipt_id TEXT PRIMARY KEY,
            install_id TEXT,
            request_id TEXT NOT NULL,
            scope TEXT NOT NULL CHECK (scope IN ('cloud_builder', 'in_app_ai')),
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            destination TEXT NOT NULL,
            purpose TEXT NOT NULL,
            payload_digest TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('send_once', 'use_local', 'cancel')),
            route TEXT NOT NULL CHECK (route IN ('local', 'cloud', 'none')),
            expires_at TEXT NOT NULL,
            consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
            created_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_privacy_receipts_lookup ON privacy_receipts(install_id, request_id, payload_digest);

        CREATE TABLE IF NOT EXISTS window_sessions (
            window_label TEXT PRIMARY KEY,
            role TEXT NOT NULL CHECK (role IN ('studio', 'guest', 'preview')),
            install_id TEXT,
            registered_origin TEXT NOT NULL,
            window_epoch INTEGER NOT NULL DEFAULT 1,
            is_open INTEGER NOT NULL DEFAULT 1 CHECK (is_open IN (0, 1)),
            opened_at TEXT NOT NULL,
            closed_at TEXT
        ) STRICT;

        CREATE TABLE IF NOT EXISTS backup_receipts (
            receipt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            install_id TEXT NOT NULL,
            checkpoint_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            watermark_seq INTEGER NOT NULL,
            row_count INTEGER NOT NULL CHECK (row_count >= 0),
            totals_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_backup_receipts_lookup
            ON backup_receipts(install_id, sha256);
        ",
    )?;
    Ok(())
}

fn ensure_v2_tables(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS validation_receipts (
            receipt_id TEXT PRIMARY KEY,
            digest TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS session_leases (
            lease_id TEXT PRIMARY KEY,
            install_id TEXT NOT NULL,
            digest TEXT NOT NULL,
            pid INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            created_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_session_leases_install
            ON session_leases(install_id, digest);

        CREATE TABLE IF NOT EXISTS repair_jobs (
            job_id TEXT PRIMARY KEY,
            work_class TEXT NOT NULL,
            base_digest TEXT,
            attempts_used INTEGER NOT NULL DEFAULT 0 CHECK (attempts_used >= 0),
            settled_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (settled_micro_usd >= 0),
            consent_revoked INTEGER NOT NULL DEFAULT 0 CHECK (consent_revoked IN (0, 1)),
            last_failure_sig TEXT,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS studio_operations (
            caller_label TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            op_kind TEXT NOT NULL,
            request_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('accepted','running','succeeded','failed','blocked','canceled','unknown_billing')),
            install_id TEXT,
            result_json TEXT,
            error_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (caller_label, operation_id)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_studio_operations_install
            ON studio_operations(install_id, updated_at);
        ",
    )?;
    Ok(())
}

fn ensure_v3_tables(conn: &Connection) -> Result<(), StorageError> {
    ensure_v1_tables(conn)?;
    let mut has_grant_epoch = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(privacy_receipts)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            if name == "grant_epoch" {
                has_grant_epoch = true;
                break;
            }
        }
    }
    if !has_grant_epoch {
        conn.execute_batch("ALTER TABLE privacy_receipts ADD COLUMN grant_epoch INTEGER;")?;
    }

    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS behavioral_verdicts (
            verdict_id TEXT PRIMARY KEY,
            candidate_id TEXT NOT NULL,
            release_digest TEXT NOT NULL,
            spec_hash TEXT NOT NULL,
            tree_digest TEXT NOT NULL,
            evaluator_revision TEXT NOT NULL,
            checks_run_json TEXT NOT NULL,
            disposition TEXT NOT NULL CHECK (disposition IN ('ACCEPTED', 'REJECTED', 'INCONCLUSIVE')),
            accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
            summary TEXT NOT NULL,
            verdict_path TEXT,
            created_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_behavioral_verdicts_digest
            ON behavioral_verdicts(release_digest, evaluator_revision, created_at);

        CREATE TABLE IF NOT EXISTS generation_jobs (
            job_id TEXT PRIMARY KEY,
            caller_label TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            draft_id TEXT NOT NULL,
            request_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('accepted','running','succeeded','failed','blocked','canceled','unknown_billing')),
            install_id TEXT,
            base_digest TEXT,
            receipt_id TEXT,
            candidate_id TEXT,
            candidate_path TEXT,
            release_digest TEXT,
            spec_hash TEXT,
            result_json TEXT,
            error_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (caller_label, operation_id)
        ) STRICT;
        CREATE INDEX IF NOT EXISTS idx_generation_jobs_op
            ON generation_jobs(caller_label, operation_id);
        ",
    )?;
    Ok(())
}

fn ensure_v4_tables(conn: &Connection) -> Result<(), StorageError> {
    ensure_v3_tables(conn)?;
    let mut has_payload_text = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(privacy_receipts)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            if name == "payload_text" {
                has_payload_text = true;
                break;
            }
        }
    }
    if !has_payload_text {
        conn.execute_batch("ALTER TABLE privacy_receipts ADD COLUMN payload_text TEXT;")?;
    }
    Ok(())
}

fn ensure_v5_tables(conn: &Connection) -> Result<(), StorageError> {
    ensure_v4_tables(conn)?;
    let mut has_launcher_path = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(installs)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            if name == "launcher_path" {
                has_launcher_path = true;
                break;
            }
        }
    }
    if !has_launcher_path {
        conn.execute_batch("ALTER TABLE installs ADD COLUMN launcher_path TEXT;")?;
    }
    Ok(())
}

fn ensure_v6_tables(conn: &Connection) -> Result<(), StorageError> {
    ensure_v5_tables(conn)?;
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS in_app_ai_config (
            scope_id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            destination_label TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        ",
    )?;
    Ok(())
}
