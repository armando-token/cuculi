use std::collections::HashSet;
use std::path::{Path, PathBuf};

use antropic_contract::{Capability, PackageManifest};
use antropic_storage::{
    DataRoot, GrantRecord, GrantScopeState, InstallRecord, PublisherPinRecord, RegistryDb,
    TxJournalEntry, TxState, WindowSessionRecord, capability_to_str, open_writer,
    validate_digest_hex, validate_safe_id,
};
use nix::sys::signal::kill;
use nix::unistd::Pid;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::error::InstallerError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedDigestRecord {
    pub install_id: String,
    pub digest: String,
    pub reason: String,
    pub crash_count: u64,
    pub first_crash_at: Option<String>,
    pub blocked_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedDigestRecord {
    pub install_id: String,
    pub digest: String,
    pub version: String,
    pub reason: String,
    pub pinned_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherRotationRecord {
    pub install_id: String,
    pub app_id: String,
    pub old_publisher_key_id: String,
    pub new_publisher_key_id: String,
    pub new_pubkey_hex: String,
    pub sequence: u64,
    pub effective_release: String,
    pub statement_jcs_json: String,
    pub signature_hex: String,
    pub confirmed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitActivationParams<'a> {
    pub txn_id: &'a str,
    pub install_id: &'a str,
    pub expected_old_digest: Option<&'a str>,
    pub new_digest: &'a str,
    pub display_name: &'a str,
    pub manifest: &'a PackageManifest,
    pub publisher_pubkey_hex: &'a str,
    pub spec_json: Option<&'a str>,
    pub mutation_watermark: i64,
    pub migration_id: Option<&'a str>,
    pub grant_entries: &'a [(String, String, GrantScopeState)],
    pub rotation: Option<&'a PublisherRotationRecord>,
}

pub struct InstallerRegistry {
    registry: RegistryDb,
    db_path: PathBuf,
}

impl InstallerRegistry {
    pub fn open(data_root: &DataRoot) -> Result<Self, InstallerError> {
        let registry = RegistryDb::open(data_root)?;
        let db_path = registry.db_path().to_path_buf();
        Ok(Self { registry, db_path })
    }

    pub fn registry(&self) -> &RegistryDb {
        &self.registry
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn open_conn(&self) -> Result<Connection, InstallerError> {
        open_writer(&self.db_path).map_err(InstallerError::from)
    }

    pub fn get_install(&self, install_id: &str) -> Result<Option<InstallRecord>, InstallerError> {
        self.registry
            .get_install(install_id)
            .map_err(InstallerError::from)
    }

    pub fn get_publisher_pin(
        &self,
        install_id: &str,
    ) -> Result<Option<PublisherPinRecord>, InstallerError> {
        self.registry
            .get_publisher_pin(install_id)
            .map_err(InstallerError::from)
    }

    pub fn get_grant_epoch(&self, install_id: &str) -> Result<u64, InstallerError> {
        self.registry
            .get_grant_epoch(install_id)
            .map_err(InstallerError::from)
    }

    pub fn list_grants(&self, install_id: &str) -> Result<Vec<GrantRecord>, InstallerError> {
        self.registry
            .list_grants(install_id)
            .map_err(InstallerError::from)
    }

    pub fn upsert_tx_journal(&self, entry: &TxJournalEntry) -> Result<(), InstallerError> {
        self.registry
            .upsert_tx_journal(entry)
            .map_err(InstallerError::from)
    }

    pub fn latest_tx_journal(
        &self,
        install_id: &str,
    ) -> Result<Option<TxJournalEntry>, InstallerError> {
        self.registry
            .latest_tx_journal(install_id)
            .map_err(InstallerError::from)
    }

    pub fn list_all_installs(&self) -> Result<Vec<InstallRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare("SELECT install_id FROM installs ORDER BY created_at ASC, install_id ASC")?;
        let mut rows = stmt.query([])?;
        let mut ids = Vec::new();
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, String>(0)?);
        }
        drop(rows);
        drop(stmt);
        drop(conn);

        let mut out = Vec::with_capacity(ids.len());
        for iid in ids {
            if let Some(rec) = self.registry.get_install(&iid)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn find_installs_by_app_id(
        &self,
        app_id: &str,
    ) -> Result<Vec<InstallRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare("SELECT install_id FROM installs WHERE app_id = ?1 ORDER BY created_at ASC")?;
        let mut rows = stmt.query(params![app_id])?;
        let mut ids = Vec::new();
        while let Some(r) = rows.next()? {
            ids.push(r.get::<_, String>(0)?);
        }
        drop(rows);
        drop(stmt);
        drop(conn);

        let mut out = Vec::with_capacity(ids.len());
        for iid in ids {
            if let Some(rec) = self.registry.get_install(&iid)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn create_installing_placeholder(
        &self,
        install_id: &str,
        manifest: &PackageManifest,
        display_name: &str,
        spec_json: Option<&str>,
    ) -> Result<(), InstallerError> {
        validate_safe_id(install_id, "install_id")?;
        let caps_json = serde_json::to_string(&manifest.capabilities)
            .map_err(|e| InstallerError::InvalidInput(format!("capabilities serialize: {e}")))?;
        let origin = format!("antropic-app://{install_id}.localhost");
        let now = utc_now_rfc3339();
        let conn = self.open_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), InstallerError> {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT install_state FROM installs WHERE install_id = ?1",
                    params![install_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(st) = existing {
                if st != "INSTALLING" && st != "UNINSTALLED" {
                    return Err(InstallerError::CasConflict(format!(
                        "install '{install_id}' already exists in state {st}"
                    )));
                }
                return Ok(());
            }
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
                ) VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, ?5, ?6, ?7, ?8, ?9, 'INSTALLING', ?10, ?11, ?12, ?12, NULL)",
                params![
                    install_id,
                    manifest.app_id,
                    display_name,
                    manifest.publisher_key_id,
                    manifest.data.family,
                    manifest.data.min_read,
                    manifest.data.write_version,
                    origin,
                    next_store_id,
                    caps_json,
                    spec_json,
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

    pub fn delete_incomplete_install(&self, install_id: &str) -> Result<(), InstallerError> {
        let conn = self.open_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), InstallerError> {
            conn.execute(
                "DELETE FROM installs WHERE install_id = ?1 AND (install_state = 'INSTALLING' OR active_digest IS NULL)",
                params![install_id],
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

    pub fn delete_install_records(&self, install_id: &str) -> Result<(), InstallerError> {
        let conn = self.open_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), InstallerError> {
            conn.execute(
                "DELETE FROM window_sessions WHERE install_id = ?1",
                params![install_id],
            )?;
            conn.execute(
                "DELETE FROM backup_receipts WHERE install_id = ?1",
                params![install_id],
            )?;
            conn.execute(
                "DELETE FROM tx_journal WHERE install_id = ?1",
                params![install_id],
            )?;
            conn.execute(
                "DELETE FROM session_leases WHERE install_id = ?1",
                params![install_id],
            )?;
            conn.execute(
                "DELETE FROM installs WHERE install_id = ?1",
                params![install_id],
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

    pub fn commit_activation_tx(
        &self,
        p: &CommitActivationParams<'_>,
    ) -> Result<u64, InstallerError> {
        validate_safe_id(p.install_id, "install_id")?;
        validate_digest_hex(p.new_digest)?;
        let caps_json = serde_json::to_string(&p.manifest.capabilities)
            .map_err(|e| InstallerError::InvalidInput(format!("capabilities serialize: {e}")))?;
        let origin = format!("antropic-app://{}.localhost", p.install_id);
        let now = utc_now_rfc3339();

        let conn = self.open_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<u64, InstallerError> {
            match p.expected_old_digest {
                None => {
                    let existing_state: Option<(String, Option<String>)> = conn
                        .query_row(
                            "SELECT install_state, active_digest FROM installs WHERE install_id = ?1",
                            params![p.install_id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;

                    if let Some((st, active)) = existing_state {
                        if st != "INSTALLING" && st != "UNINSTALLED" && active.is_some() {
                            return Err(InstallerError::CasConflict(format!(
                                "install '{}' already active with another digest",
                                p.install_id
                            )));
                        }
                        let changed = conn.execute(
                            "UPDATE installs SET
                                app_id = ?1,
                                display_name = ?2,
                                publisher_key_id = ?3,
                                previous_digest = NULL,
                                active_digest = ?4,
                                active_version = ?5,
                                data_family = ?6,
                                schema_min_read = ?7,
                                schema_write_version = ?8,
                                install_state = 'ACTIVE',
                                capabilities_json = ?9,
                                spec_json = COALESCE(?10, spec_json),
                                updated_at = ?11,
                                uninstalled_at = NULL
                             WHERE install_id = ?12",
                            params![
                                p.manifest.app_id,
                                p.display_name,
                                p.manifest.publisher_key_id,
                                p.new_digest,
                                p.manifest.version,
                                p.manifest.data.family,
                                p.manifest.data.min_read,
                                p.manifest.data.write_version,
                                caps_json,
                                p.spec_json,
                                now,
                                p.install_id,
                            ],
                        )?;
                        if changed != 1 {
                            return Err(InstallerError::CasConflict(format!(
                                "failed updating install '{}'",
                                p.install_id
                            )));
                        }
                    } else {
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
                            ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, ?11, 'ACTIVE', ?12, ?13, ?14, ?14, NULL)",
                            params![
                                p.install_id,
                                p.manifest.app_id,
                                p.display_name,
                                p.manifest.publisher_key_id,
                                p.new_digest,
                                p.manifest.version,
                                p.manifest.data.family,
                                p.manifest.data.min_read,
                                p.manifest.data.write_version,
                                origin,
                                next_store_id,
                                caps_json,
                                p.spec_json,
                                now,
                            ],
                        )?;
                    }
                }
                Some(old_dig) => {
                    let changed = conn.execute(
                        "UPDATE installs SET
                            previous_digest = active_digest,
                            active_digest = ?1,
                            active_version = ?2,
                            publisher_key_id = ?3,
                            data_family = ?4,
                            schema_min_read = ?5,
                            schema_write_version = ?6,
                            capabilities_json = ?7,
                            spec_json = COALESCE(?8, spec_json),
                            install_state = 'ACTIVE',
                            updated_at = ?9,
                            uninstalled_at = NULL
                         WHERE install_id = ?10 AND active_digest = ?11",
                        params![
                            p.new_digest,
                            p.manifest.version,
                            p.manifest.publisher_key_id,
                            p.manifest.data.family,
                            p.manifest.data.min_read,
                            p.manifest.data.write_version,
                            caps_json,
                            p.spec_json,
                            now,
                            p.install_id,
                            old_dig,
                        ],
                    )?;
                    if changed != 1 {
                        return Err(InstallerError::CasConflict(format!(
                            "installs active_digest CAS mismatch for '{}'",
                            p.install_id
                        )));
                    }
                }
            }

            conn.execute(
                "INSERT INTO publisher_pins (
                    install_id, app_id, publisher_key_id, publisher_pubkey_hex, source_label, approved_at
                 ) VALUES (?1, ?2, ?3, ?4, 'local', ?5)
                 ON CONFLICT(install_id) DO UPDATE SET
                    publisher_key_id = excluded.publisher_key_id,
                    publisher_pubkey_hex = excluded.publisher_pubkey_hex,
                    approved_at = excluded.approved_at",
                params![
                    p.install_id,
                    p.manifest.app_id,
                    p.manifest.publisher_key_id,
                    p.publisher_pubkey_hex,
                    now,
                ],
            )?;

            if let Some(rot) = p.rotation {
                let seq_i64 = i64::try_from(rot.sequence).map_err(|_| {
                    InstallerError::KeyRotationInvalid("rotation sequence overflow".to_owned())
                })?;
                conn.execute(
                    "INSERT INTO publisher_rotations (
                        install_id, app_id, old_publisher_key_id, new_publisher_key_id,
                        new_pubkey_hex, sequence, effective_release, statement_jcs_json,
                        signature_hex, confirmed_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        rot.install_id,
                        rot.app_id,
                        rot.old_publisher_key_id,
                        rot.new_publisher_key_id,
                        rot.new_pubkey_hex,
                        seq_i64,
                        rot.effective_release,
                        rot.statement_jcs_json,
                        rot.signature_hex,
                        rot.confirmed_at,
                    ],
                )?;
            }

            let cur_epoch: Option<i64> = conn
                .query_row(
                    "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                    params![p.install_id],
                    |r| r.get(0),
                )
                .optional()?;

            let new_epoch = match (p.expected_old_digest, cur_epoch) {
                (Some(_), Some(ep)) => ep + 1,
                (None, Some(ep)) => ep + 1,
                (_, None) => 1,
            };

            conn.execute(
                "INSERT INTO grant_epochs (install_id, current_epoch, last_revoked_capability, updated_at)
                 VALUES (?1, ?2, NULL, ?3)
                 ON CONFLICT(install_id) DO UPDATE SET
                    current_epoch = excluded.current_epoch,
                    updated_at = excluded.updated_at",
                params![p.install_id, new_epoch, now],
            )?;

            conn.execute(
                "DELETE FROM grant_ledger
                 WHERE install_id = ?1
                   AND (digest != ?2 OR publisher_key_id != ?3)
                   AND state != 'revoked'",
                params![p.install_id, p.new_digest, p.manifest.publisher_key_id],
            )?;

            for (cap, scope, state) in p.grant_entries {
                conn.execute(
                    "DELETE FROM grant_ledger
                     WHERE install_id = ?1 AND capability = ?2 AND constrained_scope = ?3
                       AND (digest != ?4 OR publisher_key_id != ?5)",
                    params![
                        p.install_id,
                        cap,
                        scope,
                        p.new_digest,
                        p.manifest.publisher_key_id
                    ],
                )?;
                conn.execute(
                    "INSERT INTO grant_ledger (
                        install_id, publisher_key_id, digest, capability, constrained_scope,
                        state, grant_epoch, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(install_id, publisher_key_id, digest, capability, constrained_scope) DO UPDATE SET
                        state = excluded.state,
                        grant_epoch = excluded.grant_epoch,
                        updated_at = excluded.updated_at",
                    params![
                        p.install_id,
                        p.manifest.publisher_key_id,
                        p.new_digest,
                        cap,
                        scope,
                        state.as_str(),
                        new_epoch,
                        now,
                    ],
                )?;
            }

            conn.execute(
                "UPDATE tx_journal SET
                    state = 'COMMITTED',
                    mutation_watermark = ?1,
                    migration_id = COALESCE(?2, migration_id),
                    updated_at = ?3
                 WHERE txn_id = ?4",
                params![p.mutation_watermark, p.migration_id, now, p.txn_id],
            )?;

            u64::try_from(new_epoch)
                .map_err(|_| InstallerError::CasConflict("negative grant epoch".to_owned()))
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

    pub fn list_open_windows_for_install(
        &self,
        install_id: &str,
    ) -> Result<Vec<WindowSessionRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn.prepare(
            "SELECT window_label, role, install_id, registered_origin, window_epoch, is_open, opened_at, closed_at
             FROM window_sessions WHERE install_id = ?1 AND is_open = 1",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let epoch_i64: i64 = r.get(4)?;
            let is_open_i64: i64 = r.get(5)?;
            out.push(WindowSessionRecord {
                window_label: r.get(0)?,
                role: r.get(1)?,
                install_id: r.get(2)?,
                registered_origin: r.get(3)?,
                window_epoch: u64::try_from(epoch_i64).unwrap_or(1),
                is_open: is_open_i64 != 0,
                opened_at: r.get(6)?,
                closed_at: r.get(7)?,
            });
        }
        Ok(out)
    }

    pub fn last_rotation_sequence(&self, install_id: &str) -> Result<Option<u64>, InstallerError> {
        let conn = self.open_conn()?;
        let seq_opt: Option<i64> = conn
            .query_row(
                "SELECT MAX(sequence) FROM publisher_rotations WHERE install_id = ?1",
                params![install_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(seq_opt.and_then(|v| u64::try_from(v).ok()))
    }

    pub fn is_digest_blocked(
        &self,
        install_id: &str,
        digest: &str,
    ) -> Result<Option<BlockedDigestRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let row = conn
            .query_row(
                "SELECT install_id, digest, reason, crash_count, first_crash_at, blocked_at
                 FROM blocked_digests WHERE install_id = ?1 AND digest = ?2",
                params![install_id, digest],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((iid, dig, reason, crash_count, first_crash_at, blocked_at)) => {
                if reason == "WATCHDOG_TRACKING" {
                    Ok(None)
                } else {
                    Ok(Some(BlockedDigestRecord {
                        install_id: iid,
                        digest: dig,
                        reason,
                        crash_count: u64::try_from(crash_count).unwrap_or(0),
                        first_crash_at,
                        blocked_at,
                    }))
                }
            }
        }
    }

    pub fn list_blocked_digests(
        &self,
        install_id: &str,
    ) -> Result<Vec<BlockedDigestRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn.prepare(
            "SELECT install_id, digest, reason, crash_count, first_crash_at, blocked_at
             FROM blocked_digests WHERE install_id = ?1 AND reason != 'WATCHDOG_TRACKING'
             ORDER BY blocked_at DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(BlockedDigestRecord {
                install_id: r.get(0)?,
                digest: r.get(1)?,
                reason: r.get(2)?,
                crash_count: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                first_crash_at: r.get(4)?,
                blocked_at: r.get(5)?,
            });
        }
        Ok(out)
    }

    pub fn unblock_digest(&self, install_id: &str, digest: &str) -> Result<bool, InstallerError> {
        let conn = self.open_conn()?;
        let deleted = conn.execute(
            "DELETE FROM blocked_digests WHERE install_id = ?1 AND digest = ?2",
            params![install_id, digest],
        )?;
        Ok(deleted > 0)
    }

    pub fn pin_digest(
        &self,
        install_id: &str,
        digest: &str,
        version: &str,
        reason: &str,
    ) -> Result<PinnedDigestRecord, InstallerError> {
        validate_digest_hex(digest)?;
        let now = utc_now_rfc3339();
        let conn = self.open_conn()?;
        conn.execute(
            "INSERT INTO pinned_digests (install_id, digest, version, reason, pinned_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(install_id, digest) DO UPDATE SET
                version = excluded.version,
                reason = excluded.reason,
                pinned_at = excluded.pinned_at",
            params![install_id, digest, version, reason, now],
        )?;
        Ok(PinnedDigestRecord {
            install_id: install_id.to_owned(),
            digest: digest.to_owned(),
            version: version.to_owned(),
            reason: reason.to_owned(),
            pinned_at: now,
        })
    }

    pub fn unpin_digest(&self, install_id: &str, digest: &str) -> Result<bool, InstallerError> {
        let conn = self.open_conn()?;
        let deleted = conn.execute(
            "DELETE FROM pinned_digests WHERE install_id = ?1 AND digest = ?2",
            params![install_id, digest],
        )?;
        Ok(deleted > 0)
    }

    pub fn list_pinned_digests(
        &self,
        install_id: &str,
    ) -> Result<Vec<PinnedDigestRecord>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn.prepare(
            "SELECT install_id, digest, version, reason, pinned_at
             FROM pinned_digests WHERE install_id = ?1 ORDER BY pinned_at DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(PinnedDigestRecord {
                install_id: r.get(0)?,
                digest: r.get(1)?,
                version: r.get(2)?,
                reason: r.get(3)?,
                pinned_at: r.get(4)?,
            });
        }
        Ok(out)
    }

    pub fn find_digest_for_version(
        &self,
        data_root: &DataRoot,
        install_id: &str,
        version: &str,
    ) -> Result<Option<String>, InstallerError> {
        let versions_dir = data_root.app_versions_dir(install_id)?;
        if !versions_dir.is_dir() {
            return Ok(None);
        }
        for entry in std::fs::read_dir(&versions_dir)?.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let manifest_path = dir.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&manifest_path)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && val.get("version").and_then(|v| v.as_str()) == Some(version)
                && let Some(dig) = dir.file_name().and_then(|n| n.to_str())
            {
                return Ok(Some(dig.to_owned()));
            }
        }
        Ok(None)
    }

    pub fn record_validation_receipt(&self, digest: &str) -> Result<String, InstallerError> {
        validate_digest_hex(digest)?;
        let receipt_id = format!("rcpt-{}", Uuid::new_v4());
        let now = utc_now_rfc3339();
        let conn = self.open_conn()?;
        conn.execute(
            "INSERT INTO validation_receipts (receipt_id, digest, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(digest) DO UPDATE SET
                receipt_id = excluded.receipt_id,
                created_at = excluded.created_at",
            params![receipt_id, digest, now],
        )?;
        Ok(receipt_id)
    }

    pub fn has_validation_receipt(&self, digest: &str) -> Result<bool, InstallerError> {
        let conn = self.open_conn()?;
        let found: Option<String> = conn
            .query_row(
                "SELECT receipt_id FROM validation_receipts WHERE digest = ?1",
                params![digest],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn acquire_session_lease(
        &self,
        install_id: &str,
        digest: &str,
        pid: u32,
        duration_ms: u64,
    ) -> Result<String, InstallerError> {
        validate_safe_id(install_id, "install_id")?;
        validate_digest_hex(digest)?;
        let lease_id = format!("lease-{}", Uuid::new_v4());
        let now_ms = unix_now_ms();
        let expires_at_ms = now_ms.saturating_add(i64::try_from(duration_ms).unwrap_or(60_000));
        let now_str = utc_now_rfc3339();
        let conn = self.open_conn()?;
        conn.execute(
            "INSERT INTO session_leases (lease_id, install_id, digest, pid, expires_at_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                lease_id,
                install_id,
                digest,
                i64::from(pid),
                expires_at_ms,
                now_str
            ],
        )?;
        Ok(lease_id)
    }

    pub fn release_session_lease(&self, lease_id: &str) -> Result<(), InstallerError> {
        let conn = self.open_conn()?;
        conn.execute(
            "DELETE FROM session_leases WHERE lease_id = ?1",
            params![lease_id],
        )?;
        Ok(())
    }

    pub fn release_session_leases_for_pid(&self, pid: u32) -> Result<(), InstallerError> {
        let conn = self.open_conn()?;
        conn.execute(
            "DELETE FROM session_leases WHERE pid = ?1",
            params![i64::from(pid)],
        )?;
        Ok(())
    }

    pub fn find_ready_guest_session(
        &self,
        install_id: &str,
        expected_digest: &str,
    ) -> Result<Option<u32>, InstallerError> {
        validate_safe_id(install_id, "install_id")?;
        validate_digest_hex(expected_digest)?;
        let conn = self.open_conn()?;
        let now_ms = unix_now_ms();
        let mut stmt = conn.prepare(
            "SELECT lease_id, digest, pid, expires_at_ms
             FROM session_leases
             WHERE install_id = ?1
             ORDER BY rowid DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut matched_pid: Option<u32> = None;
        let mut stale = Vec::new();
        while let Some(r) = rows.next()? {
            let lease_id: String = r.get(0)?;
            let digest: String = r.get(1)?;
            let pid_i64: i64 = r.get(2)?;
            let expires_at_ms: i64 = r.get(3)?;
            let alive_pid = i32::try_from(pid_i64)
                .ok()
                .filter(|&p| p > 0)
                .filter(|&p| kill(Pid::from_raw(p), None).is_ok())
                .and_then(|p| u32::try_from(p).ok());
            if let Some(pid_u32) = alive_pid
                && expires_at_ms >= now_ms
            {
                if matched_pid.is_none() && digest == expected_digest {
                    matched_pid = Some(pid_u32);
                }
            } else {
                stale.push(lease_id);
            }
        }
        drop(rows);
        drop(stmt);
        for lid in stale {
            let _ = conn.execute(
                "DELETE FROM session_leases WHERE lease_id = ?1",
                params![lid],
            );
        }
        Ok(matched_pid)
    }

    pub fn active_session_leased_digests(
        &self,
        install_id: &str,
    ) -> Result<HashSet<String>, InstallerError> {
        let conn = self.open_conn()?;
        let now_ms = unix_now_ms();
        let mut stmt = conn.prepare(
            "SELECT lease_id, digest, pid, expires_at_ms FROM session_leases WHERE install_id = ?1",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut active = HashSet::new();
        let mut stale = Vec::new();
        while let Some(r) = rows.next()? {
            let lease_id: String = r.get(0)?;
            let digest: String = r.get(1)?;
            let pid_i64: i64 = r.get(2)?;
            let expires_at_ms: i64 = r.get(3)?;
            let pid_alive = i32::try_from(pid_i64)
                .ok()
                .filter(|&p| p > 0)
                .is_some_and(|p| kill(Pid::from_raw(p), None).is_ok());
            if pid_alive && expires_at_ms >= now_ms {
                active.insert(digest);
            } else {
                stale.push(lease_id);
            }
        }
        drop(rows);
        drop(stmt);
        for lid in stale {
            let _ = conn.execute(
                "DELETE FROM session_leases WHERE lease_id = ?1",
                params![lid],
            );
        }
        Ok(active)
    }

    pub fn prune_backup_receipts_not_in(
        &self,
        install_id: &str,
        keep_paths: &HashSet<String>,
    ) -> Result<(), InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn.prepare(
            "SELECT receipt_id, checkpoint_path FROM backup_receipts WHERE install_id = ?1",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut to_del = Vec::new();
        while let Some(r) = rows.next()? {
            let rid: i64 = r.get(0)?;
            let path: String = r.get(1)?;
            if !keep_paths.contains(&path) {
                to_del.push(rid);
            }
        }
        drop(rows);
        drop(stmt);
        for rid in to_del {
            let _ = conn.execute(
                "DELETE FROM backup_receipts WHERE receipt_id = ?1",
                params![rid],
            );
        }
        Ok(())
    }

    pub fn list_tx_journal_for_install(
        &self,
        install_id: &str,
    ) -> Result<Vec<TxJournalEntry>, InstallerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn.prepare(
            "SELECT txn_id, install_id, state, old_digest, new_digest, checkpoint_id, checkpoint_sha256,
                    mutation_watermark, migration_id, error_detail, created_at, updated_at
             FROM tx_journal WHERE install_id = ?1 ORDER BY updated_at DESC, rowid DESC",
        )?;
        let mut rows = stmt.query(params![install_id])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let st: String = r.get(2)?;
            out.push(TxJournalEntry {
                txn_id: r.get(0)?,
                install_id: r.get(1)?,
                state: TxState::parse(&st)?,
                old_digest: r.get(3)?,
                new_digest: r.get(4)?,
                checkpoint_id: r.get(5)?,
                checkpoint_sha256: r.get(6)?,
                mutation_watermark: r.get(7)?,
                migration_id: r.get(8)?,
                error_detail: r.get(9)?,
                created_at: r.get(10)?,
                updated_at: r.get(11)?,
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_install_digest_and_grants(
        &self,
        install_id: &str,
        new_active_digest: &str,
        new_previous_digest: Option<&str>,
        new_version: &str,
        new_capabilities: &[Capability],
        new_spec_json: Option<&str>,
        grant_entries: &[(String, String, GrantScopeState)],
    ) -> Result<u64, InstallerError> {
        validate_digest_hex(new_active_digest)?;
        let caps_json = serde_json::to_string(new_capabilities)
            .map_err(|e| InstallerError::InvalidInput(format!("capabilities serialize: {e}")))?;
        let now = utc_now_rfc3339();
        let conn = self.open_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<u64, InstallerError> {
            let publisher_key_id: String = conn.query_row(
                "SELECT publisher_key_id FROM installs WHERE install_id = ?1",
                params![install_id],
                |r| r.get(0),
            )?;
            let changed = conn.execute(
                "UPDATE installs SET
                    previous_digest = ?1,
                    active_digest = ?2,
                    active_version = ?3,
                    capabilities_json = ?4,
                    spec_json = COALESCE(?5, spec_json),
                    install_state = 'ACTIVE',
                    updated_at = ?6
                 WHERE install_id = ?7",
                params![
                    new_previous_digest,
                    new_active_digest,
                    new_version,
                    caps_json,
                    new_spec_json,
                    now,
                    install_id,
                ],
            )?;
            if changed != 1 {
                return Err(InstallerError::NotFound(format!(
                    "install '{install_id}' not found"
                )));
            }

            let cur_epoch: i64 = conn
                .query_row(
                    "SELECT current_epoch FROM grant_epochs WHERE install_id = ?1",
                    params![install_id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(1);
            let new_epoch = cur_epoch + 1;
            conn.execute(
                "INSERT INTO grant_epochs (install_id, current_epoch, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(install_id) DO UPDATE SET
                    current_epoch = excluded.current_epoch,
                    updated_at = excluded.updated_at",
                params![install_id, new_epoch, now],
            )?;

            conn.execute(
                "DELETE FROM grant_ledger
                 WHERE install_id = ?1
                   AND (digest != ?2 OR publisher_key_id != ?3)
                   AND state != 'revoked'",
                params![install_id, new_active_digest, publisher_key_id],
            )?;

            for (cap, scope, state) in grant_entries {
                conn.execute(
                    "DELETE FROM grant_ledger
                     WHERE install_id = ?1 AND capability = ?2 AND constrained_scope = ?3
                       AND (digest != ?4 OR publisher_key_id != ?5)",
                    params![install_id, cap, scope, new_active_digest, publisher_key_id],
                )?;
                conn.execute(
                    "INSERT INTO grant_ledger (
                        install_id, publisher_key_id, digest, capability, constrained_scope,
                        state, grant_epoch, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(install_id, publisher_key_id, digest, capability, constrained_scope) DO UPDATE SET
                        state = excluded.state,
                        grant_epoch = excluded.grant_epoch,
                        updated_at = excluded.updated_at",
                    params![
                        install_id,
                        publisher_key_id,
                        new_active_digest,
                        cap,
                        scope,
                        state.as_str(),
                        new_epoch,
                        now,
                    ],
                )?;
            }

            u64::try_from(new_epoch)
                .map_err(|_| InstallerError::CasConflict("negative grant epoch".to_owned()))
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
}

pub fn build_grant_entries_for_install(
    manifest: &PackageManifest,
    approved_caps_override: Option<&[Capability]>,
    all_pending: bool,
) -> Vec<(String, String, GrantScopeState)> {
    let mut out = Vec::new();
    for cap in &manifest.capabilities {
        let cap_str = capability_to_str(*cap).to_owned();
        let state = if all_pending {
            GrantScopeState::Pending
        } else if let Some(explicit) = approved_caps_override {
            if explicit.contains(cap) {
                GrantScopeState::Granted
            } else {
                GrantScopeState::Pending
            }
        } else {
            GrantScopeState::Granted
        };
        out.push((cap_str, "*".to_owned(), state));
    }
    out
}

pub fn compute_grant_entries_for_update(
    existing_grants: &[GrantRecord],
    publisher_key_id: &str,
    old_digest: &str,
    manifest: &PackageManifest,
) -> (Vec<(String, String, GrantScopeState)>, Vec<String>) {
    let mut out = Vec::new();
    let mut new_pending_caps = Vec::new();
    for cap in &manifest.capabilities {
        let cap_str = capability_to_str(*cap).to_owned();
        let any_revoked = existing_grants.iter().any(|g| {
            g.capability == cap_str
                && g.constrained_scope == "*"
                && g.state == GrantScopeState::Revoked
        });
        let old_state = existing_grants
            .iter()
            .find(|g| {
                g.publisher_key_id == publisher_key_id
                    && g.digest == old_digest
                    && g.capability == cap_str
                    && g.constrained_scope == "*"
            })
            .map(|g| g.state);

        let inherited = if any_revoked {
            GrantScopeState::Revoked
        } else {
            match old_state {
                Some(GrantScopeState::Granted) => GrantScopeState::Granted,
                Some(GrantScopeState::Revoked) => GrantScopeState::Revoked,
                Some(GrantScopeState::Pending) | None => {
                    new_pending_caps.push(cap_str.clone());
                    GrantScopeState::Pending
                }
            }
        };
        out.push((cap_str, "*".to_owned(), inherited));
    }
    (out, new_pending_caps)
}

pub fn compute_grant_entries_for_rollback(
    existing_grants: &[GrantRecord],
    publisher_key_id: &str,
    current_digest: &str,
    target_old_digest: &str,
    target_capabilities: &[Capability],
) -> Vec<(String, String, GrantScopeState)> {
    let has_target_history = existing_grants
        .iter()
        .any(|g| g.publisher_key_id == publisher_key_id && g.digest == target_old_digest);
    let mut out = Vec::new();
    for cap in target_capabilities {
        let cap_str = capability_to_str(*cap).to_owned();
        let any_revoked = existing_grants.iter().any(|g| {
            g.capability == cap_str
                && g.constrained_scope == "*"
                && g.state == GrantScopeState::Revoked
        });
        let cur_granted = existing_grants.iter().any(|g| {
            g.publisher_key_id == publisher_key_id
                && g.digest == current_digest
                && g.capability == cap_str
                && g.constrained_scope == "*"
                && g.state == GrantScopeState::Granted
        });
        let old_granted = if has_target_history {
            existing_grants.iter().any(|g| {
                g.publisher_key_id == publisher_key_id
                    && g.digest == target_old_digest
                    && g.capability == cap_str
                    && g.constrained_scope == "*"
                    && g.state == GrantScopeState::Granted
            })
        } else {
            cur_granted
        };

        let state = if any_revoked {
            GrantScopeState::Revoked
        } else if cur_granted && old_granted {
            GrantScopeState::Granted
        } else {
            GrantScopeState::Pending
        };
        out.push((cap_str, "*".to_owned(), state));
    }
    out
}

pub fn utc_now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

pub fn unix_now_ms() -> i64 {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}
