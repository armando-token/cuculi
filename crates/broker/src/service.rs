use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use antropic_contract::{
    AiSuggestResult, Capability, DesktopHostErrorReason, FilesExportViewResult,
    FilesImportTableResult, Page, RecordsListRequest, RecordsUpdateRequest, Row,
    parse_and_validate_app_spec,
};
use antropic_storage::{
    AppDatabase, BackupReceipt, BackupVerifyReport, CsvColumnMapping, CsvPreview, DataRoot,
    EffectivePragmas, GrantRecord, GrantScopeState, InitAppParams, InstallRecord, LockLeaseInfo,
    RecoveryInspection, RegistryDb, WindowSessionRecord, acquire_cli_lease, create_verified_backup,
    default_digest_hex, default_publisher_key_id, export_app_view_csv_filtered, import_csv_to_app,
    inspect_recovery_state, parse_capability_str, preview_csv_file, release_cli_lease,
    verify_backup_for_install,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::ai_gate::{AiSuggestOptions, execute_ai_suggest};
use crate::auth::{
    BrokerCommand, WindowRole, authenticate_caller, close_window, open_window, parse_guest_payload,
};
use crate::diagnostics::{
    CanaryScanReport, DiagExportReport, DiagnosticEvent, DiagnosticLogger, PruneReport,
    export_diagnostics, prune_diagnostics, scan_file_for_canaries,
};
use crate::error::BrokerError;
use crate::events::{BroadcastHub, RecordsChangedEvent};
use crate::grants::{
    CancellationRegistry, GrantInheritanceReport, RevokeReport, authorize_command,
    inherit_on_rollback, inherit_on_update, recheck_at_irreversible_boundary, revoke_grant,
    set_grant,
};
use crate::picker::{
    issue_export_handle, issue_import_handle, open_export_handle, open_import_handle,
};
use crate::vault::{DEFAULT_ACCOUNT, KeychainVault, resolve_default_vault};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitAppReport {
    pub ok: bool,
    pub install_id: String,
    pub app_id: String,
    pub epoch: u64,
    pub grant_epoch: u64,
    pub capabilities: Vec<Capability>,
    pub active_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantStatusReport {
    pub install_id: String,
    pub epoch: u64,
    pub grant_epoch: u64,
    pub grants: Vec<GrantRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallReport {
    pub ok: bool,
    pub uninstalled: bool,
    pub install_id: String,
    pub data_deleted: bool,
}

pub struct BrokerService {
    data_root: DataRoot,
    registry: RegistryDb,
    cancel_reg: CancellationRegistry,
    broadcast: BroadcastHub,
    logger: DiagnosticLogger,
    vault: Arc<dyn KeychainVault>,
}

impl BrokerService {
    pub fn open(override_root: Option<&Path>) -> Result<Self, BrokerError> {
        let data_root = DataRoot::resolve(override_root)?;
        data_root.ensure_layout()?;
        let registry = RegistryDb::open(&data_root)?;
        let logger = DiagnosticLogger::new(data_root.runs_dir());
        let vault: Arc<dyn KeychainVault> = Arc::from(resolve_default_vault());
        Ok(Self {
            data_root,
            registry,
            cancel_reg: CancellationRegistry::new(),
            broadcast: BroadcastHub::new(),
            logger,
            vault,
        })
    }

    pub fn data_root(&self) -> &DataRoot {
        &self.data_root
    }

    pub fn registry(&self) -> &RegistryDb {
        &self.registry
    }

    pub fn broadcast(&self) -> &BroadcastHub {
        &self.broadcast
    }

    pub fn vault(&self) -> &dyn KeychainVault {
        self.vault.as_ref()
    }

    pub fn cancel_reg(&self) -> &CancellationRegistry {
        &self.cancel_reg
    }

    pub fn open_app_db(&self, install_id: &str) -> Result<AppDatabase, BrokerError> {
        AppDatabase::open(&self.data_root, install_id).map_err(BrokerError::from)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn init_app(
        &self,
        install_id: &str,
        capabilities_csv: Option<&str>,
        epoch: u64,
        spec_path: Option<&Path>,
        publisher_key_id: Option<&str>,
        digest: Option<&str>,
        app_id: Option<&str>,
    ) -> Result<InitAppReport, BrokerError> {
        let caps: Vec<Capability> = match capabilities_csv {
            Some(csv) if !csv.trim().is_empty() => csv
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(parse_capability_str)
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => Vec::new(),
            None => vec![
                Capability::RecordsRead,
                Capability::RecordsWrite,
                Capability::FileImport,
                Capability::FileExport,
                Capability::AiSuggest,
            ],
        };

        let spec_json = if let Some(sp) = spec_path {
            let raw = fs::read_to_string(sp)?;
            let _ = parse_and_validate_app_spec(&raw)?;
            Some(raw)
        } else {
            None
        };

        let resolved_app_id = app_id.map(str::to_owned).unwrap_or_else(|| {
            if Uuid::parse_str(install_id).is_ok() {
                install_id.to_owned()
            } else {
                Uuid::new_v4().hyphenated().to_string()
            }
        });
        let pub_id = publisher_key_id
            .map(str::to_owned)
            .unwrap_or_else(default_publisher_key_id);
        let pub_hex = pub_id.clone();
        let active_digest = digest.map(str::to_owned).unwrap_or_else(default_digest_hex);

        let rec: InstallRecord = self.registry.init_app(&InitAppParams {
            install_id,
            app_id: &resolved_app_id,
            display_name: install_id,
            publisher_key_id: &pub_id,
            publisher_pubkey_hex: &pub_hex,
            active_digest: &active_digest,
            active_version: "1.0.0",
            data_family: "records",
            capabilities: &caps,
            initial_epoch: epoch.max(1),
            spec_json: spec_json.as_deref(),
        })?;

        let _app_db = AppDatabase::open(&self.data_root, install_id)?;
        let current_epoch = self.registry.get_grant_epoch(install_id)?;
        self.record_audit(
            "init-app",
            Some(install_id),
            None,
            Some("init-app"),
            Some(current_epoch),
            "ok",
            None,
        );

        Ok(InitAppReport {
            ok: true,
            install_id: rec.install_id,
            app_id: rec.app_id,
            epoch: current_epoch,
            grant_epoch: current_epoch,
            capabilities: rec.capabilities,
            active_digest,
        })
    }

    pub fn csv_preview(
        &self,
        file_path: &Path,
        delimiter: Option<u8>,
    ) -> Result<CsvPreview, BrokerError> {
        let home = env::var_os("HOME").map(PathBuf::from);
        let mut handle = issue_import_handle(
            "preview",
            file_path,
            self.data_root.root(),
            home.as_deref(),
            1,
        )?;
        let file = open_import_handle(&mut handle, 1)?;
        preview_csv_file(file, delimiter).map_err(BrokerError::from)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn files_import(
        &self,
        install_id: &str,
        file_path: &Path,
        delimiter: Option<u8>,
        mapping: Option<&CsvColumnMapping>,
        fault_kill_at_row: Option<usize>,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<FilesImportTableResult, BrokerError> {
        let start = Instant::now();
        if let Some(wlabel) = window_label {
            let _ = authenticate_caller(
                &self.registry,
                wlabel,
                install_id,
                origin,
                &BrokerCommand::FilesImportTable,
            )?;
        }

        let token = authorize_command(
            &self.registry,
            &self.cancel_reg,
            install_id,
            Capability::FileImport,
            "*",
            None,
            window_label,
        )?;

        let home = env::var_os("HOME").map(PathBuf::from);
        let mut handle = issue_import_handle(
            install_id,
            file_path,
            self.data_root.root(),
            home.as_deref(),
            token.captured_epoch,
        )?;
        let file = open_import_handle(&mut handle, self.registry.get_grant_epoch(install_id)?)?;
        recheck_at_irreversible_boundary(&self.registry, &token)?;

        let app_db = self.open_app_db(install_id)?;
        let report = import_csv_to_app(&app_db, file, delimiter, mapping, fault_kill_at_row)?;

        if report.last_mutation_seq > 0 {
            self.broadcast.emit_after_commit(RecordsChangedEvent {
                install_id: install_id.to_owned(),
                mutation_seq: report.last_mutation_seq,
                record_id: report.batch_id.clone(),
                revision: 0,
                operation_id: report.batch_id.clone(),
                committed_at: String::new(),
            });
        }

        let res = FilesImportTableResult {
            batch_id: report.batch_id,
            rows: report.rows,
            canceled: None,
        };
        res.validate()?;
        self.record_audit(
            "files.importTable",
            Some(install_id),
            window_label,
            Some("files.importTable"),
            Some(token.captured_epoch),
            "ok",
            Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(0)),
        );
        Ok(res)
    }

    pub fn files_export(
        &self,
        install_id: &str,
        out_path: &Path,
        category: Option<&str>,
        stale_handle_id: Option<&str>,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<FilesExportViewResult, BrokerError> {
        self.files_export_filtered(
            install_id,
            out_path,
            category.map(|_| "category"),
            category,
            stale_handle_id,
            window_label,
            origin,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn files_export_filtered(
        &self,
        install_id: &str,
        out_path: &Path,
        filter_field: Option<&str>,
        filter_value: Option<&str>,
        stale_handle_id: Option<&str>,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<FilesExportViewResult, BrokerError> {
        if let Some(wlabel) = window_label {
            let _ = authenticate_caller(
                &self.registry,
                wlabel,
                install_id,
                origin,
                &BrokerCommand::FilesExportView,
            )?;
        }

        let token = authorize_command(
            &self.registry,
            &self.cancel_reg,
            install_id,
            Capability::FileExport,
            "*",
            None,
            window_label,
        )?;

        let home = env::var_os("HOME").map(PathBuf::from);
        let mut handle = issue_export_handle(
            install_id,
            out_path,
            self.data_root.root(),
            home.as_deref(),
            token.captured_epoch,
            stale_handle_id,
        )?;
        let out_file = open_export_handle(
            &mut handle,
            self.registry.get_grant_epoch(install_id)?,
            4096,
        )?;
        recheck_at_irreversible_boundary(&self.registry, &token)?;

        let app_db = self.open_app_db(install_id)?;
        let rep = export_app_view_csv_filtered(&app_db, out_file, filter_field, filter_value)?;

        let res = FilesExportViewResult {
            written: rep.written,
            canceled: None,
        };
        res.validate()?;
        self.record_audit(
            "files.exportView",
            Some(install_id),
            window_label,
            Some("files.exportView"),
            Some(token.captured_epoch),
            "ok",
            None,
        );
        Ok(res)
    }

    pub fn records_list(
        &self,
        install_id: &str,
        req: &RecordsListRequest,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<Page, BrokerError> {
        if let Some(wlabel) = window_label {
            let _ = authenticate_caller(
                &self.registry,
                wlabel,
                install_id,
                origin,
                &BrokerCommand::RecordsList,
            )?;
        }

        let token = authorize_command(
            &self.registry,
            &self.cancel_reg,
            install_id,
            Capability::RecordsRead,
            "*",
            None,
            window_label,
        )?;

        let app_db = self.open_app_db(install_id)?;
        let page = app_db.records_list(req)?;
        self.record_audit(
            "records.list",
            Some(install_id),
            window_label,
            Some("records.list"),
            Some(token.captured_epoch),
            "ok",
            None,
        );
        Ok(page)
    }

    pub fn records_list_raw(
        &self,
        install_id: &str,
        raw_json: &str,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<Page, BrokerError> {
        let req: RecordsListRequest = parse_guest_payload(raw_json)?;
        self.records_list(install_id, &req, window_label, origin)
    }

    pub fn records_update(
        &self,
        install_id: &str,
        req: &RecordsUpdateRequest,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<Row, BrokerError> {
        if let Some(wlabel) = window_label {
            let _ = authenticate_caller(
                &self.registry,
                wlabel,
                install_id,
                origin,
                &BrokerCommand::RecordsUpdate,
            )?;
        }

        let token = authorize_command(
            &self.registry,
            &self.cancel_reg,
            install_id,
            Capability::RecordsWrite,
            "*",
            None,
            window_label,
        )?;

        let app_db = self.open_app_db(install_id)?;
        recheck_at_irreversible_boundary(&self.registry, &token)?;
        let outcome = app_db.records_update(req)?;

        if !outcome.deduplicated {
            self.broadcast.emit_after_commit(RecordsChangedEvent {
                install_id: install_id.to_owned(),
                mutation_seq: outcome.mutation_seq,
                record_id: outcome.row.id.clone(),
                revision: outcome.row.revision,
                operation_id: req.operation_id.clone(),
                committed_at: outcome.committed_at,
            });
        }

        self.record_audit(
            "records.update",
            Some(install_id),
            window_label,
            Some("records.update"),
            Some(token.captured_epoch),
            "ok",
            None,
        );
        Ok(outcome.row)
    }

    pub fn records_update_raw(
        &self,
        install_id: &str,
        raw_json: &str,
        window_label: Option<&str>,
        origin: Option<&str>,
    ) -> Result<Row, BrokerError> {
        let req: RecordsUpdateRequest = parse_guest_payload(raw_json)?;
        self.records_update(install_id, &req, window_label, origin)
    }

    pub fn ai_suggest(
        &self,
        install_id: &str,
        opts: &AiSuggestOptions,
    ) -> Result<AiSuggestResult, BrokerError> {
        let app_db = self.open_app_db(install_id)?;
        let res = execute_ai_suggest(&self.registry, &app_db, &self.cancel_reg, install_id, opts)?;
        self.record_audit(
            "ai.suggest",
            Some(install_id),
            opts.window_label.as_deref(),
            Some("ai.suggest"),
            None,
            "ok",
            None,
        );
        Ok(res)
    }

    pub fn lifecycle_ready(
        &self,
        install_id: &str,
        window_label: &str,
        origin: Option<&str>,
    ) -> Result<(), BrokerError> {
        let _ctx = authenticate_caller(
            &self.registry,
            window_label,
            install_id,
            origin,
            &BrokerCommand::LifecycleReady,
        )?;
        Ok(())
    }

    pub fn inspect_pragmas(&self, install_id: &str) -> Result<EffectivePragmas, BrokerError> {
        let app_db = self.open_app_db(install_id)?;
        app_db.inspect_pragmas().map_err(BrokerError::from)
    }

    pub fn backup_app(
        &self,
        install_id: &str,
        out_path: Option<&Path>,
        verify: bool,
        simulate_disk_full: bool,
    ) -> Result<BackupReceipt, BrokerError> {
        if simulate_disk_full {
            return Err(BrokerError::Storage {
                reason: Some(DesktopHostErrorReason::DiskFull),
                retryable: true,
                message: "simulated DISK_FULL during online backup".to_owned(),
            });
        }
        let app_db = self.open_app_db(install_id)?;
        let ckpt_id = format!("ckpt-{}", Uuid::new_v4());
        let target = match out_path {
            Some(p) => p.to_path_buf(),
            None => self.data_root.app_backup_path(install_id, &ckpt_id)?,
        };
        let receipt = create_verified_backup(&app_db, &target, &ckpt_id, verify)?;
        self.registry.record_backup_receipt(install_id, &receipt)?;
        Ok(receipt)
    }

    pub fn verify_backup_file(
        &self,
        install_id: &str,
        path: &Path,
    ) -> Result<BackupVerifyReport, BrokerError> {
        verify_backup_for_install(&self.data_root, &self.registry, install_id, path)
            .map_err(BrokerError::from)
    }

    pub fn lock_acquire(&self, install_id: &str) -> Result<LockLeaseInfo, BrokerError> {
        acquire_cli_lease(&self.data_root, install_id).map_err(BrokerError::from)
    }

    pub fn lock_release(&self, install_id: &str) -> Result<bool, BrokerError> {
        release_cli_lease(&self.data_root, install_id).map_err(BrokerError::from)
    }

    pub fn recover_check(
        &self,
        install_id: &str,
        simulate_disk_full: bool,
    ) -> Result<RecoveryInspection, BrokerError> {
        inspect_recovery_state(
            &self.data_root,
            &self.registry,
            install_id,
            simulate_disk_full,
        )
        .map_err(BrokerError::from)
    }

    pub fn open_window_session(
        &self,
        window_label: &str,
        role: Option<WindowRole>,
        install_id: Option<&str>,
        origin: Option<&str>,
    ) -> Result<WindowSessionRecord, BrokerError> {
        open_window(&self.registry, window_label, role, install_id, origin)
    }

    pub fn close_window_session(&self, window_label: &str) -> Result<bool, BrokerError> {
        close_window(&self.registry, &self.cancel_reg, window_label)
    }

    pub fn invoke_as_window(
        &self,
        window_label: &str,
        install_id: &str,
        command_str: &str,
        expected_epoch: Option<u64>,
        origin: Option<&str>,
        payload_json: Option<&str>,
    ) -> Result<Value, BrokerError> {
        let cmd = BrokerCommand::parse(command_str)?;
        let ctx = authenticate_caller(&self.registry, window_label, install_id, origin, &cmd)?;

        if let Some(cap) = cmd.required_capability() {
            let token = authorize_command(
                &self.registry,
                &self.cancel_reg,
                install_id,
                cap,
                "*",
                expected_epoch,
                Some(window_label),
            )?;

            if matches!(cmd, BrokerCommand::RecordsList) {
                let page = if let Some(raw) = payload_json {
                    self.records_list_raw(install_id, raw, Some(window_label), origin)?
                } else {
                    self.records_list(
                        install_id,
                        &RecordsListRequest {
                            category: None,
                            filter_field: None,
                            filter_value: None,
                            cursor: None,
                            limit: 50,
                        },
                        Some(window_label),
                        origin,
                    )?
                };
                return serde_json::to_value(page)
                    .map_err(|e| BrokerError::invalid_data(e.to_string()));
            }

            if matches!(cmd, BrokerCommand::RecordsUpdate)
                && let Some(raw) = payload_json
            {
                let row = self.records_update_raw(install_id, raw, Some(window_label), origin)?;
                return serde_json::to_value(row)
                    .map_err(|e| BrokerError::invalid_data(e.to_string()));
            }

            return Ok(serde_json::json!({
                "ok": true,
                "allowed": true,
                "windowLabel": ctx.window_label,
                "installId": install_id,
                "command": cmd.as_str(),
                "grantEpoch": token.captured_epoch,
            }));
        }

        Ok(serde_json::json!({
            "ok": true,
            "allowed": true,
            "windowLabel": ctx.window_label,
            "installId": install_id,
            "command": cmd.as_str(),
        }))
    }

    pub fn grant_status(&self, install_id: &str) -> Result<GrantStatusReport, BrokerError> {
        let epoch = self.registry.get_grant_epoch(install_id)?;
        let grants = self.registry.list_grants(install_id)?;
        Ok(GrantStatusReport {
            install_id: install_id.to_owned(),
            epoch,
            grant_epoch: epoch,
            grants,
        })
    }

    pub fn grant_set(
        &self,
        install_id: &str,
        capability: &str,
        scope: &str,
        state: GrantScopeState,
    ) -> Result<u64, BrokerError> {
        set_grant(
            &self.registry,
            &self.cancel_reg,
            install_id,
            capability,
            scope,
            state,
        )
    }

    pub fn grant_revoke(
        &self,
        install_id: &str,
        capability: &str,
        scope: Option<&str>,
        note_prior_tx: bool,
    ) -> Result<RevokeReport, BrokerError> {
        revoke_grant(
            &self.registry,
            &self.cancel_reg,
            install_id,
            capability,
            scope,
            note_prior_tx,
        )
    }

    pub fn grant_inherit_update(
        &self,
        install_id: &str,
        old_digest: &str,
        new_digest: &str,
        requested: &[(String, String)],
    ) -> Result<GrantInheritanceReport, BrokerError> {
        inherit_on_update(
            &self.registry,
            install_id,
            None,
            old_digest,
            new_digest,
            requested,
        )
    }

    pub fn grant_inherit_rollback(
        &self,
        install_id: &str,
        current_digest: &str,
        target_old_digest: &str,
        target_requested: &[(String, String)],
    ) -> Result<GrantInheritanceReport, BrokerError> {
        inherit_on_rollback(
            &self.registry,
            install_id,
            None,
            current_digest,
            target_old_digest,
            target_requested,
        )
    }

    pub fn set_local_only(&self, install_id: &str, enabled: bool) -> Result<bool, BrokerError> {
        let rec = self
            .registry
            .set_local_only_policy(install_id, enabled, "[]")?;
        Ok(rec.enabled)
    }

    pub fn get_local_only(&self, install_id: &str) -> Result<bool, BrokerError> {
        self.registry
            .get_local_only_policy(install_id)
            .map_err(BrokerError::from)
    }

    pub fn vault_set(
        &self,
        service: &str,
        account: Option<&str>,
        secret: &str,
    ) -> Result<(), BrokerError> {
        self.vault
            .set_secret(service, account.unwrap_or(DEFAULT_ACCOUNT), secret)
    }

    pub fn vault_get(
        &self,
        service: &str,
        account: Option<&str>,
    ) -> Result<Option<String>, BrokerError> {
        self.vault
            .get_secret(service, account.unwrap_or(DEFAULT_ACCOUNT))
    }

    pub fn diag_log(
        &self,
        run_id: &str,
        event_kind: &str,
        install_id: Option<&str>,
        metadata: Value,
        extra_canaries: &[String],
    ) -> Result<PathBuf, BrokerError> {
        let ev = DiagnosticEvent {
            timestamp_utc: utc_now_rfc3339(),
            run_id: run_id.to_owned(),
            event_kind: event_kind.to_owned(),
            install_id: install_id.map(str::to_owned),
            window_label: None,
            command: None,
            request_id: format!("req-{}", Uuid::new_v4()),
            grant_epoch: None,
            outcome: "ok".to_owned(),
            error_code: None,
            error_reason: None,
            duration_ms: None,
            metadata,
        };
        self.logger
            .log_event(ev, Some(self.vault.as_ref()), extra_canaries)
    }

    pub fn diag_prune(
        &self,
        max_age_days: u64,
        now_epoch_s: Option<u64>,
    ) -> Result<PruneReport, BrokerError> {
        prune_diagnostics(&self.data_root.runs_dir(), max_age_days, now_epoch_s)
    }

    pub fn diag_export(
        &self,
        run_id_filter: Option<&str>,
        out_path: &Path,
        extra_canaries: &[String],
    ) -> Result<DiagExportReport, BrokerError> {
        export_diagnostics(
            &self.data_root.runs_dir(),
            run_id_filter,
            out_path,
            extra_canaries,
            Some(self.vault.as_ref()),
        )
    }

    pub fn canary_scan(
        &self,
        file_path: &Path,
        extra_canaries: &[String],
    ) -> Result<CanaryScanReport, BrokerError> {
        scan_file_for_canaries(file_path, extra_canaries, Some(self.vault.as_ref()))
    }

    pub fn uninstall(
        &self,
        install_id: &str,
        delete_data: bool,
    ) -> Result<UninstallReport, BrokerError> {
        self.cancel_reg.cancel_install(install_id);
        self.registry.mark_uninstalled(install_id)?;
        let mut data_deleted = false;
        if delete_data {
            let app_dir = self.data_root.app_root_dir(install_id)?;
            if app_dir.exists() {
                fs::remove_dir_all(&app_dir)?;
                data_deleted = true;
            }
        }
        self.record_audit(
            "uninstall",
            Some(install_id),
            None,
            Some("uninstall"),
            None,
            "ok",
            None,
        );
        Ok(UninstallReport {
            ok: true,
            uninstalled: true,
            install_id: install_id.to_owned(),
            data_deleted,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        event_kind: &str,
        install_id: Option<&str>,
        window_label: Option<&str>,
        command: Option<&str>,
        grant_epoch: Option<u64>,
        outcome: &str,
        duration_ms: Option<u64>,
    ) {
        let ev = DiagnosticEvent {
            timestamp_utc: utc_now_rfc3339(),
            run_id: "broker-audit".to_owned(),
            event_kind: event_kind.to_owned(),
            install_id: install_id.map(str::to_owned),
            window_label: window_label.map(str::to_owned),
            command: command.map(str::to_owned),
            request_id: format!("req-{}", Uuid::new_v4()),
            grant_epoch,
            outcome: outcome.to_owned(),
            error_code: None,
            error_reason: None,
            duration_ms,
            metadata: serde_json::json!({}),
        };
        let _ = self.logger.log_event(ev, Some(self.vault.as_ref()), &[]);
    }
}

fn utc_now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}
