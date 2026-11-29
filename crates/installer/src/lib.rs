#![forbid(unsafe_code)]

pub mod compat;
pub mod db;
pub mod error;
pub mod export;
pub mod preflight;
pub mod reconcile;
pub mod recovery;
pub mod retention;
pub mod trust;
pub mod tx;
pub mod watchdog;

use std::path::Path;

use antropic_contract::{FilesExportViewResult, VerifiedPackage};
use antropic_storage::{BackupReceipt, DataRoot, InstallRecord};

pub use compat::CompatibilityReport;
pub use db::{BlockedDigestRecord, InstallerRegistry, PinnedDigestRecord, PublisherRotationRecord};
pub use error::InstallerError;
pub use export::{PkgExportPreview, PkgExportReport, SourceExportReport};
pub use preflight::SpaceRequirement;
pub use reconcile::ReconcileReport;
pub use recovery::{
    LauncherRepairReport, RestoreReport, RollbackReport, SelectiveRepairReport, UninstallReport,
};
pub use retention::RetentionReport;
pub use trust::{TrustDecision, TrustOptions};
pub use tx::{
    InspectImportReport, InstallOutcome, InstallRequest, ProbationReport, StagePackageReport,
    UpdateRequest,
};
pub use watchdog::{StartupHealthVerdict, WatchdogCrashReport};

pub const CRATE_NAME: &str = "antropic-installer";

pub fn milestone_status() -> &'static str {
    "M4-ready"
}

pub struct InstallerService {
    data_root: DataRoot,
    registry: InstallerRegistry,
}

impl InstallerService {
    pub fn open(root: &Path) -> Result<Self, InstallerError> {
        let data_root = DataRoot::from_path(root)?;
        Self::from_data_root(data_root)
    }

    pub fn from_data_root(data_root: DataRoot) -> Result<Self, InstallerError> {
        let registry = InstallerRegistry::open(&data_root)?;
        Ok(Self {
            data_root,
            registry,
        })
    }

    pub fn data_root(&self) -> &DataRoot {
        &self.data_root
    }

    pub fn registry(&self) -> &InstallerRegistry {
        &self.registry
    }

    pub fn inspect_import(
        &self,
        package_path: &Path,
    ) -> Result<InspectImportReport, InstallerError> {
        tx::inspect_import(package_path)
    }

    pub fn stage_package(
        &self,
        package_path: &Path,
        txn_id: &str,
    ) -> Result<StagePackageReport, InstallerError> {
        tx::stage_package(&self.data_root, package_path, txn_id)
    }

    pub fn install(&self, req: &InstallRequest) -> Result<InstallOutcome, InstallerError> {
        tx::install_package(&self.data_root, &self.registry, req)
    }

    pub fn update(&self, req: &UpdateRequest) -> Result<InstallOutcome, InstallerError> {
        tx::update_package(&self.data_root, &self.registry, req)
    }

    pub fn check_compatibility(
        &self,
        install_id: &str,
        verified: &VerifiedPackage,
        staging_dir: &Path,
        simulate_incompatible_migration: bool,
    ) -> Result<CompatibilityReport, InstallerError> {
        let existing = self.registry.get_install(install_id)?;
        compat::validate_compatibility_against_copy(
            &self.data_root,
            install_id,
            existing.as_ref(),
            verified,
            staging_dir,
            simulate_incompatible_migration,
        )
    }

    pub fn rollback(
        &self,
        install_id: &str,
        to_digest: Option<&str>,
        pin_target: bool,
        reason: Option<&str>,
        simulate_forward_schema_version: Option<u32>,
    ) -> Result<RollbackReport, InstallerError> {
        recovery::rollback_code_only(
            &self.data_root,
            &self.registry,
            install_id,
            to_digest,
            pin_target,
            reason,
            simulate_forward_schema_version,
        )
    }

    pub fn reconcile(
        &self,
        install_id: Option<&str>,
        simulate_disk_full: bool,
    ) -> Result<ReconcileReport, InstallerError> {
        reconcile::reconcile_installs(
            &self.data_root,
            &self.registry,
            install_id,
            simulate_disk_full,
        )
    }

    pub fn get_install(&self, install_id: &str) -> Result<Option<InstallRecord>, InstallerError> {
        self.registry.get_install(install_id)
    }

    pub fn watchdog_crash(
        &self,
        install_id: &str,
        digest: &str,
        uptime_ms: u64,
    ) -> Result<WatchdogCrashReport, InstallerError> {
        watchdog::record_watchdog_crash(
            &self.data_root,
            &self.registry,
            install_id,
            digest,
            uptime_ms,
        )
    }

    pub fn checkpoint(&self, install_id: &str) -> Result<BackupReceipt, InstallerError> {
        recovery::create_checkpoint_for_install(&self.data_root, &self.registry, install_id)
    }

    pub fn retain(
        &self,
        install_id: &str,
        keep_previous: usize,
        max_checkpoints: usize,
        max_bytes: Option<u64>,
    ) -> Result<RetentionReport, InstallerError> {
        retention::prune_install_artifacts(
            &self.data_root,
            &self.registry,
            install_id,
            keep_previous,
            max_checkpoints,
            max_bytes,
        )
    }

    pub fn restore_backup(
        &self,
        install_id: &str,
        backup_path: &Path,
        simulate_disk_full: bool,
    ) -> Result<RestoreReport, InstallerError> {
        recovery::restore_backup(
            &self.data_root,
            &self.registry,
            install_id,
            backup_path,
            simulate_disk_full,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn export_package(
        &self,
        install_id: &str,
        out_path: &Path,
        preview_json: Option<&Path>,
        extra_source: Option<&Path>,
        extra_canaries: &[String],
        signing_key_arg: Option<&str>,
        include_src: bool,
        preview_only: bool,
    ) -> Result<PkgExportReport, InstallerError> {
        export::export_package(
            &self.data_root,
            &self.registry,
            install_id,
            out_path,
            preview_json,
            extra_source,
            extra_canaries,
            signing_key_arg,
            include_src,
            preview_only,
        )
    }

    pub fn export_csv(
        &self,
        install_id: &str,
        out_path: &Path,
        category: Option<&str>,
    ) -> Result<FilesExportViewResult, InstallerError> {
        export::export_csv(&self.data_root, install_id, out_path, category)
    }

    pub fn export_csv_filtered(
        &self,
        install_id: &str,
        out_path: &Path,
        filter_field: Option<&str>,
        filter_value: Option<&str>,
    ) -> Result<FilesExportViewResult, InstallerError> {
        export::export_csv_filtered(
            &self.data_root,
            install_id,
            out_path,
            filter_field,
            filter_value,
        )
    }

    pub fn uninstall_app(
        &self,
        install_id: &str,
        delete_data: bool,
        applications_dir: Option<&Path>,
    ) -> Result<UninstallReport, InstallerError> {
        recovery::uninstall_app(
            &self.data_root,
            &self.registry,
            install_id,
            delete_data,
            applications_dir,
        )
    }

    pub fn pin_version(
        &self,
        install_id: &str,
        digest: &str,
        version: &str,
        reason: &str,
    ) -> Result<PinnedDigestRecord, InstallerError> {
        self.registry
            .pin_digest(install_id, digest, version, reason)
    }

    pub fn unpin_version(&self, install_id: &str, digest: &str) -> Result<bool, InstallerError> {
        self.registry.unpin_digest(install_id, digest)
    }

    pub fn list_pinned_digests(
        &self,
        install_id: &str,
    ) -> Result<Vec<PinnedDigestRecord>, InstallerError> {
        self.registry.list_pinned_digests(install_id)
    }

    pub fn recreate_launcher(
        &self,
        install_id: &str,
        applications_dir: Option<&Path>,
        launcher_bin: Option<&Path>,
        host_bin: Option<&Path>,
    ) -> Result<LauncherRepairReport, InstallerError> {
        recovery::recreate_launcher_with_options(
            &self.registry,
            install_id,
            applications_dir,
            launcher_bin,
            Some(self.data_root.root()),
            host_bin,
        )
    }

    pub fn export_source(
        &self,
        install_id: &str,
        out_dir: &Path,
        extra_canaries: &[String],
    ) -> Result<SourceExportReport, InstallerError> {
        export::export_source(
            &self.data_root,
            &self.registry,
            install_id,
            out_dir,
            extra_canaries,
        )
    }
}
