#![forbid(unsafe_code)]

pub mod app_db;
pub mod backup;
pub mod csv_io;
pub mod cursor;
pub mod error;
pub mod locks;
pub mod money;
pub mod paths;
pub mod registry;
pub mod sqlite_env;

pub use app_db::{
    APP_DB_SCHEMA_VERSION, AppDatabase, AppTotalsSnapshot, MutationRecord, SeedRecord,
    UpdateOutcome, prevalidate_seed_batch_at_path,
};
pub use backup::{
    BackupReceipt, BackupVerifyReport, RecoveryInspection, compute_records_content_digest,
    create_verified_backup, find_latest_verified_backup, hash_file_sha256, verify_backup_file,
    verify_backup_for_install,
};
pub use csv_io::{
    CsvColumnMapping, CsvExportReport, CsvImportReport, CsvPreview, MAX_CSV_CELL_BYTES,
    MAX_CSV_FILE_BYTES, MAX_CSV_ROWS, export_app_view_csv, export_app_view_csv_filtered,
    import_csv_to_app, neutralize_csv_text_cell, preview_csv_file,
};
pub use cursor::{
    SortKey, decode_cursor, decode_cursor_filtered, encode_cursor, encode_cursor_filtered,
};
pub use error::StorageError;
pub use locks::{
    InstallLockGuard, LockLeaseInfo, LockMode, acquire_cli_lease, inspect_lock, release_cli_lease,
    try_acquire_lock,
};
pub use money::{
    CurrencyAccumulator, checked_sum_i64, format_minor_units, parse_decimal_to_minor_units,
};
pub use paths::{DataRoot, validate_digest_hex, validate_safe_id};
pub use registry::{
    BehavioralVerdictRecord, BudgetReservation, GenerationJobRecord, GrantRecord, GrantScopeState,
    InAppAiConfigRecord, InitAppParams, InstallRecord, LocalOnlyPolicyRecord, PrivacyReceiptRecord,
    PublisherPinRecord, REGISTRY_SCHEMA_VERSION, RecordedBackupReceipt, RegistryDb,
    StudioOpBeginOutcome, StudioOperationRecord, TxJournalEntry, TxState, ValidationReceiptRecord,
    WindowSessionRecord, capability_to_str, default_digest_hex, default_publisher_key_id,
    inspect_recovery_state, parse_capability_str,
};
pub use sqlite_env::{
    DEFAULT_BUSY_TIMEOUT_MS, EffectivePragmas, MIN_SQLITE_VERSION_NUMBER, SqliteBuildInfo,
    linked_sqlite_info, open_readonly, open_writer, verify_effective_pragmas,
};

pub const CRATE_NAME: &str = "antropic-storage";

pub fn milestone_status() -> &'static str {
    "M2-implemented"
}
