use std::collections::BTreeMap;

use antropic_contract::Row;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StudioOpStatus {
    Accepted,
    Running,
    Succeeded,
    Failed,
    Blocked,
    Canceled,
    UnknownBilling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StudioErrorCategory {
    Signing,
    Compatibility,
    DiskCapacity,
    Keychain,
    Policy,
    Conflict,
    NetworkProvider,
    NativeBridge,
    Canceled,
    Storage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioCommandErrorDto {
    pub code: String,
    pub category: StudioErrorCategory,
    pub retryable: bool,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeychainScope {
    Builder,
    #[serde(alias = "in_app", alias = "in-app")]
    Inapp,
}

impl KeychainScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builder => "builder",
            Self::Inapp => "inapp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeychainVaultStatusDto {
    pub backend: String,
    pub unlocked: bool,
    pub builder_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_account_key: Option<String>,
    pub in_app_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_app_account_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_category: Option<StudioErrorCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppRecordDto {
    pub install_id: String,
    #[serde(default)]
    pub app_id: String,
    pub display_name: String,
    pub sanitized_name: String,
    pub launcher_path: String,
    #[serde(default)]
    pub publisher_key_id: String,
    pub version: String,
    pub active_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    #[serde(default)]
    pub mutation_watermark: i64,
    pub capabilities: Vec<String>,
    pub installed_at: String,
    pub pinned: bool,
    pub record_count: u64,
    pub backup_timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_json: Option<String>,
    pub install_state: String,
    #[serde(default)]
    pub launcher_repair_pending: bool,
    #[serde(default)]
    pub registration_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionHistoryEntryDto {
    pub version: String,
    pub digest: String,
    pub record_count: u64,
    pub backup_timestamp: String,
    pub note: String,
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioGrantDto {
    pub install_id: String,
    pub digest: String,
    pub capability: String,
    pub constrained_scope: String,
    pub state: String,
    pub grant_epoch: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyReceiptDto {
    pub receipt_id: String,
    pub timestamp: String,
    pub purpose: String,
    pub destination: String,
    pub payload_digest: String,
    pub estimated_tokens: u64,
    pub estimated_cost_usd: String,
    pub expiry: String,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyLauncherEntryDto {
    pub bundle_name: String,
    pub bundle_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plist_install_id: Option<String>,
    pub diagnostic: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioBootstrapRequest {
    #[serde(default)]
    pub active_install_id: Option<String>,
    #[serde(default)]
    pub builder_provider: Option<String>,
    #[serde(default)]
    pub in_app_provider: Option<String>,
    #[serde(default)]
    pub destination_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InAppAiConfigDto {
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    pub destination_label: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioBootstrapDto {
    pub ok: bool,
    pub schema_version: u32,
    pub data_root: String,
    pub offline: bool,
    pub strict_local_only: bool,
    pub active_installed_id: Option<String>,
    pub installed_apps: Vec<InstalledAppRecordDto>,
    #[serde(default)]
    pub retained_uninstalled_apps: Vec<InstalledAppRecordDto>,
    pub active_install_history: Vec<VersionHistoryEntryDto>,
    pub grants: Vec<StudioGrantDto>,
    pub recent_receipts: Vec<PrivacyReceiptDto>,
    pub keychain: KeychainVaultStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_app_ai_config: Option<InAppAiConfigDto>,
    pub legacy_launch_entries: Vec<LegacyLauncherEntryDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioKeychainSetRequest {
    pub scope: KeychainScope,
    pub provider: String,
    #[serde(default)]
    pub destination_label: Option<String>,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioKeychainDeleteRequest {
    pub scope: KeychainScope,
    pub provider: String,
    #[serde(default)]
    pub destination_label: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioKeychainStatusRequest {
    pub scope: KeychainScope,
    pub provider: String,
    #[serde(default)]
    pub destination_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioKeychainMutationResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub keychain: KeychainVaultStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioProbeEndpointRequest {
    pub operation_id: String,
    pub request_hash: String,
    pub provider: String,
    #[serde(default)]
    pub scope: Option<KeychainScope>,
    pub endpoint: String,
    #[serde(default)]
    pub destination_label: Option<String>,
    #[serde(default)]
    pub strict_local_only: bool,
    #[serde(default)]
    pub pending_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioProbeEndpointResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub status_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioListInstalledRecordsRequest {
    pub install_id: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub filter_field: Option<String>,
    #[serde(default)]
    pub filter_value: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default = "default_list_limit")]
    pub limit: u32,
}

fn default_list_limit() -> u32 {
    200
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioListInstalledRecordsResult {
    pub ok: bool,
    pub install_id: String,
    pub active_digest: String,
    pub rows: Vec<Row>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    pub total_row_count: u64,
    pub filtered_total_minor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered_totals_by_currency: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioCancelOperationRequest {
    pub operation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioCancelOperationResult {
    pub ok: bool,
    pub operation_id: String,
    pub status: StudioOpStatus,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioSetLocalOnlyRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioSetLocalOnlyResult {
    pub ok: bool,
    pub strict_local_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioInstallPackageRequest {
    pub operation_id: String,
    #[serde(default)]
    pub request_hash: String,
    #[serde(default)]
    pub package_path: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub candidate_path: Option<String>,
    #[serde(default)]
    pub expected_candidate_digest: Option<String>,
    #[serde(default)]
    pub verdict_path: Option<String>,
    #[serde(default)]
    pub update_mode: bool,
    #[serde(default)]
    pub expected_base_digest: Option<String>,
    #[serde(default)]
    pub import_initial_rows: Option<Vec<Row>>,
    #[serde(default)]
    pub import_batch_id: Option<String>,
    #[serde(default)]
    pub approve: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioInstallPackageResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub operation_id: String,
    pub request_hash: String,
    #[serde(default)]
    pub launcher_repair_pending: bool,
    #[serde(default)]
    pub install_outcome_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_app: Option<InstalledAppRecordDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioOpenInstalledAppRequest {
    pub install_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioOpenInstalledAppResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub install_id: String,
    pub action: String,
    pub pid: u32,
    pub bundle_path: String,
    pub active_digest: String,
    pub active_version: String,
    pub origin: String,
    pub window_label: String,
    pub readiness_verified: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_repair: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioRecreateLauncherRequest {
    pub install_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioRecreateLauncherResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub install_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_bundle_path: Option<String>,
    pub launcher_repair_pending: bool,
    pub registration_status: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioSchemaFieldInput {
    pub name: String,
    pub role: String,
    pub inferred_type: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioPrivacyPreviewRequest {
    pub goal: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub destination_label: Option<String>,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub fields: Vec<StudioSchemaFieldInput>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub cancel: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioPrivacyPreviewResult {
    pub ok: bool,
    pub canceled: bool,
    pub receipt_id: String,
    pub provider: String,
    pub model: String,
    pub destination: String,
    pub destination_display: String,
    pub purpose: String,
    pub route: String,
    pub data_categories: Vec<String>,
    pub real_rows_included: u64,
    pub estimated_tokens: u64,
    pub estimated_cost_usd: String,
    pub sanitized_payload: serde_json::Value,
    pub payload_text: String,
    pub payload_digest: String,
    pub expires_at: String,
    pub grant_epoch: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioGenerateOrEditRequest {
    pub receipt_id: String,
    pub payload_digest: String,
    pub goal: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub destination_label: Option<String>,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub next_version: Option<String>,
    #[serde(default)]
    pub work_class: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    #[serde(default)]
    pub fields: Vec<StudioSchemaFieldInput>,
    #[cfg(test)]
    #[serde(default)]
    pub spec_override: Option<serde_json::Value>,
    #[serde(default)]
    pub expected_columns: Option<Vec<String>>,
    #[serde(default)]
    pub expected_filter_field: Option<String>,
    #[serde(default)]
    pub expected_footer_scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioGenerateOrEditResult {
    pub ok: bool,
    pub job_id: String,
    pub operation_id: String,
    pub status: String,
    pub mode: String,
    pub install_id: String,
    pub candidate_id: String,
    pub candidate_dir: String,
    pub candidate_package_path: String,
    pub release_digest: String,
    pub spec_hash: String,
    pub tree_digest: String,
    pub spec: serde_json::Value,
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    pub settled_micro_usd: i64,
    pub reservation_held: bool,
    pub cost_status: String,
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioJobStatusRequest {
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioJobStatusResult {
    pub ok: bool,
    pub found: bool,
    pub job_id: String,
    pub operation_id: String,
    pub status: String,
    pub mode: String,
    pub install_id: Option<String>,
    pub provider: String,
    pub model: String,
    pub destination: String,
    pub candidate_id: Option<String>,
    pub candidate_path: Option<String>,
    pub release_digest: Option<String>,
    pub spec_hash: Option<String>,
    pub error_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioEvaluateCandidateRequest {
    pub candidate_id: String,
    pub candidate_package_path: String,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub expected_columns: Option<Vec<String>>,
    #[serde(default)]
    pub expected_filter_field: Option<String>,
    #[serde(default)]
    pub expected_footer_scope: Option<String>,
    #[serde(default)]
    pub expected_spec_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioEvaluateCandidateResult {
    pub ok: bool,
    pub verdict_id: String,
    pub candidate_id: String,
    pub release_digest: String,
    pub spec_hash: String,
    pub tree_digest: String,
    pub evaluator_revision: String,
    pub publisher_verified: bool,
    pub publisher_key_id: String,
    pub publisher_status: String,
    pub disposition: String,
    pub accepted: bool,
    pub checks_run: Vec<String>,
    pub summary: String,
    pub failure_summary: Option<String>,
    pub verdict_path: String,
    pub webview_verified: bool,
}

// --- M5 Package E DTOs (F18–F22) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioUpdateInstalledAppRequest {
    pub operation_id: String,
    #[serde(default)]
    pub request_hash: String,
    pub install_id: String,
    pub expected_base_digest: String,
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub package_path: Option<String>,
    #[serde(default)]
    pub expected_candidate_digest: Option<String>,
    #[serde(default)]
    pub verdict_path: Option<String>,
    #[serde(default)]
    pub approve: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioUpdateInstalledAppResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub operation_id: String,
    pub request_hash: String,
    pub install_id: String,
    pub old_digest: String,
    pub new_digest: String,
    pub version: String,
    pub record_count: u64,
    pub mutation_watermark: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_app: Option<InstalledAppRecordDto>,
    #[serde(default)]
    pub active_install_history: Vec<VersionHistoryEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_state_on_conflict: Option<InstalledAppRecordDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioRollbackInstalledAppRequest {
    pub install_id: String,
    #[serde(default)]
    pub to_digest: Option<String>,
    #[serde(default = "default_true")]
    pub pin_target: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioRollbackInstalledAppResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub install_id: String,
    pub active_version: String,
    pub active_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    pub preserved_records_count: u64,
    pub mutation_watermark: i64,
    pub grant_epoch: u64,
    pub pinned: bool,
    pub summary: String,
    pub guest_relaunch_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioListBackupsRequest {
    pub install_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntryDto {
    pub checkpoint_path: String,
    pub checkpoint_name: String,
    pub sha256: String,
    pub watermark_seq: i64,
    pub row_count: u64,
    pub totals_by_currency: BTreeMap<String, String>,
    pub created_at: String,
    pub later_writes_at_risk: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioListBackupsResult {
    pub ok: bool,
    pub install_id: String,
    pub live_row_count: u64,
    pub live_mutation_watermark: i64,
    pub backups: Vec<BackupEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioRestoreDataBackupRequest {
    pub install_id: String,
    pub checkpoint_path: String,
    pub confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioRestoreDataBackupResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub canceled: bool,
    pub install_id: String,
    pub rescue_checkpoint_id: String,
    pub rescue_backup_path: String,
    pub restored_from: String,
    pub row_count: u64,
    pub watermark_seq: i64,
    pub totals_by_currency: BTreeMap<String, String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioPinVersionRequest {
    pub install_id: String,
    pub digest: String,
    #[serde(default)]
    pub version: Option<String>,
    pub pinned: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioPinVersionResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub install_id: String,
    pub digest: String,
    pub pinned: bool,
    pub active_install_history: Vec<VersionHistoryEntryDto>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioUninstallAppRequest {
    pub install_id: String,
    pub keep_data: bool,
    pub confirm_delete_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioUninstallAppResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub install_id: String,
    pub data_retained: bool,
    pub data_deleted: bool,
    pub launcher_removed: bool,
    pub stopped_guest_pid: Option<u32>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioExportPackageRequest {
    pub install_id: String,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub include_src: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioExportPackageResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub canceled: bool,
    pub install_id: String,
    pub out_path: String,
    pub release_digest: String,
    pub archive_sha256: String,
    pub selected_rows_count: u64,
    pub canary_clean: bool,
    pub file_count: usize,
    pub members: Vec<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioExportRecordsCsvRequest {
    pub install_id: String,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub filter_field: Option<String>,
    #[serde(default)]
    pub filter_value: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioExportRecordsCsvResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub canceled: bool,
    pub install_id: String,
    pub out_path: String,
    pub written: u64,
    pub file_sha256: String,
    pub formula_neutralized: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioExportSourceRequest {
    pub install_id: String,
    #[serde(default)]
    pub output_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioExportSourceResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub canceled: bool,
    pub install_id: String,
    pub out_dir: String,
    pub canary_clean: bool,
    pub file_count: usize,
    pub lockfile_sha256: String,
    pub files: Vec<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioSetInAppAiConfigRequest {
    #[serde(default)]
    pub install_id: Option<String>,
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub destination_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioSetInAppAiConfigResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub config: InAppAiConfigDto,
    pub keychain: KeychainVaultStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StudioInAppAiSuggestRequest {
    pub install_id: String,
    pub row_ids: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub destination_label: Option<String>,
    #[serde(default)]
    pub ai_offline_simulated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioInAppAiSuggestResult {
    pub ok: bool,
    pub status: StudioOpStatus,
    pub canceled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PrivacyReceiptDto>,
    pub settled_micro_usd: i64,
    pub daily_tokens_used: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StudioCommandErrorDto>,
}
