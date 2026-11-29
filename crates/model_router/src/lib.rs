#![forbid(unsafe_code)]

pub mod budget;
pub mod compiler;
pub mod error;
pub mod evaluator;
pub mod local_profiler;
pub mod privacy;
pub mod providers;
pub mod repair;
pub mod tariffs;

pub use budget::{
    WorkClassSpec, available_micro_usd, compute_economics_scorecard, reserve_strict,
    resolve_work_class, seed_balance, seed_daily_tokens,
};
pub use compiler::{
    SignCandidateMetadata, apply_module_edit_worktree, apply_template_ops, compile_local,
    edit_and_compile, edit_and_compile_for_install, load_active_spec_for_install,
    obtain_author_signing_key, sha256_tree, sha256_tree_digest, sign_candidate,
    sign_candidate_with_metadata, sign_preview_verdict, unwrap_and_validate_app_spec,
};
pub use error::{RouterError, RouterErrorCode};
pub use evaluator::{
    BehavioralEvalChecksOutput, BehavioralEvalExpectations, BehavioralEvalReport,
    EVALUATOR_REVISION, evaluate_candidate_checks, evaluate_candidate_package,
    record_behavioral_verdict_report,
};
pub use local_profiler::{
    local_check_memory_pressure, local_guidance, local_prepare_heavy_build, local_profile,
    local_verify_pin, prompt_assemble,
};
pub use privacy::{
    InAppSuggestInput, KeychainScopedStatus, PrivacyPreviewSchemaField, PrivacyPreviewSchemaInput,
    build_canonical_builder_disclosure_payload, diagnostics_scrub, in_app_suggest,
    in_app_suggest_bound, keychain_delete_scoped, keychain_set, keychain_set_scoped,
    keychain_status_scoped, policy_set_local_only, privacy_dispatch, privacy_edit_preview,
    privacy_preview_builder, privacy_preview_builder_from_schema, scrub_diagnostic_text,
    telemetry_flush, updater_check, verify_and_consume_builder_receipt,
    verify_and_consume_builder_receipt_bound,
};
pub use providers::{
    GenerateOptions, GenerateResult, default_endpoint_for_provider, discover_models,
    discover_models_for_account, generate_appspec, keychain_account_for_scope,
    load_local_only_state, lookup_provider_api_key_for_call, lookup_provider_api_key_strict,
    normalize_app_spec_json, normalize_provider_key, probe_endpoint, probe_endpoint_for_account,
    vault_service_for_provider,
};
pub use repair::{
    RepairLoopOptions, rebase_repair_job, repair_init, repair_record_attempt, revoke_ai_consent,
    run_repair_loop,
};
pub use tariffs::{
    DisjointUsageInput, EstimateResult, ModelTariff, PricedUsageResult, TARIFF_VERSION,
    estimate_worst_case, lookup_tariff, price_disjoint_usage,
};

pub const CRATE_NAME: &str = "antropic-model-router";

pub fn milestone_status() -> &'static str {
    "M5-implemented"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_router_reports_implemented_status() {
        assert_eq!(CRATE_NAME, "antropic-model-router");
        assert_eq!(milestone_status(), "M5-implemented");
    }
}
