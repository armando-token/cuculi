fn main() {
    let attrs =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "guest_records_list",
            "guest_records_update",
            "guest_files_import_table",
            "guest_files_export_view",
            "guest_ai_suggest",
            "guest_lifecycle_ready",
            "guest_view_pref_set",
            "studio_get_status",
            "studio_get_bootstrap",
            "studio_keychain_set",
            "studio_keychain_delete",
            "studio_keychain_status",
            "studio_probe_endpoint",
            "studio_list_installed_records",
            "studio_cancel_operation",
            "studio_set_local_only_policy",
            "studio_install_package",
            "studio_open_installed_app",
            "studio_recreate_launcher",
            "studio_privacy_preview",
            "studio_generate_or_edit",
            "studio_job_status",
            "studio_evaluate_candidate",
        ]));
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
