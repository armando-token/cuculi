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
            "studio_install_package",
        ]));
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
