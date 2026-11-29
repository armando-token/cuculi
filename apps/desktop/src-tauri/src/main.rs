#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use antropic_desktop::isolation::HostMode;
use antropic_desktop::state::{
    HostState, build_isolated_webview_window, create_studio_window, handle_antropic_app_protocol,
    prepare_guest_binding, prepare_preview_binding,
};
use clap::{Parser, ValueEnum};
use tauri::WindowEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Studio,
    Guest,
    Preview,
}

#[derive(Debug, Parser)]
#[command(name = "antropic-desktop", about = "Antropic_Apps Shared Native Host")]
struct Cli {
    #[arg(long, value_enum, default_value_t = CliMode::Studio)]
    mode: CliMode,

    #[arg(long)]
    install_id: Option<String>,

    #[arg(long)]
    candidate: Option<PathBuf>,

    #[arg(long)]
    data_root: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    offline: bool,

    #[cfg(feature = "e2e")]
    #[command(flatten)]
    e2e: antropic_desktop::e2e::E2eFlags,
}

fn resolve_host_mode(cli: &Cli) -> Result<HostMode, String> {
    match cli.mode {
        CliMode::Studio => Ok(HostMode::Studio),
        CliMode::Guest => {
            let iid = cli
                .install_id
                .clone()
                .ok_or_else(|| "--install-id <uuid> is required in --mode guest".to_owned())?;
            let _ = antropic_desktop::launcher::validate_uuid_install_id(&iid)
                .map_err(|e| e.to_string())?;
            Ok(HostMode::Guest { install_id: iid })
        }
        CliMode::Preview => {
            let cand = cli
                .candidate
                .clone()
                .ok_or_else(|| "--candidate <path> is required in --mode preview".to_owned())?;
            Ok(HostMode::Preview { candidate: cand })
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let mode = match resolve_host_mode(&cli) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    #[cfg(feature = "e2e")]
    let offline = cli.offline || cli.e2e.e2e_offline;
    #[cfg(not(feature = "e2e"))]
    let offline = cli.offline;

    let state = match HostState::open(cli.data_root.as_deref(), mode, offline) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    #[cfg(feature = "e2e")]
    if cli.e2e.is_headless_cli_mode() {
        let rc = match antropic_desktop::e2e::run_headless_e2e(&state, &cli.e2e) {
            Ok(()) => 0,
            Err(err_msg) => {
                eprintln!("{err_msg}");
                1
            }
        };
        state.cleanup();
        std::process::exit(rc);
    }

    #[cfg(feature = "e2e")]
    let skip_startup_reconcile = cli.e2e.needs_webview_runner();
    #[cfg(not(feature = "e2e"))]
    let skip_startup_reconcile = false;

    if !skip_startup_reconcile && matches!(state.mode, HostMode::Studio) {
        if let Err(err) = state.installer.reconcile(None, false) {
            eprintln!("warning: startup installer reconcile failed: {err}");
        }
    } else if !skip_startup_reconcile
        && let HostMode::Guest { ref install_id } = state.mode
        && let Err(err) = state.installer.reconcile(Some(install_id), false)
    {
        eprintln!("warning: startup guest reconcile for '{install_id}' skipped: {err}");
    }

    #[cfg(feature = "e2e")]
    let e2e_flags = cli.e2e.clone();

    let state_setup = Arc::clone(&state);
    let state_protocol = Arc::clone(&state);
    let state_events = Arc::clone(&state);
    let state_exit = Arc::clone(&state);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::clone(&state))
        .register_uri_scheme_protocol("antropic-app", move |ctx, request| {
            handle_antropic_app_protocol(&state_protocol, ctx.webview_label(), request)
        })
        .invoke_handler(tauri::generate_handler![
            antropic_desktop::commands::guest_records_list,
            antropic_desktop::commands::guest_records_update,
            antropic_desktop::commands::guest_files_import_table,
            antropic_desktop::commands::guest_files_export_view,
            antropic_desktop::commands::guest_ai_suggest,
            antropic_desktop::commands::guest_lifecycle_ready,
            antropic_desktop::commands::guest_view_pref_set,
            antropic_desktop::commands::studio_get_status,
            antropic_desktop::commands::studio_get_bootstrap,
            antropic_desktop::commands::studio_keychain_set,
            antropic_desktop::commands::studio_keychain_delete,
            antropic_desktop::commands::studio_keychain_status,
            antropic_desktop::commands::studio_probe_endpoint,
            antropic_desktop::commands::studio_list_installed_records,
            antropic_desktop::commands::studio_cancel_operation,
            antropic_desktop::commands::studio_set_local_only_policy,
            antropic_desktop::commands::studio_install_package,
            antropic_desktop::commands::studio_open_installed_app,
            antropic_desktop::commands::studio_recreate_launcher,
            antropic_desktop::commands::studio_privacy_preview,
            antropic_desktop::commands::studio_generate_or_edit,
            antropic_desktop::commands::studio_job_status,
            antropic_desktop::commands::studio_evaluate_candidate,
            antropic_desktop::commands::studio_update_installed_app,
            antropic_desktop::commands::studio_rollback_installed_app,
            antropic_desktop::commands::studio_list_backups,
            antropic_desktop::commands::studio_restore_data_backup,
            antropic_desktop::commands::studio_pin_version,
            antropic_desktop::commands::studio_uninstall_app,
            antropic_desktop::commands::studio_export_package,
            antropic_desktop::commands::studio_export_records_csv,
            antropic_desktop::commands::studio_export_source,
            antropic_desktop::commands::studio_set_in_app_ai_config,
            antropic_desktop::commands::studio_in_app_ai_suggest,
        ])
        .setup(move |app| {
            #[cfg(feature = "e2e")]
            if e2e_flags.needs_webview_runner() {
                antropic_desktop::e2e::spawn_webview_e2e_worker(app, &state_setup, &e2e_flags)
                    .map_err(std::io::Error::other)?;
                return Ok(());
            }

            let handle = app.handle();
            match &state_setup.mode {
                HostMode::Studio => {
                    let _ = create_studio_window(handle, &state_setup, "studio", true)
                        .map_err(std::io::Error::other)?;
                }
                HostMode::Guest { install_id } => {
                    let label = format!("guest-{install_id}");
                    let (binding, view_prefs) =
                        prepare_guest_binding(&state_setup, install_id, &label)
                            .map_err(std::io::Error::other)?;
                    let win = build_isolated_webview_window(
                        handle,
                        &state_setup,
                        &binding,
                        &view_prefs,
                        true,
                    )
                    .map_err(std::io::Error::other)?;
                    antropic_desktop::webkit_mac::activate_app_mac();
                    let _ = win.set_focus();
                }
                HostMode::Preview { candidate } => {
                    let label = "preview-main";
                    let (binding, view_prefs) =
                        prepare_preview_binding(&state_setup, candidate, label)
                            .map_err(std::io::Error::other)?;
                    let _ = build_isolated_webview_window(
                        handle,
                        &state_setup,
                        &binding,
                        &view_prefs,
                        true,
                    )
                    .map_err(std::io::Error::other)?;
                }
            }
            Ok(())
        })
        .on_window_event(move |window, event| {
            if matches!(
                event,
                WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed
            ) {
                state_events.close_window_binding(window.label());
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to build Tauri application");

    app.run(move |_app_handle, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            state_exit.cleanup();
        }
    });
}
