#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use antropic_broker::{WindowRole, canonical_app_origin};
use antropic_desktop::isolation::{derive_webkit_store_id, store_id_to_u64};
use antropic_desktop::launcher::{
    LauncherError, find_running_guest_pid, focus_pid_mac, is_exclusive_lock_held,
    reconcile_stale_guest_session, resolve_host_binary, validate_uuid_install_id,
    verify_host_binary,
};
use antropic_storage::{DataRoot, RegistryDb};
use clap::Parser;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(
    name = "antropic-launcher",
    about = "Per-app UUID native launcher for Antropic_Apps"
)]
struct Cli {
    /// Positional install UUID (strict UUID-only validation)
    install_id: Option<String>,

    #[arg(long)]
    host_bin: Option<PathBuf>,

    #[arg(long)]
    data_root: Option<PathBuf>,

    #[arg(long)]
    verify_identity: Option<PathBuf>,

    #[arg(long)]
    focus_report: Option<PathBuf>,

    #[arg(long)]
    verify_host_only: Option<String>,

    #[arg(long)]
    out_json: Option<PathBuf>,

    #[arg(long)]
    e2e_launch: Option<String>,
}

fn write_json_file(path: &PathBuf, val: &serde_json::Value) -> Result<(), LauncherError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| LauncherError::Io(format!("create output parent dir failed: {e}")))?;
    }
    let body = serde_json::to_string_pretty(val)
        .map_err(|e| LauncherError::Io(format!("json serialize failed: {e}")))?;
    fs::write(path, format!("{body}\n"))
        .map_err(|e| LauncherError::Io(format!("write json file failed: {e}")))
}

fn run() -> Result<(), LauncherError> {
    let cli = Cli::parse();

    if let Some(ref target_uuid) = cli.verify_host_only {
        let uuid = validate_uuid_install_id(target_uuid)?;
        let host = resolve_host_binary(cli.host_bin.as_deref())?;
        let verify_info = verify_host_binary(&host)?;
        let out = json!({
            "uuidValid": true,
            "hostSignatureValid": verify_info.signature_valid,
            "installId": uuid.to_string(),
            "identifier": verify_info.identifier,
        });
        if let Some(ref out_path) = cli.out_json {
            write_json_file(out_path, &out)?;
        } else {
            println!("{out}");
        }
        return Ok(());
    }

    if let Some(ref e2e_uuid) = cli.e2e_launch {
        let uuid = validate_uuid_install_id(e2e_uuid)?;
        let iid = uuid.to_string();
        let data_root = DataRoot::resolve(cli.data_root.as_deref())
            .map_err(|e| LauncherError::Io(e.to_string()))?;
        is_exclusive_lock_held(&data_root, &iid)?;

        let reg = RegistryDb::open(&data_root).map_err(|e| LauncherError::Io(e.to_string()))?;
        let install = reg
            .get_install(&iid)
            .map_err(|e| LauncherError::Io(e.to_string()))?
            .ok_or_else(|| {
                LauncherError::Io(format!("install '{iid}' not found in registry.sqlite"))
            })?;

        let store_bytes = derive_webkit_store_id(&iid, install.webkit_store_id);
        let ds_id = store_id_to_u64(&store_bytes);
        let origin = canonical_app_origin(&iid);

        let running_pid = find_running_guest_pid(&iid);
        if running_pid.is_none() {
            reconcile_stale_guest_session(&data_root, &iid, &reg);
        }
        let e2e_label = format!("e2e-launcher-{iid}");
        let e2e_open = matches!(reg.get_window(&e2e_label), Ok(Some(w)) if w.is_open);
        let already_open = running_pid.is_some() || e2e_open;

        if let Some(pid) = running_pid {
            focus_pid_mac(pid);
        } else if !already_open {
            let _ = reg.open_window(&e2e_label, WindowRole::Guest.as_str(), Some(&iid), &origin);
        }

        let out = json!({
            "installId": iid,
            "origin": origin,
            "websiteDataStoreId": ds_id,
            "focusedExisting": already_open,
        });
        println!("{out}");
        return Ok(());
    }

    let raw_id = cli.install_id.as_deref().ok_or_else(|| {
        LauncherError::InvalidInstallId("missing required <install-id> UUID argument".to_owned())
    })?;
    let uuid = validate_uuid_install_id(raw_id)?;
    let iid = uuid.to_string();

    let host = resolve_host_binary(cli.host_bin.as_deref())?;
    let _verify = verify_host_binary(&host)?;

    let data_root = DataRoot::resolve(cli.data_root.as_deref())
        .map_err(|e| LauncherError::Io(e.to_string()))?;
    is_exclusive_lock_held(&data_root, &iid)?;

    let existing_pid = find_running_guest_pid(&iid);
    if let Some(pid) = existing_pid {
        focus_pid_mac(pid);
        if let Some(ref focus_out) = cli.focus_report {
            write_json_file(
                focus_out,
                &json!({
                    "focusedExisting": true,
                    "installId": iid,
                    "pid": pid,
                }),
            )?;
        }
        if let Some(ref id_out) = cli.verify_identity {
            let origin = canonical_app_origin(&iid);
            write_json_file(
                id_out,
                &json!({
                    "installId": iid,
                    "origin": origin,
                    "focusedExisting": true,
                }),
            )?;
        }
        return Ok(());
    }

    if let Some(ref id_out) = cli.verify_identity {
        let mut cmd = Command::new(&host);
        cmd.args(["--mode", "guest", "--install-id", &iid, "--data-root"])
            .arg(data_root.root())
            .arg("--exit-after-ready");
        let output = cmd
            .output()
            .map_err(|e| LauncherError::Io(format!("failed launching host binary: {e}")))?;
        if !output.status.success() {
            return Err(LauncherError::Io(format!(
                "host verification launch failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let origin = canonical_app_origin(&iid);
        let reg = RegistryDb::open(&data_root).map_err(|e| LauncherError::Io(e.to_string()))?;
        let ds_id = reg
            .get_install(&iid)
            .ok()
            .flatten()
            .map(|r| store_id_to_u64(&derive_webkit_store_id(&iid, r.webkit_store_id)))
            .unwrap_or(1);
        write_json_file(
            id_out,
            &json!({
                "installId": iid,
                "origin": origin,
                "websiteDataStoreId": ds_id,
                "focusedExisting": false,
            }),
        )?;
        return Ok(());
    }

    if let Some(ref focus_out) = cli.focus_report {
        let mut cmd = Command::new(&host);
        cmd.args(["--mode", "guest", "--install-id", &iid, "--data-root"])
            .arg(data_root.root())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd
            .spawn()
            .map_err(|e| LauncherError::Io(format!("failed spawning host binary: {e}")))?;
        write_json_file(
            focus_out,
            &json!({
                "focusedExisting": false,
                "installId": iid,
                "pid": child.id(),
            }),
        )?;
        return Ok(());
    }

    let mut cmd = Command::new(&host);
    cmd.args(["--mode", "guest", "--install-id", &iid, "--data-root"])
        .arg(data_root.root());
    let status = cmd
        .status()
        .map_err(|e| LauncherError::Io(format!("failed executing host binary: {e}")))?;
    if !status.success() {
        return Err(LauncherError::Io(format!(
            "host exited with non-zero status: {status}"
        )));
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        let code = match err {
            LauncherError::InvalidInstallId(_) => 2,
            LauncherError::RuntimeMissing(_) => 3,
            LauncherError::HostSignatureInvalid(_) => 4,
            LauncherError::LockHeld(_) => 5,
            LauncherError::Io(_) => 1,
        };
        std::process::exit(code);
    }
}
