use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use antropic_installer::recovery::{
    AppBundleOptions, LauncherBundleOutcome, create_app_bundle_with_options,
};
pub use antropic_installer::recovery::{
    BUNDLE_ICON_ICNS, extract_plist_string_value, find_existing_bundle_for_install,
    read_plist_string_value, sanitize_app_display_name, verify_bundle_for_install,
};
use antropic_storage::{DataRoot, LockMode, RegistryDb, try_acquire_lock};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("INVALID_INSTALL_ID: {0}")]
    InvalidInstallId(String),
    #[error("RUNTIME_MISSING: {0}")]
    RuntimeMissing(String),
    #[error("HOST_SIGNATURE_INVALID: {0}")]
    HostSignatureInvalid(String),
    #[error("LOCK_HELD: {0}")]
    LockHeld(String),
    #[error("LAUNCHER_IO_ERROR: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostVerifyInfo {
    pub host_bin: PathBuf,
    pub identifier: String,
    pub signature_valid: bool,
}

pub fn validate_uuid_install_id(raw: &str) -> Result<Uuid, LauncherError> {
    let trimmed = raw.trim();
    if trimmed != raw
        || trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(';')
        || trimmed.contains("..")
        || trimmed.starts_with('-')
    {
        return Err(LauncherError::InvalidInstallId(format!(
            "install-id '{raw}' is not a strict UUID"
        )));
    }
    Uuid::parse_str(trimmed).map_err(|e| {
        LauncherError::InvalidInstallId(format!("install-id '{raw}' failed UUID parse: {e}"))
    })
}

pub fn resolve_host_binary(explicit: Option<&Path>) -> Result<PathBuf, LauncherError> {
    resolve_host_binary_with_hint(explicit, None)
}

pub fn resolve_host_binary_with_hint(
    explicit: Option<&Path>,
    plist_host_hint: Option<&Path>,
) -> Result<PathBuf, LauncherError> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    resolve_host_binary_with_roots(
        explicit,
        plist_host_hint,
        exe_dir.as_deref(),
        home_dir.as_deref(),
        Some(Path::new(
            "/Applications/Studio.app/Contents/MacOS/antropic-desktop",
        )),
    )
}

pub fn resolve_host_binary_with_roots(
    explicit: Option<&Path>,
    plist_host_hint: Option<&Path>,
    exe_dir: Option<&Path>,
    home_dir: Option<&Path>,
    system_applications_host: Option<&Path>,
) -> Result<PathBuf, LauncherError> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        return Err(LauncherError::RuntimeMissing(format!(
            "host binary not found or not executable at '{}'",
            p.display()
        )));
    }

    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("antropic-desktop"));
        // Inside .app/Contents/MacOS/antropic-launcher -> Studio.app sibling or Helpers
        candidates.push(dir.join("Studio.app/Contents/MacOS/antropic-desktop"));
    }
    if let Some(hint) = plist_host_hint {
        candidates.push(hint.to_path_buf());
    }
    if let Some(home) = home_dir {
        candidates.push(home.join("Applications/Studio.app/Contents/MacOS/antropic-desktop"));
    }
    if let Some(sys) = system_applications_host {
        candidates.push(sys.to_path_buf());
    }

    for cand in candidates {
        if is_executable_file(&cand) {
            return Ok(cand);
        }
    }

    Err(LauncherError::RuntimeMissing(
        "could not locate signed antropic-desktop host binary".to_owned(),
    ))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

pub fn verify_host_binary(host_bin: &Path) -> Result<HostVerifyInfo, LauncherError> {
    if !is_executable_file(host_bin) {
        return Err(LauncherError::RuntimeMissing(format!(
            "host binary missing at '{}'",
            host_bin.display()
        )));
    }

    let verify_out = Command::new("codesign")
        .args(["--verify", "--strict"])
        .arg(host_bin)
        .output()
        .map_err(|e| LauncherError::Io(format!("failed invoking codesign --verify: {e}")))?;

    if !verify_out.status.success() {
        let stderr = String::from_utf8_lossy(&verify_out.stderr);
        return Err(LauncherError::HostSignatureInvalid(format!(
            "codesign --verify --strict failed for '{}': {}",
            host_bin.display(),
            stderr.trim()
        )));
    }

    let info_out = Command::new("codesign")
        .args(["-dv", "--verbose=4"])
        .arg(host_bin)
        .output()
        .map_err(|e| LauncherError::Io(format!("failed invoking codesign -dv: {e}")))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&info_out.stdout),
        String::from_utf8_lossy(&info_out.stderr)
    );

    let identifier = combined
        .lines()
        .find_map(|line| line.strip_prefix("Identifier="))
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    if !is_allowed_host_identifier(&identifier) {
        return Err(LauncherError::HostSignatureInvalid(format!(
            "unexpected host signing identifier '{identifier}' for '{}'",
            host_bin.display()
        )));
    }

    Ok(HostVerifyInfo {
        host_bin: host_bin.to_path_buf(),
        identifier,
        signature_valid: true,
    })
}

pub fn is_allowed_host_identifier(identifier: &str) -> bool {
    if identifier.is_empty() || identifier.starts_with("com.evil.") {
        return false;
    }
    identifier.starts_with("com.antropic.")
        || identifier == "antropic-desktop"
        || identifier == "antropic_desktop"
        || identifier.starts_with("antropic-desktop-")
        || identifier.starts_with("antropic_desktop-")
        || identifier == "Studio"
}

pub fn create_app_bundle(
    applications_dir: &Path,
    install_id: &str,
    display_name: &str,
    launcher_bin: &Path,
    icon_icns_bytes: Option<&[u8]>,
) -> Result<PathBuf, LauncherError> {
    let uuid = validate_uuid_install_id(install_id)?;
    let uuid_str = uuid.to_string();
    match create_app_bundle_with_options(
        applications_dir,
        &uuid_str,
        display_name,
        &AppBundleOptions {
            explicit_launcher_bin: Some(launcher_bin),
            data_root: None,
            host_bin: None,
            icon_icns_bytes,
            existing_launcher_path: None,
            ..AppBundleOptions::default()
        },
    ) {
        Ok(LauncherBundleOutcome::Created(app_dir)) => Ok(app_dir),
        Ok(LauncherBundleOutcome::FallbackOpenInRuntime) => Err(LauncherError::Io(
            "applications directory is not writable".to_owned(),
        )),
        Err(e) => Err(LauncherError::Io(e.to_string())),
    }
}

fn contains_flag_pair(args: &str, flag: &str, value: &str) -> bool {
    let space_needle = format!("{flag} {value}");
    let eq_needle = format!("{flag}={value}");
    [space_needle.as_str(), eq_needle.as_str()]
        .iter()
        .any(|needle| {
            let mut offset = 0usize;
            while let Some(pos) = args[offset..].find(needle) {
                let start = offset + pos;
                let before_ok = start == 0
                    || args[..start]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_whitespace);
                let after_pos = start + needle.len();
                let after_ok = after_pos == args.len()
                    || args[after_pos..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace);
                if before_ok && after_ok {
                    return true;
                }
                offset = start + needle.len();
            }
            false
        })
}

fn args_match_guest_install(args: &str, install_id: &str) -> bool {
    let exe_part = args.split(" --").next().unwrap_or(args).trim();
    let is_desktop_bin = exe_part == "antropic-desktop" || exe_part.ends_with("/antropic-desktop");
    is_desktop_bin
        && contains_flag_pair(args, "--mode", "guest")
        && contains_flag_pair(args, "--install-id", install_id)
}

pub fn verify_guest_process_identity(pid: u32, install_id: &str) -> Result<bool, LauncherError> {
    if pid == 0 || pid == std::process::id() {
        return Ok(false);
    }
    let out = Command::new("ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        .map_err(|e| LauncherError::Io(format!("failed inspecting pid {pid}: {e}")))?;
    if !out.status.success() {
        return Ok(false);
    }
    let args = String::from_utf8_lossy(&out.stdout);
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::NSRunningApplication;
        if let Ok(raw_pid) = i32::try_from(pid)
            && let Some(app) =
                NSRunningApplication::runningApplicationWithProcessIdentifier(raw_pid)
            && let Some(url) = app.executableURL()
            && let Some(name) = url.lastPathComponent()
        {
            let exe_name = name.to_string();
            if exe_name != "antropic-desktop" {
                return Ok(false);
            }
        }
    }
    Ok(args_match_guest_install(trimmed, install_id))
}

pub fn find_running_guest_pid(install_id: &str) -> Option<u32> {
    let out = Command::new("ps")
        .args(["-axo", "pid=,args="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let self_pid = std::process::id();
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        let trimmed = line.trim_start();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Some(args) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid != self_pid && args_match_guest_install(args.trim(), install_id) {
            return Some(pid);
        }
    }
    None
}

pub fn reconcile_stale_guest_session(data_root: &DataRoot, install_id: &str, reg: &RegistryDb) {
    if let Ok(guard) = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance) {
        let _ = reg.close_window(&format!("guest-{install_id}"));
        let _ = guard.release();
    }
}

pub fn is_exclusive_lock_held(data_root: &DataRoot, install_id: &str) -> Result<(), LauncherError> {
    match try_acquire_lock(data_root, install_id, LockMode::SharedSession) {
        Ok(guard) => {
            let _ = guard.release();
            Ok(())
        }
        Err(e) => Err(LauncherError::LockHeld(e.to_string())),
    }
}

pub fn has_open_session_in_registry(data_root: &DataRoot, install_id: &str) -> bool {
    let Ok(reg) = RegistryDb::open(data_root) else {
        return false;
    };
    let label = format!("guest-{install_id}");
    matches!(reg.get_window(&label), Ok(Some(w)) if w.is_open)
}

pub fn focus_pid_mac(pid: u32) {
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication};
        if let Ok(raw_pid) = i32::try_from(pid)
            && let Some(app) =
                NSRunningApplication::runningApplicationWithProcessIdentifier(raw_pid)
        {
            let _ = app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
    }
}

pub fn terminate_verified_guest_process(pid: u32, install_id: &str) -> bool {
    if !verify_guest_process_identity(pid, install_id).unwrap_or(false) {
        return false;
    }
    let pid_str = pid.to_string();
    let _ = std::process::Command::new("/bin/kill")
        .args(["-TERM", &pid_str])
        .status();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    while std::time::Instant::now() < deadline {
        if find_running_guest_pid(install_id).is_none() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
    }
    if verify_guest_process_identity(pid, install_id).unwrap_or(false) {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-KILL", &pid_str])
            .status();
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    find_running_guest_pid(install_id).is_none()
}
