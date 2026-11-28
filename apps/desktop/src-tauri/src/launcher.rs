use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use antropic_storage::{DataRoot, LockMode, RegistryDb, try_acquire_lock};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const BUNDLE_ICON_ICNS: &[u8] = include_bytes!("../icons/icon.icns");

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
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("antropic-desktop"));
        // Inside .app/Contents/MacOS/antropic-launcher -> Studio.app sibling or Helpers
        candidates.push(dir.join("Studio.app/Contents/MacOS/antropic-desktop"));
    }
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(
            PathBuf::from(home).join("Applications/Studio.app/Contents/MacOS/antropic-desktop"),
        );
    }
    candidates.push(PathBuf::from(
        "/Applications/Studio.app/Contents/MacOS/antropic-desktop",
    ));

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

pub fn sanitize_app_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != ':')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "Antropic App".to_owned()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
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
    let short_id = &uuid_str[..8];
    let safe_name = sanitize_app_display_name(display_name);

    fs::create_dir_all(applications_dir)
        .map_err(|e| LauncherError::Io(format!("create applications dir failed: {e}")))?;

    let app_dir = applications_dir.join(format!("{safe_name}.app"));
    let contents_dir = app_dir.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");

    fs::create_dir_all(&macos_dir)
        .map_err(|e| LauncherError::Io(format!("create MacOS dir failed: {e}")))?;
    fs::create_dir_all(&resources_dir)
        .map_err(|e| LauncherError::Io(format!("create Resources dir failed: {e}")))?;

    let target_bin = macos_dir.join("antropic-launcher");
    fs::copy(launcher_bin, &target_bin)
        .map_err(|e| LauncherError::Io(format!("copy launcher binary failed: {e}")))?;
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| LauncherError::Io(format!("chmod launcher binary failed: {e}")))?;

    let icon_path = resources_dir.join("icon.icns");
    let icon_bytes = icon_icns_bytes.unwrap_or(BUNDLE_ICON_ICNS);
    let mut icon_file = fs::File::create(&icon_path)
        .map_err(|e| LauncherError::Io(format!("create icon.icns failed: {e}")))?;
    icon_file
        .write_all(icon_bytes)
        .map_err(|e| LauncherError::Io(format!("write icon.icns failed: {e}")))?;

    let bundle_id = format!("com.antropic.app.{short_id}");
    let escaped_name = xml_escape(&safe_name);
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>{escaped_name}</string>
  <key>CFBundleExecutable</key>
  <string>antropic-launcher</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>{bundle_id}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>{escaped_name}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>AntropicInstallId</key>
  <string>{uuid_str}</string>
</dict>
</plist>
"#
    );

    fs::write(contents_dir.join("Info.plist"), plist)
        .map_err(|e| LauncherError::Io(format!("write Info.plist failed: {e}")))?;

    Ok(app_dir)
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
    let needle_space = format!("--install-id {install_id}");
    let needle_eq = format!("--install-id={install_id}");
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
        let matches_iid = [needle_space.as_str(), needle_eq.as_str()].iter().any(|n| {
            args.find(n).is_some_and(|idx| {
                let rest = &args[idx + n.len()..];
                rest.is_empty() || rest.starts_with(char::is_whitespace)
            })
        });
        if pid != self_pid && args.contains("antropic-desktop") && matches_iid {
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
