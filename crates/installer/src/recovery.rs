use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process;

use antropic_contract::{
    PackageManifest, parse_and_validate_manifest, read_and_verify_deskpkg_file,
};
use antropic_storage::backup::totals_to_strings;
use antropic_storage::{
    APP_DB_SCHEMA_VERSION, AppDatabase, DataRoot, LockMode, create_verified_backup,
    try_acquire_lock, verify_backup_file,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::{InstallerRegistry, compute_grant_entries_for_rollback};
use crate::error::InstallerError;
use crate::preflight::{
    DEFAULT_HOST_VERSION, check_free_space, check_host_compatibility,
    compute_restore_space_requirement,
};
use crate::tx::{InstallOutcome, InstallRequest, install_package};
use crate::watchdog::find_compatible_prior_digest;

pub const BUNDLE_ICON_ICNS: &[u8] = include_bytes!("../assets/icon.icns");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackReport {
    pub ok: bool,
    pub install_id: String,
    pub active_version: String,
    pub active_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    pub preserved_records_count: u64,
    pub mutation_watermark: i64,
    pub summary: String,
    pub grant_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub ok: bool,
    pub install_id: String,
    pub rescue_checkpoint_id: String,
    pub rescue_backup_path: PathBuf,
    pub restored_from: PathBuf,
    pub row_count: u64,
    pub watermark_seq: i64,
    pub totals_by_currency: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherRepairReport {
    pub ok: bool,
    pub install_id: String,
    pub launcher_bundle_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_classification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallReport {
    pub ok: bool,
    pub install_id: String,
    pub data_retained: bool,
    pub data_deleted: bool,
    pub launcher_removed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectiveRepairReport {
    pub ok: bool,
    pub install_id: String,
    pub affected_range: AffectedRange,
    pub affected_count: usize,
    pub preserved_valid_later_count: usize,
    pub affected_record_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedRange {
    pub from_seq: i64,
    pub to_seq: i64,
}

#[derive(Debug, Clone)]
pub enum LauncherBundleOutcome {
    Created(PathBuf),
    FallbackOpenInRuntime,
}

#[derive(Debug, Clone, Default)]
pub struct AppBundleOptions<'a> {
    pub explicit_launcher_bin: Option<&'a Path>,
    pub force_shell_fallback: bool,
    pub data_root: Option<&'a Path>,
    pub host_bin: Option<&'a Path>,
    pub icon_icns_bytes: Option<&'a [u8]>,
    pub existing_launcher_path: Option<&'a Path>,
}

pub fn validate_uuid_install_id_strict(raw: &str) -> Result<Uuid, InstallerError> {
    let trimmed = raw.trim();
    if trimmed != raw
        || trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(';')
        || trimmed.contains("..")
        || trimmed.starts_with('-')
    {
        return Err(InstallerError::InvalidInput(format!(
            "invalid install_id UUID '{raw}'"
        )));
    }
    Uuid::parse_str(trimmed)
        .map_err(|e| InstallerError::InvalidInput(format!("invalid install_id UUID '{raw}': {e}")))
}

pub fn default_applications_dir() -> Result<PathBuf, InstallerError> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        InstallerError::InvalidInput("HOME environment variable is not set".to_owned())
    })?;
    Ok(PathBuf::from(home).join("Applications"))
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

pub fn launcher_bundle_path(applications_dir: &Path, display_name: &str) -> PathBuf {
    let safe = sanitize_app_display_name(display_name);
    applications_dir.join(format!("{safe}.app"))
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn xml_unescape(s: &str) -> String {
    s.replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

pub fn extract_plist_string_value(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let idx = xml.find(&needle)?;
    let rest = &xml[idx + needle.len()..];
    let start_tag = "<string>";
    let s_idx = rest.find(start_tag)?;
    let after = &rest[s_idx + start_tag.len()..];
    let end_idx = after.find("</string>")?;
    Some(xml_unescape(after[..end_idx].trim()))
}

pub fn read_plist_string_value(plist_path: &Path, key: &str) -> Option<String> {
    if let Ok(xml) = fs::read_to_string(plist_path) {
        return extract_plist_string_value(&xml, key);
    }
    #[cfg(target_os = "macos")]
    if plist_path.is_file()
        && let Ok(out) = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o", "-"])
            .arg(plist_path)
            .output()
        && out.status.success()
    {
        let xml = String::from_utf8_lossy(&out.stdout);
        return extract_plist_string_value(&xml, key);
    }
    None
}

fn bundle_belongs_to_install(bundle_path: &Path, install_id: &str) -> bool {
    if !bundle_path.is_dir() {
        return false;
    }
    read_plist_string_value(
        &bundle_path.join("Contents/Info.plist"),
        "AntropicInstallId",
    )
    .as_deref()
        == Some(install_id)
}

pub fn verify_bundle_for_install(bundle_path: &Path, expected_install_id: &str) -> bool {
    if !bundle_belongs_to_install(bundle_path, expected_install_id) {
        return false;
    }
    let exe = bundle_path.join("Contents/MacOS/antropic-launcher");
    fs::metadata(&exe).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

pub fn find_existing_bundle_for_install(
    applications_dir: &Path,
    install_id: &str,
) -> Option<PathBuf> {
    let entries = fs::read_dir(applications_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("app")
                && bundle_belongs_to_install(p, install_id)
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

pub fn resolve_collision_safe_bundle_path(
    applications_dir: &Path,
    install_id: &str,
    display_name: &str,
    existing_launcher_path: Option<&Path>,
) -> Result<PathBuf, InstallerError> {
    let uuid = validate_uuid_install_id_strict(install_id)?;
    let uuid_str = uuid.hyphenated().to_string();
    let short8 = &uuid_str[..8];
    let safe_name = sanitize_app_display_name(display_name);

    if let Some(prev) = existing_launcher_path
        && prev.parent() == Some(applications_dir)
    {
        let unused = !prev.exists() && fs::symlink_metadata(prev).is_err();
        if unused || bundle_belongs_to_install(prev, &uuid_str) {
            return Ok(prev.to_path_buf());
        }
    }

    let candidate_paths = [
        applications_dir.join(format!("{safe_name}.app")),
        applications_dir.join(format!("{safe_name}-{short8}.app")),
        applications_dir.join(format!("{safe_name}-{uuid_str}.app")),
    ];
    for cand in candidate_paths {
        let unused = !cand.exists() && fs::symlink_metadata(&cand).is_err();
        if unused || bundle_belongs_to_install(&cand, &uuid_str) {
            return Ok(cand);
        }
    }

    Err(InstallerError::CasConflict(format!(
        "all bundle names for '{safe_name}' ({uuid_str}) are occupied in '{}'",
        applications_dir.display()
    )))
}

fn is_default_data_root_path(path: &Path) -> bool {
    let Some(home) = std::env::var_os("HOME") else {
        return false;
    };
    let default_path = PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("AntropicApps");
    let canon_p = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_d = fs::canonicalize(&default_path).unwrap_or(default_path);
    canon_p == canon_d
}

pub fn create_app_bundle_for_install(
    applications_dir: &Path,
    install_id: &str,
    display_name: &str,
    explicit_launcher_bin: Option<&Path>,
) -> Result<LauncherBundleOutcome, InstallerError> {
    create_app_bundle_with_options(
        applications_dir,
        install_id,
        display_name,
        &AppBundleOptions {
            explicit_launcher_bin,
            ..AppBundleOptions::default()
        },
    )
}

pub fn create_app_bundle_with_options(
    applications_dir: &Path,
    install_id: &str,
    display_name: &str,
    opts: &AppBundleOptions<'_>,
) -> Result<LauncherBundleOutcome, InstallerError> {
    let uuid = validate_uuid_install_id_strict(install_id)?;
    let uuid_str = uuid.hyphenated().to_string();
    let short_id = &uuid_str[..8];
    let safe_name = sanitize_app_display_name(display_name);

    let app_dir = resolve_collision_safe_bundle_path(
        applications_dir,
        &uuid_str,
        display_name,
        opts.existing_launcher_path,
    )?;
    let contents_dir = app_dir.join("Contents");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");

    if let Err(err) = fs::create_dir_all(&macos_dir) {
        if is_unwritable_dir_error(&err) {
            return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
        }
        return Err(InstallerError::Io(err));
    }
    if let Err(err) = fs::create_dir_all(&resources_dir) {
        if is_unwritable_dir_error(&err) {
            return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
        }
        return Err(InstallerError::Io(err));
    }

    let target_bin = macos_dir.join("antropic-launcher");
    let resolved_launcher = if opts.force_shell_fallback {
        None
    } else {
        find_launcher_binary(opts.explicit_launcher_bin)
    };
    if let Some(src_bin) = resolved_launcher {
        if let Err(err) = fs::copy(&src_bin, &target_bin) {
            if is_unwritable_dir_error(&err) {
                return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
            }
            return Err(InstallerError::Io(err));
        }
    } else {
        let host_bin = opts
            .host_bin
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(find_host_binary_str);
        let quoted_host = posix_shell_quote(&host_bin);
        let quoted_uuid = posix_shell_quote(&uuid_str);
        let data_root_exec = match opts.data_root.filter(|dr| !is_default_data_root_path(dr)) {
            Some(dr) => {
                let quoted_dr = posix_shell_quote(&dr.to_string_lossy());
                format!(
                    "if [ -n \"${{ANTROPIC_DATA_ROOT:-}}\" ]; then\n  \
                       exec {quoted_host} --mode guest --install-id {quoted_uuid} --data-root \"$ANTROPIC_DATA_ROOT\" \"$@\"\n\
                     fi\n\
                     exec {quoted_host} --mode guest --install-id {quoted_uuid} --data-root {quoted_dr} \"$@\"\n"
                )
            }
            None => format!(
                "if [ -n \"${{ANTROPIC_DATA_ROOT:-}}\" ]; then\n  \
                   exec {quoted_host} --mode guest --install-id {quoted_uuid} --data-root \"$ANTROPIC_DATA_ROOT\" \"$@\"\n\
                 fi\n\
                 exec {quoted_host} --mode guest --install-id {quoted_uuid} \"$@\"\n"
            ),
        };
        let script = format!(
            "#!/bin/sh\n\
             set -eu\n\
             first=1\n\
             for a in \"$@\"; do\n  \
               if [ \"$first\" -eq 1 ]; then\n    \
                 set --\n    \
                 first=0\n  \
               fi\n  \
               case \"$a\" in\n    \
                 -psn_*) ;;\n    \
                 *) set -- \"$@\" \"$a\" ;;\n  \
               esac\n\
             done\n\
             {data_root_exec}"
        );
        if let Err(err) = fs::write(&target_bin, script) {
            if is_unwritable_dir_error(&err) {
                return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
            }
            return Err(InstallerError::Io(err));
        }
    }

    if let Err(err) = fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)) {
        if is_unwritable_dir_error(&err) {
            return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
        }
        return Err(InstallerError::Io(err));
    }

    let icon_path = resources_dir.join("icon.icns");
    let icon_bytes = opts.icon_icns_bytes.unwrap_or(BUNDLE_ICON_ICNS);
    if let Err(err) = fs::write(&icon_path, icon_bytes) {
        if is_unwritable_dir_error(&err) {
            return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
        }
        return Err(InstallerError::Io(err));
    }

    let bundle_id = format!("com.antropic.app.{short_id}");
    let escaped_name = xml_escape(&safe_name);
    let mut extra_plist_keys = String::new();
    if let Some(dr) = opts.data_root
        && !is_default_data_root_path(dr)
    {
        let escaped_dr = xml_escape(&dr.to_string_lossy());
        extra_plist_keys.push_str(&format!(
            "\n  <key>AntropicDataRoot</key>\n  <string>{escaped_dr}</string>"
        ));
    }
    if let Some(hb) = opts
        .host_bin
        .map(Path::to_path_buf)
        .or_else(find_host_binary_opt)
    {
        let escaped_host = xml_escape(&hb.to_string_lossy());
        extra_plist_keys.push_str(&format!(
            "\n  <key>AntropicHostPath</key>\n  <string>{escaped_host}</string>"
        ));
    }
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
  <string>{uuid_str}</string>{extra_plist_keys}
</dict>
</plist>
"#
    );

    if let Err(err) = fs::write(contents_dir.join("Info.plist"), plist) {
        if is_unwritable_dir_error(&err) {
            return Ok(LauncherBundleOutcome::FallbackOpenInRuntime);
        }
        return Err(InstallerError::Io(err));
    }

    Ok(LauncherBundleOutcome::Created(app_dir))
}

fn posix_shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_unwritable_dir_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(30) // EROFS
}

fn find_launcher_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }
    if let Some(env_p) = std::env::var_os("ANTROPIC_LAUNCHER_BIN") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("antropic-launcher");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

fn find_host_binary_opt() -> Option<PathBuf> {
    if let Some(env_p) = std::env::var_os("ANTROPIC_DESKTOP_E2E_BIN") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("antropic-desktop");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

fn find_host_binary_str() -> String {
    find_host_binary_opt()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/Applications/Studio.app/Contents/MacOS/antropic-desktop".to_owned())
}

pub fn recreate_launcher(
    reg: &InstallerRegistry,
    install_id: &str,
    applications_dir: Option<&Path>,
    launcher_bin: Option<&Path>,
) -> Result<LauncherRepairReport, InstallerError> {
    recreate_launcher_with_options(reg, install_id, applications_dir, launcher_bin, None, None)
}

pub fn recreate_launcher_with_options(
    reg: &InstallerRegistry,
    install_id: &str,
    applications_dir: Option<&Path>,
    launcher_bin: Option<&Path>,
    data_root: Option<&Path>,
    host_bin: Option<&Path>,
) -> Result<LauncherRepairReport, InstallerError> {
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;
    let apps_dir = match applications_dir {
        Some(p) => p.to_path_buf(),
        None => default_applications_dir()?,
    };
    let existing_path = install.launcher_path.as_deref().map(PathBuf::from);

    match create_app_bundle_with_options(
        &apps_dir,
        install_id,
        &install.display_name,
        &AppBundleOptions {
            explicit_launcher_bin: launcher_bin,
            data_root,
            host_bin,
            icon_icns_bytes: None,
            existing_launcher_path: existing_path.as_deref(),
            ..AppBundleOptions::default()
        },
    )? {
        LauncherBundleOutcome::Created(bundle) => {
            let bundle_str = bundle.to_string_lossy().into_owned();
            reg.registry()
                .set_launcher_path(install_id, Some(&bundle_str))?;
            Ok(LauncherRepairReport {
                ok: true,
                install_id: install_id.to_owned(),
                launcher_bundle_path: Some(bundle),
                build_classification: None,
                fallback_mode: None,
            })
        }
        LauncherBundleOutcome::FallbackOpenInRuntime => {
            reg.registry().set_launcher_path(install_id, None)?;
            Ok(LauncherRepairReport {
                ok: true,
                install_id: install_id.to_owned(),
                launcher_bundle_path: None,
                build_classification: Some("internal preview".to_owned()),
                fallback_mode: Some("open-in-runtime".to_owned()),
            })
        }
    }
}

pub fn rollback_code_only(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    to_digest: Option<&str>,
    pin_target: bool,
    reason: Option<&str>,
    simulate_forward_schema_version: Option<u32>,
) -> Result<RollbackReport, InstallerError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if simulate_forward_schema_version.is_some() {
        return Err(InstallerError::InvalidInput(
            "simulate_forward_schema_version is disabled in release builds".to_owned(),
        ));
    }
    let open_windows = reg.list_open_windows_for_install(install_id)?;
    if !open_windows.is_empty() {
        return Err(InstallerError::SessionActive(format!(
            "SESSION_ACTIVE: {} open guest window session(s) active for '{install_id}'",
            open_windows.len()
        )));
    }
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = rollback_under_lock(
        data_root,
        reg,
        install_id,
        to_digest,
        pin_target,
        reason,
        simulate_forward_schema_version,
    );
    let _ = lock.release();
    res
}

fn rollback_under_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    to_digest: Option<&str>,
    pin_target: bool,
    reason: Option<&str>,
    simulate_forward_schema_version: Option<u32>,
) -> Result<RollbackReport, InstallerError> {
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

    let current_digest = install.active_digest.clone().ok_or_else(|| {
        InstallerError::NotFound(format!("install '{install_id}' has no active digest"))
    })?;

    let (target_digest, target_manifest) = if let Some(explicit) = to_digest {
        let explicit = explicit
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(explicit.trim());
        if explicit == current_digest {
            return Err(InstallerError::InvalidInput(format!(
                "target rollback digest '{explicit}' is already active"
            )));
        }
        if let Some(blocked) = reg.is_digest_blocked(install_id, explicit)? {
            return Err(InstallerError::DigestBlocked(format!(
                "DIGEST_BLOCKED: digest '{}' is blocked ({})",
                blocked.digest, blocked.reason
            )));
        }
        let vdir = data_root.app_version_dir(install_id, explicit)?;
        let raw = fs::read_to_string(vdir.join("manifest.json")).map_err(|e| {
            InstallerError::NotFound(format!(
                "target rollback version '{explicit}' manifest missing: {e}"
            ))
        })?;
        let (m, _): (PackageManifest, _) = parse_and_validate_manifest(&raw)?;
        if m.data.family != install.data_family {
            return Err(InstallerError::CompatibilityFailed(format!(
                "COMPATIBILITY_FAILED: target rollback data family '{}' != installed '{}'",
                m.data.family, install.data_family
            )));
        }
        check_host_compatibility(&m, DEFAULT_HOST_VERSION)?;
        let pin_matches = reg
            .get_publisher_pin(install_id)?
            .is_some_and(|p| p.publisher_key_id == m.publisher_key_id);
        if m.publisher_key_id != install.publisher_key_id && !pin_matches {
            return Err(InstallerError::PublisherKeyMismatch(format!(
                "PUBLISHER_KEY_MISMATCH: rollback target key '{}' does not match installed '{}'",
                m.publisher_key_id, install.publisher_key_id
            )));
        }
        (explicit.to_owned(), m)
    } else if let Some((prior_dig, prior_m)) =
        find_compatible_prior_digest(data_root, reg, &install, &current_digest)?
    {
        (prior_dig, prior_m)
    } else {
        // Check if previous_digest exists at all (even if schema check needs to trigger READ_ONLY_RECOVERY)
        if let Some(ref prev) = install.previous_digest {
            let vdir = data_root.app_version_dir(install_id, prev)?;
            let raw = fs::read_to_string(vdir.join("manifest.json")).map_err(|e| {
                InstallerError::NotFound(format!("previous version '{prev}' missing: {e}"))
            })?;
            let (m, _): (PackageManifest, _) = parse_and_validate_manifest(&raw)?;
            (prev.clone(), m)
        } else {
            // Check simulated forward schema check even on single-version rollback test
            if let Some(sim_ver) = simulate_forward_schema_version
                && sim_ver > install.schema_write_version
            {
                reg.registry()
                    .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
                return Err(InstallerError::ReadOnlyRecovery(format!(
                    "READ_ONLY_RECOVERY: live app.sqlite schema version {} exceeds target rollback writeVersion {}",
                    sim_ver, install.schema_write_version
                )));
            }
            return Err(InstallerError::NotFound(format!(
                "no compatible prior version available to roll back '{install_id}'"
            )));
        }
    };

    let app_db_path = data_root.app_db_path(install_id)?;
    let (live_schema_ver, preserved_records_count, mutation_watermark) = if app_db_path.exists() {
        let app_db = AppDatabase::open(data_root, install_id)?;
        let snap = app_db.compute_totals_snapshot()?;
        (
            simulate_forward_schema_version.unwrap_or(snap.user_version),
            snap.row_count,
            snap.mutation_watermark,
        )
    } else {
        (
            simulate_forward_schema_version.unwrap_or(APP_DB_SCHEMA_VERSION),
            0,
            0,
        )
    };

    if live_schema_ver > target_manifest.data.write_version
        || live_schema_ver < target_manifest.data.min_read
    {
        reg.registry()
            .set_install_state(install_id, "READ_ONLY_RECOVERY")?;
        return Err(InstallerError::ReadOnlyRecovery(format!(
            "READ_ONLY_RECOVERY: app.sqlite schema version {} is incompatible with target version {} [{}, {}]; entering read-only recovery preserving DB+WAL",
            live_schema_ver,
            target_manifest.version,
            target_manifest.data.min_read,
            target_manifest.data.write_version
        )));
    }

    if pin_target {
        reg.pin_digest(
            install_id,
            &target_digest,
            &target_manifest.version,
            reason.unwrap_or("user-rollback"),
        )?;
    }

    let existing_grants = reg.list_grants(install_id)?;
    let grant_entries = compute_grant_entries_for_rollback(
        &existing_grants,
        &install.publisher_key_id,
        &current_digest,
        &target_digest,
        &target_manifest.capabilities,
    );

    let target_spec = fs::read_to_string(
        data_root
            .app_version_dir(install_id, &target_digest)?
            .join("app")
            .join("spec.json"),
    )
    .ok();

    let grant_epoch = reg.update_install_digest_and_grants(
        install_id,
        &target_digest,
        Some(&current_digest),
        &target_manifest.version,
        &target_manifest.capabilities,
        target_spec.as_deref(),
        &grant_entries,
    )?;

    let summary = format!(
        "Rolled back code to v{}; keep all {} records intact.",
        target_manifest.version, preserved_records_count
    );

    Ok(RollbackReport {
        ok: true,
        install_id: install_id.to_owned(),
        active_version: target_manifest.version,
        active_digest: target_digest,
        previous_digest: Some(current_digest),
        preserved_records_count,
        mutation_watermark,
        summary,
        grant_epoch,
    })
}

pub fn restore_backup(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    backup_path: &Path,
    simulate_disk_full: bool,
) -> Result<RestoreReport, InstallerError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if simulate_disk_full {
        return Err(InstallerError::InvalidInput(
            "simulate_disk_full is disabled in release builds".to_owned(),
        ));
    }
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res =
        restore_backup_under_lock(data_root, reg, install_id, backup_path, simulate_disk_full);
    let _ = lock.release();
    res
}

fn restore_backup_under_lock(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    backup_path: &Path,
    simulate_disk_full: bool,
) -> Result<RestoreReport, InstallerError> {
    let _install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

    if !backup_path.is_file() {
        return Err(InstallerError::NotFound(format!(
            "backup file '{}' not found",
            backup_path.display()
        )));
    }

    // Verify space before writing rescue snapshot or temp restore
    let required = compute_restore_space_requirement(data_root, install_id);
    let _ = check_free_space(
        data_root,
        Some(install_id),
        0,
        required,
        if simulate_disk_full { Some(1) } else { None },
        None,
    )?;

    // Verify target backup first
    let target_verify = verify_backup_file(backup_path, None, None)?;

    // Rescue-first: capture verified snapshot of current live DB (or copy raw damaged files)
    let live_db_path = data_root.app_db_path(install_id)?;
    let rescue_id = format!("rescue-{}", Uuid::new_v4());
    let rescue_path = data_root.app_backup_path(install_id, &rescue_id)?;

    if live_db_path.exists() {
        if let Ok(app_db) = AppDatabase::open(data_root, install_id)
            && verify_backup_file(&live_db_path, None, None).is_ok()
        {
            let rescue_receipt = create_verified_backup(&app_db, &rescue_path, &rescue_id, true)?;
            reg.registry()
                .record_backup_receipt(install_id, &rescue_receipt)?;
        } else {
            let damaged_dir = data_root
                .app_backups_dir(install_id)?
                .join(format!("damaged-{}", Uuid::new_v4()));
            fs::create_dir_all(&damaged_dir)?;
            for suffix in ["app.sqlite", "app.sqlite-wal", "app.sqlite-shm"] {
                let src = live_db_path.with_file_name(suffix);
                if src.exists() {
                    let _ = fs::copy(&src, damaged_dir.join(suffix));
                }
            }
            if live_db_path.exists() {
                fs::copy(&live_db_path, &rescue_path)?;
            }
        }
    }

    // Atomically swap verified backup onto live app.sqlite (removing stale -wal/-shm)
    let tmp_restore = live_db_path.with_extension(format!("sqlite.restore.{}", process::id()));
    fs::copy(backup_path, &tmp_restore)?;
    {
        let f = File::open(&tmp_restore)?;
        f.sync_all()?;
    }
    let _ = fs::remove_file(live_db_path.with_file_name("app.sqlite-wal"));
    let _ = fs::remove_file(live_db_path.with_file_name("app.sqlite-shm"));
    fs::rename(&tmp_restore, &live_db_path)?;
    if let Some(parent) = live_db_path.parent()
        && let Ok(df) = File::open(parent)
    {
        let _ = df.sync_all();
    }

    // Reopen restored DB under WAL/FULL/FK and verify integrity
    let reopened = AppDatabase::open(data_root, install_id)?;
    let post_snap = reopened.compute_totals_snapshot()?;
    let post_totals = totals_to_strings(&post_snap.totals_by_currency);
    if post_snap.row_count != target_verify.row_count
        || post_snap.mutation_watermark != target_verify.mutation_watermark
        || post_totals != target_verify.totals_by_currency
    {
        return Err(InstallerError::Storage(
            antropic_storage::StorageError::Corruption(
                "restored DB row_count, watermark, or totals_by_currency mismatch after swap"
                    .to_owned(),
            ),
        ));
    }

    Ok(RestoreReport {
        ok: true,
        install_id: install_id.to_owned(),
        rescue_checkpoint_id: rescue_id,
        rescue_backup_path: rescue_path,
        restored_from: backup_path.to_path_buf(),
        row_count: post_snap.row_count,
        watermark_seq: post_snap.mutation_watermark,
        totals_by_currency: post_totals,
    })
}

pub fn restore_external_backup(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    pkg_path: &Path,
    backup_path: &Path,
    approve: bool,
    requested_install_id: Option<&str>,
    applications_dir: Option<&Path>,
) -> Result<InstallOutcome, InstallerError> {
    if !backup_path.is_file() {
        return Err(InstallerError::NotFound(format!(
            "external backup '{}' not found",
            backup_path.display()
        )));
    }
    let _ = verify_backup_file(backup_path, None, None)?;
    let _ = read_and_verify_deskpkg_file(pkg_path)?;

    let install_outcome = install_package(
        data_root,
        reg,
        &InstallRequest {
            package_path: pkg_path.to_path_buf(),
            install_id: requested_install_id.map(str::to_owned),
            display_name: None,
            applications_dir: applications_dir.map(Path::to_path_buf),
            verdict_path: None,
            expected_base_digest: None,
            capabilities_csv: None,
            approve,
            reject: false,
            non_interactive: false,
            fork: false,
            rotation_proof_path: None,
            confirm_rotation: false,
            rebind_retained_data: false,
            offline: true,
            host_version: None,
            host_bin: None,
            launcher_bin: None,
            simulate_free_bytes: None,
            pause_at_state: None,
        },
    )?;

    let _ = restore_backup(
        data_root,
        reg,
        &install_outcome.install_id,
        backup_path,
        false,
    )?;
    Ok(install_outcome)
}

pub fn uninstall_app(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    delete_data: bool,
    applications_dir: Option<&Path>,
) -> Result<UninstallReport, InstallerError> {
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = (|| -> Result<UninstallReport, InstallerError> {
        let install = reg
            .get_install(install_id)?
            .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

        reg.registry().mark_uninstalled(install_id)?;

        let apps_dir = match applications_dir {
            Some(p) => p.to_path_buf(),
            None => default_applications_dir()?,
        };
        let candidate_bundle = install
            .launcher_path
            .as_deref()
            .map(PathBuf::from)
            .filter(|p| bundle_belongs_to_install(p, install_id))
            .or_else(|| find_existing_bundle_for_install(&apps_dir, install_id));
        let launcher_removed = if let Some(bundle_path) = candidate_bundle
            && bundle_belongs_to_install(&bundle_path, install_id)
        {
            fs::remove_dir_all(&bundle_path)?;
            true
        } else {
            false
        };
        let _ = reg.registry().set_launcher_path(install_id, None);

        let mut data_deleted = false;
        if delete_data {
            let app_root = data_root.app_root_dir(install_id)?;
            if app_root.exists() {
                fs::remove_dir_all(&app_root)?;
                data_deleted = true;
            }
            reg.delete_install_records(install_id)?;
        }

        Ok(UninstallReport {
            ok: true,
            install_id: install_id.to_owned(),
            data_retained: !data_deleted,
            data_deleted,
            launcher_removed,
        })
    })();
    let _ = lock.release();
    res
}

pub fn delete_app_data(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    confirm_delete_data: bool,
    applications_dir: Option<&Path>,
) -> Result<UninstallReport, InstallerError> {
    if !confirm_delete_data {
        return Err(InstallerError::ApprovalRequired(
            "APPROVAL_REQUIRED: delete-app-data requires --confirm-delete-data".to_owned(),
        ));
    }
    uninstall_app(data_root, reg, install_id, true, applications_dir)
}

pub fn reindex_runtime(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
) -> Result<Vec<String>, InstallerError> {
    let installs = reg.list_all_installs()?;
    let mut indexed = Vec::new();
    for inst in installs {
        if inst.install_state == "UNINSTALLED" {
            continue;
        }
        let app_root = data_root.app_root_dir(&inst.install_id)?;
        if app_root.is_dir() {
            indexed.push(inst.install_id);
        }
    }
    Ok(indexed)
}

pub fn selective_repair_inspect(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    from_seq: i64,
    to_seq: i64,
) -> Result<SelectiveRepairReport, InstallerError> {
    if from_seq < 0 || to_seq < from_seq {
        return Err(InstallerError::InvalidInput(format!(
            "invalid mutation sequence range {from_seq}..={to_seq}"
        )));
    }
    let _install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;

    let app_db = AppDatabase::open(data_root, install_id)?;
    let all_muts = app_db.mutations_since(0)?;

    let mut affected_record_ids = Vec::new();
    let mut affected_count = 0usize;
    let mut preserved_valid_later_count = 0usize;

    for m in all_muts {
        if m.seq >= from_seq && m.seq <= to_seq {
            affected_count += 1;
            if !affected_record_ids.contains(&m.record_id) {
                affected_record_ids.push(m.record_id);
            }
        } else if m.seq > to_seq {
            preserved_valid_later_count += 1;
        }
    }

    Ok(SelectiveRepairReport {
        ok: true,
        install_id: install_id.to_owned(),
        affected_range: AffectedRange { from_seq, to_seq },
        affected_count,
        preserved_valid_later_count,
        affected_record_ids,
    })
}

pub fn create_checkpoint_for_install(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
) -> Result<antropic_storage::BackupReceipt, InstallerError> {
    let lock = try_acquire_lock(data_root, install_id, LockMode::ExclusiveMaintenance)?;
    let res = (|| -> Result<antropic_storage::BackupReceipt, InstallerError> {
        let _install = reg
            .get_install(install_id)?
            .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;
        let app_db = AppDatabase::open(data_root, install_id)?;
        let ckpt_id = format!("ckpt-{}", Uuid::new_v4());
        let out_path = data_root.app_backup_path(install_id, &ckpt_id)?;
        let receipt = create_verified_backup(&app_db, &out_path, &ckpt_id, true)?;
        reg.registry().record_backup_receipt(install_id, &receipt)?;
        Ok(receipt)
    })();
    let _ = lock.release();
    res
}

pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), InstallerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
