use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

use antropic_contract::DesktopHostErrorReason;
use serde::{Deserialize, Serialize};

use crate::error::BrokerError;

pub const DEFAULT_ACCOUNT: &str = "default";

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_keychain_status {
    use std::ffi::{CString, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use antropic_contract::DesktopHostErrorReason;

    use crate::error::BrokerError;

    const K_SEC_UNLOCK_STATE_STATUS: u32 = 1;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
        fn SecKeychainOpen(path_name: *const c_char, keychain: *mut *mut c_void) -> i32;
        fn SecKeychainCopyDefault(keychain: *mut *mut c_void) -> i32;
        fn SecKeychainGetStatus(keychain: *mut c_void, status: *mut u32) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    pub(super) fn check_unlocked(keychain_path: Option<&Path>) -> Result<(), BrokerError> {
        let mut kc_ref: *mut c_void = std::ptr::null_mut();
        let mut status: u32 = 0;

        // Keep OS Keychain checks non-interactive so headless/GUI sessions fail closed without prompts.
        let (open_rc, status_rc) = unsafe {
            let _ = SecKeychainSetUserInteractionAllowed(0);
            let open_rc = if let Some(path) = keychain_path {
                let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
                    return Err(BrokerError::invalid_data(
                        "keychain path contains interior NUL byte",
                    ));
                };
                SecKeychainOpen(c_path.as_ptr(), &mut kc_ref)
            } else {
                SecKeychainCopyDefault(&mut kc_ref)
            };

            let status_rc = if open_rc == 0 && !kc_ref.is_null() {
                let rc = SecKeychainGetStatus(kc_ref, &mut status);
                CFRelease(kc_ref.cast_const());
                rc
            } else {
                open_rc
            };
            (open_rc, status_rc)
        };

        let is_locked = (status_rc == 0 && (status & K_SEC_UNLOCK_STATE_STATUS) == 0)
            || matches!(
                open_rc,
                ERR_SEC_INTERACTION_NOT_ALLOWED | ERR_SEC_AUTH_FAILED
            )
            || matches!(
                status_rc,
                ERR_SEC_INTERACTION_NOT_ALLOWED | ERR_SEC_AUTH_FAILED
            );

        if is_locked {
            return Err(BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                "OS Keychain is locked (User interaction is not allowed)",
            ));
        }

        Ok(())
    }
}

pub trait KeychainVault: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), BrokerError>;
    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, BrokerError>;
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), BrokerError>;
    fn list_active_secrets_for_redaction(&self) -> Vec<String>;
}

pub fn resolve_default_vault() -> Box<dyn KeychainVault> {
    #[cfg(all(
        not(debug_assertions),
        not(feature = "e2e"),
        not(test),
        target_os = "macos"
    ))]
    {
        return Box::new(MacOsSecurityVault::from_env());
    }

    #[cfg(not(all(
        not(debug_assertions),
        not(feature = "e2e"),
        not(test),
        target_os = "macos"
    )))]
    {
        let mode = env::var("ANTROPIC_KEYCHAIN_MODE").unwrap_or_default();
        if env::var_os("ANTROPIC_VAULT_FILE").is_some_and(|v| !v.is_empty())
            || mode.eq_ignore_ascii_case("file")
        {
            return Box::new(IsolatedFileVault::from_env());
        }

        if cfg!(target_os = "macos") {
            if env::var("ANTROPIC_KEYCHAIN_LOCKED").as_deref() == Ok("1") {
                return Box::new(MacOsSecurityVault::from_env());
            }
            let has_explicit_kc = env::var_os("ANTROPIC_KEYCHAIN_PATH")
                .is_some_and(|v| !v.is_empty())
                || env::var("E2E_KEYCHAIN_ACTIVE").as_deref() == Ok("1")
                || env::var_os("E2E_KEYCHAIN_PATH")
                    .filter(|v| !v.is_empty())
                    .is_some_and(|p| Path::new(&p).exists())
                || mode.eq_ignore_ascii_case("macos");
            if has_explicit_kc || macos_user_keychain_available() {
                return Box::new(MacOsSecurityVault::from_env());
            }
        } else if env::var_os("ANTROPIC_KEYCHAIN_PATH").is_some_and(|v| !v.is_empty())
            || mode.eq_ignore_ascii_case("macos")
        {
            return Box::new(MacOsSecurityVault::from_env());
        }

        Box::new(IsolatedFileVault::from_env())
    }
}

#[cfg(not(all(
    not(debug_assertions),
    not(feature = "e2e"),
    not(test),
    target_os = "macos"
)))]
fn macos_user_keychain_available() -> bool {
    if let Some(home) = env::var_os("HOME") {
        let login_kc = PathBuf::from(home)
            .join("Library")
            .join("Keychains")
            .join("login.keychain-db");
        if login_kc.exists() {
            return true;
        }
    }
    Command::new("/usr/bin/security")
        .args(["default-keychain", "-d", "user"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false)
}

fn check_keychain_unlocked() -> Result<(), BrokerError> {
    #[cfg(not(all(
        not(debug_assertions),
        not(feature = "e2e"),
        not(test),
        target_os = "macos"
    )))]
    if env::var("ANTROPIC_KEYCHAIN_LOCKED").as_deref() == Ok("1") {
        return Err(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message: "OS Keychain is locked".to_owned(),
        });
    }
    Ok(())
}

fn validate_vault_label(val: &str, label: &str) -> Result<(), BrokerError> {
    if val.is_empty() || val.len() > 256 || val.chars().any(char::is_control) || val.contains('\0')
    {
        return Err(BrokerError::invalid_data(format!(
            "{label} must be 1..=256 non-control characters"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct IsolatedFileVault {
    vault_path: PathBuf,
}

impl IsolatedFileVault {
    pub fn new(vault_path: PathBuf) -> Self {
        Self { vault_path }
    }

    pub fn from_env() -> Self {
        if let Some(p) = env::var_os("ANTROPIC_VAULT_FILE")
            && !p.is_empty()
        {
            return Self {
                vault_path: PathBuf::from(p),
            };
        }
        let home = env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            vault_path: home.join(".antropic").join("keychain_vault.json"),
        }
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, BrokerError> {
        if !self.vault_path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&self.vault_path)?;
        if raw.trim().is_empty() {
            return Ok(BTreeMap::new());
        }
        serde_json::from_str::<BTreeMap<String, String>>(&raw).map_err(|e| BrokerError::Storage {
            reason: Some(DesktopHostErrorReason::InvalidData),
            retryable: false,
            message: format!("corrupt isolated vault file: {e}"),
        })
    }

    fn save_map(&self, map: &BTreeMap<String, String>) -> Result<(), BrokerError> {
        if let Some(parent) = self.vault_path.parent() {
            fs::create_dir_all(parent)?;
            let perms = fs::Permissions::from_mode(0o700);
            fs::set_permissions(parent, perms)?;
        }
        let tmp = self
            .vault_path
            .with_extension(format!("json.tmp.{}", process::id()));
        let bytes = serde_json::to_vec_pretty(map)
            .map_err(|e| BrokerError::invalid_data(format!("vault serialize error: {e}")))?;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &self.vault_path)?;
        Ok(())
    }
}

impl KeychainVault for IsolatedFileVault {
    fn backend_name(&self) -> &'static str {
        "isolated-file-vault"
    }

    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), BrokerError> {
        check_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;
        if secret.is_empty() {
            return Err(BrokerError::invalid_data("secret cannot be empty"));
        }
        let mut map = self.load_map()?;
        map.insert(format!("{service}\0{account}"), secret.to_owned());
        self.save_map(&map)
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, BrokerError> {
        check_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;
        let map = self.load_map()?;
        Ok(map.get(&format!("{service}\0{account}")).cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), BrokerError> {
        check_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;
        let mut map = self.load_map()?;
        map.remove(&format!("{service}\0{account}"));
        self.save_map(&map)
    }

    fn list_active_secrets_for_redaction(&self) -> Vec<String> {
        self.load_map()
            .map(|m| m.into_values().filter(|v| !v.is_empty()).collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeychainIndexEntry {
    keychain_scope: String,
    service: String,
    account: String,
}

#[derive(Debug, Clone)]
pub struct MacOsSecurityVault {
    keychain_path: Option<PathBuf>,
    index_path: PathBuf,
}

impl MacOsSecurityVault {
    pub fn with_keychain_path(keychain_path: Option<PathBuf>) -> Self {
        Self {
            keychain_path,
            index_path: Self::default_index_path(),
        }
    }

    pub fn with_keychain_and_index_path(
        keychain_path: Option<PathBuf>,
        index_path: PathBuf,
    ) -> Self {
        Self {
            keychain_path,
            index_path,
        }
    }

    pub fn from_env() -> Self {
        let keychain_path = env::var_os("ANTROPIC_KEYCHAIN_PATH")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let e2e_path = env::var_os("E2E_KEYCHAIN_PATH")
                    .filter(|p| !p.is_empty())
                    .map(PathBuf::from)?;
                if env::var("E2E_KEYCHAIN_ACTIVE").as_deref() == Ok("1") || e2e_path.exists() {
                    Some(e2e_path)
                } else {
                    None
                }
            });
        Self {
            keychain_path,
            index_path: Self::default_index_path(),
        }
    }

    pub fn index_path(&self) -> &Path {
        &self.index_path
    }

    fn default_index_path() -> PathBuf {
        let home = env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".antropic").join("keychain_index.json")
    }

    fn keychain_scope(&self) -> String {
        match &self.keychain_path {
            Some(p) => {
                let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                format!("path:{}", resolved.to_string_lossy())
            }
            None => "default".to_owned(),
        }
    }

    fn load_index(&self) -> Result<BTreeSet<KeychainIndexEntry>, BrokerError> {
        if !self.index_path.exists() {
            return Ok(BTreeSet::new());
        }
        let raw = fs::read_to_string(&self.index_path)?;
        if raw.trim().is_empty() {
            return Ok(BTreeSet::new());
        }
        serde_json::from_str::<BTreeSet<KeychainIndexEntry>>(&raw).map_err(|e| {
            BrokerError::Storage {
                reason: Some(DesktopHostErrorReason::InvalidData),
                retryable: false,
                message: format!("corrupt keychain index file: {e}"),
            }
        })
    }

    fn save_index(&self, entries: &BTreeSet<KeychainIndexEntry>) -> Result<(), BrokerError> {
        if let Some(parent) = self.index_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let tmp = self
            .index_path
            .with_extension(format!("json.tmp.{}", process::id()));
        let bytes = serde_json::to_vec_pretty(entries).map_err(|e| {
            BrokerError::invalid_data(format!("keychain index serialize error: {e}"))
        })?;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &self.index_path)?;
        Ok(())
    }

    fn record_index_entry(&self, service: &str, account: &str) -> Result<(), BrokerError> {
        let mut entries = self.load_index()?;
        let inserted = entries.insert(KeychainIndexEntry {
            keychain_scope: self.keychain_scope(),
            service: service.to_owned(),
            account: account.to_owned(),
        });
        if inserted || !self.index_path.exists() {
            self.save_index(&entries)?;
        }
        Ok(())
    }

    fn remove_index_entry(&self, service: &str, account: &str) -> Result<(), BrokerError> {
        if !self.index_path.exists() {
            return Ok(());
        }
        let mut entries = self.load_index()?;
        let removed = entries.remove(&KeychainIndexEntry {
            keychain_scope: self.keychain_scope(),
            service: service.to_owned(),
            account: account.to_owned(),
        });
        if removed {
            self.save_index(&entries)?;
        }
        Ok(())
    }

    fn is_security_error(err: &str) -> bool {
        !err.trim().is_empty() && (err.contains("security:") || err.contains(": returned "))
    }

    fn is_locked_keychain_error(err: &str) -> bool {
        let lower = err.to_ascii_lowercase();
        err.contains("User interaction is not allowed")
            || err.contains("Unable to obtain authorization")
            || err.contains("returned -60008")
            || (lower.contains("keychain") && lower.contains("locked"))
    }

    pub fn classify_security_error(err: &str) -> BrokerError {
        if Self::is_locked_keychain_error(err) {
            BrokerError::capability_unavailable(
                DesktopHostErrorReason::UserDenied,
                format!("OS Keychain denied or locked: {}", err.trim()),
            )
        } else {
            BrokerError::Storage {
                reason: None,
                retryable: false,
                message: format!("Keychain operation failed: {}", err.trim()),
            }
        }
    }

    fn ensure_explicit_keychain_exists(&self) -> Result<(), BrokerError> {
        if let Some(ref p) = self.keychain_path
            && !p.exists()
        {
            return Err(BrokerError::Storage {
                reason: None,
                retryable: false,
                message: format!("Keychain file '{}' does not exist", p.display()),
            });
        }
        Ok(())
    }

    fn ensure_macos_keychain_unlocked(&self) -> Result<(), BrokerError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain_status::check_unlocked(self.keychain_path.as_deref())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    }

    fn run_security_interactive(&self, script: &str) -> Result<(String, String, i32), BrokerError> {
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BrokerError::Storage {
                reason: None,
                retryable: false,
                message: format!("failed to spawn /usr/bin/security: {e}"),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())?;
            stdin.write_all(b"\n")?;
        }
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let code = output.status.code().unwrap_or(1);
        Ok((stdout, stderr, code))
    }

    fn quote_arg(val: &str) -> String {
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

impl KeychainVault for MacOsSecurityVault {
    fn backend_name(&self) -> &'static str {
        "macos-keychain"
    }

    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), BrokerError> {
        check_keychain_unlocked()?;
        self.ensure_explicit_keychain_exists()?;
        self.ensure_macos_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;
        if secret.is_empty() {
            return Err(BrokerError::invalid_data("secret cannot be empty"));
        }

        let kc_arg = self
            .keychain_path
            .as_ref()
            .map(|p| format!(" {}", Self::quote_arg(&p.to_string_lossy())))
            .unwrap_or_default();
        let script = format!(
            "add-generic-password -U -s {} -a {} -w {}{kc_arg}",
            Self::quote_arg(service),
            Self::quote_arg(account),
            Self::quote_arg(secret)
        );
        let (_out, err, _code) = self.run_security_interactive(&script)?;
        if Self::is_locked_keychain_error(&err) || Self::is_security_error(&err) {
            return Err(Self::classify_security_error(&err));
        }
        self.record_index_entry(service, account)?;
        Ok(())
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, BrokerError> {
        check_keychain_unlocked()?;
        self.ensure_explicit_keychain_exists()?;
        self.ensure_macos_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;

        let kc_arg = self
            .keychain_path
            .as_ref()
            .map(|p| format!(" {}", Self::quote_arg(&p.to_string_lossy())))
            .unwrap_or_default();
        let script = format!(
            "find-generic-password -s {} -a {} -w{kc_arg}",
            Self::quote_arg(service),
            Self::quote_arg(account)
        );
        let (out, err, _code) = self.run_security_interactive(&script)?;
        if err.contains("could not be found") {
            return Ok(None);
        }
        if Self::is_locked_keychain_error(&err) || Self::is_security_error(&err) {
            return Err(Self::classify_security_error(&err));
        }
        let val = out.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if val.is_empty() {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), BrokerError> {
        check_keychain_unlocked()?;
        self.ensure_explicit_keychain_exists()?;
        self.ensure_macos_keychain_unlocked()?;
        validate_vault_label(service, "service")?;
        validate_vault_label(account, "account")?;

        let kc_arg = self
            .keychain_path
            .as_ref()
            .map(|p| format!(" {}", Self::quote_arg(&p.to_string_lossy())))
            .unwrap_or_default();
        let script = format!(
            "delete-generic-password -s {} -a {}{kc_arg}",
            Self::quote_arg(service),
            Self::quote_arg(account)
        );
        let (_out, err, _code) = self.run_security_interactive(&script)?;
        if err.contains("could not be found") {
            self.remove_index_entry(service, account)?;
            return Ok(());
        }
        if Self::is_locked_keychain_error(&err) || Self::is_security_error(&err) {
            return Err(Self::classify_security_error(&err));
        }
        self.remove_index_entry(service, account)?;
        Ok(())
    }

    fn list_active_secrets_for_redaction(&self) -> Vec<String> {
        let Ok(entries) = self.load_index() else {
            return Vec::new();
        };
        let scope = self.keychain_scope();
        let mut secrets = Vec::new();
        for entry in entries {
            if entry.keychain_scope != scope {
                continue;
            }
            if let Ok(Some(secret)) = self.get_secret(&entry.service, &entry.account)
                && !secret.is_empty()
            {
                secrets.push(secret);
            }
        }
        secrets
    }
}

#[cfg(test)]
mod tests {
    use antropic_contract::DesktopHostErrorReason;

    use super::MacOsSecurityVault;
    use crate::error::BrokerError;

    #[test]
    fn macos_security_error_detection_catches_returned_and_security_prefix() {
        assert!(MacOsSecurityVault::is_security_error(
            "add-generic-password: returned 50"
        ));
        assert!(MacOsSecurityVault::is_security_error(
            "security: SecKeychainSearchCopyNext: error"
        ));
        assert!(!MacOsSecurityVault::is_security_error("   \n "));
    }

    #[test]
    fn macos_classify_security_error_maps_locked_variants_to_user_denied() {
        for sample in [
            "security: SecKeychainSearchCopyNext: User interaction is not allowed.",
            "Unable to obtain authorization for this operation.\nadd-generic-password: returned -60008",
            "find-generic-password: returned -60008",
            "The keychain is currently locked",
        ] {
            let err = MacOsSecurityVault::classify_security_error(sample);
            assert!(
                matches!(
                    err,
                    BrokerError::CapabilityUnavailable {
                        reason: DesktopHostErrorReason::UserDenied,
                        ..
                    }
                ),
                "expected UserDenied for `{sample}`, got {err:?}"
            );
        }

        let other =
            MacOsSecurityVault::classify_security_error("add-generic-password: returned 50");
        assert!(matches!(other, BrokerError::Storage { .. }));
    }
}
