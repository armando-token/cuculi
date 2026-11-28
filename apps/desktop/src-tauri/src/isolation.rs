use std::path::PathBuf;

use antropic_broker::WindowRole;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMode {
    Studio,
    Guest { install_id: String },
    Preview { candidate: PathBuf },
}

pub fn derive_webkit_store_id(install_id: &str, numeric_store_id: i64) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"AntropicApps.WKWebsiteDataStore.v1\0");
    hasher.update(install_id.as_bytes());
    hasher.update(numeric_store_id.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    // Guarantee non-zero identifier required by WKWebsiteDataStore.dataStoreForIdentifier:
    out[0] |= 0x01;
    out
}

pub fn random_nonzero_store_id() -> [u8; 16] {
    let mut out = *Uuid::new_v4().as_bytes();
    out[0] |= 0x01;
    out
}

pub fn store_id_to_u64(id: &[u8; 16]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&id[..8]);
    let v = u64::from_be_bytes(bytes);
    if v == 0 { 1 } else { v }
}

pub fn canonical_origin_from_url(url: &tauri::Url) -> Option<String> {
    let scheme = url.scheme();
    let host = url.host_str()?;
    match url.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

pub fn is_allowed_navigation(role: WindowRole, expected_origin: &str, url: &tauri::Url) -> bool {
    let scheme = url.scheme();
    if matches!(
        scheme,
        "http" | "https" | "ws" | "wss" | "file" | "ftp" | "javascript"
    ) {
        // In Studio, allow Tauri's internal localhost bundle origin only.
        if role == WindowRole::Studio {
            let host = url.host_str().unwrap_or("");
            if (scheme == "http" || scheme == "https") && host == "tauri.localhost" {
                return true;
            }
        }
        return false;
    }

    match role {
        WindowRole::Studio => {
            if scheme == "tauri" || scheme == "antropic-studio" {
                return url.host_str() == Some("localhost");
            }
            false
        }
        WindowRole::Guest | WindowRole::Preview => {
            if scheme == "antropic-app" {
                return canonical_origin_from_url(url).as_deref() == Some(expected_origin);
            }
            false
        }
    }
}
