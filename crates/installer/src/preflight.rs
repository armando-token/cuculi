use std::fs;
use std::path::Path;

use antropic_contract::{PACKAGE_FORMAT_VERSION, PackageManifest, parse_host_range};
use antropic_storage::DataRoot;
use nix::sys::statvfs::statvfs;
use serde::{Deserialize, Serialize};

use crate::error::InstallerError;

pub const DEFAULT_HOST_VERSION: &str = "0.1.0";
pub const REQUIRED_SDK_MAJOR: u32 = 1;
pub const SAFETY_BUFFER_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_WORKSPACE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceRequirement {
    pub db_and_wal_bytes: u64,
    pub expanded_pkg_bytes: u64,
    pub workspace_bytes: u64,
    pub buffer_bytes: u64,
    pub required_bytes: u64,
    pub available_bytes: u64,
}

pub fn check_host_compatibility(
    manifest: &PackageManifest,
    host_version: &str,
) -> Result<(), InstallerError> {
    if manifest.format != PACKAGE_FORMAT_VERSION {
        return Err(InstallerError::HostCompatibility(format!(
            "incompatible package format version {} (expected {})",
            manifest.format, PACKAGE_FORMAT_VERSION
        )));
    }
    if manifest.sdk_major != REQUIRED_SDK_MAJOR {
        return Err(InstallerError::HostCompatibility(format!(
            "incompatible sdkMajor version {} (expected {})",
            manifest.sdk_major, REQUIRED_SDK_MAJOR
        )));
    }

    let parsed_host = semver::Version::parse(host_version).map_err(|e| {
        InstallerError::HostCompatibility(format!("invalid host version '{host_version}': {e}"))
    })?;
    let range = parse_host_range(&manifest.host_range).map_err(|e| {
        InstallerError::HostCompatibility(format!(
            "invalid hostRange '{}': {e}",
            manifest.host_range
        ))
    })?;
    if !range.matches(&parsed_host) {
        return Err(InstallerError::HostCompatibility(format!(
            "incompatible hostRange '{}': running host version {} does not match",
            manifest.host_range, parsed_host
        )));
    }
    Ok(())
}

pub fn measure_db_and_wal_bytes(data_root: &DataRoot, install_id: Option<&str>) -> u64 {
    let Some(iid) = install_id else {
        return 0;
    };
    let Ok(db_path) = data_root.app_db_path(iid) else {
        return 0;
    };
    let wal_path = db_path.with_file_name("app.sqlite-wal");
    let shm_path = db_path.with_file_name("app.sqlite-shm");

    let mut total = 0u64;
    for p in [&db_path, &wal_path, &shm_path] {
        if let Ok(meta) = fs::metadata(p) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

pub fn compute_install_space_requirement(
    data_root: &DataRoot,
    install_id: Option<&str>,
    expanded_pkg_bytes: u64,
    workspace_bytes: u64,
) -> u64 {
    let db_bytes = measure_db_and_wal_bytes(data_root, install_id);
    db_bytes
        .saturating_mul(2)
        .saturating_add(expanded_pkg_bytes)
        .saturating_add(workspace_bytes)
        .saturating_add(SAFETY_BUFFER_BYTES)
}

pub fn compute_restore_space_requirement(data_root: &DataRoot, install_id: &str) -> u64 {
    let db_bytes = measure_db_and_wal_bytes(data_root, Some(install_id));
    db_bytes
        .saturating_mul(2)
        .saturating_add(SAFETY_BUFFER_BYTES)
}

pub fn query_available_space_bytes(path: &Path) -> Result<u64, InstallerError> {
    let probe_path = if path.exists() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    let stat = statvfs(probe_path).map_err(|e| {
        InstallerError::Io(std::io::Error::other(format!(
            "statvfs failed on '{}': {e}",
            probe_path.display()
        )))
    })?;
    let avail_blocks = u64::from(stat.blocks_available());
    let frag_size = stat.fragment_size();
    Ok(avail_blocks.saturating_mul(frag_size))
}

pub fn check_free_space(
    data_root: &DataRoot,
    install_id: Option<&str>,
    expanded_pkg_bytes: u64,
    workspace_bytes: u64,
    simulate_free_bytes: Option<u64>,
    simulate_shortfall_bytes: Option<u64>,
) -> Result<SpaceRequirement, InstallerError> {
    let db_and_wal_bytes = measure_db_and_wal_bytes(data_root, install_id);
    let required_bytes = compute_install_space_requirement(
        data_root,
        install_id,
        expanded_pkg_bytes,
        workspace_bytes,
    );
    let real_avail = query_available_space_bytes(data_root.root())?;

    let effective_avail = if let Some(sim_free) = simulate_free_bytes {
        sim_free
    } else if let Some(shortfall) = simulate_shortfall_bytes {
        required_bytes.saturating_sub(shortfall.max(1))
    } else {
        real_avail
    };

    if effective_avail < required_bytes {
        return Err(InstallerError::DiskSpaceInsufficient(format!(
            "DISK_SPACE_INSUFFICIENT: insufficient disk space capacity (required {required_bytes} bytes [2*(DB+WAL)+pkg+workspace+64MiB], available {effective_avail} bytes)"
        )));
    }

    Ok(SpaceRequirement {
        db_and_wal_bytes,
        expanded_pkg_bytes,
        workspace_bytes,
        buffer_bytes: SAFETY_BUFFER_BYTES,
        required_bytes,
        available_bytes: effective_avail,
    })
}

pub fn check_same_volume(path_a: &Path, path_b: &Path) -> Result<(), InstallerError> {
    let stat_a = statvfs(path_a).map_err(|e| {
        InstallerError::Io(std::io::Error::other(format!(
            "statvfs failed on '{}': {e}",
            path_a.display()
        )))
    })?;
    let stat_b = statvfs(path_b).map_err(|e| {
        InstallerError::Io(std::io::Error::other(format!(
            "statvfs failed on '{}': {e}",
            path_b.display()
        )))
    })?;
    if stat_a.filesystem_id() != stat_b.filesystem_id() {
        return Err(InstallerError::InvalidInput(format!(
            "staging '{}' and apps '{}' must reside on the same filesystem for atomic commit",
            path_a.display(),
            path_b.display()
        )));
    }
    Ok(())
}
