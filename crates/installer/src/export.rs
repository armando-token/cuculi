use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use antropic_broker::{BrokerError, BrokerService, CanaryGuard, resolve_default_vault};
use antropic_contract::{
    DesktopHostErrorReason, PackageManifest, build_deskpkg, canonicalize_jcs_bytes,
    parse_and_validate_manifest, parse_strict_json, read_and_verify_deskpkg_file, sha256_hex,
    validate_package_extension,
};
use antropic_storage::{AppDatabase, DataRoot, export_app_view_csv};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::db::InstallerRegistry;
use crate::error::InstallerError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PkgExportPreview {
    pub ok: bool,
    pub install_id: String,
    pub selected_rows_count: u64,
    pub canary_clean: bool,
    pub files: Vec<String>,
    pub detected_literals: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PkgExportReport {
    pub ok: bool,
    pub install_id: String,
    pub out_path: PathBuf,
    pub selected_rows_count: u64,
    pub canary_clean: bool,
    pub file_count: usize,
    pub release_digest: String,
    pub archive_sha256: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceExportReport {
    pub ok: bool,
    pub install_id: String,
    pub out_dir: PathBuf,
    pub canary_clean: bool,
    pub file_count: usize,
    pub lockfile_sha256: String,
    pub files: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn export_package(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    out_path: &Path,
    preview_json: Option<&Path>,
    extra_source: Option<&Path>,
    extra_canaries: &[String],
    signing_key_arg: Option<&str>,
    include_src: bool,
    preview_only: bool,
) -> Result<PkgExportReport, InstallerError> {
    validate_package_extension(out_path)?;

    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;
    let active_digest = install.active_digest.as_deref().ok_or_else(|| {
        InstallerError::NotFound(format!("install '{install_id}' has no active digest"))
    })?;
    let version_dir = data_root.app_version_dir(install_id, active_digest)?;
    let manifest_raw = fs::read_to_string(version_dir.join("manifest.json")).map_err(|e| {
        InstallerError::NotFound(format!(
            "active version manifest missing at '{}': {e}",
            version_dir.display()
        ))
    })?;
    let (manifest, _): (PackageManifest, _) = parse_and_validate_manifest(&manifest_raw)?;

    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in &manifest.files {
        if !include_src && entry.path.starts_with("src/") && extra_source.is_none() {
            // Keep existing src/ files only when include_src or extra_source requested
            continue;
        }
        let lower = entry.path.to_ascii_lowercase();
        if lower.ends_with(".sqlite")
            || lower.ends_with(".db")
            || lower.ends_with("-wal")
            || lower.ends_with("-shm")
            || lower.contains("privacy_receipt")
            || lower.contains("keychain")
        {
            continue;
        }
        validate_allowed_payload_path(&entry.path)?;
        let src_file = version_dir.join(&entry.path);
        if src_file.is_file() {
            payload_files.insert(entry.path.clone(), fs::read(&src_file)?);
        }
    }

    let mut modified_payload = false;
    if let Some(extra_src_path) = extra_source {
        let fname = extra_src_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                InstallerError::InvalidInput("extra-source path has invalid filename".to_owned())
            })?;
        let target_rel = format!("src/{fname}");
        validate_allowed_payload_path(&target_rel)?;
        let bytes = fs::read(extra_src_path)?;
        payload_files.insert(target_rel, bytes);
        modified_payload = true;
    }

    // Collect canaries (explicit + vault secrets + local paths + DB row notes/ids)
    let (global_canaries, src_canaries) =
        collect_export_canaries(data_root, install_id, extra_canaries)?;

    let mut detected_literals = Vec::new();
    for (rel_path, data) in &payload_files {
        if let Ok(text) = std::str::from_utf8(data) {
            let active_list: Vec<&str> = if rel_path.starts_with("src/") {
                src_canaries.iter().map(String::as_str).collect()
            } else {
                global_canaries.iter().map(String::as_str).collect()
            };
            if let Err(_err) = CanaryGuard::scan_for_leaks(text, &active_list) {
                for c in &active_list {
                    if !c.is_empty() && text.contains(c) {
                        detected_literals.push(format!("{rel_path}: {c}"));
                    }
                }
                if detected_literals.is_empty() {
                    detected_literals.push(format!("{rel_path}: credential/canary pattern"));
                }
            }
        }
    }

    let canary_clean = detected_literals.is_empty();
    let file_list: Vec<String> = payload_files.keys().cloned().collect();
    let preview = PkgExportPreview {
        ok: canary_clean,
        install_id: install_id.to_owned(),
        selected_rows_count: 0,
        canary_clean,
        files: file_list,
        detected_literals: detected_literals.clone(),
    };

    if let Some(prev_path) = preview_json {
        if let Some(parent) = prev_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(&preview)
            .map_err(|e| InstallerError::InvalidInput(format!("preview json serialize: {e}")))?;
        fs::write(prev_path, format!("{body}\n"))?;
    }

    if !canary_clean {
        return Err(InstallerError::CanaryLeakDetected(format!(
            "CANARY_LEAK_DETECTED: sensitive literals or host paths detected in export payload: {}",
            detected_literals.join(", ")
        )));
    }

    if preview_only {
        return Ok(PkgExportReport {
            ok: true,
            install_id: install_id.to_owned(),
            out_path: out_path.to_path_buf(),
            selected_rows_count: 0,
            canary_clean: true,
            file_count: payload_files.len(),
            release_digest: active_digest.to_owned(),
            archive_sha256: String::new(),
            members: preview.files,
        });
    }

    // If unmodified payload & original META-INF envelope exists & no custom --key, preserve exact original signed .deskpkg
    let meta_pub = version_dir.join("META-INF").join("publisher.pub");
    let meta_sig = version_dir.join("META-INF").join("signature.ed25519");
    let (zip_bytes, release_digest, file_count) = if !modified_payload
        && signing_key_arg.is_none()
        && !include_src
        && meta_pub.is_file()
        && meta_sig.is_file()
        && payload_files.len() == manifest.files.len()
    {
        let pub_bytes = fs::read(&meta_pub)?;
        let sig_bytes = fs::read(&meta_sig)?;
        let strict = parse_strict_json(&manifest_raw)?;
        let canon_manifest = canonicalize_jcs_bytes(&strict)?;
        let digest = sha256_hex(&canon_manifest);
        let zip_buf = assemble_preserved_deskpkg_zip(
            &pub_bytes,
            &sig_bytes,
            &canon_manifest,
            &payload_files,
        )?;
        (zip_buf, digest, payload_files.len())
    } else {
        let signing_key = resolve_signing_key(signing_key_arg)?;
        let (zip_buf, verified) = build_deskpkg(&manifest, &signing_key, &payload_files)?;
        (zip_buf, verified.release_digest, verified.files.len())
    };
    let archive_sha256 = sha256_hex(&zip_bytes);
    let mut members = vec![
        "META-INF/publisher.pub".to_owned(),
        "META-INF/signature.ed25519".to_owned(),
        "manifest.json".to_owned(),
    ];
    members.extend(payload_files.keys().cloned());

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".tmp-{}-{}",
        std::process::id(),
        out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export.deskpkg")
    );
    let tmp_out = out_path.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp_out)?;
        f.write_all(&zip_bytes)?;
        f.sync_all()?;
    }
    // Verify written .deskpkg before finalizing
    if let Err(err) = read_and_verify_deskpkg_file(&tmp_out) {
        let _ = fs::remove_file(&tmp_out);
        return Err(err.into());
    }
    fs::rename(&tmp_out, out_path)?;

    Ok(PkgExportReport {
        ok: true,
        install_id: install_id.to_owned(),
        out_path: out_path.to_path_buf(),
        selected_rows_count: 0,
        canary_clean: true,
        file_count,
        release_digest,
        archive_sha256,
        members,
    })
}

pub fn export_csv(
    data_root: &DataRoot,
    install_id: &str,
    out_path: &Path,
    category: Option<&str>,
) -> Result<antropic_contract::FilesExportViewResult, InstallerError> {
    export_csv_filtered(
        data_root,
        install_id,
        out_path,
        category.map(|_| "category"),
        category,
    )
}

pub fn export_csv_filtered(
    data_root: &DataRoot,
    install_id: &str,
    out_path: &Path,
    filter_field: Option<&str>,
    filter_value: Option<&str>,
) -> Result<antropic_contract::FilesExportViewResult, InstallerError> {
    let broker = BrokerService::open(Some(data_root.root()))?;
    broker
        .files_export_filtered(
            install_id,
            out_path,
            filter_field,
            filter_value,
            None,
            None,
            None,
        )
        .map_err(InstallerError::from)
}

pub fn export_csv_direct_for_tests(
    data_root: &DataRoot,
    install_id: &str,
    out_path: &Path,
    category: Option<&str>,
) -> Result<u64, InstallerError> {
    let app_db = AppDatabase::open(data_root, install_id)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let f = File::create(out_path)?;
    let rep = export_app_view_csv(&app_db, f, category)?;
    Ok(rep.written)
}

pub fn export_source(
    data_root: &DataRoot,
    reg: &InstallerRegistry,
    install_id: &str,
    out_dir: &Path,
    extra_canaries: &[String],
) -> Result<SourceExportReport, InstallerError> {
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| InstallerError::NotFound(format!("install '{install_id}' not found")))?;
    let active_digest = install.active_digest.as_deref().ok_or_else(|| {
        InstallerError::NotFound(format!("install '{install_id}' has no active digest"))
    })?;
    let version_dir = data_root.app_version_dir(install_id, active_digest)?;
    let manifest_raw = fs::read_to_string(version_dir.join("manifest.json"))?;
    let (manifest, _): (PackageManifest, _) = parse_and_validate_manifest(&manifest_raw)?;

    let template_dir = resolve_template_source_export_dir()?;

    if out_dir.exists() {
        if !out_dir.is_dir() {
            return Err(InstallerError::InvalidInput(format!(
                "source export target '{}' exists and is not a directory",
                out_dir.display()
            )));
        }
        if fs::read_dir(out_dir)?.next().is_some() {
            return Err(InstallerError::InvalidInput(format!(
                "refusing to overwrite non-empty directory '{}'; choose a new folder name",
                out_dir.display()
            )));
        }
    }

    let parent_dir = out_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)?;
    let stage_dir = parent_dir.join(format!(".source-export-stage-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&stage_dir)?;

    let res = (|| -> Result<SourceExportReport, InstallerError> {
        copy_template_tree(&template_dir, &stage_dir)?;

        // Inject sanitized app/spec.json, schema/records.json, assets/icon.png, notices/, sbom.cdx.json
        for rel in [
            "app/spec.json",
            "schema/records.json",
            "assets/icon.png",
            "notices/THIRD_PARTY.txt",
            "sbom.cdx.json",
        ] {
            let src = version_dir.join(rel);
            if src.is_file() {
                let dst = stage_dir.join(rel);
                if let Some(p) = dst.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::copy(&src, &dst)?;
            }
        }

        // Write sanitized manifest.template.json (no publisherKeyId, no local paths, empty files)
        let mut clean_manifest = manifest.clone();
        clean_manifest.publisher_key_id = String::new();
        clean_manifest.files = Vec::new();
        let clean_manifest_str = serde_json::to_string_pretty(&clean_manifest)
            .map_err(|e| InstallerError::InvalidInput(format!("manifest serialize: {e}")))?;
        fs::write(
            stage_dir.join("manifest.template.json"),
            format!("{clean_manifest_str}\n"),
        )?;

        // Update lockfiles/export-lock.json pins with actual SHA-256 digests
        let lock_dir = stage_dir.join("lockfiles");
        fs::create_dir_all(&lock_dir)?;
        let mut pins = serde_json::Map::new();
        for rel in [
            "sdk/desktop-host.d.ts",
            "sdk/desktop-host.mjs",
            "sdk/app-spec.d.ts",
            "sdk/app-spec.mjs",
            "app/spec.json",
        ] {
            let p = stage_dir.join(rel);
            if p.is_file() {
                let bytes = fs::read(&p)?;
                pins.insert(
                    rel.to_owned(),
                    serde_json::Value::String(sha256_hex(&bytes)),
                );
            }
        }
        let lock_json = serde_json::json!({
            "format": 1,
            "runtimeDeps": {},
            "pins": pins,
        });
        let lockfile_bytes = format!(
            "{}\n",
            serde_json::to_string_pretty(&lock_json)
                .map_err(|e| InstallerError::InvalidInput(e.to_string()))?
        );
        let lockfile_sha256 = sha256_hex(lockfile_bytes.as_bytes());
        fs::write(lock_dir.join("export-lock.json"), lockfile_bytes)?;

        // Canary scan across every text file in staged source export
        let (global_canaries, src_canaries) =
            collect_export_canaries(data_root, install_id, extra_canaries)?;
        let file_count = scan_dir_for_canaries(&stage_dir, &global_canaries, &src_canaries)?;
        let mut files = Vec::new();
        collect_relative_files(&stage_dir, &stage_dir, &mut files)?;

        if out_dir.exists() {
            fs::remove_dir(out_dir)?;
        }
        fs::rename(&stage_dir, out_dir)?;

        Ok(SourceExportReport {
            ok: true,
            install_id: install_id.to_owned(),
            out_dir: out_dir.to_path_buf(),
            canary_clean: true,
            file_count,
            lockfile_sha256,
            files,
        })
    })();

    if res.is_err() && stage_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    res
}

fn collect_export_canaries(
    data_root: &DataRoot,
    install_id: &str,
    extra_canaries: &[String],
) -> Result<(Vec<String>, Vec<String>), InstallerError> {
    let mut global_set: BTreeSet<String> = BTreeSet::new();
    let mut src_set: BTreeSet<String> = BTreeSet::new();

    for c in extra_canaries {
        if !c.is_empty() {
            global_set.insert(c.clone());
            src_set.insert(c.clone());
        }
    }

    let vault = resolve_default_vault();
    for secret in vault.list_active_secrets_for_redaction() {
        if !secret.is_empty() {
            global_set.insert(secret.clone());
            src_set.insert(secret);
        }
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_str = home.to_string_lossy().into_owned();
        if home_str.len() > 2 {
            global_set.insert(home_str.clone());
            src_set.insert(home_str);
        }
    }
    let dr_str = data_root.root().to_string_lossy().into_owned();
    if dr_str.len() > 2 {
        global_set.insert(dr_str.clone());
        src_set.insert(dr_str);
    }
    global_set.insert("/Users/".to_owned());
    src_set.insert("/Users/".to_owned());

    // Add live DB record notes/ids as row canaries
    let db_path = data_root.app_db_path(install_id)?;
    if db_path.is_file() {
        let app_db = AppDatabase::open(data_root, install_id)?;
        let mut cursor = None;
        loop {
            let page = app_db.records_list(&antropic_contract::RecordsListRequest {
                category: None,
                filter_field: None,
                filter_value: None,
                cursor,
                limit: 500,
            })?;
            for row in &page.rows {
                let note_trimmed = row.note.trim();
                if !note_trimmed.is_empty() {
                    if note_trimmed.contains("CANARY") {
                        global_set.insert(note_trimmed.to_owned());
                        src_set.insert(note_trimmed.to_owned());
                    } else if !is_boilerplate_token(note_trimmed) {
                        if note_trimmed.len() >= 10 {
                            global_set.insert(note_trimmed.to_owned());
                        }
                        if note_trimmed.len() >= 6 {
                            src_set.insert(note_trimmed.to_owned());
                        }
                    }
                    collect_partial_tokens(note_trimmed, &mut global_set, &mut src_set);
                }
                let id_trimmed = row.id.trim();
                if !id_trimmed.is_empty() {
                    if id_trimmed.contains("CANARY") {
                        global_set.insert(id_trimmed.to_owned());
                        src_set.insert(id_trimmed.to_owned());
                    } else if id_trimmed.len() >= 6 && !is_boilerplate_token(id_trimmed) {
                        src_set.insert(id_trimmed.to_owned());
                    }
                }
                let cat_trimmed = row.category.trim();
                if !cat_trimmed.is_empty() {
                    if cat_trimmed.contains("CANARY")
                        || (cat_trimmed.len() >= 10 && !is_boilerplate_token(cat_trimmed))
                    {
                        global_set.insert(cat_trimmed.to_owned());
                        src_set.insert(cat_trimmed.to_owned());
                    }
                    collect_partial_tokens(cat_trimmed, &mut global_set, &mut src_set);
                }
            }
            if page.next.is_none() {
                break;
            }
            cursor = page.next;
        }
    }

    Ok((
        global_set.into_iter().collect(),
        src_set.into_iter().collect(),
    ))
}

fn scan_dir_for_canaries(
    dir: &Path,
    global_canaries: &[String],
    src_canaries: &[String],
) -> Result<usize, InstallerError> {
    let mut count = 0usize;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let p = entry.path();
        if p.is_dir() {
            count += scan_dir_for_canaries(&p, global_canaries, src_canaries)?;
        } else if p.is_file() {
            count += 1;
            let raw = fs::read(&p)?;
            if let Ok(text) = std::str::from_utf8(&raw) {
                let is_src = p.components().any(|c| c.as_os_str() == "src");
                let refs: Vec<&str> = if is_src {
                    src_canaries.iter().map(String::as_str).collect()
                } else {
                    global_canaries.iter().map(String::as_str).collect()
                };
                if let Err(err) = CanaryGuard::scan_for_leaks(text, &refs) {
                    return Err(InstallerError::CanaryLeakDetected(format!(
                        "CANARY_LEAK_DETECTED in '{}': {err}",
                        p.display()
                    )));
                }
            }
        }
    }
    Ok(count)
}

fn copy_template_tree(src: &Path, dst: &Path) -> Result<(), InstallerError> {
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target" | "node_modules" | "dist" | ".DS_Store"
        ) {
            continue;
        }
        let target = dst.join(&name);
        if path.is_dir() {
            fs::create_dir_all(&target)?;
            copy_template_tree(&path, &target)?;
        } else if path.is_file() {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

fn collect_relative_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), InstallerError> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_relative_files(root, &p, out)?;
        } else if p.is_file()
            && let Ok(rel) = p.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

pub fn resolve_template_source_export_dir() -> Result<PathBuf, InstallerError> {
    if let Some(env_dir) = std::env::var_os("ANTROPIC_TEMPLATE_SRC_DIR")
        && !env_dir.is_empty()
    {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            return Ok(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(res_cand) = exe
            .parent()
            .map(|p| p.join("../Resources/templates/source-export"))
            && res_cand.is_dir()
        {
            return Ok(res_cand);
        }
        for anc in exe.ancestors() {
            let cand = anc.join("templates").join("source-export");
            if cand.is_dir() {
                return Ok(cand);
            }
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            let cand = anc.join("templates").join("source-export");
            if cand.is_dir() {
                return Ok(cand);
            }
        }
    }

    let manifest_rel = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("templates")
        .join("source-export");
    if manifest_rel.is_dir() {
        return Ok(manifest_rel);
    }

    Err(InstallerError::NotFound(
        "templates/source-export directory not found".to_owned(),
    ))
}

fn resolve_signing_key(key_arg: Option<&str>) -> Result<SigningKey, InstallerError> {
    if let Some(arg) = key_arg {
        let trimmed = arg.trim();
        let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(trimmed).map_err(|e| {
                InstallerError::InvalidInput(format!("invalid signing key hex: {e}"))
            })?
        } else {
            let raw = fs::read(arg)?;
            if raw.len() == 32 {
                raw
            } else {
                let s = std::str::from_utf8(&raw).map_err(|_| {
                    InstallerError::InvalidInput(
                        "signing key must be 32 bytes or 64 hex chars".to_owned(),
                    )
                })?;
                hex::decode(s.trim()).map_err(|e| {
                    InstallerError::InvalidInput(format!("invalid signing key hex file: {e}"))
                })?
            }
        };
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            InstallerError::InvalidInput("signing key must decode to 32 bytes".to_owned())
        })?;
        return Ok(SigningKey::from_bytes(&arr));
    }

    // Resolve durable Ed25519 signing key from vault; fail closed on Keychain lock/denial.
    let vault = resolve_default_vault();
    let existing = vault
        .get_secret("antropic.author.ed25519", "default")
        .map_err(|e| match e {
            BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message,
            } => InstallerError::KeychainLocked(message),
            other => InstallerError::Broker(other),
        })?;
    if let Some(hex_secret) = existing {
        let trimmed = hex_secret.trim();
        let bytes = hex::decode(trimmed).map_err(|e| {
            InstallerError::InvalidInput(format!("stored author signing key is invalid hex: {e}"))
        })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            InstallerError::InvalidInput(
                "stored author signing key must decode to 32 bytes".to_owned(),
            )
        })?;
        return Ok(SigningKey::from_bytes(&arr));
    }

    let mut seed = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut seed)?;
    vault
        .set_secret("antropic.author.ed25519", "default", &hex::encode(seed))
        .map_err(|e| match e {
            BrokerError::CapabilityUnavailable {
                reason: DesktopHostErrorReason::UserDenied,
                message,
            } => InstallerError::KeychainLocked(message),
            other => InstallerError::Broker(other),
        })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn assemble_preserved_deskpkg_zip(
    pubkey_bytes: &[u8],
    signature_bytes: &[u8],
    canonical_manifest_bytes: &[u8],
    payload_files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, InstallerError> {
    let mut all_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    all_entries.insert("META-INF/publisher.pub".to_owned(), pubkey_bytes.to_vec());
    all_entries.insert(
        "META-INF/signature.ed25519".to_owned(),
        signature_bytes.to_vec(),
    );
    all_entries.insert(
        "manifest.json".to_owned(),
        canonical_manifest_bytes.to_vec(),
    );
    for (k, v) in payload_files {
        all_entries.insert(k.clone(), v.clone());
    }

    let fixed_dt = zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
        .map_err(|e| InstallerError::InvalidInput(format!("zip timestamp error: {e}")))?;
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644)
        .last_modified_time(fixed_dt);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for (path, data) in &all_entries {
            writer
                .start_file(path, options)
                .map_err(|e| InstallerError::InvalidInput(format!("zip write error: {e}")))?;
            writer
                .write_all(data)
                .map_err(|e| InstallerError::InvalidInput(format!("zip write error: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| InstallerError::InvalidInput(format!("zip finish error: {e}")))?;
    }
    Ok(cursor.into_inner())
}

fn collect_partial_tokens(
    value: &str,
    global_set: &mut BTreeSet<String>,
    src_set: &mut BTreeSet<String>,
) {
    for raw in value.split_whitespace() {
        let tok = raw.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        if tok.is_empty() {
            continue;
        }
        if tok.contains("CANARY") || (tok.len() >= 10 && !is_boilerplate_token(tok)) {
            global_set.insert(tok.to_owned());
            src_set.insert(tok.to_owned());
        }
    }
}

fn is_boilerplate_token(token: &str) -> bool {
    let lower = token.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "records"
            | "record"
            | "category"
            | "categories"
            | "amountminor"
            | "amount_minor"
            | "amount"
            | "currency"
            | "status"
            | "approved"
            | "hold"
            | "review"
            | "review-table"
            | "reviewtable"
            | "review_status"
            | "reviewernote"
            | "reviewer_note"
            | "revision"
            | "externalid"
            | "external_id"
            | "sourcefields"
            | "source_fields"
            | "specversion"
            | "archetype"
            | "entity"
            | "fields"
            | "views"
            | "actions"
            | "footer"
            | "aggregate"
            | "ledger"
            | "save-review"
            | "update"
            | "editable"
            | "money"
            | "scale"
            | "values"
            | "columns"
            | "scope"
            | "local"
            | "cloud"
            | "default"
            | "travel"
            | "meals"
            | "notes"
            | "title"
            | "index"
            | "schema"
            | "manifest"
            | "version"
            | "assets"
            | "notices"
            | "script"
            | "style"
            | "table"
            | "button"
            | "submit"
            | "cancel"
            | "export"
            | "import"
            | "filter"
            | "search"
            | "total"
            | "totals"
            | "count"
            | "balance"
            | "pending"
            | "granted"
            | "revoked"
            | "description"
            | "component"
            | "format"
            | "runtime"
            | "payload"
            | "license"
            | "notice"
            | "apache"
            | "mit"
    )
}

fn validate_allowed_payload_path(rel: &str) -> Result<(), InstallerError> {
    antropic_contract::manifest::validate_allowed_payload_path(rel)
        .map_err(|e| InstallerError::InvalidPackage(e.to_string()))
}
