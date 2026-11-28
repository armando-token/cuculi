use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ed25519_dalek::SigningKey;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::error::ContractError;
use crate::json_jcs::{canonicalize_jcs_bytes, parse_strict_json};
use crate::manifest::{
    ENVELOPE_MANIFEST_PATH, ENVELOPE_PUBKEY_PATH, ENVELOPE_SIGNATURE_PATH, ManifestFileEntry,
    PackageManifest, is_envelope_path, parse_and_validate_manifest, validate_allowed_payload_path,
    validate_member_path_syntax,
};
use crate::signing::{
    publisher_key_id, sha256_hex, sign_package_manifest, verify_package_manifest,
};

pub const MAX_PACKAGE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_TOTAL_EXPANDED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_MEMBER_EXPANDED_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB
pub const MAX_ENTRY_COUNT: usize = 1_024;
pub const MAX_EXPANSION_RATIO: u64 = 100;

pub const MAX_IMAGE_WIDTH: u32 = 4096;
pub const MAX_IMAGE_HEIGHT: u32 = 4096;
pub const MAX_IMAGE_RGBA_BYTES: u64 = 67_108_864; // 64 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub manifest: PackageManifest,
    pub canonical_manifest_bytes: Vec<u8>,
    pub release_digest: String,
    pub publisher_pubkey: [u8; 32],
    pub signature: [u8; 64],
    pub files: BTreeMap<String, Vec<u8>>,
}

pub fn validate_package_extension(path: &Path) -> Result<(), ContractError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("deskpkg") => Ok(()),
        Some(other) => Err(ContractError::InvalidExtension(format!(
            "unsupported package extension '.{other}'; only '.deskpkg' is permitted"
        ))),
        None => Err(ContractError::InvalidExtension(
            "package file must have '.deskpkg' extension".to_owned(),
        )),
    }
}

/// Builds a deterministic, signed `.deskpkg` ZIP archive containing only regular files
/// in strictly ascending ASCII path order.
pub fn build_deskpkg(
    manifest_template: &PackageManifest,
    signing_key: &SigningKey,
    payload_files: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, VerifiedPackage), ContractError> {
    if payload_files.is_empty() {
        return Err(ContractError::InvalidManifest(
            "payload_files must not be empty".to_owned(),
        ));
    }

    let total_entries = payload_files.len() + 3;
    if total_entries > MAX_ENTRY_COUNT {
        return Err(ContractError::PackageLimitExceeded {
            limit: "ENTRY_COUNT_EXCEEDED",
            detail: format!("entry count {total_entries} exceeds {MAX_ENTRY_COUNT}"),
        });
    }

    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let expected_key_id = publisher_key_id(&pubkey_bytes);

    let mut manifest = manifest_template.clone();
    manifest.publisher_key_id = expected_key_id;

    let mut manifest_entries = Vec::with_capacity(payload_files.len());
    let mut lower_seen = HashSet::new();
    let mut total_expanded: u64 = 0;

    for (path, bytes) in payload_files {
        validate_allowed_payload_path(path)?;
        if !lower_seen.insert(path.to_ascii_lowercase()) {
            return Err(ContractError::InvalidMemberPath {
                path: path.clone(),
                reason: "case-insensitive collision".to_owned(),
            });
        }
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > MAX_MEMBER_EXPANDED_BYTES {
            return Err(ContractError::PackageLimitExceeded {
                limit: "MEMBER_SIZE_EXCEEDED",
                detail: format!("member '{path}' size {len} exceeds {MAX_MEMBER_EXPANDED_BYTES}"),
            });
        }
        total_expanded = total_expanded.saturating_add(len);
        if total_expanded > MAX_TOTAL_EXPANDED_BYTES {
            return Err(ContractError::PackageLimitExceeded {
                limit: "TOTAL_EXPANDED_SIZE_EXCEEDED",
                detail: format!(
                    "total expanded size {total_expanded} exceeds {MAX_TOTAL_EXPANDED_BYTES}"
                ),
            });
        }
        validate_member_content(path, bytes)?;

        manifest_entries.push(ManifestFileEntry {
            path: path.clone(),
            bytes: len,
            sha256: sha256_hex(bytes),
        });
    }

    manifest.files = manifest_entries;
    manifest.validate()?;

    let manifest_raw =
        serde_json::to_string(&manifest).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
    let strict = parse_strict_json(&manifest_raw)?;
    let canonical_manifest_bytes = canonicalize_jcs_bytes(&strict)?;
    let release_digest = sha256_hex(&canonical_manifest_bytes);
    let signature = sign_package_manifest(&canonical_manifest_bytes, signing_key);

    // Envelope + payload must be strictly sorted by ASCII path in the ZIP archive.
    let mut all_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    all_entries.insert(ENVELOPE_PUBKEY_PATH.to_owned(), pubkey_bytes.to_vec());
    all_entries.insert(ENVELOPE_SIGNATURE_PATH.to_owned(), signature.to_vec());
    all_entries.insert(
        ENVELOPE_MANIFEST_PATH.to_owned(),
        canonical_manifest_bytes.clone(),
    );
    for (k, v) in payload_files {
        all_entries.insert(k.clone(), v.clone());
    }

    let fixed_dt = DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
        .map_err(|e| ContractError::InvalidArchive(format!("zip timestamp error: {e}")))?;
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644)
        .last_modified_time(fixed_dt);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (path, data) in &all_entries {
            writer
                .start_file(path, options)
                .map_err(|e| ContractError::InvalidArchive(format!("zip write error: {e}")))?;
            writer
                .write_all(data)
                .map_err(|e| ContractError::InvalidArchive(format!("zip write error: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| ContractError::InvalidArchive(format!("zip finish error: {e}")))?;
    }

    let zip_bytes = cursor.into_inner();
    if u64::try_from(zip_bytes.len()).unwrap_or(u64::MAX) > MAX_PACKAGE_BYTES {
        return Err(ContractError::PackageLimitExceeded {
            limit: "PACKAGE_SIZE_EXCEEDED",
            detail: format!(
                "compressed package size {} exceeds {}",
                zip_bytes.len(),
                MAX_PACKAGE_BYTES
            ),
        });
    }

    let verified = VerifiedPackage {
        manifest,
        canonical_manifest_bytes,
        release_digest,
        publisher_pubkey: pubkey_bytes,
        signature,
        files: payload_files.clone(),
    };

    Ok((zip_bytes, verified))
}

pub fn read_and_verify_deskpkg_file(path: &Path) -> Result<VerifiedPackage, ContractError> {
    validate_package_extension(path)?;
    let mut file = File::open(path)
        .map_err(|e| ContractError::InvalidArchive(format!("failed to open package: {e}")))?;
    read_and_verify_deskpkg(&mut file)
}

pub fn read_and_verify_deskpkg_bytes(bytes: &[u8]) -> Result<VerifiedPackage, ContractError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PACKAGE_BYTES {
        return Err(ContractError::PackageLimitExceeded {
            limit: "PACKAGE_SIZE_EXCEEDED",
            detail: format!(
                "compressed package size {} exceeds {}",
                bytes.len(),
                MAX_PACKAGE_BYTES
            ),
        });
    }
    let mut cursor = Cursor::new(bytes);
    read_and_verify_deskpkg(&mut cursor)
}

/// Streaming `.deskpkg` ZIP reader and full cryptographic + security verifier.
pub fn read_and_verify_deskpkg<R: Read + Seek>(
    reader: &mut R,
) -> Result<VerifiedPackage, ContractError> {
    let total_zip_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| ContractError::InvalidArchive(format!("seek failed: {e}")))?;
    if total_zip_bytes > MAX_PACKAGE_BYTES {
        return Err(ContractError::PackageLimitExceeded {
            limit: "PACKAGE_SIZE_EXCEEDED",
            detail: format!(
                "compressed package size {total_zip_bytes} exceeds {MAX_PACKAGE_BYTES}"
            ),
        });
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| ContractError::InvalidArchive(format!("seek start failed: {e}")))?;

    let mut archive = ZipArchive::new(reader)
        .map_err(|e| ContractError::InvalidArchive(format!("malformed ZIP container: {e}")))?;

    if archive.len() > MAX_ENTRY_COUNT {
        return Err(ContractError::PackageLimitExceeded {
            limit: "ENTRY_COUNT_EXCEEDED",
            detail: format!("entry count {} exceeds {}", archive.len(), MAX_ENTRY_COUNT),
        });
    }

    let mut prev_path: Option<String> = None;
    let mut lower_seen = HashSet::new();
    let mut total_expanded: u64 = 0;

    let mut raw_manifest: Option<Vec<u8>> = None;
    let mut raw_pubkey: Option<Vec<u8>> = None;
    let mut raw_sig: Option<Vec<u8>> = None;
    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx).map_err(|e| {
            ContractError::InvalidArchive(format!("failed reading entry {idx}: {e}"))
        })?;

        let name = entry
            .name()
            .map_err(|e| ContractError::InvalidMemberPath {
                path: String::from_utf8_lossy(entry.name_raw()).into_owned(),
                reason: format!("invalid member filename encoding: {e}"),
            })?
            .into_owned();

        // A3: Regular files ONLY — reject directories, symlinks, special files, executable bits.
        if entry.is_dir() || name.ends_with('/') {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: "directory entries are forbidden in .deskpkg".to_owned(),
            });
        }
        if entry.is_symlink() {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: "symbolic links are forbidden in .deskpkg".to_owned(),
            });
        }
        if let Some(mode) = entry.unix_mode() {
            let file_type = mode & 0o170000;
            if file_type != 0 && file_type != 0o100000 {
                return Err(ContractError::InvalidMemberPath {
                    path: name,
                    reason: format!("non-regular Unix file mode 0o{mode:o} is forbidden"),
                });
            }
            if (mode & 0o111) != 0 {
                return Err(ContractError::DisallowedContent {
                    path: name,
                    reason: format!("executable permission bits (0o{mode:o}) are forbidden"),
                });
            }
        }

        if !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(ContractError::InvalidArchive(format!(
                "unsupported compression method {:?} on '{name}'",
                entry.compression()
            )));
        }

        validate_member_path_syntax(&name)?;
        if !is_envelope_path(&name) {
            validate_allowed_payload_path(&name)?;
        }

        if let Some(prev) = &prev_path
            && prev.as_str() >= name.as_str()
        {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: format!("entries must be strictly sorted and unique (after '{prev}')"),
            });
        }
        prev_path = Some(name.clone());

        if !lower_seen.insert(name.to_ascii_lowercase()) {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: "case-insensitive path collision".to_owned(),
            });
        }

        let declared_uncompressed = entry.size();
        // Bound claimed compressed size by total archive size so spoofed headers cannot bypass ratio checks.
        let effective_compressed = entry.compressed_size().min(total_zip_bytes);

        let mut limited = entry.take(MAX_MEMBER_EXPANDED_BYTES + 1);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut member_expanded: u64 = 0;

        loop {
            let n = limited.read(&mut chunk).map_err(|e| {
                ContractError::InvalidArchive(format!("decompression error in '{name}': {e}"))
            })?;
            if n == 0 {
                break;
            }
            let n_u64 = n as u64;
            member_expanded = member_expanded.saturating_add(n_u64);
            if member_expanded > MAX_MEMBER_EXPANDED_BYTES {
                return Err(ContractError::PackageLimitExceeded {
                    limit: "MEMBER_SIZE_EXCEEDED",
                    detail: format!(
                        "member '{name}' expanded beyond {MAX_MEMBER_EXPANDED_BYTES} bytes"
                    ),
                });
            }
            total_expanded = total_expanded.saturating_add(n_u64);
            if total_expanded > MAX_TOTAL_EXPANDED_BYTES {
                return Err(ContractError::PackageLimitExceeded {
                    limit: "TOTAL_EXPANDED_SIZE_EXCEEDED",
                    detail: format!(
                        "archive total expanded size exceeded {MAX_TOTAL_EXPANDED_BYTES} bytes"
                    ),
                });
            }

            if effective_compressed == 0 {
                if member_expanded > 0 {
                    return Err(ContractError::PackageLimitExceeded {
                        limit: "EXPANSION_RATIO_EXCEEDED",
                        detail: format!(
                            "member '{name}' expanded to {member_expanded} bytes from 0 compressed bytes"
                        ),
                    });
                }
            } else if member_expanded > effective_compressed.saturating_mul(MAX_EXPANSION_RATIO) {
                return Err(ContractError::PackageLimitExceeded {
                    limit: "EXPANSION_RATIO_EXCEEDED",
                    detail: format!(
                        "member '{name}' exceeded {MAX_EXPANSION_RATIO}:1 expansion ratio ({member_expanded} vs {effective_compressed} compressed)"
                    ),
                });
            }

            buf.extend_from_slice(&chunk[..n]);
        }

        if member_expanded != declared_uncompressed {
            return Err(ContractError::InvalidArchive(format!(
                "member '{name}' header size {declared_uncompressed} does not match actual decompressed size {member_expanded}"
            )));
        }

        if name == ENVELOPE_MANIFEST_PATH {
            raw_manifest = Some(buf);
        } else if name == ENVELOPE_PUBKEY_PATH {
            raw_pubkey = Some(buf);
        } else if name == ENVELOPE_SIGNATURE_PATH {
            raw_sig = Some(buf);
        } else {
            validate_member_content(&name, &buf)?;
            payload_files.insert(name, buf);
        }
    }

    let manifest_bytes = raw_manifest.ok_or_else(|| {
        ContractError::InvalidManifest("missing envelope file 'manifest.json'".to_owned())
    })?;
    let pubkey_vec = raw_pubkey.ok_or_else(|| {
        ContractError::InvalidCrypto("missing envelope file 'META-INF/publisher.pub'".to_owned())
    })?;
    let sig_vec = raw_sig.ok_or_else(|| {
        ContractError::InvalidCrypto(
            "missing envelope file 'META-INF/signature.ed25519'".to_owned(),
        )
    })?;

    let publisher_pubkey: [u8; 32] = pubkey_vec.try_into().map_err(|_| {
        ContractError::InvalidCrypto("META-INF/publisher.pub must be 32 raw bytes".to_owned())
    })?;
    let signature: [u8; 64] = sig_vec.try_into().map_err(|_| {
        ContractError::InvalidCrypto("META-INF/signature.ed25519 must be 64 raw bytes".to_owned())
    })?;

    let manifest_str = std::str::from_utf8(&manifest_bytes).map_err(|e| {
        ContractError::InvalidManifest(format!("manifest.json is not valid UTF-8: {e}"))
    })?;
    let (manifest, canonical_manifest_bytes) = parse_and_validate_manifest(manifest_str)?;

    let derived_key_id = publisher_key_id(&publisher_pubkey);
    if manifest.publisher_key_id != derived_key_id {
        return Err(ContractError::InvalidCrypto(format!(
            "publisherKeyId mismatch: manifest declares {}, key hashes to {}",
            manifest.publisher_key_id, derived_key_id
        )));
    }

    verify_package_manifest(&canonical_manifest_bytes, &publisher_pubkey, &signature)?;

    // Verify 1:1 correspondence between archive payload files and manifest.files
    if payload_files.len() != manifest.files.len() {
        return Err(ContractError::InvalidManifest(format!(
            "archive payload file count ({}) does not match manifest.files ({})",
            payload_files.len(),
            manifest.files.len()
        )));
    }

    for entry in &manifest.files {
        let actual = payload_files.get(&entry.path).ok_or_else(|| {
            ContractError::InvalidManifest(format!(
                "file '{}' listed in manifest.files is missing from archive",
                entry.path
            ))
        })?;
        let actual_len = u64::try_from(actual.len()).unwrap_or(u64::MAX);
        if actual_len != entry.bytes {
            return Err(ContractError::InvalidManifest(format!(
                "file '{}' byte length {} does not match manifest {}",
                entry.path, actual_len, entry.bytes
            )));
        }
        let actual_sha = sha256_hex(actual);
        if actual_sha != entry.sha256 {
            return Err(ContractError::InvalidManifest(format!(
                "file '{}' sha256 {} does not match manifest {}",
                entry.path, actual_sha, entry.sha256
            )));
        }
    }

    let release_digest = sha256_hex(&canonical_manifest_bytes);
    Ok(VerifiedPackage {
        manifest,
        canonical_manifest_bytes,
        release_digest,
        publisher_pubkey,
        signature,
        files: payload_files,
    })
}

fn validate_member_content(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if has_disallowed_magic(bytes) {
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "disguised binary or nested archive magic bytes detected".to_owned(),
        });
    }

    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        validate_png_dimensions(path, bytes)?;
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        validate_jpeg_dimensions(path, bytes)?;
    } else if lower.ends_with(".webp") {
        validate_webp_dimensions(path, bytes)?;
    } else if path == "schema/records.json" {
        let text = std::str::from_utf8(bytes).map_err(|e| ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: format!("schema/records.json must be UTF-8 JSON: {e}"),
        })?;
        let _ = parse_strict_json(text)?;
    }

    Ok(())
}

fn has_disallowed_magic(bytes: &[u8]) -> bool {
    // ZIP / nested archive signatures
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"\x1f\x8b")
        || bytes.starts_with(b"BZh")
        || bytes.starts_with(b"\x37\x7a\xbc\xaf\x27\x1c")
        || bytes.starts_with(b"\xfd7zXZ\x00")
        || bytes.starts_with(b"Rar!\x1a\x07")
    {
        return true;
    }
    // TAR ustar magic at offset 257
    if bytes.len() > 262 && &bytes[257..262] == b"ustar" {
        return true;
    }
    // Executables / WASM / ELF / Mach-O
    if bytes.starts_with(b"\0asm") || bytes.starts_with(b"\x7fELF") {
        return true;
    }
    if bytes.len() >= 4 {
        let magic4 = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic4,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        ) {
            return true;
        }
    }
    // Windows PE executable (MZ + valid PE\0\0 header offset)
    if bytes.len() >= 64 && bytes.starts_with(b"MZ") {
        let pe_offset = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if let Some(sig) = bytes.get(pe_offset..pe_offset + 4)
            && sig == b"PE\0\0"
        {
            return true;
        }
    }
    false
}

fn check_image_bounds(path: &str, width: u32, height: u32) -> Result<(), ContractError> {
    if width == 0 || height == 0 || width > MAX_IMAGE_WIDTH || height > MAX_IMAGE_HEIGHT {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!(
                "image dimensions {width}x{height} outside 1..={MAX_IMAGE_WIDTH} x 1..={MAX_IMAGE_HEIGHT}"
            ),
        });
    }
    let rgba_bytes = u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(4);
    if rgba_bytes > MAX_IMAGE_RGBA_BYTES {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("image RGBA buffer {rgba_bytes} bytes exceeds {MAX_IMAGE_RGBA_BYTES}"),
        });
    }
    Ok(())
}

fn validate_png_dimensions(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[0..8] != PNG_SIG || &bytes[12..16] != b"IHDR" {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid PNG signature or missing IHDR chunk".to_owned(),
        });
    }
    let chunk_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if chunk_len != 13 {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("invalid PNG IHDR length {chunk_len}"),
        });
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    check_image_bounds(path, width, height)
}

fn validate_jpeg_dimensions(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid JPEG SOI header".to_owned(),
        });
    }
    let mut i = 2usize;
    while i < bytes.len() {
        if bytes[i] != 0xFF {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "malformed JPEG marker stream".to_owned(),
            });
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;

        // Standalone markers without length
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            if marker == 0xD9 {
                break;
            }
            continue;
        }
        if i + 2 > bytes.len() {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated JPEG segment".to_owned(),
            });
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "invalid JPEG segment length".to_owned(),
            });
        }
        // SOF0 (0xC0), SOF1 (0xC1), SOF2 (0xC2)
        if matches!(marker, 0xC0..=0xC2) {
            if seg_len < 7 {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "truncated JPEG SOF segment".to_owned(),
                });
            }
            let height = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
            return check_image_bounds(path, width, height);
        }
        if marker == 0xDA {
            // SOS reached before any SOF0/1/2
            break;
        }
        i += seg_len;
    }

    Err(ContractError::InvalidImage {
        path: path.to_owned(),
        reason: "JPEG missing SOF0/SOF1/SOF2 dimension header".to_owned(),
    })
}

fn validate_webp_dimensions(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if bytes.len() < 20 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid WebP RIFF/WEBP header".to_owned(),
        });
    }
    let chunk_id = &bytes[12..16];
    let (width, height) = match chunk_id {
        b"VP8 " => {
            if bytes.len() < 30 {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "truncated WebP VP8 chunk".to_owned(),
                });
            }
            // Bitstream starts at byte 20; frame tag 3 bytes; keyframe start code at 23..26
            if (bytes[20] & 0x01) != 0 || &bytes[23..26] != b"\x9d\x01\x2a" {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "invalid WebP VP8 keyframe header".to_owned(),
                });
            }
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF);
            (w, h)
        }
        b"VP8L" => {
            if bytes.len() < 25 || bytes[20] != 0x2F {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "invalid WebP VP8L header".to_owned(),
                });
            }
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            (w, h)
        }
        b"VP8X" => {
            if bytes.len() < 30 {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "truncated WebP VP8X chunk".to_owned(),
                });
            }
            let w = 1
                + (u32::from(bytes[24])
                    | (u32::from(bytes[25]) << 8)
                    | (u32::from(bytes[26]) << 16));
            let h = 1
                + (u32::from(bytes[27])
                    | (u32::from(bytes[28]) << 8)
                    | (u32::from(bytes[29]) << 16));
            (w, h)
        }
        _ => {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "unsupported WebP chunk type".to_owned(),
            });
        }
    };
    check_image_bounds(path, width, height)
}
