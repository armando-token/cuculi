use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crc32fast::Hasher as Crc32Hasher;
use ed25519_dalek::SigningKey;
use flate2::{Decompress, FlushDecompress, Status};
use image_webp::WebPDecoder;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::options::DecoderOptions;

use crate::error::ContractError;
use crate::json_jcs::{canonicalize_jcs_bytes, parse_strict_json};
use crate::manifest::{
    ENVELOPE_MANIFEST_PATH, ENVELOPE_PUBKEY_PATH, ENVELOPE_SIGNATURE_PATH, ManifestFileEntry,
    PackageManifest, parse_and_validate_manifest, validate_allowed_payload_path,
};
use crate::signing::{
    publisher_key_id, sha256_hex, sign_package_manifest, verify_package_manifest,
};
use crate::zip_strict::{StrictZipEntry, ZipCompressionMethod, parse_and_prevalidate_zip};

pub const MAX_PACKAGE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_TOTAL_EXPANDED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_MEMBER_EXPANDED_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB
pub const MAX_ENTRY_COUNT: usize = 1_024;
pub const MAX_EXPANSION_RATIO: u64 = 100;

pub const MAX_IMAGE_WIDTH: u32 = 4096;
pub const MAX_IMAGE_HEIGHT: u32 = 4096;
pub const MAX_IMAGE_RGBA_BYTES: u64 = 67_108_864; // 64 MiB
const MAX_ANIMATION_FRAMES: u32 = 256;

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

fn check_ratio(name: &str, expanded: u64, compressed: u64) -> Result<(), ContractError> {
    if compressed == 0 {
        if expanded > 0 {
            return Err(ContractError::PackageLimitExceeded {
                limit: "EXPANSION_RATIO_EXCEEDED",
                detail: format!(
                    "member '{name}' expanded to {expanded} bytes from 0 compressed bytes"
                ),
            });
        }
        return Ok(());
    }
    if expanded > compressed.saturating_mul(MAX_EXPANSION_RATIO) {
        return Err(ContractError::PackageLimitExceeded {
            limit: "EXPANSION_RATIO_EXCEEDED",
            detail: format!(
                "member '{name}' exceeded {MAX_EXPANSION_RATIO}:1 expansion ratio ({expanded} vs {compressed} actual compressed bytes)"
            ),
        });
    }
    Ok(())
}

fn decompress_strict_entry<R: Read + Seek>(
    reader: &mut R,
    entry: &StrictZipEntry,
    total_zip_bytes: u64,
    total_expanded: &mut u64,
) -> Result<Vec<u8>, ContractError> {
    reader
        .seek(SeekFrom::Start(entry.data_start))
        .map_err(|e| ContractError::InvalidArchive(format!("seek entry data failed: {e}")))?;

    let max_entry_compressed = entry.compressed_size.min(total_zip_bytes);
    let mut raw = reader.by_ref().take(entry.compressed_size);
    let mut hasher = Crc32Hasher::new();
    let mut buf = Vec::new();
    let mut member_expanded: u64 = 0;

    match entry.compression {
        ZipCompressionMethod::Stored => {
            let mut chunk = [0u8; 8192];
            loop {
                let n = raw.read(&mut chunk).map_err(|e| {
                    ContractError::InvalidArchive(format!(
                        "read error in stored entry '{}': {e}",
                        entry.name
                    ))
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
                            "member '{}' expanded beyond {MAX_MEMBER_EXPANDED_BYTES} bytes",
                            entry.name
                        ),
                    });
                }
                *total_expanded = total_expanded.saturating_add(n_u64);
                if *total_expanded > MAX_TOTAL_EXPANDED_BYTES {
                    return Err(ContractError::PackageLimitExceeded {
                        limit: "TOTAL_EXPANDED_SIZE_EXCEEDED",
                        detail: format!(
                            "archive total expanded size exceeded {MAX_TOTAL_EXPANDED_BYTES} bytes"
                        ),
                    });
                }
                hasher.update(&chunk[..n]);
                buf.extend_from_slice(&chunk[..n]);
            }
            if member_expanded != entry.compressed_size {
                return Err(ContractError::InvalidArchive(format!(
                    "stored member '{}' truncated ({member_expanded} vs {})",
                    entry.name, entry.compressed_size
                )));
            }
        }
        ZipCompressionMethod::Deflated => {
            let mut decomp = Decompress::new(false);
            let mut in_buf = [0u8; 8192];
            let mut in_pos = 0usize;
            let mut in_len = 0usize;
            let mut raw_eof = false;
            let mut out_chunk = [0u8; 8192];

            loop {
                if in_pos == in_len && !raw_eof {
                    let n = raw.read(&mut in_buf).map_err(|e| {
                        ContractError::InvalidArchive(format!(
                            "read error in deflated entry '{}': {e}",
                            entry.name
                        ))
                    })?;
                    if n == 0 {
                        raw_eof = true;
                    } else {
                        in_pos = 0;
                        in_len = n;
                    }
                }

                let before_in = decomp.total_in();
                let before_out = decomp.total_out();
                let flush = if raw_eof && in_pos == in_len {
                    FlushDecompress::Finish
                } else {
                    FlushDecompress::None
                };

                let status_res = decomp.decompress(&in_buf[in_pos..in_len], &mut out_chunk, flush);
                let consumed = usize::try_from(decomp.total_in() - before_in).unwrap_or(0);
                let produced = usize::try_from(decomp.total_out() - before_out).unwrap_or(0);
                in_pos += consumed;

                if produced > 0 {
                    let prod_u64 = produced as u64;
                    member_expanded = member_expanded.saturating_add(prod_u64);
                    if member_expanded > MAX_MEMBER_EXPANDED_BYTES {
                        return Err(ContractError::PackageLimitExceeded {
                            limit: "MEMBER_SIZE_EXCEEDED",
                            detail: format!(
                                "member '{}' expanded beyond {MAX_MEMBER_EXPANDED_BYTES} bytes",
                                entry.name
                            ),
                        });
                    }
                    *total_expanded = total_expanded.saturating_add(prod_u64);
                    if *total_expanded > MAX_TOTAL_EXPANDED_BYTES {
                        return Err(ContractError::PackageLimitExceeded {
                            limit: "TOTAL_EXPANDED_SIZE_EXCEEDED",
                            detail: format!(
                                "archive total expanded size exceeded {MAX_TOTAL_EXPANDED_BYTES} bytes"
                            ),
                        });
                    }
                    check_ratio(&entry.name, member_expanded, max_entry_compressed)?;
                    hasher.update(&out_chunk[..produced]);
                    buf.extend_from_slice(&out_chunk[..produced]);
                }

                match status_res {
                    Ok(Status::StreamEnd) => {
                        let actual_compressed = decomp.total_in();
                        check_ratio(&entry.name, member_expanded, actual_compressed)?;

                        let mut extra_byte = [0u8; 1];
                        let more_raw = raw.read(&mut extra_byte).map_err(|e| {
                            ContractError::InvalidArchive(format!(
                                "read trailing check failed for '{}': {e}",
                                entry.name
                            ))
                        })?;
                        if in_pos != in_len
                            || more_raw != 0
                            || actual_compressed != entry.compressed_size
                        {
                            return Err(ContractError::InvalidArchive(format!(
                                "trailing bytes after deflate stream in '{}' (consumed {actual_compressed} vs header {})",
                                entry.name, entry.compressed_size
                            )));
                        }
                        break;
                    }
                    Ok(Status::Ok | Status::BufError) => {
                        if consumed == 0 && produced == 0 {
                            if in_pos == in_len && !raw_eof {
                                continue;
                            }
                            check_ratio(&entry.name, member_expanded, decomp.total_in())?;
                            return Err(ContractError::InvalidArchive(format!(
                                "incomplete or truncated deflate stream in '{}'",
                                entry.name
                            )));
                        }
                    }
                    Err(e) => {
                        check_ratio(&entry.name, member_expanded, decomp.total_in())?;
                        return Err(ContractError::InvalidArchive(format!(
                            "decompression error in '{}': {e}",
                            entry.name
                        )));
                    }
                }
            }
        }
    }

    if member_expanded != entry.uncompressed_size {
        return Err(ContractError::InvalidArchive(format!(
            "member '{}' header size {} does not match actual decompressed size {member_expanded}",
            entry.name, entry.uncompressed_size
        )));
    }

    let actual_crc = hasher.finalize();
    if actual_crc != entry.crc32 {
        return Err(ContractError::InvalidArchive(format!(
            "CRC32 mismatch in '{}' (expected 0x{:08x}, got 0x{actual_crc:08x})",
            entry.name, entry.crc32
        )));
    }

    Ok(buf)
}

/// Streaming `.deskpkg` ZIP reader and full cryptographic + security verifier.
pub fn read_and_verify_deskpkg<R: Read + Seek>(
    reader: &mut R,
) -> Result<VerifiedPackage, ContractError> {
    let archive = parse_and_prevalidate_zip(reader)?;

    let mut total_expanded: u64 = 0;
    let mut raw_manifest: Option<Vec<u8>> = None;
    let mut raw_pubkey: Option<Vec<u8>> = None;
    let mut raw_sig: Option<Vec<u8>> = None;
    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for entry in &archive.entries {
        let buf =
            decompress_strict_entry(reader, entry, archive.total_zip_bytes, &mut total_expanded)?;

        if entry.name == ENVELOPE_MANIFEST_PATH {
            raw_manifest = Some(buf);
        } else if entry.name == ENVELOPE_PUBKEY_PATH {
            raw_pubkey = Some(buf);
        } else if entry.name == ENVELOPE_SIGNATURE_PATH {
            raw_sig = Some(buf);
        } else {
            validate_member_content(&entry.name, &buf)?;
            payload_files.insert(entry.name.clone(), buf);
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
        validate_and_decode_png(path, bytes)?;
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        validate_and_decode_jpeg(path, bytes)?;
    } else if lower.ends_with(".webp") {
        validate_and_decode_webp(path, bytes)?;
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

fn contains_embedded_magic(bytes: &[u8]) -> bool {
    if bytes.windows(4).any(|w| {
        matches!(
            w,
            b"PK\x03\x04"
                | b"PK\x05\x06"
                | b"\x7fELF"
                | b"\0asm"
                | [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
        )
    }) {
        return true;
    }
    if bytes.windows(6).any(|w| {
        w == b"\x37\x7a\xbc\xaf\x27\x1c"
            || w == b"\xfd7zXZ\x00"
            || w == b"Rar!\x1a\x07"
            || w == b"ustar\x00"
            || w == b"ustar "
    }) {
        return true;
    }
    // Fat Mach-O universal header (0xCAFEBABE / 0xBEBAFECA followed by 1..=32 architectures)
    if bytes.windows(8).any(|w| {
        (w[0..4] == [0xCA, 0xFE, 0xBA, 0xBE] || w[0..4] == [0xBE, 0xBA, 0xFE, 0xCA])
            && (1..=32).contains(&u32::from_be_bytes([w[4], w[5], w[6], w[7]]))
    }) {
        return true;
    }
    // Embedded MZ..PE\0\0
    for i in 0..bytes.len().saturating_sub(63) {
        if bytes[i] == b'M' && bytes[i + 1] == b'Z' {
            let pe_off =
                u32::from_le_bytes([bytes[i + 60], bytes[i + 61], bytes[i + 62], bytes[i + 63]])
                    as usize;
            if let Some(rel) = i.checked_add(pe_off)
                && bytes.get(rel..rel + 4) == Some(b"PE\0\0".as_slice())
            {
                return true;
            }
        }
    }
    false
}

fn check_embedded_disallowed(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if has_disallowed_magic(bytes) || contains_embedded_magic(bytes) {
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "disguised binary or nested archive magic bytes detected inside image"
                .to_owned(),
        });
    }
    Ok(())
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

fn validate_and_decode_png(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[0..8] != PNG_SIG {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid PNG signature".to_owned(),
        });
    }
    check_embedded_disallowed(path, bytes)?;

    // Structural PNG chunk walk requiring IHDR first and IEND terminating at exact EOF.
    let mut pos = 8usize;
    let mut first_chunk = true;
    let mut seen_iend = false;

    while pos < bytes.len() {
        if bytes.len() - pos < 12 {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated PNG chunk".to_owned(),
            });
        }
        let chunk_len =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end =
            data_start
                .checked_add(chunk_len)
                .ok_or_else(|| ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "PNG chunk length overflow".to_owned(),
                })?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "PNG chunk CRC overflow".to_owned(),
            })?;
        if crc_end > bytes.len() {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated PNG chunk payload or CRC".to_owned(),
            });
        }

        if first_chunk {
            if chunk_type != b"IHDR" || chunk_len != 13 {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "PNG must begin with 13-byte IHDR chunk".to_owned(),
                });
            }
            let width = u32::from_be_bytes([
                bytes[data_start],
                bytes[data_start + 1],
                bytes[data_start + 2],
                bytes[data_start + 3],
            ]);
            let height = u32::from_be_bytes([
                bytes[data_start + 4],
                bytes[data_start + 5],
                bytes[data_start + 6],
                bytes[data_start + 7],
            ]);
            check_image_bounds(path, width, height)?;
            first_chunk = false;
        } else if matches!(chunk_type, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf")
            || !matches!(
                chunk_type,
                b"IHDR"
                    | b"PLTE"
                    | b"IDAT"
                    | b"IEND"
                    | b"tRNS"
                    | b"cHRM"
                    | b"gAMA"
                    | b"iCCP"
                    | b"sBIT"
                    | b"sRGB"
                    | b"bKGD"
                    | b"hIST"
                    | b"pHYs"
                    | b"sPLT"
                    | b"tIME"
                    | b"acTL"
                    | b"fcTL"
                    | b"fdAT"
            )
        {
            check_embedded_disallowed(path, &bytes[data_start..data_end])?;
        }

        if chunk_type == b"IEND" {
            if chunk_len != 0 || crc_end != bytes.len() {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "PNG IEND must be empty and terminate at exact EOF".to_owned(),
                });
            }
            seen_iend = true;
            break;
        }
        pos = crc_end;
    }

    if !seen_iend {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "PNG missing IEND chunk".to_owned(),
        });
    }

    // Full-frame decode with strict limits
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_IMAGE_RGBA_BYTES as usize,
        },
    );
    decoder.set_transformations(png::Transformations::STRIP_16 | png::Transformations::EXPAND);
    let mut reader = decoder
        .read_info()
        .map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("PNG decode header failed: {e}"),
        })?;
    let info = reader.info();
    check_image_bounds(path, info.width, info.height)?;

    let out_len = reader
        .output_buffer_size()
        .ok_or_else(|| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "PNG output buffer size overflow".to_owned(),
        })?;
    if out_len > MAX_IMAGE_RGBA_BYTES as usize {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("PNG decoded buffer {out_len} exceeds {MAX_IMAGE_RGBA_BYTES}"),
        });
    }

    let mut buf = vec![0u8; out_len];
    reader
        .next_frame(&mut buf)
        .map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("PNG frame decode failed: {e}"),
        })?;

    if let Some(ac) = reader.info().animation_control {
        let total_frames = if reader.info().frame_control.is_some() {
            ac.num_frames
        } else {
            ac.num_frames.saturating_add(1)
        };
        if total_frames == 0 || total_frames > MAX_ANIMATION_FRAMES {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: format!(
                    "APNG frame count {total_frames} outside 1..={MAX_ANIMATION_FRAMES}"
                ),
            });
        }
        for _ in 1..total_frames {
            reader
                .next_frame(&mut buf)
                .map_err(|e| ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: format!("APNG frame decode failed: {e}"),
                })?;
        }
    }

    reader.finish().map_err(|e| ContractError::InvalidImage {
        path: path.to_owned(),
        reason: format!("PNG trailing chunk/CRC verification failed: {e}"),
    })?;

    Ok(())
}

fn validate_and_decode_jpeg(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid JPEG SOI header".to_owned(),
        });
    }
    check_embedded_disallowed(path, bytes)?;

    // Structural marker + entropy-coded scan walk requiring SOF0..=SOF2, SOS, and EOI at exact EOF.
    let mut i = 2usize;
    let mut seen_sof = false;
    let mut seen_sos = false;
    let mut seen_eoi = false;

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
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated JPEG marker".to_owned(),
            });
        }
        let marker = bytes[i];
        i += 1;

        if marker == 0x00 || marker == 0xD8 {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: format!("invalid JPEG marker 0xFF{marker:02X}"),
            });
        }
        if marker == 0xD9 {
            if !seen_sof || !seen_sos || i != bytes.len() {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "JPEG EOI invalid (missing SOF/SOS or trailing bytes after EOI)"
                        .to_owned(),
                });
            }
            seen_eoi = true;
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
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
        let seg_payload = &bytes[i + 2..i + seg_len];

        if matches!(marker, 0xC0..=0xC2) {
            if seg_len < 7 {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "truncated JPEG SOF segment".to_owned(),
                });
            }
            let height = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
            check_image_bounds(path, width, height)?;
            seen_sof = true;
        } else if matches!(marker, 0xC3 | 0xC5..=0xCB | 0xCD..=0xCF) {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: format!("unsupported JPEG SOF marker 0x{marker:02X}"),
            });
        } else if (0xE0..=0xEF).contains(&marker) || marker == 0xFE {
            check_embedded_disallowed(path, seg_payload)?;
        }

        i += seg_len;

        if marker == 0xDA {
            if !seen_sof {
                return Err(ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "JPEG SOS encountered before SOF".to_owned(),
                });
            }
            seen_sos = true;
            loop {
                if i >= bytes.len() {
                    return Err(ContractError::InvalidImage {
                        path: path.to_owned(),
                        reason: "truncated JPEG entropy-coded scan (missing EOI)".to_owned(),
                    });
                }
                if bytes[i] != 0xFF {
                    i += 1;
                    continue;
                }
                if i + 1 >= bytes.len() {
                    return Err(ContractError::InvalidImage {
                        path: path.to_owned(),
                        reason: "truncated JPEG marker in scan".to_owned(),
                    });
                }
                let next = bytes[i + 1];
                if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                    i += 2;
                    continue;
                }
                if next == 0xFF {
                    i += 1;
                    continue;
                }
                break;
            }
        }
    }

    if !seen_eoi {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "JPEG missing EOI marker".to_owned(),
        });
    }

    // Full-frame decode with zune-jpeg strict mode (pure-Rust safe path)
    let options = DecoderOptions::default()
        .set_max_width(MAX_IMAGE_WIDTH as usize)
        .set_max_height(MAX_IMAGE_HEIGHT as usize)
        .set_strict_mode(true)
        .set_use_unsafe(false);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder
        .decode_headers()
        .map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("JPEG header decode failed: {e}"),
        })?;
    let (w, h) = decoder
        .dimensions()
        .ok_or_else(|| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "JPEG dimensions missing after decode_headers".to_owned(),
        })?;
    check_image_bounds(
        path,
        u32::try_from(w).unwrap_or(u32::MAX),
        u32::try_from(h).unwrap_or(u32::MAX),
    )?;
    let out_len = decoder
        .output_buffer_size()
        .ok_or_else(|| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "JPEG output buffer overflow".to_owned(),
        })?;
    if out_len > MAX_IMAGE_RGBA_BYTES as usize {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("JPEG output buffer {out_len} exceeds {MAX_IMAGE_RGBA_BYTES}"),
        });
    }
    let mut out = vec![0u8; out_len];
    decoder
        .decode_into(&mut out)
        .map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("JPEG frame decode failed: {e}"),
        })?;

    Ok(())
}

fn validate_and_decode_webp(path: &str, bytes: &[u8]) -> Result<(), ContractError> {
    if bytes.len() < 20 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "invalid WebP RIFF/WEBP header".to_owned(),
        });
    }
    check_embedded_disallowed(path, bytes)?;

    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if 8usize.checked_add(riff_size) != Some(bytes.len()) {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "WebP RIFF size does not match exact file length".to_owned(),
        });
    }

    // Structural RIFF chunk walk ensuring every chunk aligns to EOF with zero trailing bytes.
    let mut pos = 12usize;
    let mut saw_image_chunk = false;
    while pos < bytes.len() {
        if bytes.len() - pos < 8 {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated WebP RIFF chunk header".to_owned(),
            });
        }
        let fourcc = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let data_start = pos + 8;
        let data_end =
            data_start
                .checked_add(chunk_size)
                .ok_or_else(|| ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: "WebP chunk size overflow".to_owned(),
                })?;
        let padded_end = data_start
            .checked_add(chunk_size + (chunk_size & 1))
            .ok_or_else(|| ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "WebP padded chunk size overflow".to_owned(),
            })?;
        if padded_end > bytes.len() {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: "truncated WebP chunk payload".to_owned(),
            });
        }

        if matches!(fourcc, b"VP8 " | b"VP8L" | b"VP8X") {
            saw_image_chunk = true;
        } else if !matches!(fourcc, b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP") {
            check_embedded_disallowed(path, &bytes[data_start..data_end])?;
        }
        pos = padded_end;
    }

    if !saw_image_chunk || pos != bytes.len() {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "WebP missing primary chunk or trailing data".to_owned(),
        });
    }

    // Full-frame decode with image-webp (including all animation frames if VP8X+ANIM)
    let mut decoder =
        WebPDecoder::new(Cursor::new(bytes)).map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("WebP header decode failed: {e}"),
        })?;
    decoder.set_memory_limit(MAX_IMAGE_RGBA_BYTES as usize);

    let (w, h) = decoder.dimensions();
    check_image_bounds(path, w, h)?;

    let out_len = decoder
        .output_buffer_size()
        .ok_or_else(|| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: "WebP output buffer size overflow".to_owned(),
        })?;
    if out_len > MAX_IMAGE_RGBA_BYTES as usize {
        return Err(ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("WebP output buffer {out_len} exceeds {MAX_IMAGE_RGBA_BYTES}"),
        });
    }

    let mut out = vec![0u8; out_len];
    decoder
        .read_image(&mut out)
        .map_err(|e| ContractError::InvalidImage {
            path: path.to_owned(),
            reason: format!("WebP image decode failed: {e}"),
        })?;

    if decoder.is_animated() {
        let frames = decoder.num_frames();
        if frames == 0 || frames > MAX_ANIMATION_FRAMES {
            return Err(ContractError::InvalidImage {
                path: path.to_owned(),
                reason: format!(
                    "animated WebP frame count {frames} outside 1..={MAX_ANIMATION_FRAMES}"
                ),
            });
        }
        for _ in 0..frames {
            decoder
                .read_frame(&mut out)
                .map_err(|e| ContractError::InvalidImage {
                    path: path.to_owned(),
                    reason: format!("animated WebP frame decode failed: {e}"),
                })?;
        }
    }

    Ok(())
}
