use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};

use crate::error::ContractError;
use crate::manifest::{
    is_envelope_path, validate_allowed_payload_path, validate_member_path_syntax,
};
use crate::package::{MAX_ENTRY_COUNT, MAX_PACKAGE_BYTES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZipCompressionMethod {
    Stored,
    Deflated,
}

#[derive(Debug, Clone)]
pub(crate) struct StrictZipEntry {
    pub(crate) name: String,
    pub(crate) compression: ZipCompressionMethod,
    pub(crate) crc32: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) data_start: u64,
}

#[derive(Debug)]
pub(crate) struct StrictZipArchive {
    pub(crate) total_zip_bytes: u64,
    pub(crate) entries: Vec<StrictZipEntry>,
}

fn read_u16_le(slice: &[u8]) -> u16 {
    u16::from_le_bytes([slice[0], slice[1]])
}

fn read_u32_le(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

fn read_u64_le(slice: &[u8]) -> u64 {
    u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

struct ParsedExtra {
    uncompressed_size: Option<u64>,
    compressed_size: Option<u64>,
    local_header_offset: Option<u64>,
    disk_start: Option<u32>,
    has_zip64: bool,
}

fn parse_extra_fields(
    extra: &[u8],
    need_uncompressed: bool,
    need_compressed: bool,
    need_offset: bool,
    need_disk_start: bool,
    is_lfh: bool,
) -> Result<ParsedExtra, ContractError> {
    let mut out = ParsedExtra {
        uncompressed_size: None,
        compressed_size: None,
        local_header_offset: None,
        disk_start: None,
        has_zip64: false,
    };

    let mut pos = 0usize;
    while pos < extra.len() {
        if extra.len() - pos < 4 {
            return Err(ContractError::InvalidArchive(
                "truncated ZIP extra field header".to_owned(),
            ));
        }
        let id = read_u16_le(&extra[pos..pos + 2]);
        let len = read_u16_le(&extra[pos + 2..pos + 4]) as usize;
        pos += 4;
        if extra.len() - pos < len {
            return Err(ContractError::InvalidArchive(format!(
                "truncated ZIP extra field 0x{id:04x}"
            )));
        }
        let data = &extra[pos..pos + len];
        pos += len;

        // Reject Info-ZIP Unicode Path (0x7075) to prevent parser differentials against ASCII name_raw
        if id == 0x7075 {
            return Err(ContractError::InvalidArchive(
                "Info-ZIP Unicode Path extra field (0x7075) is forbidden in .deskpkg".to_owned(),
            ));
        }

        if id == 0x0001 {
            if out.has_zip64 {
                return Err(ContractError::InvalidArchive(
                    "duplicate Zip64 extra field (0x0001)".to_owned(),
                ));
            }
            out.has_zip64 = true;
            let mut zpos = 0usize;
            if is_lfh {
                // In LFH, Zip64 requires BOTH uncompressed and compressed sizes if present
                if need_uncompressed || need_compressed {
                    if data.len() - zpos < 16 {
                        return Err(ContractError::InvalidArchive(
                            "truncated Zip64 LFH extra field".to_owned(),
                        ));
                    }
                    out.uncompressed_size = Some(read_u64_le(&data[zpos..zpos + 8]));
                    out.compressed_size = Some(read_u64_le(&data[zpos + 8..zpos + 16]));
                    zpos += 16;
                }
            } else {
                if need_uncompressed {
                    if data.len() - zpos < 8 {
                        return Err(ContractError::InvalidArchive(
                            "truncated Zip64 CDFH uncompressed_size".to_owned(),
                        ));
                    }
                    out.uncompressed_size = Some(read_u64_le(&data[zpos..zpos + 8]));
                    zpos += 8;
                }
                if need_compressed {
                    if data.len() - zpos < 8 {
                        return Err(ContractError::InvalidArchive(
                            "truncated Zip64 CDFH compressed_size".to_owned(),
                        ));
                    }
                    out.compressed_size = Some(read_u64_le(&data[zpos..zpos + 8]));
                    zpos += 8;
                }
                if need_offset {
                    if data.len() - zpos < 8 {
                        return Err(ContractError::InvalidArchive(
                            "truncated Zip64 CDFH local_header_offset".to_owned(),
                        ));
                    }
                    out.local_header_offset = Some(read_u64_le(&data[zpos..zpos + 8]));
                    zpos += 8;
                }
                if need_disk_start {
                    if data.len() - zpos < 4 {
                        return Err(ContractError::InvalidArchive(
                            "truncated Zip64 CDFH disk_start".to_owned(),
                        ));
                    }
                    out.disk_start = Some(read_u32_le(&data[zpos..zpos + 4]));
                    zpos += 4;
                }
            }
            if zpos != data.len() {
                return Err(ContractError::InvalidArchive(
                    "unexpected trailing bytes in Zip64 extra field".to_owned(),
                ));
            }
        }
    }

    Ok(out)
}

fn gap_contains_lfh<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
) -> Result<bool, ContractError> {
    if end <= start {
        return Ok(false);
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|e| ContractError::InvalidArchive(format!("seek gap failed: {e}")))?;

    let mut remaining = end - start;
    let mut buf = [0u8; 8192];
    let mut carry = [0u8; 3];
    let mut carry_len = 0usize;

    while remaining > 0 {
        let to_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        reader
            .read_exact(&mut buf[..to_read])
            .map_err(|e| ContractError::InvalidArchive(format!("read gap failed: {e}")))?;
        remaining -= to_read as u64;

        let mut combined = [0u8; 8195];
        combined[..carry_len].copy_from_slice(&carry[..carry_len]);
        combined[carry_len..carry_len + to_read].copy_from_slice(&buf[..to_read]);
        let total = carry_len + to_read;
        if combined[..total].windows(4).any(|w| w == b"PK\x03\x04") {
            return Ok(true);
        }
        let keep = total.min(3);
        carry[..keep].copy_from_slice(&combined[total - keep..total]);
        carry_len = keep;
    }

    Ok(false)
}

pub(crate) fn parse_and_prevalidate_zip<R: Read + Seek>(
    reader: &mut R,
) -> Result<StrictZipArchive, ContractError> {
    let total_zip_bytes = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| ContractError::InvalidArchive(format!("seek end failed: {e}")))?;
    if total_zip_bytes > MAX_PACKAGE_BYTES {
        return Err(ContractError::PackageLimitExceeded {
            limit: "PACKAGE_SIZE_EXCEEDED",
            detail: format!(
                "compressed package size {total_zip_bytes} exceeds {MAX_PACKAGE_BYTES}"
            ),
        });
    }
    if total_zip_bytes < 22 {
        return Err(ContractError::InvalidArchive(
            "truncated ZIP: smaller than 22-byte EOCD".to_owned(),
        ));
    }

    let tail_start = total_zip_bytes.saturating_sub(22 + 65_535);
    let tail_len = usize::try_from(total_zip_bytes - tail_start)
        .map_err(|_| ContractError::InvalidArchive("tail window overflow".to_owned()))?;
    let mut tail_buf = vec![0u8; tail_len];
    reader
        .seek(SeekFrom::Start(tail_start))
        .map_err(|e| ContractError::InvalidArchive(format!("seek tail failed: {e}")))?;
    reader
        .read_exact(&mut tail_buf)
        .map_err(|e| ContractError::InvalidArchive(format!("read tail failed: {e}")))?;

    // Locate EOCD strictly abutting EOF (no trailing garbage allowed).
    let mut found_eocd: Option<(u64, usize)> = None;
    for i in (0..=tail_len - 22).rev() {
        if &tail_buf[i..i + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(&tail_buf[i + 20..i + 22]) as usize;
            if i + 22 + comment_len == tail_len {
                if comment_len > 0 && tail_buf[i + 22..].windows(4).any(|w| w == b"PK\x05\x06") {
                    return Err(ContractError::InvalidArchive(
                        "ambiguous ZIP EOCD signature inside archive comment".to_owned(),
                    ));
                }
                found_eocd = Some((tail_start + i as u64, i));
                break;
            }
        }
    }

    let (eocd_offset, eocd_idx) = found_eocd.ok_or_else(|| {
        ContractError::InvalidArchive(
            "missing or non-EOF-abutting ZIP EOCD (trailing data forbidden)".to_owned(),
        )
    })?;

    let eocd_slice = &tail_buf[eocd_idx..eocd_idx + 22];
    let eocd_disk_number = read_u16_le(&eocd_slice[4..6]);
    let eocd_disk_with_cd = read_u16_le(&eocd_slice[6..8]);
    let eocd_entries_on_disk = read_u16_le(&eocd_slice[8..10]);
    let eocd_total_entries = read_u16_le(&eocd_slice[10..12]);
    let eocd_cd_size = read_u32_le(&eocd_slice[12..16]);
    let eocd_cd_offset = read_u32_le(&eocd_slice[16..20]);

    let may_be_zip64 = eocd_disk_number == u16::MAX
        || eocd_disk_with_cd == u16::MAX
        || eocd_entries_on_disk == u16::MAX
        || eocd_total_entries == u16::MAX
        || eocd_cd_size == u32::MAX
        || eocd_cd_offset == u32::MAX;

    if !may_be_zip64
        && (eocd_disk_number != 0
            || eocd_disk_with_cd != 0
            || eocd_entries_on_disk != eocd_total_entries)
    {
        return Err(ContractError::InvalidArchive(
            "multi-disk ZIP archives are forbidden".to_owned(),
        ));
    }

    let mut loc_buf = [0u8; 20];
    let has_locator = if eocd_offset >= 20 {
        reader
            .seek(SeekFrom::Start(eocd_offset - 20))
            .map_err(|e| {
                ContractError::InvalidArchive(format!("seek zip64 locator failed: {e}"))
            })?;
        reader.read_exact(&mut loc_buf).map_err(|e| {
            ContractError::InvalidArchive(format!("read zip64 locator failed: {e}"))
        })?;
        &loc_buf[0..4] == b"PK\x06\x07"
    } else {
        false
    };

    let (entry_count, cd_size, cd_offset, cd_end) = if may_be_zip64 || has_locator {
        if !has_locator {
            return Err(ContractError::InvalidArchive(
                "Zip64 EOCD sentinel without Zip64 EOCD locator".to_owned(),
            ));
        }
        let locator_offset = eocd_offset - 20;
        let loc_disk_with_cd = read_u32_le(&loc_buf[4..8]);
        let eocd64_offset = read_u64_le(&loc_buf[8..16]);
        let loc_total_disks = read_u32_le(&loc_buf[16..20]);
        if loc_disk_with_cd != 0 || loc_total_disks != 1 {
            return Err(ContractError::InvalidArchive(
                "multi-disk Zip64 archives are forbidden".to_owned(),
            ));
        }
        if eocd64_offset >= locator_offset || locator_offset - eocd64_offset < 56 {
            return Err(ContractError::InvalidArchive(
                "invalid Zip64 EOCD offset".to_owned(),
            ));
        }

        let mut z64 = [0u8; 56];
        reader
            .seek(SeekFrom::Start(eocd64_offset))
            .map_err(|e| ContractError::InvalidArchive(format!("seek zip64 EOCD failed: {e}")))?;
        reader
            .read_exact(&mut z64)
            .map_err(|e| ContractError::InvalidArchive(format!("read zip64 EOCD failed: {e}")))?;
        if &z64[0..4] != b"PK\x06\x06" {
            return Err(ContractError::InvalidArchive(
                "invalid Zip64 EOCD signature".to_owned(),
            ));
        }
        let record_size = read_u64_le(&z64[4..12]);
        if record_size < 44
            || eocd64_offset
                .checked_add(12)
                .and_then(|v| v.checked_add(record_size))
                != Some(locator_offset)
        {
            return Err(ContractError::InvalidArchive(
                "Zip64 EOCD does not strictly abut Zip64 locator".to_owned(),
            ));
        }
        let z64_disk_number = read_u32_le(&z64[16..20]);
        let z64_disk_with_cd = read_u32_le(&z64[20..24]);
        let z64_entries_on_disk = read_u64_le(&z64[24..32]);
        let z64_total_entries = read_u64_le(&z64[32..40]);
        let z64_cd_size = read_u64_le(&z64[40..48]);
        let z64_cd_offset = read_u64_le(&z64[48..56]);

        if z64_disk_number != 0 || z64_disk_with_cd != 0 || z64_entries_on_disk != z64_total_entries
        {
            return Err(ContractError::InvalidArchive(
                "multi-disk Zip64 EOCD is forbidden".to_owned(),
            ));
        }
        if (eocd_disk_number != u16::MAX && eocd_disk_number != 0)
            || (eocd_disk_with_cd != u16::MAX && eocd_disk_with_cd != 0)
            || (eocd_total_entries != u16::MAX
                && u64::from(eocd_total_entries) != z64_total_entries)
            || (eocd_entries_on_disk != u16::MAX
                && u64::from(eocd_entries_on_disk) != z64_entries_on_disk)
            || (eocd_cd_size != u32::MAX && u64::from(eocd_cd_size) != z64_cd_size)
            || (eocd_cd_offset != u32::MAX && u64::from(eocd_cd_offset) != z64_cd_offset)
        {
            return Err(ContractError::InvalidArchive(
                "EOCD32 fields disagree with Zip64 EOCD".to_owned(),
            ));
        }

        (z64_total_entries, z64_cd_size, z64_cd_offset, eocd64_offset)
    } else {
        (
            u64::from(eocd_total_entries),
            u64::from(eocd_cd_size),
            u64::from(eocd_cd_offset),
            eocd_offset,
        )
    };

    if entry_count > MAX_ENTRY_COUNT as u64 {
        return Err(ContractError::PackageLimitExceeded {
            limit: "ENTRY_COUNT_EXCEEDED",
            detail: format!("entry count {entry_count} exceeds {MAX_ENTRY_COUNT}"),
        });
    }

    if cd_offset.checked_add(cd_size) != Some(cd_end) {
        return Err(ContractError::InvalidArchive(
            "central directory does not abut EOCD or has invalid offset/size".to_owned(),
        ));
    }

    let cd_size_usize = usize::try_from(cd_size)
        .map_err(|_| ContractError::InvalidArchive("central directory size overflow".to_owned()))?;
    let mut cd_buf = vec![0u8; cd_size_usize];
    reader.seek(SeekFrom::Start(cd_offset)).map_err(|e| {
        ContractError::InvalidArchive(format!("seek central directory failed: {e}"))
    })?;
    reader.read_exact(&mut cd_buf).map_err(|e| {
        ContractError::InvalidArchive(format!("read central directory failed: {e}"))
    })?;

    struct RawCdfh {
        name: String,
        name_raw: Vec<u8>,
        flags: u16,
        compression: ZipCompressionMethod,
        crc32: u32,
        compressed_size: u64,
        uncompressed_size: u64,
        local_header_offset: u64,
    }

    let mut parsed_cd = Vec::with_capacity(entry_count as usize);
    let mut prev_path: Option<String> = None;
    let mut lower_seen = HashSet::new();
    let mut cursor = 0usize;

    while cursor < cd_buf.len() {
        if parsed_cd.len() >= MAX_ENTRY_COUNT {
            return Err(ContractError::PackageLimitExceeded {
                limit: "ENTRY_COUNT_EXCEEDED",
                detail: format!("central directory entry count exceeds {MAX_ENTRY_COUNT}"),
            });
        }
        if cd_buf.len() - cursor < 46 {
            return Err(ContractError::InvalidArchive(
                "truncated central directory header".to_owned(),
            ));
        }
        if &cd_buf[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err(ContractError::InvalidArchive(
                "invalid central directory header signature".to_owned(),
            ));
        }

        let version_made_by = read_u16_le(&cd_buf[cursor + 4..cursor + 6]);
        let flags = read_u16_le(&cd_buf[cursor + 8..cursor + 10]);
        let compression_code = read_u16_le(&cd_buf[cursor + 10..cursor + 12]);
        let crc32 = read_u32_le(&cd_buf[cursor + 16..cursor + 20]);
        let compressed_size_32 = read_u32_le(&cd_buf[cursor + 20..cursor + 24]);
        let uncompressed_size_32 = read_u32_le(&cd_buf[cursor + 24..cursor + 28]);
        let name_len = read_u16_le(&cd_buf[cursor + 28..cursor + 30]) as usize;
        let extra_len = read_u16_le(&cd_buf[cursor + 30..cursor + 32]) as usize;
        let comment_len = read_u16_le(&cd_buf[cursor + 32..cursor + 34]) as usize;
        let disk_start_16 = read_u16_le(&cd_buf[cursor + 34..cursor + 36]);
        let external_attr = read_u32_le(&cd_buf[cursor + 38..cursor + 42]);
        let local_header_offset_32 = read_u32_le(&cd_buf[cursor + 42..cursor + 46]);

        let var_start = cursor + 46;
        let var_total = name_len
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| {
                ContractError::InvalidArchive("central directory field length overflow".to_owned())
            })?;
        if cd_buf.len() - var_start < var_total {
            return Err(ContractError::InvalidArchive(
                "truncated central directory variable fields".to_owned(),
            ));
        }
        let name_raw = &cd_buf[var_start..var_start + name_len];
        let extra_raw = &cd_buf[var_start + name_len..var_start + name_len + extra_len];
        cursor = var_start + var_total;

        if (flags & 0x0001) != 0 || (flags & 0x0040) != 0 {
            return Err(ContractError::InvalidArchive(
                "encrypted ZIP entries are forbidden".to_owned(),
            ));
        }
        if (flags & 0x0020) != 0 || (flags & 0x2000) != 0 {
            return Err(ContractError::InvalidArchive(
                "patched or masked ZIP entries are forbidden".to_owned(),
            ));
        }

        let compression = match compression_code {
            0 => ZipCompressionMethod::Stored,
            8 => ZipCompressionMethod::Deflated,
            other => {
                return Err(ContractError::InvalidArchive(format!(
                    "unsupported compression method {other}"
                )));
            }
        };

        let need_uncompressed = uncompressed_size_32 == u32::MAX;
        let need_compressed = compressed_size_32 == u32::MAX;
        let need_offset = local_header_offset_32 == u32::MAX;
        let need_disk_start = disk_start_16 == u16::MAX;
        let parsed_extra = parse_extra_fields(
            extra_raw,
            need_uncompressed,
            need_compressed,
            need_offset,
            need_disk_start,
            false,
        )?;

        let disk_start = parsed_extra.disk_start.unwrap_or(u32::from(disk_start_16));
        if disk_start != 0 {
            return Err(ContractError::InvalidArchive(
                "multi-disk central directory entry is forbidden".to_owned(),
            ));
        }

        let uncompressed_size = parsed_extra
            .uncompressed_size
            .unwrap_or_else(|| u64::from(uncompressed_size_32));
        let compressed_size = parsed_extra
            .compressed_size
            .unwrap_or_else(|| u64::from(compressed_size_32));
        let local_header_offset = parsed_extra
            .local_header_offset
            .unwrap_or_else(|| u64::from(local_header_offset_32));

        let name = std::str::from_utf8(name_raw)
            .map_err(|e| ContractError::InvalidMemberPath {
                path: String::from_utf8_lossy(name_raw).into_owned(),
                reason: format!("invalid UTF-8 member filename: {e}"),
            })?
            .to_owned();

        let host_os = version_made_by >> 8;
        if name.ends_with('/') {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: "directory entries are forbidden in .deskpkg".to_owned(),
            });
        }
        if matches!(host_os, 0 | 10 | 11 | 14) && (external_attr & 0x10) != 0 {
            return Err(ContractError::InvalidMemberPath {
                path: name,
                reason: "DOS directory entries are forbidden in .deskpkg".to_owned(),
            });
        }
        let mode = external_attr >> 16;
        if host_os == 3 || host_os == 19 || mode != 0 {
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

        parsed_cd.push(RawCdfh {
            name,
            name_raw: name_raw.to_vec(),
            flags,
            compression,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
    }

    if parsed_cd.len() as u64 != entry_count {
        return Err(ContractError::InvalidArchive(format!(
            "EOCD entry count ({entry_count}) does not match central directory entries ({})",
            parsed_cd.len()
        )));
    }

    // Validate Local File Headers in ascending offset order, ensuring zero overlaps,
    // zero prepended junk, and zero unverified/unlisted local entries in gaps.
    let mut order: Vec<usize> = (0..parsed_cd.len()).collect();
    order.sort_by_key(|&idx| parsed_cd[idx].local_header_offset);

    let mut data_starts = vec![0u64; parsed_cd.len()];
    let mut min_next_offset = 0u64;

    for (pos_idx, &cd_idx) in order.iter().enumerate() {
        let entry = &parsed_cd[cd_idx];
        if entry.local_header_offset < min_next_offset {
            return Err(ContractError::InvalidArchive(format!(
                "overlapping ZIP entry '{}' at offset {} (previous ended at {min_next_offset})",
                entry.name, entry.local_header_offset
            )));
        }
        if pos_idx == 0 && entry.local_header_offset > 0 {
            return Err(ContractError::InvalidArchive(format!(
                "prepended bytes before first ZIP local header (archive_offset = {})",
                entry.local_header_offset
            )));
        }
        if entry.local_header_offset > min_next_offset {
            if gap_contains_lfh(reader, min_next_offset, entry.local_header_offset)? {
                return Err(ContractError::InvalidArchive(
                    "unlisted local file header found in ZIP gap".to_owned(),
                ));
            }
            return Err(ContractError::InvalidArchive(format!(
                "unexpected gap bytes [{min_next_offset}..{}) between ZIP entries",
                entry.local_header_offset
            )));
        }

        let lfh_end = entry
            .local_header_offset
            .checked_add(30)
            .ok_or_else(|| ContractError::InvalidArchive("LFH offset overflow".to_owned()))?;
        if lfh_end > cd_offset {
            return Err(ContractError::InvalidArchive(format!(
                "truncated LFH for '{}'",
                entry.name
            )));
        }

        let mut lfh = [0u8; 30];
        reader
            .seek(SeekFrom::Start(entry.local_header_offset))
            .map_err(|e| ContractError::InvalidArchive(format!("seek LFH failed: {e}")))?;
        reader
            .read_exact(&mut lfh)
            .map_err(|e| ContractError::InvalidArchive(format!("read LFH failed: {e}")))?;

        if &lfh[0..4] != b"PK\x03\x04" {
            return Err(ContractError::InvalidArchive(format!(
                "invalid LFH signature for '{}'",
                entry.name
            )));
        }

        let lfh_flags = read_u16_le(&lfh[6..8]);
        let lfh_comp = read_u16_le(&lfh[8..10]);
        let lfh_crc = read_u32_le(&lfh[14..18]);
        let lfh_comp_32 = read_u32_le(&lfh[18..22]);
        let lfh_uncomp_32 = read_u32_le(&lfh[22..26]);
        let lfh_name_len = read_u16_le(&lfh[26..28]) as usize;
        let lfh_extra_len = read_u16_le(&lfh[28..30]) as usize;

        if lfh_flags != entry.flags {
            return Err(ContractError::InvalidArchive(format!(
                "LFH flags mismatch for '{}'",
                entry.name
            )));
        }
        let expected_comp_code = match entry.compression {
            ZipCompressionMethod::Stored => 0,
            ZipCompressionMethod::Deflated => 8,
        };
        if lfh_comp != expected_comp_code {
            return Err(ContractError::InvalidArchive(format!(
                "LFH compression method mismatch for '{}'",
                entry.name
            )));
        }

        let data_start = lfh_end
            .checked_add(lfh_name_len as u64)
            .and_then(|v| v.checked_add(lfh_extra_len as u64))
            .ok_or_else(|| ContractError::InvalidArchive("LFH data_start overflow".to_owned()))?;
        if data_start > cd_offset {
            return Err(ContractError::InvalidArchive(format!(
                "LFH variable header extends past central directory for '{}'",
                entry.name
            )));
        }

        let mut lfh_var = vec![0u8; lfh_name_len + lfh_extra_len];
        reader
            .read_exact(&mut lfh_var)
            .map_err(|e| ContractError::InvalidArchive(format!("read LFH var failed: {e}")))?;
        let lfh_name_raw = &lfh_var[..lfh_name_len];
        let lfh_extra_raw = &lfh_var[lfh_name_len..];

        if lfh_name_raw != entry.name_raw.as_slice() {
            return Err(ContractError::InvalidArchive(format!(
                "LFH filename mismatch vs central directory for '{}'",
                entry.name
            )));
        }

        let parsed_lfh_extra = parse_extra_fields(
            lfh_extra_raw,
            lfh_uncomp_32 == u32::MAX,
            lfh_comp_32 == u32::MAX,
            false,
            false,
            true,
        )?;
        let lfh_comp_size = parsed_lfh_extra
            .compressed_size
            .unwrap_or_else(|| u64::from(lfh_comp_32));
        let lfh_uncomp_size = parsed_lfh_extra
            .uncompressed_size
            .unwrap_or_else(|| u64::from(lfh_uncomp_32));

        let data_end = data_start
            .checked_add(entry.compressed_size)
            .ok_or_else(|| ContractError::InvalidArchive("data_end overflow".to_owned()))?;
        if data_end > cd_offset {
            return Err(ContractError::InvalidArchive(format!(
                "entry '{}' data extends past central directory",
                entry.name
            )));
        }

        let has_data_desc = (entry.flags & 0x0008) != 0;
        if !has_data_desc {
            if lfh_crc != entry.crc32
                || lfh_comp_size != entry.compressed_size
                || lfh_uncomp_size != entry.uncompressed_size
            {
                return Err(ContractError::InvalidArchive(format!(
                    "LFH size/CRC mismatch vs central directory for '{}'",
                    entry.name
                )));
            }
            min_next_offset = data_end;
        } else {
            if (lfh_crc != 0 && lfh_crc != entry.crc32)
                || (lfh_comp_size != 0 && lfh_comp_size != entry.compressed_size)
                || (lfh_uncomp_size != 0 && lfh_uncomp_size != entry.uncompressed_size)
            {
                return Err(ContractError::InvalidArchive(format!(
                    "LFH non-zero descriptor fields mismatch CDFH for '{}'",
                    entry.name
                )));
            }
            let avail = cd_offset - data_end;
            let z64_dd = parsed_lfh_extra.has_zip64;
            let (raw_len, sig_len) = if z64_dd {
                (20u64, 24u64)
            } else {
                (12u64, 16u64)
            };
            if avail < raw_len {
                return Err(ContractError::InvalidArchive(format!(
                    "missing data descriptor for '{}'",
                    entry.name
                )));
            }
            let read_len = usize::try_from(avail.min(sig_len)).unwrap_or(24);
            let mut dd = [0u8; 24];
            reader.seek(SeekFrom::Start(data_end)).map_err(|e| {
                ContractError::InvalidArchive(format!("seek descriptor failed: {e}"))
            })?;
            reader.read_exact(&mut dd[..read_len]).map_err(|e| {
                ContractError::InvalidArchive(format!("read descriptor failed: {e}"))
            })?;

            let (desc_len, off) = if read_len as u64 >= sig_len && &dd[0..4] == b"PK\x07\x08" {
                (sig_len, 4usize)
            } else {
                (raw_len, 0usize)
            };
            let dd_crc = read_u32_le(&dd[off..off + 4]);
            let (dd_comp, dd_uncomp) = if z64_dd {
                (
                    read_u64_le(&dd[off + 4..off + 12]),
                    read_u64_le(&dd[off + 12..off + 20]),
                )
            } else {
                (
                    u64::from(read_u32_le(&dd[off + 4..off + 8])),
                    u64::from(read_u32_le(&dd[off + 8..off + 12])),
                )
            };
            if dd_crc != entry.crc32
                || dd_comp != entry.compressed_size
                || dd_uncomp != entry.uncompressed_size
            {
                return Err(ContractError::InvalidArchive(format!(
                    "data descriptor mismatch vs central directory for '{}'",
                    entry.name
                )));
            }
            min_next_offset = data_end + desc_len;
        }

        data_starts[cd_idx] = data_start;
    }

    if min_next_offset < cd_offset {
        if gap_contains_lfh(reader, min_next_offset, cd_offset)? {
            return Err(ContractError::InvalidArchive(
                "unlisted local file header found before central directory".to_owned(),
            ));
        }
        return Err(ContractError::InvalidArchive(format!(
            "unexpected trailing gap bytes [{min_next_offset}..{cd_offset}) before central directory"
        )));
    }

    let entries = parsed_cd
        .into_iter()
        .enumerate()
        .map(|(idx, e)| StrictZipEntry {
            name: e.name,
            compression: e.compression,
            crc32: e.crc32,
            compressed_size: e.compressed_size,
            uncompressed_size: e.uncompressed_size,
            data_start: data_starts[idx],
        })
        .collect();

    Ok(StrictZipArchive {
        total_zip_bytes,
        entries,
    })
}
