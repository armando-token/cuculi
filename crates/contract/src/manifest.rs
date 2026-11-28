use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ContractError;
use crate::json_jcs::{canonicalize_jcs_bytes, parse_strict_json, strict_to_serde_value};
use crate::package::{MAX_MEMBER_EXPANDED_BYTES, MAX_TOTAL_EXPANDED_BYTES};
use crate::signing::is_lowercase_hex;

pub const PACKAGE_FORMAT_VERSION: u32 = 1;
pub const PACKAGE_SDK_MAJOR: u32 = 1;

pub const ENVELOPE_MANIFEST_PATH: &str = "manifest.json";
pub const ENVELOPE_PUBKEY_PATH: &str = "META-INF/publisher.pub";
pub const ENVELOPE_SIGNATURE_PATH: &str = "META-INF/signature.ed25519";

const DISALLOWED_EXTENSIONS: &[&str] = &[
    ".zip", ".deskpkg", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".oap", ".gapp",
    ".genapp", ".dylib", ".so", ".dll", ".node", ".wasm", ".a", ".o", ".exe", ".bin", ".class",
    ".pyc", ".dmg", ".pkg", ".app", ".msi", ".sh", ".command", ".bat", ".ps1", ".svg", ".sql",
    ".sqlite", ".db",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageManifest {
    pub format: u32,
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub host_range: String,
    pub sdk_major: u32,
    pub entry: String,
    pub publisher_key_id: String,
    pub data: DataCompatibility,
    pub capabilities: Vec<Capability>,
    pub files: Vec<ManifestFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DataCompatibility {
    pub family: String,
    pub min_read: u32,
    pub write_version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Capability {
    #[serde(rename = "records.read")]
    RecordsRead,
    #[serde(rename = "records.write")]
    RecordsWrite,
    #[serde(rename = "file.import")]
    FileImport,
    #[serde(rename = "file.export")]
    FileExport,
    #[serde(rename = "ai.suggest")]
    AiSuggest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestFileEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Parses a SemVer range string supporting both space-separated (`>=0.1.0 <0.2.0`)
/// and comma-separated (`>=0.1.0, <0.2.0`) comparator lists.
pub fn parse_host_range(input: &str) -> Result<semver::VersionReq, ContractError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ContractError::InvalidManifest(
            "hostRange cannot be empty".to_owned(),
        ));
    }
    if trimmed.contains("||") {
        return Err(ContractError::InvalidManifest(
            "hostRange does not allow '||' union syntax in alpha v1".to_owned(),
        ));
    }

    let raw_tokens: Vec<&str> = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .collect();
    if raw_tokens.is_empty() {
        return Err(ContractError::InvalidManifest(
            "hostRange must contain at least one comparator".to_owned(),
        ));
    }

    let mut comparators = Vec::new();
    let mut i = 0;
    while i < raw_tokens.len() {
        let tok = raw_tokens[i];
        let joined: String;
        let comp_str = if matches!(tok, ">=" | "<=" | ">" | "<" | "=" | "^" | "~") {
            if i + 1 >= raw_tokens.len() {
                return Err(ContractError::InvalidManifest(format!(
                    "dangling operator '{tok}' in hostRange"
                )));
            }
            joined = format!("{tok}{}", raw_tokens[i + 1]);
            i += 2;
            joined.as_str()
        } else {
            i += 1;
            tok
        };

        let comp = semver::Comparator::parse(comp_str).map_err(|e| {
            ContractError::InvalidManifest(format!(
                "invalid hostRange comparator '{comp_str}': {e}"
            ))
        })?;
        comparators.push(comp);
    }

    Ok(semver::VersionReq { comparators })
}

pub fn is_envelope_path(path: &str) -> bool {
    matches!(
        path,
        ENVELOPE_MANIFEST_PATH | ENVELOPE_PUBKEY_PATH | ENVELOPE_SIGNATURE_PATH
    )
}

pub fn validate_member_path_syntax(path: &str) -> Result<(), ContractError> {
    if path.is_empty() {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "empty path".to_owned(),
        });
    }
    if !path.is_ascii() {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "non-ASCII characters in path".to_owned(),
        });
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "control characters in path".to_owned(),
        });
    }
    if path.contains('\\') {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "backslash separator is forbidden".to_owned(),
        });
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "leading or trailing slash is forbidden".to_owned(),
        });
    }
    if path.contains(':') {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "colon / drive-letter syntax is forbidden".to_owned(),
        });
    }

    for seg in path.split('/') {
        if seg.is_empty() {
            return Err(ContractError::InvalidMemberPath {
                path: path.to_owned(),
                reason: "empty path segment '//'".to_owned(),
            });
        }
        if seg == "." || seg == ".." {
            return Err(ContractError::InvalidMemberPath {
                path: path.to_owned(),
                reason: "'.' and '..' segments are forbidden".to_owned(),
            });
        }
        if seg.starts_with('.') {
            return Err(ContractError::InvalidMemberPath {
                path: path.to_owned(),
                reason: "hidden dotfiles and AppleDouble ('._*') files are forbidden".to_owned(),
            });
        }
        let lower = seg.to_ascii_lowercase();
        if matches!(lower.as_str(), "__macosx" | "thumbs.db" | "desktop.ini") {
            return Err(ContractError::InvalidMemberPath {
                path: path.to_owned(),
                reason: format!("OS metadata entry '{seg}' is forbidden"),
            });
        }
    }

    Ok(())
}

pub fn validate_allowed_payload_path(path: &str) -> Result<(), ContractError> {
    validate_member_path_syntax(path)?;

    if is_envelope_path(path) || path.starts_with("META-INF/") {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "envelope/META-INF paths must not appear in manifest.files".to_owned(),
        });
    }

    let lower = path.to_ascii_lowercase();
    for ext in DISALLOWED_EXTENSIONS {
        if lower.ends_with(ext) {
            return Err(ContractError::DisallowedContent {
                path: path.to_owned(),
                reason: format!("disallowed file extension '{ext}'"),
            });
        }
    }

    if path == "sbom.cdx.json" || path == "schema/records.json" {
        return Ok(());
    }

    if path.starts_with("schema/") {
        return Err(ContractError::InvalidMemberPath {
            path: path.to_owned(),
            reason: "only schema/records.json is allowlisted under schema/".to_owned(),
        });
    }

    if path.starts_with("app/") {
        if has_any_ext(
            &lower,
            &[
                ".html", ".js", ".mjs", ".css", ".json", ".png", ".jpg", ".jpeg", ".webp", ".txt",
                ".woff2",
            ],
        ) {
            return Ok(());
        }
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "unallowlisted media type under app/".to_owned(),
        });
    }

    if path.starts_with("assets/") {
        if has_any_ext(&lower, &[".png", ".jpg", ".jpeg", ".webp"]) {
            return Ok(());
        }
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "only raster images (.png, .jpg, .jpeg, .webp) are allowlisted under assets/"
                .to_owned(),
        });
    }

    if path.starts_with("notices/") {
        if has_any_ext(&lower, &[".txt", ".md", ".json"]) {
            return Ok(());
        }
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "unallowlisted file type under notices/".to_owned(),
        });
    }

    if path.starts_with("src/") {
        if has_any_ext(
            &lower,
            &[
                ".ts", ".tsx", ".js", ".jsx", ".css", ".html", ".json", ".md", ".txt",
            ],
        ) {
            return Ok(());
        }
        return Err(ContractError::DisallowedContent {
            path: path.to_owned(),
            reason: "unallowlisted file type under src/".to_owned(),
        });
    }

    Err(ContractError::InvalidMemberPath {
        path: path.to_owned(),
        reason: "path is outside the .deskpkg allowlist".to_owned(),
    })
}

fn has_any_ext(lower: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| lower.ends_with(ext))
}

impl PackageManifest {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.format != PACKAGE_FORMAT_VERSION {
            return Err(ContractError::UnsupportedPackageFormat {
                expected: PACKAGE_FORMAT_VERSION,
                actual: self.format,
            });
        }
        if self.sdk_major != PACKAGE_SDK_MAJOR {
            return Err(ContractError::UnsupportedSdkMajor {
                expected: PACKAGE_SDK_MAJOR,
                actual: self.sdk_major,
            });
        }

        let parsed_uuid = Uuid::parse_str(&self.app_id)
            .map_err(|e| ContractError::InvalidManifest(format!("invalid appId UUID: {e}")))?;
        if self.app_id != parsed_uuid.hyphenated().to_string() {
            return Err(ContractError::InvalidManifest(
                "appId must be canonical lowercase hyphenated UUID".to_owned(),
            ));
        }

        if self.name.is_empty()
            || self.name.trim() != self.name
            || self.name.chars().count() > 128
            || self.name.chars().any(char::is_control)
        {
            return Err(ContractError::InvalidManifest(
                "name must be a trimmed non-empty string (1..=128 chars, no control chars)"
                    .to_owned(),
            ));
        }

        semver::Version::parse(&self.version).map_err(|e| {
            ContractError::InvalidManifest(format!(
                "invalid version SemVer '{}': {e}",
                self.version
            ))
        })?;

        let _ = parse_host_range(&self.host_range)?;

        validate_allowed_payload_path(&self.entry)?;
        if !self.entry.starts_with("app/") || !self.entry.ends_with(".html") {
            return Err(ContractError::InvalidManifest(format!(
                "entry '{}' must be an .html file under app/",
                self.entry
            )));
        }

        if !is_lowercase_hex(&self.publisher_key_id, 64) {
            return Err(ContractError::InvalidManifest(
                "publisherKeyId must be 64 lowercase hex characters".to_owned(),
            ));
        }

        if self.data.family.is_empty()
            || self.data.family.len() > 64
            || !self
                .data
                .family
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ContractError::InvalidManifest(
                "data.family must be 1..=64 ASCII alphanumeric/'-'/'_' characters".to_owned(),
            ));
        }
        if self.data.min_read < 1 {
            return Err(ContractError::InvalidManifest(
                "data.minRead must be >= 1".to_owned(),
            ));
        }
        if self.data.write_version < self.data.min_read {
            return Err(ContractError::InvalidManifest(format!(
                "data.writeVersion ({}) must be >= data.minRead ({})",
                self.data.write_version, self.data.min_read
            )));
        }

        let mut cap_set = HashSet::new();
        for cap in &self.capabilities {
            if !cap_set.insert(*cap) {
                return Err(ContractError::InvalidManifest(format!(
                    "duplicate capability in manifest: {cap:?}"
                )));
            }
        }

        if self.files.is_empty() {
            return Err(ContractError::InvalidManifest(
                "manifest.files must not be empty".to_owned(),
            ));
        }

        let mut prev_path: Option<&str> = None;
        let mut lower_seen = HashSet::new();
        let mut total_bytes: u64 = 0;
        let mut entry_found = false;

        for file in &self.files {
            validate_allowed_payload_path(&file.path)?;

            if let Some(prev) = prev_path
                && prev >= file.path.as_str()
            {
                return Err(ContractError::InvalidManifest(format!(
                    "manifest.files paths must be strictly sorted and unique ('{prev}' vs '{}')",
                    file.path
                )));
            }
            prev_path = Some(&file.path);

            if !lower_seen.insert(file.path.to_ascii_lowercase()) {
                return Err(ContractError::InvalidManifest(format!(
                    "case-insensitive path collision in manifest.files: '{}'",
                    file.path
                )));
            }

            if file.bytes > MAX_MEMBER_EXPANDED_BYTES {
                return Err(ContractError::PackageLimitExceeded {
                    limit: "MEMBER_SIZE_EXCEEDED",
                    detail: format!(
                        "manifest.files entry '{}' bytes {} exceeds {}",
                        file.path, file.bytes, MAX_MEMBER_EXPANDED_BYTES
                    ),
                });
            }
            total_bytes = total_bytes.saturating_add(file.bytes);
            if total_bytes > MAX_TOTAL_EXPANDED_BYTES {
                return Err(ContractError::PackageLimitExceeded {
                    limit: "TOTAL_EXPANDED_SIZE_EXCEEDED",
                    detail: format!(
                        "manifest.files total bytes {total_bytes} exceeds {MAX_TOTAL_EXPANDED_BYTES}"
                    ),
                });
            }

            if !is_lowercase_hex(&file.sha256, 64) {
                return Err(ContractError::InvalidManifest(format!(
                    "manifest.files entry '{}' sha256 must be 64 lowercase hex characters",
                    file.path
                )));
            }

            if file.path == self.entry {
                entry_found = true;
            }
        }

        if !entry_found {
            return Err(ContractError::InvalidManifest(format!(
                "manifest entry '{}' is not listed in manifest.files",
                self.entry
            )));
        }

        Ok(())
    }
}

pub fn parse_and_validate_manifest(
    raw_json: &str,
) -> Result<(PackageManifest, Vec<u8>), ContractError> {
    let strict = parse_strict_json(raw_json)?;
    let canonical_bytes = canonicalize_jcs_bytes(&strict)?;
    let serde_val = strict_to_serde_value(&strict)?;

    // Detect explicit version mismatches cleanly before generic serde deserialization errors
    if let Some(obj) = serde_val.as_object() {
        if let Some(fmt_val) = obj.get("format")
            && let Some(actual) = fmt_val.as_u64()
            && actual != u64::from(PACKAGE_FORMAT_VERSION)
        {
            return Err(ContractError::UnsupportedPackageFormat {
                expected: PACKAGE_FORMAT_VERSION,
                actual: u32::try_from(actual).unwrap_or(u32::MAX),
            });
        }
        if let Some(sdk_val) = obj.get("sdkMajor")
            && let Some(actual) = sdk_val.as_u64()
            && actual != u64::from(PACKAGE_SDK_MAJOR)
        {
            return Err(ContractError::UnsupportedSdkMajor {
                expected: PACKAGE_SDK_MAJOR,
                actual: u32::try_from(actual).unwrap_or(u32::MAX),
            });
        }
    }

    let manifest: PackageManifest = serde_json::from_value(serde_val)
        .map_err(|e| ContractError::InvalidManifest(e.to_string()))?;
    manifest.validate()?;
    Ok((manifest, canonical_bytes))
}
