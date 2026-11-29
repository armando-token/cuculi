use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use antropic_contract::{
    AppSpecV1, PackageManifest, VerifiedPackage, parse_and_validate_app_spec,
    parse_and_validate_manifest, read_and_verify_deskpkg_file, sha256_hex,
};
use thiserror::Error;

pub const FALLBACK_INDEX_HTML: &[u8] =
    include_bytes!("../../../../packages/renderer/dist/index.html");
pub const FALLBACK_INDEX_JS: &[u8] =
    include_bytes!("../../../../packages/renderer/dist/assets/index.js");
pub const FALLBACK_STYLE_CSS: &[u8] =
    include_bytes!("../../../../packages/renderer/dist/assets/style.css");
pub const DEFAULT_SPEC_JSON: &str =
    include_str!("../../../../templates/csv-review/v1.0.0/app/spec.json");

pub const GUEST_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

#[derive(Debug, Error)]
pub enum AssetError {
    #[error("forbidden asset path: {0}")]
    Forbidden(String),
    #[error("asset not found: {0}")]
    NotFound(String),
    #[error("invalid package or candidate: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone)]
pub enum GuestAssetSource {
    VersionDir {
        root: PathBuf,
        title: String,
        spec_json: String,
        allowed_files: Option<HashSet<String>>,
    },
    Deskpkg {
        title: String,
        spec_json: String,
        files: BTreeMap<String, Vec<u8>>,
    },
    CandidateDir {
        root: PathBuf,
        title: String,
        spec_json: String,
    },
    EmbeddedFallback {
        title: String,
        spec_json: String,
    },
}

impl GuestAssetSource {
    pub fn title(&self) -> &str {
        match self {
            Self::VersionDir { title, .. }
            | Self::Deskpkg { title, .. }
            | Self::CandidateDir { title, .. }
            | Self::EmbeddedFallback { title, .. } => title,
        }
    }

    pub fn spec_json(&self) -> &str {
        match self {
            Self::VersionDir { spec_json, .. }
            | Self::Deskpkg { spec_json, .. }
            | Self::CandidateDir { spec_json, .. }
            | Self::EmbeddedFallback { spec_json, .. } => spec_json,
        }
    }
}

pub fn load_installed_assets(
    version_dir: Option<&Path>,
    display_name: &str,
    _registry_spec_json: Option<&str>,
) -> Result<GuestAssetSource, AssetError> {
    let dir = version_dir.ok_or_else(|| {
        AssetError::NotFound("installed revision version directory is missing".to_owned())
    })?;

    if !dir.is_dir() {
        return Err(AssetError::NotFound(format!(
            "installed version directory '{}' does not exist",
            dir.display()
        )));
    }
    if !dir.join("app").join("index.html").is_file() {
        return Err(AssetError::NotFound(format!(
            "installed revision '{}' missing app/index.html",
            dir.display()
        )));
    }
    let manifest_path = dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(AssetError::NotFound(format!(
            "installed revision '{}' missing manifest.json",
            dir.display()
        )));
    }
    let manifest_raw = fs::read_to_string(&manifest_path)
        .map_err(|e| AssetError::Invalid(format!("failed reading manifest.json: {e}")))?;
    let (manifest, _): (PackageManifest, _) = parse_and_validate_manifest(&manifest_raw)
        .map_err(|e| AssetError::Invalid(format!("invalid manifest.json: {e}")))?;

    let spec_path = dir.join("app").join("spec.json");
    if !spec_path.is_file() {
        return Err(AssetError::NotFound(format!(
            "installed revision '{}' missing app/spec.json",
            dir.display()
        )));
    }
    let spec_raw = fs::read_to_string(&spec_path)
        .map_err(|e| AssetError::Invalid(format!("failed reading app/spec.json: {e}")))?;
    let spec_json = validate_or_default_spec(Some(&spec_raw))?;

    let mut allowed_files = HashSet::new();
    for entry in manifest.files {
        let bytes = read_regular_file_under_root(dir, &entry.path)?;
        let actual_digest = sha256_hex(&bytes);
        if actual_digest != entry.sha256 {
            return Err(AssetError::Invalid(format!(
                "installed asset '{}' digest mismatch: expected {}, got {}",
                entry.path, entry.sha256, actual_digest
            )));
        }
        allowed_files.insert(entry.path);
    }

    Ok(GuestAssetSource::VersionDir {
        root: dir.to_path_buf(),
        title: display_name.to_owned(),
        spec_json,
        allowed_files: Some(allowed_files),
    })
}

pub fn load_preview_candidate(candidate: &Path) -> Result<GuestAssetSource, AssetError> {
    if candidate.is_file() {
        let verified: VerifiedPackage = read_and_verify_deskpkg_file(candidate)
            .map_err(|e| AssetError::Invalid(format!("invalid .deskpkg candidate: {e}")))?;
        let spec_bytes = verified
            .files
            .get("app/spec.json")
            .ok_or_else(|| AssetError::Invalid("package missing app/spec.json".to_owned()))?;
        let spec_str = std::str::from_utf8(spec_bytes)
            .map_err(|e| AssetError::Invalid(format!("app/spec.json not UTF-8: {e}")))?;
        let _spec: AppSpecV1 = parse_and_validate_app_spec(spec_str)
            .map_err(|e| AssetError::Invalid(format!("invalid app/spec.json: {e}")))?;
        return Ok(GuestAssetSource::Deskpkg {
            title: format!("{} (Preview)", verified.manifest.name),
            spec_json: spec_str.to_owned(),
            files: verified.files,
        });
    }

    if candidate.is_dir() {
        let resolved_root = if candidate.join("app").join("index.html").is_file() {
            candidate.to_path_buf()
        } else if candidate
            .join("v1.1.0")
            .join("app")
            .join("index.html")
            .is_file()
        {
            candidate.join("v1.1.0")
        } else if candidate
            .join("v1.0.0")
            .join("app")
            .join("index.html")
            .is_file()
        {
            candidate.join("v1.0.0")
        } else {
            return Ok(GuestAssetSource::EmbeddedFallback {
                title: "Draft Preview".to_owned(),
                spec_json: validate_or_default_spec(None)?,
            });
        };

        let spec_path = resolved_root.join("app").join("spec.json");
        let spec_json = if spec_path.is_file() {
            let raw = fs::read_to_string(&spec_path)
                .map_err(|e| AssetError::Invalid(format!("failed reading spec.json: {e}")))?;
            validate_or_default_spec(Some(&raw))?
        } else {
            validate_or_default_spec(None)?
        };

        return Ok(GuestAssetSource::CandidateDir {
            root: resolved_root,
            title: "Draft Preview".to_owned(),
            spec_json,
        });
    }

    Err(AssetError::NotFound(format!(
        "preview candidate '{}' does not exist",
        candidate.display()
    )))
}

fn validate_or_default_spec(raw: Option<&str>) -> Result<String, AssetError> {
    let candidate = raw.unwrap_or(DEFAULT_SPEC_JSON);
    let _parsed = parse_and_validate_app_spec(candidate)
        .map_err(|e| AssetError::Invalid(format!("invalid AppSpec: {e}")))?;
    Ok(candidate.to_owned())
}

pub fn normalize_guest_rel_path(raw_path: &str) -> Result<String, AssetError> {
    let stripped_query = raw_path.split(['?', '#']).next().unwrap_or("");
    let lower = stripped_query.to_ascii_lowercase();
    if stripped_query.contains('\\')
        || stripped_query.contains('\0')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(AssetError::Forbidden(format!(
            "disallowed characters or encoding in asset path '{raw_path}'"
        )));
    }

    let trimmed = stripped_query.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    let rel_path = Path::new(rel);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == "." || s == ".." || s.starts_with('.') {
                    return Err(AssetError::Forbidden(format!(
                        "hidden or traversal segment in asset path '{raw_path}'"
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AssetError::Forbidden(format!(
                    "path traversal rejected for '{raw_path}'"
                )));
            }
        }
    }

    // Map web paths (/index.html, /assets/index.js, /spec.json) into package-relative app/... paths.
    let pkg_rel = if rel.starts_with("app/") || rel.starts_with("assets/icon") {
        rel.to_owned()
    } else {
        format!("app/{rel}")
    };

    Ok(pkg_rel)
}

pub fn resolve_guest_asset(
    source: &GuestAssetSource,
    raw_path: &str,
) -> Result<(Vec<u8>, &'static str), AssetError> {
    let pkg_rel = normalize_guest_rel_path(raw_path)?;
    let mime = mime_type_for_path(&pkg_rel);

    match source {
        GuestAssetSource::Deskpkg { files, .. } => {
            if let Some(bytes) = files.get(&pkg_rel) {
                return Ok((bytes.clone(), mime));
            }
            Err(AssetError::NotFound(pkg_rel))
        }
        GuestAssetSource::VersionDir {
            root,
            allowed_files,
            ..
        } => {
            if let Some(allow) = allowed_files
                && !allow.contains(&pkg_rel)
            {
                return Err(AssetError::Forbidden(format!(
                    "unlisted package file '{pkg_rel}'"
                )));
            }
            let bytes = read_regular_file_under_root(root, &pkg_rel)?;
            Ok((bytes, mime))
        }
        GuestAssetSource::CandidateDir { root, .. } => {
            let bytes = read_regular_file_under_root(root, &pkg_rel)?;
            Ok((bytes, mime))
        }
        GuestAssetSource::EmbeddedFallback { spec_json, .. } => match pkg_rel.as_str() {
            "app/index.html" => Ok((FALLBACK_INDEX_HTML.to_vec(), "text/html; charset=utf-8")),
            "app/assets/index.js" => Ok((
                FALLBACK_INDEX_JS.to_vec(),
                "application/javascript; charset=utf-8",
            )),
            "app/assets/style.css" => Ok((FALLBACK_STYLE_CSS.to_vec(), "text/css; charset=utf-8")),
            "app/spec.json" => Ok((
                spec_json.as_bytes().to_vec(),
                "application/json; charset=utf-8",
            )),
            _ => Err(AssetError::NotFound(pkg_rel)),
        },
    }
}

fn read_regular_file_under_root(root: &Path, pkg_rel: &str) -> Result<Vec<u8>, AssetError> {
    let mut cur = root.to_path_buf();
    for seg in pkg_rel.split('/') {
        cur.push(seg);
        let meta =
            fs::symlink_metadata(&cur).map_err(|_| AssetError::NotFound(pkg_rel.to_owned()))?;
        if meta.file_type().is_symlink() {
            return Err(AssetError::Forbidden(format!(
                "symlink disallowed in package tree: '{pkg_rel}'"
            )));
        }
    }
    let meta = fs::symlink_metadata(&cur).map_err(|_| AssetError::NotFound(pkg_rel.to_owned()))?;
    if !meta.file_type().is_file() {
        return Err(AssetError::Forbidden(format!(
            "asset path is not a regular file: '{pkg_rel}'"
        )));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| AssetError::Invalid(format!("failed to canonicalize root: {e}")))?;
    let canon_file =
        fs::canonicalize(&cur).map_err(|_| AssetError::NotFound(pkg_rel.to_owned()))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(AssetError::Forbidden(format!(
            "resolved asset path escapes root: '{pkg_rel}'"
        )));
    }
    fs::read(&canon_file).map_err(|e| AssetError::Invalid(format!("asset read error: {e}")))
}

pub fn mime_type_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}
