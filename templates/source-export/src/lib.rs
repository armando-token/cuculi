#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBundleSummary {
    pub root: PathBuf,
    pub source_file_count: usize,
    pub has_spec: bool,
    pub has_schema: bool,
    pub has_manifest_template: bool,
    pub has_notices: bool,
    pub has_readme: bool,
}

pub fn inspect_export_bundle(root: &Path) -> Result<ExportBundleSummary, String> {
    if !root.is_dir() {
        return Err(format!(
            "export root '{}' is not a directory",
            root.display()
        ));
    }
    let src_dir = root.join("src");
    if !src_dir.is_dir() {
        return Err(format!("missing src directory at '{}'", src_dir.display()));
    }

    let source_file_count = count_source_files(&src_dir)?;
    if source_file_count == 0 {
        return Err("src/ contains no source files".to_owned());
    }

    let spec_path = root.join("app").join("spec.json");
    let schema_path = root.join("schema").join("records.json");
    let manifest_path = root.join("manifest.template.json");
    let notices_path = root.join("notices").join("THIRD_PARTY.txt");
    let readme_path = root.join("README.md");

    let has_spec = validate_json_object_file(&spec_path, &["\"specVersion\"", "\"archetype\""])?;
    let has_schema = validate_json_object_file(&schema_path, &["\"entity\"", "\"fields\""])?;
    let has_manifest_template =
        validate_json_object_file(&manifest_path, &["\"format\"", "\"sdkMajor\"", "\"entry\""])?;
    let has_notices = notices_path.is_file()
        && fs::metadata(&notices_path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
    let has_readme = readme_path.is_file()
        && fs::metadata(&readme_path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);

    Ok(ExportBundleSummary {
        root: root.to_path_buf(),
        source_file_count,
        has_spec,
        has_schema,
        has_manifest_template,
        has_notices,
        has_readme,
    })
}

fn count_source_files(dir: &Path) -> Result<usize, String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read '{}': {e}", dir.display()))?;
    let mut count = 0usize;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            count += count_source_files(&path)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if matches!(ext, "ts" | "tsx" | "js" | "mjs" | "rs" | "html" | "css") {
                let contents = fs::read_to_string(&path)
                    .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
                if contents.trim().is_empty() {
                    return Err(format!("empty source file '{}'", path.display()));
                }
                count += 1;
            }
        }
    }
    Ok(count)
}

fn validate_json_object_file(path: &Path, required_keys: &[&str]) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err(format!("'{}' is not a JSON object", path.display()));
    }
    for key in required_keys {
        if !trimmed.contains(key) {
            return Err(format!("'{}' missing required key {key}", path.display()));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_export_bundle_structure_and_sources_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let summary = inspect_export_bundle(root).expect("export bundle must validate offline");
        assert!(summary.source_file_count >= 3);
        assert!(summary.has_spec, "app/spec.json must be valid");
        assert!(summary.has_schema, "schema/records.json must be valid");
        assert!(
            summary.has_manifest_template,
            "manifest.template.json must be valid"
        );
        assert!(summary.has_notices, "notices/THIRD_PARTY.txt must exist");
        assert!(summary.has_readme, "README.md must exist");
    }

    #[test]
    fn manifest_template_has_no_local_publisher_secrets() {
        let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("manifest.template.json");
        let raw = fs::read_to_string(&manifest_path).expect("read manifest.template.json");
        let forbidden_home_prefix = ["/", "Users", "/"].concat();
        let forbidden_key_prefix = ["s", "k", "-"].concat();
        assert!(!raw.contains(&forbidden_home_prefix));
        assert!(!raw.contains(&forbidden_key_prefix));
    }
}
