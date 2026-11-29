use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use antropic_broker::{BrokerError, resolve_default_vault};
use antropic_contract::manifest::validate_allowed_payload_path;
use antropic_contract::{
    ActionSpec, AppSpecV1, Capability, DataCompatibility, DesktopHostErrorReason, FilterOperator,
    FilterSpec, FooterAggregate, FooterScope, FooterSpec, PackageManifest, build_deskpkg,
    parse_and_validate_app_spec, read_and_verify_deskpkg_file, sha256_hex,
};
use antropic_storage::{DataRoot, RegistryDb, open_writer};
use ed25519_dalek::SigningKey;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::budget::{ensure_registry, utc_now_rfc3339};
use crate::error::{RouterError, RouterErrorCode};

const RENDERER_INDEX_HTML: &[u8] = include_bytes!("../../../packages/renderer/dist/index.html");
const RENDERER_INDEX_JS: &[u8] = include_bytes!("../../../packages/renderer/dist/assets/index.js");
const RENDERER_STYLE_CSS: &[u8] =
    include_bytes!("../../../packages/renderer/dist/assets/style.css");
const DETERMINISTIC_ICON_PNG: &[u8] =
    include_bytes!("../../../templates/csv-review/v1.0.0/assets/icon.png");

pub(crate) fn embedded_renderer_assets() -> (&'static [u8], &'static [u8], &'static [u8]) {
    (RENDERER_INDEX_HTML, RENDERER_INDEX_JS, RENDERER_STYLE_CSS)
}

const DEFAULT_CSV_REVIEW_SPEC: &str = r#"{
  "specVersion": 1,
  "archetype": "review-table",
  "entity": "records",
  "fields": [
    { "id": "category", "type": "text" },
    { "id": "amountMinor", "type": "money", "currency": "USD", "scale": 2 },
    { "id": "status", "type": "enum", "values": ["new", "approved", "hold"] },
    { "id": "note", "type": "text", "editable": true }
  ],
  "views": [
    {
      "id": "ledger",
      "component": "ReviewTable",
      "columns": ["category", "amountMinor", "status", "note"],
      "footer": { "aggregate": "sum", "field": "amountMinor", "scope": "all" }
    }
  ],
  "actions": [
    { "id": "save-review", "kind": "update", "fields": ["status", "note"] }
  ]
}"#;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum TemplateOp {
    #[serde(rename_all = "camelCase")]
    AddFilter {
        view_id: String,
        field: String,
        operator: String,
        #[serde(default = "default_true")]
        optional: bool,
    },
    #[serde(rename_all = "camelCase")]
    RemoveFilter { view_id: String },
    #[serde(rename_all = "camelCase")]
    ReorderColumns {
        view_id: String,
        columns: Vec<String>,
    },
    #[serde(rename_all = "camelCase")]
    SetFooter {
        view_id: String,
        aggregate: String,
        field: String,
        scope: String,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModulePatchBatch {
    pub base_digest: String,
    pub operations: Vec<ModuleEditOp>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum ModuleEditOp {
    #[serde(rename_all = "camelCase")]
    ReplaceFile {
        path: String,
        expected_file_digest: String,
        content: String,
    },
    #[serde(rename_all = "camelCase")]
    ReplaceUniqueSpan {
        path: String,
        expected_file_digest: String,
        search: String,
        replace: String,
    },
}

impl ModuleEditOp {
    fn path(&self) -> &str {
        match self {
            Self::ReplaceFile { path, .. } | Self::ReplaceUniqueSpan { path, .. } => path,
        }
    }

    fn expected_file_digest(&self) -> &str {
        match self {
            Self::ReplaceFile {
                expected_file_digest,
                ..
            }
            | Self::ReplaceUniqueSpan {
                expected_file_digest,
                ..
            } => expected_file_digest,
        }
    }
}

pub fn unwrap_and_validate_app_spec(raw: &str) -> Result<AppSpecV1, RouterError> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|e| RouterError::validation(format!("invalid AppSpec JSON: {e}")))?;
    let spec_str = if let Some(obj) = parsed.as_object()
        && !obj.contains_key("specVersion")
        && let Some(cases) = obj.get("cases").and_then(Value::as_object)
    {
        let inner = cases.get("csv_review_v1_0").ok_or_else(|| {
            RouterError::validation("fixture wrapper missing cases.csv_review_v1_0")
        })?;
        serde_json::to_string(inner).map_err(|e| {
            RouterError::validation(format!("failed to serialize unwrapped spec: {e}"))
        })?
    } else {
        raw.to_owned()
    };

    parse_and_validate_app_spec(&spec_str).map_err(RouterError::from)
}

pub fn apply_template_ops(
    spec_path: &Path,
    ops_path: &Path,
    out_path: &Path,
) -> Result<Value, RouterError> {
    let raw_spec = fs::read_to_string(spec_path)?;
    let mut spec = unwrap_and_validate_app_spec(&raw_spec)?;
    let raw_ops = fs::read_to_string(ops_path)?;
    let ops: Vec<TemplateOp> = serde_json::from_str(&raw_ops)
        .map_err(|e| RouterError::validation(format!("invalid template ops JSON: {e}")))?;

    for op in ops {
        match op {
            TemplateOp::AddFilter {
                view_id,
                field,
                operator,
                optional,
            } => {
                let op_enum = match operator.as_str() {
                    "equals" => FilterOperator::Equals,
                    other => {
                        return Err(RouterError::validation(format!(
                            "unsupported filter operator '{other}'"
                        )));
                    }
                };
                let view = spec
                    .views
                    .iter_mut()
                    .find(|v| v.id == view_id)
                    .ok_or_else(|| {
                        RouterError::validation(format!("view '{view_id}' not found in AppSpec"))
                    })?;
                view.filter = Some(FilterSpec {
                    field,
                    operator: op_enum,
                    optional,
                });
            }
            TemplateOp::RemoveFilter { view_id } => {
                let view = spec
                    .views
                    .iter_mut()
                    .find(|v| v.id == view_id)
                    .ok_or_else(|| {
                        RouterError::validation(format!("view '{view_id}' not found in AppSpec"))
                    })?;
                view.filter = None;
            }
            TemplateOp::ReorderColumns { view_id, columns } => {
                if columns.is_empty() {
                    return Err(RouterError::validation(
                        "reorderColumns requires non-empty columns list",
                    ));
                }
                let view = spec
                    .views
                    .iter_mut()
                    .find(|v| v.id == view_id)
                    .ok_or_else(|| {
                        RouterError::validation(format!("view '{view_id}' not found in AppSpec"))
                    })?;
                let current_set: HashSet<&str> = view.columns.iter().map(String::as_str).collect();
                let next_set: HashSet<&str> = columns.iter().map(String::as_str).collect();
                if columns.len() != view.columns.len() || current_set != next_set {
                    return Err(RouterError::validation(format!(
                        "reorderColumns must be an exact permutation of view columns {:?}",
                        view.columns
                    )));
                }
                view.columns = columns;
            }
            TemplateOp::SetFooter {
                view_id,
                aggregate,
                field,
                scope,
            } => {
                let agg_enum = match aggregate.as_str() {
                    "sum" => FooterAggregate::Sum,
                    other => {
                        return Err(RouterError::validation(format!(
                            "unsupported footer aggregate '{other}'"
                        )));
                    }
                };
                let scope_enum = match scope.as_str() {
                    "filtered" => FooterScope::Filtered,
                    "all" => FooterScope::All,
                    other => {
                        return Err(RouterError::validation(format!(
                            "unsupported footer scope '{other}'"
                        )));
                    }
                };
                let view = spec
                    .views
                    .iter_mut()
                    .find(|v| v.id == view_id)
                    .ok_or_else(|| {
                        RouterError::validation(format!("view '{view_id}' not found in AppSpec"))
                    })?;
                view.footer = Some(FooterSpec {
                    aggregate: agg_enum,
                    field,
                    scope: scope_enum,
                });
            }
        }
    }

    let serialized = serde_json::to_string_pretty(&spec)
        .map_err(|e| RouterError::validation(format!("failed to serialize AppSpec: {e}")))?;
    let validated = parse_and_validate_app_spec(&serialized)?;
    let final_json = serde_json::to_string_pretty(&validated)
        .map_err(|e| RouterError::validation(format!("failed to serialize AppSpec: {e}")))?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, format!("{final_json}\n"))?;

    Ok(json!({
        "ok": true,
        "out": out_path.display().to_string(),
    }))
}

pub fn sha256_tree(root_dir: &Path) -> Result<BTreeMap<String, String>, RouterError> {
    if !root_dir.is_dir() {
        return Err(RouterError::validation(format!(
            "directory '{}' does not exist",
            root_dir.display()
        )));
    }
    let mut map = BTreeMap::new();
    walk_tree_hashes(root_dir, root_dir, &mut map)?;
    Ok(map)
}

fn walk_tree_hashes(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), RouterError> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(RouterError::validation(
                "symlinks are forbidden in worktree/bundle",
            ));
        }
        if meta.is_dir() {
            walk_tree_hashes(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| RouterError::validation(format!("relative path error: {e}")))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = fs::read(&p)?;
            out.insert(rel_posix, sha256_hex(&bytes));
        }
    }
    Ok(())
}

pub fn sha256_tree_digest(tree: &BTreeMap<String, String>) -> Result<String, RouterError> {
    let compact = serde_json::to_string(tree)
        .map_err(|e| RouterError::validation(format!("tree serialization error: {e}")))?;
    Ok(sha256_hex(compact.as_bytes()))
}

fn validate_module_edit_path(path: &str) -> Result<(), RouterError> {
    if path.is_empty()
        || !path.is_ascii()
        || path.contains('\\')
        || path.starts_with('/')
        || path.ends_with('/')
    {
        return Err(RouterError::new(
            RouterErrorCode::DisallowedPath,
            format!("disallowed module path '{path}'"),
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(RouterError::new(
                RouterErrorCode::DisallowedPath,
                format!("disallowed segment in module path '{path}'"),
            ));
        }
    }
    let file_name = path.rsplit('/').next().unwrap_or("");
    let lower_name = file_name.to_ascii_lowercase();
    if matches!(
        lower_name.as_str(),
        "cargo.lock"
            | "cargo.toml"
            | "pnpm-lock.yaml"
            | "package.json"
            | "tsconfig.json"
            | "vite.config.ts"
            | "vite.config.js"
            | "vite.config.mjs"
    ) {
        return Err(RouterError::new(
            RouterErrorCode::DisallowedPath,
            format!("disallowed build/lock config path '{path}'"),
        ));
    }
    if !(path.starts_with("src/") || path.starts_with("app/")) {
        return Err(RouterError::new(
            RouterErrorCode::DisallowedPath,
            format!("disallowed path '{path}': edits are restricted to allowlist src/ or app/"),
        ));
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), RouterError> {
    fs::create_dir_all(dst)?;
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(src)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        if meta.is_dir() {
            copy_dir_all(&sp, &dp)?;
        } else if meta.is_file() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

fn normalize_path_for_compare(path: &Path) -> Result<PathBuf, RouterError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
            if let Some(parent) = cur.parent() {
                cur = parent;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let mut base = if cur.exists() {
        fs::canonicalize(cur)?
    } else {
        cur.to_path_buf()
    };
    for seg in suffix.into_iter().rev() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            base.pop();
        } else {
            base.push(seg);
        }
    }
    Ok(base)
}

pub fn apply_module_edit_worktree(
    worktree_dir: &Path,
    patch_path: &Path,
    out_dir: &Path,
) -> Result<Value, RouterError> {
    let pre_tree = sha256_tree(worktree_dir)?;
    let preimage_digest = sha256_tree_digest(&pre_tree)?;

    let canon_worktree = fs::canonicalize(worktree_dir)?;
    let canon_out = normalize_path_for_compare(out_dir)?;
    if canon_out == canon_worktree
        || canon_out.starts_with(&canon_worktree)
        || canon_worktree.starts_with(&canon_out)
    {
        return Err(RouterError::validation(
            "out directory cannot equal, be inside, or contain worktree directory",
        ));
    }

    let raw_patch = fs::read_to_string(patch_path)?;
    let batch: ModulePatchBatch = serde_json::from_str(&raw_patch)
        .map_err(|e| RouterError::validation(format!("invalid module patch JSON: {e}")))?;

    if batch.base_digest != preimage_digest {
        return Err(RouterError::new(
            RouterErrorCode::CasConflict,
            format!(
                "stale baseDigest: patch baseDigest '{}' does not match worktree digest '{preimage_digest}'",
                batch.base_digest
            ),
        ));
    }

    if batch.operations.is_empty() {
        return Err(RouterError::new(
            RouterErrorCode::EmptyDiff,
            "patch operations list is empty",
        ));
    }

    let mut seen_paths = HashSet::new();
    let mut staged_writes: Vec<(String, Vec<u8>)> = Vec::with_capacity(batch.operations.len());

    for op in &batch.operations {
        let rel = op.path();
        validate_module_edit_path(rel)?;
        if !seen_paths.insert(rel.to_owned()) {
            return Err(RouterError::validation(format!(
                "conflicting batch operations target same file '{rel}'"
            )));
        }

        let target_file = worktree_dir.join(rel);
        if !target_file.is_file() {
            return Err(RouterError::validation(format!(
                "target file '{rel}' does not exist in worktree"
            )));
        }
        let orig_bytes = fs::read(&target_file)?;
        let actual_file_digest = sha256_hex(&orig_bytes);
        if actual_file_digest != op.expected_file_digest() {
            return Err(RouterError::validation(format!(
                "expectedFileDigest mismatch for '{rel}': expected '{}', actual '{actual_file_digest}'",
                op.expected_file_digest()
            )));
        }

        let new_bytes = match op {
            ModuleEditOp::ReplaceFile { content, .. } => content.as_bytes().to_vec(),
            ModuleEditOp::ReplaceUniqueSpan {
                search, replace, ..
            } => {
                if search.is_empty() {
                    return Err(RouterError::validation(
                        "replaceUniqueSpan search string cannot be empty",
                    ));
                }
                let orig_text = String::from_utf8(orig_bytes).map_err(|e| {
                    RouterError::validation(format!("'{rel}' is not valid UTF-8: {e}"))
                })?;
                let count = orig_text.matches(search.as_str()).count();
                if count != 1 {
                    return Err(RouterError::validation(format!(
                        "replaceUniqueSpan on '{rel}' matched {count} times (must match exactly 1)"
                    )));
                }
                orig_text
                    .replacen(search.as_str(), replace.as_str(), 1)
                    .into_bytes()
            }
        };
        staged_writes.push((rel.to_owned(), new_bytes));
    }

    if out_dir.exists() {
        fs::remove_dir_all(out_dir)?;
    }
    copy_dir_all(worktree_dir, out_dir)?;
    for (rel, bytes) in staged_writes {
        let dest = out_dir.join(&rel);
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
    }

    let post_tree = sha256_tree(out_dir)?;
    let postimage_digest = sha256_tree_digest(&post_tree)?;

    Ok(json!({
        "ok": true,
        "preimageDigest": preimage_digest,
        "postimageDigest": postimage_digest,
        "candidateDigest": postimage_digest,
    }))
}

fn check_js_syntax(rel_path: &str, src: &str) -> Result<(), RouterError> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<(u8, bool)> = Vec::new(); // (open_char, is_for_header)
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut template_expr_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < len {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            } else if b == b'\n' {
                return Err(RouterError::schema_error(format!(
                    "SyntaxError in {rel_path}: unterminated string literal"
                )));
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            } else if b == b'\n' {
                return Err(RouterError::schema_error(format!(
                    "SyntaxError in {rel_path}: unterminated string literal"
                )));
            }
            i += 1;
            continue;
        }
        if in_backtick && template_expr_depth == 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                template_expr_depth += 1;
                stack.push((b'{', false));
                i += 2;
                continue;
            }
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
        }

        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => {
                in_backtick = true;
            }
            b'(' => {
                let prefix = src[..i].trim_end();
                let is_for = prefix.ends_with("for")
                    && prefix[..prefix.len() - 3]
                        .chars()
                        .next_back()
                        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
                stack.push((b'(', is_for));
            }
            b'{' | b'[' => {
                stack.push((b, false));
                if template_expr_depth > 0 && b == b'{' {
                    template_expr_depth += 1;
                }
            }
            b')' => match stack.pop() {
                Some((b'(', _)) => {}
                _ => {
                    return Err(RouterError::schema_error(format!(
                        "SyntaxError in {rel_path}: unexpected ')'"
                    )));
                }
            },
            b']' => match stack.pop() {
                Some((b'[', _)) => {}
                _ => {
                    return Err(RouterError::schema_error(format!(
                        "SyntaxError in {rel_path}: unexpected ']'"
                    )));
                }
            },
            b'}' => match stack.pop() {
                Some((b'{', _)) => {
                    template_expr_depth = template_expr_depth.saturating_sub(1);
                }
                _ => {
                    return Err(RouterError::schema_error(format!(
                        "SyntaxError in {rel_path}: unexpected '}}'"
                    )));
                }
            },
            b';' => {
                if let Some(&(b'(', false)) = stack.last() {
                    return Err(RouterError::schema_error(format!(
                        "SyntaxError in {rel_path}: unexpected ';'"
                    )));
                }
            }
            _ => {}
        }
        i += 1;
    }

    if in_single || in_double || in_backtick || in_block_comment || !stack.is_empty() {
        return Err(RouterError::schema_error(format!(
            "SyntaxError in {rel_path}: unclosed delimiter or string"
        )));
    }
    Ok(())
}

fn validate_and_collect_src_dir(src_dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, RouterError> {
    if !src_dir.is_dir() {
        return Err(RouterError::validation(format!(
            "src-dir '{}' does not exist",
            src_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("src")
        )));
    }
    let mut collected = BTreeMap::new();
    walk_src_dir(src_dir, src_dir, &mut collected)?;
    Ok(collected)
}

fn walk_src_dir(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), RouterError> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(RouterError::validation("symlinks are forbidden in src-dir"));
        }
        if meta.is_dir() {
            walk_src_dir(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| RouterError::validation(format!("relative path error: {e}")))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let file_name = rel_posix
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                file_name.as_str(),
                "tsconfig.json"
                    | "vite.config.ts"
                    | "vite.config.js"
                    | "vite.config.mjs"
                    | "package.json"
                    | "cargo.toml"
                    | "cargo.lock"
                    | "pnpm-lock.yaml"
                    | ".npmrc"
            ) {
                return Err(RouterError::new(
                    RouterErrorCode::DisallowedPath,
                    format!("disallowed build config file '{rel_posix}'"),
                ));
            }

            let bytes = fs::read(&p)?;
            let text = String::from_utf8(bytes.clone()).map_err(|_| {
                RouterError::validation(format!("non-UTF-8 source file '{rel_posix}'"))
            })?;

            let lower_text = text.to_ascii_lowercase();
            if lower_text.contains("http://") || lower_text.contains("https://") {
                return Err(RouterError::validation(format!(
                    "remote URL import/fetch forbidden in '{rel_posix}'"
                )));
            }
            if text.contains("postinstall") {
                return Err(RouterError::validation(format!(
                    "lifecycle script reference 'postinstall' forbidden in '{rel_posix}'"
                )));
            }

            let lower = rel_posix.to_ascii_lowercase();
            if lower.ends_with(".js")
                || lower.ends_with(".jsx")
                || lower.ends_with(".ts")
                || lower.ends_with(".tsx")
                || lower.ends_with(".mjs")
            {
                check_js_syntax(&rel_posix, &text)?;
            }

            let dest_rel = if rel_posix.starts_with("src/") {
                rel_posix
            } else {
                format!("src/{rel_posix}")
            };
            validate_allowed_payload_path(&dest_rel)?;
            out.insert(dest_rel, bytes);
        }
    }
    Ok(())
}

pub fn record_validation_receipt(
    data_root: &DataRoot,
    digest: &str,
) -> Result<String, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let receipt_id = format!("rcpt-{}", Uuid::new_v4());
    let now = utc_now_rfc3339();
    conn.execute(
        "INSERT INTO validation_receipts (receipt_id, digest, created_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(digest) DO UPDATE SET
            receipt_id = excluded.receipt_id,
            created_at = excluded.created_at",
        params![receipt_id, digest, now],
    )?;
    Ok(receipt_id)
}

pub fn has_validation_receipt(data_root: &DataRoot, digest: &str) -> Result<bool, RouterError> {
    let reg = ensure_registry(data_root)?;
    let conn = open_writer(reg.db_path())?;
    let found: Option<String> = conn
        .query_row(
            "SELECT receipt_id FROM validation_receipts WHERE digest = ?1",
            params![digest],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

#[allow(clippy::too_many_arguments)]
pub fn compile_local(
    data_root: &DataRoot,
    spec_path: &Path,
    out_dir: &Path,
    src_dir: Option<&Path>,
    catalog_dir: Option<&Path>,
    expected_catalog_digest: Option<&str>,
    write_receipt: bool,
) -> Result<Value, RouterError> {
    let raw_spec = fs::read_to_string(spec_path)?;
    let spec = unwrap_and_validate_app_spec(&raw_spec)?;

    if let Some(cat_dir) = catalog_dir {
        let cat_tree = sha256_tree(cat_dir)?;
        let cat_digest = sha256_tree_digest(&cat_tree)?;
        if let Some(expected) = expected_catalog_digest
            && cat_digest != expected
        {
            return Err(RouterError::validation(format!(
                "catalog digest mismatch: expected '{expected}', computed '{cat_digest}'"
            )));
        }
    } else if let Some(expected) = expected_catalog_digest {
        let embedded_digest = sha256_hex(RENDERER_INDEX_JS);
        if embedded_digest != expected {
            return Err(RouterError::validation(format!(
                "catalog digest mismatch: expected '{expected}', computed '{embedded_digest}'"
            )));
        }
    }

    let extra_src = match src_dir {
        Some(sd) => validate_and_collect_src_dir(sd)?,
        None => BTreeMap::new(),
    };

    if out_dir.exists() {
        fs::remove_dir_all(out_dir)?;
    }

    let spec_pretty = serde_json::to_string_pretty(&spec)
        .map_err(|e| RouterError::validation(format!("spec serialization failed: {e}")))?;
    let records_schema = serde_json::to_string_pretty(&json!({
        "entity": spec.entity,
        "fields": spec.fields,
    }))
    .map_err(|e| RouterError::validation(format!("schema serialization failed: {e}")))?;
    let sbom = serde_json::to_string_pretty(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "antropic-compiled-app",
                "version": "1.0.0"
            }
        },
        "components": [
            { "type": "library", "name": "@antropic/renderer", "version": "0.1.0" },
            { "type": "library", "name": "@antropic/component-registry", "version": "0.1.0" },
            { "type": "library", "name": "@antropic/app-spec", "version": "0.1.0" },
            { "type": "library", "name": "@antropic/sdk", "version": "0.1.0" }
        ]
    }))
    .map_err(|e| RouterError::validation(format!("sbom serialization failed: {e}")))?;
    let notice = b"Antropic Apps Static Bundle\nIncludes @antropic/renderer and @antropic/component-registry (zero external runtime dependencies).\n";

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("app/index.html".to_owned(), RENDERER_INDEX_HTML.to_vec());
    files.insert("app/assets/index.js".to_owned(), RENDERER_INDEX_JS.to_vec());
    files.insert(
        "app/assets/style.css".to_owned(),
        RENDERER_STYLE_CSS.to_vec(),
    );
    files.insert(
        "app/spec.json".to_owned(),
        format!("{spec_pretty}\n").into_bytes(),
    );
    files.insert(
        "assets/icon.png".to_owned(),
        DETERMINISTIC_ICON_PNG.to_vec(),
    );
    files.insert(
        "schema/records.json".to_owned(),
        format!("{records_schema}\n").into_bytes(),
    );
    files.insert("notices/THIRD_PARTY.txt".to_owned(), notice.to_vec());
    files.insert("sbom.cdx.json".to_owned(), format!("{sbom}\n").into_bytes());
    for (rel, bytes) in extra_src {
        files.insert(rel, bytes);
    }

    for (rel, bytes) in &files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
    }

    let out_tree = sha256_tree(out_dir)?;
    let output_digest = sha256_tree_digest(&out_tree)?;

    let receipt_id = if write_receipt {
        Some(record_validation_receipt(data_root, &output_digest)?)
    } else {
        None
    };

    Ok(json!({
        "ok": true,
        "outputDigest": output_digest,
        "validationReceiptId": receipt_id,
        "out": out_dir.display().to_string(),
    }))
}

pub fn edit_and_compile(
    data_root: &DataRoot,
    worktree_dir: &Path,
    patch_path: &Path,
    out_dir: &Path,
) -> Result<Value, RouterError> {
    edit_and_compile_for_install(data_root, None, worktree_dir, patch_path, out_dir)
}

pub fn edit_and_compile_for_install(
    data_root: &DataRoot,
    install_id: Option<&str>,
    worktree_dir: &Path,
    patch_path: &Path,
    out_dir: &Path,
) -> Result<Value, RouterError> {
    let stage_id = format!("edit-compile-{}", Uuid::new_v4());
    let stage_dir = data_root.staging_dir().join(&stage_id);
    if let Some(parent) = stage_dir.parent() {
        fs::create_dir_all(parent)?;
    }

    let edit_res = apply_module_edit_worktree(worktree_dir, patch_path, &stage_dir);
    if let Err(e) = edit_res {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(e);
    }

    let staged_spec = stage_dir.join("app").join("spec.json");
    let staged_src = stage_dir.join("src");
    let spec_to_use: PathBuf = if staged_spec.is_file() {
        staged_spec
    } else if let Some(iid) = install_id {
        let (_active_digest, active_spec) = match load_active_spec_for_install(data_root, iid) {
            Ok(res) => res,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        };
        let active_spec_path = stage_dir.join("__active_install_spec.json");
        let serialized = match serde_json::to_string_pretty(&active_spec) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(RouterError::validation(format!(
                    "failed serializing active install spec: {e}"
                )));
            }
        };
        if let Err(e) = fs::write(&active_spec_path, serialized) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RouterError::from(e));
        }
        active_spec_path
    } else if staged_src.is_dir() {
        let fallback_spec = stage_dir.join("__default_spec.json");
        if let Err(e) = fs::write(&fallback_spec, DEFAULT_CSV_REVIEW_SPEC) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RouterError::from(e));
        }
        fallback_spec
    } else {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(RouterError::validation(
            "edit_and_compile requires app/spec.json or an active install_id",
        ));
    };

    let src_opt = if staged_src.is_dir() {
        Some(staged_src.as_path())
    } else {
        None
    };

    let compile_res = compile_local(data_root, &spec_to_use, out_dir, src_opt, None, None, true);
    let _ = fs::remove_dir_all(&stage_dir);
    compile_res
}

pub fn load_active_spec_for_install(
    data_root: &DataRoot,
    install_id: &str,
) -> Result<(String, AppSpecV1), RouterError> {
    let reg = RegistryDb::open(data_root)?;
    let install = reg
        .get_install(install_id)?
        .ok_or_else(|| RouterError::validation(format!("install '{install_id}' not found")))?;
    if install.install_state == "UNINSTALLED" {
        return Err(RouterError::validation(format!(
            "install '{install_id}' is uninstalled"
        )));
    }
    let active_digest = install.active_digest.ok_or_else(|| {
        RouterError::validation(format!("install '{install_id}' has no active digest"))
    })?;
    let spec_path = data_root
        .app_version_dir(install_id, &active_digest)?
        .join("app")
        .join("spec.json");
    let raw_spec = fs::read_to_string(&spec_path).map_err(|e| {
        RouterError::storage(format!(
            "missing active app/spec.json for install '{install_id}' digest '{active_digest}': {e}"
        ))
    })?;
    let spec = parse_and_validate_app_spec(&raw_spec)?;
    Ok((active_digest, spec))
}

pub fn sign_preview_verdict(pkg_path: &Path, out_path: &Path) -> Result<Value, RouterError> {
    const PREVIEW_MANIFEST_ONLY_REVISION: &str = "cuculi-preview-manifest-only-v1";
    let verified = read_and_verify_deskpkg_file(pkg_path)?;
    let verdict_digest = sha256_hex(verified.release_digest.as_bytes());
    let created_at = utc_now_rfc3339();
    let mut checks_run = vec!["deskpkg_signature_and_manifest".to_owned()];
    if let Some(spec_bytes) = verified.files.get("app/spec.json")
        && let Ok(spec_str) = std::str::from_utf8(spec_bytes)
    {
        let _ = parse_and_validate_app_spec(spec_str)?;
        checks_run.push("appspec_v1_validation".to_owned());
    }
    let payload = json!({
        "ok": true,
        "releaseDigest": verified.release_digest,
        "evaluatorRevision": PREVIEW_MANIFEST_ONLY_REVISION,
        "verdictKind": "manifest_only",
        "behavioralEvaluated": false,
        "disposition": "ACCEPTED",
        "checksRun": checks_run,
        "accepted": true,
        "verdictDigest": verdict_digest,
        "createdAt": created_at,
    });
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let pretty = serde_json::to_string_pretty(&payload)
        .map_err(|e| RouterError::validation(format!("verdict serialization failed: {e}")))?;
    fs::write(out_path, format!("{pretty}\n"))?;

    Ok(json!({
        "ok": true,
        "releaseDigest": verified.release_digest,
        "evaluatorRevision": PREVIEW_MANIFEST_ONLY_REVISION,
        "verdictKind": "manifest_only",
        "behavioralEvaluated": false,
        "disposition": "ACCEPTED",
        "verdictDigest": verdict_digest,
    }))
}

#[derive(Debug, Clone, Default)]
pub struct SignCandidateMetadata {
    pub app_id: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub data_family: Option<String>,
    pub schema_min_read: Option<u32>,
    pub schema_write_version: Option<u32>,
}

fn generate_random_signing_key() -> Result<SigningKey, RouterError> {
    let mut seed = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut seed)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn map_author_vault_error(err: BrokerError) -> RouterError {
    match err {
        BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message,
        } => RouterError::from(BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            message,
        }),
        other => RouterError::from(other),
    }
}

pub fn obtain_author_signing_key() -> Result<SigningKey, RouterError> {
    let vault = resolve_default_vault();
    match vault.get_secret("antropic.author.ed25519", "default") {
        Ok(Some(hex_seed)) => {
            let bytes = hex::decode(hex_seed.trim()).map_err(|e| {
                RouterError::validation(format!("stored author signing key invalid hex: {e}"))
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                RouterError::validation("stored author key did not decode to 32 bytes")
            })?;
            Ok(SigningKey::from_bytes(&arr))
        }
        Ok(None) => {
            let key = generate_random_signing_key()?;
            vault
                .set_secret(
                    "antropic.author.ed25519",
                    "default",
                    &hex::encode(key.to_bytes()),
                )
                .map_err(map_author_vault_error)?;
            Ok(key)
        }
        Err(err) => Err(map_author_vault_error(err)),
    }
}

pub fn sign_candidate(
    data_root: &DataRoot,
    dir: &Path,
    digest_override: Option<&str>,
    out_pkg: &Path,
) -> Result<Value, RouterError> {
    sign_candidate_with_metadata(
        data_root,
        dir,
        digest_override,
        out_pkg,
        &SignCandidateMetadata::default(),
    )
}

pub fn sign_candidate_with_metadata(
    data_root: &DataRoot,
    dir: &Path,
    digest_override: Option<&str>,
    out_pkg: &Path,
    meta: &SignCandidateMetadata,
) -> Result<Value, RouterError> {
    #[cfg(all(not(debug_assertions), not(feature = "e2e"), not(test)))]
    if digest_override.is_some() {
        return Err(RouterError::validation(
            "digest_override is disabled in release builds",
        ));
    }

    let tree = sha256_tree(dir)?;
    let computed_digest = sha256_tree_digest(&tree)?;
    if let Some(expected) = digest_override
        && expected != computed_digest
    {
        return Err(RouterError::validation(format!(
            "cannot sign candidate: provided digest '{expected}' does not match directory digest '{computed_digest}'"
        )));
    }

    if !has_validation_receipt(data_root, &computed_digest)? {
        return Err(RouterError::validation(format!(
            "cannot sign candidate: no validation receipt recorded for digest '{computed_digest}'"
        )));
    }

    let mut payload_files = BTreeMap::new();
    for rel in tree.keys() {
        if rel == "manifest.json" || rel.starts_with("META-INF/") {
            continue;
        }
        validate_allowed_payload_path(rel)?;
        let bytes = fs::read(dir.join(rel))?;
        payload_files.insert(rel.clone(), bytes);
    }

    let mut capabilities = vec![
        Capability::RecordsRead,
        Capability::RecordsWrite,
        Capability::FileImport,
        Capability::FileExport,
    ];
    if let Some(spec_bytes) = payload_files.get("app/spec.json")
        && let Ok(spec_str) = std::str::from_utf8(spec_bytes)
        && let Ok(spec) = parse_and_validate_app_spec(spec_str)
        && spec
            .actions
            .iter()
            .any(|a| matches!(a, ActionSpec::AiSuggest { .. }))
    {
        capabilities.push(Capability::AiSuggest);
    }

    let signing_key = obtain_author_signing_key()?;
    let app_id = meta
        .app_id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let name = meta
        .name
        .clone()
        .unwrap_or_else(|| "Generated App".to_owned());
    let version = meta.version.clone().unwrap_or_else(|| "1.0.0".to_owned());
    let manifest = PackageManifest {
        format: 1,
        app_id: app_id.clone(),
        name,
        version: version.clone(),
        host_range: ">=0.1.0 <0.2.0".to_owned(),
        sdk_major: 1,
        entry: "app/index.html".to_owned(),
        publisher_key_id: String::new(),
        data: DataCompatibility {
            family: meta
                .data_family
                .clone()
                .unwrap_or_else(|| "review".to_owned()),
            min_read: meta.schema_min_read.unwrap_or(1),
            write_version: meta.schema_write_version.unwrap_or(1),
        },
        capabilities,
        files: Vec::new(),
    };

    let (zip_bytes, verified) = build_deskpkg(&manifest, &signing_key, &payload_files)?;
    if let Some(parent) = out_pkg.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_pkg, zip_bytes)?;

    Ok(json!({
        "ok": true,
        "outPath": out_pkg.display().to_string(),
        "appId": app_id,
        "version": version,
        "publisherKeyId": verified.manifest.publisher_key_id,
        "treeDigest": computed_digest,
        "releaseDigest": verified.release_digest,
    }))
}
