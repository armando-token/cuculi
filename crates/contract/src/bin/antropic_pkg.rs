#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;

use antropic_contract::json_jcs::strict_to_serde_value;
use antropic_contract::{
    PackageManifest, build_deskpkg, canonicalize_jcs_bytes, parse_and_validate_app_spec,
    parse_strict_json, publisher_key_id, read_and_verify_deskpkg_file, sha256_hex,
    validate_package_extension, verify_key_rotation,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use uuid::Uuid;

fn main() {
    if let Err(err) = run() {
        let payload = json!({
            "ok": false,
            "error": err,
        });
        eprintln!("{payload}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Err(usage());
    }

    match args[0].as_str() {
        "canon-jcs" => cmd_canon_jcs(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "pack" | "sign" => cmd_pack(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "validate-appspec" => cmd_validate_appspec(&args[1..]),
        "verify-rotation" => cmd_verify_rotation(&args[1..]),
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'. {}", usage())),
    }
}

fn usage() -> String {
    "Usage: antropic-pkg <canon-jcs|keygen|pack|sign|verify|inspect|validate-appspec|verify-rotation> [args]".to_owned()
}

fn read_input_str(path_or_dash: &str) -> Result<String, String> {
    if path_or_dash == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read_to_string(path_or_dash)
            .map_err(|e| format!("failed to read '{path_or_dash}': {e}"))
    }
}

fn read_fixed_bytes<const N: usize>(file_or_hex: &str, label: &str) -> Result<[u8; N], String> {
    let trimmed = file_or_hex.trim();
    if trimmed.len() == N * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = hex::decode(trimmed).map_err(|e| format!("invalid {label} hex: {e}"))?;
        return decoded
            .try_into()
            .map_err(|_| format!("{label} must decode to {N} bytes"));
    }

    let raw = fs::read(file_or_hex)
        .map_err(|e| format!("failed to read {label} '{file_or_hex}': {e}"))?;
    if raw.len() == N {
        return raw
            .try_into()
            .map_err(|_| format!("{label} must be {N} bytes"));
    }

    if let Ok(as_str) = std::str::from_utf8(&raw) {
        let s = as_str.trim();
        if s.len() == N * 2 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(s).map_err(|e| format!("invalid {label} hex file: {e}"))?;
            return decoded
                .try_into()
                .map_err(|_| format!("{label} file must decode to {N} bytes"));
        }
    }

    Err(format!(
        "{label} '{file_or_hex}' must be {N} raw bytes or {} hex chars",
        N * 2
    ))
}

fn cmd_canon_jcs(args: &[String]) -> Result<(), String> {
    let mut target: Option<String> = None;
    let mut digest_mode = false;

    for arg in args {
        if arg == "--digest" {
            digest_mode = true;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(format!("unknown flag '{arg}' for canon-jcs"));
        } else if target.is_none() {
            target = Some(arg.clone());
        } else {
            return Err(format!("unexpected argument '{arg}' for canon-jcs"));
        }
    }

    let path_or_dash = target.ok_or_else(|| "canon-jcs requires <file|->".to_owned())?;
    let input = read_input_str(&path_or_dash)?;
    let strict = parse_strict_json(&input).map_err(|e| e.to_string())?;
    let canonical_bytes = canonicalize_jcs_bytes(&strict).map_err(|e| e.to_string())?;

    if digest_mode {
        let canonical_str = String::from_utf8(canonical_bytes.clone())
            .map_err(|e| format!("non-UTF8 canonical output: {e}"))?;
        let out = json!({
            "ok": true,
            "releaseDigest": sha256_hex(&canonical_bytes),
            "canonicalBytes": canonical_bytes.len(),
            "canonicalJson": canonical_str,
        });
        println!("{out}");
    } else {
        let canonical_str = String::from_utf8(canonical_bytes)
            .map_err(|e| format!("non-UTF8 canonical output: {e}"))?;
        print!("{canonical_str}");
    }
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut seed_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed-hex" => {
                i += 1;
                if i >= args.len() {
                    return Err("--seed-hex requires a value".to_owned());
                }
                seed_hex = Some(args[i].clone());
            }
            other => return Err(format!("unknown argument '{other}' for keygen")),
        }
        i += 1;
    }

    let seed: [u8; 32] = if let Some(h) = seed_hex {
        read_fixed_bytes::<32>(&h, "seed-hex")?
    } else {
        let mut buf = [0u8; 32];
        let mut f =
            File::open("/dev/urandom").map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        f.read_exact(&mut buf)
            .map_err(|e| format!("failed to read /dev/urandom: {e}"))?;
        buf
    };

    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let out = json!({
        "ok": true,
        "secretKeyHex": hex::encode(seed),
        "publicKeyHex": hex::encode(pub_bytes),
        "publisherKeyId": publisher_key_id(&pub_bytes),
    });
    println!("{out}");
    Ok(())
}

fn collect_payload_dir(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let entries = fs::read_dir(current).map_err(|e| {
        format!(
            "failed to read payload directory '{}': {e}",
            current.display()
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("file_type error for '{}': {e}", path.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink forbidden in payload dir: '{}'",
                path.display()
            ));
        }
        if file_type.is_dir() {
            collect_payload_dir(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix error: {e}"))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            // Exclude envelope paths if someone points --dir at an unpacked directory
            if matches!(
                rel_str.as_str(),
                "manifest.json" | "META-INF/publisher.pub" | "META-INF/signature.ed25519"
            ) {
                continue;
            }
            let bytes =
                fs::read(&path).map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
            out.insert(rel_str, bytes);
        }
    }
    Ok(())
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut payload_dir: Option<PathBuf> = None;
    let mut key_arg: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                i += 1;
                manifest_path = args.get(i).map(PathBuf::from);
            }
            "--dir" => {
                i += 1;
                payload_dir = args.get(i).map(PathBuf::from);
            }
            "--key" => {
                i += 1;
                key_arg = args.get(i).cloned();
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            other => return Err(format!("unknown argument '{other}' for pack")),
        }
        i += 1;
    }

    let manifest_path =
        manifest_path.ok_or_else(|| "pack requires --manifest <path>".to_owned())?;
    let payload_dir = payload_dir.ok_or_else(|| "pack requires --dir <payload_dir>".to_owned())?;
    let key_arg = key_arg.ok_or_else(|| "pack requires --key <privkey_file_or_hex>".to_owned())?;
    let out_path = out_path.ok_or_else(|| "pack requires --out <out.deskpkg>".to_owned())?;

    validate_package_extension(&out_path).map_err(|e| e.to_string())?;

    let secret_bytes = read_fixed_bytes::<32>(&key_arg, "signing key")?;
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let expected_key_id = publisher_key_id(&pubkey_bytes);

    let manifest_raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read manifest '{}': {e}", manifest_path.display()))?;
    let strict = parse_strict_json(&manifest_raw).map_err(|e| e.to_string())?;
    let serde_val = strict_to_serde_value(&strict).map_err(|e| e.to_string())?;
    let manifest_template: PackageManifest =
        serde_json::from_value(serde_val).map_err(|e| format!("invalid manifest JSON: {e}"))?;

    if !manifest_template.publisher_key_id.is_empty()
        && manifest_template.publisher_key_id != expected_key_id
    {
        return Err(format!(
            "manifest publisherKeyId '{}' does not match signing key '{}'",
            manifest_template.publisher_key_id, expected_key_id
        ));
    }

    let mut payload_files = BTreeMap::new();
    collect_payload_dir(&payload_dir, &payload_dir, &mut payload_files)?;

    // If manifest template already explicitly enumerated files, verify 1:1 match with payload_dir.
    if !manifest_template.files.is_empty() {
        if manifest_template.files.len() != payload_files.len() {
            return Err(format!(
                "manifest.files count ({}) does not match payload directory count ({})",
                manifest_template.files.len(),
                payload_files.len()
            ));
        }
        for declared in &manifest_template.files {
            let actual = payload_files.get(&declared.path).ok_or_else(|| {
                format!(
                    "manifest.files declares '{}' which is missing from payload dir",
                    declared.path
                )
            })?;
            if u64::try_from(actual.len()).unwrap_or(u64::MAX) != declared.bytes {
                return Err(format!(
                    "manifest.files '{}' bytes {} does not match payload file bytes {}",
                    declared.path,
                    declared.bytes,
                    actual.len()
                ));
            }
            let actual_sha = sha256_hex(actual);
            if actual_sha != declared.sha256 {
                return Err(format!(
                    "manifest.files '{}' sha256 {} does not match payload file sha256 {}",
                    declared.path, declared.sha256, actual_sha
                ));
            }
        }
    }

    let (zip_bytes, verified) = build_deskpkg(&manifest_template, &signing_key, &payload_files)
        .map_err(|e| e.to_string())?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating output dir '{}': {e}", parent.display()))?;
    }
    fs::write(&out_path, &zip_bytes)
        .map_err(|e| format!("failed writing '{}': {e}", out_path.display()))?;

    let out = json!({
        "ok": true,
        "out": out_path.display().to_string(),
        "packageBytes": zip_bytes.len(),
        "releaseDigest": verified.release_digest,
        "publisherKeyId": verified.manifest.publisher_key_id,
        "fileCount": verified.files.len(),
    });
    println!("{out}");
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let mut pkg_path: Option<PathBuf> = None;
    let mut expected_key_id: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--expected-key-id" => {
                i += 1;
                expected_key_id = args.get(i).cloned();
                if expected_key_id.is_none() {
                    return Err("--expected-key-id requires a value".to_owned());
                }
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unknown flag '{arg}' for verify"));
            }
            path_str => {
                if pkg_path.is_some() {
                    return Err(format!("unexpected argument '{path_str}' for verify"));
                }
                pkg_path = Some(PathBuf::from(path_str));
            }
        }
        i += 1;
    }

    let pkg_path = pkg_path.ok_or_else(|| "verify requires <package.deskpkg>".to_owned())?;
    let verified = read_and_verify_deskpkg_file(&pkg_path).map_err(|e| e.to_string())?;

    if let Some(expected) = expected_key_id
        && verified.manifest.publisher_key_id != expected
    {
        return Err(format!(
            "publisherKeyId mismatch: expected '{expected}', got '{}'",
            verified.manifest.publisher_key_id
        ));
    }

    let out = json!({
        "ok": true,
        "valid": true,
        "appId": verified.manifest.app_id,
        "name": verified.manifest.name,
        "version": verified.manifest.version,
        "publisherKeyId": verified.manifest.publisher_key_id,
        "releaseDigest": verified.release_digest,
        "fileCount": verified.files.len(),
    });
    println!("{out}");
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err("inspect requires exactly <package.deskpkg>".to_owned());
    }
    let pkg_path = Path::new(&args[0]);
    let verified = read_and_verify_deskpkg_file(pkg_path).map_err(|e| e.to_string())?;
    let entries: Vec<&String> = verified.files.keys().collect();
    let out = json!({
        "ok": true,
        "valid": true,
        "releaseDigest": verified.release_digest,
        "publisherKeyId": verified.manifest.publisher_key_id,
        "manifest": verified.manifest,
        "entries": entries,
    });
    println!("{out}");
    Ok(())
}

fn cmd_validate_appspec(args: &[String]) -> Result<(), String> {
    if args.len() != 1 || (args[0].starts_with('-') && args[0] != "-") {
        return Err("validate-appspec requires exactly <appspec.json|->".to_owned());
    }
    let input = read_input_str(&args[0])?;
    let spec = parse_and_validate_app_spec(&input).map_err(|e| e.to_string())?;
    let out = json!({
        "ok": true,
        "valid": true,
        "specVersion": spec.spec_version,
        "archetype": spec.archetype,
        "entity": spec.entity,
        "fieldCount": spec.fields.len(),
        "viewCount": spec.views.len(),
        "actionCount": spec.actions.len(),
    });
    println!("{out}");
    Ok(())
}

fn cmd_verify_rotation(args: &[String]) -> Result<(), String> {
    let mut statement_path: Option<String> = None;
    let mut sig_arg: Option<String> = None;
    let mut old_pub_arg: Option<String> = None;
    let mut expected_app_id: Option<Uuid> = None;
    let mut last_seq: Option<u64> = None;
    let mut target_release: Option<semver::Version> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--statement" => {
                i += 1;
                statement_path = args.get(i).cloned();
            }
            "--sig" => {
                i += 1;
                sig_arg = args.get(i).cloned();
            }
            "--old-pub" => {
                i += 1;
                old_pub_arg = args.get(i).cloned();
            }
            "--expected-app-id" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "--expected-app-id requires a value".to_owned())?;
                expected_app_id =
                    Some(Uuid::parse_str(s).map_err(|e| format!("invalid UUID '{s}': {e}"))?);
            }
            "--last-sequence" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "--last-sequence requires a value".to_owned())?;
                last_seq = Some(
                    s.parse::<u64>()
                        .map_err(|e| format!("invalid u64 '{s}': {e}"))?,
                );
            }
            "--target-release" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "--target-release requires a value".to_owned())?;
                target_release = Some(
                    semver::Version::parse(s).map_err(|e| format!("invalid SemVer '{s}': {e}"))?,
                );
            }
            other => return Err(format!("unknown argument '{other}' for verify-rotation")),
        }
        i += 1;
    }

    let statement_path =
        statement_path.ok_or_else(|| "verify-rotation requires --statement <path>".to_owned())?;
    let sig_arg =
        sig_arg.ok_or_else(|| "verify-rotation requires --sig <file_or_hex>".to_owned())?;
    let old_pub_arg =
        old_pub_arg.ok_or_else(|| "verify-rotation requires --old-pub <file_or_hex>".to_owned())?;

    let raw_json = read_input_str(&statement_path)?;
    let sig_bytes = read_fixed_bytes::<64>(&sig_arg, "signature")?;
    let old_pub_bytes = read_fixed_bytes::<32>(&old_pub_arg, "old public key")?;

    let verified = verify_key_rotation(
        &raw_json,
        &old_pub_bytes,
        &sig_bytes,
        expected_app_id,
        last_seq,
        target_release.as_ref(),
    )
    .map_err(|e| e.to_string())?;

    let out = json!({
        "ok": true,
        "valid": true,
        "appId": verified.app_uuid.hyphenated().to_string(),
        "newPublisherKeyId": verified.new_publisher_key_id,
        "sequence": verified.statement.sequence,
        "effectiveRelease": verified.effective_version.to_string(),
    });
    println!("{out}");
    Ok(())
}
