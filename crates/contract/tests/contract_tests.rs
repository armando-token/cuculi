#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use antropic_contract::desktop_host::{
    AiSuggestRequest, AiSuggestResult, parse_strict_host_payload,
};
use antropic_contract::{
    Capability, ContractError, DataCompatibility, DesktopHostError, FilesExportViewRequest,
    FilesExportViewResult, FilesImportTableResult, KeyRotationStatement, PackageManifest, Page,
    RecordsListRequest, RecordsUpdateRequest, VersionHandshake, build_deskpkg,
    canonicalize_jcs_string, parse_and_validate_app_spec, parse_and_validate_manifest,
    parse_minor_units, parse_strict_json, publisher_key_id, read_and_verify_deskpkg_bytes,
    read_and_verify_deskpkg_file, sha256_hex, sign_key_rotation, validate_package_extension,
    verify_key_rotation,
};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn new(name: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test_tmp")
            .join(format!("{name}_{}", Uuid::new_v4()));
        fs::create_dir_all(&base).expect("create test_tmp dir");
        Self { path: base }
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn minimal_1x1_png() -> Vec<u8> {
    // Valid PNG header + 13-byte IHDR for 1x1 RGBA + minimal IDAT/IEND markers
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&1u32.to_be_bytes()); // width = 1
    out.extend_from_slice(&1u32.to_be_bytes()); // height = 1
    out.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    out
}

fn minimal_1x1_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // length 11
        0x08, // precision
        0x00, 0x01, // height = 1
        0x00, 0x01, // width = 1
        0x01, 0x01, 0x11, 0x00, // 1 component
        0xFF, 0xD9, // EOI
    ]
}

fn minimal_1x1_webp() -> Vec<u8> {
    // RIFF + size + WEBP + VP8L + chunk size + 0x2F + packed (w-1=0, h-1=0)
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&17u32.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&5u32.to_le_bytes());
    out.push(0x2F);
    out.extend_from_slice(&0u32.to_le_bytes()); // w=1, h=1
    out
}

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}

fn sample_manifest_template() -> PackageManifest {
    PackageManifest {
        format: 1,
        app_id: "4a8410cc-4132-47c7-8bbb-91a96b62863c".to_owned(),
        name: "CSV Review".to_owned(),
        version: "1.0.0".to_owned(),
        host_range: ">=0.1.0 <0.2.0".to_owned(),
        sdk_major: 1,
        entry: "app/index.html".to_owned(),
        publisher_key_id: "0".repeat(64),
        data: DataCompatibility {
            family: "review".to_owned(),
            min_read: 1,
            write_version: 1,
        },
        capabilities: vec![
            Capability::RecordsRead,
            Capability::RecordsWrite,
            Capability::FileImport,
            Capability::FileExport,
        ],
        files: vec![],
    }
}

fn sample_payload_files() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        "app/index.html".to_owned(),
        b"<!doctype html><html><body>CSV Review</body></html>".to_vec(),
    );
    files.insert(
        "app/spec.json".to_owned(),
        fs::read(vectors_dir().join("app-spec/valid_csv_review_v1_0.json"))
            .expect("read sample app-spec"),
    );
    files.insert("assets/icon.png".to_owned(), minimal_1x1_png());
    files
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rfc8785ValidSuite {
    cases: Vec<Rfc8785ValidCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rfc8785ValidCase {
    name: String,
    input: String,
    expected_jcs: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsonCases {
    cases: Vec<RawJsonCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsonCase {
    name: String,
    raw_json: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestMeta {
    public_key_hex: String,
    publisher_key_id: String,
    release_digest: String,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotationMeta {
    app_id: String,
    old_public_key_hex: String,
    new_publisher_key_id: String,
    signature_hex: String,
    sequence: u64,
    effective_release: String,
}

#[test]
fn golden_rfc8785_jcs_and_duplicate_key_vectors() {
    let valid_raw =
        fs::read_to_string(vectors_dir().join("rfc8785/valid_vectors.json")).expect("read rfc8785");
    let valid_suite: Rfc8785ValidSuite = serde_json::from_str(&valid_raw).expect("parse suite");
    for case in valid_suite.cases {
        let strict = parse_strict_json(&case.input)
            .unwrap_or_else(|e| panic!("case '{}' failed parse: {e}", case.name));
        let jcs = canonicalize_jcs_string(&strict)
            .unwrap_or_else(|e| panic!("case '{}' failed jcs: {e}", case.name));
        assert_eq!(jcs, case.expected_jcs, "JCS mismatch for {}", case.name);
    }

    let dup_raw = fs::read_to_string(vectors_dir().join("rfc8785/invalid_duplicate_keys.json"))
        .expect("read dup cases");
    let dup_suite: RawJsonCases = serde_json::from_str(&dup_raw).expect("parse dup cases");
    for case in dup_suite.cases {
        let err = parse_strict_json(&case.raw_json)
            .expect_err(&format!("case '{}' should fail duplicate keys", case.name));
        assert!(
            matches!(err, ContractError::DuplicateJsonKey(_)),
            "expected DuplicateJsonKey for {}, got {err:?}",
            case.name
        );
    }

    // Non-finite numbers rejected
    assert!(parse_strict_json("{\"x\":1e500}").is_err());
    // Trailing garbage rejected
    assert!(parse_strict_json("{\"x\":1} trailing").is_err());
}

#[test]
fn golden_manifest_vectors_and_ed25519_verification() {
    for name in ["valid_csv_review_v1_0", "valid_csv_review_v1_1"] {
        let raw_json =
            fs::read_to_string(vectors_dir().join(format!("manifest/{name}.json"))).expect("read");
        let expected_jcs =
            fs::read(vectors_dir().join(format!("manifest/{name}.jcs"))).expect("read jcs");
        let meta_raw = fs::read_to_string(vectors_dir().join(format!("manifest/{name}.meta.json")))
            .expect("read meta");
        let meta: ManifestMeta = serde_json::from_str(&meta_raw).expect("parse meta");

        let (manifest, canonical_bytes) = parse_and_validate_manifest(&raw_json)
            .unwrap_or_else(|e| panic!("{name} manifest failed: {e}"));
        assert_eq!(canonical_bytes, expected_jcs, "JCS mismatch for {name}");
        assert_eq!(sha256_hex(&canonical_bytes), meta.release_digest);
        assert_eq!(manifest.publisher_key_id, meta.publisher_key_id);

        let pubkey: [u8; 32] = hex::decode(&meta.public_key_hex)
            .expect("hex pub")
            .try_into()
            .expect("32 bytes");
        let sig: [u8; 64] = hex::decode(&meta.signature_hex)
            .expect("hex sig")
            .try_into()
            .expect("64 bytes");
        assert_eq!(publisher_key_id(&pubkey), meta.publisher_key_id);
        antropic_contract::verify_package_manifest(&canonical_bytes, &pubkey, &sig)
            .unwrap_or_else(|e| panic!("signature failed for {name}: {e}"));
    }

    let invalid_raw =
        fs::read_to_string(vectors_dir().join("manifest/invalid_manifests.json")).expect("read");
    let invalid_suite: RawJsonCases = serde_json::from_str(&invalid_raw).expect("parse");
    for case in invalid_suite.cases {
        assert!(
            parse_and_validate_manifest(&case.raw_json).is_err(),
            "invalid manifest case '{}' unexpectedly passed",
            case.name
        );
    }
}

#[test]
fn golden_key_rotation_vectors_and_security_checks() {
    let raw_json = fs::read_to_string(vectors_dir().join("key-rotation/valid_rotation.json"))
        .expect("read rotation");
    let expected_jcs =
        fs::read(vectors_dir().join("key-rotation/valid_rotation.jcs")).expect("read jcs");
    let meta_raw = fs::read_to_string(vectors_dir().join("key-rotation/valid_rotation.meta.json"))
        .expect("read meta");
    let meta: RotationMeta = serde_json::from_str(&meta_raw).expect("parse meta");

    let old_pub: [u8; 32] = hex::decode(&meta.old_public_key_hex)
        .expect("hex")
        .try_into()
        .expect("32");
    let sig: [u8; 64] = hex::decode(&meta.signature_hex)
        .expect("hex")
        .try_into()
        .expect("64");
    let expected_app = Uuid::parse_str(&meta.app_id).expect("uuid");
    let target_ver = semver::Version::parse(&meta.effective_release).expect("semver");

    let verified = verify_key_rotation(
        &raw_json,
        &old_pub,
        &sig,
        Some(expected_app),
        Some(0),
        Some(&target_ver),
    )
    .expect("valid rotation must pass");
    assert_eq!(verified.canonical_bytes, expected_jcs);
    assert_eq!(verified.new_publisher_key_id, meta.new_publisher_key_id);
    assert_eq!(verified.statement.sequence, meta.sequence);

    // Replay / non-monotonic sequence rejected
    assert!(
        verify_key_rotation(&raw_json, &old_pub, &sig, Some(expected_app), Some(1), None).is_err()
    );
    // Wrong appId rejected
    assert!(
        verify_key_rotation(&raw_json, &old_pub, &sig, Some(Uuid::nil()), Some(0), None).is_err()
    );
    // Target release older than effectiveRelease rejected
    let older = semver::Version::parse("1.1.0").expect("semver");
    assert!(
        verify_key_rotation(
            &raw_json,
            &old_pub,
            &sig,
            Some(expected_app),
            Some(0),
            Some(&older)
        )
        .is_err()
    );
    // Signed by wrong (new) key instead of old key rejected
    let new_key = SigningKey::from_bytes(&[0x22; 32]);
    let stmt: KeyRotationStatement = serde_json::from_str(&raw_json).expect("stmt");
    let (_, bad_sig) = sign_key_rotation(&stmt, &new_key).expect("sign");
    assert!(
        verify_key_rotation(
            &raw_json,
            &old_pub,
            &bad_sig,
            Some(expected_app),
            Some(0),
            None
        )
        .is_err()
    );

    let invalid_raw = fs::read_to_string(vectors_dir().join("key-rotation/invalid_rotations.json"))
        .expect("read");
    let invalid_suite: RawJsonCases = serde_json::from_str(&invalid_raw).expect("parse");
    for case in invalid_suite.cases {
        assert!(
            verify_key_rotation(&case.raw_json, &old_pub, &sig, None, None, None).is_err(),
            "invalid rotation '{}' unexpectedly passed",
            case.name
        );
    }
}

#[test]
fn golden_app_spec_vectors() {
    for name in ["valid_csv_review_v1_0.json", "valid_csv_review_v1_1.json"] {
        let raw = fs::read_to_string(vectors_dir().join(format!("app-spec/{name}"))).expect("read");
        parse_and_validate_app_spec(&raw)
            .unwrap_or_else(|e| panic!("valid app-spec {name} failed: {e}"));
    }

    let invalid_raw =
        fs::read_to_string(vectors_dir().join("app-spec/invalid_app_specs.json")).expect("read");
    let invalid_suite: RawJsonCases = serde_json::from_str(&invalid_raw).expect("parse");
    for case in invalid_suite.cases {
        let res = parse_and_validate_app_spec(&case.raw_json);
        assert!(
            res.is_err(),
            "invalid app-spec '{}' unexpectedly passed",
            case.name
        );
        if case.name == "unsupported_action_kind" {
            let msg = res.unwrap_err().to_string();
            assert!(
                msg.contains("delete"),
                "error should name unsupported action kind, got: {msg}"
            );
        }
    }
}

#[test]
fn golden_desktop_host_vectors() {
    let raw = fs::read_to_string(vectors_dir().join("desktop-host/vectors.json")).expect("read");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("json");

    for s in doc["minorUnits"]["valid"].as_array().expect("arr") {
        assert!(parse_minor_units(s.as_str().expect("str")).is_ok());
    }
    for s in doc["minorUnits"]["invalid"].as_array().expect("arr") {
        assert!(
            parse_minor_units(s.as_str().expect("str")).is_err(),
            "minorUnit {:?} should fail",
            s
        );
    }

    for req in doc["validRequests"]["recordsList"].as_array().expect("arr") {
        let parsed: RecordsListRequest =
            parse_strict_host_payload(&req.to_string()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["invalidRequests"]["recordsList"]
        .as_array()
        .expect("arr")
    {
        let payload = case["payload"].to_string();
        let res =
            parse_strict_host_payload::<RecordsListRequest>(&payload).and_then(|r| r.validate());
        assert!(res.is_err(), "case {} should fail", case["name"]);
    }

    for req in doc["validRequests"]["recordsUpdate"]
        .as_array()
        .expect("arr")
    {
        let parsed: RecordsUpdateRequest =
            parse_strict_host_payload(&req.to_string()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["invalidRequests"]["recordsUpdate"]
        .as_array()
        .expect("arr")
    {
        let payload = case["payload"].to_string();
        let res =
            parse_strict_host_payload::<RecordsUpdateRequest>(&payload).and_then(|r| r.validate());
        assert!(res.is_err(), "case {} should fail", case["name"]);
    }

    for req in doc["validRequests"]["filesExportView"]
        .as_array()
        .expect("arr")
    {
        let parsed: FilesExportViewRequest =
            parse_strict_host_payload(&req.to_string()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["invalidRequests"]["filesExportView"]
        .as_array()
        .expect("arr")
    {
        let payload = case["payload"].to_string();
        let err = parse_strict_host_payload::<FilesExportViewRequest>(&payload)
            .expect_err("should reject");
        assert!(matches!(err, ContractError::ForbiddenAuthority(_)));
    }

    for req in doc["validRequests"]["aiSuggest"].as_array().expect("arr") {
        let parsed: AiSuggestRequest = parse_strict_host_payload(&req.to_string()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["invalidRequests"]["aiSuggest"].as_array().expect("arr") {
        let payload = case["payload"].to_string();
        let res =
            parse_strict_host_payload::<AiSuggestRequest>(&payload).and_then(|r| r.validate());
        assert!(res.is_err(), "case {} should fail", case["name"]);
    }

    for hs in doc["validRequests"]["handshake"].as_array().expect("arr") {
        let parsed: VersionHandshake = parse_strict_host_payload(&hs.to_string()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["invalidRequests"]["handshake"].as_array().expect("arr") {
        let parsed: VersionHandshake =
            parse_strict_host_payload(&case["payload"].to_string()).expect("parse");
        assert!(parsed.validate().is_err());
    }

    for p in doc["validResponses"]["pages"].as_array().expect("arr") {
        let parsed: Page = serde_json::from_value(p.clone()).expect("parse");
        parsed.validate().expect("validate");
    }
    for r in doc["validResponses"]["importResults"]
        .as_array()
        .expect("arr")
    {
        let parsed: FilesImportTableResult = serde_json::from_value(r.clone()).expect("parse");
        parsed.validate().expect("validate");
    }
    for r in doc["validResponses"]["exportResults"]
        .as_array()
        .expect("arr")
    {
        let parsed: FilesExportViewResult = serde_json::from_value(r.clone()).expect("parse");
        parsed.validate().expect("validate");
    }
    for r in doc["validResponses"]["aiResults"].as_array().expect("arr") {
        let parsed: AiSuggestResult = serde_json::from_value(r.clone()).expect("parse");
        parsed.validate().expect("validate");
    }

    for e in doc["errors"]["valid"].as_array().expect("arr") {
        let parsed: DesktopHostError = serde_json::from_value(e.clone()).expect("parse");
        parsed.validate().expect("validate");
    }
    for case in doc["errors"]["invalid"].as_array().expect("arr") {
        let parsed: DesktopHostError =
            serde_json::from_value(case["payload"].clone()).expect("parse");
        assert!(
            parsed.validate().is_err(),
            "case {} should fail",
            case["name"]
        );
    }
}

#[test]
fn deskpkg_roundtrip_and_image_formats() {
    let key = test_signing_key();
    let manifest = sample_manifest_template();
    let mut files = sample_payload_files();
    files.insert("assets/photo.jpg".to_owned(), minimal_1x1_jpeg());
    files.insert("assets/badge.webp".to_owned(), minimal_1x1_webp());
    files.insert("notices/EMPTY.txt".to_owned(), Vec::new()); // 0/0 empty file allowed

    let (zip_bytes, built) = build_deskpkg(&manifest, &key, &files).expect("build valid deskpkg");
    let verified = read_and_verify_deskpkg_bytes(&zip_bytes).expect("verify valid deskpkg");
    assert_eq!(verified.release_digest, built.release_digest);
    assert_eq!(verified.files.len(), 6);

    // Extension checks
    assert!(validate_package_extension(Path::new("app.deskpkg")).is_ok());
    assert!(validate_package_extension(Path::new("app.oap")).is_err());
    assert!(validate_package_extension(Path::new("app.gapp")).is_err());
    assert!(validate_package_extension(Path::new("app.genapp")).is_err());
    assert!(validate_package_extension(Path::new("app.zip")).is_err());
}

type RawZipEntry<'a> = (&'a str, &'a [u8], CompressionMethod, Option<u32>, bool);

fn write_raw_zip(entries: &[RawZipEntry<'_>]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data, method, mode, is_dir) in entries {
            let mut opts = SimpleFileOptions::default().compression_method(*method);
            if let Some(m) = mode {
                opts = opts.unix_permissions(*m);
            }
            if *is_dir {
                writer.add_directory(*name, opts).expect("add dir");
            } else {
                writer.start_file(*name, opts).expect("start file");
                writer.write_all(data).expect("write");
            }
        }
        writer.finish().expect("finish");
    }
    cursor.into_inner()
}

#[test]
fn deskpkg_rejects_security_violations_and_zip_bombs() {
    let key = test_signing_key();
    let manifest = sample_manifest_template();

    // 1. Ratio bomb (> 100:1): 200 KiB of zeros compressed down to < 500 bytes
    let zeros = vec![0u8; 200 * 1024];
    let mut bomb_files = sample_payload_files();
    bomb_files.insert("app/zeros.txt".to_owned(), zeros);
    let (bomb_zip, _) = build_deskpkg(&manifest, &key, &bomb_files).expect("build");
    let err = read_and_verify_deskpkg_bytes(&bomb_zip).expect_err("ratio bomb must fail");
    assert!(matches!(
        err,
        ContractError::PackageLimitExceeded {
            limit: "EXPANSION_RATIO_EXCEEDED",
            ..
        }
    ));

    // 2. Member size > 8 MiB (incompressible random-like pattern so ratio <= 100:1)
    let mut big = Vec::with_capacity(8 * 1024 * 1024 + 10);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..(8 * 1024 * 1024 + 10) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        big.push((state >> 24) as u8);
    }
    let big_zip = write_raw_zip(&[(
        "app/big.txt",
        &big,
        CompressionMethod::Stored,
        Some(0o644),
        false,
    )]);
    let err = read_and_verify_deskpkg_bytes(&big_zip).expect_err(">8 MiB member must fail");
    assert!(matches!(
        err,
        ContractError::PackageLimitExceeded {
            limit: "MEMBER_SIZE_EXCEEDED",
            ..
        }
    ));

    // 3. Entry count > 1024
    let mut many_entries: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..1025 {
        many_entries.push((format!("notices/n{i:04}.txt"), b"ok".to_vec()));
    }
    let refs: Vec<RawZipEntry<'_>> = many_entries
        .iter()
        .map(|(k, v)| {
            (
                k.as_str(),
                v.as_slice(),
                CompressionMethod::Stored,
                Some(0o644),
                false,
            )
        })
        .collect();
    let many_zip = write_raw_zip(&refs);
    let err = read_and_verify_deskpkg_bytes(&many_zip).expect_err(">1024 entries must fail");
    assert!(matches!(
        err,
        ContractError::PackageLimitExceeded {
            limit: "ENTRY_COUNT_EXCEEDED",
            ..
        }
    ));

    // 4. Directory entry rejected
    let dir_zip = write_raw_zip(&[("app/", b"", CompressionMethod::Stored, Some(0o755), true)]);
    assert!(read_and_verify_deskpkg_bytes(&dir_zip).is_err());

    // 5. Symlink mode rejected (0o120777)
    let sym_zip = write_raw_zip(&[(
        "app/link.txt",
        b"/etc/passwd",
        CompressionMethod::Stored,
        Some(0o120777),
        false,
    )]);
    assert!(read_and_verify_deskpkg_bytes(&sym_zip).is_err());

    // 6. Executable permission bit rejected (0o100755)
    let exec_zip = write_raw_zip(&[(
        "app/run.txt",
        b"echo hi",
        CompressionMethod::Stored,
        Some(0o100755),
        false,
    )]);
    assert!(read_and_verify_deskpkg_bytes(&exec_zip).is_err());

    // 7. Hidden OS files & path traversal
    for bad_path in [
        ".DS_Store",
        "app/._index.html",
        "__MACOSX/app/index.html",
        "app/../secret.txt",
        "app\\index.html",
        "/abs/path.txt",
    ] {
        let z = write_raw_zip(&[(
            bad_path,
            b"x",
            CompressionMethod::Stored,
            Some(0o644),
            false,
        )]);
        assert!(
            read_and_verify_deskpkg_bytes(&z).is_err(),
            "bad path '{bad_path}' should fail"
        );
    }

    // 8. Unsorted entries & case-insensitive collision
    let unsorted_zip = write_raw_zip(&[
        (
            "app/z.js",
            b"1",
            CompressionMethod::Stored,
            Some(0o644),
            false,
        ),
        (
            "app/a.js",
            b"2",
            CompressionMethod::Stored,
            Some(0o644),
            false,
        ),
    ]);
    assert!(read_and_verify_deskpkg_bytes(&unsorted_zip).is_err());

    let collision_zip = write_raw_zip(&[
        (
            "app/Index.html",
            b"1",
            CompressionMethod::Stored,
            Some(0o644),
            false,
        ),
        (
            "app/index.html",
            b"2",
            CompressionMethod::Stored,
            Some(0o644),
            false,
        ),
    ]);
    assert!(read_and_verify_deskpkg_bytes(&collision_zip).is_err());

    // 9. Disguised Mach-O binary & nested ZIP & oversized PNG
    let macho_zip = write_raw_zip(&[(
        "assets/icon.png",
        &[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0],
        CompressionMethod::Stored,
        Some(0o644),
        false,
    )]);
    assert!(read_and_verify_deskpkg_bytes(&macho_zip).is_err());

    let mut bad_png = minimal_1x1_png();
    bad_png[16..20].copy_from_slice(&5000u32.to_be_bytes()); // width 5000 > 4096
    let bad_png_zip = write_raw_zip(&[(
        "assets/icon.png",
        &bad_png,
        CompressionMethod::Stored,
        Some(0o644),
        false,
    )]);
    assert!(read_and_verify_deskpkg_bytes(&bad_png_zip).is_err());

    // 10. Tampered member bytes inside signed package (same length, 1 byte changed)
    let (valid_zip, verified) =
        build_deskpkg(&manifest, &key, &sample_payload_files()).expect("build");
    let mut tampered_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    tampered_entries.insert(
        "META-INF/publisher.pub".to_owned(),
        verified.publisher_pubkey.to_vec(),
    );
    tampered_entries.insert(
        "META-INF/signature.ed25519".to_owned(),
        verified.signature.to_vec(),
    );
    tampered_entries.insert(
        "manifest.json".to_owned(),
        verified.canonical_manifest_bytes.clone(),
    );
    for (k, mut v) in verified.files {
        if k == "app/index.html" {
            v[0] ^= 0x01; // flip 1 byte keeping identical length
        }
        tampered_entries.insert(k, v);
    }
    let tampered_refs: Vec<RawZipEntry<'_>> = tampered_entries
        .iter()
        .map(|(k, v)| {
            (
                k.as_str(),
                v.as_slice(),
                CompressionMethod::Stored,
                Some(0o644),
                false,
            )
        })
        .collect();
    let tampered_zip = write_raw_zip(&tampered_refs);
    assert!(read_and_verify_deskpkg_bytes(&valid_zip).is_ok());
    assert!(read_and_verify_deskpkg_bytes(&tampered_zip).is_err());

    // 11. Spoofed ZIP central-directory uncompressed size (header lies about decompressed bytes)
    let mismatch_zip = {
        let mut z = valid_zip;
        if let Some(pos) = z.windows(4).position(|w| w == b"PK\x01\x02") {
            z[pos + 24] ^= 0x01;
        }
        z
    };
    assert!(read_and_verify_deskpkg_bytes(&mismatch_zip).is_err());
}

#[test]
fn antropic_pkg_cli_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_antropic-pkg");
    let work = TempWorkDir::new("cli_e2e");

    // 1. keygen --seed-hex
    let out = Command::new(bin)
        .args([
            "keygen",
            "--seed-hex",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .output()
        .expect("run keygen");
    assert!(out.status.success());
    let key_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse keygen");
    let pub_key_id = key_json["publisherKeyId"].as_str().expect("id");
    assert_eq!(pub_key_id.len(), 64);

    // 2. canon-jcs --digest
    let vec_manifest = vectors_dir().join("manifest/valid_csv_review_v1_0.json");
    let out = Command::new(bin)
        .args(["canon-jcs", vec_manifest.to_str().unwrap(), "--digest"])
        .output()
        .expect("run canon-jcs");
    assert!(out.status.success());
    let jcs_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse jcs");
    assert_eq!(jcs_json["ok"], true);
    assert_eq!(jcs_json["releaseDigest"].as_str().unwrap().len(), 64);

    // 3. pack -> inspect -> verify -> verify --expected-key-id
    let payload_dir = work.path.join("payload");
    fs::create_dir_all(payload_dir.join("app")).unwrap();
    fs::create_dir_all(payload_dir.join("assets")).unwrap();
    fs::write(
        payload_dir.join("app/index.html"),
        b"<!doctype html><html><body>Hi</body></html>",
    )
    .unwrap();
    fs::copy(
        vectors_dir().join("app-spec/valid_csv_review_v1_0.json"),
        payload_dir.join("app/spec.json"),
    )
    .unwrap();
    fs::write(payload_dir.join("assets/icon.png"), minimal_1x1_png()).unwrap();

    let manifest_template = serde_json::json!({
        "format": 1,
        "appId": "4a8410cc-4132-47c7-8bbb-91a96b62863c",
        "name": "CSV Review",
        "version": "1.0.0",
        "hostRange": ">=0.1.0 <0.2.0",
        "sdkMajor": 1,
        "entry": "app/index.html",
        "publisherKeyId": pub_key_id,
        "data": { "family": "review", "minRead": 1, "writeVersion": 1 },
        "capabilities": ["records.read", "records.write"],
        "files": []
    });
    let manifest_path = work.path.join("manifest.json");
    fs::write(&manifest_path, manifest_template.to_string()).unwrap();

    let pkg_path = work.path.join("csv-review.deskpkg");
    let out = Command::new(bin)
        .args([
            "pack",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--dir",
            payload_dir.to_str().unwrap(),
            "--key",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--out",
            pkg_path.to_str().unwrap(),
        ])
        .output()
        .expect("run pack");
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let inspect_out = Command::new(bin)
        .args(["inspect", pkg_path.to_str().unwrap()])
        .output()
        .expect("run inspect");
    assert!(inspect_out.status.success());
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("parse inspect");
    assert_eq!(inspect_json["valid"], true);
    assert_eq!(inspect_json["publisherKeyId"], pub_key_id);

    let verify_out = Command::new(bin)
        .args([
            "verify",
            pkg_path.to_str().unwrap(),
            "--expected-key-id",
            pub_key_id,
        ])
        .output()
        .expect("run verify");
    assert!(verify_out.status.success());

    // Wrong expected-key-id must fail non-zero
    let bad_verify = Command::new(bin)
        .args([
            "verify",
            pkg_path.to_str().unwrap(),
            "--expected-key-id",
            &"0".repeat(64),
        ])
        .output()
        .expect("run bad verify");
    assert!(!bad_verify.status.success());

    // Tampered .deskpkg rejected
    let tampered_path = work.path.join("tampered.deskpkg");
    let mut bytes = fs::read(&pkg_path).unwrap();
    let len = bytes.len();
    bytes[len / 2] ^= 0xFF;
    fs::write(&tampered_path, &bytes).unwrap();
    let tampered_verify = Command::new(bin)
        .args(["verify", tampered_path.to_str().unwrap()])
        .output()
        .expect("run tampered verify");
    assert!(!tampered_verify.status.success());

    // Verify reading via file rejects wrong extension too
    let wrong_ext = work.path.join("bad.zip");
    fs::copy(&pkg_path, &wrong_ext).unwrap();
    assert!(read_and_verify_deskpkg_file(&wrong_ext).is_err());

    // 4. validate-appspec
    let spec_ok = Command::new(bin)
        .args([
            "validate-appspec",
            vectors_dir()
                .join("app-spec/valid_csv_review_v1_1.json")
                .to_str()
                .unwrap(),
        ])
        .output()
        .expect("run validate-appspec");
    assert!(spec_ok.status.success());

    let bad_spec_path = work.path.join("bad_spec.json");
    fs::write(&bad_spec_path, "{\"specVersion\":99}").unwrap();
    let spec_bad = Command::new(bin)
        .args(["validate-appspec", bad_spec_path.to_str().unwrap()])
        .output()
        .expect("run bad validate-appspec");
    assert!(!spec_bad.status.success());

    // 5. verify-rotation
    let rot_meta_raw =
        fs::read_to_string(vectors_dir().join("key-rotation/valid_rotation.meta.json")).unwrap();
    let rot_meta: RotationMeta = serde_json::from_str(&rot_meta_raw).unwrap();
    let rot_out = Command::new(bin)
        .args([
            "verify-rotation",
            "--statement",
            vectors_dir()
                .join("key-rotation/valid_rotation.json")
                .to_str()
                .unwrap(),
            "--sig",
            &rot_meta.signature_hex,
            "--old-pub",
            &rot_meta.old_public_key_hex,
            "--expected-app-id",
            &rot_meta.app_id,
            "--last-sequence",
            "0",
            "--target-release",
            "1.2.0",
        ])
        .output()
        .expect("run verify-rotation");
    assert!(
        rot_out.status.success(),
        "verify-rotation failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
}
