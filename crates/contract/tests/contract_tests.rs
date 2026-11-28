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
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, 1, 1);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().expect("png header");
    writer
        .write_image_data(&[255, 0, 0, 255])
        .expect("png data");
    drop(writer);
    out
}

fn minimal_1x1_jpeg() -> Vec<u8> {
    // Valid 1x1 8-bit grayscale baseline JPEG (SOF0)
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8]); // SOI
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]); // DQT id=0
    out.extend_from_slice(&[1u8; 64]);
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]); // SOF0 1x1
    out.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x14, 0x00, // DHT DC id=0
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
    ]);
    out.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x14, 0x10, // DHT AC id=0
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
    ]);
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
    ]);
    out.push(0x3F); // DC=0 (bit 0), AC=EOB (bit 0), 1-padded
    out.extend_from_slice(&[0xFF, 0xD9]); // EOI
    out
}

fn minimal_1x1_webp() -> Vec<u8> {
    let mut out = Vec::new();
    let encoder = image_webp::WebPEncoder::new(&mut out);
    encoder
        .encode(&[255, 0, 0, 255], 1, 1, image_webp::ColorType::Rgba8)
        .expect("webp encode");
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
        let res = parse_strict_host_payload::<FilesExportViewRequest>(&payload)
            .and_then(|r| r.validate());
        let err = res.expect_err(&format!("case {} should fail", case["name"]));
        if case["name"]
            .as_str()
            .is_some_and(|n| n.starts_with("spoof_"))
        {
            assert!(matches!(err, ContractError::ForbiddenAuthority(_)));
        }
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
    for case in doc["invalidResponses"]["pages"].as_array().expect("arr") {
        let parsed: Page = serde_json::from_value(case["payload"].clone()).expect("parse");
        assert!(
            parsed.validate().is_err(),
            "invalid page case {} should fail",
            case["name"]
        );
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

#[test]
fn parity_manifest_host_range_and_lone_surrogates() {
    let base_raw = fs::read_to_string(vectors_dir().join("manifest/valid_csv_review_v1_0.json"))
        .expect("read valid manifest");
    let mut base: serde_json::Value = serde_json::from_str(&base_raw).expect("json");

    for hr in [
        "0.1.x",
        "0.1.*",
        "1.x.x",
        ">=0.1.0+build.1",
        "~0.1.x",
        ">=0.1.0-01a",
    ] {
        base["hostRange"] = serde_json::Value::String(hr.to_owned());
        assert!(
            parse_and_validate_manifest(&base.to_string()).is_ok(),
            "valid hostRange '{hr}' should pass"
        );
    }

    // Name Unicode scalar count: 128 emojis passes, 129 fails, C1 control U+0085 fails
    base["hostRange"] = serde_json::Value::String(">=0.1.0 <0.2.0".to_owned());
    base["name"] = serde_json::Value::String("😀".repeat(128));
    assert!(parse_and_validate_manifest(&base.to_string()).is_ok());

    base["name"] = serde_json::Value::String("😀".repeat(129));
    assert!(parse_and_validate_manifest(&base.to_string()).is_err());

    base["name"] = serde_json::Value::String("App\u{0085}Name".to_owned());
    assert!(parse_and_validate_manifest(&base.to_string()).is_err());

    // Lone surrogates rejected at parse time; valid surrogate pair accepted
    for bad in [
        r#"{"x":"\uD800"}"#,
        r#"{"x":"\uDC00"}"#,
        r#"{"x":"\uD800\uD800"}"#,
        r#"{"\uD800":1}"#,
    ] {
        assert!(
            parse_strict_json(bad).is_err(),
            "lone surrogate {bad} should fail"
        );
        assert!(
            parse_and_validate_app_spec(bad).is_err(),
            "appspec lone surrogate {bad} should fail"
        );
    }
    assert!(parse_strict_json(r#"{"x":"\uD83D\uDE00"}"#).is_ok());
}

fn deflate_raw_bytes(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).expect("deflate write");
    enc.finish().expect("deflate finish")
}

struct CustomZipMember<'a> {
    name: &'a [u8],
    payload: &'a [u8],
    method: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    extra: &'a [u8],
    lfh_extra: &'a [u8],
    lfh_name: Option<&'a [u8]>,
    lfh_crc: Option<u32>,
    lfh_comp: Option<u32>,
    lfh_uncomp: Option<u32>,
    flags: u16,
}

impl<'a> CustomZipMember<'a> {
    fn stored(name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name: name.as_bytes(),
            payload: data,
            method: 0,
            crc32: crc32fast::hash(data),
            comp_size: data.len() as u32,
            uncomp_size: data.len() as u32,
            extra: &[],
            lfh_extra: &[],
            lfh_name: None,
            lfh_crc: None,
            lfh_comp: None,
            lfh_uncomp: None,
            flags: 0,
        }
    }
}

fn build_custom_zip(
    members: &[CustomZipMember<'_>],
    prepend: &[u8],
    gap_after_first: &[u8],
    append_after_eocd: &[u8],
    eocd_total_override: Option<u16>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prepend);
    let mut offsets = Vec::with_capacity(members.len());

    for (idx, m) in members.iter().enumerate() {
        if idx == 1 && !gap_after_first.is_empty() {
            out.extend_from_slice(gap_after_first);
        }
        offsets.push(out.len() as u32);
        let lfh_name = m.lfh_name.unwrap_or(m.name);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&m.flags.to_le_bytes());
        out.extend_from_slice(&m.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&m.lfh_crc.unwrap_or(m.crc32).to_le_bytes());
        out.extend_from_slice(&m.lfh_comp.unwrap_or(m.comp_size).to_le_bytes());
        out.extend_from_slice(&m.lfh_uncomp.unwrap_or(m.uncomp_size).to_le_bytes());
        out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(m.lfh_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(lfh_name);
        out.extend_from_slice(m.lfh_extra);
        out.extend_from_slice(m.payload);
    }

    let cd_offset = out.len() as u32;
    for (idx, m) in members.iter().enumerate() {
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&(3u16 << 8 | 20u16).to_le_bytes()); // unix + v20
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&m.flags.to_le_bytes());
        out.extend_from_slice(&m.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&m.crc32.to_le_bytes());
        out.extend_from_slice(&m.comp_size.to_le_bytes());
        out.extend_from_slice(&m.uncomp_size.to_le_bytes());
        out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(m.extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // int attr
        out.extend_from_slice(&((0o100644u32) << 16).to_le_bytes()); // ext attr
        out.extend_from_slice(&offsets[idx].to_le_bytes());
        out.extend_from_slice(m.name);
        out.extend_from_slice(m.extra);
    }
    let cd_size = (out.len() as u32) - cd_offset;
    let total = eocd_total_override.unwrap_or(members.len() as u16);

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(append_after_eocd);
    out
}

#[test]
fn deskpkg_rejects_zip_container_shadowing_and_structural_tampering() {
    let key = test_signing_key();
    let manifest = sample_manifest_template();
    let (_, verified) = build_deskpkg(&manifest, &key, &sample_payload_files()).expect("build");

    let pub_bytes = verified.publisher_pubkey.to_vec();
    let sig_bytes = verified.signature.to_vec();
    let manifest_bytes = verified.canonical_manifest_bytes.clone();
    let idx_bytes = verified.files["app/index.html"].clone();
    let spec_bytes = verified.files["app/spec.json"].clone();
    let png_bytes = verified.files["assets/icon.png"].clone();

    // 1. Duplicate CD entry shadowing (evil app/index.html + signed app/index.html)
    let dup_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", b"EVIL_UNVERIFIED_PAYLOAD"),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        &[],
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&dup_zip).is_err());

    // 2. EOCD total_entries mismatch vs parsed CD entries
    let eocd_mismatch = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        &[],
        Some(5),
    );
    assert!(read_and_verify_deskpkg_bytes(&eocd_mismatch).is_err());

    // 3a. Trailing garbage after EOCD
    let trailing_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        b"TRAILING_GARBAGE",
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&trailing_zip).is_err());

    // 3b. Prepended garbage before first LFH (archive_offset > 0)
    let prepended_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        b"PREPEND!",
        &[],
        &[],
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&prepended_zip).is_err());

    // 3c. Unlisted LFH in gap between entries
    let gap_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        b"PK\x03\x04hidden_unlisted_lfh",
        &[],
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&gap_zip).is_err());

    // 3d. Overlapping entries (manually shift 2nd entry CD local_header_offset into 1st entry)
    let mut overlap_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            CustomZipMember::stored("app/index.html", &idx_bytes),
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        &[],
        None,
    );
    if let Some(cd1) = overlap_zip.windows(4).position(|w| w == b"PK\x01\x02")
        && let Some(rel) = overlap_zip[cd1 + 4..]
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
    {
        let cd2 = cd1 + 4 + rel;
        // Point cd2's local_header_offset to 0 (overlapping cd1)
        overlap_zip[cd2 + 42..cd2 + 46].copy_from_slice(&0u32.to_le_bytes());
    }
    assert!(read_and_verify_deskpkg_bytes(&overlap_zip).is_err());

    // 3e. LFH-vs-CDFH filename mismatch
    let mut lfh_mismatch_member = CustomZipMember::stored("app/index.html", &idx_bytes);
    lfh_mismatch_member.lfh_name = Some(b"app/other.html");
    let lfh_mismatch_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            lfh_mismatch_member,
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        &[],
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&lfh_mismatch_zip).is_err());

    // 3f. 0x7075 Info-ZIP Unicode Path spoofing
    let name_crc = crc32fast::hash(b"app/index.html");
    let mut upath_extra = vec![0x75, 0x70]; // 0x7075 LE
    let payload_len = (5 + b"app/evil.html".len()) as u16;
    upath_extra.extend_from_slice(&payload_len.to_le_bytes());
    upath_extra.push(1); // version
    upath_extra.extend_from_slice(&name_crc.to_le_bytes());
    upath_extra.extend_from_slice(b"app/evil.html");
    let mut upath_member = CustomZipMember::stored("app/index.html", &idx_bytes);
    upath_member.extra = &upath_extra;
    let upath_zip = build_custom_zip(
        &[
            CustomZipMember::stored("META-INF/publisher.pub", &pub_bytes),
            CustomZipMember::stored("META-INF/signature.ed25519", &sig_bytes),
            upath_member,
            CustomZipMember::stored("app/spec.json", &spec_bytes),
            CustomZipMember::stored("assets/icon.png", &png_bytes),
            CustomZipMember::stored("manifest.json", &manifest_bytes),
        ],
        &[],
        &[],
        &[],
        None,
    );
    assert!(read_and_verify_deskpkg_bytes(&upath_zip).is_err());
}

#[test]
fn deskpkg_metered_deflate_catches_spoofed_sizes_and_trailing_stream_bytes() {
    let zeros_200k = vec![0u8; 204_800];
    let deflated_200k = deflate_raw_bytes(&zeros_200k);
    assert!(deflated_200k.len() < 1024);

    // 4. Spoofed compressed_size = 100_000 on <1 KiB -> 204,800B deflate stream (padded with zeros)
    let mut padded_payload = deflated_200k.clone();
    padded_payload.resize(100_000, 0xAA);
    let spoof_comp_zip = build_custom_zip(
        &[CustomZipMember {
            name: b"app/trick.txt",
            payload: &padded_payload,
            method: 8,
            crc32: crc32fast::hash(&zeros_200k),
            comp_size: 100_000,
            uncomp_size: 204_800,
            extra: &[],
            lfh_extra: &[],
            lfh_name: None,
            lfh_crc: None,
            lfh_comp: None,
            lfh_uncomp: None,
            flags: 0,
        }],
        &[],
        &[],
        &[],
        None,
    );
    let err = read_and_verify_deskpkg_bytes(&spoof_comp_zip).expect_err("spoofed comp_size bomb");
    assert!(
        matches!(
            err,
            ContractError::PackageLimitExceeded {
                limit: "EXPANSION_RATIO_EXCEEDED",
                ..
            }
        ),
        "expected EXPANSION_RATIO_EXCEEDED, got {err:?}"
    );

    // 5a. Spoofed uncompressed_size = 100 on 9 MiB deflate stream -> MEMBER_SIZE_EXCEEDED
    let mut state: u32 = 0xCAFE_BABE;
    let mut nine_mib = Vec::with_capacity(9 * 1024 * 1024);
    for i in 0..(9 * 1024 * 1024) {
        if i % 64 == 0 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        }
        nine_mib.push((state >> 24) as u8);
    }
    let deflated_9m = deflate_raw_bytes(&nine_mib);
    let spoof_uncomp_9m = build_custom_zip(
        &[CustomZipMember {
            name: b"app/bomb.txt",
            payload: &deflated_9m,
            method: 8,
            crc32: crc32fast::hash(&nine_mib),
            comp_size: deflated_9m.len() as u32,
            uncomp_size: 100, // spoofed!
            extra: &[],
            lfh_extra: &[],
            lfh_name: None,
            lfh_crc: None,
            lfh_comp: None,
            lfh_uncomp: None,
            flags: 0,
        }],
        &[],
        &[],
        &[],
        None,
    );
    let err = read_and_verify_deskpkg_bytes(&spoof_uncomp_9m).expect_err("9 MiB spoofed size");
    assert!(
        matches!(
            err,
            ContractError::PackageLimitExceeded {
                limit: "MEMBER_SIZE_EXCEEDED",
                ..
            }
        ),
        "expected MEMBER_SIZE_EXCEEDED, got {err:?}"
    );

    // 5b. Spoofed uncompressed_size = 100 on 204,800B / ~216B stream -> EXPANSION_RATIO_EXCEEDED
    let spoof_uncomp_ratio = build_custom_zip(
        &[CustomZipMember {
            name: b"app/bomb.txt",
            payload: &deflated_200k,
            method: 8,
            crc32: crc32fast::hash(&zeros_200k),
            comp_size: deflated_200k.len() as u32,
            uncomp_size: 100,
            extra: &[],
            lfh_extra: &[],
            lfh_name: None,
            lfh_crc: None,
            lfh_comp: None,
            lfh_uncomp: None,
            flags: 0,
        }],
        &[],
        &[],
        &[],
        None,
    );
    let err = read_and_verify_deskpkg_bytes(&spoof_uncomp_ratio).expect_err("ratio spoofed size");
    assert!(
        matches!(
            err,
            ContractError::PackageLimitExceeded {
                limit: "EXPANSION_RATIO_EXCEEDED",
                ..
            }
        ),
        "expected EXPANSION_RATIO_EXCEEDED, got {err:?}"
    );

    // 6. Trailing bytes after deflate end-of-block (valid <=100:1 ratio) -> InvalidArchive
    let normal_data = b"hello world! hello world! hello world!";
    let mut trailing_deflate = deflate_raw_bytes(normal_data);
    trailing_deflate.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let trailing_stream_zip = build_custom_zip(
        &[CustomZipMember {
            name: b"app/hello.txt",
            payload: &trailing_deflate,
            method: 8,
            crc32: crc32fast::hash(normal_data),
            comp_size: trailing_deflate.len() as u32,
            uncomp_size: normal_data.len() as u32,
            extra: &[],
            lfh_extra: &[],
            lfh_name: None,
            lfh_crc: None,
            lfh_comp: None,
            lfh_uncomp: None,
            flags: 0,
        }],
        &[],
        &[],
        &[],
        None,
    );
    assert!(matches!(
        read_and_verify_deskpkg_bytes(&trailing_stream_zip),
        Err(ContractError::InvalidArchive(_))
    ));
}

#[test]
fn deskpkg_image_hardening_polyglots_variants_and_truncation() {
    let key = test_signing_key();
    let manifest = sample_manifest_template();

    let make_pkg = |asset_name: &str, bytes: Vec<u8>| -> Result<(), ContractError> {
        let mut files = sample_payload_files();
        files.insert(asset_name.to_owned(), bytes);
        let (zip_bytes, _) = build_deskpkg(&manifest, &key, &files)?;
        read_and_verify_deskpkg_bytes(&zip_bytes).map(|_| ())
    };

    // 7a. Header-only polyglot PNG (IHDR + PK\x03\x04) & JPEG (SOF0 + \x7fELF)
    let mut poly_png = Vec::new();
    poly_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    poly_png.extend_from_slice(&13u32.to_be_bytes());
    poly_png.extend_from_slice(b"IHDR");
    poly_png.extend_from_slice(&1u32.to_be_bytes());
    poly_png.extend_from_slice(&1u32.to_be_bytes());
    poly_png.extend_from_slice(&[8, 6, 0, 0, 0]);
    poly_png.extend_from_slice(&[0; 4]);
    poly_png.extend_from_slice(b"PK\x03\x04");
    poly_png.extend_from_slice(&[0; 32]);
    assert!(make_pkg("assets/poly.png", poly_png).is_err());

    let mut poly_jpg = vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ];
    poly_jpg.extend_from_slice(b"\x7fELF");
    poly_jpg.extend_from_slice(&[0; 32]);
    assert!(make_pkg("assets/poly.jpg", poly_jpg).is_err());

    // 7b. Valid PNG/JPEG/WebP with trailing bytes after IEND/EOI/RIFF-end -> rejected
    let mut png_trailing = minimal_1x1_png();
    png_trailing.extend_from_slice(b"extra");
    assert!(make_pkg("assets/trail.png", png_trailing).is_err());

    let mut jpg_trailing = minimal_1x1_jpeg();
    jpg_trailing.extend_from_slice(b"extra");
    assert!(make_pkg("assets/trail.jpg", jpg_trailing).is_err());

    let mut webp_trailing = minimal_1x1_webp();
    webp_trailing.extend_from_slice(b"extra");
    assert!(make_pkg("assets/trail.webp", webp_trailing).is_err());

    // 7c. Valid PNG with tEXt chunk containing PK\x03\x04 before IEND -> rejected
    let base_png = minimal_1x1_png();
    let iend_pos = base_png.len() - 12;
    let mut png_with_text = base_png[..iend_pos].to_vec();
    let text_payload = b"Comment\0PK\x03\x04hidden";
    let mut text_crc_in = Vec::from(b"tEXt".as_slice());
    text_crc_in.extend_from_slice(text_payload);
    png_with_text.extend_from_slice(&(text_payload.len() as u32).to_be_bytes());
    png_with_text.extend_from_slice(&text_crc_in);
    png_with_text.extend_from_slice(&crc32fast::hash(&text_crc_in).to_be_bytes());
    png_with_text.extend_from_slice(&base_png[iend_pos..]);
    assert!(make_pkg("assets/text_magic.png", png_with_text).is_err());

    // 8a. Valid & corrupt extended JPEG (SOF1) and progressive JPEG (SOF2)
    let mut sof1_jpg = minimal_1x1_jpeg();
    let sof0_idx = sof1_jpg.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
    sof1_jpg[sof0_idx + 1] = 0xC1;
    assert!(make_pkg("assets/sof1.jpg", sof1_jpg.clone()).is_ok());
    let mut corrupt_sof1 = sof1_jpg;
    corrupt_sof1[sof0_idx + 14] ^= 0xFF; // corrupt DHT/scan
    assert!(make_pkg("assets/sof1_bad.jpg", corrupt_sof1).is_err());

    // Valid progressive JPEG (SOF2): DC scan + AC scan
    let mut sof2_jpg = Vec::new();
    sof2_jpg.extend_from_slice(&[0xFF, 0xD8]);
    sof2_jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    sof2_jpg.extend_from_slice(&[1u8; 64]);
    sof2_jpg.extend_from_slice(&[
        0xFF, 0xC2, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    sof2_jpg.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x14, 0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
    ]);
    sof2_jpg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x7F,
    ]);
    sof2_jpg.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x14, 0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
    ]);
    sof2_jpg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x01, 0x3F, 0x00, 0x7F,
    ]);
    sof2_jpg.extend_from_slice(&[0xFF, 0xD9]);
    assert!(make_pkg("assets/sof2.jpg", sof2_jpg.clone()).is_ok());

    let mut truncated_sof2 = sof2_jpg;
    truncated_sof2.truncate(truncated_sof2.len() - 4);
    truncated_sof2.extend_from_slice(&[0xFF, 0xD9]);
    assert!(make_pkg("assets/sof2_bad.jpg", truncated_sof2).is_err());

    // 8b. Valid & corrupt lossy WebP (VP8 )
    let vp8_webp: Vec<u8> = vec![
        0x52, 0x49, 0x46, 0x46, 0x3c, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38,
        0x20, 0x30, 0x00, 0x00, 0x00, 0xd0, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x01, 0x00, 0x01, 0x00,
        0x02, 0x00, 0x34, 0x25, 0xa0, 0x02, 0x74, 0xba, 0x01, 0xf8, 0x00, 0x03, 0xb0, 0x00, 0xfe,
        0xf0, 0xe8, 0xf7, 0xff, 0x20, 0xb9, 0x61, 0x75, 0xc8, 0xd7, 0xff, 0x20, 0x3f, 0xe4, 0x07,
        0xfc, 0x80, 0xff, 0xf8, 0xf2, 0x00, 0x00, 0x00,
    ];
    assert!(make_pkg("assets/vp8.webp", vp8_webp.clone()).is_ok());
    let mut corrupt_vp8 = vp8_webp;
    corrupt_vp8[24] = 0xFF; // break VP8 keyframe start code
    assert!(make_pkg("assets/vp8_bad.webp", corrupt_vp8).is_err());

    // 8c. Valid & corrupt extended/animated WebP (VP8X + ANIM + 2 ANMF frames)
    let vp8l_bytes = minimal_1x1_webp();
    let vp8l_chunk = &vp8l_bytes[12..]; // "VP8L" + size + payload (+ pad)
    let anmf_payload_len = 16 + vp8l_chunk.len();
    let mut anmf_chunk = Vec::new();
    anmf_chunk.extend_from_slice(b"ANMF");
    anmf_chunk.extend_from_slice(&(anmf_payload_len as u32).to_le_bytes());
    anmf_chunk.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // x=0, y=0
    anmf_chunk.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // w-1=0, h-1=0
    anmf_chunk.extend_from_slice(&[100, 0, 0]); // duration=100ms
    anmf_chunk.push(0x00); // flags
    anmf_chunk.extend_from_slice(vp8l_chunk);
    if (anmf_payload_len & 1) == 1 {
        anmf_chunk.push(0);
    }

    let mut vp8x_anim = Vec::new();
    vp8x_anim.extend_from_slice(b"RIFF");
    vp8x_anim.extend_from_slice(&0u32.to_le_bytes()); // patched below
    vp8x_anim.extend_from_slice(b"WEBP");
    vp8x_anim.extend_from_slice(b"VP8X");
    vp8x_anim.extend_from_slice(&10u32.to_le_bytes());
    vp8x_anim.extend_from_slice(&[0x12, 0, 0, 0]); // alpha + animation flags
    vp8x_anim.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // 1x1 canvas
    vp8x_anim.extend_from_slice(b"ANIM");
    vp8x_anim.extend_from_slice(&6u32.to_le_bytes());
    vp8x_anim.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // bg + loop forever
    vp8x_anim.extend_from_slice(&anmf_chunk);
    vp8x_anim.extend_from_slice(&anmf_chunk);
    let riff_sz = (vp8x_anim.len() - 8) as u32;
    vp8x_anim[4..8].copy_from_slice(&riff_sz.to_le_bytes());
    assert!(make_pkg("assets/anim.webp", vp8x_anim.clone()).is_ok());

    // Corrupt 2nd ANMF frame inside animated VP8X
    let mut corrupt_anim = vp8x_anim;
    let last_idx = corrupt_anim.len() - 3;
    corrupt_anim[last_idx] ^= 0xFF;
    assert!(make_pkg("assets/anim_bad.webp", corrupt_anim).is_err());
}

#[test]
fn deskpkg_boundary_valid_archives_1024_entries_and_large_sizes() {
    let key = test_signing_key();
    let manifest = sample_manifest_template();

    // 9a. Exact 1,024 entries (1,021 payload files + 3 envelope = 1,024)
    let mut files_1024 = BTreeMap::new();
    files_1024.insert(
        "app/index.html".to_owned(),
        b"<!doctype html><html><body>1024</body></html>".to_vec(),
    );
    for i in 0..1020 {
        files_1024.insert(format!("notices/n{i:04}.txt"), b"ok".to_vec());
    }
    assert_eq!(files_1024.len() + 3, 1024);
    let (zip_1024, _) = build_deskpkg(&manifest, &key, &files_1024).expect("1024 build");
    let verified_1024 = read_and_verify_deskpkg_bytes(&zip_1024).expect("1024 verify");
    assert_eq!(verified_1024.files.len(), 1021);

    // 9b. Near 64 MiB total expanded (~63 MiB across 9 x 7 MiB members, ~8:1 ratio, <= 16 MiB zip)
    let mut chunk_7m = Vec::with_capacity(7 * 1024 * 1024);
    let mut rng: u32 = 0x9E37_79B9;
    for i in 0..(7 * 1024 * 1024) {
        if i % 16 == 0 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            chunk_7m.push((rng >> 24) as u8);
        } else {
            chunk_7m.push(0);
        }
    }
    let mut large_exp_files = BTreeMap::new();
    large_exp_files.insert("app/index.html".to_owned(), b"<html></html>".to_vec());
    for i in 0..9 {
        large_exp_files.insert(format!("app/part{i}.txt"), chunk_7m.clone());
    }
    let (zip_large_exp, _) =
        build_deskpkg(&manifest, &key, &large_exp_files).expect("63 MiB expanded build");
    assert!(zip_large_exp.len() <= 16 * 1024 * 1024);
    let verified_large_exp =
        read_and_verify_deskpkg_bytes(&zip_large_exp).expect("63 MiB expanded verify");
    assert_eq!(verified_large_exp.files.len(), 10);

    // 9c. Near 16 MiB compressed archive (~15.2 MiB incompressible across 2 x 7.6 MiB files)
    let mut incomp_7_6m = Vec::with_capacity(7_800_000);
    let mut s2: u64 = 0x1234_5678_9ABC_DEF0;
    for _ in 0..7_800_000 {
        s2 ^= s2 << 13;
        s2 ^= s2 >> 7;
        s2 ^= s2 << 17;
        incomp_7_6m.push(s2 as u8);
    }
    let mut large_comp_files = BTreeMap::new();
    large_comp_files.insert("app/index.html".to_owned(), b"<html></html>".to_vec());
    large_comp_files.insert("app/blob0.txt".to_owned(), incomp_7_6m.clone());
    large_comp_files.insert("app/blob1.txt".to_owned(), incomp_7_6m);
    let (zip_large_comp, _) =
        build_deskpkg(&manifest, &key, &large_comp_files).expect("~15 MiB zip build");
    assert!(zip_large_comp.len() > 14 * 1024 * 1024);
    assert!(zip_large_comp.len() <= 16 * 1024 * 1024);
    let verified_large_comp =
        read_and_verify_deskpkg_bytes(&zip_large_comp).expect("~15 MiB zip verify");
    assert_eq!(verified_large_comp.files.len(), 3);
}
