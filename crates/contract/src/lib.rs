#![forbid(unsafe_code)]

pub mod app_spec;
pub mod desktop_host;
pub mod error;
pub mod json_jcs;
pub mod manifest;
pub mod package;
pub mod signing;
mod zip_strict;

pub use app_spec::{
    ActionSpec, AiPurpose, AppSpecV1, FieldSpec, FilterOperator, FilterSpec, FooterAggregate,
    FooterScope, FooterSpec, ViewComponent, ViewSpec, parse_and_validate_app_spec,
};
pub use desktop_host::{
    AiRoute, AiSuggestRequest, AiSuggestResult, DesktopHostError, DesktopHostErrorCode,
    DesktopHostErrorReason, FilesExportViewRequest, FilesExportViewResult, FilesImportTableResult,
    MAX_SAFE_INTEGER, Page, RecordsListRequest, RecordsUpdateRequest, ReviewPatch, Row,
    SDK_MAJOR_VERSION, Status, VersionHandshake, parse_minor_units, validate_iso4217_currency,
};
pub use error::ContractError;
pub use json_jcs::{
    StrictJsonValue, canonicalize_jcs_bytes, canonicalize_jcs_string, parse_strict_json,
};
pub use manifest::{
    Capability, DataCompatibility, ManifestFileEntry, PACKAGE_FORMAT_VERSION, PackageManifest,
    parse_and_validate_manifest, parse_host_range,
};
pub use package::{
    MAX_ENTRY_COUNT, MAX_EXPANSION_RATIO, MAX_IMAGE_HEIGHT, MAX_IMAGE_RGBA_BYTES, MAX_IMAGE_WIDTH,
    MAX_MEMBER_EXPANDED_BYTES, MAX_PACKAGE_BYTES, MAX_TOTAL_EXPANDED_BYTES, VerifiedPackage,
    build_deskpkg, read_and_verify_deskpkg_bytes, read_and_verify_deskpkg_file,
    validate_package_extension,
};
pub use signing::{
    KEY_ROTATION_FORMAT_VERSION, KEY_ROTATION_SIGNING_DOMAIN, KeyRotationStatement,
    PACKAGE_SIGNING_DOMAIN, VerifiedKeyRotation, publisher_key_id, sha256_bytes, sha256_hex,
    sign_key_rotation, sign_package_manifest, verify_key_rotation, verify_package_manifest,
};
