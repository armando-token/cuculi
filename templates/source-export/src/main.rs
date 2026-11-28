#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process;

use antropic_exported_app::inspect_export_bundle;

fn main() {
    let root = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    match inspect_export_bundle(&root) {
        Ok(summary) => {
            println!(
                "{{\"ok\":true,\"sourceFiles\":{},\"hasSpec\":{},\"hasSchema\":{},\"hasManifestTemplate\":{},\"hasNotices\":{},\"hasReadme\":{}}}",
                summary.source_file_count,
                summary.has_spec,
                summary.has_schema,
                summary.has_manifest_template,
                summary.has_notices,
                summary.has_readme
            );
        }
        Err(err) => {
            eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", err.replace('"', "'"));
            process::exit(1);
        }
    }
}
