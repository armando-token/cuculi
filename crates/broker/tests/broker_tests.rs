use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use antropic_broker::{
    BrokerError, BrokerService, CanaryGuard, KeychainVault, MacOsSecurityVault, Redactor,
    issue_import_handle, open_import_handle,
};
use antropic_contract::desktop_host::FORBIDDEN_AUTHORITY_KEYS;
use antropic_contract::{
    DesktopHostError, DesktopHostErrorCode, DesktopHostErrorReason, Page, Row,
};
use antropic_storage::{DataRoot, LockMode, try_acquire_lock};
use serde_json::Value;
use uuid::Uuid;

struct TestEnv {
    root: PathBuf,
    home: PathBuf,
    data_root: PathBuf,
    work: PathBuf,
}

impl TestEnv {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("broker_test_{name}_{}", Uuid::new_v4()));
        let home = root.join("home");
        let data_root = root.join("data_root");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&work).unwrap();
        Self {
            root,
            home,
            data_root,
            work,
        }
    }

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_antropic-broker")
    }

    fn run_cli(&self, args: &[&str]) -> Output {
        self.run_cli_with_env(args, &[])
    }

    fn run_cli_with_env(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(Self::bin_path());
        cmd.env("HOME", &self.home)
            .env("ANTROPIC_DATA_ROOT", &self.data_root)
            .env("ANTROPIC_KEYCHAIN_MODE", "file")
            .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn run_ok_json(&self, args: &[&str]) -> Value {
        let out = self.run_cli(args);
        assert!(
            out.status.success(),
            "expected exit 0 for {:?}, got {:?}\nstdout: {}\nstderr: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
    }

    fn run_err_validated(&self, args: &[&str]) -> DesktopHostError {
        self.run_err_validated_with_env(args, &[])
    }

    fn run_err_validated_with_env(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> DesktopHostError {
        let out = self.run_cli_with_env(args, extra_env);
        assert!(
            !out.status.success(),
            "expected non-zero exit for {:?}, got success\nstdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        );
        let err: DesktopHostError = serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
            panic!(
                "stderr must be valid DesktopHostError JSON for {:?}: {e}\nstderr: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
        });
        err.validate().expect("DesktopHostError must validate");
        err
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn window_origin_auth_and_forbidden_authority_keys() {
    let env = TestEnv::new("auth");
    let app_a = Uuid::new_v4().hyphenated().to_string();
    let app_b = Uuid::new_v4().hyphenated().to_string();

    let init_a = env.run_ok_json(&["init-app", "--install-id", &app_a]);
    assert_eq!(init_a["ok"], true);
    assert_eq!(init_a["epoch"], 1);
    env.run_ok_json(&["init-app", "--install-id", &app_b]);

    // Open guest window bound to app_a
    let ow = env.run_ok_json(&[
        "open-window",
        "--window-label",
        "win-a",
        "--install-id",
        &app_a,
    ]);
    assert_eq!(ow["ok"], true);

    // Same-app invocation succeeds and returns valid Page JSON
    let page_val = env.run_ok_json(&[
        "invoke-as-window",
        "--window-label",
        "win-a",
        "--install-id",
        &app_a,
        "--command",
        "records.list",
    ]);
    let page: Page = serde_json::from_value(page_val).unwrap();
    page.validate().unwrap();

    // Cross-app invocation from win-a to app_b MUST fail
    let cross_err = env.run_err_validated(&[
        "invoke-as-window",
        "--window-label",
        "win-a",
        "--install-id",
        &app_b,
        "--command",
        "records.list",
    ]);
    assert_eq!(cross_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // Guest invoking Studio/host management command MUST fail
    let admin_err = env.run_err_validated(&[
        "invoke-as-window",
        "--window-label",
        "win-a",
        "--install-id",
        &app_a,
        "--command",
        "studio.deleteAll",
    ]);
    assert_eq!(admin_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // Spoofed origin on records-list MUST fail
    let origin_err = env.run_err_validated(&[
        "records-list",
        "--install-id",
        &app_a,
        "--limit",
        "10",
        "--window-label",
        "win-a",
        "--origin",
        "https://evil.example",
    ]);
    assert_eq!(origin_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // Close window revokes binding immediately
    let cw = env.run_ok_json(&["close-window", "--window-label", "win-a"]);
    assert_eq!(cw["ok"], true);
    let closed_err = env.run_err_validated(&[
        "invoke-as-window",
        "--window-label",
        "win-a",
        "--install-id",
        &app_a,
        "--command",
        "records.list",
    ]);
    assert_eq!(closed_err.code, DesktopHostErrorCode::CapabilityUnavailable);
    assert_eq!(
        closed_err.reason,
        Some(DesktopHostErrorReason::CapabilityRevoked)
    );

    // Reject EVERY forbidden authority key in guest raw JSON payloads
    for key in FORBIDDEN_AUTHORITY_KEYS {
        let list_payload = format!(r#"{{"limit": 10, "{key}": "spoof"}}"#);
        let err = env.run_err_validated(&[
            "records-list",
            "--install-id",
            &app_a,
            "--raw-json",
            &list_payload,
        ]);
        assert_eq!(err.code, DesktopHostErrorCode::ValidationError);
        assert_eq!(err.reason, Some(DesktopHostErrorReason::ForbiddenAuthority));

        let update_payload = format!(
            r#"{{"id": "r1", "expectedRevision": 0, "patch": {{"status": "hold"}}, "operationId": "op1", "{key}": "spoof"}}"#
        );
        let uerr = env.run_err_validated(&[
            "records-update",
            "--install-id",
            &app_a,
            "--raw-json",
            &update_payload,
        ]);
        assert_eq!(uerr.code, DesktopHostErrorCode::ValidationError);
        assert_eq!(
            uerr.reason,
            Some(DesktopHostErrorReason::ForbiddenAuthority)
        );
    }
}

#[test]
fn grant_epoch_midflight_cancel_and_inheritance() {
    let env = TestEnv::new("grants");
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let v1_digest = "1".repeat(64);
    let v2_digest = "2".repeat(64);

    env.run_ok_json(&[
        "init-app",
        "--install-id",
        &install_id,
        "--digest",
        &v1_digest,
        "--capabilities",
        "records.read,records.write,file.import,file.export,ai.suggest",
    ]);

    let csv_path = env.work.join("seed.csv");
    fs::write(
        &csv_path,
        "id,category,amount,currency\nr1,Parts,-15.75,USD\n",
    )
    .unwrap();
    env.run_ok_json(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        csv_path.to_str().unwrap(),
    ]);

    // 1. Mid-flight cancellation: spawn ai-suggest --delay-ms 400 and revoke ai.suggest at 60 ms
    let bin = TestEnv::bin_path();
    let home = env.home.clone();
    let data_root = env.data_root.clone();
    let iid = install_id.clone();
    let child_handle = thread::spawn(move || {
        Command::new(bin)
            .env("HOME", &home)
            .env("ANTROPIC_DATA_ROOT", &data_root)
            .env("ANTROPIC_KEYCHAIN_MODE", "file")
            .args([
                "ai-suggest",
                "--install-id",
                &iid,
                "--row-ids",
                "r1",
                "--delay-ms",
                "450",
            ])
            .output()
            .unwrap()
    });

    thread::sleep(Duration::from_millis(60));
    let revoke_out = env.run_ok_json(&[
        "grant-revoke",
        "--install-id",
        &install_id,
        "--capability",
        "ai.suggest",
        "--note-prior-tx",
    ]);
    assert_eq!(revoke_out["epoch"], 2);
    assert_eq!(revoke_out["priorTransmissionsRecallable"], false);

    let ai_output = child_handle.join().unwrap();
    assert!(
        !ai_output.status.success(),
        "mid-flight ai-suggest must abort on revoke"
    );
    let ai_err: DesktopHostError = serde_json::from_slice(&ai_output.stderr).unwrap();
    ai_err.validate().unwrap();
    assert_eq!(ai_err.code, DesktopHostErrorCode::CapabilityUnavailable);
    assert_eq!(
        ai_err.reason,
        Some(DesktopHostErrorReason::CapabilityRevoked)
    );

    // 2. Local-only policy blocks cloud route
    env.run_ok_json(&[
        "grant-set",
        "--install-id",
        &install_id,
        "--capability",
        "ai.suggest",
        "--state",
        "granted",
    ]);
    env.run_ok_json(&[
        "policy-local-only",
        "--install-id",
        &install_id,
        "--enable",
        "true",
    ]);
    let cloud_err = env.run_err_validated(&[
        "ai-suggest",
        "--install-id",
        &install_id,
        "--row-ids",
        "r1",
        "--route",
        "cloud",
    ]);
    assert_eq!(cloud_err.code, DesktopHostErrorCode::CapabilityUnavailable);
    assert_eq!(cloud_err.reason, Some(DesktopHostErrorReason::Offline));

    // 3. Permission inheritance on update & rollback (never resurrect revoked grants)
    // On v1_digest: records.read is granted, file.export is granted; let's revoke file.export first
    env.run_ok_json(&[
        "grant-revoke",
        "--install-id",
        &install_id,
        "--capability",
        "file.export",
    ]);
    let upd_inherit = env.run_ok_json(&[
        "grant-inherit",
        "--install-id",
        &install_id,
        "--mode",
        "update",
        "--from-digest",
        &v1_digest,
        "--to-digest",
        &v2_digest,
        "--capabilities",
        "records.read,file.export,ai.suggest",
    ]);
    let grants_arr = upd_inherit["grants"].as_array().unwrap();
    let v2_export = grants_arr
        .iter()
        .find(|g| g["digest"] == v2_digest && g["capability"] == "file.export")
        .unwrap();
    assert_eq!(v2_export["state"], "revoked");

    // Rollback from v2 to v1: file.export MUST remain revoked (never resurrected!)
    let rb_inherit = env.run_ok_json(&[
        "grant-inherit",
        "--install-id",
        &install_id,
        "--mode",
        "rollback",
        "--from-digest",
        &v2_digest,
        "--to-digest",
        &v1_digest,
        "--capabilities",
        "records.read,file.export",
    ]);
    let rb_grants = rb_inherit["grants"].as_array().unwrap();
    let v1_export_after = rb_grants
        .iter()
        .find(|g| g["digest"] == v1_digest && g["capability"] == "file.export")
        .unwrap();
    assert_eq!(v1_export_after["state"], "revoked");
}

#[test]
fn file_picker_security_symlink_toctou_sensitive_paths_and_executables() {
    let env = TestEnv::new("picker");
    let install_id = Uuid::new_v4().hyphenated().to_string();
    env.run_ok_json(&["init-app", "--install-id", &install_id]);

    // 1. Symlink import target rejected
    let real_csv = env.work.join("real.csv");
    fs::write(&real_csv, "category,amount\nParts,10.00\n").unwrap();
    let sym_csv = env.work.join("link.csv");
    std::os::unix::fs::symlink(&real_csv, &sym_csv).unwrap();
    let sym_err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        sym_csv.to_str().unwrap(),
    ]);
    assert_eq!(sym_err.code, DesktopHostErrorCode::ValidationError);

    // 2. Sensitive path (/etc/passwd, DATA_ROOT/registry.sqlite, ~/.ssh/id_rsa) rejected
    let etc_err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        "/etc/passwd",
    ]);
    assert_eq!(etc_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    let reg_path = env.data_root.join("registry.sqlite");
    let reg_err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        reg_path.to_str().unwrap(),
    ]);
    assert_eq!(reg_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    let ssh_dir = env.home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let ssh_key = ssh_dir.join("id_rsa");
    fs::write(&ssh_key, "PRIVATE").unwrap();
    let ssh_err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        ssh_key.to_str().unwrap(),
    ]);
    assert_eq!(ssh_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // 3. Executable export extensions & bundle paths rejected
    for bad_name in [
        "bad.app",
        "bad.sh",
        "bad.command",
        "bad.dmg",
        "bad.pkg",
        "evil.app/Contents/out.csv",
    ] {
        let target = env.work.join(bad_name);
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).unwrap();
        }
        let exp_err = env.run_err_validated(&[
            "files-export",
            "--install-id",
            &install_id,
            "--out",
            target.to_str().unwrap(),
        ]);
        assert_eq!(exp_err.code, DesktopHostErrorCode::ValidationError);
    }

    // 4. Stale export handle rejected
    let good_out = env.work.join("out.csv");
    let stale_err = env.run_err_validated(&[
        "files-export",
        "--install-id",
        &install_id,
        "--out",
        good_out.to_str().unwrap(),
        "--stale-handle",
        "handle-expired-1",
    ]);
    assert_eq!(stale_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // 5. TOCTOU replacement between handle issue and open rejected
    let toctou_target = env.work.join("toctou.csv");
    fs::write(&toctou_target, "category,amount\nParts,5.00\n").unwrap();
    let mut handle = issue_import_handle(
        &install_id,
        &toctou_target,
        &env.data_root,
        Some(&env.home),
        1,
    )
    .unwrap();
    let replacement = env.work.join("replacement.csv");
    fs::write(&replacement, "category,amount\nParts,999.00\n").unwrap();
    fs::rename(&replacement, &toctou_target).unwrap();
    let toctou_res = open_import_handle(&mut handle, 1);
    assert!(matches!(toctou_res, Err(BrokerError::Validation { .. })));
}

#[test]
fn keychain_vault_redacted_diagnostics_prune_and_canary_guard() {
    let env = TestEnv::new("vault_diag");
    let secret_val = "sk-canary-super-secret-9988776655";

    // Vault locked simulation
    let locked_err = env.run_err_validated_with_env(
        &["vault-set", "--service", "openai", "--secret", secret_val],
        &[("ANTROPIC_KEYCHAIN_LOCKED", "1")],
    );
    assert_eq!(locked_err.code, DesktopHostErrorCode::CapabilityUnavailable);

    // Normal isolated vault set & get
    let vset = env.run_ok_json(&["vault-set", "--service", "openai", "--secret", secret_val]);
    assert_eq!(vset["ok"], true);
    let vget = env.run_ok_json(&["vault-get", "--service", "openai"]);
    assert_eq!(vget["found"], true);
    assert_eq!(vget["secret"], secret_val);

    // Redacted diagnostic logging strips secret + business row fields + canary
    let row_canary = "CANARY-VENDOR-ACME-42";
    let payload = serde_json::json!({
        "apiKey": secret_val,
        "note": "Private invoice note",
        "amountMinor": "3575",
        "detail": format!("saw {secret_val} and {row_canary}"),
    })
    .to_string();

    let dlog = env.run_ok_json(&[
        "diag-log",
        "--run-id",
        "run-fresh",
        "--event",
        "test.event",
        "--payload-json",
        &payload,
        "--canary",
        row_canary,
    ]);
    assert_eq!(dlog["ok"], true);

    let log_file = env.data_root.join("runs/run-fresh/events.jsonl");
    let log_txt = fs::read_to_string(&log_file).unwrap();
    assert!(!log_txt.contains(secret_val));
    assert!(!log_txt.contains(row_canary));
    assert!(!log_txt.contains("Private invoice note"));
    assert!(!log_txt.contains("3575"));

    // Export passes canary scan
    let export_ok = env.work.join("diag_clean.jsonl");
    let dexp = env.run_ok_json(&[
        "diag-export",
        "--run-id",
        "run-fresh",
        "--out",
        export_ok.to_str().unwrap(),
        "--canary",
        row_canary,
    ]);
    assert_eq!(dexp["canaryScanPassed"], true);

    // Inject unredacted canary into events.jsonl -> diag-export MUST fail!
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, r#"{{"leaked":"{row_canary}"}}"#).unwrap();
    }
    let export_blocked = env.work.join("diag_blocked.jsonl");
    let exp_err = env.run_err_validated(&[
        "diag-export",
        "--run-id",
        "run-fresh",
        "--out",
        export_blocked.to_str().unwrap(),
        "--canary",
        row_canary,
    ]);
    assert_eq!(exp_err.code, DesktopHostErrorCode::ValidationError);

    // Retention prune: create an old run metadata (>14 days) and verify it gets pruned while run-fresh remains
    let old_run_dir = env.data_root.join("runs/run-old-15d");
    fs::create_dir_all(&old_run_dir).unwrap();
    let now_s: u64 = 1_800_000_000;
    let old_s = now_s - (15 * 86_400);
    fs::write(
        old_run_dir.join("metadata.json"),
        serde_json::json!({
            "runId": "run-old-15d",
            "createdAtUtc": "2020-01-01T00:00:00Z",
            "createdAtEpochS": old_s,
        })
        .to_string(),
    )
    .unwrap();
    // Ensure run-fresh has recent createdAtEpochS relative to now_s
    fs::write(
        env.data_root.join("runs/run-fresh/metadata.json"),
        serde_json::json!({
            "runId": "run-fresh",
            "createdAtUtc": "2026-11-28T00:00:00Z",
            "createdAtEpochS": now_s - 3600,
        })
        .to_string(),
    )
    .unwrap();

    let prune_res = env.run_ok_json(&[
        "diag-prune",
        "--retention-days",
        "14",
        "--now-epoch-s",
        &now_s.to_string(),
    ]);
    assert!(!old_run_dir.exists());
    assert!(env.data_root.join("runs/run-fresh").exists());
    assert_eq!(
        prune_res["prunedRunIds"],
        serde_json::json!(["run-old-15d"])
    );
}

#[test]
fn cli_full_roundtrip_crash_recovery_locks_and_broadcast() {
    let env = TestEnv::new("e2e_cli");
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let out_json = env.work.join("out.json");

    // Global --data-root and --out-json anywhere in args
    env.run_ok_json(&[
        "--out-json",
        out_json.to_str().unwrap(),
        "init-app",
        "--install-id",
        &install_id,
    ]);
    assert!(out_json.exists());

    // Pragmas check
    let prag = env.run_ok_json(&["pragmas", "--install-id", &install_id]);
    assert_eq!(
        prag["journal_mode"].as_str().unwrap().to_ascii_lowercase(),
        "wal"
    );
    assert_eq!(prag["synchronous"], 2);
    assert_eq!(prag["foreign_keys"], 1);
    assert!(prag["busy_timeout"].as_i64().unwrap() >= 5000);

    // Mid-import fault leaves 0 rows
    let csv_path = env.work.join("import.csv");
    fs::write(
        &csv_path,
        "id,category,amount,currency\nA1,Parts,10.50,USD\nA2,Labor,20.00,USD\nA3,Parts,5.25,USD\n",
    )
    .unwrap();
    let fault_err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        csv_path.to_str().unwrap(),
        "--fault-kill-at-row",
        "2",
    ]);
    assert_eq!(fault_err.code, DesktopHostErrorCode::StorageError);
    let empty_list: Page = serde_json::from_value(env.run_ok_json(&[
        "records-list",
        "--install-id",
        &install_id,
        "--limit",
        "50",
    ]))
    .unwrap();
    assert!(empty_list.rows.is_empty());

    // Clean import + backup + verify-backup-file
    let imp = env.run_ok_json(&[
        "files-import",
        "--install-id",
        &install_id,
        "--file",
        csv_path.to_str().unwrap(),
    ]);
    assert_eq!(imp["rows"], 3);

    let backup_path = env.work.join("ckpt.sqlite");
    let bkup = env.run_ok_json(&[
        "backup",
        "--install-id",
        &install_id,
        "--out",
        backup_path.to_str().unwrap(),
        "--verify",
    ]);
    assert_eq!(bkup["verified"], true);
    assert_eq!(bkup["watermarkSeq"], 0);
    assert_eq!(bkup["totalsByCurrency"]["USD"], "3575");

    let vbk = env.run_ok_json(&[
        "verify-backup-file",
        "--install-id",
        &install_id,
        "--path",
        backup_path.to_str().unwrap(),
    ]);
    assert_eq!(vbk["valid"], true);
    assert_eq!(vbk["rowCount"], 3);

    // Post-commit kill simulation: exits non-zero BEFORE ack, yet write is durable & idempotent retry succeeds!
    let kill_err = env.run_err_validated(&[
        "records-update",
        "--install-id",
        &install_id,
        "--id",
        "A1",
        "--expected-revision",
        "0",
        "--operation-id",
        "op-kill-after-commit",
        "--note",
        "Persisted before kill",
        "--simulate-post-commit-kill",
    ]);
    assert_eq!(kill_err.code, DesktopHostErrorCode::StorageError);

    let retry_val = env.run_ok_json(&[
        "records-update",
        "--install-id",
        &install_id,
        "--id",
        "A1",
        "--expected-revision",
        "0",
        "--operation-id",
        "op-kill-after-commit",
        "--note",
        "Persisted before kill",
    ]);
    let retry_row: Row = serde_json::from_value(retry_val).unwrap();
    assert_eq!(retry_row.revision, 1);
    assert_eq!(retry_row.note, "Persisted before kill");

    // Lock acquire -> double acquire fails -> release -> reacquire
    env.run_ok_json(&["lock-acquire", "--install-id", &install_id]);
    let lock_err = env.run_err_validated(&["lock-acquire", "--install-id", &install_id]);
    assert_eq!(lock_err.code, DesktopHostErrorCode::StorageError);
    env.run_ok_json(&["lock-release", "--install-id", &install_id]);
    env.run_ok_json(&["lock-acquire", "--install-id", &install_id]);
    env.run_ok_json(&["lock-release", "--install-id", &install_id]);

    // Recover-check simulated disk full -> READ_ONLY_RECOVERY
    let rec_full = env.run_ok_json(&[
        "recover-check",
        "--install-id",
        &install_id,
        "--simulate-disk-full",
    ]);
    assert_eq!(rec_full["mode"], "READ_ONLY_RECOVERY");

    // Corrupt app.sqlite -> recover-check detects READ_ONLY_RECOVERY while preserving DB+WAL
    let app_db_file = env
        .data_root
        .join("apps")
        .join(&install_id)
        .join("data/app.sqlite");
    fs::write(&app_db_file, b"not a valid sqlite database").unwrap();
    let rec_corrupt = env.run_ok_json(&["recover-check", "--install-id", &install_id]);
    assert_eq!(rec_corrupt["mode"], "READ_ONLY_RECOVERY");
    assert_eq!(rec_corrupt["integrityOk"], false);
    assert!(app_db_file.exists());

    // Uninstall retains data by default
    let uninst = env.run_ok_json(&["uninstall", "--install-id", &install_id]);
    assert_eq!(uninst["dataDeleted"], false);
    assert!(app_db_file.exists());
}

#[test]
fn broadcast_hub_delivers_committed_changes_within_100ms_and_flock_releases_on_sigkill() {
    let env = TestEnv::new("broadcast_sigkill");
    let install_id = Uuid::new_v4().hyphenated().to_string();
    let svc = BrokerService::open(Some(&env.data_root)).unwrap();
    svc.init_app(&install_id, None, 1, None, None, None, None)
        .unwrap();

    let csv_path = env.work.join("seed.csv");
    fs::write(&csv_path, "id,category,amount\nR1,Parts,12.00\n").unwrap();
    svc.files_import(&install_id, &csv_path, None, None, None, None, None)
        .unwrap();

    // Window B subscribes to BroadcastHub while Window A commits records_update
    let rx = svc.broadcast().subscribe(&install_id);
    let start = Instant::now();
    svc.records_update(
        &install_id,
        &antropic_contract::RecordsUpdateRequest {
            id: "R1".to_owned(),
            expected_revision: 0,
            patch: antropic_contract::desktop_host::ReviewPatch {
                status: Some(antropic_contract::Status::Approved),
                note: Some("broadcast ok".to_owned()),
            },
            operation_id: "op-bcast-1".to_owned(),
        },
        None,
        None,
    )
    .unwrap();
    let ev = rx.recv_timeout(Duration::from_millis(100)).unwrap();
    assert!(start.elapsed() <= Duration::from_millis(100));
    assert_eq!(ev.record_id, "R1");
    assert_eq!(ev.revision, 1);

    // Test SIGKILL auto-release of OS flock on locks/<install-id> using a child python process
    let dr = DataRoot::resolve(Some(&env.data_root)).unwrap();
    let lock_file = dr.lock_file_path(&install_id).unwrap();
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(
            "import fcntl, sys, time; f=open(sys.argv[1],'a+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX); sys.stdout.write('LOCKED\\n'); sys.stdout.flush(); time.sleep(30)",
        )
        .arg(&lock_file)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    use std::io::Read;
    let mut buf = [0u8; 7];
    child.stdout.as_mut().unwrap().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"LOCKED\n");

    // While child holds flock, try_acquire_lock MUST fail
    assert!(try_acquire_lock(&dr, &install_id, LockMode::ExclusiveMaintenance).is_err());

    // SIGKILL child -> OS kernel immediately releases flock
    child.kill().unwrap();
    let _ = child.wait().unwrap();

    let guard = try_acquire_lock(&dr, &install_id, LockMode::ExclusiveMaintenance).unwrap();
    guard.release().unwrap();
}

#[test]
fn diagnostics_allowlist_multi_token_bearer_xoxb_and_canary_guard() {
    // 1. Multi-occurrence scrub_text: 3 distinct sk- tokens, Bearer/bearer, xoxb-, PEM block
    let input = concat!(
        "multi: sk-one1111111111 sk-two2222222222 sk-three3333333333 ",
        "auth1: Bearer sk_live_secret_token_999999999 ",
        "auth2: bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 ",
        "slack: xoxb-1234567890-abcdef ",
        "pem: -----BEGIN PRIVATE KEY----- SECRET_KEY_BODY -----END PRIVATE KEY-----"
    );
    let scrubbed = Redactor::scrub_text(input, &[]);
    assert!(!scrubbed.contains("sk-one"));
    assert!(!scrubbed.contains("sk-two"));
    assert!(!scrubbed.contains("sk-three"));
    assert!(!scrubbed.contains("sk_live_secret_token_999999999"));
    assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert!(!scrubbed.contains("xoxb-1234567890-abcdef"));
    assert!(!scrubbed.contains("SECRET_KEY_BODY"));
    assert!(scrubbed.contains("Bearer [REDACTED_SECRET]"));
    CanaryGuard::scan_for_leaks(&scrubbed, &[]).expect("scrubbed text must pass CanaryGuard");

    // 2. CanaryGuard blocks unredacted Bearer and xoxb- tokens
    assert!(CanaryGuard::scan_for_leaks("Bearer sk_live_secret_token_999999999", &[]).is_err());
    assert!(CanaryGuard::scan_for_leaks("xoxb-1234567890-abcdef", &[]).is_err());

    // 3. CLI diag-log allowlist keeps structural keys and redacts ALL non-allowlisted keys
    let env = TestEnv::new("diag_allowlist");
    let payload = serde_json::json!({
        "stage": "generate",
        "digest": "sha256:0123456789abcdef",
        "status": 401,
        "error": "Auth failed CANARY_API_KEY_98765",
        "row": "CANARY_ROW_SECRET_4321",
        "body": "CANARY_ROW_PAYLOAD_777",
        "rowValue": "CANARY_CANCEL_ROW_888",
        "sampleRow": "CANARY_ROW_ACME_991",
        "authorization": "Bearer CANARY_BEARER_HEADER_777",
        "token": "CANARY_STREAM_TOKEN_888",
        "message": "CANARY_MSG_999",
        "note": "CANARY_NOTE_999",
    })
    .to_string();

    env.run_ok_json(&[
        "diag-log",
        "--run-id",
        "run-allowlist",
        "--event",
        "chat_failure",
        "--payload-json",
        &payload,
    ]);

    let log_txt =
        fs::read_to_string(env.data_root.join("runs/run-allowlist/events.jsonl")).unwrap();
    assert!(log_txt.contains("generate"));
    assert!(log_txt.contains("sha256:0123456789abcdef"));
    assert!(log_txt.contains("401"));
    for leaked in [
        "CANARY_API_KEY_98765",
        "CANARY_ROW_SECRET_4321",
        "CANARY_ROW_PAYLOAD_777",
        "CANARY_CANCEL_ROW_888",
        "CANARY_ROW_ACME_991",
        "CANARY_BEARER_HEADER_777",
        "CANARY_STREAM_TOKEN_888",
        "CANARY_MSG_999",
        "CANARY_NOTE_999",
    ] {
        assert!(!log_txt.contains(leaked), "leaked {leaked} in {log_txt}");
    }

    let out_export = env.work.join("exported.jsonl");
    let exp = env.run_ok_json(&[
        "diag-export",
        "--run-id",
        "run-allowlist",
        "--out",
        out_export.to_str().unwrap(),
    ]);
    assert_eq!(exp["canaryScanPassed"], true);
}

#[test]
fn window_origin_accepts_app_scheme_and_rejects_untrusted_schemes() {
    let env = TestEnv::new("app_origin");
    let iid = Uuid::new_v4().hyphenated().to_string();
    env.run_ok_json(&["init-app", "--install-id", &iid]);

    let app_origin = format!("app://{iid}/index.html");
    let ow = env.run_ok_json(&[
        "open-window",
        "--window-label",
        "guest-app",
        "--install-id",
        &iid,
        "--origin",
        &app_origin,
    ]);
    assert_eq!(ow["origin"], app_origin);

    let list_res = env.run_ok_json(&[
        "records-list",
        "--install-id",
        &iid,
        "--window-label",
        "guest-app",
        "--origin",
        &app_origin,
        "--limit",
        "10",
    ]);
    assert!(list_res["rows"].is_array());

    env.run_ok_json(&["close-window", "--window-label", "guest-app"]);

    for bad_origin in [
        "https://evil.example",
        "http://127.0.0.1:8080",
        "file:///etc/passwd",
        "null",
        "*",
        "app://",
    ] {
        let err = env.run_err_validated(&[
            "open-window",
            "--window-label",
            "bad-win",
            "--install-id",
            &iid,
            "--origin",
            bad_origin,
        ]);
        assert_eq!(err.code, DesktopHostErrorCode::ValidationError);
    }
}

#[test]
fn cli_verify_backup_file_rejects_uncheckpointed_raw_copy_and_emits_string_totals() {
    let env = TestEnv::new("backup_raw_cli");
    let iid = Uuid::new_v4().hyphenated().to_string();
    env.run_ok_json(&["init-app", "--install-id", &iid]);

    let csv_path = env.work.join("big.csv");
    fs::write(
        &csv_path,
        "id,category,amount_minor,currency\nB1,Ops,9007199254740993,USD\n",
    )
    .unwrap();
    env.run_ok_json(&[
        "files-import",
        "--install-id",
        &iid,
        "--file",
        csv_path.to_str().unwrap(),
    ]);

    let online_bak = env.work.join("online.sqlite");
    let bk_rep = env.run_ok_json(&[
        "backup",
        "--install-id",
        &iid,
        "--out",
        online_bak.to_str().unwrap(),
        "--verify",
    ]);
    assert_eq!(bk_rep["watermarkSeq"], 0);
    assert_eq!(bk_rep["totalsByCurrency"]["USD"], "9007199254740993");

    // Mutate app.sqlite with wal_autocheckpoint=0 and copy main DB file without -wal
    let live_db = env
        .data_root
        .join("apps")
        .join(&iid)
        .join("data/app.sqlite");
    let raw_copy = env.work.join("raw_copy.sqlite");
    let py_status = Command::new("python3")
        .arg("-c")
        .arg(
            "import shutil, sqlite3, sys; db, cp = sys.argv[1:3]; con = sqlite3.connect(db); con.execute('PRAGMA journal_mode=WAL'); con.execute('PRAGMA wal_autocheckpoint=0'); con.execute(\"UPDATE records SET reviewer_note='UNCHECKPOINTED_IN_WAL', revision=1 WHERE id='B1'\"); con.commit(); shutil.copy2(db, cp); con.close()",
        )
        .arg(&live_db)
        .arg(&raw_copy)
        .status()
        .unwrap();
    assert!(py_status.success());

    // Recorded online backup still validates cleanly with string totals
    let ok_ver = env.run_ok_json(&[
        "verify-backup-file",
        "--install-id",
        &iid,
        "--path",
        online_bak.to_str().unwrap(),
    ]);
    assert_eq!(ok_ver["valid"], true);
    assert_eq!(ok_ver["totalsByCurrency"]["USD"], "9007199254740993");

    // Raw main-file copy MUST be rejected
    let raw_err = env.run_err_validated(&[
        "verify-backup-file",
        "--install-id",
        &iid,
        "--path",
        raw_copy.to_str().unwrap(),
    ]);
    assert_eq!(raw_err.code, DesktopHostErrorCode::StorageError);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_security_vault_ephemeral_keychain_roundtrip_and_error_detection() {
    let env = TestEnv::new("macos_kc");
    let kc_path = env.root.join("ephemeral.keychain-db");
    let kc_str = kc_path.to_str().unwrap().to_owned();

    struct KeychainCleanup(PathBuf);
    impl Drop for KeychainCleanup {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .args(["delete-keychain"])
                .arg(&self.0)
                .status();
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = KeychainCleanup(kc_path.clone());

    let create = Command::new("/usr/bin/security")
        .args(["create-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "create-keychain failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let unlock = Command::new("/usr/bin/security")
        .args(["unlock-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(unlock.status.success());

    // 1. Direct MacOsSecurityVault round-trip against ephemeral keychain
    let idx_path = env.home.join(".antropic/keychain_index.json");
    let vault =
        MacOsSecurityVault::with_keychain_and_index_path(Some(kc_path.clone()), idx_path.clone());
    assert_eq!(vault.backend_name(), "macos-keychain");
    vault
        .set_secret("antropic.test.svc", "acct", "sk-ephemeral-secret-123456")
        .unwrap();
    assert_eq!(
        vault.get_secret("antropic.test.svc", "acct").unwrap(),
        Some("sk-ephemeral-secret-123456".to_owned())
    );
    vault.delete_secret("antropic.test.svc", "acct").unwrap();
    assert_eq!(vault.get_secret("antropic.test.svc", "acct").unwrap(), None);

    // 2. Nonexistent keychain triggers error detection (catches `: returned ` / `security:`)
    let bad_vault = MacOsSecurityVault::with_keychain_and_index_path(
        Some(env.root.join("does_not_exist.keychain-db")),
        idx_path,
    );
    assert!(
        bad_vault
            .set_secret("antropic.test.svc", "acct", "secret")
            .is_err()
    );

    // 3. CLI with ANTROPIC_KEYCHAIN_PATH (and WITHOUT ANTROPIC_KEYCHAIN_MODE=file) uses Keychain, never creating plaintext file
    let cli_set = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("ANTROPIC_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "vault-set",
            "--service",
            "antropic.cli.svc",
            "--account",
            "builder",
            "--secret",
            "sk-CLI-KEYCHAIN-CANARY-999",
        ])
        .output()
        .unwrap();
    assert!(
        cli_set.status.success(),
        "cli vault-set failed: {}",
        String::from_utf8_lossy(&cli_set.stderr)
    );

    let cli_get = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("ANTROPIC_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "vault-get",
            "--service",
            "antropic.cli.svc",
            "--account",
            "builder",
        ])
        .output()
        .unwrap();
    assert!(cli_get.status.success());
    let get_json: Value = serde_json::from_slice(&cli_get.stdout).unwrap();
    assert_eq!(get_json["found"], true);
    assert_eq!(get_json["secret"], "sk-CLI-KEYCHAIN-CANARY-999");

    // Plaintext keychain_vault.json MUST NOT exist under isolated HOME
    assert!(!env.home.join(".antropic/keychain_vault.json").exists());
}

#[test]
fn diagnostics_bearer_whitespace_redacted_prefix_and_scalar_allowlist() {
    // 1. Bearer with tab, LF, CRLF, and [REDACTED_SECRET]_extra_token suffix
    let input = "t1: Bearer\tsecret_tab_123456 t2: bearer\nsecret_lf_123456 t3: Bearer\r\nsecret_crlf_123456 t4: Bearer [REDACTED_SECRET]_extra_token t5: Bearer [REDACTED_SECRET]";
    let scrubbed = Redactor::scrub_text(input, &[]);
    assert!(!scrubbed.contains("secret_tab_123456"));
    assert!(!scrubbed.contains("secret_lf_123456"));
    assert!(!scrubbed.contains("secret_crlf_123456"));
    assert!(!scrubbed.contains("_extra_token"));
    assert!(scrubbed.contains("Bearer [REDACTED_SECRET]"));
    CanaryGuard::scan_for_leaks(&scrubbed, &[]).expect("scrubbed text must pass CanaryGuard");

    // 2. CanaryGuard blocks unredacted whitespace variants, JSON-escaped \t, and [REDACTED_SECRET]_extra_token
    for leak in [
        "Bearer\tunredacted_tab_123456",
        "bearer\nunredacted_lf_123456",
        "Bearer\r\nunredacted_crlf_123456",
        r#"{"reason":"Bearer\tunredacted_json_tab_123"}"#,
        "Bearer [REDACTED_SECRET]_extra_token",
    ] {
        assert!(
            CanaryGuard::scan_for_leaks(leak, &[]).is_err(),
            "CanaryGuard must block `{leak}`"
        );
    }
    CanaryGuard::scan_for_leaks("Bearer [REDACTED_SECRET]", &[]).unwrap();
    CanaryGuard::scan_for_leaks("Bearer [REDACTED]", &[]).unwrap();
    CanaryGuard::scan_for_leaks("bearer token missing", &[]).unwrap();

    // 3. CLI diag-log scrubs Bearer\t, [REDACTED_SECRET]_extra, and non-scalar rows/rowCount values
    let env = TestEnv::new("diag_r3_hardening");
    let payload = serde_json::json!({
        "reason": "Bearer\tcli_tab_secret_987654 and Bearer [REDACTED_SECRET]_extra_99",
        "rows": ["CANARY_IN_ROWS_ARRAY"],
        "rowCount": "CANARY_IN_ROWCOUNT_STR",
        "written": {"nested": "CANARY_IN_WRITTEN_OBJ"},
        "ok": true,
        "lines": 7,
        "stage": "ok",
    })
    .to_string();

    env.run_ok_json(&[
        "diag-log",
        "--run-id",
        "run-r3",
        "--event",
        "test",
        "--payload-json",
        &payload,
    ]);
    let log_path = env.data_root.join("runs/run-r3/events.jsonl");
    let log_txt = fs::read_to_string(&log_path).unwrap();
    assert!(!log_txt.contains("cli_tab_secret_987654"));
    assert!(!log_txt.contains("_extra_99"));
    assert!(!log_txt.contains("CANARY_IN_ROWS_ARRAY"));
    assert!(!log_txt.contains("CANARY_IN_ROWCOUNT_STR"));
    assert!(!log_txt.contains("CANARY_IN_WRITTEN_OBJ"));
    assert!(log_txt.contains(r#""rows":"[REDACTED]""#));
    assert!(log_txt.contains(r#""rowCount":"[REDACTED]""#));
    assert!(log_txt.contains(r#""written":"[REDACTED]""#));
    assert!(log_txt.contains(r#""ok":true"#));
    assert!(log_txt.contains(r#""lines":7"#));

    let export_out = env.work.join("out.jsonl");
    let exp = env.run_ok_json(&[
        "diag-export",
        "--run-id",
        "run-r3",
        "--out",
        export_out.to_str().unwrap(),
    ]);
    assert_eq!(exp["canaryScanPassed"], true);
}

#[test]
fn cli_cross_csv_record_id_collision_returns_validation_error() {
    let env = TestEnv::new("cross_csv_id");
    let iid = Uuid::new_v4().hyphenated().to_string();
    env.run_ok_json(&["init-app", "--install-id", &iid]);

    let csv1 = env.work.join("1.csv");
    let csv2 = env.work.join("2.csv");
    fs::write(&csv1, "id,category,amount,currency\nA1,Parts,10.50,USD\n").unwrap();
    fs::write(&csv2, "id,category,amount,currency\nA1,Parts,99.00,USD\n").unwrap();

    env.run_ok_json(&[
        "files-import",
        "--install-id",
        &iid,
        "--file",
        csv1.to_str().unwrap(),
    ]);
    let err = env.run_err_validated(&[
        "files-import",
        "--install-id",
        &iid,
        "--file",
        csv2.to_str().unwrap(),
    ]);
    assert_eq!(err.code, DesktopHostErrorCode::ValidationError);
    assert_eq!(err.reason, Some(DesktopHostErrorReason::InvalidData));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_keychain_redaction_index_and_locked_error_classification() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new("macos_kc_r3");
    let kc_path = env.root.join("ephemeral_r3.keychain-db");
    let kc_str = kc_path.to_str().unwrap().to_owned();

    struct KeychainCleanup(PathBuf);
    impl Drop for KeychainCleanup {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .args(["delete-keychain"])
                .arg(&self.0)
                .status();
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = KeychainCleanup(kc_path.clone());

    let create = Command::new("/usr/bin/security")
        .args(["create-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(create.status.success());
    let unlock = Command::new("/usr/bin/security")
        .args(["unlock-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(unlock.status.success());

    // 1. CLI vault-set stores secret in Keychain and writes ONLY non-secret metadata index (0o600)
    let cli_set = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "vault-set",
            "--service",
            "antropic-probe-svc",
            "--account",
            "acct1",
            "--secret",
            "kc-secret-value-12345",
        ])
        .output()
        .unwrap();
    assert!(
        cli_set.status.success(),
        "vault-set failed: {}",
        String::from_utf8_lossy(&cli_set.stderr)
    );

    let index_path = env.home.join(".antropic/keychain_index.json");
    assert!(index_path.exists());
    let mode = fs::metadata(&index_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let index_txt = fs::read_to_string(&index_path).unwrap();
    assert!(index_txt.contains("antropic-probe-svc"));
    assert!(index_txt.contains("acct1"));
    assert!(!index_txt.contains("kc-secret-value-12345"));
    assert!(!env.home.join(".antropic/keychain_vault.json").exists());

    // 2. diag-log redacts non-prefixed Keychain secret automatically
    let diag_out = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "diag-log",
            "--run-id",
            "run-kc-diag",
            "--event",
            "test",
            "--payload-json",
            r#"{"reason":"leaked kc-secret-value-12345"}"#,
        ])
        .output()
        .unwrap();
    assert!(diag_out.status.success());
    let events_path = env.data_root.join("runs/run-kc-diag/events.jsonl");
    let events_txt = fs::read_to_string(&events_path).unwrap();
    assert!(!events_txt.contains("kc-secret-value-12345"));
    assert!(events_txt.contains("[REDACTED_CANARY]"));

    // 3. Inject unredacted Keychain secret -> diag-export and canary-scan MUST fail
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&events_path)
            .unwrap();
        writeln!(f, r#"{{"reason":"manual kc-secret-value-12345"}}"#).unwrap();
    }
    let blocked_export = env.work.join("blocked.jsonl");
    let exp_err = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "diag-export",
            "--run-id",
            "run-kc-diag",
            "--out",
            blocked_export.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!exp_err.status.success());
    let parsed_exp_err: DesktopHostError = serde_json::from_slice(&exp_err.stderr).unwrap();
    assert_eq!(parsed_exp_err.code, DesktopHostErrorCode::ValidationError);

    // 4. Lock keychain -> vault-get & vault-set return CAPABILITY_UNAVAILABLE (USER_DENIED),
    //    while diag-log still succeeds gracefully by skipping locked entries.
    let lock = Command::new("/usr/bin/security")
        .args(["lock-keychain"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(lock.status.success());

    let locked_get_started = Instant::now();
    let locked_get = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "vault-get",
            "--service",
            "antropic-probe-svc",
            "--account",
            "acct1",
        ])
        .output()
        .unwrap();
    assert!(
        locked_get_started.elapsed() < Duration::from_secs(5),
        "locked vault-get must fail closed without hanging"
    );
    assert!(!locked_get.status.success());
    let get_err: DesktopHostError = serde_json::from_slice(&locked_get.stderr).unwrap();
    assert_eq!(get_err.code, DesktopHostErrorCode::CapabilityUnavailable);
    assert_eq!(get_err.reason, Some(DesktopHostErrorReason::UserDenied));

    let locked_set_started = Instant::now();
    let locked_set = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "vault-set",
            "--service",
            "antropic-probe-svc",
            "--account",
            "acct1",
            "--secret",
            "new-secret",
        ])
        .output()
        .unwrap();
    assert!(
        locked_set_started.elapsed() < Duration::from_secs(5),
        "locked vault-set must fail closed without hanging"
    );
    assert!(!locked_set.status.success());
    let set_err: DesktopHostError = serde_json::from_slice(&locked_set.stderr).unwrap();
    assert_eq!(set_err.code, DesktopHostErrorCode::CapabilityUnavailable);
    assert_eq!(set_err.reason, Some(DesktopHostErrorReason::UserDenied));

    let locked_diag_started = Instant::now();
    let diag_while_locked = Command::new(TestEnv::bin_path())
        .env("HOME", &env.home)
        .env("ANTROPIC_DATA_ROOT", &env.data_root)
        .env("E2E_KEYCHAIN_ACTIVE", "1")
        .env("E2E_KEYCHAIN_PATH", &kc_str)
        .env_remove("ANTROPIC_KEYCHAIN_PATH")
        .env_remove("ANTROPIC_KEYCHAIN_MODE")
        .env_remove("ANTROPIC_VAULT_FILE")
        .env_remove("ANTROPIC_KEYCHAIN_LOCKED")
        .args([
            "diag-log",
            "--run-id",
            "run-kc-locked",
            "--event",
            "test",
            "--payload-json",
            r#"{"stage":"ok"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        locked_diag_started.elapsed() < Duration::from_secs(5),
        "diag-log while keychain locked must return promptly"
    );
    assert!(diag_while_locked.status.success());

    let locked_vault =
        MacOsSecurityVault::with_keychain_and_index_path(Some(kc_path.clone()), index_path.clone());
    let locked_del_started = Instant::now();
    let locked_del_err = locked_vault
        .delete_secret("antropic-probe-svc", "acct1")
        .unwrap_err();
    assert!(
        locked_del_started.elapsed() < Duration::from_secs(5),
        "locked delete_secret must fail closed without hanging"
    );
    assert!(matches!(
        locked_del_err,
        BrokerError::CapabilityUnavailable {
            reason: DesktopHostErrorReason::UserDenied,
            ..
        }
    ));

    // 5. Unlock keychain and verify delete_secret cleans up index entry
    let unlock_again = Command::new("/usr/bin/security")
        .args(["unlock-keychain", "-p", "ephemeral-pw"])
        .arg(&kc_path)
        .output()
        .unwrap();
    assert!(unlock_again.status.success());

    let vault = MacOsSecurityVault::with_keychain_and_index_path(Some(kc_path.clone()), index_path);
    assert_eq!(
        vault.list_active_secrets_for_redaction(),
        vec!["kc-secret-value-12345".to_owned()]
    );
    vault.delete_secret("antropic-probe-svc", "acct1").unwrap();
    assert!(vault.list_active_secrets_for_redaction().is_empty());
}

#[test]
fn diagnostics_bearer_json_escapes_roundtrip_and_scalar_booleans() {
    let env = TestEnv::new("diag_r4_escapes");

    // 1. diag-log with Bearer followed by \n, \t, escaped quote ", backslash \,
    //    and non-scalar canaryScanPassed / priorTransmissionsRecallable values.
    let payload_1 = serde_json::json!({
        "reason": "Bearer secret123\nmore_text",
        "stage": "Bearer secret123\tmore_text",
        "code": r#"token="Bearer secret123" ok"#,
        "status": "Bearer secret123\rmore_text",
        "canaryScanPassed": ["CANARY_ARR"],
        "priorTransmissionsRecallable": {"leak": "CANARY_OBJ"},
    })
    .to_string();

    env.run_ok_json(&[
        "diag-log",
        "--run-id",
        "run-r4-esc",
        "--event",
        "test",
        "--payload-json",
        &payload_1,
    ]);

    // 2. Also verify scalar boolean values for canaryScanPassed and priorTransmissionsRecallable are preserved.
    let payload_2 = serde_json::json!({
        "canaryScanPassed": true,
        "priorTransmissionsRecallable": false,
    })
    .to_string();

    env.run_ok_json(&[
        "diag-log",
        "--run-id",
        "run-r4-esc",
        "--event",
        "test.scalars",
        "--payload-json",
        &payload_2,
    ]);

    let log_path = env.data_root.join("runs/run-r4-esc/events.jsonl");
    let log_txt = fs::read_to_string(&log_path).unwrap();
    assert!(!log_txt.contains("secret123"));
    assert!(!log_txt.contains("CANARY_ARR"));
    assert!(!log_txt.contains("CANARY_OBJ"));
    assert!(log_txt.contains(r"Bearer [REDACTED_SECRET]\nmore_text"));
    assert!(log_txt.contains(r"Bearer [REDACTED_SECRET]\tmore_text"));
    assert!(log_txt.contains(r#"token=\"Bearer [REDACTED_SECRET]\" ok"#));
    assert!(log_txt.contains(r"Bearer [REDACTED_SECRET]\rmore_text"));
    assert!(log_txt.contains(r#""canaryScanPassed":"[REDACTED]""#));
    assert!(log_txt.contains(r#""priorTransmissionsRecallable":"[REDACTED]""#));
    assert!(log_txt.contains(r#""canaryScanPassed":true"#));
    assert!(log_txt.contains(r#""priorTransmissionsRecallable":false"#));

    // Also verify CanaryGuard allows JSON-escaped backslash \\ after [REDACTED_SECRET]
    CanaryGuard::scan_for_leaks(r#"{"reason":"Bearer [REDACTED_SECRET]\\more_text"}"#, &[])
        .expect("JSON-escaped backslash after [REDACTED_SECRET] must pass CanaryGuard");

    // 3. diag-export round-trip succeeds cleanly
    let export_ok = env.work.join("exported_r4.jsonl");
    let exp = env.run_ok_json(&[
        "diag-export",
        "--run-id",
        "run-r4-esc",
        "--out",
        export_ok.to_str().unwrap(),
    ]);
    assert_eq!(exp["canaryScanPassed"], true);
    assert_eq!(exp["exported"], true);

    // 4. Injecting Bearer [REDACTED_SECRET]_extra_123 or raw Bearer\tunredacted still fails canary-scan and diag-export
    let bad_file = env.work.join("bad_extra.jsonl");
    fs::write(
        &bad_file,
        r#"{"reason":"Bearer [REDACTED_SECRET]_extra_123"}"#,
    )
    .unwrap();
    let scan_err = env.run_err_validated(&["canary-scan", "--file", bad_file.to_str().unwrap()]);
    assert_eq!(scan_err.code, DesktopHostErrorCode::ValidationError);

    let bad_tab_file = env.work.join("bad_tab.jsonl");
    fs::write(&bad_tab_file, "{\"reason\":\"Bearer\tunredacted\"}").unwrap();
    let scan_tab_err =
        env.run_err_validated(&["canary-scan", "--file", bad_tab_file.to_str().unwrap()]);
    assert_eq!(scan_tab_err.code, DesktopHostErrorCode::ValidationError);

    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, r#"{{"reason":"Bearer [REDACTED_SECRET]_extra_123"}}"#).unwrap();
    }
    let blocked_out = env.work.join("blocked_r4.jsonl");
    let exp_err = env.run_err_validated(&[
        "diag-export",
        "--run-id",
        "run-r4-esc",
        "--out",
        blocked_out.to_str().unwrap(),
    ]);
    assert_eq!(exp_err.code, DesktopHostErrorCode::ValidationError);
}

#[test]
fn macos_keychain_missing_explicit_path_returns_storage_error() {
    let env = TestEnv::new("kc_missing_path");
    let missing_kc = env.work.join("nonexistent.keychain-db");
    let index_path = env.home.join(".antropic/keychain_index.json");
    let vault = MacOsSecurityVault::with_keychain_and_index_path(Some(missing_kc), index_path);

    for err in [
        vault.get_secret("svc", "acct").unwrap_err(),
        vault.set_secret("svc", "acct", "secret").unwrap_err(),
        vault.delete_secret("svc", "acct").unwrap_err(),
    ] {
        assert!(
            matches!(err, BrokerError::Storage { .. }),
            "expected StorageError for missing explicit keychain path, got {err:?}"
        );
    }
}

#[test]
fn studio_origin_auth_accepts_tauri_localhost_and_rejects_untrusted_origins() {
    use antropic_broker::WindowRole;
    let env = TestEnv::new("studio_origin_auth");
    let broker = BrokerService::open(Some(&env.data_root)).unwrap();

    // Allowed Studio origins: tauri://localhost, https://tauri.localhost, antropic-studio://localhost
    let s1 = broker
        .open_window_session(
            "studio",
            Some(WindowRole::Studio),
            None,
            Some("tauri://localhost"),
        )
        .unwrap();
    assert_eq!(s1.registered_origin, "tauri://localhost");

    let ok = broker
        .invoke_as_window(
            "studio",
            "",
            "studio_get_bootstrap",
            None,
            Some("tauri://localhost"),
            None,
        )
        .unwrap();
    assert_eq!(ok["allowed"], true);

    // Mismatched origin must fail closed
    let mismatch = broker.invoke_as_window(
        "studio",
        "",
        "studio_get_bootstrap",
        None,
        Some("antropic-studio://localhost"),
        None,
    );
    assert!(mismatch.is_err());

    // Untrusted studio origin must be rejected on open_window_session
    assert!(
        broker
            .open_window_session(
                "studio-evil",
                Some(WindowRole::Studio),
                None,
                Some("https://evil.com"),
            )
            .is_err()
    );
    assert!(
        broker
            .open_window_session(
                "studio-file",
                Some(WindowRole::Studio),
                None,
                Some("file:///etc/passwd"),
            )
            .is_err()
    );
}
