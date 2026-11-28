# Release & Recovery Verification Drills

**Source of Truth**: `Antropic_Apps_Engineering_Megaplan.md` Sections 8, 10, 11, 12.

---

## 1. Clean-Mac Quarantine Drill (`TC09`)
- **Preconditions**: Fresh non-admin macOS account on minimum supported OS (macOS 14.x) and current OS; Gatekeeper enabled (`spctl --status` == `assessments enabled`); zero developer tools or signing keys installed.
- **Procedure**:
  1. Download `Studio.dmg` via normal browser/HTTPS download (preserving `com.apple.quarantine` extended attribute; **never** run `xattr -d`).
  2. Verify SHA-256 of downloaded `Studio.dmg` matches `SHA256SUMS`.
  3. Mount `Studio.dmg`, drag `Studio.app` to the supported install location (`/Applications` or user-authorized `~/Applications`), and eject DMG.
  4. Launch `Studio.app` normally from Finder; confirm standard macOS Gatekeeper notarized prompt (no "unidentified developer" or blocked warning).
  5. Repeat launch in disconnected (airplane/offline) state; verify Studio opens non-blockingly even when updater feed is unreachable (`503`/offline).
  6. Record clean-Mac evidence: OS build, hardware model, download URL/channel, SHA-256, `spctl --assess` output, first/second launch latency, screenshot, and any OS prompts.

---

## 2. Two-Machine `.deskpkg` Sharing Drill
- **Preconditions**: Machine A (author) and Machine B (clean recipient with zero Machine A author keys and zero provider API keys).
- **Procedure**:
  1. On Machine A: install `CSV Review` v1.0.0, import `golden_3rows.csv` (`3` rows, `3575` minor USD), add reviewer note on `A1`, export `.deskpkg` via Share/Export.
  2. Verify exported `.deskpkg` passes `antropic-pkg verify` and canary scan confirms **0** personal rows (`A1`, `10.50`, `20.00`, note text) and **0** Keychain secrets.
  3. Transfer `.deskpkg` offline (AirDrop/USB/file) to Machine B.
  4. On Machine B: inspect publisher fingerprint + requested capabilities, approve first import offline, confirm app launches with **0** rows in `app.sqlite`.
  5. On Machine B: import Machine B's own 40-row CSV, apply v1.1 update, and test publisher key-mismatch fork + authorized old-key-signed key rotation.

---

## 3. Forward Host Update & Independent App Rollback Drill (`TC10`)
- **Preconditions**: Installed `CSV Review` v1.0.0 -> v1.1.0 with `3` rows (`3575` minor USD) and post-update note `"TC10 host+app note"`; Keychain BYOK test key present.
- **First-Release Bootstrap (v0.1.0)**:
  - Use internal lower-version fixture (`0.0.9-bootstrap`) with identical `com.antropic.apps.studio` bundle ID and updater public key to rehearse `0.0.9 -> 0.1.0`; also test fresh install with empty `DATA_ROOT`.
- **Procedure**:
  1. Stage host update (`pnpm release:stage`) and serve via HTTPS (or local `updater-cdn` double).
  2. Rehearse forward host update (`pnpm verify:release -- --rehearse-forward-update --from-version 0.0.9 --to-version 0.1.0 --updater-url <url> --data-root <DATA_ROOT>`).
  3. Confirm installed app's `activeDigest` in `registry.sqlite`, `app.sqlite` rows/notes, and Keychain secret remain intact across host update.
  4. Perform app rollback (`1.1.0 -> 1.0.0`) via `antropic-installer rollback`: confirm `Studio.app` binary SHA-256 is unchanged, `activeVersion` returns to `1.0.0`, `3` rows (`3575` minor USD) and `"TC10 host+app note"` survive.

---

## 4. Section 8 Low-Disk, Watchdog, Rescue Restore & Uninstall Drills
1. **Low-Disk Preflight Drill**:
   - Formula: `required_bytes >= 2 * (app_db + wal) + expanded_pkg + workspace + 64 MiB`.
   - Simulate free-space shortfall (`--simulate-free-bytes-shortfall`); verify update aborts cleanly in preflight without touching `activeDigest` or `app.sqlite`.
2. **Watchdog 2-Crash / 60s Auto-Fallback Drill**:
   - Trigger 2 startup crashes within the 3s health window inside 60s (`antropic-installer watchdog-crash`); verify automatic code-only fallback to compatible prior digest, faulty digest marked `BLOCKED`, and post-update DB rows/notes preserved.
3. **Code Rollback vs Rescue Data Restore Drill**:
   - Verify default code rollback keeps post-update DB records untouched ("Restore version 1.0 and keep all 40 current records").
   - Verify explicit rescue data restore (`antropic-installer restore-backup`) creates a pre-restore rescue snapshot (`rescueBackupPath`) before restoring the selected checkpoint, verified with `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, and `mutations.seq` watermark.
4. **Uninstall & Reinstall with Data Retention Drill**:
   - Uninstall app without `--delete-data`; confirm launcher/bundle removed while `app.sqlite` and backups remain recoverable; reinstall and rebind retained data cleanly.
5. **Channel Key-Loss / Compromise Recovery Drill**:
   - Practice host-updater key rotation via signed bridge release and manual notarized DMG fallback if updater trust cannot be recovered.
