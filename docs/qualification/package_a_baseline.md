# Package A Baseline Inventory, Defect Witnesses & Suite Execution

**Commit:** `0e072ced041159530a5a45387fc96c3fcfe10a57`  
**Branch:** `feat/studio-alpha-qualification`  
**Captured:** `2026-11-28T21:47:00Z`  
**Companion Machine-Readable Artifacts (under `artifacts/runs/pkg-a-baseline/`):**
- `build_identity.json`
- `inventory.json`
- `witnesses_baseline.json` & `witnesses_baseline_verified.json`
- `baseline_suites.json`

---

## 1. Build Identity & Host Environment (F01)

- **Baseline HEAD:** `0e072ced041159530a5a45387fc96c3fcfe10a57`
- **Working Branch:** `feat/studio-alpha-qualification` (branched from `0e072ced041159530a5a45387fc96c3fcfe10a57`; `Cuculi_Studio_Integration_and_Alpha_Qualification_Megaplan.md` kept untracked)
- **OS & Hardware:** macOS `27.0.1` (`26A434`), `arm64`, `Apple M1`, 8 cores, `8589934592` bytes (8 GiB RAM)
- **Disk (`df -h $REPO_ROOT`):** `/dev/disk3s1` `228Gi` total, `139Gi` used, `65Gi` available (`69%` capacity)
- **Toolchain:**
  - `rustc 1.100.0 (0ef1bc386 2026-11-09)`
  - `cargo 1.100.0 (3acc79c0c 2026-11-05)`
  - `node v22.14.0`
  - `pnpm 10.34.9`
  - `Python 3.9.6`

### Binary SHA-256 Digests

| Binary | Build Context | SHA-256 |
|---|---|---|
| `target/debug/antropic-desktop` | Non-e2e (`cargo build --workspace --locked --bins`) | `b9a9f3316075a9d6406a61351c122d75cff309cf80ee5cf36731c670adb02e98` |
| `target/debug/antropic-desktop` | `--features e2e` (`verify-native.sh` / `verify-public.sh`) | `6aef5f8de8ead6f2bb4a3cfa42aaa04422d8bcf03fdd8849a401fa72abf4d6d0` |
| `target/debug/antropic-desktop` | `--features e2e` (post-`run_e2e.sh` — `e2e_test_driver` verified present) | `217b33dffc94850f97b6af65127152b4d54baed181f8f5c805a5c02d36e0c933` |
| `target/debug/antropic-launcher` | Initial workspace bins / post-`run_e2e.sh` | `184d4d8de1c54b83ce69d5c175a6ee3462a7d517ee7ce3f137a16f33b2c7fba8` / `c93fe2b03bbda8f54132fb62545a7b768b0a3efc9dcf8cb1fa5f9bae41a791ca` |
| `target/debug/antropic-broker` | Workspace debug bin | `b524612a2e8b1bcce7b96329e5ecdad4acfffb848600f78ebe9ceff8cf596b0b` |
| `target/debug/antropic-installer` | Workspace debug bin | `8368a1a342ca78b1dee0409d0e851a21dfb765a5d5053e139a2b958245c4f469` |
| `target/debug/antropic-pkg` | Workspace debug bin | `506062207e1ea06e42dab9d66dc66c8065bbb08e18e60e0fd0afb2577776c8ce` |
| `target/debug/antropic-router` | Initial workspace bins / post-`run_e2e.sh` | `e6cdd63fe0551db1db32f777cb6546b7e8641f33ed9e0af6357181060fa192a2` / `adbdb11b5bfa9001d1b536eb08f53e2602a83139bcc0300d5e4328d36bb079fe` |
| `target/aarch64-apple-darwin/release/bundle/macos/Studio.app/Contents/MacOS/antropic-desktop` | Sealed release bundle (`verify-native.sh`) | `21d76c50d210734b22ad1a17244293da16ad86b9bcd773a68a91905e8f61ae60` |
| `target/aarch64-apple-darwin/release/bundle/macos/Studio.app/Contents/MacOS/antropic-launcher` | Sealed release bundle (`verify-native.sh`) | `0f40dbe115cd21d3969a78be7680ea0c071539719f1919c2291211643c188a6a` |

---

## 2. Disk Usage & Artifact Budget Policy (F01)

| Directory | Initial Baseline | Post-F04 Baseline | Notes |
|---|---|---|---|
| `artifacts/` | `334M` | `665M` | `artifacts/e2e/` (`662M` across `20261128T194830Z_39194/` + `20261128T212512Z_80185/`), `artifacts/runs/` (`1.9M`), `artifacts/release/` (`1.5M`) |
| `target/` | `10G` | `10G` | Active Cargo incremental cache (`debug/` `8.7G`, `aarch64-apple-darwin/` `865M`, `release/` `497M`) |
| `data_root/` | `172K` | `172K` | Pre-existing `registry.sqlite`; untouched by isolated F03/F04 runs |
| `node_modules/` | `180M` | `180M` | Locked `pnpm` workspace dependencies |

### Artifact Budget Policy (for Packages B–F)
1. **Baseline Preservation:** Keep baseline `artifacts/e2e/20261128T194830Z_39194/` and `target/` intact (do not run `cargo clean` mid-milestone unless free disk drops below `15 GiB`).
2. **Retained Forever per Qualification Milestone:**
   - All compact JSON/JSONL/XML/MD reports (`summary.json`, `run_record.jsonl`, `junit.xml`, `verify-*.json`, `Q01`–`Q26` per-case evidence JSONs, build/binary SHA-256 manifests): `< 2 MB` per run.
   - All diagnostics, logs, DB snapshots, and before/during/after screenshots for `FAIL` or `INCONCLUSIVE` cases (`<= 100 MB` per failed run; record SHA-256 digests + archive member lists instead of retaining raw `.dmg`/`.app` copies).
   - Representative PNG/WebP screenshots for qualification runs (`<= 15 MB/run`; no video unless debugging a specific failure).
3. **Disposable Payload Pruning (Target `<= 25 MB/run`, `<= 1.5 GB` `artifacts/` cap):**
   - Root cause of historical 57 GB / 190-run bloat (`~300 MB/run`): `eval/e2e/run_e2e.sh:458-463` only pruned 6 fixed subdirs on `PASS`, leaving `BLOCKED_ENV` dirs (`T4-10`, `T4-06`, `T4-01`) and custom staging dirs (`t4_*_cdn/`, `extracted_app/`, etc.) unpruned.
   - On subsequent runs, prune `home/`, `data_root/`, `tmp/`, `fixtures/`, `xdg_config/`, `xdg_data/`, and release-staging scratch dirs (`t4_*_cdn/`, `bad_retar/`, `extracted_app/`, `cas_race/`, `bad_latest/`, `staging_cdn/`, `promote_cdn/`, `host_update_cdn/`, `t4_12_rel/`, `holdout/`) on both `PASS` and `BLOCKED_ENV` after recording SHA-256 digests and member lists. Keep latest **2** full `--tier all` runs and up to **3** intermediate focused runs.
4. **Zero-Leak Rule:** Never store API keys, Keychain dumps, personal paths, or real user CSVs in `artifacts/`; enforce `canary-scan` on retained diagnostic bundles.
5. **Serialization on 8 GiB M1:** Run all native Cargo builds, packaged-app runs, and Playwright suites strictly one at a time.

---

## 3. Complete Studio Button-to-Service Inventory (80 Controls, F02)

Global transport facts on baseline `0e072ce`:
- `createStudioBridge()` (`apps/studio/src/bridge.ts:653-655`) instantiates `SharedBrowserAndTauriBridge` for both `"tauri"` and `"browser"` modes; there is no production-only `TauriAdapter` or missing-bridge unavailable gate.
- `apps/desktop/src-tauri/src/main.rs:116-126` registers only 9 Tauri IPC commands (`guest_*` + `studio_get_status` + `studio_install_package`). Neither `antropic-installer` nor `antropic-model-router` is linked into `apps/desktop/src-tauri/Cargo.toml`.
- Only **2/80** controls invoke Tauri IPC (`sign-install-btn` -> `studio_install_package` stub; `open-installed-app-btn` -> `studio_get_status` swallowed in `catch`), and **0/80** reach real Rust domain services (`model_router`, `installer`, `storage`, or `MacOsSecurityVault`).

### Table A: Global Navigation, Screens 1–8, Sample Subview & Privacy Receipt Modal (`apps/studio/src/App.tsx`, 65 Controls)

| # | Screen / Component | Control (`data-testid` / `id` / label / kind) | Handler | `bridge.ts` Method | Tauri IPC (`commands.rs`) | Native Service | Persistent Write Target | Readback Source | Cancellation Support | Error Mapping | Static Sample / Fixture Classification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Global Nav (`47,610-621`) | `data-testid="nav-welcome"`, `"Welcome"`, `<button>` | `navigateTo("welcome")` (`239-241`) | `savePersistentState` (`180-207`) | None | None | `localStorage["antropic.studio.state.v1"].activeScreen` | `loadPersistentState()` (`157-178`) | N/A (sync) | Silent `try/catch` (`204-206`) | Production UI control (`localStorage` only) |
| 2 | Global Nav (`48,610-621`) | `data-testid="nav-create-spreadsheet"`, `"Create from Spreadsheet"`, `<button>` | `navigateTo("create-spreadsheet")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 3 | Global Nav (`49,610-621`) | `data-testid="nav-draft-preview"`, `"Draft Preview"`, `<button>` | `navigateTo("draft-preview")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 4 | Global Nav (`50,610-621`) | `data-testid="nav-install"`, `"Install"`, `<button>` | `navigateTo("install")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 5 | Global Nav (`51,610-621`) | `data-testid="nav-installed-app"`, `"Installed App"`, `<button>` | `navigateTo("installed-app")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 6 | Global Nav (`52,610-621`) | `data-testid="nav-ai-privacy"`, `"AI & Privacy"`, `<button>` | `navigateTo("ai-privacy")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 7 | Global Nav (`53,610-621`) | `data-testid="nav-history-recovery"`, `"History & Recovery"`, `<button>` | `navigateTo("history-recovery")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 8 | Global Nav (`54,610-621`) | `data-testid="nav-share-export"`, `"Share & Export"`, `<button>` | `navigateTo("share-export")` | `savePersistentState` | None | None | `localStorage.activeScreen` | `loadPersistentState()` | N/A | Silent `try/catch` | Production UI control (`localStorage` only) |
| 9 | Screen 1: Welcome (`642-652`) | `data-testid="try-sample-app"`, `"Try Sample App"`, `<button>` | Inline `onClick` (`646-649`) | None | None | None | None (React `sampleRows`, `showSampleApp`) | `createGolden3Rows()` + `SPEC_V1_1` | N/A | None | **Explicit static sample control** (`Sample Data`) |
| 10 | Screen 1: Welcome (`665-682`) | `data-testid="builder-provider-select"`, `id="builder-provider-select"`, `"Builder Model Provider"`, `<select>` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.builderProvider` | `loadPersistentState()` | N/A | Silent `try/catch` | Production config (unsynced with `model_router`) |
| 11 | Screen 1: Welcome (`689-702`) | `data-testid="destination-label-input"`, `id="destination-label-input"`, `"Destination Label"`, `<input type="text">` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.destinationLabel` | `loadPersistentState()` | N/A | Silent `try/catch` | Production config (`localStorage` only) |
| 12 | Screen 1: Welcome (`710-723`) | `data-testid="builder-endpoint-input"`, `id="builder-endpoint-input"`, `"Builder Endpoint URL"`, `<input type="text">` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.builderEndpoint` | `loadPersistentState()` | N/A | Silent `try/catch` | Production config (`localStorage` only) |
| 13 | Screen 1: Welcome (`730-739`) | `data-testid="builder-api-key-input"`, `id="builder-api-key-input"`, `"Builder API Key..."`, `<input type="password">` | Inline `onChange`: `setBuilderKeyInput` | None | None | None | None (React `builderKeyInput`, cleared on submit) | `builderKeyInput` | N/A | None | Production input (never reaches Keychain) |
| 14 | Screen 1: Welcome (`743-750`) | `data-testid="save-builder-key-btn"`, `"Save Key"`, `<button>` | `handleSaveBuilderKey` (`244-253`) | `saveBuilderKey` (`209-233`) | None | None | None (JS memory `this.builderSecret`) | `hasBuilderKey()` (lost on restart) | N/A | `{ok:false, statusText}` | **Simulated Keychain** (`"saved in Keychain/memory"`) |
| 15 | Screen 1: Welcome (`751-758`) | `data-testid="probe-builder-btn"`, `"Probe"`, `<button>` | `handleProbeBuilder` (`262-274`) | `probeBuilder` (`259-359`) | None | None | None (JS `this.builderSecret`) | Loopback HTTP `fetch` (`311-326`) | None (no `AbortController`, no click guard) | `401`/`403`/non-2xx/catch; blocks non-loopback | Browser loopback `fetch`; blocked by Tauri CSP `connect-src 'none'` |
| 16 | Screen 1: Welcome (`759-766`) | `data-testid="delete-builder-key-btn"`, `"Delete Key"`, `<button>` | `handleDeleteBuilderKey` (`255-260`) | `deleteBuilderKey` (`235-240`) | None | None | None (clears `this.builderSecret = null`) | `builderStatus` text | N/A | `builderStatusErr=true` | **Simulated Keychain delete** |
| 17 | Screen 1: Welcome (`786-802`) | `data-testid="local-model-select"`, `id="local-model-select"`, `"Local Model"`, `<select>` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.localModel` | `LOCAL_MODEL_CATALOG` (`specs.ts:89-122`) | N/A | None | **Static catalog fixture** (`"measured"` hardcoded on `3b`/`4b`) |
| 18 | Screen 1: Welcome (`809-823`) | `data-testid="hardware-profile-select"`, `id="hardware-profile-select"`, `"Hardware Memory Profile"`, `<select>` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.hardwareProfile` | `getLocalModelMemoryWarning` | N/A | None | Static RAM threshold check |
| 19 | Screen 1: Welcome (`841-860`) | `data-testid="inapp-provider-select"`, `id="inapp-provider-select"`, `"In-App AI Model (isolated)"`, `<select>` | Inline `onChange` -> `updatePersistent` + `setInAppMessage` | `savePersistentState` | None | None | `localStorage.inAppProvider` | `loadPersistentState()` | N/A | None | Production config (`localStorage` only) |
| 20 | Screen 1: Welcome (`868-877`) | `data-testid="inapp-api-key-input"`, `id="inapp-api-key-input"`, `"In-App AI Key (memory-only)"`, `<input type="password">` | Inline `onChange`: `setInAppKeyInput` | None | None | None | None (React `inAppKeyInput`) | `inAppKeyInput` | N/A | None | Production input (never reaches Keychain) |
| 21 | Screen 1: Welcome (`878-885`) | `data-testid="save-inapp-key-btn"`, `"Save Key"`, `<button>` | `handleSaveInAppKey` (`289-293`) | `saveInAppKey` (`246-253`) | None | None | None (JS memory `this.inAppSecret`) | `hasInAppKey()` (lost on restart) | N/A | `{ok:false, statusText}` if empty | **Simulated credential save** |
| 22 | Screen 1: Welcome (`891-901`) | `data-testid="inherit-builder-cred"`, `id="inherit-builder-cred"`, `"Reuse Builder credential..."`, `<input type="checkbox">` | Inline `onChange`: `setInAppMessage` | None | None | None | None (`checked={false}` always) | Hardcoded `false` | N/A | Policy warning string | Policy UI guard control (no backend check) |
| 23 | Screen 1: Welcome (`908-920`) | `data-testid="strict-local-only-toggle"`, `role="switch"`, `"Strict Local-Only Mode: ON/OFF"`, `<button>` | `handleToggleStrictLocalOnly` (`276-287`) | `savePersistentState` | None | None | `localStorage.strictLocalOnly` | `persistent.strictLocalOnly` | N/A | None | **Unsynced** with `registry.sqlite.local_only_policy` |
| 24 | Screen 1 Sample Subview (`945-951`) | No testid/id, `"Back to Model Setup"`, `<button>` | Inline `onClick`: `setShowSampleApp(false)` | None | None | None | None (React `showSampleApp=false`) | `showSampleApp` | N/A | None | Static sample navigation control |
| 25 | Screen 2: Create (`1012-1019`) | No testid, `id="spreadsheet-file-input"`, `"Spreadsheet File (CSV / TSV)"`, `<input type="file">` | `handleFileUpload` (`359-374`) | `savePersistentState` (meta only) | None | None | React state + `localStorage.spreadsheetDraftMeta` (0 DB rows) | `csv.ts:parseSpreadsheetContent` | N/A | UTF-8/CSV error -> `spreadsheetError=true` | Production local JS CSV/TSV parser |
| 26 | Screen 2: Create (`1026-1037`) | `data-testid="delimiter-select"`, `id="delimiter-select"`, `"Delimiter"`, `<select>` | `handleDelimiterChange` (`376-392`) | `savePersistentState` | None | None | `localStorage.delimiter` + React rows | `applyParsedSpreadsheet` | N/A | Sets `spreadsheetError=true` on error | Production local JS parser option |
| 27 | Screen 2: Create (`1048-1068`) | `data-testid="map-col-<header>"`, `id="map-col-<header>"`, `"Map column <header>"`, `<select>` | `handleColumnRoleChange` (`394-420`) | `savePersistentState` | None | None | `localStorage.columnMappings/inferredSchemas` + React rows | `mapRecordsToReviewRowsWithWarnings` | N/A | Warnings in `spreadsheetWarnings` | Production local JS column mapper |
| 28 | Screen 2: Create (`1079-1095`) | `data-testid="goal-prompt-input"`, `id="goal-prompt-input"`, `"Goal Prompt..."`, `<textarea>` | Inline `onChange` -> `updatePersistent` | `savePersistentState` | None | None | `localStorage.goalPrompt` | `loadPersistentState()` | N/A | None | Production input (never reaches `model_router`) |
| 29 | Screen 2: Create (`1102-1109`) | `data-testid="close-payload-preview-btn"`, `"Close"`, `<button>` | Inline `onClick`: `setShowPayloadPreview(false)` | None | None | None | None (React `showPayloadPreview`) | `showPayloadPreview` | N/A | None | UI toggle |
| 30 | Screen 2: Create (`1111-1119`) | `data-testid="builder-payload-preview"`, `"Outgoing Builder Payload Preview"`, `<pre tabIndex={0}>` | Display focusable region | None | None | None | None | `buildSanitizedBuilderPayload` (`specs.ts:174-214`) | N/A | None | JS sanitizer (not Rust `privacy_preview_builder`) |
| 31 | Screen 2: Create (`1125-1132`) | `data-testid="generate-synthetic-preview-btn"`, `"Generate Synthetic Sample"`, `<button>` | `handleGenerateSyntheticPreview` (`422-433`) | None | None | None | None (React `spreadsheetPreviewRows`) | `generateSyntheticSampleRows` (`SYNTH-001`, `SYNTH-002`) | N/A | None | **Explicit static synthetic sample control** |
| 32 | Screen 2: Create (`1133-1140`) | `data-testid="confirm-mapping-import-btn"`, `"Confirm Mapping & Import"`, `<button>` | `handleConfirmMappingImport` (`435-444`) | None | None | None | None (React `draftPreviewRows` copy) | `spreadsheetPreviewRows` | N/A | Status msg if empty | Ephemeral React copy only |
| 33 | Screen 2: Create (`1141-1156`) | `data-testid="cancel-picker-btn"`, `"Cancel"`, `<button>` | Inline `onClick`: clears `fileInputRef` | None | None | None | None (DOM input cleared) | `spreadsheetStatus` | N/A | None | Non-mutating picker cancel |
| 34 | Screen 2: Create (`1157-1164`) | `data-testid="inspect-builder-payload-btn"`, `"Inspect Builder Payload"`, `<button>` | Inline `onClick`: toggles `showPayloadPreview` | None | None | None | None (React state) | `sanitizedPayload` | N/A | None | UI disclosure toggle (JS-computed) |
| 35 | Screen 2: Create (`1165-1172`) | `data-testid="generate-appspec-btn"`, `"Generate AppSpec"`, `<button>` | `handleOpenPrivacyReceiptModal` (`446-450`) | None | None | None | None (React `modalReceiptDigest`, `showPrivacyModal`) | `sha256TextHex(sanitizedPayload)` | N/A | None | Opens JS-built privacy modal |
| 36 | Screen 2 Modal (`1832-1839`) | No testid/id, `"Sanitized Cloud Builder Payload"`, `<pre tabIndex={0}>` | Display focusable region | None | None | None | None | `buildSanitizedBuilderPayload` | N/A | None | JS-built disclosure preview |
| 37 | Screen 2 Modal (`1841-1848`) | `data-testid="approve-receipt-btn"`, `"Approve & Send Once"`, `<button>` | `handleApproveReceipt` (`452-469`) | `dispatchGenerateAppSpec` (`361-434`) | None | None (`model_router` unused) | None (React `draftSpec`, `receiptAuditLog`) | **P0 DEFECT:** Discards `fetch` (`396-414`); returns `SPEC_V1_1` (`376,417`) & hardcoded `$0.0004`/165 tok | None | `try/catch` **swallows** HTTP/network errors | **Simulated/hardcoded fixture return (`SPEC_V1_1`)** |
| 38 | Screen 2 Modal (`1849-1855`) | No testid/id, `"Cancel"`, `<button>` | Inline `onClick`: `setShowPrivacyModal(false)` | None | None | None | None | N/A | Closes modal (0 dispatch) | None | Non-mutating modal cancel |
| 39 | Screen 3: Draft Preview (`1230-1237`) | `data-testid="rebuild-appspec-btn"`, `"Rebuild AppSpec"`, `<button>` | `handleRebuildAppSpec` (`472-477`) | None | None | None (`compiler` unused) | None (React `draftSpec`) | **P0 DEFECT:** Hardcodes `setDraftSpec(SPEC_V1_1)` (`473`) | N/A | None | **Simulated/hardcoded fixture (`SPEC_V1_1`)** |
| 40 | Screen 3: Draft Preview (`1238-1245`) | `data-testid="discard-preview-btn"`, `"Discard"`, `<button>` | `handleDiscardPreview` (`479-485`) | None | None | None | None (React `draftPreviewRows`, `draftSpec`) | Resets to `createGolden3Rows()` & `SPEC_V1_0` | N/A | None | Resets to golden 3-row static fixture |
| 41 | Screen 3: Draft Preview (`1246-1254`) | `data-testid="preview-install-btn"`, `"Install"`, `<button>` | Inline `onClick`: `navigateTo("install")` | `savePersistentState` | None | None (no evaluator) | `localStorage.activeScreen="install"` | URL `?candidate=failing_totals`; hardcoded PASS badge | N/A | None | **Static gate fixture** (`?candidate=failing_totals`) |
| 42 | Screen 4: Install (`1304-1311`) | `data-testid="install-name-input"`, `id="install-name-input"`, `"App Display Name"`, `<input type="text">` | Inline `onChange`: `setInstallNameInput` | None | None | None | None (React `installNameInput`) | `sanitizeAppName` (`csv.ts:444-477`) | N/A | None | Production text input |
| 43 | Screen 4: Install (`1330-1337`) | `data-testid="sign-install-btn"`, `"Sign & Install"` / `"Sign & Update"`, `<button>` | `handleSignAndInstall` (`488-515`) | `installPackage` (`436-502`) | `studio_install_package` (`commands.rs:334-368`, stub!) | None (`InstallerService` unused) | None (`registry.sqlite` & `~/Applications/*.app` untouched) | **P0 DEFECT:** JS UUID, `recordCount=Math.max(40,len)`, `queuedPackage` stub | None | URL flags or IPC error -> `"Signing"` | **Simulated install** |
| 44 | Screen 4: Install (`1338-1346`) | `data-testid="open-installed-app-btn"`, `"Open Installed App"`, `<button>` | `handleOpenInstalledApp` (`517-521`) | `openInstalledApp` (`504-516`) | `studio_get_status` (`commands.rs:296-331`, ignored!) | `broker.invoke_as_window` (audit check only) | `localStorage.activeScreen="installed-app"` | **P0 DEFECT:** Switches tab to Screen 5; 0 guest processes | None | `try/catch` **swallows** `studio_get_status` error (`508-510`) | **Simulated open** (in-tab React table) |
| 45 | Screen 5: Installed App (`1395-1406`) | No testid, `id="installed-app-switcher"`, `"App"`, `<select>` | Inline `onChange`: `setActiveInstalledId` | None | None | None (`registry.sqlite` unread) | None (React `activeInstalledId`) | Hardcoded initial `11111111-...` (`recordCount:40`) | N/A | None | **Static initial fixture** (`11111111-...`) |
| 46 | Screen 5: Installed App (`1407-1413`) | No testid/id, `"Simulate Conflict"`, `<button>` | Inline `onClick`: `setSimulateConflictNext(true)` | None | None | None | None (React `simulateConflictNext`) | Passed to `ReviewTableHost` | N/A | Fake `REVISION_CONFLICT` on next save | **Test simulation control** |
| 47 | Screen 5: Installed App (`1414-1420`) | No testid/id, `"AI: Available"` / `"AI: Offline"`, `<button>` | Inline `onClick`: `setAiOfflineSimulated(v => !v)` | None | None | None | None (React `aiOfflineSimulated`) | Passed to `ReviewTableHost` & Screen 6 | N/A | Fake `CAPABILITY_UNAVAILABLE (OFFLINE)` | **Test simulation control** |
| 48 | Screen 6: AI & Privacy (`1464-1477`) | `data-testid="ai-row-select"`, `id="ai-row-select"`, `"Target Row ID..."`, `<select>` | Inline `onChange`: `setSelectedAiRowId` | None | None | None | None (React `selectedAiRowId`) | `installedRows` (JS copy) | N/A | None | Operates on React `installedRows` |
| 49 | Screen 6: AI & Privacy (`1498-1505`) | `data-testid="ai-send-once-btn"`, `"Send once"`, `<button>` | `handleScreen6AiChoice("send-once")` (`524-546`) | `runInAppAiSuggest` (`518-650`) | None (`guest_ai_suggest` unused) | None (`ai_gate` / `model_router` unused) | None (React `receiptAuditLog`) | Optional loopback `fetch`; hardcoded suggestion | None | Checks offline/secret/HTTP non-2xx; swallows `fetch` catch | Browser-fetch / hardcoded suggestion double |
| 50 | Screen 6: AI & Privacy (`1506-1513`) | `data-testid="ai-use-local-btn"`, `"Use local"`, `<button>` | `handleScreen6AiChoice("use-local")` | `runInAppAiSuggest` (`566-584`) | None | None | None (React `receiptAuditLog`) | Hardcoded local anomaly string | None | Checks `aiOfflineSimulated` only | **Simulated local inference** |
| 51 | Screen 6: AI & Privacy (`1514-1521`) | `data-testid="ai-cancel-btn"`, `"Cancel"`, `<button>` | `handleScreen6AiChoice("cancel")` | `runInAppAiSuggest` (`541-557`) | None | None | None (React `receiptAuditLog` `CANCELED`) | Restores focus to `aiRowSelectRef` | Cancels before dispatch | `ok:false` + `CANCELED` msg | JS-only cancel receipt |
| 52 | Screen 7: History & Recovery (`1583-1589`) | No testid, `id="nl-edit-prompt"`, `"Describe a bounded module..."`, `<textarea>` | Inline `onChange`: `setNlEditPrompt` | None | None | None | None (React `nlEditPrompt`) | `nlEditPrompt` | N/A | None | Production input (unwired) |
| 53 | Screen 7: History & Recovery (`1592-1598`) | No testid/id, `"Apply Update"`, `<button>` | `handleApplyNlUpdate` (`549-562`) | None | None | None (`InstallerService::update` unused) | None (React `versionHistory` only) | **P0 DEFECT:** `sha256TextHex(nlEditPrompt+Date.now())`, `recordCount:40` | None | None | **Simulated NL update** (`40` hardcoded) |
| 54 | Screen 7: History & Recovery (`1599-1606`) | `data-testid="rollback-v1-btn"`, `"Restore version 1.0 and keep all 40 current records."`, `<button>` | `handleRollbackV1` (`571-575`) | None | None | None (`InstallerService::rollback` unused) | None (sets `recoveryStatus` string only) | Static `recoveryStatus` text | None | None | **Simulated rollback** (`0` DB/registry calls) |
| 55 | Screen 7: History & Recovery (`1610-1616`) | No testid/id, `"Restore Data Backup (Rescue Snapshot First)"`, `<button>` | `handleRescueDataRestore` (`577-581`) | None | None | None (`InstallerService::restore_backup` unused) | None (sets `recoveryStatus` string only) | Static `recoveryStatus` text | None | None | **Simulated restore** |
| 56 | Screen 7: History & Recovery (`1617-1623`) | No testid/id, `"Recreate Launcher"`, `<button>` | `handleRecreateLauncher` (`583-587`) | None | None | None (`launcher.rs`/`recovery.rs` unused) | None (sets `recoveryStatus` string only) | Static `recoveryStatus` text | None | None | **Simulated launcher repair** |
| 57 | Screen 7: History & Recovery (`1627-1632`) | No testid, `id="keep-data-uninstall"`, `"Keep Data by default..."`, `<input type="checkbox">` | Inline `onChange`: `setKeepDataOnUninstall` | None | None | None | None (React `keepDataOnUninstall=true`) | `keepDataOnUninstall` | N/A | None | Production toggle (unwired) |
| 58 | Screen 7: History & Recovery (`1636-1642`) | No testid/id, `"Uninstall"`, `<button>` | `handleUninstall` (`589-595`) | None | None | None (`InstallerService::uninstall` unused) | None (sets `recoveryStatus` string only) | Static `recoveryStatus` text | None | None | **Simulated uninstall** |
| 59 | Screen 7: History & Recovery (`1668-1674`) | No testid/id, `"Pin Version"` / `"Pinned"` per row, `<button>` | `handlePinVersion(v.version)` (`564-569`) | None | None | None (`pinned_digests` unused) | None (React `versionHistory[i].pinned`) | Hardcoded initial `versionHistory` (`v1.0`/`v1.1`, `recordCount:40`) | N/A | None | **Simulated pin** + hardcoded history fixture |
| 60 | Screen 8: Share & Export (`1710-1727`) | No testid/id, `"App Package Manifest Preview"`, `<pre tabIndex={0}>` | Display focusable region | None | None | None | None | Hardcoded JSON literal (`1716-1726`) | N/A | None | **Static preview literal** |
| 61 | Screen 8: Share & Export (`1728-1739`) | `data-testid="export-deskpkg-btn"`, `"Export App Package (.deskpkg)"`, `<button>` | Inline `onClick`: `setExportStatus(...)` | None | None | None (`InstallerService::export_package` unused) | None (`0` files written) | Static `exportStatus` string | None | None | **Simulated export** |
| 62 | Screen 8: Share & Export (`1747-1754`) | No testid/id, `"Formula-safe CSV Export Preview"`, `<pre tabIndex={0}>` | Display focusable region | None | None | None | None (derived `csvSafePreview`) | `exportRowsToSafeCsv(installedRows.slice(0,4))` | N/A | None | Local JS preview of React `installedRows` |
| 63 | Screen 8: Share & Export (`1755-1766`) | `data-testid="export-records-csv-btn"`, `"Export Records (CSV)"`, `<button>` | Inline `onClick`: `setExportStatus(...)` | None | None | None (`InstallerService::export_csv` unused) | None (`0` files written) | Static `exportStatus` string | None | None | **Simulated export** |
| 64 | Screen 8: Share & Export (`1774-1787`) | No testid/id, `"Developer Source Bundle File List"`, `<pre tabIndex={0}>` | Display focusable region | None | None | None | None | Hardcoded 5-line array (`1780-1786`) | N/A | None | **Static preview literal** |
| 65 | Screen 8: Share & Export (`1788-1800`) | `data-testid="export-dev-source-btn"`, `"Export Developer Source"`, `<button>` | Inline `onClick`: `setExportStatus(...)` | None | None | None (`InstallerService::export_source` unused) | None (`0` files written) | Static `exportStatus` string | None | None | **Simulated export** |

### Table B: `ReviewTableHost.tsx` + `@antropic/component-registry/src/reviewTable.ts` (15 Controls)

Mounted in Studio on Screen 1 Sample Subview (`SPEC_V1_1`), Screen 2 (`SPEC_V1_1`), Screen 3 Draft Preview (`draftSpec`), and Screen 5 Installed App (hardcoded `SPEC_V1_1`). Zero Studio instances supply `onAiRequest` or connect to `guest_*` IPC or `app.sqlite`.

| # | Component & Lines | Control (`data-testid` / `id` / label / kind) | Handler (`ReviewTableHost.tsx`) | `bridge.ts` / IPC / Service | Write Target & Readback | Cancellation / Error Mapping | Static / Gap Classification |
|---|---|---|---|---|---|---|---|
| B1 | `reviewTable.ts:173-177,259-261,504-535` | `data-testid="category-filter"`, `id="category-filter-select"`, `"Filter by category"`, `<select>` | `onFilterChange` (`151-160`) | None | React `activeCategory`; filters `r.category` (`csv.ts:365-383`) | N/A / None | **Full-stack gap:** Always `"Category"` (ignores `view.filter.field`; cannot filter `status=hold`) |
| B2 | `reviewTable.ts:179-183,262-265` | `data-testid="clear-filter-btn"`, `"Clear filter"`, `<button>` | `onFilterChange("")` | None | React `activeCategory=""` | N/A / None | In-memory JS filter reset |
| B3 | `reviewTable.ts:190-194,266-268` | `data-testid="import-table-btn"`, `"Import CSV"`, `<button>` | `onImportTable` (`259-264`) | None (`guest_files_import_table` unused) | Sets `statusBanner` `"Use Screen 2..."` | N/A / None | **Stubbed inside Studio** |
| B4 | `reviewTable.ts:196-200,269-271` | `data-testid="export-view-btn"`, `"Export CSV"`, `<button>` | `onExportView` (`265-274`) | None (`guest_files_export_view` unused) | Computes CSV in JS; `0` files written | N/A / None | **Simulated export inside Studio** |
| B5 | `reviewTable.ts:202-206,272-276,537-545` | `data-testid="ai-suggest-btn"`, `"AI Suggest"`, `<button>` | `onAiSuggest` (`275-309`) | None (`onAiRequest` unsupplied) | React `aiSuggestion` hardcoded string | None / checks `aiOfflineSimulated` | **Simulated local AI suggestion** |
| B6 | `reviewTable.ts:345-357` | `data-testid="row-select-checkbox"`, `"Select row <id>"`, `<input type="checkbox">` | `onSelectionChange` (`168-170`) | None | JS `selectedIdsRef` `Set` | N/A / None | Ephemeral selection |
| B7 | `reviewTable.ts:375-408` | `data-testid="row-status-select"`, `"Status for <id>"`, `<select>` | `onDraftChange` (`161-167`) | None | JS `draftsRef` `Map` | N/A / None | Ephemeral draft |
| B8 | `reviewTable.ts:411-447` | `data-testid="row-note-input"`, `"Note for <id>"`, `<input type="text">` | `onDraftChange` + `commitRow` (`161-233`) | None | React `rows` array only | N/A / checks `rowId` & `expectedRevision` | Mutates React array only (never `app.sqlite`) |
| B9 | `reviewTable.ts:461-472` | `data-testid="row-save-btn"`, `"Save row <id>"`, `<button>` | `commitRow` -> `onSaveRow` (`171-233`) | None (`guest_records_update` unused) | React `rows` (`revision + 1`); lost on restart | None / `statusBanner` error | Mutates React array only |
| B10 | `reviewTable.ts:572-581` | `data-testid="conflict-reapply-btn"`, `"Reapply Draft (vN)"`, `<button>` | `onConflictReapply` (`234-250`) | None | React `onRowsChange`, clears conflict | N/A / None | **Simulated conflict resolution** |
| B11 | `reviewTable.ts:583-590` | `data-testid="conflict-discard-btn"`, `"Refresh / Discard Draft"`, `<button>` | `onConflictDiscard` (`251-258`) | None | Deletes `draftsRef` entry | N/A / None | **Simulated conflict discard** |
| B12 | `reviewTable.ts:611-620` | `data-testid="ai-accept-btn"`, `"Accept Suggestion"`, `<button>` | `onAiAccept` (`310-326`) | None | React `onRowsChange` (`revision + 1`) | N/A / None | Mutates React array only |
| B13 | `reviewTable.ts:622-629` | `data-testid="ai-dismiss-btn"`, `"Dismiss"`, `<button>` | `onAiDismiss` (`327-330`) | None | Clears `aiSuggestion` | N/A / None | Non-mutating dismiss |
| B14 | `ReviewTableHost.tsx:362-370` | `data-testid="table-prev-page-btn"`, `"Prev"`, `<button>` | `setPageIndex(p => Math.max(0, p-1))` | None | React `pageIndex` | N/A / None | In-memory slicing |
| B15 | `ReviewTableHost.tsx:371-379` | `data-testid="table-next-page-btn"`, `"Next"`, `<button>` | `setPageIndex(p => Math.min(totalPages-1, p+1))` | None | React `pageIndex` | N/A / None | In-memory slicing |

---

## 4. Existing Test Audit Inventory (F02)

Driver tags: `library`, `CLI`, `browser double`, `instrumented native`, `sealed release`.

| Suite / File | Claimed Behavior Domain | Driver Tag | What It Actually Drives | Missing External Oracle / Gap |
|---|---|---|---|---|
| `apps/studio/tests/studio.unit.test.ts` | CSV parse, formula export, path redaction, catalog, loopback URL | `library` | Direct Vitest calls to `csv.ts`, `specs.ts`, `bridge.ts` | No Tauri IPC, no Rust service, no `app.sqlite` |
| `apps/studio/tests/studio.browser.test.ts` | Bundle scan, 8-screen geometry/a11y, keys, TSV, modal, Install/Open, Screen 6 AI | `library` + `browser double` | Chromium on static `apps/studio/dist` + loopback mocks | Useful UI/a11y test; **missing:** `--mode studio` WKWebView, `MacOsSecurityVault` restart, real `model_router`/`registry.sqlite`/`app.sqlite`/guest process/rollback |
| `eval/e2e/.../webui_specs.mjs` (`T1/T2-F01..F08`, `T3-01..35`) | Studio key hygiene, disclosure/generate, draft preview, install/open/update diff | `browser double` + disconnected `CLI` | WebKit on static `dist/`; `T1-F08-*` clicks `sign-install-btn` then separately runs `antropic-installer` CLI on a fixture | **Missing:** causal Studio UI -> `InstallerService` -> `registry.sqlite` -> OS guest window/PID/AX oracle; distinct prompt->spec behavior |
| `eval/e2e/.../cli_engine_specs.mjs` | Generation, template/module edits, install, update, rollback (`T3-24`), export (`T3-31`) | `CLI` | `antropic-router`/`installer`/`broker`/`pkg` CLIs + `http_doubles.mjs` + `sqlite_oracle.py` | **Missing:** Studio UI / Tauri IPC, Finder/OS window check, strictly `?mode=ro` SQLite observer |
| `tier1_contracts_pkg/*` & `tier1_storage_broker/*` | Contracts, `.deskpkg`, pragmas, grants, vault CRUD, redaction, uninstall, AI suggest | `CLI` (+ `sealed release` static in `T2-F23-05`) | CLIs with `IsolatedFileVault` (`T2-F23-05` `BLOCKED_ENV` for Dev ID) | Production `MacOsSecurityVault` (`login.keychain-db`), Studio UI key entry -> `model_router` |
| `tier3_native_installer/cases_f09_f10_f11.sh` | Host isolation, launcher `.app`, open/focus, offline launch & cold p95 | `CLI` + `instrumented native` + static `sealed release` | `antropic-launcher <iid>` CLI (explicit UUID!) + `--mode guest --e2e-test` | **Critical gap:** 0-arg Finder launch (`antropic_launcher.rs` fails with 0 args); `open -W` / OS AX window checks |
| `tier3_native_installer/cases_f14_f22.sh`, `cases_f24_f25_f26.sh` | Publisher pins/rotation, receipts, provider 401/429/503/SSE, budget, local profiling | `CLI` | `antropic-installer` & `antropic-router` CLIs (`F26-01/04` `BLOCKED_ENV` for `ollama`) | Default cloud endpoints in `providers.rs`, failed-JSON charge settlement, Studio UI -> router |
| `tier3_native_installer/cases_f27_f28_f29.sh`, `cases_tier3.sh`, `cases_tier4.sh` | 7-state update, crash reconcile, code rollback, rescue restore, export, 40-row/500-op stress | `CLI` + `instrumented native` + static `sealed release` | CLIs + `--mode guest/--mode preview` (`T3-33`/`T3-36` `BLOCKED_ENV`) | Studio UI (`--mode studio`), CAS `expected_base_digest`, `status=hold` full-stack filter oracle, OS AX observer |
| `tier4_release_holdout/*` (`T1/T2-F30..32`, `T4-01/06/10/11/12`) | Pipeline S0–S5/H, QA-135, Econ-180, release signing/stage/promote, Line-7, Mac A->B | `CLI` + `browser double` + `instrumented native` + static `sealed release` | `run_pipeline.py`, `verify:release`, CLIs (`10` cases `BLOCKED_ENV` for Dev ID / Mac B) | Never launches `Studio.app` GUI interactively; never runs Studio->Generate->Install->Finder->Update->Rollback |
| `eval/public/run_public.py` (`TC01`–`TC12`) | Public `TC01`–`TC12` qualification | `sealed release` static (`TC01`) + `CLI` + `instrumented native` (`TC03,05`) + `BLOCKED_ENV` (`TC09`) | `run_pipeline.py --stage TC01`, `--mode guest --e2e-test`, CLIs | **Zero** cases drive Studio UI or Finder launch |
| `tools/verify-native.sh` | Runtime unit tests, W3 offline slice, TC01 audit | `library` + `sealed release` static + `CLI` + `instrumented native` | `cargo test -p antropic-desktop`, `TC01`, `antropic-broker`, `antropic-launcher <iid>`, `--mode guest` | Studio UI (`--mode studio`), 0-arg Finder launch, NL generation/update/rollback |

---

## 5. Defect Witnesses (F03)

Implemented in `eval/e2e/witnesses/package_a_witnesses.mjs` (`pnpm --filter @antropic/e2e witness:pkg-a`).

### Witness Scope & Driver Boundary

- **Baseline `0e072ce` (`browser-double` lane):** `eval/e2e/witnesses/package_a_witnesses.mjs` exercises `apps/studio/dist` in Playwright WebKit (`browser-double` lane, matching `SharedBrowserAndTauriBridge`) to witness the 3 baseline defects (`W1` hardcoded `SPEC_V1_1` ignoring provider HTTP responses, `W2` simulated install/open without native registry/bundle/guest artifacts, and `W3` simulated rollback leaving `registry.sqlite` on v2).
- **Post-Package B (`F05`) Native Driver Requirement:** Once Package B (`F05`) splits `BrowserAdapter` vs `TauriAdapter` and wires native Tauri IPC, `W2` and `W3` (and production `W1`) **cannot** turn green over static HTTP `dist/` alone — they require the native `--mode studio` Tauri WKWebView driver (with `ANTROPIC_DATA_ROOT` and `HOME` bound per witness), which is scheduled in Package B/F (`Q02`, `Q08`, `Q09`, `Q14`).

| Witness | Claimed Studio UI Outcome | Independent External Observation on `0e072ce` | Baseline Disposition |
|---|---|---|---|
| `W1_GENERATE_DISTINCT_BEHAVIORS` | Both `Spec A` (`note,status,amountMinor,category`, no filter, `scope=all`) and `Spec B` (`category,amountMinor,status,note`, `status` filter, `scope=filtered`) approved privacy receipt and rendered Draft Preview | CORS `ai-provider` logged 2 requests with distinct non-keyword-coupled prompts and zero leaked canary CSV rows, but Studio returned `SPEC_V1_1` for both: columns `["Category","Amount","Status","Note"]`, `hasFilter=true` (`Category`), `"Filtered Total (2 records) $52.50"` on both (`5` mismatches) | **FAIL** (reproduced) |
| `W2_INSTALL_AND_OPEN_REAL_COMMIT` | Screen 4 reported `"Installed Witness Ledger App (<uuid>)"` and `"Opened installed app <uuid> offline..."` | In isolated `workDir`: `registry.sqlite` absent, `app.sqlite` absent, `signature.ed25519` absent, `0` `.app` bundles in temp `Applications`, `0` `antropic-desktop --mode guest` processes (`5` mismatches) | **FAIL** (reproduced) |
| `W3_ROLLBACK_PRESERVES_POST_UPDATE_WRITE` | Screen 7 `rollback-v1-btn` reported `"Restore version 1.0 and keep all 40 current records. Rollback verified atomically."` | Read-only SQLite observer confirmed seeded v1 (`81481845...`) -> v2 (`493f1186...`) + `WITNESS_POST_UPDATE_*` (`rev=1`, `3` rows) remained at `active_digest = 493f1186...` (v2) post-click (`1` mismatch) | **FAIL** (reproduced) |

- Default witness run (`artifacts/runs/pkg-a-baseline/witnesses_baseline.json`): **exit code `1`** (`0/3 passed`).
- Baseline-fail verification run (`--expect-baseline-fail`, `artifacts/runs/pkg-a-baseline/witnesses_baseline_verified.json`): **exit code `0`** (`3/3 failed with expected baseline mismatches`).

---

## 6. Baseline Verification Suite Execution (F04, Serialized)

All 5 baseline suites + workspace bin build executed sequentially on `0e072ced041159530a5a45387fc96c3fcfe10a57`:

| # | Command | Exit | Counts / Result | Report Path |
|---|---|---|---|---|
| 1 | `cargo build --workspace --locked --bins` | `0` | Non-e2e bins built (`antropic-desktop` `b9a9f331...`) | Recorded in `build_identity.json` |
| 2 | `bash tools/verify-native.sh` | `0` | **PASS** (`9` unit + `1` W3 slice + `TC01` sealed + launcher/guest check, `3` rows, `3575` minor) | `artifacts/runs/verify-native-20261128T212316Z.json` |
| 3 | `bash tools/verify-public.sh` | `0` | **PASS** (`79` Rust tests, `46` TS tests; `e2e_test_driver` preserved) | `artifacts/runs/verify-public-20261128T212353Z.json` |
| 4 | `bash eval/e2e/run_e2e.sh --tier all --json-report artifacts/runs/pkg-a-baseline-e2e/summary.json --junit-report artifacts/runs/pkg-a-baseline-e2e/junit.xml` | `0` | **`364 PASS, 0 FAIL, 0 INCONCLUSIVE, 16 BLOCKED_ENV`** (`380` total, `1,030,251 ms`; raw dir `artifacts/e2e/20261128T212512Z_80185`) | `artifacts/runs/pkg-a-baseline-e2e/summary.json` |
| 5 | `python3 -B eval/public/run_public.py --all --out-dir artifacts/runs/pkg-a-baseline-public` *(isolated `HOME` wrapper)* | `0` | **`11 PASS, 0 FAIL, 1 BLOCKED_ENV (TC09)`** (`12` total; `~/Applications/CSV Review.app` untouched) | `artifacts/runs/pkg-a-baseline-public/summary.json` |
| 6 | `pnpm verify:release -- --dry-run-local` | `0` | **PASS** (`tc01Sealed=true`, `entitlementsPolicyValid=true`, `sbomGenerated=true`) | `artifacts/runs/verify-release-20261128T214553Z.json` |

### `BLOCKED_ENV` Baseline Breakdown (Unprovisioned External Gates)
- **`eval/public` (`1`):** `TC09` (Developer ID Application cert, `ANTROPIC_NOTARY_PROFILE`, clean non-admin Mac).
- **`eval/e2e` (`16`):**
  - Developer ID / notarization / clean-Mac quarantine (`10`): `T2-F23-05`, `T1-F30-04`, `T1-F32-01`, `T1-F32-02`, `T2-F32-05`, `T3-33`, `T4-01`, `T4-10`, `T4-11`, `T4-12`.
  - Physical 2nd Mac SSH (`1`): `T4-06` (`ANTROPIC_SECOND_MAC_SSH`).
  - Live `ollama` binary / local weights (`5`): `T1-F26-01`, `T1-F26-04`, `T2-F26-01`, `T2-F26-04`, `T3-36`.
