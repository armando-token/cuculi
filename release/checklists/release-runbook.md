# macOS Release Runbook (10-Step Inside-Out Protected Runner)

**Scope**: Production macOS (`aarch64-apple-darwin`, macOS 14.0+) delivery for `Antropic_Apps` (`@antropic/desktop`, bundle ID `com.antropic.apps.studio`).
**Source of Truth**: `Antropic_Apps_Engineering_Megaplan.md` Section 10.

---

## Distribution Topology
1. **Development**: Synthetic data, ad-hoc builds, isolated bundle identity.
2. **Native QA**: Disposable Apple Silicon account/VM, optional `e2e` test driver.
3. **Staging**: Production feature set (`--features` sealed, zero test driver), restricted static HTTPS origin, `channels/staging/latest.json`.
4. **Private Alpha**: G1–G8 approved immutable bytes (`releases/host/<version>/darwin-aarch64/`) and CAS-promoted `channels/private-alpha/latest.json`.

Never embed signing keys, notarization credentials, or provider API keys in Git, host binaries, or peer `.deskpkg` exports.

---

## 10-Step Protected Runner Release Procedure

### Step 1 — Freeze Revision
- Create and check out the candidate release tag; resolve full `git rev-parse HEAD`.
- Reject uncommitted working tree changes (`git status --porcelain` must be empty in production).
- Confirm locked dependency manifests (`Cargo.lock`, `pnpm-lock.yaml`, `rust-toolchain.toml`, `.node-version`).
- Stamp host version (`apps/desktop/src-tauri/tauri.conf.json`) and SDK major (`sdkMajor: 1`).
- Build reproducible unsigned resources and compare digests on an independent verifier worker before signing.

### Step 2 — Build on `arm64`
- Restore verified toolchains (`rustc`, `cargo`, `node`, `pnpm`, `syft`, Xcode CLT).
- Run `pnpm verify:public` and `pnpm verify:native` (with test features disabled in `Studio.app`).
- Verify `Studio.app/Contents/MacOS/antropic-desktop` is `arm64` (`file`) and contains zero `tauri-plugin-webdriver`, `wdio`, `WebDriverServer`, `withGlobalTauri`, `e2e_test_driver`, or `webdriver_server` symbols (`otool -L`, `nm -gU`, `strings`).
- Generate CycloneDX SBOM and third-party notices:
  ```bash
  bash tools/generate-sbom.sh --app target/aarch64-apple-darwin/release/bundle/macos/Studio.app --sync-release-dir
  ```

### Step 3 — Sign the App Inside-Out
- Sign nested helpers/binaries first (`antropic-launcher`, frameworks/dylibs) with hardened runtime (`--options runtime --timestamp`) and `release/entitlements/launcher.entitlements.plist`.
- Sign `Studio.app` last with `Developer ID Application` identity, `--options runtime --timestamp`, and `release/entitlements/host-hardened.entitlements.plist` (matching `apps/desktop/src-tauri/Entitlements.plist`).
- Audit against `release/entitlements/policy.json`:
  ```bash
  codesign --verify --strict --deep --verbose=2 "$APP_BUNDLE"
  codesign -d --entitlements - --xml "$APP_BUNDLE"
  ```
- Confirm zero `get-task-allow`, zero JIT/unsigned-exec/library-validation bypass, zero unrestricted FS.

### Step 4 — Notarize and Staple `.app`, THEN Create & Sign `Studio.app.tar.gz`
- Archive signed `.app` for notarization (`ditto -c -k --keepParent "$APP_BUNDLE" "$SIGNED_APP_ZIP"`).
- Submit and wait:
  ```bash
  xcrun notarytool submit "$SIGNED_APP_ZIP" --keychain-profile "$ANTROPIC_NOTARY_PROFILE" --wait
  ```
- Staple and validate ticket on `Studio.app`:
  ```bash
  xcrun stapler staple "$APP_BUNDLE"
  xcrun stapler validate "$APP_BUNDLE"
  ```
- **Only after stapling `.app`**, create `Studio.app.tar.gz` (`COPYFILE_DISABLE=1 tar -czf`) and sign those exact bytes with the Tauri updater key (`tauri signer sign --app-version "$VERSION"`). Never recreate or re-tar `Studio.app.tar.gz` after signing.

### Step 5 — Package, Sign, Notarize & Staple `Studio.dmg`
- Create `Studio.dmg` directly from the **final stapled** `Studio.app` (`hdiutil create -volname "Studio" -srcfolder "$APP_BUNDLE" -ov -format UDZO`).
- Sign `Studio.dmg` with `Developer ID Application`, submit to `notarytool`, staple, and validate:
  ```bash
  xcrun notarytool submit "$SIGNED_DMG" --keychain-profile "$ANTROPIC_NOTARY_PROFILE" --wait
  xcrun stapler staple "$SIGNED_DMG"
  xcrun stapler validate "$SIGNED_DMG"
  spctl --assess --type execute --verbose=4 "$APP_BUNDLE"
  shasum -a 256 "$SIGNED_DMG" "$HOST_UPDATE_ARCHIVE"
  ```
- Keep exactly one owner per notarization submission and record submission IDs.

### Step 6 — Stage Immutable Artifacts
- Stage under `releases/host/<version>/darwin-aarch64/`:
  - `Studio.dmg`, `Studio.app.tar.gz`, `Studio.app.tar.gz.sig`, `SHA256SUMS`, `sbom.cdx.json`, `notices/THIRD_PARTY.txt`, `staging_manifest.json`, `latest.json`.
- Command:
  ```bash
  pnpm release:stage -- --app "$APP_BUNDLE" --out-dir "$STAGE_ROOT" --base-url "$CDN_BASE_URL" --version "$VERSION"
  ```
- Confirm `platforms["darwin-aarch64"].signature` in `latest.json` contains the **inline** base64 updater signature string (never a URL or `.sig` path) and passes `pnpm verify:release -- --verify-staged-dir "$STAGE_ROOT"`.

### Step 7 — Run Clean-Mac Quarantine Verification (`TC09`)
- Execute `release/checklists/drills.md` § TC09 on a fresh non-admin Apple Silicon account (minimum supported OS 14.x and current OS) with Gatekeeper ON and zero `xattr -d com.apple.quarantine` bypasses:
  ```bash
  pnpm verify:release -- --stage TC09 --app "$APP_BUNDLE" --dmg "$SIGNED_DMG"
  ```
- Also rehearse forward host upgrade (`TC10`, including `0.0.9-bootstrap` -> `0.1.0` for first release) and confirm Keychain secrets + installed app digests in `registry.sqlite` survive untouched.

### Step 8 — Run Two-Machine `.deskpkg` Recipient Drill
- Execute `release/checklists/drills.md` § 2-Mac `.deskpkg` Sharing Drill: Mac A exports 0-row `.deskpkg` (verified clean via canary scan); Mac B (no author key, no API key) imports offline, launches with empty DB, imports its own CSV, and rolls back a peer update without affecting Mac A.

### Step 9 — Atomic CAS Channel Promotion
- Complete `promotion_record.json` per `release/channels/promotion_record.schema.json` and validate:
  ```bash
  pnpm release:validate-promotion -- --record "$PROMOTION_RECORD"
  ```
- Promote **without rebuilding** using `release:promote` with `--expected-seq`:
  ```bash
  pnpm release:promote -- --staging-manifest "$STAGING_MANIFEST" --channel-dir "$CHANNEL_DIR" --expected-seq "$EXPECTED_SEQ" --promotion-record "$PROMOTION_RECORD"
  ```
- Confirm prior `latest.json` was archived and `Studio.app.tar.gz` SHA-256 is byte-identical.

### Step 10 — Observe & Roll Back a Release
- Roll out first to the two internal hardware baselines (M1 8 GB, M1 Pro 16 GB), then to the invited private alpha cohort.
- Halt expansion immediately on any trust/Gatekeeper failure, lost acknowledged mutation, or unexpected background egress.
- Channel rollback: freeze channel, retain previous known-good immutable host download (`previous_known_good`), and ship a forward-versioned signed fix (or direct cohort to verified manual DMG recovery). App-level code rollback remains independent of host updates.
