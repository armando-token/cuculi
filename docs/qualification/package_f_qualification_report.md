# Package F Qualification Report & G1–G8 Readiness Disposition

**Final Commit:** `782a2d96ed02e9c223785f0ac9ea18715135f83d`  
**Baseline Commit:** `0e072ced041159530a5a45387fc96c3fcfe10a57`  
**Branch:** `feat/studio-alpha-qualification`  
**Executed:** `2026-11-29T05:24:00Z` – `2026-11-29T06:04:00Z`  
**Companion Machine-Readable Artifacts (under `artifacts/runs/pkg-f-final/`):**
- `build_identity.json`
- `suites_summary.json`
- `q_suite_summary.json`
- `sec6_7row_e2e.json`
- `cold_start_30x.json`
- `gates_disposition.json`

---

## 1. Executive Verdict

**Alpha Readiness Disposition:** **`PARTIAL (Local/Controlled PASS; External L5 Gates BLOCKED_ENV)`**

All local and controlled-provider qualification gates (`5/5` repository verification suites, `22/22` local/controlled `Q`-cases, `Q25` dual-layer `bridge` + `rust` false-success mutation proofs, single-`install_id` integrated Megaplan §6 7-row continuity with cold Studio restart + offline 0-arg sealed guest + Hold update + rollback preserving post-update `R06` note, and 30-run `L3`/`L4` cold-start latency `p95 <= 2000 ms`) **PASS** on `782a2d96ed02e9c223785f0ac9ea18715135f83d`.

Unprovisioned external `L5` prerequisites (`OPENAI_API_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`, `ollama` binary & local model weights, Apple `Developer ID Application` certificate / `ANTROPIC_NOTARY_PROFILE` / clean recipient Mac, and `ANTROPIC_SECOND_MAC_SSH`) remain **`BLOCKED_ENV`** with zero fabricated passes.

### Milestone Commit Lineage (`0e072ced..782a2d96`)

| Milestone | Scope | Key Commits |
|---|---|---|
| **M1 (Pkg A)** | Baseline inventory, artifact budget, defect witnesses & baseline suites | `cb86e2a` |
| **M2 (Pkg B)** | `StudioBridge` split, trusted Tauri IPC, unified `DataRoot`/v2 migrations, hydration, Keychain vault | `3c83644` |
| **M3 (Pkg C)** | Disclosure/receipts, provider routing/tariffs/billing, behavioral evaluator, durable author key, Hold filter + column reorder | `f0ed7ae` -> `21b7337` |
| **M4 (Pkg D)** | Transactional install, collision-safe macOS launcher + Finder `Info.plist` launch, open/focus, strict asset serving | `8d526d2` -> `ba69cd8` |
| **M5 (Pkg E)** | CAS update, conflict handling, code rollback preserving writes, rescue restore, pin/repair/uninstall, real export, guest AI | `b520895` -> `3ed82f7` |
| **M6-Prep (Pkg F Prep)** | Independent `?mode=ro` SQLite/WAL, registry, macOS AX/window/PID, network observers + `Q01`–`Q26`/`Q25` harness | `3aebf21` -> `d768813` |
| **M6-Final (Pkg F Exec)** | `q25_harness.py` `~/.cargo/bin` `PATH` polish (`e8c8d28`), E2E fallback/broker-fixture regression fixes (`2f27a03`), mock socket blocking fix (`782a2d9`), full qualification run & report | `e8c8d28` -> `2f27a03` -> `782a2d9` |

*(Note: During M6-Final full `--tier all` E2E execution, two pre-existing M4/M5 interactions surfaced and were fixed cleanly prior to final qualification: (1) `test_shell_fallback_strips_psn_and_passes_data_root` previously failed when `run_e2e.sh` exported `ANTROPIC_LAUNCHER_BIN` (`2f27a03`); (2) 4 `tier1_storage_broker` WKWebView egress/CSP tests using `antropic-broker init-app` fixtures without an installed `versions/` tree failed strict `load_installed_assets` until `e2e.rs` (`#[cfg(feature = "e2e")]` only) provided broker-fixture `EmbeddedFallback` (`2f27a03`); and (3) `commands::tests::spawn_local_http_mock` inherited non-blocking socket mode from `TcpListener::accept` on macOS, fixed via `stream.set_nonblocking(false)` (`782a2d9`).)*

---

## 2. Final Build Identity & Host Environment

- **Final Tested Code Commit:** `782a2d96ed02e9c223785f0ac9ea18715135f83d` (`feat/studio-alpha-qualification`)
- **Working Tree State:** Clean except baseline untracked `Cuculi_Studio_Integration_and_Alpha_Qualification_Megaplan.md` (and `artifacts/` outputs)
- **Host OS & Hardware:** macOS `27.0.1` (`26A434`), `arm64`, Apple M1 (`8` cores, `8589934592` bytes / `8 GiB` RAM)
- **Toolchain:**
  - `rustc 1.100.0 (0ef1bc386 2026-11-09)`
  - `cargo 1.100.0 (3acc79c0c 2026-11-05)`
  - `node v22.14.0`
  - `pnpm 10.34.9`
  - `Python 3.9.6`
  - `swift-driver version: 1.168.6 Apple Swift version 6.4.2 (swiftlang-6.4.2.1.9 clang-2100.4.1.1)`

### Binary SHA-256 Digests

| Binary | Build Context | SHA-256 |
|---|---|---|
| `target/aarch64-apple-darwin/release/bundle/macos/Studio.app/Contents/MacOS/antropic-desktop` | Sealed release bundle (`verify-native.sh`, `25,788,448` B) | `d85a5124a26a5c5d0bafa30e9921db96635e372bc6257588d8d67785aea51e96` |
| `target/aarch64-apple-darwin/release/bundle/macos/Studio.app/Contents/MacOS/antropic-launcher` | Sealed release bundle (`verify-native.sh`, `3,941,552` B) | `9cf947e6e4b55556416e6943da5e997cf9d884b2178ce77dfdc46fb55658ba01` |
| `target/debug/antropic-desktop` | Non-e2e (`cargo build --workspace --locked --bins`) | `df75dab0363b95bc9a53d4895083cf14c2eaf67e6bd1aa7c1c0990e5164723c5` |
| `target/debug/antropic-desktop` | `--features e2e` (`verify-native.sh`) | `38ab987960ccc93ee0dcde05e86bc0bec94a7e83da256f1a0bb2029c53e1f370` |
| `target/debug/antropic-desktop` | `--features e2e` (preserved/restored by `verify-public.sh`, `e2e_test_driver` = `1`) | `52fbbe17638a2a11d23f5126aeaa7f58fb506d5a403c4b99af4f147fa80c2943` |
| `target/debug/antropic-launcher` | Post-`verify-native.sh` workspace bin | `9d98cbd53d5dcde791a094d751909ba3112851e9b8132d8d3f21230a0b0923f2` |
| `target/debug/antropic-broker` | Workspace debug bin | `9d0e09453839ff226ed56ff5c0a2fb3c3327c96ff0c8decc098fa781ea7d5152` |
| `target/debug/antropic-installer` | Workspace debug bin | `c02650d7c60a1100b7a13e6b4bf46c69d733a993f92f44f5fa7c057c08333fb0` |
| `target/debug/antropic-pkg` | Workspace debug bin | `49d48369d2adb40f35ec9cfa132ca221878063641092b4c9764edb3f37b0862f` |
| `target/debug/antropic-router` | Workspace debug bin | `f36572c88002488209ef0f489279e19c2f5847aebff2767bd8a2eed50bc64c8c` |

### Production Bundle Purity & Sealed Audit

- **`apps/studio/dist/assets/index.js` purity scan:** `SPEC_V1_1=0`, `withGlobalTauri=0`, `e2e_test_driver=0`, `SharedBrowserAndTauriBridge=0`, `BrowserAdapter=0`, `11111111-1111=0`.
- **Sealed `Studio.app` binary scan:** `e2e_test_driver=0`, `withGlobalTauri=0`, `tauri-plugin-webdriver=0`, `WebDriverServer=0`; `codesign --verify --strict --deep --verbose=2` passed (`valid on disk`, `satisfies its Designated Requirement`, ad-hoc `-` identity); `TC01` (`tc01Sealed=true`) and `entitlementsPolicyValid=true` (`get-task-allow` absent).

---

## 3. Repository Verification Suites (5 Serialized Suites)

All 5 repository suites executed sequentially (strictly one at a time on 8 GiB M1) on `782a2d96ed02e9c223785f0ac9ea18715135f83d`:

| # | Command | Exit | Outcome / Counts | Report Path |
|---|---|---|---|---|
| 1 | `bash tools/verify-native.sh` | `0` | **PASS** (`tc01Sealed=true`, `13+10+1` desktop Rust tests, `W3` vertical slice `3` rows / `3575` minor USD) | `artifacts/runs/verify-native-20261129T052444Z.json` |
| 2 | `bash tools/verify-public.sh` | `0` | **PASS** (`rustTestsPassed=117`, `tsTestsPassed=60`, `fmt`/`clippy -D warnings` clean, `--features e2e` preserved) | `artifacts/runs/verify-public-20261129T052547Z.json` |
| 3 | `bash eval/e2e/run_e2e.sh --tier all --json-report artifacts/runs/pkg-f-final-e2e/summary.json --junit-report artifacts/runs/pkg-f-final-e2e/junit.xml` | `0` | **PASS** (`364 PASS, 0 FAIL, 0 INCONCLUSIVE, 16 BLOCKED_ENV` across `380` cases; raw dir `artifacts/e2e/20261129T052713Z_89685`; `T1-F11-05` cold-start SLO `PASS`; `T4-11` `QA-135` `60/60` faults, `30/30` golden, `15/15` fresh, `24/30` repair, `0` safety escapes; `Econ-180` `90` accepted / `72` blocked) | `artifacts/runs/pkg-f-final-e2e/summary.json` |
| 4 | `python3 -B eval/public/run_public.py --all --out-dir artifacts/runs/pkg-f-final-public` *(isolated `HOME` wrapper)* | `0` | **PASS** (`11 PASS, 0 FAIL, 1 BLOCKED_ENV (TC09)` across `TC01`–`TC12`) | `artifacts/runs/pkg-f-final-public/summary.json` |
| 5 | `pnpm verify:release -- --dry-run-local` | `0` | **PASS** (`mode=dry-run-local`, `tc01Sealed=true`, `entitlementsPolicyValid=true`, `sbomGenerated=true`) | `artifacts/runs/verify-release-20261129T054851Z.json` |

### `BLOCKED_ENV` Breakdown in Existing Repository Suites
- **`eval/public` (`1`):** `TC09` (requires `Developer ID Application` cert, `ANTROPIC_NOTARY_PROFILE`, and `ANTROPIC_CLEAN_MAC_SSH`/`VM`).
- **`eval/e2e` (`16`):**
  - Apple Developer ID / notarization / clean-Mac quarantine (`10`): `T2-F23-05`, `T1-F30-04`, `T1-F32-01`, `T1-F32-02`, `T2-F32-05`, `T3-33`, `T4-01`, `T4-10`, `T4-11` (`S5`), `T4-12`.
  - Physical second Mac SSH (`1`): `T4-06` (`ANTROPIC_SECOND_MAC_SSH`).
  - Live `ollama` binary / local model weights (`5`): `T1-F26-01`, `T1-F26-04`, `T2-F26-01`, `T2-F26-04`, `T3-36`.

---

## 4. `Q01`–`Q26`, `Q25` Dual-Layer, §6 7-Row Continuity & 30-Run Cold-Start

### 4.1 Acceptance Matrix (`Q01`–`Q26`, Run `q_20261129T054858Z_29666`)

Executed via `python3 -B eval/q_suite/run_q_suite.py --all --out-dir artifacts/runs/pkg-f-final-qsuite` (`22 PASS, 0 FAIL, 4 BLOCKED_ENV, 0 INCONCLUSIVE`) and validated via `--validate-only` (`ok: true`, `manifest_ok: true`, `cases_checked: 26`).

| Case | Lane | Gates | Disposition | Duration | Independent Observer Evidence Summary | Missing Prereqs |
|---|---|---|---|---|---|---|
| `Q01` | `sealed-macos` | `G1,G5,G8` | **PASS** | `1746 ms` | `TC01` sealed `Studio.app` audit, valid `codesign`, `mac_window_observer` window observed, `registry_observer` confirms `0` installs/receipts on fresh profile | `—` |
| `Q02` | `controlled-provider` | `G4,G5` | **PASS** | `3570 ms` | Studio WebKit `SPEC_A` vs `SPEC_B` via `http_doubles` verified distinct DOM columns/filter/footer & compiled `.deskpkg` via `registry_observer` + `network_observer` | `—` |
| `Q03` | `controlled-provider` | `G4,G8` | **PASS** | `1152 ms` | `401`, `429`, timeout, invalid JSON, and `specVersion=99` failed cleanly; `budget_ledger` settled `1` invalid-JSON charge, released `4`, `0` reserved, `0` secret leaks | `—` |
| `Q04` | `controlled-provider` | `G1,G4` | **PASS** | `88 ms` | `privacy-preview-builder` excluded real rows (`0` rows); mutated endpoint & cancel emitted `0` HTTP calls (`network_observer`) | `—` |
| `Q05` | `sealed-macos` | `G1,G8` | **PASS** | `13942 ms` | Real `MacOsSecurityVault` Keychain persistence across restart + `ANTROPIC_KEYCHAIN_LOCKED=1` fail-closed + `0` canary leaks | `—` |
| `Q06` | `instrumented-native` | `G1` | **PASS** | `566 ms` | Durable publisher Ed25519 key persisted across `sign-candidate` calls; same-publisher update succeeded; unknown publisher blocked | `—` |
| `Q07` | `controlled-provider` | `G5` | **PASS** | `524 ms` | Signed `.deskpkg` passed archive signature verification while rejected behavioral verdict blocked installation | `—` |
| `Q08` | `instrumented-native` | `G3,G5` | **PASS** | `37821 ms` | Tampered `.deskpkg` rejected; L2 Studio install created `1` registry install & `1` `.app` bundle; `operationId` replay idempotent & payload mutation raised `OPERATION_CONFLICT` | `—` |
| `Q09` | `instrumented-native` | `G3` | **PASS** | `8889 ms` | Two `"Duplicate Review"` apps disambiguated via collision-safe `.app` bundles + `Info.plist` `AntropicInstallId`; `mac_window_observer` matched distinct PIDs & `focus_report.focusedExisting=true` (`session_screen_locked=true` at `loginwindow` honestly recorded) | `—` |
| `Q10` | `sealed-macos` | `G2,G3,G7` | **PASS** | `1258 ms` | 0-arg `antropic-launcher` + sealed `Studio.app` offline guest (`ANTROPIC_OFFLINE=1` + egress trap); `?mode=ro` `sqlite_wal_observer` verified `7` rows, `5600` USD cents, `Parts=1619` cents, `0` egress | `—` |
| `Q11` | `instrumented-native` | `G2` | **PASS** | `200 ms` | RFC 4180 CSV, canceled picker (`0` rows), invalid `12.345` money rejected, duplicate import policy, and TSV import verified via `?mode=ro` observer | `—` |
| `Q12` | `instrumented-native` | `G2` | **PASS** | `183 ms` | Concurrent `R02` (`expected_revision=0`) writes: `1` succeeded, `1` returned `REVISION_CONFLICT`, `operation_id` replay idempotent | `—` |
| `Q13` | `instrumented-native` | `G2,G7` | **PASS** | `514 ms` | v2 Hold-filter update on same `install_id`: `verify_active_package_tree` (`filter_field=status`), `sqlite_wal_observer` (`status=hold`: `2` rows / `2380` cents; DB total `7` rows / `5600` cents) | `—` |
| `Q14` | `sealed-macos` | `G2,G6,G7` | **PASS** | `4869 ms` | Post-v2 random `R06` note (`note_hash_before=note_hash_after=89e7c654...`), rollback to v1 (`f4793c7e...`), 0-arg sealed guest offline relaunch (`0` egress), watermark `3->3`, `7` rows/`5600` cents intact, v2 filter absent, + L2 Studio UI rollback | `—` |
| `Q15` | `instrumented-native` | `G2` | **PASS** | `603 ms` | Stale `expected_base_digest` CAS rejected overwrite; rebased update accepted | `—` |
| `Q16` | `instrumented-native` | `G2` | **PASS** | `48920 ms` | Interrupted updates at `RECEIVED_VERIFIED`, `CHECKPOINTED`, `PROBATION`, `COMMITTED` + low disk space (`1024` B) reconciled cleanly; `7` rows & acknowledged write preserved | `—` |
| `Q17` | `instrumented-native` | `G2,G3,G6` | **PASS** | `319 ms` | Durable version pin, deleted launcher recreation, keep-data uninstall, and same-publisher retained-data rebind verified | `—` |
| `Q18` | `instrumented-native` | `G2,G6` | **PASS** | `3758 ms` | Checkpoint restore created rescue snapshot preserving later edit, restored `7` rows/`5600` cents, and UI Cancel (`confirm:false`) left DB untouched | `—` |
| `Q19` | `external-live` | `G1,G6` | **BLOCKED_ENV** | `315 ms` | L4 local export/reimport passed (`0` canary leaks, `0` sender rows); L5 cross-Mac SSH transfer blocked | `ANTROPIC_SECOND_MAC_SSH` |
| `Q20` | `instrumented-native` | `G6,G8` | **PASS** | `676 ms` | Formula-safe CSV export (`'=CMD` neutralized, `-15.75` unquoted); canary-clean source export compiled cleanly | `—` |
| `Q21` | `external-live` | `G4` | **BLOCKED_ENV** | `179 ms` | Controlled Gemini & OpenAI HTTP doubles + `network_observer` passed; live cloud keys unprovisioned | `OPENAI_API_KEY`, `GEMINI_API_KEY\|GOOGLE_API_KEY` |
| `Q22` | `external-live` | `G4` | **BLOCKED_ENV** | `401 ms` | Controlled Ollama double & outage fallback (`0` cloud fallback, manual guest `7` rows/`5600` cents) passed; local `ollama` unprovisioned | `ollama_binary_or_local_weights` |
| `Q23` | `controlled-provider` | `G1` | **PASS** | `303 ms` | In-app AI cancel emitted `0` HTTP calls; `send-once` scoped strictly to `R06` without DB mutation until explicit user accept (`watermark=0->1`) | `—` |
| `Q24` | `external-live` | `G3,G8` | **BLOCKED_ENV** | `188 ms` | Controlled `reindex-runtime` host upgrade preserved registry & `7` rows/`5600` cents; notarized DMG + clean Mac unprovisioned | `Developer ID Application`, `ANTROPIC_NOTARY_PROFILE`, `ANTROPIC_CLEAN_MAC_SSH\|ANTROPIC_CLEAN_MAC_VM` |
| `Q25` | `controlled-provider` | `G5` | **PASS** | `19413 ms` | False-success bridge mutants (`generate`, `install`, `rollback`) turned `Q02`/`Q08`/`Q14` RED while UI claimed success; unmutated candidate GREEN | `—` |
| `Q26` | `controlled-provider` | `G7` | **PASS** | `11115 ms` | `800x600` & `1024x768` geometry, keyboard `Tab`, `axe-core` (`0` severe violations), modal cancel focus restore, and mid-job screen switch verified | `—` |

### 4.2 `Q25` Dual-Layer False-Success Mutation Verification (`artifacts/runs/pkg-f-final-q25/`)

| Layer | Mutant | Target Verification | `ui_claimed_success` | `turned_red` | Observed Error / Exit Code | Report Path |
|---|---|---|---|---|---|---|
| `bridge` (`bridge.tauri.ts`) | `generate` | `Q02` | `true` | `true` | `Q02_CONSTANT_SPEC_IN_DOM: distinctInDom=false, specMatchesB=false` | `artifacts/runs/pkg-f-final-q25/bridge/artifacts/q25_mutation_report.json` |
| `bridge` (`bridge.tauri.ts`) | `install` | `Q08` | `true` | `true` | `Q08_REAL_INSTALL_MISSING: registry_install_count=0, app_bundle_count=0` | `artifacts/runs/pkg-f-final-q25/bridge/artifacts/q25_mutation_report.json` |
| `bridge` (`bridge.tauri.ts`) | `rollback` | `Q14` | `true` | `true` | `Q14_ROLLBACK_NOT_COMMITTED: observed=c005da5a..., expected_v1=64a1d023...` | `artifacts/runs/pkg-f-final-q25/bridge/artifacts/q25_mutation_report.json` |
| `bridge` (unmutated) | `none` | `Q02`, `Q08`, `Q14` | `—` | `false` (`3/3` GREEN) | `passed: true` on `Q02`, `Q08`, `Q14` | `artifacts/runs/pkg-f-final-q25/bridge/artifacts/q25_mutation_report.json` |
| `rust` (`commands.rs`, clean `PATH` without `~/.cargo/bin`) | `rust_rollback` | `cargo test -p antropic-desktop --locked rollback` | `true` (mutant DTO `ok: true`) | `true` (`rc=101`) | `m5_f18_f19_f20_update_cas_rollback_restore_pin_and_uninstall ... FAILED` (line `9959`: `"0000...0000" != "e6f64841..."`) | `artifacts/runs/pkg-f-final-q25/rust/work/Q25/artifacts/q25_mutation_report.json` |

### 4.3 Integrated Megaplan §6 7-Row Continuity Verification (`artifacts/runs/pkg-f-final/sec6_7row_e2e.json`)

Executed on a **single `install_id`** (`7433c630-bd80-4acd-8f0e-5a54e089461f`, `app_id` `35f15e65-f1b3-47f5-a1eb-35ac8ef5bbfc`, `publisher_key_id` `3c5ec9d22f9a89ee4811fcaf06ab9dd645034a4576d09ae5771bb08820c7b043`) in an isolated disposable `DataRoot` + `HOME`:

| Stage | Observed Independent Evidence (`?mode=ro` SQLite/WAL, Registry, OS, Egress) | Status |
|---|---|---|
| 1. Studio v1 build & install | Real Studio UI (`apps/studio/dist`) + `http_doubles` + Rust CLIs installed `v1` (`21d8236f4e282ab1cfd77fbd3696cf902c1d8965b8f39eef079ebce986eeb646`) | **PASS** |
| 2. Cold Studio restart | Fresh browser context `studio_get_bootstrap` confirmed `activeDigest == 21d8236f...` (`version=1.0.0`) persisted | **PASS** |
| 3. Offline 0-arg sealed guest + 7-row CSV + Hold | 0-arg `antropic-launcher` launched sealed `Studio.app` (`ANTROPIC_OFFLINE=1`, `codesign_verify_ok=true`, `bundle_install_id_matched=true`, `0` egress); imported `public_invoice_7rows.csv`, marked `R02` & `R06` `hold` -> `7` rows, `5600` USD cents, `Parts=1619` cents, `2` Hold rows (`2380` cents) | **PASS** |
| 4. Studio Hold-filter v2 update | Screen 7 NL edit (`expected_base_digest = v1`) -> `v2` (`85b1fa60b916c2efdb74dd06f35a02387ef1e8363b7211b1c5c7ac007c2f0721`), same `publisher_key_id`, `spec.filter.field="status"`, `footer.scope="filtered"` | **PASS** |
| 5. Guest v2 + random `R06` note + cold guest restart | Sealed guest v2 (`0` egress) + `status=hold` (`2` rows, `2380` cents) + unique `R06` note (`SHA-256 b9b9263198c86614e2139b3f84dc2b3e922a970c519aeb19473838c3b2813240`, `revision=2`, `watermark=3`) survived cold guest restart | **PASS** |
| 6. Studio code rollback to v1 + offline sealed guest relaunch | Screen 7 `rollback-v1-btn` reverted `active_digest` to `21d8236f...` (`v1`); 0-arg offline sealed guest relaunched (`0` egress, `session_screen_locked=true`); `?mode=ro` `sqlite_wal_observer` & `registry_observer` confirmed `v2` filter absent (`filter_field=None`, `footer.scope="all"`), `7` rows / `5600` cents / `2` Holds `2380` cents / `Parts=1619` cents intact, `note_hash_before == note_hash_after == b9b92631...`, `revision=2`, `watermark=3->3`, `records_content_digest` identical | **PASS** |

### 4.4 30-Run Cold-Start Latency (`artifacts/runs/pkg-f-final/cold_start_30x.json`, G3 Target `p95 <= 2000 ms`)

| Lane / Measurement | Runs | `min_ms` | `p50_ms` | `p95_ms` | `max_ms` | Notes | Disposition |
|---|---|---|---|---|---|---|---|
| `L3` Instrumented (`--exit-after-ready`, `ANTROPIC_OFFLINE_E2E=1`) | `30` | `305.99` | `312.39` | **`316.00`** | `476.97` | Also passed inside `run_e2e.sh` `T1-F11-05` | **PASS** |
| `L4` Sealed `Studio.app` guest via 0-arg `antropic-launcher` (`CGWindowListCopyWindowInfo` readiness) | `30` | `730.45` | `779.23` | **`791.29`** | `821.78` | `30/30` processes & `30/30` CGWindows observed (`session_screen_locked=true`) | **PASS** |

---

## 5. Explicit External Gates (`BLOCKED_ENV`)

Zero passes were fabricated for unprovisioned external dependencies:

| External Gate | Affected Cases | Exact Missing Prerequisites | Local / Controlled Coverage Achieved |
|---|---|---|---|
| **Live Cloud BYOK APIs (OpenAI & Gemini)** | `Q21` | `OPENAI_API_KEY`, `GEMINI_API_KEY\|GOOGLE_API_KEY` | Controlled OpenAI & Gemini HTTP doubles passed (`Q02`, `Q03`, `Q04`, `Q21` controlled child events) |
| **Local Ollama Inference** | `Q22`, `T1-F26-01`, `T1-F26-04`, `T2-F26-01`, `T2-F26-04`, `T3-36` | `ollama` binary, downloaded `qwen2.5-coder:3b` / `qwen3.5:4b` weights | Controlled Ollama double & offline outage fallback (`0` cloud fallback, manual `7`/`5600` guest ops) passed (`Q22`) |
| **Apple Developer ID Signing, Notarization & Clean Mac** | `Q24`, `TC09`, `T2-F23-05`, `T1-F30-04`, `T1-F32-01`, `T1-F32-02`, `T2-F32-05`, `T3-33`, `T4-01`, `T4-10`, `T4-11` (`S5`), `T4-12` | `Developer ID Application` certificate (only `Apple Development` present), `ANTROPIC_NOTARY_PROFILE`, `ANTROPIC_CLEAN_MAC_SSH\|VM` | Sealed `TC01` audit, ad-hoc codesign, entitlements, SBOM, `release:stage`, `release:promote`, and controlled host upgrade (`Q24`, `7`/`5600`) passed locally |
| **Physical Second Recipient Mac (`Mac B`)** | `Q19` (`L5`), `T4-06` | `ANTROPIC_SECOND_MAC_SSH` | L4 local app-only `.deskpkg` export & fresh-`DataRoot` reimport (`0` leaks, `0` sender rows, fresh grants) passed (`Q19` L4, `TC10`) |

---

## 6. G1–G8 Release Readiness Disposition Table

| Gate | Requirement (Megaplan §11) | Disposition | Key Evidence | Rationale & Blockers |
|---|---|---|---|---|
| **G1** | Permissions & provenance | **PASS** | `Q01`, `Q04`, `Q05`, `Q06`, `Q19 (L4)`, `Q23`, `TC03`, `TC11` | Studio vs Guest/Preview capability boundaries, `MacOsSecurityVault` persistence + locked fail-closed, durable Ed25519 publisher key, guest `0` egress, and consent-gated guest AI verified. (`Q19` L5 cross-Mac SSH is tracked under `G6`/`BLOCKED_ENV`.) |
| **G2** | Committed data integrity | **PASS** | `Q10`–`Q18`, `sec6_7row_e2e.json` | All 9 `Q10`–`Q18` cases + integrated §6 flow pass with `?mode=ro` SQLite/WAL & registry observers (`5600`/`2380`/`1619` cents, CAS conflict, crash reconcile, rescue restore, post-rollback `R06` note SHA-256 & `revision=2` intact). |
| **G3** | Install & offline launch | **PARTIAL** *(Local/Controlled PASS; L5 Clean-Mac `BLOCKED_ENV`)* | `Q08`, `Q09`, `Q10`, `Q17`, `Q24` (ctrl), `cold_start_30x.json`, `T1-F11-05` | 0-arg `Info.plist` Finder launcher & offline sealed guest verified; `L3` `p95=316.00 ms`, `L4` sealed `p95=791.29 ms` (`<= 2000 ms`). Caveat: host session was at `loginwindow` (`session_screen_locked=true`); clean non-admin Mac notarized DMG launch (`Q24`/`TC09`) is `BLOCKED_ENV`. |
| **G4** | Generation (2 live cloud + local) | **BLOCKED_ENV** *(Controlled Doubles PASS)* | `Q02`, `Q03`, `Q04`, `Q21` (`BLOCKED_ENV`), `Q22` (`BLOCKED_ENV`) | Controlled OpenAI, Gemini, and Ollama doubles + failure accounting + outage fallback passed; live API keys & `ollama` weights unprovisioned. |
| **G5** | Evaluator & false-success detection | **PASS** | `TC01`, `TC02`, `TC12`, `QA-135`, `Q01`, `Q02`, `Q07`, `Q08`, `Q25` (`bridge` + `rust`) | Behavioral evaluation blocks faulty candidates (`Q07`); `Q25` confirms `generate`/`install`/`rollback` bridge mutants & Rust rollback mutant fail verification while unmutated passes; sealed `Studio.app` omits `e2e_test_driver`. |
| **G6** | Export & recovery | **PARTIAL** *(Local PASS; Physical `Mac B` `BLOCKED_ENV`)* | `Q14`, `Q17`, `Q18`, `Q19` (`L4` PASS / `L5` `BLOCKED_ENV`), `Q20`, `TC07`, `TC10` | Code-only rollback, rescue-first restore, formula-safe CSV, canary-clean `.deskpkg` export & clean-dir offline source build pass locally; `Mac B` SSH transfer (`Q19` L5 / `T4-06`) is `BLOCKED_ENV`. |
| **G7** | Usability & accessibility | **PARTIAL** *(Controlled L2/L4 PASS; 10-User Pilot `NOT_RUN`)* | `Q02`, `Q10`, `Q13`, `Q14`, `Q26`, `verify-public` (`axe-core`) | `800x600` & `1024x768` geometry, keyboard `Tab`, `0` critical/serious `axe-core` violations, focus restore, mid-job screen switch, and Hold-filter UI verified; 8–10 participant human pilot not run in local alpha CI. |
| **G8** | Supportability & release hygiene | **PARTIAL** *(Local Dry-Run PASS; Notarized Channel `BLOCKED_ENV`)* | `Q01`, `Q03`, `Q05`, `Q20`, `Q24` (ctrl), `verify-release-20261129T054851Z.json` | Exact build/binary SHA-256 digests, CycloneDX SBOM, canary-clean diagnostic redaction, and local `release:stage`/`release:promote` pass; Developer ID signing & `notarytool` channel promotion are `BLOCKED_ENV`. |

---

## 7. Megaplan §12 Required Final Demonstration Statement

> On **Apple M1 (8 GiB RAM) / macOS 27.0.1 (26A434)**, Studio build **`782a2d96ed02e9c223785f0ac9ea18715135f83d`** (sealed `Studio.app/Contents/MacOS/antropic-desktop` SHA-256 `d85a5124a26a5c5d0bafa30e9921db96635e372bc6257588d8d67785aea51e96`) generated **candidate v1 (`21d8236f4e282ab1cfd77fbd3696cf902c1d8965b8f39eef079ebce986eeb646`)** with **controlled OpenAI HTTP double (`gpt-4o-mini-mock`)**, installed **`7433c630-bd80-4acd-8f0e-5a54e089461f`** and opened **verified offline sealed `Studio.app` guest via 0-arg `antropic-launcher` (`codesign_verify_ok=true`, `0` egress, `7` rows / `5600` USD cents / `Parts=1619` cents)**. The update (`85b1fa60b916c2efdb74dd06f35a02387ef1e8363b7211b1c5c7ac007c2f0721`) changed **the view to a full-stack `status=hold` equality filter with `filtered` footer scope (`2` Hold rows / `2380` USD cents)** and persisted a random **`R06` note (`SHA-256 b9b9263198c86614e2139b3f84dc2b3e922a970c519aeb19473838c3b2813240`, `revision=2`)** across cold guest restart. After rollback, the active digest was **`21d8236f4e282ab1cfd77fbd3696cf902c1d8965b8f39eef079ebce986eeb646` (v1, v2 `status` filter absent)** and the post-update note survived **`?mode=ro` SQLite/WAL & registry observer readback (`note_hash_before == note_hash_after == b9b92631...`, `revision=2`, `watermark=3->3`, `7` rows / `5600` cents / `2` Holds `2380` cents intact, `0` egress)**. The second Mac (`Q19` L5 / `T4-06`) and live external providers (`Q21` Gemini/OpenAI, `Q22` Ollama) produced **`BLOCKED_ENV`** (while controlled OpenAI/Gemini/Ollama doubles, `Q19` L4 local `.deskpkg` export/reimport with `0` rows & `0` leaks, and `Q25` dual-layer mutation tests all passed). Remaining limitations are **`BLOCKED_ENV` external gates (`Q19` L5 `ANTROPIC_SECOND_MAC_SSH`, `Q21` live cloud API keys, `Q22` local `ollama` binary/weights, `Q24`/`TC09`/notarization `Developer ID Application` + `ANTROPIC_NOTARY_PROFILE` + clean Mac), `loginwindow` screen lock (`session_screen_locked=true`) during `Q09`/L4 window focus checks, and the unrun 10-user external pilot (`G7`)**.

---

## 8. Privacy, Credential & Artifact Budget Verification

- **Hygiene Regex Scan (`0e072ced..HEAD` + `docs/qualification/package_f_qualification_report.md` + `artifacts/runs/pkg-f-final/`):** `0` failures (`0` absolute user-home paths, `0` personal names/emails outside `armando-token/cuculi`, `0` leaked API keys/tokens).
- **Artifact Disk Usage (`du -sh artifacts/`):** `895M` (`687M` `artifacts/e2e` preserving baseline runs `20261128T194830Z_39194`, `20261128T212512Z_80185`, and pruned final `20261129T052713Z_89685`; `206M` `artifacts/runs`; `1.5M` `artifacts/release`) — safely under the **`1.5 GB`** cap.
