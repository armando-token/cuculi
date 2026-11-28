# Post-Alpha Expansion Entry Gates & Alpha Non-Goals (`Section 14`)

**Source of Truth**: `Antropic_Apps_Engineering_Megaplan.md` Sections 1, 5, 11, 14.

---

## Explicit Alpha Non-Goals (Strictly Excluded in v0.1)
The following capabilities and dependencies MUST NOT appear in v0.1 workspace manifests (`Cargo.toml`, `Cargo.lock`, `package.json`, `pnpm-lock.yaml`), package capabilities, or `AppSpec` actions:
- **No WASI background workers** (`wasmtime`, `wasmer`, `wasi.worker`)
- **No DuckDB analytics engine** (`duckdb`, `duckdb.query`)
- **No TUF automated public registry** (`rust-tuf`, `tuf-client`, `tuf.auto_trust`)
- **No arbitrary shell execution or native dylib loading** (`shell.exec`, `native.dylib`)
- **No external read-write connectors / sync daemons** (`connector.*`, `sync.*`)
- **No Mac App Store / TestFlight distribution** for direct Developer ID alpha

Forward-compatibility hooks included in v0.1 (`format: 1`, `sdkMajor: 1`, `data.family`, `data.minRead`, `data.writeVersion`, `source_fields_json`) MUST remain validated cleanly while rejecting unsupported major versions (`format: 2`, `sdkMajor: 2`, `specVersion: 2`) and incompatible `minRead` / `hostRange`.

---

## Post-Alpha Expansion Entry Gates (Sec 14)

| Expansion Track | Required Entry Gate Evidence Before Starting / Shipping |
|---|---|
| **W10: Local Inventory & Quote Tracker** | `>= 85%` complete rollback in alpha AND (`>= 50%` organic requests need linked entities OR explicit product reprioritization). Must preserve quote integrity across catalog edits and survive update/rollback without breaking `review` family apps. |
| **Broader Code-Generated Apps** | Versioned component registry additions, restricted source transforms, and one desktop capability at a time (e.g., notifications/menu/hotkeys) with scoped consent, native UX, sharing, and executable oracle. |
| **Full Standalone Native Export** | Triggered only if `> 25%` report shared-identity friction or native spike proves shared identity blocks adoption; independently qualify signing, updates, and migration for exported binaries. |
| **Local Model Onboarding / Managed Credits** | Guided local runtime setup when `>= 40%` try local AI without a server; managed billing when `> 30%` fail BYOK and confirm willingness to pay; keep BYOK and local paths usable. |
| **Windows** | `>= 40%` week-3 macOS retention AND `>= 25%` shares targeting Windows. Qualify clean Windows 11 x64/arm64, WebView2, DPAPI vault, file-lock-aware updates, crash recovery, and offline first use. |
| **Linux** | Prioritized by target cohort. Qualify Fedora & Ubuntu separately (Wayland/X11, WebKitGTK, XDG, portal file access, Secret Service, package upgrades, offline use). |
| **Read-Only Connectors & MCP Apps** | Base G1–G8 green; prove revocation, taint isolation (connector output cannot authorize tool calls/edits/egress), and separate qualification for embedded MCP UI. |
| **DuckDB & Background WASI Workers** | DuckDB only if `>= 20%` of apps scan `> 250k` rows AND SQLite p95 `> 250 ms`. WASI only when a validated job must outlive its window under strict time/CPU/RAM ceilings. |
| **Managed Multi-Publisher Updates (TUF)** | Threat review + threshold signing/delegation/revocation/anti-rollback recovery drills before operating any public registry; preserve explicit local offline import. |
