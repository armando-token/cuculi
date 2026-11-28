# Antropic_Apps Standalone Developer Source Export

This exported project builds, typechecks, tests, and runs 100% offline with **zero external npm or Cargo dependencies** (Node >= 22 + Rust stdlib).

## Included Files
- `src/` — Editable application source (`main.ts`, `app.mjs`, `app.d.ts`, `index.html`, `styles.css`, `lib.rs`, `main.rs`)
- `sdk/` — `DesktopHostV1` and `AppSpecV1` contracts and validators
- `app/spec.json` — Declarative `AppSpec` v1 specification
- `schema/records.json` — Declarative SQL-free data schema
- `lockfiles/export-lock.json` — Offline SHA-256 integrity pins
- `Cargo.toml` / `Cargo.lock` — Offline stdlib-only Rust verifier (`cargo check --locked --offline`, `cargo test --locked --offline`)
- `package.json` / `pnpm-lock.yaml` — Zero-dependency Node >= 22 build/typecheck/test scripts
- `notices/THIRD_PARTY.txt` & `sbom.cdx.json` — Software notices and CycloneDX 1.5 SBOM

## Offline Commands (No Network Required)
```bash
# 1. Verify Rust crate offline
cargo check --locked --offline
cargo test --locked --offline

# 2. Typecheck & build static guest bundle into dist/
node scripts/typecheck.mjs
node scripts/build.mjs

# 3. Run offline unit & host-shim round-trip tests
node --test tests/*.test.mjs

# 4. Run local DesktopHostV1 shim (synthetic data, zero network egress)
node scripts/host-shim.mjs

# 5. Preview in @antropic/desktop or repackage as signed .deskpkg
antropic-desktop --mode preview --candidate ./dist
antropic-pkg pack --manifest ./dist/manifest.template.json --dir ./dist --key <signing-key> --out ./app.deskpkg
```
