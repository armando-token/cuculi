import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateAppSpec } from "../sdk/app-spec.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function checkJson(relPath) {
  const full = path.join(ROOT, relPath);
  const raw = fs.readFileSync(full, "utf8");
  return JSON.parse(raw);
}

const spec = checkJson("app/spec.json");
validateAppSpec(spec);

const schema = checkJson("schema/records.json");
if (schema.entity !== "records" || !Array.isArray(schema.fields) || schema.fields.length === 0) {
  throw new Error("schema/records.json is invalid");
}

const compat = checkJson("host-compat.json");
if (compat.format !== 1 || compat.sdkMajor !== 1) {
  throw new Error("host-compat.json format/sdkMajor mismatch");
}

const manifest = checkJson("manifest.template.json");
if (manifest.format !== 1 || manifest.sdkMajor !== 1) {
  throw new Error("manifest.template.json format/sdkMajor mismatch");
}

checkJson("sbom.cdx.json");
checkJson("lockfiles/export-lock.json");

for (const mjsRel of [
  "sdk/desktop-host.mjs",
  "sdk/app-spec.mjs",
  "src/app.mjs",
  "scripts/build.mjs",
  "scripts/typecheck.mjs",
  "scripts/host-shim.mjs",
  "tests/source-export.test.mjs",
]) {
  execFileSync(process.execPath, ["--check", path.join(ROOT, mjsRel)], { stdio: "pipe" });
}

for (const dtsRel of ["sdk/desktop-host.d.ts", "sdk/app-spec.d.ts", "src/app.d.ts", "src/main.ts"]) {
  const full = path.join(ROOT, dtsRel);
  const content = fs.readFileSync(full, "utf8");
  if (!content.trim()) {
    throw new Error(`Empty TypeScript file: ${dtsRel}`);
  }
}

console.log(JSON.stringify({ ok: true, checked: "schema+esm+types" }));
