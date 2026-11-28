import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAndValidateAppSpec } from "@antropic/app-spec";
import {
  bytesToHex,
  parseStrictJson,
  sha256Hex,
  validateManifest,
  verifyManifestSignature,
} from "@antropic/sdk";
import { buildTemplatePackages } from "../scripts/build-packages.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const TEMPLATE_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(TEMPLATE_DIR, "../..");

function readZipMember(pkgPath: string, member: string): Buffer {
  return execFileSync("unzip", ["-p", pkgPath, member], { maxBuffer: 16 * 1024 * 1024 });
}

function listZipMembers(pkgPath: string): string[] {
  const out = execFileSync("unzip", ["-Z1", pkgPath], { encoding: "utf8" });
  return out
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function runAntropicPkg(args: string[]): string {
  const debugBin = path.join(REPO_ROOT, "target", "debug", "antropic-pkg");
  const env = {
    ...process.env,
    PATH: `${process.env.HOME ?? ""}/.cargo/bin:${process.env.HOME ?? ""}/.local/bin:${process.env.PATH ?? ""}`,
  };
  if (fs.existsSync(debugBin)) {
    return execFileSync(debugBin, args, { cwd: REPO_ROOT, env, encoding: "utf8" });
  }
  return execFileSync(
    "cargo",
    ["run", "-p", "antropic-contract", "--bin", "antropic-pkg", "--", ...args],
    { cwd: REPO_ROOT, env, encoding: "utf8" },
  );
}

describe("@antropic/template-csv-review golden packages", () => {
  it("validates v1.0.0 and v1.1.0 AppSpecs and declarative SQL-free schemas", () => {
    const spec10Raw = fs.readFileSync(path.join(TEMPLATE_DIR, "v1.0.0", "app", "spec.json"), "utf8");
    const spec11Raw = fs.readFileSync(path.join(TEMPLATE_DIR, "v1.1.0", "app", "spec.json"), "utf8");

    const spec10 = parseAndValidateAppSpec(spec10Raw);
    const spec11 = parseAndValidateAppSpec(spec11Raw);

    expect(spec10.views[0]?.filter).toBeUndefined();
    expect(spec10.views[0]?.footer?.scope).toBe("all");
    expect(spec10.actions.some((a) => a.kind === "ai.suggest")).toBe(false);

    expect(spec11.views[0]?.filter).toEqual({
      field: "category",
      operator: "equals",
      optional: true,
    });
    expect(spec11.views[0]?.footer?.scope).toBe("filtered");
    expect(spec11.actions.some((a) => a.kind === "ai.suggest")).toBe(true);

    for (const ver of ["v1.0.0", "v1.1.0"]) {
      const schemaRaw = fs.readFileSync(path.join(TEMPLATE_DIR, ver, "schema", "records.json"), "utf8");
      const parsed = parseStrictJson(schemaRaw) as { entity?: string; fields?: unknown[] };
      expect(parsed.entity).toBe("records");
      expect(Array.isArray(parsed.fields)).toBe(true);
      expect(schemaRaw).not.toMatch(/CREATE\s+TABLE|SELECT\s+/i);
    }
  });

  it("builds byte-identical .deskpkg archives verified by both antropic-pkg and @antropic/sdk", async () => {
    buildTemplatePackages();
    const pkg10 = path.join(TEMPLATE_DIR, "dist", "csv-review-1.0.0.deskpkg");
    const pkg11 = path.join(TEMPLATE_DIR, "dist", "csv-review-1.1.0.deskpkg");

    const sha10First = await sha256Hex(fs.readFileSync(pkg10));
    const sha11First = await sha256Hex(fs.readFileSync(pkg11));

    // Re-build and confirm byte-identical determinism
    buildTemplatePackages();
    const sha10Second = await sha256Hex(fs.readFileSync(pkg10));
    const sha11Second = await sha256Hex(fs.readFileSync(pkg11));

    expect(sha10First).toBe(sha10Second);
    expect(sha11First).toBe(sha11Second);

    // Verify both packages via antropic-pkg & @antropic/sdk
    for (const [pkgPath, expectedVersion] of [
      [pkg10, "1.0.0"],
      [pkg11, "1.1.0"],
    ] as const) {
      const rustVerify = JSON.parse(runAntropicPkg(["verify", pkgPath]));
      expect(rustVerify.ok).toBe(true);

      const members = listZipMembers(pkgPath);
      expect(members).toEqual([...members].sort());
      expect(members).toContain("app/index.html");
      expect(members).toContain("app/spec.json");
      expect(members).toContain("assets/icon.png");
      expect(members).toContain("schema/records.json");
      expect(members).toContain("sbom.cdx.json");
      expect(members).toContain("notices/THIRD_PARTY.txt");
      expect(members).not.toContain("manifest.template.json");

      const manifestRaw = readZipMember(pkgPath, "manifest.json").toString("utf8");
      const pubBytes = new Uint8Array(readZipMember(pkgPath, "META-INF/publisher.pub"));
      const sigBytes = new Uint8Array(readZipMember(pkgPath, "META-INF/signature.ed25519"));

      const manifest = validateManifest(parseStrictJson(manifestRaw));
      expect(manifest.appId).toBe("4a8410cc-4132-47c7-8bbb-91a96b62863c");
      expect(manifest.name).toBe("CSV Review");
      expect(manifest.version).toBe(expectedVersion);
      expect(manifest.data).toEqual({ family: "review", minRead: 1, writeVersion: 1 });

      const sdkVerified = await verifyManifestSignature(manifestRaw, pubBytes, sigBytes);
      expect(sdkVerified.manifest.publisherKeyId).toBe(await sha256Hex(pubBytes));
      expect(sdkVerified.releaseDigest).toBe(rustVerify.releaseDigest);

      for (const fileEntry of manifest.files) {
        const fileBytes = new Uint8Array(readZipMember(pkgPath, fileEntry.path));
        expect(fileBytes.length).toBe(fileEntry.bytes);
        expect(await sha256Hex(fileBytes)).toBe(fileEntry.sha256);
      }
      expect(bytesToHex(pubBytes).length).toBe(64);
    }
  });
});
