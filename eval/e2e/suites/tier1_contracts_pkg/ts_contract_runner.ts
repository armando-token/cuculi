import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const cuculiRoot = process.env.CUCULI_ROOT || path.resolve(import.meta.dirname, "../../../..");
const appSpecPkgDir = process.env.ANTROPIC_APPSPEC_PKG || path.join(cuculiRoot, "packages/app-spec");
const sdkPkgDir = process.env.ANTROPIC_SDK_PKG || path.join(cuculiRoot, "packages/sdk");

const appSpecMod = await import(path.join(appSpecPkgDir, "src/index.ts"));
const sdkMod = await import(path.join(sdkPkgDir, "src/index.ts"));

const appSpecRequire = createRequire(path.join(appSpecPkgDir, "package.json"));
const AjvCtor = appSpecRequire("ajv");
const addFormats = appSpecRequire("ajv-formats");

function readInput(fileOrDash: string): string {
  if (fileOrDash === "-") {
    return fs.readFileSync(0, "utf8");
  }
  return fs.readFileSync(fileOrDash, "utf8");
}

function validateJsonSchema(parsed: unknown): { schemaValid: boolean; schemaErrors: string[] } {
  const schemaPath = path.join(appSpecPkgDir, "schemas/app-spec.v1.schema.json");
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  const ajv = new AjvCtor({ allErrors: true, strict: false });
  addFormats(ajv);
  const validate = ajv.compile(schema);
  const ok = Boolean(validate(parsed));
  const errs = ok
    ? []
    : (validate.errors || []).map(
        (e: { instancePath?: string; message?: string }) =>
          `${e.instancePath || "/"}: ${e.message || "invalid"}`,
      );
  return { schemaValid: ok, schemaErrors: errs };
}

function fail(error: unknown, extra: Record<string, unknown> = {}): never {
  const message = error instanceof Error ? error.message : String(error);
  const name = error instanceof Error ? error.name : "Error";
  console.log(JSON.stringify({ ok: false, valid: false, errorName: name, error: message, ...extra }));
  process.exit(1);
}

const [, , cmd, ...args] = process.argv;

try {
  switch (cmd) {
    case "validate-appspec": {
      const target = args[0];
      if (!target) fail("validate-appspec requires <file|->");
      const raw = readInput(target);
      const parsed = appSpecMod.parseStrictJsonForAppSpec(raw);
      const schemaRes = validateJsonSchema(parsed);
      const spec = appSpecMod.parseAndValidateAppSpec(raw);
      if (!schemaRes.schemaValid) {
        fail(`JSON Schema validation failed: ${schemaRes.schemaErrors.join("; ")}`, schemaRes);
      }
      console.log(
        JSON.stringify({
          ok: true,
          valid: true,
          schemaValid: true,
          specVersion: spec.specVersion,
          archetype: spec.archetype,
          entity: spec.entity,
          fieldCount: spec.fields.length,
          viewCount: spec.views.length,
          actionCount: spec.actions.length,
          spec,
        }),
      );
      break;
    }

    case "canon-jcs": {
      const target = args[0];
      if (!target) fail("canon-jcs requires <file|->");
      const raw = readInput(target);
      const canonicalBytes: Uint8Array = sdkMod.parseAndCanonicalizeJcsBytes(raw);
      const digest: string = await sdkMod.sha256Hex(canonicalBytes);
      console.log(
        JSON.stringify({
          ok: true,
          canonicalJson: new TextDecoder().decode(canonicalBytes),
          canonicalHex: sdkMod.bytesToHex(canonicalBytes),
          canonicalBytes: canonicalBytes.length,
          releaseDigest: digest,
        }),
      );
      break;
    }

    case "sign-manifest": {
      const [manifestPath, secretHex] = args;
      if (!manifestPath || !secretHex) fail("sign-manifest requires <manifest.json> <secret_hex>");
      const raw = readInput(manifestPath);
      const secret = sdkMod.hexToBytes(secretHex.trim(), 32);
      const signed = await sdkMod.signPackageManifest(raw, secret);
      console.log(
        JSON.stringify({
          ok: true,
          canonicalHex: sdkMod.bytesToHex(signed.canonicalBytes),
          releaseDigest: signed.releaseDigest,
          signatureHex: sdkMod.bytesToHex(signed.signature),
        }),
      );
      break;
    }

    case "verify-manifest": {
      const [manifestPath, pubHex, sigHex] = args;
      if (!manifestPath || !pubHex || !sigHex) {
        fail("verify-manifest requires <manifest.json> <pub_hex> <sig_hex>");
      }
      const raw = readInput(manifestPath);
      const pub = sdkMod.hexToBytes(pubHex.trim(), 32);
      const sig = sdkMod.hexToBytes(sigHex.trim(), 64);
      const verified = await sdkMod.verifyManifestSignature(raw, pub, sig);
      console.log(
        JSON.stringify({
          ok: true,
          valid: true,
          releaseDigest: verified.releaseDigest,
          canonicalHex: sdkMod.bytesToHex(verified.canonicalBytes),
          manifest: verified.manifest,
        }),
      );
      break;
    }

    case "validate-manifest": {
      const target = args[0];
      if (!target) fail("validate-manifest requires <manifest.json|->");
      const raw = readInput(target);
      const parsed = sdkMod.parseStrictJson(raw);
      const manifest = sdkMod.validateManifest(parsed);
      console.log(JSON.stringify({ ok: true, valid: true, manifest }));
      break;
    }

    case "verify-rotation": {
      const [stmtPath, oldPubHex, sigHex, expectedAppId, lastSeqRaw] = args;
      if (!stmtPath || !oldPubHex || !sigHex) {
        fail("verify-rotation requires <stmt.json> <old_pub_hex> <sig_hex>");
      }
      const raw = readInput(stmtPath);
      const oldPub = sdkMod.hexToBytes(oldPubHex.trim(), 32);
      const sig = sdkMod.hexToBytes(sigHex.trim(), 64);
      const lastSeq = lastSeqRaw ? Number(lastSeqRaw) : undefined;
      const res = await sdkMod.verifyKeyRotationStatement(
        raw,
        oldPub,
        sig,
        expectedAppId || undefined,
        lastSeq,
      );
      console.log(
        JSON.stringify({
          ok: true,
          valid: true,
          newPublisherKeyId: res.newPublisherKeyId,
          statement: res.statement,
        }),
      );
      break;
    }

    case "validate-sdk-contract": {
      // Exercises DesktopHostV1 validators from @antropic/sdk against positive & negative contracts
      const bigMinor = "9007199254740993";
      const parsedBig = sdkMod.parseMinorUnits(bigMinor);
      if (parsedBig !== 9007199254740993n) {
        throw new Error(`Expected BigInt 9007199254740993n, got ${String(parsedBig)}`);
      }
      const cur = sdkMod.validateIso4217Currency("USD");
      if (cur !== "USD") throw new Error("Currency mismatch");

      const row = sdkMod.validateRow({
        id: "A1",
        category: "Parts",
        amountMinor: bigMinor,
        currency: "USD",
        status: "approved",
        note: "beyond MAX_SAFE_INTEGER",
        revision: 1,
      });

      const page = sdkMod.validatePage({
        rows: [row],
        filteredTotalMinor: bigMinor,
      });

      const updateReq = sdkMod.validateRecordsUpdateRequest({
        id: "A1",
        expectedRevision: 0,
        patch: { status: "hold", note: "checked" },
        operationId: "op-sdk-1",
      });

      const hs1 = sdkMod.validateVersionHandshake({ sdkMajor: 1 });
      if (hs1.sdkMajor !== 1) throw new Error("Handshake failed");

      // Verify sdkMajor: 2 is rejected
      let rejectedSdk2 = false;
      try {
        sdkMod.validateVersionHandshake({ sdkMajor: 2 });
      } catch {
        rejectedSdk2 = true;
      }
      if (!rejectedSdk2) throw new Error("Expected sdkMajor: 2 to be rejected");

      // Verify invalid status is rejected
      let rejectedBadStatus = false;
      try {
        sdkMod.validateRecordsUpdateRequest({
          id: "A1",
          expectedRevision: 0,
          patch: { status: "deleted" },
          operationId: "op-bad",
        });
      } catch {
        rejectedBadStatus = true;
      }
      if (!rejectedBadStatus) throw new Error("Expected invalid status 'deleted' to be rejected");

      console.log(
        JSON.stringify({
          ok: true,
          valid: true,
          bigMinor: page.filteredTotalMinor,
          updateStatus: updateReq.patch.status,
          rejectedSdk2,
          rejectedBadStatus,
        }),
      );
      break;
    }

    case "validate-handshake": {
      const target = args[0];
      if (!target) fail("validate-handshake requires <json_file>");
      const parsed = JSON.parse(readInput(target));
      const res = sdkMod.validateVersionHandshake(parsed);
      console.log(JSON.stringify({ ok: true, valid: true, handshake: res }));
      break;
    }

    default:
      fail(`Unknown command: ${String(cmd)}`);
  }
} catch (err) {
  fail(err);
}
