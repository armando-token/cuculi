import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  ContractValidationError,
  DesktopHostValidationError,
  StrictJsonError,
  canonicalizeJcs,
  canonicalizeJcsBytes,
  getDesktopHost,
  hexToBytes,
  parseMinorUnits,
  parseStrictJson,
  sha256Hex,
  signPackageManifest,
  validateAiSuggestRequest,
  validateAiSuggestResult,
  validateDesktopHostError,
  validateFilesExportViewRequest,
  validateFilesExportViewResult,
  validateFilesImportTableResult,
  validateManifest,
  validatePage,
  validateRecordsListRequest,
  validateRecordsUpdateRequest,
  validateVersionHandshake,
  verifyKeyRotationStatement,
  verifyManifestSignature,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsDir = path.resolve(__dirname, "../../../crates/contract/vectors");

describe("@antropic/sdk RFC 8785 & duplicate-key parity", () => {
  it("matches Rust canonical JCS output byte-for-byte on RFC 8785 vectors", () => {
    const suite = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "rfc8785/valid_vectors.json"), "utf8"),
    ) as { cases: Array<{ name: string; input: string; expectedJcs: string }> };

    for (const c of suite.cases) {
      const parsed = parseStrictJson(c.input);
      expect(canonicalizeJcs(parsed), c.name).toBe(c.expectedJcs);
    }
  });

  it("rejects duplicate JSON keys at every object depth", () => {
    const suite = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "rfc8785/invalid_duplicate_keys.json"), "utf8"),
    ) as { cases: Array<{ name: string; rawJson: string }> };

    for (const c of suite.cases) {
      expect(() => parseStrictJson(c.rawJson), c.name).toThrow(StrictJsonError);
    }
  });

  it("rejects lone surrogates at parse time while accepting valid surrogate pairs", () => {
    for (const bad of [
      '{"x":"\\uD800"}',
      '{"x":"\\uDC00"}',
      '{"x":"\\uD800\\uD800"}',
      '{"\\uD800":1}',
    ]) {
      expect(() => parseStrictJson(bad), bad).toThrow(StrictJsonError);
    }
    expect(parseStrictJson('{"x":"\\uD83D\\uDE00"}')).toEqual({ x: "😀" });
  });
});

describe("@antropic/sdk manifest, Ed25519 & key-rotation parity", () => {
  it("verifies golden manifests, JCS bytes, releaseDigest, and Ed25519 signatures byte-for-byte", async () => {
    for (const name of ["valid_csv_review_v1_0", "valid_csv_review_v1_1"]) {
      const rawJson = fs.readFileSync(path.join(vectorsDir, `manifest/${name}.json`), "utf8");
      const expectedJcs = fs.readFileSync(path.join(vectorsDir, `manifest/${name}.jcs`));
      const meta = JSON.parse(
        fs.readFileSync(path.join(vectorsDir, `manifest/${name}.meta.json`), "utf8"),
      ) as {
        testOnlySeedHex: string;
        publicKeyHex: string;
        publisherKeyId: string;
        releaseDigest: string;
        signatureHex: string;
      };

      const pub = hexToBytes(meta.publicKeyHex, 32);
      const sig = hexToBytes(meta.signatureHex, 64);
      const verified = await verifyManifestSignature(rawJson, pub, sig);
      expect(Buffer.from(verified.canonicalBytes)).toEqual(expectedJcs);
      expect(verified.releaseDigest).toBe(meta.releaseDigest);
      expect(verified.manifest.publisherKeyId).toBe(meta.publisherKeyId);

      // Re-signing with test-only seed produces identical canonical bytes, digest, and signature
      const resigned = await signPackageManifest(rawJson, hexToBytes(meta.testOnlySeedHex, 32));
      expect(Buffer.from(resigned.canonicalBytes)).toEqual(expectedJcs);
      expect(resigned.releaseDigest).toBe(meta.releaseDigest);
      expect(Buffer.from(resigned.signature)).toEqual(Buffer.from(sig));
    }
  });

  it("rejects all shared invalid manifest cases", () => {
    const suite = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "manifest/invalid_manifests.json"), "utf8"),
    ) as { cases: Array<{ name: string; rawJson: string }> };

    for (const c of suite.cases) {
      expect(
        () => validateManifest(parseStrictJson(c.rawJson)),
        `invalid manifest ${c.name}`,
      ).toThrow();
    }
  });

  it("matches Rust hostRange, name Unicode scalar / C1 control, and data u32 bounds", () => {
    const base = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "manifest/valid_csv_review_v1_0.json"), "utf8"),
    ) as Record<string, unknown>;

    for (const hr of [
      "0.1.x",
      "0.1.*",
      "1.x.x",
      ">=0.1.0+build.1",
      "~0.1.x",
      ">=0.1.0-01a",
    ]) {
      expect(() => validateManifest({ ...base, hostRange: hr }), hr).not.toThrow();
    }

    expect(() => validateManifest({ ...base, name: "😀".repeat(128) })).not.toThrow();
    expect(() => validateManifest({ ...base, name: "😀".repeat(129) })).toThrow(
      ContractValidationError,
    );
    expect(() => validateManifest({ ...base, name: "App\u0085Name" })).toThrow(
      ContractValidationError,
    );
    expect(() =>
      validateManifest({
        ...base,
        data: { family: "review", minRead: 4294967296, writeVersion: 4294967296 },
      }),
    ).toThrow(ContractValidationError);
  });

  it("verifies golden key rotation vector and rejects invalid/replayed rotations", async () => {
    const rawJson = fs.readFileSync(
      path.join(vectorsDir, "key-rotation/valid_rotation.json"),
      "utf8",
    );
    const expectedJcs = fs.readFileSync(
      path.join(vectorsDir, "key-rotation/valid_rotation.jcs"),
    );
    const meta = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "key-rotation/valid_rotation.meta.json"), "utf8"),
    ) as {
      appId: string;
      oldPublicKeyHex: string;
      newPublisherKeyId: string;
      signatureHex: string;
      sequence: number;
    };

    const oldPub = hexToBytes(meta.oldPublicKeyHex, 32);
    const sig = hexToBytes(meta.signatureHex, 64);
    const verified = await verifyKeyRotationStatement(rawJson, oldPub, sig, meta.appId, 0);
    expect(Buffer.from(verified.canonicalBytes)).toEqual(expectedJcs);
    expect(verified.newPublisherKeyId).toBe(meta.newPublisherKeyId);

    // Non-monotonic sequence rejected
    await expect(verifyKeyRotationStatement(rawJson, oldPub, sig, meta.appId, 1)).rejects.toThrow(
      ContractValidationError,
    );

    // Invalid rotation fixtures rejected
    const invalidSuite = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "key-rotation/invalid_rotations.json"), "utf8"),
    ) as { cases: Array<{ name: string; rawJson: string }> };
    for (const c of invalidSuite.cases) {
      await expect(verifyKeyRotationStatement(c.rawJson, oldPub, sig), c.name).rejects.toThrow();
    }

    // Sanity check sha256Hex matches canonical bytes
    expect(await sha256Hex(canonicalizeJcsBytes(parseStrictJson(rawJson)))).toBe(
      await sha256Hex(expectedJcs),
    );
  });
});

describe("@antropic/sdk DesktopHostV1 contract & runtime validation", () => {
  it("validates shared DesktopHostV1 vectors and rejects authority spoofing", () => {
    const doc = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "desktop-host/vectors.json"), "utf8"),
    ) as {
      minorUnits: { valid: string[]; invalid: string[] };
      validRequests: {
        recordsList: unknown[];
        recordsUpdate: unknown[];
        filesExportView: unknown[];
        aiSuggest: unknown[];
        handshake: unknown[];
      };
      invalidRequests: {
        recordsList: Array<{ name: string; payload: unknown }>;
        recordsUpdate: Array<{ name: string; payload: unknown }>;
        filesExportView: Array<{ name: string; payload: unknown }>;
        aiSuggest: Array<{ name: string; payload: unknown }>;
        handshake: Array<{ name: string; payload: unknown }>;
      };
      validResponses: {
        pages: unknown[];
        importResults: unknown[];
        exportResults: unknown[];
        aiResults: unknown[];
      };
      invalidResponses: {
        pages: Array<{ name: string; payload: unknown }>;
      };
      errors: {
        valid: unknown[];
        invalid: Array<{ name: string; payload: unknown }>;
      };
    };

    for (const v of doc.minorUnits.valid) {
      expect(() => parseMinorUnits(v), v).not.toThrow();
    }
    for (const v of doc.minorUnits.invalid) {
      expect(() => parseMinorUnits(v), v).toThrow(DesktopHostValidationError);
    }
    expect(() => parseMinorUnits(10.5)).toThrow(DesktopHostValidationError);

    for (const req of doc.validRequests.recordsList) {
      const validated = validateRecordsListRequest(req);
      expect(validated.limit).toBeGreaterThan(0);
    }
    for (const c of doc.invalidRequests.recordsList) {
      expect(() => validateRecordsListRequest(c.payload), c.name).toThrow(
        DesktopHostValidationError,
      );
    }

    for (const req of doc.validRequests.recordsUpdate) validateRecordsUpdateRequest(req);
    for (const c of doc.invalidRequests.recordsUpdate) {
      expect(() => validateRecordsUpdateRequest(c.payload), c.name).toThrow(
        DesktopHostValidationError,
      );
    }

    for (const req of doc.validRequests.filesExportView) validateFilesExportViewRequest(req);
    for (const c of doc.invalidRequests.filesExportView) {
      expect(() => validateFilesExportViewRequest(c.payload), c.name).toThrow(
        DesktopHostValidationError,
      );
    }

    for (const req of doc.validRequests.aiSuggest) validateAiSuggestRequest(req);
    for (const c of doc.invalidRequests.aiSuggest) {
      expect(() => validateAiSuggestRequest(c.payload), c.name).toThrow(DesktopHostValidationError);
    }

    for (const hs of doc.validRequests.handshake) validateVersionHandshake(hs);
    for (const c of doc.invalidRequests.handshake) {
      expect(() => validateVersionHandshake(c.payload), c.name).toThrow(DesktopHostValidationError);
    }

    for (const p of doc.validResponses.pages) validatePage(p);
    for (const c of doc.invalidResponses.pages) {
      expect(() => validatePage(c.payload), c.name).toThrow(DesktopHostValidationError);
    }
    for (const r of doc.validResponses.importResults) validateFilesImportTableResult(r);
    for (const r of doc.validResponses.exportResults) validateFilesExportViewResult(r);
    for (const r of doc.validResponses.aiResults) validateAiSuggestResult(r);

    for (const e of doc.errors.valid) validateDesktopHostError(e);
    for (const c of doc.errors.invalid) {
      expect(() => validateDesktopHostError(c.payload), c.name).toThrow(DesktopHostValidationError);
    }
  });

  it("enforces version handshake and request/response validation via getDesktopHost", async () => {
    expect(() =>
      getDesktopHost({
        __ANTROPIC_HOST_HANDSHAKE__: { sdkMajor: 2 },
        desktopHost: {},
      }),
    ).toThrow(DesktopHostValidationError);

    const host = getDesktopHost({
      __ANTROPIC_HOST_HANDSHAKE__: { sdkMajor: 1 },
      desktopHost: {
        records: {
          list: async () => ({
            rows: [
              {
                id: "r1",
                category: "Travel",
                amountMinor: "3575",
                currency: "USD",
                status: "new",
                note: "",
                revision: 0,
              },
            ],
            filteredTotalMinor: "3575",
          }),
          update: async () => ({
            id: "r1",
            category: "Travel",
            amountMinor: "3575",
            currency: "USD",
            status: "approved",
            note: "ok",
            revision: 1,
          }),
        },
        files: {
          importTable: async () => ({ batchId: "", rows: 0, canceled: true }),
          exportView: async () => ({ written: 1 }),
        },
        ai: {
          suggest: async () => ({
            suggestion: "Check outlier",
            route: "local" as const,
            receiptId: "rcpt-1",
          }),
        },
        lifecycle: {
          ready: async () => {},
        },
      },
    });

    const page = await host.records.list({ limit: 10 });
    expect(page.filteredTotalMinor).toBe("3575");
    await expect(
      host.records.list({ limit: 10, appId: "evil" } as unknown as { limit: number }),
    ).rejects.toThrow(DesktopHostValidationError);
    const imp = await host.files.importTable();
    expect(imp.canceled).toBe(true);
    await host.lifecycle.ready();

    const validMock = {
      records: { list: async () => ({ rows: [], filteredTotalMinor: "0" }), update: async () => ({}) },
      files: { importTable: async () => ({ batchId: "b", rows: 0 }), exportView: async () => ({ written: 0 }) },
      ai: { suggest: async () => ({ suggestion: "ok", route: "local", receiptId: "r" }) },
      lifecycle: { ready: async () => {} },
    };
    try {
      getDesktopHost({ desktopHost: validMock });
      expect.unreachable("missing handshake must throw");
    } catch (err) {
      expect(err).toBeInstanceOf(DesktopHostValidationError);
      expect((err as DesktopHostValidationError).reason).toBe("UNSUPPORTED_VERSION");
    }
    expect(() => getDesktopHost({ desktopHost: validMock }, { allowMissingHandshake: true })).not.toThrow();
    expect(() =>
      getDesktopHost(
        { __ANTROPIC_HOST_HANDSHAKE__: { sdkMajor: 2 }, desktopHost: validMock },
        { allowMissingHandshake: true },
      ),
    ).toThrow(DesktopHostValidationError);
  });
});
