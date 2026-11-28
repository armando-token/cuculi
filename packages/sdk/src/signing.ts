import * as ed25519 from "@noble/ed25519";

import { canonicalizeJcsBytes, hexToBytes, parseStrictJson, sha256Hex } from "./jcs.js";

export const PACKAGE_SIGNING_DOMAIN = new TextEncoder().encode("AntropicApps.Package.v1\0");
export const KEY_ROTATION_SIGNING_DOMAIN = new TextEncoder().encode("AntropicApps.KeyRotation.v1\0");

export const ALPHA_CAPABILITIES = [
  "records.read",
  "records.write",
  "file.import",
  "file.export",
  "ai.suggest",
] as const;

export type Capability = (typeof ALPHA_CAPABILITIES)[number];

export type DataCompatibility = {
  family: string;
  minRead: number;
  writeVersion: number;
};

export type ManifestFileEntry = {
  path: string;
  bytes: number;
  sha256: string;
};

export type PackageManifest = {
  format: 1;
  appId: string;
  name: string;
  version: string;
  hostRange: string;
  sdkMajor: 1;
  entry: string;
  publisherKeyId: string;
  data: DataCompatibility;
  capabilities: Capability[];
  files: ManifestFileEntry[];
};

export type KeyRotationStatement = {
  format: 1;
  appId: string;
  newKey: string;
  sequence: number;
  effectiveRelease: string;
};

export class ContractValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContractValidationError";
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
const FAMILY_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const HOST_COMP_RE = /^(?:>=|<=|>|<|=|\^|~)?(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?)?(?:-[0-9a-zA-Z.-]+)?$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], ctx: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new ContractValidationError(`${ctx}: unknown field '${key}'`);
    }
  }
}

export function validateHostRange(range: string): void {
  const trimmed = range.trim();
  if (trimmed.length === 0 || trimmed.includes("||")) {
    throw new ContractValidationError("Invalid hostRange");
  }
  const rawTokens = trimmed
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (rawTokens.length === 0) {
    throw new ContractValidationError("hostRange must contain at least one comparator");
  }
  for (let i = 0; i < rawTokens.length; i++) {
    const tok = rawTokens[i]!;
    let comp = tok;
    if (/^(>=|<=|>|<|=|\^|~)$/.test(tok)) {
      const next = rawTokens[i + 1];
      if (!next) {
        throw new ContractValidationError(`Dangling operator '${tok}' in hostRange`);
      }
      comp = tok + next;
      i += 1;
    }
    if (!HOST_COMP_RE.test(comp)) {
      throw new ContractValidationError(`Invalid hostRange comparator '${comp}'`);
    }
  }
}

function validateAllowedPayloadPath(path: string): void {
  if (path.length === 0 || !/^[\x20-\x7e]+$/.test(path)) {
    throw new ContractValidationError(`Invalid non-ASCII or empty path '${path}'`);
  }
  if (path.includes("\\") || path.startsWith("/") || path.endsWith("/") || path.includes(":")) {
    throw new ContractValidationError(`Invalid path syntax '${path}'`);
  }
  for (const seg of path.split("/")) {
    if (seg === "" || seg === "." || seg === ".." || seg.startsWith(".")) {
      throw new ContractValidationError(`Forbidden path segment in '${path}'`);
    }
    const lowerSeg = seg.toLowerCase();
    if (lowerSeg === "__macosx" || lowerSeg === "thumbs.db" || lowerSeg === "desktop.ini") {
      throw new ContractValidationError(`Forbidden OS metadata path '${path}'`);
    }
  }
  if (
    path === "manifest.json" ||
    path === "META-INF/publisher.pub" ||
    path === "META-INF/signature.ed25519" ||
    path.startsWith("META-INF/")
  ) {
    throw new ContractValidationError(`Envelope path '${path}' must not appear in manifest.files`);
  }
}

export function validateManifest(input: unknown): PackageManifest {
  if (!isPlainObject(input)) {
    throw new ContractValidationError("Manifest must be an object");
  }
  assertAllowedKeys(
    input,
    [
      "format",
      "appId",
      "name",
      "version",
      "hostRange",
      "sdkMajor",
      "entry",
      "publisherKeyId",
      "data",
      "capabilities",
      "files",
    ],
    "manifest",
  );

  if (input.format !== 1) {
    throw new ContractValidationError(`Unsupported package format: expected 1, got ${String(input.format)}`);
  }
  if (input.sdkMajor !== 1) {
    throw new ContractValidationError(`Unsupported sdkMajor: expected 1, got ${String(input.sdkMajor)}`);
  }
  if (typeof input.appId !== "string" || !UUID_RE.test(input.appId)) {
    throw new ContractValidationError("Invalid appId UUID");
  }
  if (
    typeof input.name !== "string" ||
    input.name.length === 0 ||
    input.name.trim() !== input.name ||
    input.name.length > 128 ||
    /[\x00-\x1f\x7f]/.test(input.name)
  ) {
    throw new ContractValidationError("Invalid manifest name");
  }
  if (typeof input.version !== "string" || !SEMVER_RE.test(input.version)) {
    throw new ContractValidationError("Invalid SemVer version");
  }
  if (typeof input.hostRange !== "string") {
    throw new ContractValidationError("hostRange must be string");
  }
  validateHostRange(input.hostRange);

  if (typeof input.entry !== "string" || !input.entry.startsWith("app/") || !input.entry.endsWith(".html")) {
    throw new ContractValidationError("entry must be an .html path under app/");
  }
  validateAllowedPayloadPath(input.entry);

  if (typeof input.publisherKeyId !== "string" || !HEX64_RE.test(input.publisherKeyId)) {
    throw new ContractValidationError("publisherKeyId must be 64 lowercase hex chars");
  }

  if (!isPlainObject(input.data)) {
    throw new ContractValidationError("manifest.data must be an object");
  }
  assertAllowedKeys(input.data, ["family", "minRead", "writeVersion"], "manifest.data");
  if (typeof input.data.family !== "string" || !FAMILY_RE.test(input.data.family)) {
    throw new ContractValidationError("manifest.data.family is invalid");
  }
  if (
    typeof input.data.minRead !== "number" ||
    !Number.isInteger(input.data.minRead) ||
    input.data.minRead < 1
  ) {
    throw new ContractValidationError("manifest.data.minRead must be integer >= 1");
  }
  if (
    typeof input.data.writeVersion !== "number" ||
    !Number.isInteger(input.data.writeVersion) ||
    input.data.writeVersion < input.data.minRead
  ) {
    throw new ContractValidationError("manifest.data.writeVersion must be >= minRead");
  }

  if (!Array.isArray(input.capabilities)) {
    throw new ContractValidationError("manifest.capabilities must be an array");
  }
  const seenCaps = new Set<string>();
  const capabilities: Capability[] = [];
  for (const cap of input.capabilities) {
    if (typeof cap !== "string" || !(ALPHA_CAPABILITIES as readonly string[]).includes(cap)) {
      throw new ContractValidationError(`Unknown capability '${String(cap)}'`);
    }
    if (seenCaps.has(cap)) {
      throw new ContractValidationError(`Duplicate capability '${cap}'`);
    }
    seenCaps.add(cap);
    capabilities.push(cap as Capability);
  }

  if (!Array.isArray(input.files) || input.files.length === 0) {
    throw new ContractValidationError("manifest.files must be a non-empty array");
  }
  const files: ManifestFileEntry[] = [];
  let prevPath: string | null = null;
  const lowerSeen = new Set<string>();
  let totalBytes = 0;
  let entryFound = false;

  for (let i = 0; i < input.files.length; i++) {
    const f = input.files[i];
    if (!isPlainObject(f)) {
      throw new ContractValidationError(`manifest.files[${i}] must be an object`);
    }
    assertAllowedKeys(f, ["path", "bytes", "sha256"], `manifest.files[${i}]`);
    if (typeof f.path !== "string") {
      throw new ContractValidationError(`manifest.files[${i}].path must be string`);
    }
    validateAllowedPayloadPath(f.path);
    if (prevPath !== null && prevPath >= f.path) {
      throw new ContractValidationError("manifest.files paths must be strictly sorted and unique");
    }
    prevPath = f.path;
    const lower = f.path.toLowerCase();
    if (lowerSeen.has(lower)) {
      throw new ContractValidationError(`Case-insensitive path collision '${f.path}'`);
    }
    lowerSeen.add(lower);

    if (
      typeof f.bytes !== "number" ||
      !Number.isInteger(f.bytes) ||
      f.bytes < 0 ||
      f.bytes > 8 * 1024 * 1024
    ) {
      throw new ContractValidationError(`manifest.files[${i}].bytes out of bounds`);
    }
    totalBytes += f.bytes;
    if (totalBytes > 64 * 1024 * 1024) {
      throw new ContractValidationError("manifest.files total bytes exceeds 64 MiB");
    }
    if (typeof f.sha256 !== "string" || !HEX64_RE.test(f.sha256)) {
      throw new ContractValidationError(`manifest.files[${i}].sha256 must be 64 lowercase hex`);
    }
    if (f.path === input.entry) {
      entryFound = true;
    }
    files.push({ path: f.path, bytes: f.bytes, sha256: f.sha256 });
  }

  if (!entryFound) {
    throw new ContractValidationError(`manifest.entry '${input.entry}' not found in manifest.files`);
  }

  return {
    format: 1,
    appId: input.appId,
    name: input.name,
    version: input.version,
    hostRange: input.hostRange,
    sdkMajor: 1,
    entry: input.entry,
    publisherKeyId: input.publisherKeyId,
    data: {
      family: input.data.family,
      minRead: input.data.minRead,
      writeVersion: input.data.writeVersion,
    },
    capabilities,
    files,
  };
}

function concatBytes(prefix: Uint8Array, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return out;
}

export async function signPackageManifest(
  rawJson: string,
  secretKey32: Uint8Array,
): Promise<{ canonicalBytes: Uint8Array; releaseDigest: string; signature: Uint8Array }> {
  const parsed = parseStrictJson(rawJson);
  validateManifest(parsed);
  const canonicalBytes = canonicalizeJcsBytes(parsed);
  const releaseDigest = await sha256Hex(canonicalBytes);
  const msg = concatBytes(PACKAGE_SIGNING_DOMAIN, canonicalBytes);
  const signature = await ed25519.signAsync(msg, secretKey32);
  return { canonicalBytes, releaseDigest, signature };
}

export async function verifyManifestSignature(
  rawJson: string,
  pubkey32: Uint8Array,
  signature64: Uint8Array,
): Promise<{ manifest: PackageManifest; canonicalBytes: Uint8Array; releaseDigest: string }> {
  if (pubkey32.length !== 32 || signature64.length !== 64) {
    throw new ContractValidationError("Ed25519 key must be 32 bytes and signature must be 64 bytes");
  }
  const parsed = parseStrictJson(rawJson);
  const manifest = validateManifest(parsed);
  const derivedKeyId = await sha256Hex(pubkey32);
  if (derivedKeyId !== manifest.publisherKeyId) {
    throw new ContractValidationError(
      `publisherKeyId mismatch: manifest=${manifest.publisherKeyId}, derived=${derivedKeyId}`,
    );
  }
  const canonicalBytes = canonicalizeJcsBytes(parsed);
  const msg = concatBytes(PACKAGE_SIGNING_DOMAIN, canonicalBytes);
  const valid = await ed25519.verifyAsync(signature64, msg, pubkey32, { zip215: false });
  if (!valid) {
    throw new ContractValidationError("Invalid Ed25519 manifest signature");
  }
  const releaseDigest = await sha256Hex(canonicalBytes);
  return { manifest, canonicalBytes, releaseDigest };
}

export function validateKeyRotationStatement(input: unknown): KeyRotationStatement {
  if (!isPlainObject(input)) {
    throw new ContractValidationError("KeyRotationStatement must be an object");
  }
  assertAllowedKeys(
    input,
    ["format", "appId", "newKey", "sequence", "effectiveRelease"],
    "keyRotation",
  );
  if (input.format !== 1) {
    throw new ContractValidationError(`Unsupported rotation format: ${String(input.format)}`);
  }
  if (typeof input.appId !== "string" || !UUID_RE.test(input.appId)) {
    throw new ContractValidationError("Invalid rotation appId UUID");
  }
  if (typeof input.newKey !== "string" || !HEX64_RE.test(input.newKey)) {
    throw new ContractValidationError("newKey must be 64 lowercase hex chars");
  }
  if (
    typeof input.sequence !== "number" ||
    !Number.isSafeInteger(input.sequence) ||
    input.sequence < 1
  ) {
    throw new ContractValidationError("sequence must be a positive safe integer >= 1");
  }
  if (typeof input.effectiveRelease !== "string" || !SEMVER_RE.test(input.effectiveRelease)) {
    throw new ContractValidationError("effectiveRelease must be valid SemVer");
  }
  return {
    format: 1,
    appId: input.appId,
    newKey: input.newKey,
    sequence: input.sequence,
    effectiveRelease: input.effectiveRelease,
  };
}

export async function verifyKeyRotationStatement(
  rawJson: string,
  oldPubkey32: Uint8Array,
  signature64: Uint8Array,
  expectedAppId?: string,
  lastSequence?: number,
): Promise<{
  statement: KeyRotationStatement;
  canonicalBytes: Uint8Array;
  newPublisherKeyId: string;
}> {
  if (oldPubkey32.length !== 32 || signature64.length !== 64) {
    throw new ContractValidationError("Invalid key or signature byte length");
  }
  const parsed = parseStrictJson(rawJson);
  const statement = validateKeyRotationStatement(parsed);
  const canonicalBytes = canonicalizeJcsBytes(parsed);
  const msg = concatBytes(KEY_ROTATION_SIGNING_DOMAIN, canonicalBytes);
  const valid = await ed25519.verifyAsync(signature64, msg, oldPubkey32, { zip215: false });
  if (!valid) {
    throw new ContractValidationError("Invalid old-key Ed25519 signature on rotation statement");
  }
  if (expectedAppId !== undefined && statement.appId !== expectedAppId) {
    throw new ContractValidationError("Key rotation appId mismatch");
  }
  if (lastSequence !== undefined && statement.sequence <= lastSequence) {
    throw new ContractValidationError("Non-monotonic key rotation sequence");
  }
  const newPublisherKeyId = await sha256Hex(hexToBytes(statement.newKey, 32));
  return { statement, canonicalBytes, newPublisherKeyId };
}
