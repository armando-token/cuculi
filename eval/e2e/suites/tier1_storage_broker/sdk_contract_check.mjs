#!/usr/bin/env node
/**
 * Opaque-box TypeScript SDK contract checker for tier1_storage_broker.
 * Uses Node 22 --experimental-strip-types to exercise @antropic/sdk directly.
 */
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const mode = process.argv[2];
const sdkDir = process.env.ANTROPIC_SDK_PKG;
const e2eRoot = process.env.E2E_ROOT || path.resolve(import.meta.dirname, '../..');

if (!sdkDir) {
  console.error('ANTROPIC_SDK_PKG must be set');
  process.exit(2);
}

const pkgJson = JSON.parse(fs.readFileSync(path.join(sdkDir, 'package.json'), 'utf8'));
const exportTarget =
  (typeof pkgJson.exports === 'string' ? pkgJson.exports : pkgJson.exports?.['.']) ||
  pkgJson.main ||
  './dist/index.js';
const sdkEntrypoint = path.resolve(sdkDir, exportTarget);
if (!fs.existsSync(sdkEntrypoint)) {
  console.error(`Missing declared @antropic/sdk entrypoint at ${sdkEntrypoint}`);
  process.exit(1);
}

const sdk = await import(sdkEntrypoint);
const vectorsPath = path.join(e2eRoot, 'fixtures/golden_vectors/desktop_host_vectors.json');
const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

if (mode === 'minor-units-parity') {
  // 1. Exact decimal strings beyond JS Number.MAX_SAFE_INTEGER (9007199254740991)
  const bigValues = ['9007199254740993', '9223372036854775807', '-9223372036854775808'];
  for (const v of bigValues) {
    const parsed = sdk.parseMinorUnits(v);
    assert.equal(parsed.toString(), v, `BigInt roundtrip failed for ${v}`);
  }

  // Demonstrate float precision loss would corrupt 9007199254740993 if converted to JS number
  assert.notEqual(String(Number('9007199254740993')), '9007199254740993');

  // Validate Page with > MAX_SAFE_INTEGER decimal strings
  const bigPage = {
    rows: [
      {
        id: 'big-1',
        category: 'Parts',
        amountMinor: '9007199254740993',
        currency: 'USD',
        status: 'new',
        note: 'precision check',
        revision: 0,
      },
    ],
    filteredTotalMinor: '9007199254740993',
    filteredTotalsByCurrency: { USD: '9007199254740993' },
  };
  const validatedPage = sdk.validatePage(bigPage);
  assert.equal(validatedPage.rows[0].amountMinor, '9007199254740993');
  assert.equal(validatedPage.filteredTotalMinor, '9007199254740993');

  // 2. Verify all independent DesktopHostV1 golden vectors
  for (const v of vectors.minorUnits.valid) {
    sdk.parseMinorUnits(v);
  }
  for (const v of vectors.minorUnits.invalid) {
    assert.throws(() => sdk.parseMinorUnits(v), sdk.DesktopHostValidationError);
  }
  for (const req of vectors.validRequests.recordsList) sdk.validateRecordsListRequest(req);
  for (const c of vectors.invalidRequests.recordsList) {
    assert.throws(() => sdk.validateRecordsListRequest(c.payload), sdk.DesktopHostValidationError);
  }
  for (const req of vectors.validRequests.recordsUpdate) sdk.validateRecordsUpdateRequest(req);
  for (const c of vectors.invalidRequests.recordsUpdate) {
    assert.throws(() => sdk.validateRecordsUpdateRequest(c.payload), sdk.DesktopHostValidationError);
  }
  for (const req of vectors.validRequests.versionHandshake) sdk.validateVersionHandshake(req);
  for (const c of vectors.invalidRequests.versionHandshake) {
    assert.throws(() => sdk.validateVersionHandshake(c.payload), sdk.DesktopHostValidationError);
  }
  for (const p of vectors.validResponses.pages) sdk.validatePage(p);
  for (const e of vectors.errors.valid) sdk.validateDesktopHostError(e);
  for (const c of vectors.errors.invalid) {
    assert.throws(() => sdk.validateDesktopHostError(c.payload), sdk.DesktopHostValidationError);
  }

  console.log(JSON.stringify({ ok: true, mode, checkedBigValues: bigValues.length }));
} else if (mode === 'canon-jcs') {
  const inputPath = process.argv[3];
  if (!inputPath) {
    console.error('canon-jcs requires <json_path>');
    process.exit(2);
  }
  const raw = fs.readFileSync(inputPath, 'utf8');
  const canonicalBytes = sdk.parseAndCanonicalizeJcsBytes(raw);
  const releaseDigest = await sdk.sha256Hex(canonicalBytes);
  console.log(JSON.stringify({
    ok: true,
    canonicalJson: new TextDecoder().decode(canonicalBytes),
    releaseDigest,
  }));
} else if (mode === 'no-vault-surface') {
  // T2-F23-04: Confirm DesktopHostV1 surface exposes NO vault/keychain APIs
  const host = sdk.getDesktopHost({
    __ANTROPIC_HOST_HANDSHAKE__: { sdkMajor: 1 },
    desktopHost: {
      records: { list: async () => ({ rows: [], filteredTotalMinor: '0' }), update: async () => ({}) },
      files: { importTable: async () => ({ batchId: '', rows: 0, canceled: true }), exportView: async () => ({ written: 0 }) },
      ai: { suggest: async () => ({ suggestion: 'ok', route: 'local', receiptId: 'r1' }) },
      lifecycle: { ready: async () => {} },
    },
  });
  const keys = Object.keys(host).sort();
  assert.deepEqual(keys, ['ai', 'files', 'lifecycle', 'records']);
  assert.equal('vault' in host, false);
  assert.equal('keychain' in host, false);
  assert.equal('secrets' in host, false);
  console.log(JSON.stringify({ ok: true, mode, hostKeys: keys }));
} else if (mode === 'verify-jcs-sig') {
  const manifestRaw = fs.readFileSync(process.argv[3], 'utf8');
  const pubHex = process.argv[4];
  const sigHex = process.argv[5];
  const res = await sdk.verifyManifestSignature(
    manifestRaw,
    sdk.hexToBytes(pubHex, 32),
    sdk.hexToBytes(sigHex, 64),
  );
  console.log(JSON.stringify({ ok: true, releaseDigest: res.releaseDigest }));
} else {
  console.error(`Unknown mode: ${mode}`);
  process.exit(2);
}
