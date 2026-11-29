#!/usr/bin/env node
/**
 * Playwright WebKit UI test cases for Antropic_Apps E2E Suite C (tier2_webui_playwright).
 * Covers:
 *   F01: T1-F01-01..05, T2-F01-01..05
 *   F02: T1-F02-01..05, T2-F02-01, T2-F02-05
 *   F04: T1-F04-05
 *   F06: T1-F06-01..05, T2-F06-01, T2-F06-02, T2-F06-04, T2-F06-05
 *   F08: T1-F08-01..03, T1-F08-05, T2-F08-04
 *   T3 : T3-01, T3-02, T3-35
 *
 * All cases require a real built Studio frontend (`ANTROPIC_STUDIO_DIST`).
 * Missing Playwright WebKit exits 42 (INCONCLUSIVE), never silent pass.
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

async function runCliAsync(bin, args, opts = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, {
      encoding: 'utf8',
      env: { ...process.env, ...(opts.env || {}) },
      cwd: opts.cwd || process.cwd(),
      timeout: opts.timeout || 30000,
      maxBuffer: opts.maxBuffer || 10 * 1024 * 1024,
    });
    return { code: 0, stdout: stdout || '', stderr: stderr || '' };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout ? String(err.stdout) : '',
      stderr: err.stderr ? String(err.stderr) : String(err.message || ''),
    };
  }
}

function createInstallCandidateDir(e2eRoot, candDir) {
  fs.mkdirSync(path.join(candDir, 'app'), { recursive: true });
  const validFixtures = JSON.parse(
    fs.readFileSync(path.join(e2eRoot, 'fixtures', 'golden_vectors', 'appspec_v1_valid.json'), 'utf8')
  );
  fs.writeFileSync(
    path.join(candDir, 'app', 'spec.json'),
    JSON.stringify(validFixtures.cases.csv_review_v1_0, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(candDir, 'app', 'index.html'),
    '<!doctype html><html><head><meta charset="utf-8"><title>Candidate</title></head><body><h1>Candidate App</h1></body></html>\n',
    'utf8'
  );
  return candDir;
}

import {
  createAiProviderServer,
  createEgressTrapServer,
} from '../../lib/http_doubles.mjs';

import {
  EXIT_PASS,
  EXIT_FAIL,
  EXIT_INCONCLUSIVE,
  fail,
  inconclusive,
  startStaticStudioServer,
  launchPlaywrightWebKit,
  createStudioContext,
  captureScreenshot,
  assertGeometryAndHitTargets,
  assertKeyboardNavigation,
  assertAccessibility,
  verifyScreenPass,
  assertNoCanaryInBrowser,
  runCanaryScanOracle,
  runSqlQueryJson,
  sha256File,
} from './webui_common.mjs';

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      out[a.slice(2)] = argv[i + 1];
      i++;
    }
  }
  return out;
}

function generateFixturesInto(e2eRoot, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const script = path.join(e2eRoot, 'fixtures', 'generate_fixtures.py');
  execFileSync('python3', [script, '--out-dir', outDir, '--kind', 'csv'], { encoding: 'utf8' });
  return path.join(outDir, 'csv');
}

function createSampleAppSqlite(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const py = `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA synchronous=FULL")
con.execute("PRAGMA foreign_keys=ON")
con.executescript("""
CREATE TABLE records (
  id TEXT PRIMARY KEY,
  external_id TEXT,
  source_fields_json TEXT NOT NULL,
  category TEXT NOT NULL,
  amount_minor TEXT NOT NULL,
  currency TEXT NOT NULL,
  review_status TEXT NOT NULL,
  reviewer_note TEXT NOT NULL,
  revision INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE import_batches (
  batch_id TEXT PRIMARY KEY,
  input_hash TEXT NOT NULL,
  mapping_hash TEXT NOT NULL,
  row_count INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE mutations (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  operation_id TEXT UNIQUE NOT NULL,
  input_hash TEXT NOT NULL,
  record_id TEXT NOT NULL REFERENCES records(id),
  revision INTEGER NOT NULL,
  kind TEXT NOT NULL,
  committed_at TEXT NOT NULL,
  delta_json TEXT NOT NULL
);
CREATE TABLE view_prefs (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL
);
INSERT INTO records VALUES
  ('A1', '1', '{}', 'Parts', '1050', 'USD', 'new', '', 0, '2026-11-28T00:00:00Z'),
  ('A2', '2', '{}', 'Labor', '2000', 'USD', 'new', '', 0, '2026-11-28T00:00:00Z'),
  ('A3', '3', '{}', 'Parts', '525',  'USD', 'new', '', 0, '2026-11-28T00:00:00Z');
INSERT INTO import_batches VALUES ('batch-init', 'ih0', 'mh0', 3, '2026-11-28T00:00:00Z');
""")
con.commit()
con.close()
`;
  execFileSync('python3', ['-c', py, dbPath], { encoding: 'utf8' });
}

async function firstVisible(page, selectors) {
  for (const sel of selectors) {
    const loc = typeof sel === 'function' ? sel(page) : page.locator(sel).first();
    if ((await loc.count()) > 0 && (await loc.isVisible().catch(() => false))) {
      return loc;
    }
  }
  return null;
}

async function clickFirst(page, selectors, desc) {
  const loc = await firstVisible(page, selectors);
  if (!loc) {
    fail(`UI element not found or not visible for action "${desc}". Tried: ${selectors.map(String).join(', ')}`);
  }
  await loc.click();
  return loc;
}

async function fillFirst(page, selectors, value, desc) {
  const loc = await firstVisible(page, selectors);
  if (!loc) {
    fail(`Input element not found or not visible for "${desc}". Tried: ${selectors.map(String).join(', ')}`);
  }
  await loc.fill(value);
  return loc;
}

async function selectFirst(page, selectors, value, desc) {
  const loc = await firstVisible(page, selectors);
  if (!loc) {
    fail(`Select element not found or not visible for "${desc}". Tried: ${selectors.map(String).join(', ')}`);
  }
  await loc.selectOption(value);
  return loc;
}

async function assertBodyContains(page, pattern, msg) {
  const txt = await page.locator('body').innerText();
  const ok = pattern instanceof RegExp ? pattern.test(txt) : txt.includes(pattern);
  if (!ok) {
    fail(`${msg} (expected ${pattern} in page text, got snippet: ${txt.slice(0, 300)})`);
  }
}

async function waitForStudioReady(page, url) {
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => (document.body?.innerText || '').trim().length > 0, null, { timeout: 10000 });
}

/**
 * Run a single WebKit UI test case.
 */
async function runCase(caseId, env) {
  const {
    e2eRoot,
    caseDir,
    dataRoot,
    studioDist,
    routerCli,
    brokerCli,
    installerCli,
    pkgCli,
    desktopBin,
  } = env;

  const screenshotsDir = path.join(caseDir, 'screenshots');
  const fixturesDir = generateFixturesInto(e2eRoot, path.join(caseDir, 'fixtures'));

  const staticSrv = startStaticStudioServer(studioDist);
  const srvInfo = await staticSrv.start();
  const { browser, AxeBuilder } = await launchPlaywrightWebKit();

  const cleanupHooks = [
    async () => browser.close(),
    async () => staticSrv.stop(),
  ];

  const metrics = {
    engine: 'L3-Playwright-WebKit',
    viewport: '1024x768',
  };

  try {
    switch (caseId) {
      // =====================================================================
      // F01: Welcome & Model Setup UI
      // =====================================================================
      case 'T1-F01-01': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'before');

        await clickFirst(
          page,
          [
            '[data-testid="try-sample-app"]',
            (p) => p.getByRole('button', { name: /try sample/i }),
          ],
          'Try Sample App'
        );
        await page.waitForTimeout(300);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });

        await assertBodyContains(page, /35\.75/, 'Sample app must render initial 35.75 total without API key');
        const statusSelect = await firstVisible(page, [
          '[data-testid="row-status-select"]',
          'table select',
          (p) => p.getByRole('combobox', { name: /status/i }),
        ]);
        if (statusSelect) {
          await statusSelect.selectOption('approved');
        }
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });
        assert.equal(pageErrors.length, 0, `Uncaught page errors: ${pageErrors.join('; ')}`);
        break;
      }

      case 'T1-F01-02': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'before');

        await selectFirst(
          page,
          [
            '[data-testid="builder-provider-select"]',
            (p) => p.getByLabel(/builder model|builder provider/i),
          ],
          'google',
          'Builder model provider'
        );
        await selectFirst(
          page,
          [
            '[data-testid="inapp-provider-select"]',
            (p) => p.getByLabel(/in-app ai|in-app model/i),
          ],
          'off',
          'In-App AI model selector'
        );
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');

        await page.reload({ waitUntil: 'networkidle' });
        const builderVal = await (
          await firstVisible(page, ['[data-testid="builder-provider-select"]', (p) => p.getByLabel(/builder model|builder provider/i)])
        ).inputValue();
        const inAppVal = await (
          await firstVisible(page, ['[data-testid="inapp-provider-select"]', (p) => p.getByLabel(/in-app ai|in-app model/i)])
        ).inputValue();
        assert.equal(builderVal.toLowerCase(), 'google', 'Builder selection must persist independently');
        assert.equal(inAppVal.toLowerCase(), 'off', 'In-App AI selection must remain independent');

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F01-03': {
        const secret = 'sk-e2e-valid-test-key-0103';
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        const keyInput = await firstVisible(page, [
          '[data-testid="builder-api-key-input"]',
          'input[type="password"]',
        ]);
        assert.ok(keyInput, 'Password input for Builder API key must exist');
        assert.equal(await keyInput.getAttribute('type'), 'password', 'API key input must mask secret');
        await keyInput.fill(secret);
        await clickFirst(
          page,
          ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save key|connect|apply/i })],
          'Save Builder API Key'
        );
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /configured|connected|saved/i, 'Masked status badge must appear');
        await assertNoCanaryInBrowser(page, secret);
        runCanaryScanOracle(e2eRoot, [dataRoot], [secret]);
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F01-04': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await selectFirst(
          page,
          ['[data-testid="builder-provider-select"]', (p) => p.getByLabel(/builder model|builder provider/i)],
          'ollama',
          'Ollama local runtime'
        );
        await selectFirst(
          page,
          ['[data-testid="local-model-select"]', (p) => p.getByLabel(/local model/i)],
          'qwen2.5-coder:3b',
          'Local model tag'
        );
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /sha256:/i, 'Local model must display pinned digest');
        await assertBodyContains(page, /(measured|unmeasured recommendation)/i, 'Must state measured vs unmeasured recommendation');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F01-05': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await fillFirst(page, ['[data-testid="builder-api-key-input"]', 'input[type="password"]'], 'sk-temp-key-to-delete', 'Key input');
        await clickFirst(page, ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save key|connect/i })], 'Save key');
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="delete-builder-key-btn"]', (p) => p.getByRole('button', { name: /delete.*key|remove.*key|clear key/i })], 'Delete Builder API Key');
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(unavailable|repair settings|not configured)/i, 'Builder route must indicate unavailable/repair');

        await clickFirst(page, ['[data-testid="try-sample-app"]', (p) => p.getByRole('button', { name: /try sample/i })], 'Try Sample App after key removal');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F01-01': {
        const aiLog = path.join(caseDir, 'ai_401.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'echo-auth-error', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const badKey = 'sk-BAD-401-TOKEN-ZZZ';
        const { page, pageErrors } = await createStudioContext(browser, { allowedLoopbackPorts: [srvInfo.port, aiAddr.port] });
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="builder-endpoint-input"]', (p) => p.getByLabel(/endpoint|base url/i)], `http://127.0.0.1:${aiAddr.port}`, 'Endpoint URL');
        await fillFirst(page, ['[data-testid="builder-api-key-input"]', 'input[type="password"]'], badKey, 'Malformed API key');
        await clickFirst(page, ['[data-testid="probe-builder-btn"]', (p) => p.getByRole('button', { name: /test|probe|verify/i })], 'Probe API Key');
        await page.waitForTimeout(300);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(401|unauthorized|repair settings|invalid api key)/i, 'Must surface actionable settings-repair error');
        await assertNoCanaryInBrowser(page, badKey);
        runCanaryScanOracle(e2eRoot, [dataRoot], [badKey]);
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F01-02': {
        const canary = 'sk-CANARY-SECRET-F01-9999';
        const aiLog = path.join(caseDir, 'ai_canary.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'echo-auth-error', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const { page, pageErrors } = await createStudioContext(browser, { allowedLoopbackPorts: [srvInfo.port, aiAddr.port] });
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="builder-endpoint-input"]', (p) => p.getByLabel(/endpoint|base url/i)], `http://127.0.0.1:${aiAddr.port}`, 'Endpoint URL');
        await fillFirst(page, ['[data-testid="builder-api-key-input"]', 'input[type="password"]'], canary, 'Canary API key');
        await clickFirst(page, ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save key|connect/i })], 'Save canary key');
        await clickFirst(page, ['[data-testid="probe-builder-btn"]', (p) => p.getByRole('button', { name: /test|probe/i })], 'Probe canary key');
        await page.waitForTimeout(300);

        // Ensure password input clears after save and secret never leaks anywhere
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertNoCanaryInBrowser(page, canary);
        runCanaryScanOracle(e2eRoot, [dataRoot, path.join(caseDir, 'home')], [canary]);
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F01-03': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await selectFirst(page, ['[data-testid="builder-provider-select"]', (p) => p.getByLabel(/builder model|builder provider/i)], 'ollama', 'Ollama');
        await selectFirst(page, ['[data-testid="hardware-profile-select"]', (p) => p.getByLabel(/hardware|memory/i)], '8gb', '8 GB Mac baseline');
        await selectFirst(page, ['[data-testid="local-model-select"]', (p) => p.getByLabel(/local model/i)], 'qwen2.5-coder:9b-fp16', 'Oversized 9B model');
        await page.waitForTimeout(200);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(memory warning|unverified|exceeds 8 gb|not recommended)/i, 'Must show explicit memory warning for oversized model on 8 GB');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F01-04': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="builder-api-key-input"]', 'input[type="password"]'], 'sk-builder-only-cred-0104', 'Builder key');
        await clickFirst(page, ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save key/i })], 'Save Builder Key');
        await selectFirst(page, ['[data-testid="inapp-provider-select"]', (p) => p.getByLabel(/in-app ai|in-app model/i)], 'openai', 'Select In-App AI OpenAI');

        const inheritToggle = await firstVisible(page, ['[data-testid="inherit-builder-cred"]', (p) => p.getByRole('checkbox', { name: /reuse builder|inherit/i })]);
        if (inheritToggle) {
          await inheritToggle.click().catch(() => {});
        }
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(separate|explicit|requires.*in-app|not configured)/i, 'In-App AI must refuse silent Builder credential inheritance');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F01-05': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await selectFirst(page, ['[data-testid="builder-provider-select"]', (p) => p.getByLabel(/builder model|builder provider/i)], 'openai-compatible', 'OpenAI-compatible relay');
        await fillFirst(page, ['[data-testid="builder-endpoint-input"]', (p) => p.getByLabel(/endpoint|relay url/i)], 'https://openrouter.example.invalid/api/v1', 'Relay URL');
        await clickFirst(page, ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save|connect/i })], 'Attempt save without label & separate key');
        await page.waitForTimeout(200);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(destination label|separate.*credential|separate.*key)/i, 'Custom relay must require explicit destination label and separate Keychain credential');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T3-01': {
        const trapLog = path.join(caseDir, 'egress_trap.jsonl');
        const trapSrv = createEgressTrapServer({ logPath: trapLog });
        const trapAddr = await trapSrv.start();
        cleanupHooks.unshift(() => trapSrv.stop());

        const { page, pageErrors, networkViolations } = await createStudioContext(browser, {
          allowedLoopbackPorts: [srvInfo.port],
        });
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="builder-api-key-input"]', 'input[type="password"]'], 'sk-byok-blocked-by-local-only', 'BYOK key');
        await clickFirst(page, ['[data-testid="save-builder-key-btn"]', (p) => p.getByRole('button', { name: /save key/i })], 'Save BYOK key');
        await clickFirst(page, ['[data-testid="strict-local-only-toggle"]', (p) => p.getByRole('switch', { name: /local-only/i }), (p) => p.getByLabel(/strict local-only/i)], 'Enable Strict Local-Only Mode');
        await page.waitForTimeout(200);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(blocked by local-only|disabled|local-only policy)/i, 'Cloud Builder must show disabled/blocked policy notice');
        await clickFirst(page, ['[data-testid="try-sample-app"]', (p) => p.getByRole('button', { name: /try sample/i })], 'Sample workflow still works');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });

        assert.equal(networkViolations.length, 0, `Unexpected network calls: ${JSON.stringify(networkViolations)}`);
        assert.equal(fs.existsSync(trapLog), false, 'Egress trap must receive 0 requests');
        assert.equal(pageErrors.length, 0);
        break;
      }

      // =====================================================================
      // F02: Create from Spreadsheet & Mapping Preview UI
      // =====================================================================
      case 'T1-F02-01': {
        const csvPath = path.join(fixturesDir, 'golden_3rows.csv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await captureScreenshot(page, screenshotsDir, 'before');

        const fileInput = page.locator('input[type="file"]').first();
        await fileInput.setInputFiles(csvPath);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });
        await assertBodyContains(page, /10\.50/, 'Preview must render row 1 amount 10.50');
        await assertBodyContains(page, /20\.00/, 'Preview must render row 2 amount 20.00');
        await assertBodyContains(page, /5\.25/, 'Preview must render row 3 amount 5.25');
        await assertBodyContains(page, /(money|USD|scale=2)/i, 'Preview must show inferred money USD scale=2 type');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F02-02': {
        const tsvPath = path.join(fixturesDir, 'edge_tsv_custom_headers.tsv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await captureScreenshot(page, screenshotsDir, 'before');

        await page.locator('input[type="file"]').first().setInputFiles(tsvPath);
        await selectFirst(page, ['[data-testid="delimiter-select"]', (p) => p.getByLabel(/delimiter/i)], 'tab', 'Select Tab delimiter');
        await page.locator('[data-testid="map-col-Dept"]').waitFor({ state: 'visible', timeout: 5000 });
        await selectFirst(page, ['[data-testid="map-col-Dept"]', (p) => p.getByLabel(/map.*Dept/i)], 'category', 'Map Dept -> category');
        await selectFirst(page, ['[data-testid="map-col-Cost"]', (p) => p.getByLabel(/map.*Cost/i)], 'amountMinor', 'Map Cost -> amountMinor');
        await selectFirst(page, ['[data-testid="map-col-State"]', (p) => p.getByLabel(/map.*State/i)], 'status', 'Map State -> status');
        await selectFirst(page, ['[data-testid="map-col-Memo"]', (p) => p.getByLabel(/map.*Memo/i)], 'note', 'Map Memo -> note');
        await page.waitForTimeout(200);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });
        await assertBodyContains(page, /Bracket assembly/, 'Mapped TSV preview must show Bracket assembly');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F02-03': {
        const csvPath = path.join(fixturesDir, 'golden_3rows.csv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await page.locator('input[type="file"]').first().setInputFiles(csvPath);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(
          page,
          ['[data-testid="goal-prompt-input"]', 'textarea', (p) => p.getByLabel(/goal|describe/i)],
          'Turn this supplier CSV into an offline review app.',
          'Goal prompt textarea'
        );
        await clickFirst(page, ['[data-testid="generate-synthetic-preview-btn"]', (p) => p.getByRole('button', { name: /synthetic sample|preview sample/i })], 'Generate synthetic sample preview');
        await page.waitForTimeout(200);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /Sample Data/i, 'Must show Sample Data badge');
        await assertBodyContains(page, /(0 real.*rows|stays local|never leave)/i, 'Must show 0 real rows egress disclosure');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F02-04': {
        const tsvPath = path.join(fixturesDir, 'edge_tsv_custom_headers.tsv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await page.locator('input[type="file"]').first().setInputFiles(tsvPath);
        await selectFirst(page, ['[data-testid="delimiter-select"]', (p) => p.getByLabel(/delimiter/i)], 'tab', 'Select Tab delimiter');
        await page.locator('[data-testid="map-col-Dept"]').waitFor({ state: 'visible', timeout: 5000 });
        await captureScreenshot(page, screenshotsDir, 'before');

        // Reload simulates closing/reopening Studio mid-mapping
        await page.reload({ waitUntil: 'networkidle' });
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        const delim = await (await firstVisible(page, ['[data-testid="delimiter-select"]', (p) => p.getByLabel(/delimiter/i)])).inputValue();
        assert.equal(delim, 'tab', 'Partial delimiter draft must persist across Studio restart');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F02-05': {
        const csvPath = path.join(fixturesDir, 'scale_500rows.csv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await captureScreenshot(page, screenshotsDir, 'before');

        const t0 = Date.now();
        await page.locator('input[type="file"]').first().setInputFiles(csvPath);
        await page.waitForSelector('table, [data-testid="review-table"]', { timeout: 5000 });
        const previewElapsedMs = Date.now() - t0;
        metrics.preview_500rows_ms = previewElapsedMs;

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });
        await assertBodyContains(page, /500\s*rows/i, 'Must show 500 rows detected');
        await clickFirst(page, ['[data-testid="confirm-mapping-import-btn"]', (p) => p.getByRole('button', { name: /confirm.*import|import 500/i })], 'Confirm mapping and import');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F02-01': {
        const csvPath = path.join(fixturesDir, 'golden_3rows.csv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await page.locator('input[type="file"]').first().setInputFiles(csvPath);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });
        await fillFirst(page, ['[data-testid="goal-prompt-input"]', 'textarea'], 'Partial mapping goal', 'Partial goal');
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="cancel-picker-btn"]', (p) => p.getByRole('button', { name: /cancel/i })], 'Cancel picker');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        const goalVal = await (await firstVisible(page, ['[data-testid="goal-prompt-input"]', 'textarea'])).inputValue();
        assert.equal(goalVal, 'Partial mapping goal', 'Partial mapping state must be retained after picker cancel');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F02-05': {
        const csvPath = path.join(fixturesDir, 'canary_rows.csv');
        const canary = 'CANARY_ROW_ACME_991';
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await page.locator('input[type="file"]').first().setInputFiles(csvPath);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="inspect-builder-payload-btn"]', (p) => p.getByRole('button', { name: /inspect payload|privacy preview|preview builder/i })], 'Inspect outgoing Builder payload');
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');

        const payloadBox = await firstVisible(page, ['[data-testid="builder-payload-preview"]', 'pre', 'textarea[readonly]']);
        assert.ok(payloadBox, 'Outgoing Builder payload preview must be visible');
        const payloadText = (await payloadBox.innerText()) || (await payloadBox.inputValue().catch(() => ''));
        assert.equal(payloadText.includes(canary), false, `CANARY_LEAK: ${canary} leaked into outgoing Builder payload preview`);
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T3-02': {
        const edgeCsv = path.join(fixturesDir, 'edge_bom_crlf_multiline.csv');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Navigate to Create from Spreadsheet');
        await captureScreenshot(page, screenshotsDir, 'before');

        await page.locator('input[type="file"]').first().setInputFiles(edgeCsv);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });
        await assertBodyContains(page, /Café Müller/, 'UTF-8 BOM + accented name must survive mapping preview');
        await clickFirst(page, ['[data-testid="confirm-mapping-import-btn"]', (p) => p.getByRole('button', { name: /confirm.*import/i })], 'Confirm import');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T3-35': {
        const canary = 'CANARY_ROW_ACME_991';
        const csvPath = path.join(fixturesDir, 'canary_rows.csv');
        const aiLog = path.join(caseDir, 'cloud_builder.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const { page, pageErrors } = await createStudioContext(browser, { allowedLoopbackPorts: [srvInfo.port, aiAddr.port] });
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-create-spreadsheet"]', (p) => p.getByRole('button', { name: /create from spreadsheet/i })], 'Create from Spreadsheet');
        await page.locator('input[type="file"]').first().setInputFiles(csvPath);
        await page.locator('[data-testid="review-table"]').waitFor({ state: 'visible', timeout: 5000 });
        await fillFirst(page, ['[data-testid="goal-prompt-input"]', 'textarea'], 'Build an invoice review table', 'Goal');
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="generate-appspec-btn"]', (p) => p.getByRole('button', { name: /generate/i })], 'Open Cloud Builder Privacy Receipt');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        const receiptText = await page.locator('[data-testid="privacy-receipt-modal"], [role="dialog"]').first().innerText();
        assert.equal(receiptText.includes(canary), false, `Canary row literal ${canary} must not appear in Cloud Builder privacy receipt`);
        assert.equal(receiptText.includes(caseDir), false, 'Absolute local path must not appear in Cloud Builder receipt');

        await clickFirst(page, ['[data-testid="approve-receipt-btn"]', (p) => p.getByRole('button', { name: /approve|send once/i })], 'Approve receipt');
        await page.waitForTimeout(300);
        if (fs.existsSync(aiLog)) {
          runCanaryScanOracle(e2eRoot, [aiLog], [canary, caseDir]);
        }
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      // =====================================================================
      // F04 UI: T1-F04-05 (Rebuild AppSpec preserves custom module work)
      // =====================================================================
      case 'T1-F04-05': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI required for T1-F04-05');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /preview|edit/i })], 'Open edit/preview workspace');
        await clickFirst(page, ['[data-testid="rebuild-appspec-btn"]', (p) => p.getByRole('button', { name: /rebuild/i })], 'Rebuild AppSpec');
        await page.waitForTimeout(300);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(preserved|custom module)/i, 'Rebuild must report custom module preserved');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      // =====================================================================
      // F06: Draft Preview & Semantic Diff UI
      // =====================================================================
      case 'T1-F06-01': {
        // TC03: 1024x768 WebKit render, keyboard nav, filter, resize, clear, DOM bounds, hit-test, before/during/after screenshots
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await page.waitForTimeout(300);

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'before', { requireTable: true });
        await assertBodyContains(page, /Sample Data/i, 'Preview must show Sample Data badge');
        await assertBodyContains(page, /(PASS|passed)/i, 'Preview must show evaluator PASS outcome');
        await assertBodyContains(page, /\+1 filter|category/i, 'Semantic diff must list +1 filter: category');

        await selectFirst(page, ['[data-testid="category-filter"]', (p) => p.getByLabel(/filter|category/i)], 'Parts', 'Filter by Parts');
        await page.waitForTimeout(200);
        await assertBodyContains(page, /15\.75/, 'Filtered total must show 15.75');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });

        // Resize check (TC03)
        await page.setViewportSize({ width: 1280, height: 800 });
        await assertGeometryAndHitTargets(page, { requireTable: true });
        await page.setViewportSize({ width: 1024, height: 768 });

        // Clear filter -> 35.75
        await selectFirst(page, ['[data-testid="category-filter"]', (p) => p.getByLabel(/filter|category/i)], '', 'Clear category filter');
        await page.waitForTimeout(200);
        await assertBodyContains(page, /35\.75/, 'Unfiltered total must return to 35.75');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after', { requireTable: true });
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F06-02': {
        const installedDb = path.join(dataRoot, 'apps', '11111111-1111-4111-8111-111111111111', 'data', 'app.sqlite');
        createSampleAppSqlite(installedDb);
        const beforeSha = sha256File(installedDb);

        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await captureScreenshot(page, screenshotsDir, 'before');

        await selectFirst(page, ['[data-testid="category-filter"]', (p) => p.getByLabel(/filter|category/i)], 'Parts', 'Filter Parts');
        await fillFirst(page, ['[data-testid="row-note-input"]', 'table input[type="text"]'], 'Preview ephemeral note', 'Edit preview note');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during', { requireTable: true });

        const afterSha = sha256File(installedDb);
        assert.equal(afterSha, beforeSha, 'Installed app.sqlite must remain 100% untouched by Draft Preview writes');
        const muts = runSqlQueryJson(installedDb, 'SELECT COUNT(*) AS cnt FROM mutations');
        assert.equal(muts[0].cnt, 0, 'Installed app.sqlite mutations must remain 0');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F06-03': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await captureScreenshot(page, screenshotsDir, 'before');

        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(ai\.suggest|file\.export|new grant|capability)/i, 'Semantic Diff must highlight added capability');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F06-04': {
        const installedDb = path.join(dataRoot, 'apps', '11111111-1111-4111-8111-111111111111', 'data', 'app.sqlite');
        createSampleAppSqlite(installedDb);
        const beforeSha = sha256File(installedDb);

        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="discard-preview-btn"]', (p) => p.getByRole('button', { name: /discard/i })], 'Click Discard');
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        assert.equal(sha256File(installedDb), beforeSha, 'Installed app.sqlite preserved after Discard');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F06-05': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'before', { requireTable: true });

        const installBtn = await firstVisible(page, ['[data-testid="preview-install-btn"]', (p) => p.getByRole('button', { name: /^install$/i })]);
        assert.ok(installBtn, 'Install button must exist in Draft Preview');
        assert.equal(await installBtn.isEnabled(), true, 'Install button must be enabled when evaluator signs PASS verdict');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F06-01': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, `${srvInfo.url}/?candidate=failing_totals`);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open failing Draft Preview');
        await captureScreenshot(page, screenshotsDir, 'before');

        const installBtn = await firstVisible(page, ['[data-testid="preview-install-btn"]', (p) => p.getByRole('button', { name: /^install$/i })]);
        assert.ok(installBtn, 'Install button must exist');
        assert.equal(await installBtn.isEnabled(), false, 'Install button MUST stay disabled when evaluator check fails');
        await assertBodyContains(page, /(fail|mismatch|clipped|affected module)/i, 'Failure summary and affected module must be shown');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F06-02': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, `${srvInfo.url}/?candidate=failing_totals`);
        await clickFirst(page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open failing Draft Preview');
        await captureScreenshot(page, screenshotsDir, 'before');

        // Simulate candidate calling lifecycle.ready() while failing totals
        await page.evaluate(async () => {
          if (window.desktopHost?.lifecycle?.ready) {
            await window.desktopHost.lifecycle.ready().catch(() => {});
          }
        });
        await page.waitForTimeout(200);
        const installBtn = await firstVisible(page, ['[data-testid="preview-install-btn"]', (p) => p.getByRole('button', { name: /^install$/i })]);
        assert.ok(installBtn, 'Install button must exist');
        assert.equal(await installBtn.isEnabled(), false, 'lifecycle.ready() must NOT allow candidate self-promotion');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F06-04': {
        const installedDb = path.join(dataRoot, 'apps', '11111111-1111-4111-8111-111111111111', 'data', 'app.sqlite');
        createSampleAppSqlite(installedDb);
        const beforeSha = sha256File(installedDb);

        const ctx1 = await createStudioContext(browser);
        await waitForStudioReady(ctx1.page, srvInfo.url);
        await clickFirst(ctx1.page, ['[data-testid="nav-draft-preview"]', (p) => p.getByRole('button', { name: /draft preview|preview/i })], 'Open Draft Preview');
        await fillFirst(ctx1.page, ['[data-testid="row-note-input"]', 'table input[type="text"]'], 'Ephemeral preview note before crash', 'Preview note');
        await captureScreenshot(ctx1.page, screenshotsDir, 'before');
        // Abruptly close context to simulate Studio process kill during Draft Preview
        await ctx1.context.close();

        assert.equal(sha256File(installedDb), beforeSha, 'Installed app.sqlite must have 0 preview writes after Studio crash');

        const ctx2 = await createStudioContext(browser);
        await waitForStudioReady(ctx2.page, srvInfo.url);
        await verifyScreenPass(ctx2.page, AxeBuilder, screenshotsDir, 'after');
        await ctx2.context.close();
        break;
      }

      case 'T2-F06-05': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, `${srvInfo.url}/?candidate=tampered_digest_after_verdict`);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install/i })], 'Open Install screen');
        await captureScreenshot(page, screenshotsDir, 'before');

        await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /sign & install|install app/i })], 'Attempt install with tampered digest');
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /(digest mismatch|verdict.*invalid|re-verify)/i, 'Must reject mismatched candidate digest verdict');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      // =====================================================================
      // F08 UI: App Installation Screen & Naming UI
      // =====================================================================
      case 'T1-F08-01': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI required');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install/i })], 'Navigate to Screen 4 Install');
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="install-name-input"]', (p) => p.getByLabel(/display name|app name/i)], 'Supplier CSV Review', 'Enter display name');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');
        await assertBodyContains(page, /records\.read/i, 'Must display capability review list');

        await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /sign & install|install/i })], 'Click Sign & Install');
        const statusLoc = page.locator('[role="status"]').filter({ hasText: /Installed\s+Supplier CSV Review/i }).first();
        await statusLoc.waitFor({ state: 'visible', timeout: 5000 });
        const statusText = await statusLoc.innerText();
        assert.match(statusText, /Installed\s+Supplier CSV Review\s+\(([0-9a-f-]{36})\)/i, `Unexpected Screen 4 install banner: ${statusText}`);
        const openBtn = page.locator('[data-testid="open-installed-app-btn"]').first();
        assert.equal(await openBtn.isEnabled(), true, 'Open Installed App button must become enabled after install');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after');

        const candDir = createInstallCandidateDir(e2eRoot, path.join(caseDir, 'candidate_f08_01'));
        const appsDir = path.join(caseDir, 'home', 'Applications');
        fs.mkdirSync(appsDir, { recursive: true });
        const instRes = await runCliAsync(installerCli, [
          'sign-and-install',
          '--dir', candDir,
          '--name', 'Supplier CSV Review',
          '--applications-dir', appsDir,
          '--data-root', dataRoot,
        ]);
        assert.equal(instRes.code, 0, `antropic-installer sign-and-install failed: ${instRes.stderr || instRes.stdout}`);
        const instJson = JSON.parse(instRes.stdout);
        assert.equal(instJson.ok, true, 'sign-and-install must return ok=true');
        assert.match(String(instJson.installId || ''), /^[0-9a-f-]{36}$/i, 'sign-and-install must assign UUID installId');
        assert.ok(instJson.activeDigest && String(instJson.activeDigest).length > 0, 'sign-and-install must return activeDigest');

        const regDb = path.join(dataRoot, 'registry.sqlite');
        assert.ok(fs.existsSync(regDb), 'registry.sqlite must be created on install');
        const installs = runSqlQueryJson(regDb, 'SELECT install_id, active_digest FROM installs');
        assert.ok(
          installs.some((r) => r.install_id === instJson.installId && r.active_digest === instJson.activeDigest),
          'installs table must record new UUID install-id and activeDigest'
        );
        assert.ok(
          fs.existsSync(path.join(dataRoot, 'apps', instJson.installId, 'data', 'app.sqlite')),
          'Per-app app.sqlite store must be created'
        );
        assert.ok(
          fs.existsSync(path.join(dataRoot, 'apps', instJson.installId, 'versions', instJson.activeDigest, 'META-INF', 'signature.ed25519')),
          'Ed25519 signature.ed25519 must be persisted under installed version'
        );
        assert.ok(
          fs.existsSync(path.join(appsDir, 'Supplier CSV Review.app', 'Contents', 'Info.plist')),
          'Per-app .app launcher Info.plist must be created'
        );
        assert.ok(
          fs.existsSync(path.join(appsDir, 'Supplier CSV Review.app', 'Contents', 'MacOS', 'antropic-launcher')),
          'Per-app .app launcher binary must be created'
        );

        const exportedPkg = path.join(caseDir, 'exported_f08_01.deskpkg');
        const expRes = await runCliAsync(installerCli, [
          'export-package',
          '--install-id', instJson.installId,
          '--out', exportedPkg,
          '--data-root', dataRoot,
        ]);
        assert.equal(expRes.code, 0, `export-package failed: ${expRes.stderr || expRes.stdout}`);
        const verRes = await runCliAsync(pkgCli, ['verify', exportedPkg]);
        assert.equal(verRes.code, 0, `antropic-pkg verify failed: ${verRes.stderr || verRes.stdout}`);
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F08-02': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI required');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install/i })], 'Screen 4 Install');
        await captureScreenshot(page, screenshotsDir, 'before');

        const uiIds = [];
        const statusLoc = page.locator('[role="status"]').filter({ hasText: /Installed\s+CSV Review/i }).first();
        for (let i = 0; i < 2; i++) {
          await fillFirst(page, ['[data-testid="install-name-input"]', (p) => p.getByLabel(/display name|app name/i)], 'CSV Review', `Install #${i + 1}`);
          await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /sign & install|install/i })], 'Sign & Install');
          await statusLoc.waitFor({ state: 'visible', timeout: 5000 });
          const txt = await statusLoc.innerText();
          const m = txt.match(/Installed\s+CSV Review\s+\(([0-9a-f-]{36})\)/i);
          assert.ok(m, `Expected UUID in Studio status banner on install #${i + 1}, got: ${txt}`);
          uiIds.push(m[1]);
        }
        assert.notEqual(uiIds[0], uiIds[1], 'Duplicate display name in Studio UI must assign distinct UUIDs');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after');

        const candDir = createInstallCandidateDir(e2eRoot, path.join(caseDir, 'candidate_f08_02'));
        const appsDir = path.join(caseDir, 'home', 'Applications');
        fs.mkdirSync(appsDir, { recursive: true });
        const cliIds = [];
        for (let i = 0; i < 2; i++) {
          const r = await runCliAsync(installerCli, [
            'sign-and-install',
            '--dir', candDir,
            '--name', 'CSV Review',
            '--applications-dir', appsDir,
            '--data-root', dataRoot,
          ]);
          assert.equal(r.code, 0, `sign-and-install #${i + 1} failed: ${r.stderr || r.stdout}`);
          const parsed = JSON.parse(r.stdout);
          assert.equal(parsed.ok, true, `sign-and-install #${i + 1} ok must be true`);
          assert.match(String(parsed.installId || ''), /^[0-9a-f-]{36}$/i);
          cliIds.push(parsed.installId);
        }
        assert.notEqual(cliIds[0], cliIds[1], 'Two installs with same display name must get distinct UUID install-ids');

        const regDb = path.join(dataRoot, 'registry.sqlite');
        const installs = runSqlQueryJson(regDb, 'SELECT DISTINCT install_id FROM installs');
        assert.ok(installs.length >= 2, `Expected 2 distinct UUID install-ids, got ${installs.length}`);
        const db0 = path.join(dataRoot, 'apps', cliIds[0], 'data', 'app.sqlite');
        const db1 = path.join(dataRoot, 'apps', cliIds[1], 'data', 'app.sqlite');
        assert.ok(fs.existsSync(db0) && fs.existsSync(db1) && db0 !== db1, 'Both installs must have distinct app.sqlite stores');

        const exportedPkg = path.join(caseDir, 'exported_f08_02.deskpkg');
        const expRes = await runCliAsync(installerCli, [
          'export-package',
          '--install-id', cliIds[0],
          '--out', exportedPkg,
          '--data-root', dataRoot,
        ]);
        assert.equal(expRes.code, 0, `export-package failed: ${expRes.stderr || expRes.stdout}`);
        const verRes = await runCliAsync(pkgCli, ['verify', exportedPkg]);
        assert.equal(verRes.code, 0, `antropic-pkg verify failed: ${verRes.stderr || verRes.stdout}`);
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F08-03': {
        assert.ok(installerCli && desktopBin, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_DESKTOP_E2E_BIN required');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install/i })], 'Screen 4 Install');
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="install-name-input"]', (p) => p.getByLabel(/display name|app name/i)], 'Offline Guest App', 'App name');
        await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /sign & install|install/i })], 'Sign & Install');
        await page.waitForTimeout(300);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');

        await clickFirst(page, ['[data-testid="open-installed-app-btn"]', (p) => p.getByRole('button', { name: /open installed|launch/i })], 'Open installed app');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T1-F08-05': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI required');
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, `${srvInfo.url}/?mode=update`);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install|update/i })], 'Screen 4 Update Install');
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'before');
        await assertBodyContains(page, /(capability diff|unchanged|new capability)/i, 'Update install screen must display capability diff');

        await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /update|install/i })], 'Confirm update');
        await page.waitForTimeout(300);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      case 'T2-F08-04': {
        const { page, pageErrors } = await createStudioContext(browser);
        await waitForStudioReady(page, srvInfo.url);
        await clickFirst(page, ['[data-testid="nav-install"]', (p) => p.getByRole('button', { name: /install/i })], 'Screen 4 Install');
        await captureScreenshot(page, screenshotsDir, 'before');

        await fillFirst(page, ['[data-testid="install-name-input"]', (p) => p.getByLabel(/display name|app name/i)], '../../evil\x00name', 'Traversal display name');
        await clickFirst(page, ['[data-testid="sign-install-btn"]', (p) => p.getByRole('button', { name: /sign & install|install/i })], 'Attempt install with traversal name');
        await page.waitForTimeout(200);
        await verifyScreenPass(page, AxeBuilder, screenshotsDir, 'during');

        // Verify no bundle created outside authorized Applications folder
        const evilPath = path.resolve(path.join(caseDir, 'home', 'Applications'), '..', '..', 'evil.app');
        assert.equal(fs.existsSync(evilPath), false, 'Traversal display name must never create bundle outside Applications');
        await captureScreenshot(page, screenshotsDir, 'after');
        assert.equal(pageErrors.length, 0);
        break;
      }

      default:
        fail(`UNIMPLEMENTED_WEBUI_CASE: ${caseId}`);
    }

    console.log(JSON.stringify({ ok: true, case_id: caseId, metrics }));
    process.exitCode = EXIT_PASS;
  } finally {
    for (const fn of cleanupHooks) {
      await fn().catch(() => {});
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const caseId = args.case;
  if (!caseId) {
    console.error('Usage: webui_specs.mjs --case <CASE_ID>');
    process.exit(EXIT_FAIL);
  }

  const env = {
    e2eRoot: process.env.E2E_ROOT || path.resolve(new URL('../../', import.meta.url).pathname),
    caseDir: process.env.E2E_CASE_DIR || process.cwd(),
    dataRoot: process.env.ANTROPIC_DATA_ROOT || path.join(process.cwd(), 'data_root'),
    studioDist:
      process.env.ANTROPIC_STUDIO_BROWSER_DIST ||
      process.env.ANTROPIC_STUDIO_DIST ||
      '',
    routerCli: process.env.ANTROPIC_ROUTER_CLI || '',
    brokerCli: process.env.ANTROPIC_BROKER_CLI || '',
    installerCli: process.env.ANTROPIC_INSTALLER_CLI || '',
    pkgCli: process.env.ANTROPIC_PKG_CLI || '',
    desktopBin: process.env.ANTROPIC_DESKTOP_E2E_BIN || '',
  };

  if (!env.studioDist || !fs.existsSync(path.join(env.studioDist, 'index.html'))) {
    console.error(`SUT_MISSING: ANTROPIC_STUDIO_DIST missing or lacks index.html ('${env.studioDist}')`);
    process.exit(EXIT_FAIL);
  }

  await runCase(caseId, env);
}

main().catch((err) => {
  if (err && err.e2eStatus === 'INCONCLUSIVE') {
    console.error(err.message);
    process.exit(EXIT_INCONCLUSIVE);
  }
  console.error(err?.stack || err?.message || String(err));
  process.exit(EXIT_FAIL);
});
