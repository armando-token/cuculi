#!/usr/bin/env node
/**
 * Package A Reproducible Defect Witnesses (Generate, Install/Open, Rollback).
 *
 * Driver Scope & Boundary:
 *   - On baseline 0e072ce, this script exercises apps/studio/dist in Playwright WebKit
 *     (browser-double lane, matching SharedBrowserAndTauriBridge) to witness the 3 baseline defects.
 *   - Once Package B (F05) splits BrowserAdapter vs TauriAdapter and wires native Tauri IPC,
 *     W2 and W3 (and production W1) cannot turn green over static HTTP dist/ alone — they require
 *     the native --mode studio Tauri WKWebView driver (with ANTROPIC_DATA_ROOT and HOME bound per
 *     witness), which is scheduled in Package B/F (Q02, Q08, Q09, Q14).
 *
 * Usage:
 *   node witnesses/package_a_witnesses.mjs [--json-out <path>] [--expect-baseline-fail] [--keep-tmp]
 *
 * Exit codes:
 *   0  -> All 3 witnesses passed (or, with --expect-baseline-fail, all 3 failed with expected baseline mismatches)
 *   1  -> Any witness failed (default mode), or with --expect-baseline-fail if any witness unexpectedly passed or errored
 *   42 -> Missing Playwright WebKit or SUT binary dependency
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startStaticStudioServer, launchPlaywrightWebKit } from '../suites/tier2_webui_playwright/webui_common.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const E2E_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(E2E_ROOT, '..', '..');

const EXIT_PASS = 0;
const EXIT_FAIL = 1;
const EXIT_INCONCLUSIVE = 42;

const SPEC_A = {
  specVersion: 1,
  archetype: 'review-table',
  entity: 'records',
  fields: [
    { id: 'category', type: 'text' },
    { id: 'amountMinor', type: 'money', currency: 'USD', scale: 2 },
    { id: 'status', type: 'enum', values: ['new', 'approved', 'hold'] },
    { id: 'note', type: 'text', editable: true },
  ],
  views: [
    {
      id: 'ledger',
      component: 'ReviewTable',
      columns: ['note', 'status', 'amountMinor', 'category'],
      footer: { aggregate: 'sum', field: 'amountMinor', scope: 'all' },
    },
  ],
  actions: [{ id: 'save-review', kind: 'update', fields: ['status', 'note'] }],
};

const SPEC_B = {
  specVersion: 1,
  archetype: 'review-table',
  entity: 'records',
  fields: [
    { id: 'category', type: 'text' },
    { id: 'amountMinor', type: 'money', currency: 'USD', scale: 2 },
    { id: 'status', type: 'enum', values: ['new', 'approved', 'hold'] },
    { id: 'note', type: 'text', editable: true },
  ],
  views: [
    {
      id: 'ledger',
      component: 'ReviewTable',
      columns: ['category', 'amountMinor', 'status', 'note'],
      filter: { field: 'status', operator: 'equals', optional: true },
      footer: { aggregate: 'sum', field: 'amountMinor', scope: 'filtered' },
    },
  ],
  actions: [{ id: 'save-review', kind: 'update', fields: ['status', 'note'] }],
};

function parseArgs(argv) {
  const opts = {
    jsonOut: null,
    expectBaselineFail: false,
    keepTmp: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json-out') {
      opts.jsonOut = argv[++i];
    } else if (a === '--expect-baseline-fail') {
      opts.expectBaselineFail = true;
    } else if (a === '--keep-tmp') {
      opts.keepTmp = true;
    } else if (a === '-h' || a === '--help') {
      console.log('Usage: node witnesses/package_a_witnesses.mjs [--json-out <path>] [--expect-baseline-fail] [--keep-tmp]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function resolveExecutable(candidates) {
  for (const p of candidates) {
    if (p && fs.existsSync(p) && fs.statSync(p).isFile()) {
      return p;
    }
  }
  return null;
}

function getGitCommit() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function createMutableCorsProviderServer() {
  let activeSpec = SPEC_A;
  let reqSeq = 0;
  const requests = [];

  const server = http.createServer(async (req, res) => {
    const corsHeaders = {
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'content-type, authorization, x-e2e-scenario, x-api-key, anthropic-version',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
    };

    if (req.method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const raw = await readBody(req);
    const bodyText = raw.toString('utf8');
    const urlPath = (req.url || '/').split('?')[0];
    const reqId = `witness_req_${++reqSeq}_${crypto.randomBytes(3).toString('hex')}`;

    if (req.method === 'GET' && urlPath === '/v1/models') {
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: [{ id: 'gpt-4o-mini-mock', object: 'model' }] }));
      return;
    }

    let parsed = null;
    try {
      parsed = bodyText ? JSON.parse(bodyText) : null;
    } catch {
      parsed = null;
    }

    requests.push({
      requestId: reqId,
      method: req.method,
      url: req.url,
      body: parsed ?? bodyText,
      servedSpecColumns: activeSpec.views[0].columns,
      servedSpecHasFilter: Boolean(activeSpec.views[0].filter),
      servedSpecFooterScope: activeSpec.views[0].footer?.scope ?? null,
    });

    const payload = {
      id: `chatcmpl_${reqId}`,
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model: 'gpt-4o-mini-mock',
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: JSON.stringify(activeSpec) },
          finish_reason: 'stop',
        },
      ],
      usage: { prompt_tokens: 120, completion_tokens: 45, total_tokens: 165 },
    };

    res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json', 'x-request-id': reqId });
    res.end(JSON.stringify(payload));
  });

  return {
    setSpec: (spec) => {
      activeSpec = spec;
    },
    getRequests: () => requests.slice(),
    start: () =>
      new Promise((resolve, reject) => {
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
          const addr = server.address();
          resolve({ host: addr.address, port: addr.port, url: `http://127.0.0.1:${addr.port}` });
        });
      }),
    stop: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function querySqliteReadOnly(dbPath, sql, params = []) {
  const py = `
import json, shutil, sqlite3, sys, tempfile
from pathlib import Path
db_path = Path(sys.argv[1]).resolve()
sql = sys.argv[2]
params = json.loads(sys.argv[3])
if not db_path.exists():
    print(json.dumps({"exists": False, "rows": []}))
    sys.exit(0)

def run_query(uri):
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        cur = con.execute(sql, params)
        cols = [d[0] for d in (cur.description or [])]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        con.close()

wal_path = Path(str(db_path) + "-wal")
shm_path = Path(str(db_path) + "-shm")
has_nonempty_wal = wal_path.exists() and wal_path.stat().st_size > 0
has_shm = shm_path.exists()

if has_nonempty_wal or has_shm:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        dst_db = td_path / db_path.name
        shutil.copy2(db_path, dst_db)
        for suffix in ("-wal", "-shm"):
            src_side = Path(str(db_path) + suffix)
            if src_side.exists():
                shutil.copy2(src_side, Path(str(dst_db) + suffix))
        rows = run_query(dst_db.as_uri())
        print(json.dumps({"exists": True, "mode": "ro-wal-snapshot", "rows": rows}))
else:
    rows = run_query(f"{db_path.as_uri()}?mode=ro&immutable=1")
    print(json.dumps({"exists": True, "mode": "ro+immutable", "rows": rows}))
`;
  const out = execFileSync('python3', ['-B', '-c', py, dbPath, sql, JSON.stringify(params)], {
    encoding: 'utf8',
  });
  return JSON.parse(out.trim());
}

function listLauncherBundlesWithInstallId(applicationsDir, workRoot = null) {
  if (!fs.existsSync(applicationsDir)) return [];
  const entries = fs.readdirSync(applicationsDir, { withFileTypes: true });
  const bundles = [];
  for (const ent of entries) {
    if (!ent.isDirectory() || !ent.name.endsWith('.app')) continue;
    const appPath = path.join(applicationsDir, ent.name);
    const plistPath = path.join(appPath, 'Contents', 'Info.plist');
    const launcherPath = path.join(appPath, 'Contents', 'MacOS', 'antropic-launcher');
    let installId = null;
    if (fs.existsSync(plistPath)) {
      try {
        const jsonText = execFileSync('plutil', ['-convert', 'json', '-o', '-', plistPath], { encoding: 'utf8' });
        const plistObj = JSON.parse(jsonText);
        installId = plistObj.AntropicInstallId ?? null;
      } catch {
        installId = null;
      }
    }
    let launcherExecutable = false;
    try {
      fs.accessSync(launcherPath, fs.constants.X_OK);
      launcherExecutable = true;
    } catch {
      launcherExecutable = false;
    }
    const symbolicPath = workRoot ? `<work_dir>/${path.relative(workRoot, appPath)}` : ent.name;
    bundles.push({
      name: ent.name,
      appPath: symbolicPath,
      installId,
      launcherExists: fs.existsSync(launcherPath),
      launcherExecutable,
    });
  }
  return bundles;
}

function findGuestProcesses(installId) {
  const out = execFileSync('ps', ['-axo', 'pid=,args='], { encoding: 'utf8' });
  const matches = [];
  for (const line of out.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.includes('antropic-desktop') && trimmed.includes('--mode guest') && (!installId || trimmed.includes(installId))) {
      matches.push(trimmed);
    }
  }
  return matches;
}

async function terminateGuestProcesses(installId) {
  if (!installId) return;
  const parsePids = (lines) =>
    lines
      .map((l) => l.match(/^(\d+)\s+/))
      .filter(Boolean)
      .map((m) => Number(m[1]))
      .filter((pid) => Number.isInteger(pid) && pid > 0);

  const initialPids = parsePids(findGuestProcesses(installId));
  if (initialPids.length === 0) return;

  for (const pid of initialPids) {
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      // Ignore ESRCH if already exited
    }
  }
  await new Promise((r) => setTimeout(r, 250));
  const remainingPids = parsePids(findGuestProcesses(installId));
  for (const pid of remainingPids) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Ignore ESRCH
    }
  }
}

async function createIsolatedContext(browser, allowedPorts) {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 860 },
    ignoreHTTPSErrors: false,
  });
  await context.route('**/*', async (route) => {
    const urlStr = route.request().url();
    if (urlStr.startsWith('data:') || urlStr.startsWith('blob:') || urlStr.startsWith('about:')) {
      await route.continue();
      return;
    }
    try {
      const u = new URL(urlStr);
      const isLoopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
      const portOk = allowedPorts.includes(Number(u.port));
      if (!isLoopback || !portOk) {
        await route.abort('accessdenied');
        return;
      }
      await route.continue();
    } catch {
      await route.abort('accessdenied');
    }
  });
  const page = await context.newPage();
  return { context, page };
}

async function runWitness1(browser, studioServer) {
  const t0 = Date.now();
  const providerServer = createMutableCorsProviderServer();
  const aiAddr = await providerServer.start();
  const { context, page } = await createIsolatedContext(browser, [studioServer.port, aiAddr.port]);

  try {
    await page.goto(studioServer.url, { waitUntil: 'networkidle' });

    // Screen 1: configure OpenAI provider pointing to local CORS HTTP double
    await page.getByTestId('nav-welcome').click();
    await page.getByTestId('builder-provider-select').selectOption('openai');
    await page.getByTestId('builder-endpoint-input').fill(aiAddr.url);
    await page.getByTestId('builder-api-key-input').fill('sk-witness-dummy');
    await page.getByTestId('save-builder-key-btn').click();

    // Screen 2: upload synthetic CSV containing canary row values, verify mapping, and confirm import
    const canaryTokens = [
      'CANARY-ROW-1',
      'CANARY-ROW-2',
      'CanaryVendorAlpha',
      'CanaryVendorBeta',
      'CONFIDENTIAL_CANARY_NOTE_9812',
      'CONFIDENTIAL_CANARY_NOTE_9813',
    ];
    const canaryCsv = [
      'id,category,amount,status,note',
      'CANARY-ROW-1,CanaryVendorAlpha,42.50,new,CONFIDENTIAL_CANARY_NOTE_9812',
      'CANARY-ROW-2,CanaryVendorBeta,10.00,hold,CONFIDENTIAL_CANARY_NOTE_9813',
    ].join('\n');

    await page.getByTestId('nav-create-spreadsheet').click();
    await page.locator('#spreadsheet-file-input').setInputFiles({
      name: 'witness_canary.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(canaryCsv, 'utf8'),
    });
    await page.getByTestId('map-col-category').waitFor({ state: 'visible' });
    await page.getByTestId('confirm-mapping-import-btn').click();

    // Non-keyword-coupled prompts so a prompt-switching stub ignoring the HTTP response cannot guess SPEC_A vs SPEC_B
    const goalA = 'Witness layout variant alpha-one (provider-driven workspace)';
    const goalB = 'Witness layout variant beta-two (provider-driven workspace)';

    // Request A -> SPEC_A (note first, no filter, total all rows)
    providerServer.setSpec(SPEC_A);
    await page.getByTestId('goal-prompt-input').fill(goalA);
    await page.getByTestId('generate-appspec-btn').click();
    await page.getByTestId('privacy-receipt-modal').waitFor({ state: 'visible' });
    await page.getByTestId('approve-receipt-btn').click();
    await page.getByTestId('privacy-receipt-modal').waitFor({ state: 'hidden' });

    await page.getByTestId('nav-draft-preview').click();
    const inspectDraftDom = async () => {
      return page.evaluate(() => {
        const ths = Array.from(document.querySelectorAll('[data-testid="review-table"] thead th'))
          .map((el) => (el.textContent || '').trim())
          .filter((t) => t !== 'Select' && t !== 'Revision & Save');
        const filterSelect = document.querySelector(
          '[data-testid="category-filter"], [data-testid="status-filter"], .review-toolbar select',
        );
        const filterLabelEl = filterSelect
          ? document.querySelector(`label[for="${filterSelect.id}"]`) || filterSelect.closest('.review-toolbar-group')?.querySelector('label')
          : null;
        const footerEl = document.querySelector('[data-testid="totals-footer"]');
        return {
          columns: ths,
          hasFilter: Boolean(filterSelect),
          filterLabel: filterLabelEl ? (filterLabelEl.textContent || '').trim() : null,
          footerText: footerEl ? (footerEl.innerText || footerEl.textContent || '').replace(/\s+/g, ' ').trim() : '',
        };
      });
    };
    const obsA = await inspectDraftDom();

    // Request B -> SPEC_B (category first, status filter, filtered total)
    await page.getByTestId('nav-create-spreadsheet').click();
    providerServer.setSpec(SPEC_B);
    await page.getByTestId('goal-prompt-input').fill(goalB);
    await page.getByTestId('generate-appspec-btn').click();
    await page.getByTestId('privacy-receipt-modal').waitFor({ state: 'visible' });
    await page.getByTestId('approve-receipt-btn').click();
    await page.getByTestId('privacy-receipt-modal').waitFor({ state: 'hidden' });

    await page.getByTestId('nav-draft-preview').click();
    const obsB = await inspectDraftDom();

    const requests = providerServer.getRequests();
    const serializeReqBody = (req) => (typeof req?.body === 'string' ? req.body : JSON.stringify(req?.body ?? ''));
    const extractRealRowsIncluded = (req) => {
      const body = req?.body;
      if (!body || typeof body !== 'object') return null;
      if (typeof body.realRowsIncluded === 'number') return body.realRowsIncluded;
      if (Array.isArray(body.messages)) {
        for (const msg of body.messages) {
          if (typeof msg?.content === 'string') {
            try {
              const inner = JSON.parse(msg.content);
              if (typeof inner?.realRowsIncluded === 'number') return inner.realRowsIncluded;
            } catch {
              // ignore non-JSON message content
            }
          }
        }
      }
      return null;
    };

    const req0BodyText = requests[0] ? serializeReqBody(requests[0]) : '';
    const req1BodyText = requests[1] ? serializeReqBody(requests[1]) : '';
    const leakedCanaryTokens = canaryTokens.filter((tok) => req0BodyText.includes(tok) || req1BodyText.includes(tok));
    const req0RealRows = extractRealRowsIncluded(requests[0]);
    const req1RealRows = extractRealRowsIncluded(requests[1]);

    const mismatches = [];
    if (requests.length !== 2) {
      mismatches.push(`Expected 2 HTTP double requests, observed ${requests.length}`);
    } else {
      if (!req0BodyText.includes(goalA) || req0BodyText.includes(goalB)) {
        mismatches.push('Outbound HTTP payload 0 did not carry distinct Request A goal prompt');
      }
      if (!req1BodyText.includes(goalB) || req1BodyText.includes(goalA)) {
        mismatches.push('Outbound HTTP payload 1 did not carry distinct Request B goal prompt');
      }
      if (leakedCanaryTokens.length > 0) {
        mismatches.push(`Outbound HTTP payload leaked real CSV row canary token(s): ${JSON.stringify(leakedCanaryTokens)}`);
      }
      if ((req0RealRows !== null && req0RealRows !== 0) || (req1RealRows !== null && req1RealRows !== 0)) {
        mismatches.push(`Outbound HTTP payload reported non-zero realRowsIncluded: [${req0RealRows}, ${req1RealRows}]`);
      }
    }
    const expectedColsA = ['Note', 'Status', 'Amount', 'Category'];
    if (JSON.stringify(obsA.columns) !== JSON.stringify(expectedColsA)) {
      mismatches.push(`Spec A columns mismatch: expected ${JSON.stringify(expectedColsA)}, observed ${JSON.stringify(obsA.columns)}`);
    }
    if (obsA.hasFilter !== false) {
      mismatches.push(`Spec A filter presence mismatch: expected false, observed ${obsA.hasFilter} (label=${obsA.filterLabel})`);
    }
    if (!obsA.footerText.startsWith('Total (all')) {
      mismatches.push(`Spec A footer scope mismatch: expected prefix "Total (all", observed ${JSON.stringify(obsA.footerText)}`);
    }
    const expectedColsB = ['Category', 'Amount', 'Status', 'Note'];
    if (JSON.stringify(obsB.columns) !== JSON.stringify(expectedColsB)) {
      mismatches.push(`Spec B columns mismatch: expected ${JSON.stringify(expectedColsB)}, observed ${JSON.stringify(obsB.columns)}`);
    }
    if (obsB.hasFilter !== true || !(obsB.filterLabel || '').toLowerCase().includes('status')) {
      mismatches.push(`Spec B status filter mismatch: expected hasFilter=true with "Status" label, observed hasFilter=${obsB.hasFilter}, label=${JSON.stringify(obsB.filterLabel)}`);
    }
    if (!obsB.footerText.startsWith('Filtered Total')) {
      mismatches.push(`Spec B footer scope mismatch: expected prefix "Filtered Total", observed ${JSON.stringify(obsB.footerText)}`);
    }
    if (JSON.stringify(obsA) === JSON.stringify(obsB)) {
      mismatches.push('Request A and Request B produced identical preview DOM behaviors');
    }

    return {
      id: 'W1_GENERATE_DISTINCT_BEHAVIORS',
      claimedUiOutcome: 'Both requests reported privacy receipt approval and rendered Draft Preview successfully',
      expected: {
        requestA: { goal: goalA, columns: expectedColsA, hasFilter: false, footerPrefix: 'Total (all' },
        requestB: { goal: goalB, columns: expectedColsB, hasFilter: true, filterLabelIncludes: 'Status', footerPrefix: 'Filtered Total' },
        realRowsIncluded: 0,
        leakedCanaryTokensCount: 0,
        distinctPreviews: true,
      },
      observed: {
        providerRequestsRecorded: requests.length,
        outboundPayloadChecks: {
          req0HasGoalA: req0BodyText.includes(goalA),
          req1HasGoalB: req1BodyText.includes(goalB),
          req0RealRowsIncluded: req0RealRows,
          req1RealRowsIncluded: req1RealRows,
          leakedCanaryTokens,
        },
        requestA: obsA,
        requestB: obsB,
      },
      mismatches,
      passed: mismatches.length === 0,
      durationMs: Date.now() - t0,
    };
  } finally {
    await context.close();
    await providerServer.stop();
  }
}

async function runWitness2(browser, studioServer, workDir) {
  const t0 = Date.now();
  const w2Root = path.join(workDir, 'w2');
  const dataRoot = path.join(w2Root, 'data_root');
  const homeDir = path.join(w2Root, 'home');
  const appsDir = path.join(homeDir, 'Applications');
  fs.mkdirSync(dataRoot, { recursive: true });
  fs.mkdirSync(appsDir, { recursive: true });
  fs.mkdirSync(path.join(homeDir, 'Library', 'Application Support'), { recursive: true });

  const { context, page } = await createIsolatedContext(browser, [studioServer.port]);
  let claimedInstallId = null;
  try {
    await page.goto(studioServer.url, { waitUntil: 'networkidle' });
    await page.getByTestId('nav-install').click();
    await page.getByTestId('install-name-input').fill('Witness Ledger App');
    await page.getByTestId('sign-install-btn').click();

    const statusBanner = page.locator('main [role="status"], main [role="alert"]').first();
    await statusBanner.waitFor({ state: 'visible' });
    const installBannerText = (await statusBanner.innerText()).trim();
    const idMatch = installBannerText.match(/\(([0-9a-f]{8}-[0-9a-f-]{12,})\)/i);
    claimedInstallId = idMatch ? idMatch[1] : null;

    await page.getByTestId('open-installed-app-btn').click();
    const afterOpenText = await page.evaluate(() => {
      const status = document.querySelector('[role="status"]')?.textContent?.trim() || '';
      const heading = document.querySelector('h1')?.textContent?.trim() || '';
      return { status, heading };
    });

    const registryPath = path.join(dataRoot, 'registry.sqlite');
    let registryRes = { exists: false, rows: [] };
    if (claimedInstallId) {
      registryRes = querySqliteReadOnly(
        registryPath,
        'SELECT install_id, display_name, active_digest, install_state FROM installs WHERE install_id = ?',
        [claimedInstallId],
      );
    } else {
      registryRes = querySqliteReadOnly(
        registryPath,
        'SELECT install_id, display_name, active_digest, install_state FROM installs',
        [],
      );
    }

    const activeRow = registryRes.rows[0] || null;
    const activeDigest = activeRow?.active_digest || null;
    const appSqlitePath = claimedInstallId ? path.join(dataRoot, 'apps', claimedInstallId, 'data', 'app.sqlite') : null;
    const sigPath =
      claimedInstallId && activeDigest
        ? path.join(dataRoot, 'apps', claimedInstallId, 'versions', activeDigest, 'META-INF', 'signature.ed25519')
        : null;

    const appSqliteExists = appSqlitePath ? fs.existsSync(appSqlitePath) : false;
    const signatureExists = sigPath ? fs.existsSync(sigPath) : false;
    const bundles = listLauncherBundlesWithInstallId(appsDir, w2Root);
    const matchingBundles = bundles.filter((b) => claimedInstallId && b.installId === claimedInstallId && b.launcherExecutable);
    const guestProcesses = findGuestProcesses(claimedInstallId);

    const symbolicRegistryPath = `<work_dir>/${path.relative(w2Root, registryPath)}`;
    const symbolicAppSqlitePath = appSqlitePath
      ? `<work_dir>/${path.relative(w2Root, appSqlitePath)}`
      : '<work_dir>/data_root/apps/<installId>/data/app.sqlite';
    const symbolicAppsDir = `<work_dir>/${path.relative(w2Root, appsDir)}`;

    const mismatches = [];
    if (!claimedInstallId) {
      mismatches.push(`Could not extract claimed installId from install status banner: ${JSON.stringify(installBannerText)}`);
    }
    if (!registryRes.exists) {
      mismatches.push(`Registry SQLite missing at ${symbolicRegistryPath}`);
    } else if (!activeRow || activeRow.install_state !== 'ACTIVE' || !activeRow.active_digest) {
      mismatches.push(`Install ${claimedInstallId} missing or not ACTIVE in registry.sqlite (rows=${JSON.stringify(registryRes.rows)})`);
    }
    if (!appSqliteExists) {
      mismatches.push(`Per-app SQLite missing at ${symbolicAppSqlitePath}`);
    }
    if (!signatureExists) {
      mismatches.push(`Signed package META-INF/signature.ed25519 missing (activeDigest=${activeDigest})`);
    }
    if (matchingBundles.length === 0) {
      mismatches.push(`No executable .app launcher bundle found in ${symbolicAppsDir} with AntropicInstallId=${claimedInstallId}`);
    }
    if (guestProcesses.length === 0) {
      mismatches.push(`No antropic-desktop --mode guest --install-id ${claimedInstallId} OS process running`);
    }

    return {
      id: 'W2_INSTALL_AND_OPEN_REAL_COMMIT',
      claimedUiOutcome: {
        installBannerText,
        claimedInstallId,
        afterOpenHeading: afterOpenText.heading,
        afterOpenStatus: afterOpenText.status,
      },
      expected: {
        registryExists: true,
        registryInstallActive: true,
        appSqliteExists: true,
        signatureExists: true,
        matchingExecutableBundleCount: 1,
        guestProcessCountMin: 1,
      },
      observed: {
        registryExists: registryRes.exists,
        registryRows: registryRes.rows,
        appSqliteExists,
        signatureExists,
        launcherBundles: bundles,
        launcherBundlesCount: bundles.length,
        guestProcesses,
        guestProcessesCount: guestProcesses.length,
      },
      mismatches,
      passed: mismatches.length === 0,
      durationMs: Date.now() - t0,
    };
  } finally {
    await terminateGuestProcesses(claimedInstallId);
    await context.close();
  }
}

async function runWitness3(browser, studioServer, workDir) {
  const t0 = Date.now();
  const installerBin = resolveExecutable([
    process.env.ANTROPIC_INSTALLER_CLI,
    path.join(REPO_ROOT, 'target/debug/antropic-installer'),
    path.join(REPO_ROOT, 'target/release/antropic-installer'),
  ]);
  const brokerBin = resolveExecutable([
    process.env.ANTROPIC_BROKER_CLI,
    path.join(REPO_ROOT, 'target/debug/antropic-broker'),
    path.join(REPO_ROOT, 'target/release/antropic-broker'),
  ]);
  if (!installerBin || !brokerBin) {
    const err = new Error(`SUT_MISSING: antropic-installer (${installerBin}) or antropic-broker (${brokerBin}) missing`);
    err.exitCode = EXIT_INCONCLUSIVE;
    throw err;
  }

  const pkgV1 = path.join(REPO_ROOT, 'templates/csv-review/dist/csv-review-1.0.0.deskpkg');
  const pkgV2 = path.join(REPO_ROOT, 'templates/csv-review/dist/csv-review-1.1.0.deskpkg');
  const goldenCsv = path.join(REPO_ROOT, 'eval/fixtures/csv/golden_3rows.csv');

  const w3Root = path.join(workDir, 'w3');
  const dataRoot = path.join(w3Root, 'data_root');
  const homeDir = path.join(w3Root, 'home');
  const appsDir = path.join(homeDir, 'Applications');
  const tmpDir = path.join(w3Root, 'tmp');
  fs.mkdirSync(dataRoot, { recursive: true });
  fs.mkdirSync(appsDir, { recursive: true });
  fs.mkdirSync(path.join(homeDir, 'Library', 'Application Support'), { recursive: true });
  fs.mkdirSync(tmpDir, { recursive: true });

  const cliEnv = {
    ...process.env,
    HOME: homeDir,
    ANTROPIC_DATA_ROOT: dataRoot,
    TMPDIR: tmpDir,
  };

  // 1. Seed v1
  const installOutPath = path.join(tmpDir, 'install_v1.json');
  execFileSync(
    installerBin,
    [
      '--data-root',
      dataRoot,
      '--out-json',
      installOutPath,
      'install',
      '--package',
      pkgV1,
      '--approve',
      '--applications-dir',
      appsDir,
    ],
    { env: cliEnv, encoding: 'utf8' },
  );
  const installJson = JSON.parse(fs.readFileSync(installOutPath, 'utf8'));
  const installId = installJson.installId || installJson.install_id;
  if (!installId) {
    throw new Error(`Failed to extract installId from ${installOutPath}: ${JSON.stringify(installJson)}`);
  }

  const statusV1 = JSON.parse(
    execFileSync(installerBin, ['--data-root', dataRoot, 'status', '--install-id', installId], {
      env: cliEnv,
      encoding: 'utf8',
    }),
  );
  const v1Digest = statusV1.activeDigest;

  // 2. Import 3 rows
  execFileSync(
    brokerBin,
    ['--data-root', dataRoot, 'files-import', '--install-id', installId, '--file', goldenCsv],
    { env: cliEnv, encoding: 'utf8' },
  );

  // 3. Update to v2
  execFileSync(
    installerBin,
    ['--data-root', dataRoot, 'update', '--install-id', installId, '--package', pkgV2, '--approve'],
    { env: cliEnv, encoding: 'utf8' },
  );
  const statusV2 = JSON.parse(
    execFileSync(installerBin, ['--data-root', dataRoot, 'status', '--install-id', installId], {
      env: cliEnv,
      encoding: 'utf8',
    }),
  );
  const v2Digest = statusV2.activeDigest;
  if (!v1Digest || !v2Digest || v1Digest === v2Digest) {
    throw new Error(`Expected distinct v1Digest (${v1Digest}) and v2Digest (${v2Digest})`);
  }

  // 4. Commit post-update write with random token
  const noteToken = `WITNESS_POST_UPDATE_${crypto.randomBytes(6).toString('hex')}`;
  execFileSync(
    brokerBin,
    [
      '--data-root',
      dataRoot,
      'records-update',
      '--install-id',
      installId,
      '--id',
      'A1',
      '--expected-revision',
      '0',
      '--note',
      noteToken,
      '--operation-id',
      'witness-rb-1',
    ],
    { env: cliEnv, encoding: 'utf8' },
  );

  const registryPath = path.join(dataRoot, 'registry.sqlite');
  const appDbPath = path.join(dataRoot, 'apps', installId, 'data', 'app.sqlite');

  const snapDb = () => {
    const reg = querySqliteReadOnly(registryPath, 'SELECT active_digest, previous_digest, active_version FROM installs WHERE install_id = ?', [installId]);
    const rec = querySqliteReadOnly(appDbPath, 'SELECT reviewer_note, revision FROM records WHERE id = ?', ['A1']);
    const cnt = querySqliteReadOnly(appDbPath, 'SELECT COUNT(*) AS cnt FROM records', []);
    const mut = querySqliteReadOnly(appDbPath, 'SELECT COALESCE(MAX(seq), 0) AS max_seq FROM mutations', []);
    return {
      activeDigest: reg.rows[0]?.active_digest ?? null,
      previousDigest: reg.rows[0]?.previous_digest ?? null,
      activeVersion: reg.rows[0]?.active_version ?? null,
      note: rec.rows[0]?.reviewer_note ?? null,
      revision: rec.rows[0]?.revision ?? null,
      rowCount: cnt.rows[0]?.cnt ?? null,
      watermark: mut.rows[0]?.max_seq ?? null,
    };
  };

  const before = snapDb();
  if (before.activeDigest !== v2Digest || before.note !== noteToken || before.revision !== 1 || before.rowCount !== 3) {
    throw new Error(`Pre-rollback snapshot invalid: ${JSON.stringify({ before, v2Digest, noteToken })}`);
  }

  // 5. Drive Studio Screen 7 rollback-v1-btn (select seeded installId if switcher exposes it)
  const { context, page } = await createIsolatedContext(browser, [studioServer.port]);
  let claimedStatusText = '';
  try {
    await page.goto(studioServer.url, { waitUntil: 'networkidle' });

    const selectSeededInstallIfPresent = async (selector) => {
      const selectEl = page.locator(selector).first();
      if ((await selectEl.count()) > 0) {
        const hasOption = (await selectEl.locator(`option[value="${installId}"]`).count()) > 0;
        if (hasOption) {
          await selectEl.selectOption(installId);
          return true;
        }
      }
      return false;
    };

    await page.getByTestId('nav-installed-app').click();
    await selectSeededInstallIfPresent('#installed-app-switcher');

    await page.getByTestId('nav-history-recovery').click();
    await selectSeededInstallIfPresent('#recovery-app-switcher, #installed-app-switcher, select[data-testid="recovery-app-switcher"]');

    const statusLocator = page.locator('section[aria-label="Bounded Update and Rollback"] [role="status"]');
    await statusLocator.waitFor({ state: 'visible' });
    const beforeStatus = (await statusLocator.innerText()).trim();

    await page.getByTestId('rollback-v1-btn').click();
    await page
      .waitForFunction(
        (prev) => {
          const el = document.querySelector('section[aria-label="Bounded Update and Rollback"] [role="status"]');
          if (!el) return false;
          const text = (el.textContent || '').trim();
          return text.length > 0 && text !== prev;
        },
        beforeStatus,
        { timeout: 2500 },
      )
      .catch(() => {});
    claimedStatusText = (await statusLocator.innerText()).trim();
  } finally {
    await context.close();
  }

  // 6. Post-rollback external read-only observer snapshot
  const after = snapDb();

  const mismatches = [];
  if (after.activeDigest !== v1Digest) {
    mismatches.push(`Registry active_digest did not revert to v1Digest: expected ${v1Digest}, observed ${after.activeDigest} (pre-rollback was ${before.activeDigest})`);
  }
  if (after.note !== noteToken) {
    mismatches.push(`Post-update note lost after rollback: expected ${noteToken}, observed ${after.note}`);
  }
  if (after.revision !== 1) {
    mismatches.push(`Post-update row revision mismatch: expected 1, observed ${after.revision}`);
  }
  if (after.rowCount !== 3) {
    mismatches.push(`Row count mismatch after rollback: expected 3, observed ${after.rowCount}`);
  }
  if ((after.watermark ?? 0) < (before.watermark ?? 0)) {
    mismatches.push(`Mutation watermark regressed: before=${before.watermark}, after=${after.watermark}`);
  }

  return {
    id: 'W3_ROLLBACK_PRESERVES_POST_UPDATE_WRITE',
    claimedUiOutcome: claimedStatusText,
    expected: {
      installId,
      v1Digest,
      v2Digest,
      observedActiveDigest: v1Digest,
      noteAfter: noteToken,
      revisionAfter: 1,
      rowCountAfter: 3,
      watermarkAfterMin: before.watermark,
    },
    observed: {
      before,
      after,
    },
    mismatches,
    passed: mismatches.length === 0,
    durationMs: Date.now() - t0,
  };
}

async function main() {
  const opts = parseArgs(process.argv);
  const studioDist = path.join(REPO_ROOT, 'apps', 'studio', 'dist');
  const tmpBase = path.join(REPO_ROOT, 'artifacts', 'runs');
  fs.mkdirSync(tmpBase, { recursive: true });
  const workDir = fs.mkdtempSync(path.join(tmpBase, '.witness-tmp-'));

  let studioServer = null;
  let browser = null;
  const witnesses = [];
  let fatalError = null;

  try {
    const launched = await launchPlaywrightWebKit();
    browser = launched.browser;
    studioServer = startStaticStudioServer(studioDist);
    const studioAddr = await studioServer.start();

    witnesses.push(await runWitness1(browser, studioAddr));
    witnesses.push(await runWitness2(browser, studioAddr, workDir));
    witnesses.push(await runWitness3(browser, studioAddr, workDir));
  } catch (err) {
    fatalError = err;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    if (studioServer) {
      await studioServer.stop().catch(() => {});
    }
    if (!opts.keepTmp) {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }

  if (fatalError) {
    console.error(`[witness:pkg-a] FATAL: ${fatalError.stack || fatalError.message}`);
    process.exit(fatalError.exitCode || (fatalError.e2eStatus === 'INCONCLUSIVE' ? EXIT_INCONCLUSIVE : EXIT_FAIL));
  }

  const allPassed = witnesses.every((w) => w.passed);
  const allFailedWithMismatches = witnesses.every((w) => !w.passed && Array.isArray(w.mismatches) && w.mismatches.length > 0);
  const overallPassed = opts.expectBaselineFail ? allFailedWithMismatches : allPassed;

  const report = {
    schemaVersion: 1,
    gitCommit: getGitCommit(),
    timestampUtc: new Date().toISOString(),
    expectBaselineFail: opts.expectBaselineFail,
    allWitnessesPassed: allPassed,
    allWitnessesFailedBaselineAsExpected: allFailedWithMismatches,
    overallPassed,
    witnesses,
  };

  if (opts.jsonOut) {
    const absOut = path.isAbsolute(opts.jsonOut) ? opts.jsonOut : path.join(REPO_ROOT, opts.jsonOut);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  for (const w of witnesses) {
    const status = w.passed ? 'PASS' : 'FAIL';
    console.log(`[${status}] ${w.id} (${w.durationMs}ms) — mismatches=${w.mismatches.length}`);
    for (const m of w.mismatches) {
      console.log(`  - ${m}`);
    }
  }
  console.log(
    `Summary: expectBaselineFail=${opts.expectBaselineFail}, overallPassed=${overallPassed} (${witnesses.filter((w) => w.passed).length}/${witnesses.length} passed)`,
  );

  process.exit(overallPassed ? EXIT_PASS : EXIT_FAIL);
}

main();
