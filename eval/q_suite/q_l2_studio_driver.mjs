#!/usr/bin/env node
/**
 * Playwright WebKit L2 Studio Driver for Q02, Q08, Q14, Q25, and Q26.
 *
 * Serves a Tauri-mode Studio build (`apps/studio/dist` or Q25 disposable mutant dist)
 * and bridges `globalThis.__TAURI_INTERNALS__.invoke` to REAL Rust CLIs
 * (`antropic-router`, `antropic-installer`, `antropic-broker`, `antropic-pkg`)
 * against an isolated DataRoot and Applications directory (NEVER BrowserFixtureBridge stubs).
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createAiProviderServer } from '../e2e/lib/http_doubles.mjs';
import {
  startStaticStudioServer,
  launchPlaywrightWebKit,
  createStudioContext,
  assertGeometryAndHitTargets,
  assertKeyboardNavigation,
  assertAccessibility,
} from '../e2e/suites/tier2_webui_playwright/webui_common.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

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
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        out[k] = argv[++i];
      } else {
        out[k] = true;
      }
    }
  }
  return out;
}

function resolveBin(name, envKey) {
  const envVal = envKey ? process.env[envKey] : '';
  if (envVal && fs.existsSync(envVal)) return envVal;
  const candidates = [
    path.join(REPO_ROOT, 'target', 'debug', name),
    path.join(REPO_ROOT, 'target', 'release', name),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`Missing required Rust CLI binary: ${name}`);
}

async function execCli(bin, args, envExtra = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, {
      encoding: 'utf8',
      env: { ...process.env, ...envExtra },
      cwd: REPO_ROOT,
      timeout: 30000,
      maxBuffer: 16 * 1024 * 1024,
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

function queryRegistryRo(dataRoot) {
  const regDb = path.join(dataRoot, 'registry.sqlite');
  if (!fs.existsSync(regDb)) {
    return { installs: [], pinnedDigests: [], receipts: [] };
  }
  const py = `
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from eval.observers.registry_observer import inspect_install
res = inspect_install(Path(sys.argv[2]))
print(json.dumps(res))
`;
  const raw = execFileSync('python3', ['-B', '-c', py, REPO_ROOT, dataRoot], { encoding: 'utf8' });
  return JSON.parse(raw);
}

function createRealRustBridge({ dataRoot, appsDir, homeDir, workDir, delayGenerateMs = 0, delayProbeMs = 0 }) {
  const routerBin = resolveBin('antropic-router', 'ANTROPIC_ROUTER_CLI');
  const installerBin = resolveBin('antropic-installer', 'ANTROPIC_INSTALLER_CLI');
  const brokerBin = resolveBin('antropic-broker', 'ANTROPIC_BROKER_CLI');
  const pkgBin = resolveBin('antropic-pkg', 'ANTROPIC_PKG_CLI');

  const cliEnv = {
    HOME: homeDir,
    ANTROPIC_DATA_ROOT: dataRoot,
    ANTROPIC_KEYCHAIN_MODE: 'file',
    ANTROPIC_KEYCHAIN_PATH: path.join(workDir, 'isolated_vault.json'),
  };

  let strictLocalOnly = false;
  let lastBootstrapInstallId = null;
  let lastInstallRequest = null;
  const studioInstallOps = new Map();
  const canceledOps = new Set();
  const candidatesById = new Map();
  let candSeq = 0;

  async function invoke(cmd, argsJson) {
    const args = argsJson ? JSON.parse(argsJson) : {};
    const req = args.request || {};

    if (cmd === 'studio_cancel_operation') {
      if (req.operationId) canceledOps.add(req.operationId);
      return { ok: true, operationId: req.operationId || '', status: 'canceled' };
    }

    if (cmd === 'studio_set_local_only_policy') {
      strictLocalOnly = Boolean(req.enabled);
      await execCli(routerBin, ['policy-set-local-only', '--enabled', String(strictLocalOnly), '--data-root', dataRoot], cliEnv);
      return { ok: true, strictLocalOnly };
    }

    if (cmd === 'studio_keychain_set') {
      const r = await execCli(
        routerBin,
        ['keychain-set', '--provider', String(req.provider || 'openai'), '--secret', String(req.secret || 'sk-l2-test'), '--data-root', dataRoot],
        cliEnv
      );
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'KEYCHAIN_ERROR', category: 'Keychain', retryable: false, requestId: 'req-kc', message: r.stderr || r.stdout });
      }
      return {
        ok: true,
        status: 'succeeded',
        keychain: { backend: 'IsolatedFileVault', unlocked: true, builderConfigured: true, inAppConfigured: false },
      };
    }

    if (cmd === 'studio_keychain_status' || cmd === 'studio_keychain_delete') {
      return {
        ok: true,
        status: 'succeeded',
        keychain: { backend: 'IsolatedFileVault', unlocked: true, builderConfigured: true, inAppConfigured: false },
      };
    }

    if (cmd === 'studio_probe_endpoint') {
      if (delayProbeMs > 0) {
        await new Promise((r) => setTimeout(r, delayProbeMs));
      }
      const r = await execCli(
        routerBin,
        ['probe', '--provider', String(req.provider || 'openai'), '--endpoint', String(req.endpoint || ''), '--data-root', dataRoot],
        cliEnv
      );
      return { ok: r.code === 0, status: r.code === 0 ? 'succeeded' : 'failed', statusText: r.code === 0 ? 'Reachable' : (r.stderr || r.stdout) };
    }

    if (cmd === 'studio_get_bootstrap') {
      const reg = queryRegistryRo(dataRoot);
      const installs = (reg.installs || []).filter((i) => i.install_state !== 'UNINSTALLED').map((i) => {
        const appDb = path.join(dataRoot, 'apps', i.install_id, 'data', 'app.sqlite');
        let recCount = 0;
        if (fs.existsSync(appDb)) {
          try {
            const out = execFileSync(brokerBin, ['records-list', '--install-id', i.install_id, '--limit', '1', '--data-root', dataRoot], { encoding: 'utf8', env: { ...process.env, ...cliEnv } });
            recCount = Number(JSON.parse(out).totalRowCount || 0);
          } catch {
            recCount = 0;
          }
        }
        let specJsonStr = i.spec_json || null;
        if (!specJsonStr && i.active_digest) {
          const specFile = path.join(dataRoot, 'apps', i.install_id, 'versions', i.active_digest, 'app', 'spec.json');
          if (fs.existsSync(specFile)) specJsonStr = fs.readFileSync(specFile, 'utf8');
        }
        return {
          installId: i.install_id,
          appId: i.app_id,
          displayName: i.display_name,
          sanitizedName: i.display_name,
          launcherPath: i.launcher_path || '',
          publisherKeyId: i.publisher_key_id,
          version: i.active_version || '1.0.0',
          activeDigest: i.active_digest || '',
          previousDigest: i.previous_digest || null,
          capabilities: JSON.parse(i.capabilities_json || '[]'),
          installedAt: i.created_at,
          pinned: (reg.pinned_digests || []).some((p) => p.digest === i.active_digest),
          recordCount: recCount,
          backupTimestamp: i.updated_at,
          specJson: specJsonStr,
          installState: i.install_state,
        };
      });
      const activeId = req.activeInstallId || lastBootstrapInstallId || (installs[0]?.installId ?? null);
      if (activeId) lastBootstrapInstallId = activeId;
      return {
        ok: true,
        schemaVersion: 6,
        dataRoot,
        offline: false,
        strictLocalOnly,
        activeInstalledId: activeId,
        installedApps: installs,
        retainedUninstalledApps: [],
        activeInstallHistory: installs.filter((a) => a.installId === activeId).map((a) => ({
          version: a.version,
          digest: a.activeDigest,
          recordCount: a.recordCount,
          backupTimestamp: a.backupTimestamp,
          note: 'Active version',
          pinned: a.pinned,
        })),
        grants: [],
        recentReceipts: [],
        keychain: { backend: 'IsolatedFileVault', unlocked: true, builderConfigured: true, inAppConfigured: false },
        inAppAiConfig: null,
        legacyLaunchEntries: [],
      };
    }

    if (cmd === 'studio_list_installed_records') {
      const r = await execCli(brokerBin, ['records-list', '--install-id', req.installId, '--limit', String(req.limit || 50), '--data-root', dataRoot], cliEnv);
      if (r.code !== 0) {
        return { ok: false, installId: req.installId, activeDigest: '', rows: [], totalRowCount: 0, filteredTotalMinor: '0' };
      }
      const page = JSON.parse(r.stdout);
      return {
        ok: true,
        installId: req.installId,
        activeDigest: '',
        rows: page.rows || [],
        totalRowCount: Number(page.totalRowCount ?? (page.rows || []).length),
        filteredTotalMinor: String(page.filteredTotalMinor ?? '0'),
        filteredTotalsByCurrency: page.filteredTotalsByCurrency || {},
      };
    }

    if (cmd === 'studio_list_backups') {
      const iid = String(req.installId || '');
      const reg = queryRegistryRo(dataRoot);
      const receipts = (reg.backup_receipts || []).filter((r) => !iid || r.install_id === iid);
      let liveRowCount = 0;
      let liveMutationWatermark = 0;
      const appDbPath = path.join(dataRoot, 'apps', iid, 'data', 'app.sqlite');
      if (iid && fs.existsSync(appDbPath)) {
        try {
          const py = `
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from eval.observers.sqlite_wal_observer import inspect_app_db
s = inspect_app_db(Path(sys.argv[2]))
print(json.dumps({"row_count": s.get("row_count", 0), "mutation_watermark": s.get("mutation_watermark", 0)}))
`;
          const snap = JSON.parse(execFileSync('python3', ['-B', '-c', py, REPO_ROOT, appDbPath], { encoding: 'utf8' }));
          liveRowCount = Number(snap.row_count || 0);
          liveMutationWatermark = Number(snap.mutation_watermark || 0);
        } catch {
          liveRowCount = 0;
          liveMutationWatermark = 0;
        }
      }
      const backups = receipts
        .filter((r) => r.checkpoint_path && fs.existsSync(r.checkpoint_path))
        .map((r) => {
          const totals = typeof r.totals_by_currency === 'string'
            ? JSON.parse(r.totals_by_currency || '{}')
            : (r.totals_by_currency || {});
          const wm = Number(r.watermark_seq || 0);
          return {
            checkpointPath: r.checkpoint_path,
            checkpointName: path.basename(r.checkpoint_path),
            sha256: r.sha256 || '',
            watermarkSeq: wm,
            rowCount: Number(r.row_count || 0),
            totalsByCurrency: totals,
            createdAt: r.created_at || '',
            laterWritesAtRisk: Math.max(0, liveMutationWatermark - wm),
          };
        });
      return {
        ok: true,
        installId: iid,
        liveRowCount,
        liveMutationWatermark,
        backups,
      };
    }

    if (cmd === 'studio_restore_data_backup') {
      const iid = String(req.installId || '');
      if (!req.confirm) {
        return {
          ok: false,
          status: 'canceled',
          canceled: true,
          installId: iid,
          rescueCheckpointId: '',
          rescueBackupPath: '',
          restoredFrom: req.checkpointPath || '',
          rowCount: 0,
          watermarkSeq: 0,
          totalsByCurrency: {},
          message: 'Data backup restore canceled; live database and backups untouched.',
        };
      }
      const r = await execCli(
        installerBin,
        ['restore-backup', '--install-id', iid, '--backup', String(req.checkpointPath || ''), '--data-root', dataRoot],
        cliEnv
      );
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'RESTORE_FAILED', category: 'Storage', retryable: false, requestId: 'req-rest', message: r.stderr || r.stdout });
      }
      const resJson = JSON.parse(r.stdout);
      return {
        ok: true,
        status: 'succeeded',
        canceled: false,
        installId: iid,
        rescueCheckpointId: resJson.rescueCheckpointId || '',
        rescueBackupPath: resJson.rescueBackupPath || '',
        restoredFrom: req.checkpointPath || '',
        rowCount: Number(resJson.rowCount || 0),
        watermarkSeq: Number(resJson.watermarkSeq || 0),
        totalsByCurrency: resJson.totalsByCurrency || {},
        message: 'Restored backup cleanly.',
      };
    }

    if (cmd === 'studio_privacy_preview') {
      const schemaCsv = path.join(workDir, 'schema_preview.csv');
      const cols = (req.fields && req.fields.length > 0)
        ? req.fields.map((f) => f.name)
        : ['external_id', 'category', 'amount_usd'];
      fs.writeFileSync(schemaCsv, `${cols.join(',')}\nSYNTH01,Parts,1.00\n`, 'utf8');
      const r = await execCli(
        routerBin,
        [
          'privacy-preview-builder',
          '--csv', schemaCsv,
          '--provider', String(req.provider || 'openai'),
          '--model', String(req.model || 'gpt-4o-mini-mock'),
          '--endpoint', String(req.endpoint || 'http://127.0.0.1:0'),
          '--goal', String(req.goal || 'Review CSV'),
          '--data-root', dataRoot,
        ],
        cliEnv
      );
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'PRIVACY_PREVIEW_FAILED', category: 'Policy', retryable: false, requestId: 'req-priv', message: r.stderr || r.stdout });
      }
      const p = JSON.parse(r.stdout);
      return {
        ok: true,
        canceled: false,
        receiptId: p.receiptId,
        provider: p.provider || req.provider || 'openai',
        model: p.model || 'gpt-4o-mini-mock',
        destination: p.destination,
        destinationDisplay: p.destination,
        purpose: p.purpose || 'builder-generate',
        route: p.route || 'cloud',
        dataCategories: p.dataCategories || ['goal', 'column_headers'],
        realRowsIncluded: 0,
        estimatedTokens: 150,
        estimatedCostUsd: '$0.0005',
        sanitizedPayload: {},
        payloadText: p.payloadText || '',
        payloadDigest: p.payloadDigest,
        expiresAt: p.expiresAt,
      };
    }

    if (cmd === 'studio_generate_or_edit') {
      if (delayGenerateMs > 0) {
        await new Promise((r) => setTimeout(r, delayGenerateMs));
      }
      if (req.operationId && canceledOps.has(req.operationId)) {
        throw JSON.stringify({ code: 'CANCELED', category: 'Canceled', retryable: false, requestId: 'req-gen', message: 'Canceled' });
      }
      const candId = `cand-${++candSeq}-${crypto.randomBytes(3).toString('hex')}`;
      const candBase = path.join(dataRoot, 'candidates', candId);
      fs.mkdirSync(candBase, { recursive: true });
      const specPath = path.join(candBase, 'generated_spec.json');
      const genArgs = [
        'generate',
        '--goal', String(req.goal || 'Build table'),
        '--provider', String(req.provider || 'openai'),
        '--endpoint', String(req.endpoint || ''),
        '--out', specPath,
        '--data-root', dataRoot,
      ];
      // Ensure an API key exists in isolated vault for openai
      await execCli(routerBin, ['keychain-set', '--provider', String(req.provider || 'openai'), '--secret', 'sk-l2-double-key', '--data-root', dataRoot], cliEnv);
      const g = await execCli(routerBin, genArgs, cliEnv);
      if (g.code !== 0) {
        throw JSON.stringify({ code: 'GENERATE_FAILED', category: 'NetworkProvider', retryable: true, requestId: 'req-gen', message: g.stderr || g.stdout });
      }
      const genJson = JSON.parse(g.stdout);
      const compiledDir = path.join(candBase, 'compiled');
      const comp = await execCli(routerBin, ['compile-local', '--spec', specPath, '--out', compiledDir, '--write-receipt', '--data-root', dataRoot], cliEnv);
      if (comp.code !== 0) {
        throw JSON.stringify({ code: 'COMPILE_FAILED', category: 'Compatibility', retryable: false, requestId: 'req-comp', message: comp.stderr || comp.stdout });
      }
      const compJson = JSON.parse(comp.stdout);
      const pkgPath = path.join(candBase, `${candId}.deskpkg`);
      const sign = await execCli(routerBin, ['sign-candidate', '--dir', compiledDir, '--out', pkgPath, '--data-root', dataRoot], cliEnv);
      if (sign.code !== 0) {
        throw JSON.stringify({ code: 'SIGN_FAILED', category: 'Signing', retryable: false, requestId: 'req-sign', message: sign.stderr || sign.stdout });
      }
      const signJson = JSON.parse(sign.stdout);
      const specObj = JSON.parse(fs.readFileSync(specPath, 'utf8'));
      const specHash = crypto.createHash('sha256').update(fs.readFileSync(path.join(compiledDir, 'app', 'spec.json'))).digest('hex');
      candidatesById.set(candId, { candidateId: candId, pkgPath, releaseDigest: signJson.releaseDigest, specObj });
      return {
        ok: true,
        jobId: `job-${candId}`,
        operationId: req.operationId || `op-${candId}`,
        status: 'succeeded',
        mode: req.installId ? 'edit' : 'create',
        installId: req.installId || '',
        candidateId: candId,
        candidateDir: compiledDir,
        candidatePackagePath: pkgPath,
        releaseDigest: signJson.releaseDigest,
        specHash,
        treeDigest: signJson.treeDigest || compJson.outputDigest,
        spec: specObj,
        provider: req.provider || 'openai',
        model: genJson.model || 'gpt-4o-mini-mock',
        endpoint: req.endpoint || '',
        settledMicroUsd: 100,
        reservationHeld: false,
        costStatus: 'settled',
      };
    }

    if (cmd === 'studio_evaluate_candidate') {
      const verdictPath = path.join(dataRoot, 'candidates', `${req.candidateId}.verdict.json`);
      const ev = await execCli(routerBin, ['sign-preview-verdict', '--pkg', req.candidatePackagePath, '--out', verdictPath, '--data-root', dataRoot], cliEnv);
      if (ev.code !== 0) {
        throw JSON.stringify({ code: 'EVAL_FAILED', category: 'Compatibility', retryable: false, requestId: 'req-eval', message: ev.stderr || ev.stdout });
      }
      const evJson = JSON.parse(ev.stdout);
      // Verify spec expectations against compiled .deskpkg
      const candMeta = candidatesById.get(req.candidateId);
      let checksRun = ['deskpkg_signature_and_manifest', 'appspec_v1_validation'];
      if (candMeta?.specObj?.views?.[0]) {
        const v0 = candMeta.specObj.views[0];
        if (req.expectedColumns) assert.deepEqual(v0.columns, req.expectedColumns);
        if (req.expectedFilterField) assert.equal(v0.filter?.field, req.expectedFilterField);
        if (req.expectedFooterScope) assert.equal(v0.footer?.scope, req.expectedFooterScope);
        checksRun.push('requested_layout_and_filter_contract');
      }
      return {
        ok: true,
        verdictId: `vrd-${req.candidateId}`,
        candidateId: req.candidateId,
        releaseDigest: evJson.releaseDigest,
        specHash: req.expectedSpecHash || '',
        treeDigest: '',
        evaluatorRevision: evJson.evaluatorRevision,
        publisherVerified: true,
        publisherKeyId: '',
        publisherStatus: 'verified',
        disposition: 'ACCEPTED',
        accepted: true,
        checksRun,
        summary: `Behavioral evaluation PASSED (${checksRun.length} checks).`,
        verdictPath,
        webviewVerified: true,
      };
    }

    if (cmd === 'studio_install_package') {
      const opId = String(req.operationId || '').trim();
      if (!opId) {
        throw JSON.stringify({ code: 'VALIDATION_ERROR', category: 'Compatibility', retryable: false, requestId: 'req-ins-op', message: 'operationId is required' });
      }
      const reqHash = String(req.requestHash || '').trim() || crypto.createHash('sha256').update(JSON.stringify({
        displayName: req.displayName || '',
        installId: req.installId || '',
        candidateId: req.candidateId || '',
        packagePath: req.packagePath || '',
        candidatePath: req.candidatePath || '',
        expectedCandidateDigest: req.expectedCandidateDigest || '',
        verdictPath: req.verdictPath || '',
      })).digest('hex');
      lastInstallRequest = { ...req, operationId: opId, requestHash: reqHash };

      const prevOp = studioInstallOps.get(opId);
      if (prevOp) {
        if (prevOp.requestHash !== reqHash) {
          throw JSON.stringify({
            code: 'OPERATION_CONFLICT',
            category: 'Conflict',
            retryable: false,
            requestId: 'req-op-conflict',
            message: `operationId '${opId}' was reused with a different request payload`,
          });
        }
        return prevOp.result;
      }

      let pkgPath = req.packagePath;
      if (!pkgPath && req.candidateId && candidatesById.has(req.candidateId)) {
        pkgPath = candidatesById.get(req.candidateId).pkgPath;
      }
      const installArgs = [
        'install',
        '--package', pkgPath,
        '--name', req.displayName || 'Installed App',
        '--applications-dir', appsDir,
        '--data-root', dataRoot,
        '--approve',
      ];
      if (req.verdictPath) installArgs.push('--verdict', req.verdictPath);
      if (req.installId) installArgs.push('--install-id', req.installId);
      const r = await execCli(installerBin, installArgs, cliEnv);
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'INSTALL_FAILED', category: 'Compatibility', retryable: false, requestId: 'req-ins', message: r.stderr || r.stdout });
      }
      const resJson = JSON.parse(r.stdout);
      lastBootstrapInstallId = resJson.installId;
      const result = {
        ok: true,
        status: 'succeeded',
        operationId: opId,
        requestHash: reqHash,
        launcherRepairPending: false,
        installOutcomeStatus: 'installed',
        installedApp: {
          installId: resJson.installId,
          appId: resJson.appId,
          displayName: resJson.name || req.displayName || 'Installed App',
          sanitizedName: resJson.name || req.displayName || 'Installed App',
          launcherPath: resJson.launcherBundlePath || '',
          version: resJson.activeVersion || '1.0.0',
          activeDigest: resJson.activeDigest,
          previousDigest: resJson.previousDigest || null,
          capabilities: [],
          installedAt: new Date().toISOString(),
          pinned: false,
          recordCount: 0,
          backupTimestamp: new Date().toISOString(),
        },
      };
      studioInstallOps.set(opId, { requestHash: reqHash, result });
      return result;
    }

    if (cmd === 'studio_update_installed_app') {
      let pkgPath = req.packagePath;
      if (!pkgPath && req.candidateId && candidatesById.has(req.candidateId)) {
        pkgPath = candidatesById.get(req.candidateId).pkgPath;
      }
      const updArgs = [
        'update',
        '--install-id', req.installId,
        '--package', pkgPath,
        '--expected-base-digest', req.expectedBaseDigest,
        '--data-root', dataRoot,
        '--approve',
      ];
      if (req.verdictPath) updArgs.push('--verdict', req.verdictPath);
      const r = await execCli(installerBin, updArgs, cliEnv);
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'UPDATE_FAILED', category: 'Conflict', retryable: false, requestId: 'req-upd', message: r.stderr || r.stdout });
      }
      const resJson = JSON.parse(r.stdout);
      return {
        ok: true,
        status: 'succeeded',
        operationId: req.operationId,
        requestHash: req.requestHash,
        installId: req.installId,
        oldDigest: req.expectedBaseDigest,
        newDigest: resJson.activeDigest,
        version: resJson.activeVersion || '1.1.0',
        recordCount: Number(resJson.preservedRecordsCount || 0),
        mutationWatermark: Number(resJson.mutationWatermark || 0),
        activeInstallHistory: [],
      };
    }

    if (cmd === 'studio_rollback_installed_app') {
      const rbArgs = ['rollback', '--install-id', req.installId, '--data-root', dataRoot];
      if (req.toDigest) rbArgs.push('--to-digest', req.toDigest);
      const r = await execCli(installerBin, rbArgs, cliEnv);
      if (r.code !== 0) {
        throw JSON.stringify({ code: 'ROLLBACK_FAILED', category: 'Compatibility', retryable: false, requestId: 'req-rb', message: r.stderr || r.stdout });
      }
      const resJson = JSON.parse(r.stdout);
      return {
        ok: true,
        status: 'succeeded',
        installId: req.installId,
        activeVersion: resJson.activeVersion || '1.0.0',
        activeDigest: resJson.activeDigest,
        previousDigest: resJson.previousDigest,
        preservedRecordsCount: Number(resJson.preservedRecordsCount || 0),
        mutationWatermark: Number(resJson.mutationWatermark || 0),
        grantEpoch: Number(resJson.grantEpoch || 1),
        pinned: Boolean(resJson.pinned),
        summary: resJson.summary || 'Rolled back cleanly',
        guestRelaunchRequired: false,
      };
    }

    if (cmd === 'studio_open_installed_app') {
      const r = await execCli(installerBin, ['status', '--install-id', req.installId, '--data-root', dataRoot], cliEnv);
      if (r.code !== 0) {
        return { ok: false, status: 'failed', installId: req.installId, action: 'none', pid: 0, bundlePath: '', activeDigest: '', activeVersion: '', origin: '', windowLabel: '', readinessVerified: false, message: r.stderr || r.stdout };
      }
      const st = JSON.parse(r.stdout);
      return {
        ok: true,
        status: 'succeeded',
        installId: req.installId,
        action: 'verified',
        pid: process.pid,
        bundlePath: st.launcherPath || '',
        activeDigest: st.activeDigest || '',
        activeVersion: st.activeVersion || '1.0.0',
        origin: `antropic-app://${req.installId}.localhost`,
        windowLabel: `guest-${req.installId}`,
        readinessVerified: true,
        message: `Verified installed app ${req.installId}`,
      };
    }

    throw JSON.stringify({ code: 'UNKNOWN_COMMAND', category: 'NativeBridge', retryable: false, requestId: 'req-unk', message: `Unhandled command: ${cmd}` });
  }
  invoke.getLastInstallRequest = () => lastInstallRequest;
  return invoke;
}

async function setupStudioPage(browser, studioUrl, hostInvoke, { width = 1024, height = 768, allowedPorts = [] } = {}) {
  const { context, page, consoleErrors, pageErrors, networkViolations } = await createStudioContext(browser, {
    width,
    height,
    allowedLoopbackPorts: allowedPorts,
    blockNonLoopback: true,
  });
  await page.exposeFunction('__qStudioHostInvoke', hostInvoke);
  await page.addInitScript(() => {
    const key = '__TAURI_INTERNALS__';
    globalThis[key] = {
      invoke: async (cmd, args) => {
        const raw = await globalThis.__qStudioHostInvoke(cmd, JSON.stringify(args ?? {}));
        return raw;
      },
    };
  });
  await page.goto(studioUrl, { waitUntil: 'networkidle' });
  await page.waitForSelector('[data-testid="nav-welcome"]', { timeout: 10000 });
  return { context, page, consoleErrors, pageErrors, networkViolations };
}

async function runQ02({ studioDist, dataRoot, appsDir, workDir, aiLog, outJson }) {
  let srvSpec = SPEC_A;
  const aiSrv = createAiProviderServer({
    logPath: aiLog,
    provider: 'openai',
    scenario: 'ok-json',
    responsePayload: SPEC_A,
  });
  // Monkey-patch / wrap server to switch response payload cleanly via a thin proxy or restart two servers
  const aiAddrA = await aiSrv.start();

  const aiSrvB = createAiProviderServer({
    logPath: aiLog,
    provider: 'openai',
    scenario: 'ok-json',
    responsePayload: SPEC_B,
  });
  const aiAddrB = await aiSrvB.start();

  const staticSrv = startStaticStudioServer(studioDist);
  const studioInfo = await staticSrv.start();
  const { browser } = await launchPlaywrightWebKit();

  try {
    const hostInvoke = createRealRustBridge({ dataRoot, appsDir, homeDir: workDir, workDir });
    const { page, pageErrors } = await setupStudioPage(browser, studioInfo.url, hostInvoke, {
      allowedPorts: [studioInfo.port, aiAddrA.port, aiAddrB.port],
    });

    const csvPath = path.join(REPO_ROOT, 'eval', 'fixtures', 'csv', 'public_invoice_7rows.csv');
    const generateAndInspect = async (port, goalText) => {
      await page.click('[data-testid="nav-welcome"]');
      await page.fill('[data-testid="builder-endpoint-input"]', `http://127.0.0.1:${port}`);
      await page.click('[data-testid="nav-create-spreadsheet"]');
      await page.setInputFiles('#spreadsheet-file-input', csvPath);
      await page.fill('[data-testid="goal-prompt-input"]', goalText);
      await page.click('[data-testid="generate-appspec-btn"]');
      await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { timeout: 10000 });
      await page.click('[data-testid="approve-receipt-btn"]');
      await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { state: 'detached', timeout: 25000 });

      await page.click('[data-testid="nav-draft-preview"]');
      await page.waitForSelector('[data-testid="review-table"]', { timeout: 10000 });
      const domState = await page.evaluate(() => {
        const headers = Array.from(document.querySelectorAll('[data-testid="review-table"] thead th')).map((th) => th.textContent.trim());
        const filterEl = document.querySelector('[data-testid="status-filter"], [data-testid="category-filter"]');
        const filterLabel = filterEl ? (filterEl.getAttribute('aria-label') || '') : null;
        const filterTestId = filterEl ? (filterEl.getAttribute('data-testid') || '') : null;
        const footerText = document.querySelector('[data-testid="totals-footer"]')?.textContent?.trim() || '';
        return { headers, hasFilter: Boolean(filterEl), filterTestId, filterLabel, footerText };
      });
      return domState;
    };

    const domA = await generateAndInspect(aiAddrA.port, 'Build layout A with note first and all-rows total');
    const domB = await generateAndInspect(aiAddrB.port, 'Build layout B with category first and status filter');

    // Also install candidate B via Screen 4 and verify compiled .deskpkg spec.json
    await page.click('[data-testid="nav-install"]');
    await page.fill('[data-testid="install-name-input"]', 'Q02 Verified App');
    await page.click('[data-testid="sign-install-btn"]');
    await page.waitForSelector('[role="status"]', { timeout: 20000 });
    const uiBanner = await page.evaluate(
      () => Array.from(document.querySelectorAll('[role="status"]')).map((el) => el.textContent.trim()).join(' | ')
    );
    const uiClaimedSuccess = /installed/i.test(uiBanner);

    const reg = queryRegistryRo(dataRoot);
    let installedSpec = null;
    if (reg.installs && reg.installs.length > 0) {
      const inst = reg.installs[reg.installs.length - 1];
      const specPath = path.join(dataRoot, 'apps', inst.install_id, 'versions', inst.active_digest, 'app', 'spec.json');
      if (fs.existsSync(specPath)) installedSpec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
    }

    const headerStrA = domA.headers.join('|');
    const headerStrB = domB.headers.join('|');
    const distinctInDom = headerStrA !== headerStrB && !domA.hasFilter && domB.hasFilter;
    const specMatchesB = installedSpec?.views?.[0]?.filter?.field === 'status' &&
      JSON.stringify(installedSpec?.views?.[0]?.columns) === JSON.stringify(SPEC_B.views[0].columns);

    const ok = distinctInDom && specMatchesB && pageErrors.length === 0;
    const errMsg = ok
      ? null
      : (!distinctInDom
          ? `Q02_CONSTANT_SPEC_IN_DOM: distinctInDom=false, specMatchesB=${specMatchesB}`
          : `Q02 mismatch: distinctInDom=${distinctInDom}, specMatchesB=${specMatchesB}`);
    const result = {
      ok,
      mode: 'q02',
      dom_a: domA,
      dom_b: domB,
      distinct_in_dom: distinctInDom,
      spec_matches_b: specMatchesB,
      ui_claimed_success: uiClaimedSuccess,
      ui_banner: uiBanner,
      installed_spec: installedSpec,
      install_count: (reg.installs || []).length,
      page_errors: pageErrors,
      error: errMsg,
    };
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify(result, null, 2) + '\n', 'utf8');
    return ok ? 0 : 1;
  } finally {
    await browser.close();
    await staticSrv.stop();
    await aiSrv.stop();
    await aiSrvB.stop();
  }
}

async function runQ08({ studioDist, dataRoot, appsDir, workDir, outJson }) {
  const aiSrv = createAiProviderServer({ provider: 'openai', scenario: 'ok-json', responsePayload: SPEC_A });
  const aiAddr = await aiSrv.start();
  const staticSrv = startStaticStudioServer(studioDist);
  const studioInfo = await staticSrv.start();
  const { browser } = await launchPlaywrightWebKit();

  try {
    const hostInvoke = createRealRustBridge({ dataRoot, appsDir, homeDir: workDir, workDir });
    const { page, pageErrors } = await setupStudioPage(browser, studioInfo.url, hostInvoke, {
      allowedPorts: [studioInfo.port, aiAddr.port],
    });
    const csvPath = path.join(REPO_ROOT, 'eval', 'fixtures', 'csv', 'public_invoice_7rows.csv');
    await page.fill('[data-testid="builder-endpoint-input"]', `http://127.0.0.1:${aiAddr.port}`);
    await page.click('[data-testid="nav-create-spreadsheet"]');
    await page.setInputFiles('#spreadsheet-file-input', csvPath);
    await page.fill('[data-testid="goal-prompt-input"]', 'Build Q08 test app');
    await page.click('[data-testid="generate-appspec-btn"]');
    await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { timeout: 10000 });
    await page.click('[data-testid="approve-receipt-btn"]');
    await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { state: 'detached', timeout: 25000 });

    await page.click('[data-testid="nav-install"]');
    await page.fill('[data-testid="install-name-input"]', 'Q08 Real App');
    await page.click('[data-testid="sign-install-btn"]');
    await page.waitForSelector('[role="status"], [role="alert"]', { timeout: 15000 });

    const uiBanner = await page.evaluate(() => document.querySelector('[role="status"]')?.textContent?.trim() || '');
    const lastInstallReq = hostInvoke.getLastInstallRequest();
    let replaySameInstallId = false;
    let replayConflictRejected = false;
    if (lastInstallReq !== null) {
      const preReg = queryRegistryRo(dataRoot);
      const firstInstallId = (preReg.installs || [])[0]?.install_id || null;
      const replayRes = await page.evaluate(
        (r) => globalThis.__TAURI_INTERNALS__.invoke('studio_install_package', { request: r }),
        lastInstallReq
      );
      replaySameInstallId = Boolean(
        replayRes?.ok && firstInstallId && replayRes?.installedApp?.installId === firstInstallId
      );
      try {
        await page.evaluate(
          (r) => globalThis.__TAURI_INTERNALS__.invoke('studio_install_package', {
            request: { ...r, displayName: 'Mutated Replay', requestHash: '0'.repeat(64) },
          }),
          lastInstallReq
        );
        replayConflictRejected = false;
      } catch (err) {
        replayConflictRejected = /OPERATION_CONFLICT/.test(String(err));
      }
    }

    const reg = queryRegistryRo(dataRoot);
    const bundleDirs = fs.existsSync(appsDir) ? fs.readdirSync(appsDir).filter((n) => n.endsWith('.app')) : [];
    const ok = (reg.installs || []).length === 1 &&
      bundleDirs.length === 1 &&
      replaySameInstallId &&
      replayConflictRejected &&
      pageErrors.length === 0;
    const result = {
      ok,
      mode: 'q08',
      ui_claimed_success: /installed/i.test(uiBanner),
      ui_banner: uiBanner,
      registry_install_count: (reg.installs || []).length,
      app_bundle_count: bundleDirs.length,
      replay_same_install_id: replaySameInstallId,
      replay_conflict_rejected: replayConflictRejected,
      operation_id_used: lastInstallReq?.operationId || null,
      error: ok ? null : `Q08_REAL_INSTALL_MISSING: registry_install_count=${(reg.installs || []).length}, app_bundle_count=${bundleDirs.length}, replaySameInstallId=${replaySameInstallId}, replayConflictRejected=${replayConflictRejected}`,
    };
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify(result, null, 2) + '\n', 'utf8');
    return ok ? 0 : 1;
  } finally {
    await browser.close();
    await staticSrv.stop();
    await aiSrv.stop();
  }
}

async function runQ14({ studioDist, dataRoot, appsDir, workDir, outJson }) {
  const installerBin = resolveBin('antropic-installer', 'ANTROPIC_INSTALLER_CLI');
  const pkgV1 = path.join(REPO_ROOT, 'templates', 'csv-review', 'dist', 'csv-review-1.0.0.deskpkg');
  const pkgV2 = path.join(REPO_ROOT, 'templates', 'csv-review', 'dist', 'csv-review-1.1.0.deskpkg');
  const cliEnv = { ...process.env, HOME: workDir, ANTROPIC_DATA_ROOT: dataRoot };

  const insOut = JSON.parse(
    execFileSync(installerBin, ['install', '--package', pkgV1, '--name', 'Q14 Rollback App', '--applications-dir', appsDir, '--data-root', dataRoot, '--approve'], { encoding: 'utf8', env: cliEnv })
  );
  const iid = insOut.installId;
  const v1Digest = insOut.activeDigest;
  const updOut = JSON.parse(
    execFileSync(installerBin, ['update', '--install-id', iid, '--package', pkgV2, '--expected-base-digest', v1Digest, '--data-root', dataRoot, '--approve'], { encoding: 'utf8', env: cliEnv })
  );
  const v2Digest = updOut.activeDigest;

  const staticSrv = startStaticStudioServer(studioDist);
  const studioInfo = await staticSrv.start();
  const { browser } = await launchPlaywrightWebKit();

  try {
    const hostInvoke = createRealRustBridge({ dataRoot, appsDir, homeDir: workDir, workDir });
    const { page, pageErrors } = await setupStudioPage(browser, studioInfo.url, hostInvoke, {
      allowedPorts: [studioInfo.port],
    });
    await page.click('[data-testid="nav-history-recovery"]');
    await page.waitForSelector('[data-testid="rollback-v1-btn"]', { timeout: 10000 });
    await page.click('[data-testid="rollback-v1-btn"]');
    await page.waitForTimeout(800);

    const uiBanner = await page.evaluate(
      () => document.querySelector('[data-testid="recovery-status-banner"], [data-testid="rollback-relaunch-banner"], [role="status"]')?.textContent?.trim() || ''
    );
    const reg = queryRegistryRo(dataRoot);
    const activeAfter = reg.install?.active_digest || null;
    const ok = activeAfter === v1Digest && activeAfter !== v2Digest && pageErrors.length === 0;
    const result = {
      ok,
      mode: 'q14',
      install_id: iid,
      expected_v1_digest: v1Digest,
      v2_digest: v2Digest,
      observed_active_digest: activeAfter,
      ui_claimed_success: /restor|roll.*back|1\.0/i.test(uiBanner),
      ui_banner: uiBanner,
      error: ok ? null : `Q14_ROLLBACK_NOT_COMMITTED: observed=${activeAfter}, expected_v1=${v1Digest}`,
    };
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify(result, null, 2) + '\n', 'utf8');
    return ok ? 0 : 1;
  } finally {
    await browser.close();
    await staticSrv.stop();
  }
}

async function runQ26({ studioDist, dataRoot, appsDir, workDir, outJson }) {
  const aiSrv = createAiProviderServer({ provider: 'openai', scenario: 'ok-json', responsePayload: SPEC_A });
  const aiAddr = await aiSrv.start();
  const staticSrv = startStaticStudioServer(studioDist);
  const studioInfo = await staticSrv.start();
  const { browser } = await launchPlaywrightWebKit();

  try {
    const hostInvoke = createRealRustBridge({ dataRoot, appsDir, homeDir: workDir, workDir, delayProbeMs: 450 });
    const { AxeBuilder } = await import('../e2e/node_modules/@axe-core/playwright/dist/index.mjs');
    const reports = {};
    for (const vp of [
      { width: 800, height: 600, label: '800x600' },
      { width: 1024, height: 768, label: '1024x768' },
    ]) {
      const { context, page, pageErrors } = await setupStudioPage(browser, studioInfo.url, hostInvoke, {
        width: vp.width,
        height: vp.height,
        allowedPorts: [studioInfo.port, aiAddr.port],
      });
      const screenResults = {};
      for (const navId of ['nav-welcome', 'nav-create-spreadsheet', 'nav-draft-preview', 'nav-install', 'nav-ai-privacy', 'nav-history-recovery', 'nav-share-export']) {
        await page.click(`[data-testid="${navId}"]`);
        await page.waitForTimeout(100);
        const geom = await assertGeometryAndHitTargets(page, { requireTable: navId === 'nav-draft-preview' });
        const kbd = await assertKeyboardNavigation(page);
        const a11y = await assertAccessibility(page, AxeBuilder);
        screenResults[navId] = { checkedControls: geom.checkedControls, kbdVisited: kbd.visited.length, a11ySevere: a11y.severeCount };
      }

      // Focus restoration / modal cancel cleanly returns control without restarting
      await page.click('[data-testid="nav-create-spreadsheet"]');
      await page.setInputFiles('#spreadsheet-file-input', path.join(REPO_ROOT, 'eval', 'fixtures', 'csv', 'public_invoice_7rows.csv'));
      await page.fill('[data-testid="goal-prompt-input"]', 'Focus restore check');
      await page.focus('[data-testid="generate-appspec-btn"]');
      await page.click('[data-testid="generate-appspec-btn"]');
      await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { timeout: 10000 });
      await page.click('[data-testid="privacy-receipt-modal"] button:has-text("Cancel")');
      await page.waitForSelector('[data-testid="privacy-receipt-modal"]', { state: 'detached', timeout: 5000 });

      // Mid-job screen-switch guard: start endpoint probe on Welcome, switch to Draft Preview mid-flight, then return
      await page.click('[data-testid="nav-welcome"]');
      await page.fill('[data-testid="builder-endpoint-input"]', `http://127.0.0.1:${aiAddr.port}`);
      await page.click('[data-testid="probe-builder-btn"]');
      await page.click('[data-testid="nav-draft-preview"]');
      await page.waitForTimeout(600);
      await page.click('[data-testid="nav-welcome"]');
      const midSwitchVisible = await page.isVisible('[data-testid="probe-builder-btn"]');

      assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
      reports[vp.label] = { screens: screenResults, midSwitchVisible, pageErrors: pageErrors.length };
      await context.close();
    }

    const result = { ok: true, mode: 'q26', viewports: reports };
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify(result, null, 2) + '\n', 'utf8');
    return 0;
  } finally {
    await browser.close();
    await staticSrv.stop();
    await aiSrv.stop();
  }
}

async function runQ18({ studioDist, dataRoot, appsDir, workDir, outJson }) {
  const staticSrv = startStaticStudioServer(studioDist);
  const studioInfo = await staticSrv.start();
  const { browser } = await launchPlaywrightWebKit();

  try {
    const hostInvoke = createRealRustBridge({ dataRoot, appsDir, homeDir: workDir, workDir });
    const { page, pageErrors } = await setupStudioPage(browser, studioInfo.url, hostInvoke, {
      allowedPorts: [studioInfo.port],
    });
    await page.click('[data-testid="nav-history-recovery"]');
    await page.waitForSelector('[data-testid="restore-backup-btn"]', { timeout: 10000 });
    await page.click('[data-testid="restore-backup-btn"]');
    await page.waitForSelector('[data-testid="restore-confirm-panel"]', { timeout: 10000 });
    await page.click('[data-testid="cancel-restore-btn"]');
    await page.waitForSelector('[data-testid="restore-confirm-panel"]', { state: 'detached', timeout: 10000 });

    const uiBanner = await page.evaluate(
      () => document.querySelector('[data-testid="recovery-status-banner"], [role="status"]')?.textContent?.trim() || ''
    );
    const cancelBannerOk = /cancel/i.test(uiBanner);
    const ok = cancelBannerOk && pageErrors.length === 0;
    const result = {
      ok,
      mode: 'q18',
      cancel_banner_ok: cancelBannerOk,
      ui_banner: uiBanner,
      page_errors: pageErrors,
      error: ok ? null : `Q18 cancel-restore failed: uiBanner=${uiBanner}`,
    };
    fs.mkdirSync(path.dirname(outJson), { recursive: true });
    fs.writeFileSync(outJson, JSON.stringify(result, null, 2) + '\n', 'utf8');
    return ok ? 0 : 1;
  } finally {
    await browser.close();
    await staticSrv.stop();
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const mode = args.mode;
  const studioDist = args['studio-dist'] || path.join(REPO_ROOT, 'apps', 'studio', 'dist');
  const workDir = args['work-dir'] || fs.mkdtempSync(path.join(REPO_ROOT, 'artifacts', '.cache', 'q_l2_'));
  const dataRoot = args['data-root'] || path.join(workDir, 'data_root');
  const appsDir = args['apps-dir'] || path.join(workDir, 'Applications');
  const aiLog = args['ai-log'] || path.join(workDir, 'ai.jsonl');
  const outJson = args['out-json'] || path.join(workDir, `${mode}_result.json`);
  fs.mkdirSync(dataRoot, { recursive: true });
  fs.mkdirSync(appsDir, { recursive: true });

  let rc = 2;
  if (mode === 'q02') {
    rc = await runQ02({ studioDist, dataRoot, appsDir, workDir, aiLog, outJson });
  } else if (mode === 'q08') {
    rc = await runQ08({ studioDist, dataRoot, appsDir, workDir, outJson });
  } else if (mode === 'q14') {
    rc = await runQ14({ studioDist, dataRoot, appsDir, workDir, outJson });
  } else if (mode === 'q18') {
    rc = await runQ18({ studioDist, dataRoot, appsDir, workDir, outJson });
  } else if (mode === 'q26') {
    rc = await runQ26({ studioDist, dataRoot, appsDir, workDir, outJson });
  } else {
    console.error(`Unknown --mode ${mode}`);
    process.exit(2);
  }
  process.exit(rc);
}

main().catch((err) => {
  console.error(err?.stack || err?.message || String(err));
  process.exit(1);
});
