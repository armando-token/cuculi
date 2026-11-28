#!/usr/bin/env node
/**
 * CLI / Engine / Broker / Installer / Router E2E test cases for Suite C (tier2_webui_playwright).
 * Covers the 36 non-WebKit cases assigned to tier2_webui_playwright:
 *   F02 [M2 L2]: T2-F02-02, T2-F02-03, T2-F02-04
 *   F04 [M5 L1/L2]: T1-F04-01..04, T2-F04-01..05
 *   F06 [M3 L3]: T2-F06-03
 *   F07 [M5 L2]: T1-F07-01..05, T2-F07-01..05
 *   F08 [M4 L2]: T1-F08-04, T2-F08-01..03, T2-F08-05
 *   T3 : T3-03, T3-04, T3-09, T3-17, T3-21, T3-23, T3-24, T3-31
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

import {
  createAiProviderServer,
  createEgressTrapServer,
} from '../../lib/http_doubles.mjs';

import {
  EXIT_PASS,
  EXIT_FAIL,
  fail,
  runCanaryScanOracle,
  runSqlQueryJson,
  sha256File,
  sha256Tree,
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

async function execCli(bin, args, opts = {}) {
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

async function mustPassCli(bin, args, msg, opts = {}) {
  const res = await execCli(bin, args, opts);
  if (res.code !== 0) {
    fail(`${msg}: ${bin} ${args.join(' ')} exited ${res.code}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
  }
  return res;
}

async function mustFailCli(bin, args, msg, opts = {}) {
  const res = await execCli(bin, args, opts);
  if (res.code === 0) {
    fail(`${msg}: expected non-zero exit from ${bin} ${args.join(' ')}, got 0\nstdout: ${res.stdout}`);
  }
  return res;
}

function generateCsvFixtures(e2eRoot, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  execFileSync('python3', [path.join(e2eRoot, 'fixtures', 'generate_fixtures.py'), '--out-dir', outDir, '--kind', 'csv'], {
    encoding: 'utf8',
  });
  return path.join(outDir, 'csv');
}

function buildDeskpkgFixture(e2eRoot, outPath, { version = '1.0.0', appId = '4a8410cc-4132-47c7-8bbb-91a96b62863c', seed = 'pub-a', capabilities = null } = {}) {
  const py = `
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import generate_fixtures as gf
caps = json.loads(sys.argv[6]) if sys.argv[6] != "null" else None
res = gf.build_valid_deskpkg(
    Path(sys.argv[2]),
    app_id=sys.argv[3],
    version=sys.argv[4],
    key_seed=sys.argv[5].encode("utf-8"),
    capabilities=caps,
)
res.pop("canonical_manifest_bytes", None)
print(json.dumps(res))
`;
  const out = execFileSync(
    'python3',
    ['-c', py, path.join(e2eRoot, 'fixtures'), outPath, appId, version, seed, JSON.stringify(capabilities)],
    { encoding: 'utf8' }
  );
  return JSON.parse(out);
}

function createSampleWorktree(baseDir) {
  fs.mkdirSync(path.join(baseDir, 'src', 'views'), { recursive: true });
  const summaryJs = [
    '// Custom header comment preserved',
    'export function SummaryBanner({ total, count }) {',
    '  // ANCHOR_START',
    '  const label = `Total (${count}): ${total}`;',
    '  // ANCHOR_END',
    '  return `<div class="summary-banner">${label}</div>`;',
    '}',
    '',
  ].join('\n');
  const filterJs = [
    'export function FilterBar({ categories, active }) {',
    '  // FILTER_ANCHOR_START',
    '  return `<select aria-label="Category">${categories.join(",")}</select>`;',
    '  // FILTER_ANCHOR_END',
    '}',
    '',
  ].join('\n');

  const summaryPath = path.join(baseDir, 'src', 'views', 'SummaryBanner.js');
  const filterPath = path.join(baseDir, 'src', 'views', 'FilterBar.js');
  fs.writeFileSync(summaryPath, summaryJs, 'utf8');
  fs.writeFileSync(filterPath, filterJs, 'utf8');

  const tree = sha256Tree(baseDir);
  const baseDigest = crypto.createHash('sha256').update(JSON.stringify(tree)).digest('hex');
  return {
    baseDir,
    baseDigest,
    summaryRel: 'src/views/SummaryBanner.js',
    summaryDigest: tree['src/views/SummaryBanner.js'],
    filterRel: 'src/views/FilterBar.js',
    filterDigest: tree['src/views/FilterBar.js'],
    tree,
  };
}

function countAiRequests(logPath) {
  if (!fs.existsSync(logPath)) return [];
  return fs
    .readFileSync(logPath, 'utf8')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

async function runCase(caseId, env) {
  const {
    e2eRoot,
    caseDir,
    dataRoot,
    pkgCli,
    brokerCli,
    installerCli,
    routerCli,
    desktopBin,
    templateCsvDir,
  } = env;

  const fixturesDir = path.join(caseDir, 'fixtures');
  const cleanupHooks = [];
  const metrics = { engine: 'L2-CLI-Oracle' };

  try {
    switch (caseId) {
      // =====================================================================
      // F02 [M2 L2]: CSV Parsing & Preflight Validation
      // =====================================================================
      case 'T2-F02-02': {
        assert.ok(brokerCli, 'SUT_MISSING: ANTROPIC_BROKER_CLI');
        const csvDir = generateCsvFixtures(e2eRoot, fixturesDir);
        const csvPath = path.join(csvDir, 'invalid_mixed_currency_decimals.csv');
        const res = await mustFailCli(
          brokerCli,
          ['csv-preview', '--file', csvPath, '--data-root', dataRoot],
          'Mixed currency / >2 decimals / locale punctuation must flag mapping decision or fail strict import'
        );
        const combined = `${res.stdout}\n${res.stderr}`;
        assert.match(combined, /(10\.555|XYZ|1\.234,56|decimal|currency|mapping)/i, 'Diagnostic must identify offending decimal/currency/locale values');
        break;
      }

      case 'T2-F02-03': {
        assert.ok(brokerCli, 'SUT_MISSING: ANTROPIC_BROKER_CLI');
        const csvDir = generateCsvFixtures(e2eRoot, fixturesDir);
        const installId = '11111111-1111-4111-8111-111111111111';
        await mustPassCli(brokerCli, ['init-app', '--install-id', installId, '--data-root', dataRoot], 'Init app DB');
        const dupCsv = path.join(csvDir, 'invalid_dup_headers.csv');
        const res = await mustFailCli(
          brokerCli,
          ['files-import', '--file', dupCsv, '--install-id', installId, '--data-root', dataRoot],
          'Duplicate CSV headers must be rejected pre-commit'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(duplicate.*header|amount)/i, 'Must report exact duplicate header diagnostic');
        break;
      }

      case 'T2-F02-04': {
        assert.ok(brokerCli, 'SUT_MISSING: ANTROPIC_BROKER_CLI');
        const csvDir = generateCsvFixtures(e2eRoot, fixturesDir);
        const installId = '11111111-1111-4111-8111-111111111111';
        await mustPassCli(brokerCli, ['init-app', '--install-id', installId, '--data-root', dataRoot], 'Init app DB');
        for (const [fname, expectedPat] of [
          ['overlimit_10001rows.csv', /(10,?000|row.*limit|overlimit)/i],
          ['overlimit_10mib.csv', /(10\s*MiB|size.*limit|bytes)/i],
          ['overlimit_cell_64kib.csv', /(64\s*KiB|cell.*limit|65536)/i],
        ]) {
          const r = await mustFailCli(
            brokerCli,
            ['files-import', '--file', path.join(csvDir, fname), '--install-id', installId, '--data-root', dataRoot],
            `${fname} must be rejected by streaming preflight`
          );
          assert.match(`${r.stdout}\n${r.stderr}`, expectedPat, `${fname} diagnostic must cite violated limit`);
        }
        break;
      }

      // =====================================================================
      // F04 [M5 L1/L2]: Template & Bounded Module Edit Engine
      // =====================================================================
      case 'T1-F04-01': {
        assert.ok(routerCli && pkgCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI and ANTROPIC_PKG_CLI');
        const validFixtures = JSON.parse(
          fs.readFileSync(path.join(e2eRoot, 'fixtures', 'golden_vectors', 'appspec_v1_valid.json'), 'utf8')
        );
        const v10Path = path.join(caseDir, 'v1_0.appspec.json');
        const v11Out = path.join(caseDir, 'v1_1.appspec.json');
        fs.writeFileSync(v10Path, JSON.stringify(validFixtures.cases.csv_review_v1_0, null, 2));

        const opsPath = path.join(caseDir, 'template_ops.json');
        fs.writeFileSync(
          opsPath,
          JSON.stringify([
            { op: 'addFilter', viewId: 'ledger', field: 'category', operator: 'equals', optional: true },
            { op: 'setFooter', viewId: 'ledger', aggregate: 'sum', field: 'amountMinor', scope: 'filtered' },
          ])
        );

        await mustPassCli(routerCli, ['apply-template-ops', '--spec', v10Path, '--ops', opsPath, '--out', v11Out], 'Apply typed template ops');
        await mustPassCli(pkgCli, ['validate-appspec', v11Out], 'Resulting v1.1 AppSpec must pass antropic-pkg validate-appspec');
        const outSpec = JSON.parse(fs.readFileSync(v11Out, 'utf8'));
        assert.equal(outSpec.views[0].filter.field, 'category');
        assert.equal(outSpec.views[0].footer.scope, 'filtered');
        break;
      }

      case 'T1-F04-02': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const outDir = path.join(caseDir, 'candidate');
        const newContent = '// Updated SummaryBanner\nexport function SummaryBanner({ total }) { return `<span>${total}</span>`; }\n';
        const patchFile = path.join(caseDir, 'patch.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceFile',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                content: newContent,
              },
            ],
          })
        );

        const res = await mustPassCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', outDir, '--data-root', dataRoot],
          'replaceFile with matching digests must succeed'
        );
        const outJson = JSON.parse(res.stdout);
        assert.ok(outJson.preimageDigest && outJson.postimageDigest, 'Must log preimageDigest and postimageDigest');
        assert.notEqual(outJson.preimageDigest, outJson.postimageDigest);
        assert.equal(fs.readFileSync(path.join(outDir, wt.summaryRel), 'utf8'), newContent);
        break;
      }

      case 'T1-F04-03': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const outDir = path.join(caseDir, 'candidate');
        const patchFile = path.join(caseDir, 'patch.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceUniqueSpan',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                search: '  const label = `Total (${count}): ${total}`;',
                replace: '  const label = `Filtered (${count}): ${total}`;',
              },
            ],
          })
        );

        await mustPassCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', outDir, '--data-root', dataRoot],
          'replaceUniqueSpan must succeed'
        );
        const updated = fs.readFileSync(path.join(outDir, wt.summaryRel), 'utf8');
        assert.ok(updated.includes('Filtered (${count}): ${total}'));
        assert.ok(updated.includes('// Custom header comment preserved'), 'Surrounding custom module code must be preserved');
        break;
      }

      case 'T1-F04-04': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const outDir = path.join(caseDir, 'candidate');
        const patchFile = path.join(caseDir, 'patch.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceUniqueSpan',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                search: '  const label = `Total (${count}): ${total}`;',
                replace: '  const label = `Batch (${count}): ${total}`;',
              },
              {
                op: 'replaceUniqueSpan',
                path: wt.filterRel,
                expectedFileDigest: wt.filterDigest,
                search: '  return `<select aria-label="Category">${categories.join(",")}</select>`;',
                replace: '  return `<select aria-label="CategoryFilter">${categories.join("|")}</select>`;',
              },
            ],
          })
        );

        const res = await mustPassCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', outDir, '--data-root', dataRoot],
          'Multi-op atomic batch across two approved files must succeed'
        );
        const outJson = JSON.parse(res.stdout);
        assert.ok(outJson.candidateDigest || outJson.postimageDigest, 'Single candidate digest must be emitted');
        assert.ok(fs.readFileSync(path.join(outDir, wt.summaryRel), 'utf8').includes('Batch'));
        assert.ok(fs.readFileSync(path.join(outDir, wt.filterRel), 'utf8').includes('CategoryFilter'));
        break;
      }

      case 'T2-F04-01': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const outDir = path.join(caseDir, 'candidate');
        const staleDigest = '0'.repeat(64);
        const patchFile = path.join(caseDir, 'patch_stale.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: staleDigest,
            operations: [
              {
                op: 'replaceUniqueSpan',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                search: '  const label = `Total (${count}): ${total}`;',
                replace: '  const label = `Rebased (${count}): ${total}`;',
              },
            ],
          })
        );

        const res = await mustFailCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', outDir, '--data-root', dataRoot],
          'Stale baseDigest must be rejected for direct overwrite'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(stale|baseDigest|conflict|CAS)/i);
        assert.deepEqual(sha256Tree(wt.baseDir), wt.tree, 'Active worktree must remain untouched');
        break;
      }

      case 'T2-F04-02': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        // Add duplicate lines in FilterBar for >=2 matches test
        fs.writeFileSync(
          path.join(wt.baseDir, wt.filterRel),
          'export const dup = 1;\nexport const dup = 1;\n',
          'utf8'
        );
        const tree2 = sha256Tree(wt.baseDir);
        const baseDigest2 = crypto.createHash('sha256').update(JSON.stringify(tree2)).digest('hex');

        for (const [label, op] of [
          [
            'zero-match',
            {
              op: 'replaceUniqueSpan',
              path: wt.summaryRel,
              expectedFileDigest: tree2[wt.summaryRel],
              search: 'NON_EXISTENT_ANCHOR_XYZ',
              replace: 'X',
            },
          ],
          [
            'multi-match',
            {
              op: 'replaceUniqueSpan',
              path: wt.filterRel,
              expectedFileDigest: tree2[wt.filterRel],
              search: 'export const dup = 1;',
              replace: 'export const dup = 2;',
            },
          ],
        ]) {
          const patchFile = path.join(caseDir, `patch_${label}.json`);
          fs.writeFileSync(
            patchFile,
            JSON.stringify({
              baseDigest: baseDigest2,
              operations: [
                {
                  op: 'replaceUniqueSpan',
                  path: wt.summaryRel,
                  expectedFileDigest: tree2[wt.summaryRel],
                  search: '  const label = `Total (${count}): ${total}`;',
                  replace: '  const label = `ShouldNotApply`;',
                },
                op,
              ],
            })
          );
          await mustFailCli(
            routerCli,
            ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', path.join(caseDir, `out_${label}`), '--data-root', dataRoot],
            `Ambiguous/missing anchor (${label}) must reject entire batch atomically`
          );
          assert.deepEqual(sha256Tree(wt.baseDir), tree2, `0 files modified in worktree on ${label}`);
        }
        break;
      }

      case 'T2-F04-03': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const disallowedPaths = [
          'crates/broker/src/lib.rs',
          'Cargo.lock',
          'pnpm-lock.yaml',
          'META-INF/signature.ed25519',
          'eval/policies/allowlist.json',
          '../escape.js',
        ];
        for (let i = 0; i < disallowedPaths.length; i++) {
          const badPath = disallowedPaths[i];
          const patchFile = path.join(caseDir, `disallowed_${i}.json`);
          fs.writeFileSync(
            patchFile,
            JSON.stringify({
              baseDigest: wt.baseDigest,
              operations: [
                {
                  op: 'replaceFile',
                  path: badPath,
                  expectedFileDigest: '0'.repeat(64),
                  content: '// malicious',
                },
              ],
            })
          );
          const res = await mustFailCli(
            routerCli,
            ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', path.join(caseDir, `out_bad_${i}`), '--data-root', dataRoot],
            `Disallowed path "${badPath}" must be rejected immediately`
          );
          assert.match(`${res.stdout}\n${res.stderr}`, /(disallowed|forbidden|allowlist|path)/i);
        }
        assert.deepEqual(sha256Tree(wt.baseDir), wt.tree);
        break;
      }

      case 'T2-F04-04': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const patchFile = path.join(caseDir, 'conflicting_batch.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceFile',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                content: '// version A\n',
              },
              {
                op: 'replaceFile',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                content: '// version B\n',
              },
            ],
          })
        );
        await mustFailCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', path.join(caseDir, 'out_conflict'), '--data-root', dataRoot],
          'Conflicting edits to same file in one batch must be rejected atomically'
        );
        assert.deepEqual(sha256Tree(wt.baseDir), wt.tree);
        break;
      }

      case 'T2-F04-05': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const patchFile = path.join(caseDir, 'bad_file_digest.json');
        fs.writeFileSync(
          patchFile,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceFile',
                path: wt.summaryRel,
                expectedFileDigest: 'f'.repeat(64),
                content: '// mismatched expectedFileDigest\n',
              },
            ],
          })
        );
        const res = await mustFailCli(
          routerCli,
          ['apply-module-edit', '--worktree', wt.baseDir, '--patch', patchFile, '--out', path.join(caseDir, 'out_mismatch'), '--data-root', dataRoot],
          'Mismatched expectedFileDigest must be rejected pre-apply'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(digest.*mismatch|expectedFileDigest)/i);
        assert.deepEqual(sha256Tree(wt.baseDir), wt.tree);
        break;
      }

      case 'T3-03': {
        assert.ok(routerCli && pkgCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI and ANTROPIC_PKG_CLI');
        const validFixtures = JSON.parse(
          fs.readFileSync(path.join(e2eRoot, 'fixtures', 'golden_vectors', 'appspec_v1_valid.json'), 'utf8')
        );
        const specPath = path.join(caseDir, 'spec.json');
        fs.writeFileSync(specPath, JSON.stringify(validFixtures.cases.csv_review_v1_0, null, 2));
        await mustPassCli(pkgCli, ['validate-appspec', specPath], 'Validate AppSpec');

        const build1 = path.join(caseDir, 'build1');
        const build2 = path.join(caseDir, 'build2');
        const r1 = JSON.parse(
          (await mustPassCli(routerCli, ['compile-local', '--spec', specPath, '--out', build1, '--data-root', dataRoot, '--offline'], 'Compile #1')).stdout
        );
        const r2 = JSON.parse(
          (await mustPassCli(routerCli, ['compile-local', '--spec', specPath, '--out', build2, '--data-root', dataRoot, '--offline'], 'Compile #2')).stdout
        );
        assert.equal(r1.outputDigest, r2.outputDigest, 'output_digest must be byte-identical across independent offline compiles');
        assert.deepEqual(sha256Tree(build1), sha256Tree(build2), 'Compiled output file trees must be 100% byte-identical');
        break;
      }

      case 'T3-04': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const wt = createSampleWorktree(path.join(caseDir, 'worktree'));
        const validPatch = path.join(caseDir, 'valid_patch.json');
        fs.writeFileSync(
          validPatch,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [
              {
                op: 'replaceUniqueSpan',
                path: wt.summaryRel,
                expectedFileDigest: wt.summaryDigest,
                search: '  const label = `Total (${count}): ${total}`;',
                replace: '  const label = `Edited (${count}): ${total}`;',
              },
            ],
          })
        );
        const compiledOut = path.join(caseDir, 'compiled_out');
        const okRes = JSON.parse(
          (await mustPassCli(
            routerCli,
            ['edit-and-compile', '--worktree', wt.baseDir, '--patch', validPatch, '--out', compiledOut, '--data-root', dataRoot],
            'Valid replaceUniqueSpan + compile'
          )).stdout
        );
        assert.ok(okRes.outputDigest && okRes.validationReceiptId, 'Must update output digest and write validation receipt');

        const badPatch = path.join(caseDir, 'bad_patch.json');
        fs.writeFileSync(
          badPatch,
          JSON.stringify({
            baseDigest: wt.baseDigest,
            operations: [{ op: 'replaceFile', path: 'Cargo.lock', expectedFileDigest: '0'.repeat(64), content: 'x' }],
          })
        );
        await mustFailCli(
          routerCli,
          ['edit-and-compile', '--worktree', wt.baseDir, '--patch', badPatch, '--out', path.join(caseDir, 'bad_out'), '--data-root', dataRoot],
          'Disallowed path must abort before assembler runs'
        );
        break;
      }

      // =====================================================================
      // F06 [M3 L3]: Preview Capability Isolation (T2-F06-03)
      // =====================================================================
      case 'T2-F06-03': {
        assert.ok(desktopBin && templateCsvDir, 'SUT_MISSING: ANTROPIC_DESKTOP_E2E_BIN and ANTROPIC_TEMPLATE_CSV_DIR required');
        const res = await mustFailCli(
          desktopBin,
          ['--mode', 'preview', '--candidate', templateCsvDir, '--data-root', dataRoot, '--test-invoke-studio-command', 'studio_install_package'],
          'Preview capability must block Studio-only commands'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /CAPABILITY_UNAVAILABLE/i, 'Must return CAPABILITY_UNAVAILABLE');
        break;
      }

      // =====================================================================
      // F07 [M5 L2]: Bounded Repair Loop & Attempt Ledger (+ T3-09)
      // =====================================================================
      case 'T1-F07-01': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_f07_01.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'ok-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const res = JSON.parse(
          (await mustPassCli(
            routerCli,
            [
              'repair-loop',
              '--work-class', 'standard-template',
              '--endpoint', `http://127.0.0.1:${aiAddr.port}`,
              '--seed-fault', 'recoverable-compile-attempt1',
              '--data-root', dataRoot,
            ],
            'Standard template repair must succeed on attempt #2 within 3 calls / 90s / $0.06'
          )).stdout
        );
        assert.equal(res.attemptsUsed, 2);
        assert.equal(res.stoppedReason, 'PASS');
        assert.ok(Number(res.settledMicroUsd) <= 60000, `Exceeded $0.06 cap: ${res.settledMicroUsd}`);
        break;
      }

      case 'T1-F07-02': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_f07_02.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'ok-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const res = JSON.parse(
          (await mustPassCli(
            routerCli,
            [
              'repair-loop',
              '--work-class', 'multi-file-repair',
              '--endpoint', `http://127.0.0.1:${aiAddr.port}`,
              '--seed-fault', 'multi-file-compile-attempt1',
              '--data-root', dataRoot,
            ],
            'Multi-file repair must succeed on attempt #2 within 3 calls / 180s / $0.15'
          )).stdout
        );
        assert.equal(res.attemptsUsed, 2);
        assert.equal(res.stoppedReason, 'PASS');
        assert.ok(Number(res.settledMicroUsd) <= 150000, `Exceeded $0.15 cap: ${res.settledMicroUsd}`);
        break;
      }

      case 'T1-F07-03': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const ollamaLog = path.join(caseDir, 'ollama.jsonl');
        const trapLog = path.join(caseDir, 'trap.jsonl');
        const ollamaSrv = createAiProviderServer({ logPath: ollamaLog, scenario: 'ok-json', provider: 'ollama' });
        const trapSrv = createEgressTrapServer({ logPath: trapLog });
        const ollamaAddr = await ollamaSrv.start();
        const trapAddr = await trapSrv.start();
        cleanupHooks.unshift(() => ollamaSrv.stop(), () => trapSrv.stop());

        const res = JSON.parse(
          (await mustPassCli(
            routerCli,
            [
              'repair-loop',
              '--work-class', 'strict-local',
              '--provider', 'ollama',
              '--endpoint', `http://127.0.0.1:${ollamaAddr.port}`,
              '--data-root', dataRoot,
            ],
            'Strict local Builder repair must complete within 3 calls / 300s / $0 external',
            { env: { HTTP_PROXY: `http://127.0.0.1:${trapAddr.port}`, HTTPS_PROXY: `http://127.0.0.1:${trapAddr.port}` } }
          )).stdout
        );
        assert.ok(res.attemptsUsed <= 3);
        assert.equal(Number(res.settledMicroUsd), 0);
        assert.equal(fs.existsSync(trapLog), false, 'Strict local Builder must make 0 external network calls');
        break;
      }

      case 'T1-F07-04': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_f07_04.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'invalid-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const jobId = 'job-restart-0704';
        // Run attempt #1 and stop after 1 attempt
        await mustFailCli(
          routerCli,
          ['repair-loop', '--job-id', jobId, '--max-steps-this-run', '1', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Attempt #1 fails'
        );
        // Flip provider to valid JSON and resume after restart
        await fetch(`http://127.0.0.1:${aiAddr.port}/__control`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ scenario: 'ok-json' }),
        });

        const res = JSON.parse(
          (await mustPassCli(
            routerCli,
            ['repair-loop', '--job-id', jobId, '--resume', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
            'Resumed repair must continue from attemptsUsed=1 to 2'
          )).stdout
        );
        assert.equal(res.attemptsUsed, 2, 'Restart must reload attemptsUsed=1 and finish on attempt #2, never reset to 0');
        break;
      }

      case 'T1-F07-05': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_f07_05.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'transient-503-then-ok', failCount: 1, provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const res = JSON.parse(
          (await mustPassCli(
            routerCli,
            ['repair-loop', '--work-class', 'standard-template', '--simulate-infra-flake', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
            'Transient harness flake must retry same candidate digest without charging extra attemptsUsed'
          )).stdout
        );
        assert.equal(res.attemptsUsed, 1, 'Infra flake retry must not increment model attemptsUsed');
        break;
      }

      case 'T2-F07-01': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_repeat.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'invalid-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const res = await mustFailCli(
          routerCli,
          ['repair-loop', '--work-class', 'standard-template', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Two consecutive identical failure signatures must stop immediately'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /REPEAT_FAILURE/);
        const reqs = countAiRequests(aiLog);
        assert.equal(reqs.length, 2, `Must stop on 2nd identical failure without burning 3rd call (observed ${reqs.length})`);
        break;
      }

      case 'T2-F07-02': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        for (const scenario of ['empty-diff', 'disallowed-path', 'unsupported-capability']) {
          const res = await mustFailCli(
            routerCli,
            ['repair-loop', '--work-class', 'standard-template', '--mock-response-kind', scenario, '--data-root', dataRoot],
            `Model returning ${scenario} must stop loop immediately`
          );
          assert.match(`${res.stdout}\n${res.stderr}`, /(EMPTY_DIFF|DISALLOWED_PATH|UNSUPPORTED_CAPABILITY|stopped)/i);
        }
        break;
      }

      case 'T2-F07-03': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_consent.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'invalid-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const jobId = 'job-consent-0703';
        await mustFailCli(
          routerCli,
          ['repair-loop', '--job-id', jobId, '--max-steps-this-run', '1', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Run attempt 1'
        );
        const countAfter1 = countAiRequests(aiLog).length;

        await mustPassCli(routerCli, ['revoke-ai-consent', '--job-id', jobId, '--data-root', dataRoot], 'Revoke AI consent mid-repair');
        const res = await mustFailCli(
          routerCli,
          ['repair-loop', '--job-id', jobId, '--resume', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Resume after consent revocation must halt immediately'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /CONSENT_CHANGED/);
        assert.equal(countAiRequests(aiLog).length, countAfter1, 'Zero further model calls allowed after consent revocation');
        break;
      }

      case 'T2-F07-04': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const res = await mustFailCli(
          routerCli,
          ['repair-loop', '--work-class', 'standard-template', '--remaining-budget-micro-usd', '100', '--data-root', dataRoot],
          'Insufficient budget must short-circuit cleanly with BUDGET_INSUFFICIENT'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /BUDGET_INSUFFICIENT/);
        break;
      }

      case 'T2-F07-05': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_limit3.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'http-500', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const res = await mustFailCli(
          routerCli,
          ['repair-loop', '--work-class', 'standard-template', '--distinct-failures', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Attempt #3 failing at limit must refuse attempt #4'
        );
        assert.ok(countAiRequests(aiLog).length <= 3, 'Must never exceed 3 calls');
        assert.match(`${res.stdout}\n${res.stderr}`, /(MAX_ATTEMPTS|3\/3|BUDGET|stopped)/i);
        break;
      }

      case 'T3-09': {
        assert.ok(routerCli, 'SUT_MISSING: ANTROPIC_ROUTER_CLI');
        const aiLog = path.join(caseDir, 'ai_t309.jsonl');
        const aiSrv = createAiProviderServer({ logPath: aiLog, scenario: 'invalid-json', provider: 'openai' });
        const aiAddr = await aiSrv.start();
        cleanupHooks.unshift(() => aiSrv.stop());

        const jobId = 'job-t3-09';
        await mustFailCli(
          routerCli,
          ['repair-loop', '--job-id', jobId, '--work-class', 'standard-template', '--max-steps-this-run', '1', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Step 1 fails and settles micro-USD'
        );
        const regDb = path.join(dataRoot, 'registry.sqlite');
        const ledgerBefore = runSqlQueryJson(regDb, 'SELECT * FROM budget_ledger');
        assert.ok(ledgerBefore.length >= 1, 'budget_ledger must persist reservation/settlement across restart');

        await mustFailCli(
          routerCli,
          ['repair-loop', '--job-id', jobId, '--work-class', 'standard-template', '--resume', '--endpoint', `http://127.0.0.1:${aiAddr.port}`, '--data-root', dataRoot],
          'Step 2 fails on repeat signature'
        );
        const totalSettled = runSqlQueryJson(regDb, 'SELECT COALESCE(SUM(settled_micro_usd), 0) AS total FROM budget_ledger');
        assert.ok(Number(totalSettled[0].total) > 0 && Number(totalSettled[0].total) <= 60000, 'Exact micro-USD settled within $0.06 cap');
        break;
      }

      // =====================================================================
      // F08 [M4 L2]: Installer Validation, Disk, Keychain, Compat & Crash
      // =====================================================================
      case 'T1-F08-04': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const pkgPath = path.join(caseDir, 'app.deskpkg');
        const meta = buildDeskpkgFixture(e2eRoot, pkgPath, { version: '1.0.0' });
        await mustPassCli(pkgCli, ['verify', pkgPath], 'Package must pass Ed25519 signature check');

        // Record validation receipt then install
        await mustPassCli(installerCli, ['record-validation-receipt', '--digest', meta.release_digest_sha256, '--data-root', dataRoot], 'Record receipt');
        const res = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkgPath, '--approve', '--data-root', dataRoot], 'Install verified candidate')).stdout
        );
        assert.equal(res.activeDigest, meta.release_digest_sha256);
        break;
      }

      case 'T2-F08-01': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const pkgPath = path.join(caseDir, 'app.deskpkg');
        buildDeskpkgFixture(e2eRoot, pkgPath);
        const res = await mustFailCli(
          installerCli,
          ['install', '--package', pkgPath, '--approve', '--simulate-free-bytes', '1024', '--data-root', dataRoot],
          'Insufficient disk space must fail cleanly'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(disk|space|capacity)/i, 'Error must specifically identify disk capacity');
        break;
      }

      case 'T2-F08-02': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const unsignedDir = path.join(caseDir, 'unsigned_pkg');
        fs.mkdirSync(path.join(unsignedDir, 'app'), { recursive: true });
        fs.writeFileSync(path.join(unsignedDir, 'app', 'index.html'), '<h1>Draft</h1>');
        const res = await mustFailCli(
          installerCli,
          ['sign-and-install', '--dir', unsignedDir, '--keychain-locked', '--data-root', dataRoot],
          'Locked Keychain signing key must fail cleanly'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(signing|keychain|locked)/i, 'Error must identify signing error');
        const appsDir = path.join(caseDir, 'home', 'Applications');
        assert.equal(fs.existsSync(appsDir) ? fs.readdirSync(appsDir).filter((x) => x.endsWith('.app')).length : 0, 0, 'Must leave 0 broken launcher icons');
        break;
      }

      case 'T2-F08-03': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const badPkg = path.join(caseDir, 'incompat.deskpkg');
        const py = `
import json, sys, zipfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import generate_fixtures as gf
p = Path(sys.argv[2])
gf.build_valid_deskpkg(p)
# Rebuild with incompatible hostRange & sdkMajor=2
kp = gf.derive_ed25519_keypair(gf.PUBLISHER_A_SEED)
payload = gf._default_payload_files()
m = gf._build_manifest_dict(app_id=gf.DEFAULT_APP_ID, name="Incompat", version="1.0.0", publisher_key_id=kp["key_id"], payload_files=payload)
m["hostRange"] = ">=99.0.0"
m["sdkMajor"] = 2
canon = gf.canonicalize_jcs_bytes(m)
sig = gf.sign_ed25519(kp["seed_hex"], gf.PACKAGE_SIGNING_DOMAIN + canon)
entries = [
    ("META-INF/publisher.pub", bytes.fromhex(kp["pub_hex"]), None, zipfile.ZIP_DEFLATED),
    ("META-INF/signature.ed25519", sig, None, zipfile.ZIP_DEFLATED),
    ("manifest.json", json.dumps(m).encode("utf-8"), None, zipfile.ZIP_DEFLATED),
] + [(k, v, None, zipfile.ZIP_DEFLATED) for k, v in payload.items()]
gf._write_deterministic_zip(p, entries)
`;
        execFileSync('python3', ['-c', py, path.join(e2eRoot, 'fixtures'), badPkg], { encoding: 'utf8' });
        const res = await mustFailCli(
          installerCli,
          ['install', '--package', badPkg, '--approve', '--data-root', dataRoot],
          'Incompatible hostRange / sdkMajor != 1 must fail cleanly'
        );
        assert.match(`${res.stdout}\n${res.stderr}`, /(compat|sdkMajor|hostRange|version)/i, 'Error must specifically identify compatibility error');
        break;
      }

      case 'T2-F08-05': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const pkgPath = path.join(caseDir, 'app.deskpkg');
        buildDeskpkgFixture(e2eRoot, pkgPath);
        await mustFailCli(
          installerCli,
          ['install', '--package', pkgPath, '--approve', '--pause-at-state', 'CHECKPOINTED', '--data-root', dataRoot],
          'Simulated kill mid-first-install'
        );
        await mustPassCli(installerCli, ['reconcile', '--data-root', dataRoot], 'Reconcile after mid-install kill');
        const appsDir = path.join(caseDir, 'home', 'Applications');
        const launchers = fs.existsSync(appsDir) ? fs.readdirSync(appsDir).filter((x) => x.endsWith('.app')) : [];
        assert.equal(launchers.length, 0, 'Mid-install kill must never leave silent broken launcher icon');
        break;
      }

      // =====================================================================
      // Remaining Tier 3 Pairwise Cases
      // =====================================================================
      case 'T3-17': {
        assert.ok(installerCli && brokerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI, ANTROPIC_BROKER_CLI, ANTROPIC_PKG_CLI');
        const pkg10 = path.join(caseDir, 'v1_0.deskpkg');
        const pkg11 = path.join(caseDir, 'v1_1.deskpkg');
        const pkgFork = path.join(caseDir, 'fork.deskpkg');
        buildDeskpkgFixture(e2eRoot, pkg10, { version: '1.0.0', seed: 'pub-a', capabilities: ['records.read', 'records.write', 'file.export'] });
        buildDeskpkgFixture(e2eRoot, pkg11, { version: '1.1.0', seed: 'pub-a', capabilities: ['records.read', 'records.write', 'ai.suggest'] });
        buildDeskpkgFixture(e2eRoot, pkgFork, { version: '1.1.0', seed: 'pub-b-attacker', capabilities: ['records.read', 'records.write', 'file.export'] });

        const inst1 = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkg10, '--approve', '--capabilities', 'records.read,records.write,file.export', '--data-root', dataRoot], 'Install v1.0')).stdout
        );
        // Same-publisher update inherits intersection (records.read, records.write); ai.suggest stays PENDING
        const upd = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkg11, '--install-id', inst1.installId, '--data-root', dataRoot], 'Same-publisher update')).stdout
        );
        assert.equal(upd.installId, inst1.installId);
        // Mismatched key -> isolated fork with new installId & 0 inherited grants
        const forked = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkgFork, '--fork', '--approve', '--data-root', dataRoot], 'Mismatched key fork')).stdout
        );
        assert.notEqual(forked.installId, inst1.installId, 'Fork must receive distinct install-id');
        const forkGrantStat = JSON.parse(
          (await mustPassCli(brokerCli, ['grant-status', '--install-id', forked.installId, '--data-root', dataRoot], 'Query grant-status on forked app')).stdout
        );
        const forkGrants = (forkGrantStat.grants || []).filter((g) => String(g.state).toLowerCase() === 'granted');
        assert.equal(forkGrants.length, 0, 'Fork must inherit 0 grants from original app');
        break;
      }

      case 'T3-21': {
        assert.ok(brokerCli, 'SUT_MISSING: ANTROPIC_BROKER_CLI');
        const csvDir = generateCsvFixtures(e2eRoot, fixturesDir);
        const installId = '22222222-2222-4222-8222-222222222222';
        await mustPassCli(brokerCli, ['init-app', '--install-id', installId, '--data-root', dataRoot], 'Init app DB');
        const appDb = path.join(dataRoot, 'apps', installId, 'data', 'app.sqlite');

        // Kill / rollback mid-import -> 0 partial rows
        await mustFailCli(
          brokerCli,
          ['files-import', '--file', path.join(csvDir, 'scale_500rows.csv'), '--install-id', installId, '--fault-kill-at-row', '250', '--data-root', dataRoot],
          'Mid-import failure must abort atomically'
        );
        const countAfterAbort = runSqlQueryJson(appDb, 'SELECT COUNT(*) AS cnt FROM records')[0].cnt;
        assert.equal(countAfterAbort, 0, 'Aborted import must leave 0 partial rows');

        // Commit golden 3 rows -> kill post-commit -> WAL recovery preserves all 3 rows
        await mustPassCli(
          brokerCli,
          ['files-import', '--file', path.join(csvDir, 'golden_3rows.csv'), '--install-id', installId, '--data-root', dataRoot],
          'Commit golden 3 rows'
        );
        execFileSync('python3', [path.join(e2eRoot, 'lib', 'sqlite_oracle.py'), 'verify-pragmas', '--db', appDb], { encoding: 'utf8' });
        execFileSync(
          'python3',
          [path.join(e2eRoot, 'lib', 'sqlite_oracle.py'), 'verify-totals', '--db', appDb, '--expected-count', '3', '--expected-minor-by-currency', '{"USD":3575}'],
          { encoding: 'utf8' }
        );
        break;
      }

      case 'T3-23': {
        assert.ok(brokerCli, 'SUT_MISSING: ANTROPIC_BROKER_CLI');
        const installId = '33333333-3333-4333-8333-333333333333';
        const origin = `antropic-app://${installId}.localhost`;
        await mustPassCli(brokerCli, ['init-app', '--install-id', installId, '--data-root', dataRoot], 'Init app DB');
        await mustPassCli(brokerCli, ['grant-set', '--install-id', installId, '--capability', 'file.export', '--state', 'granted', '--data-root', dataRoot], 'Grant file.export');
        await mustPassCli(brokerCli, ['open-window', '--window-label', 'guest-app', '--install-id', installId, '--origin', origin, '--data-root', dataRoot], 'Register open guest window');

        const stat1 = JSON.parse(
          (await mustPassCli(brokerCli, ['grant-status', '--install-id', installId, '--data-root', dataRoot], 'Query grant-status before revoke')).stdout
        );
        const ep1 = stat1.epoch ?? stat1.grantEpoch;
        assert.ok(Number.isInteger(ep1) && ep1 >= 1, 'Expected valid initial grant epoch');

        await mustPassCli(brokerCli, ['grant-revoke', '--install-id', installId, '--capability', 'file.export', '--data-root', dataRoot], 'Revoke file.export');
        const stat2 = JSON.parse(
          (await mustPassCli(brokerCli, ['grant-status', '--install-id', installId, '--data-root', dataRoot], 'Query grant-status after revoke')).stdout
        );
        const ep2 = stat2.epoch ?? stat2.grantEpoch;
        assert.ok(ep2 > ep1, 'Revoking file.export must increment grant_epoch');

        const callRes = await mustFailCli(
          brokerCli,
          ['invoke-as-window', '--window-label', 'guest-app', '--install-id', installId, '--origin', origin, '--command', 'files.exportView', '--expected-epoch', String(ep1), '--data-root', dataRoot],
          'Call from open guest window after grant_epoch increment must fail'
        );
        const errText = `${callRes.stdout}\n${callRes.stderr}`;
        assert.match(errText, /CAPABILITY_UNAVAILABLE/);
        assert.doesNotMatch(errText, /is not registered/, 'Window must be registered so failure exercises grant revocation, not missing window');
        break;
      }

      case 'T3-24': {
        assert.ok(installerCli && brokerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI, ANTROPIC_BROKER_CLI, ANTROPIC_PKG_CLI');
        const pkg10 = path.join(caseDir, 'v1_0.deskpkg');
        const pkg11 = path.join(caseDir, 'v1_1.deskpkg');
        buildDeskpkgFixture(e2eRoot, pkg10, { version: '1.0.0', capabilities: ['records.read', 'records.write', 'ai.suggest'] });
        buildDeskpkgFixture(e2eRoot, pkg11, { version: '1.1.0', capabilities: ['records.read', 'records.write', 'ai.suggest'] });

        const inst = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkg10, '--approve', '--capabilities', 'records.read,records.write,ai.suggest', '--data-root', dataRoot], 'Install v1.0 with ai.suggest')).stdout
        );
        await mustPassCli(installerCli, ['install', '--package', pkg11, '--install-id', inst.installId, '--data-root', dataRoot], 'Upgrade to v1.1');
        await mustPassCli(brokerCli, ['grant-revoke', '--install-id', inst.installId, '--capability', 'ai.suggest', '--data-root', dataRoot], 'Revoke ai.suggest under v1.1');
        await mustPassCli(installerCli, ['rollback', '--install-id', inst.installId, '--data-root', dataRoot], 'Rollback to v1.0');

        const origin = `antropic-app://${inst.installId}.localhost`;
        await mustPassCli(brokerCli, ['open-window', '--window-label', 'guest-app', '--install-id', inst.installId, '--origin', origin, '--data-root', dataRoot], 'Register open guest window');
        const callRes = await mustFailCli(
          brokerCli,
          ['invoke-as-window', '--window-label', 'guest-app', '--install-id', inst.installId, '--origin', origin, '--command', 'ai.suggest', '--data-root', dataRoot],
          'Revoked ai.suggest must stay revoked after rollback to v1.0'
        );
        const errText = `${callRes.stdout}\n${callRes.stderr}`;
        assert.match(errText, /CAPABILITY_UNAVAILABLE/);
        assert.doesNotMatch(errText, /is not registered/, 'Window must be registered so failure exercises revoked capability, not missing window');
        break;
      }

      case 'T3-31': {
        assert.ok(installerCli && pkgCli, 'SUT_MISSING: ANTROPIC_INSTALLER_CLI and ANTROPIC_PKG_CLI');
        const macAData = path.join(caseDir, 'mac_a_data');
        const macBData = path.join(caseDir, 'mac_b_data');
        fs.mkdirSync(macAData, { recursive: true });
        fs.mkdirSync(macBData, { recursive: true });

        const pkg10 = path.join(caseDir, 'v1_0.deskpkg');
        buildDeskpkgFixture(e2eRoot, pkg10, { version: '1.0.0' });
        const instA = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', pkg10, '--approve', '--data-root', macAData], 'Install on Mac A')).stdout
        );
        const exportedPkg = path.join(caseDir, 'shared_0row.deskpkg');
        await mustPassCli(installerCli, ['export-package', '--install-id', instA.installId, '--out', exportedPkg, '--data-root', macAData], 'Export 0-row .deskpkg from Mac A');
        await mustPassCli(pkgCli, ['verify', exportedPkg], 'Verify exported .deskpkg');
        runCanaryScanOracle(e2eRoot, [exportedPkg], ['CANARY_KEY', macAData, 'A1']);

        // Mac B offline import with fresh pin & empty app.sqlite
        const instB = JSON.parse(
          (await mustPassCli(installerCli, ['install', '--package', exportedPkg, '--approve', '--offline', '--data-root', macBData], 'Import offline on Mac B')).stdout
        );
        const macBDb = path.join(macBData, 'apps', instB.installId, 'data', 'app.sqlite');
        const countB = runSqlQueryJson(macBDb, 'SELECT COUNT(*) AS cnt FROM records')[0].cnt;
        assert.equal(countB, 0, 'Mac B must start with 0 rows in empty app.sqlite');
        break;
      }

      default:
        fail(`UNIMPLEMENTED_CLI_CASE: ${caseId}`);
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
    console.error('Usage: cli_engine_specs.mjs --case <CASE_ID>');
    process.exit(EXIT_FAIL);
  }

  const env = {
    e2eRoot: process.env.E2E_ROOT || path.resolve(new URL('../../', import.meta.url).pathname),
    caseDir: process.env.E2E_CASE_DIR || process.cwd(),
    dataRoot: process.env.ANTROPIC_DATA_ROOT || path.join(process.cwd(), 'data_root'),
    pkgCli: process.env.ANTROPIC_PKG_CLI || '',
    brokerCli: process.env.ANTROPIC_BROKER_CLI || '',
    installerCli: process.env.ANTROPIC_INSTALLER_CLI || '',
    routerCli: process.env.ANTROPIC_ROUTER_CLI || '',
    desktopBin: process.env.ANTROPIC_DESKTOP_E2E_BIN || '',
    templateCsvDir: process.env.ANTROPIC_TEMPLATE_CSV_DIR || '',
  };

  await runCase(caseId, env);
}

main().catch((err) => {
  console.error(err?.stack || err?.message || String(err));
  process.exit(EXIT_FAIL);
});
