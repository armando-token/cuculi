#!/usr/bin/env node
/**
 * Stage S2 Playwright WebKit probe (1024x768 DOM geometry, hit-testing,
 * keyboard focus, @axe-core/playwright a11y, screenshots, and fault probes).
 * Resolves Playwright & @axe-core/playwright from eval/e2e/node_modules without
 * adding a package.json inside eval/runner/.
 */

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const require = createRequire(import.meta.url);

function resolveModule(modName) {
  const candidates = [
    process.env.E2E_ROOT ? path.resolve(process.env.E2E_ROOT, 'node_modules', modName) : null,
    path.resolve(repoRoot, 'eval/e2e/node_modules', modName),
    path.resolve(repoRoot, 'apps/studio/node_modules', modName),
    modName,
  ].filter(Boolean);

  for (const c of candidates) {
    try {
      return require(c);
    } catch {
      // try next
    }
  }
  throw new Error(`HARNESS_DEP_MISSING: Unable to resolve ${modName} from eval/e2e/node_modules`);
}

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

async function checkGeometryAndHitTests(page) {
  return await page.evaluate(() => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const issues = [];

    const checkEl = (el, label) => {
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) {
        issues.push(`${label}: zero dimension (${r.width}x${r.height})`);
        return;
      }
      if (r.right > vw + 1 || r.bottom > vh + 1 || r.left < -1 || r.top < -1) {
        issues.push(`${label}: clipped outside viewport ${vw}x${vh} (rect=${JSON.stringify(r)})`);
      }
      const cx = Math.min(vw - 1, Math.max(0, r.left + r.width / 2));
      const cy = Math.min(vh - 1, Math.max(0, r.top + r.height / 2));
      const topEl = document.elementFromPoint(cx, cy);
      if (!topEl || (topEl !== el && !el.contains(topEl))) {
        issues.push(`${label}: hit-test occluded at (${cx.toFixed(1)},${cy.toFixed(1)}) by ${topEl ? topEl.tagName : 'null'}`);
      }
    };

    const scrollBox = document.querySelector('.review-table-scroll');
    const scrollRect = scrollBox ? scrollBox.getBoundingClientRect() : null;
    const theadEl = document.querySelector('.review-table thead');
    const theadRect = theadEl ? theadEl.getBoundingClientRect() : null;
    const footerEl = document.querySelector('.review-table-footer, tfoot, [data-testid="totals-footer"]');
    const footerRect = footerEl ? footerEl.getBoundingClientRect() : null;

    const interactive = document.querySelectorAll('button, input, select, a[href], [role="button"], [tabindex]:not([tabindex="-1"])');
    for (const el of interactive) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      if (scrollBox && scrollBox.contains(el) && scrollRect && scrollRect.height > 0 && scrollRect.width > 0) {
        const er = el.getBoundingClientRect();
        const visTop = Math.max(scrollRect.top, theadRect ? theadRect.bottom : scrollRect.top);
        const visBot = Math.min(scrollRect.bottom, footerRect && footerRect.top > visTop ? footerRect.top : scrollRect.bottom);
        if (er.bottom > visBot + 1 || er.top < visTop - 1) {
          continue;
        }
      }
      checkEl(el, el.getAttribute('data-testid') || el.id || el.tagName);
    }

    const tableBody = document.querySelector('.review-table-body, table tbody, [data-testid="review-table-body"]');
    if (tableBody) {
      const tr = tableBody.getBoundingClientRect();
      if (tr.height <= 0) {
        issues.push(`review-table-body: zero height (${tr.height})`);
      }
    }

    const footer = document.querySelector('.review-table-footer, tfoot, [data-testid="totals-footer"]');
    if (footer) {
      const fr = footer.getBoundingClientRect();
      if (fr.height <= 0) {
        issues.push(`totals-footer: zero height (${fr.height})`);
      }
      if (fr.bottom > vh + 1 || fr.top < -1) {
        issues.push(`totals-footer: clipped outside viewport (top=${fr.top}, bottom=${fr.bottom}, vh=${vh})`);
      }
    }

    return { interactiveCount: interactive.length, issues };
  });
}

async function runCheckWebkit() {
  const { webkit } = resolveModule('playwright');
  const execPath = webkit.executablePath();
  if (!execPath || !fs.existsSync(execPath)) {
    console.error(JSON.stringify({ ok: false, status: 'inconclusive', reason: 'HARNESS_DEP_MISSING: Playwright WebKit binary not installed', expectedPath: execPath }));
    process.exit(2);
  }
  console.log(JSON.stringify({ ok: true, executablePath: execPath }));
}

async function runS2Check(args) {
  const { webkit } = resolveModule('playwright');
  const AxeBuilder = resolveModule('@axe-core/playwright').default;
  const execPath = webkit.executablePath();
  if (!execPath || !fs.existsSync(execPath)) {
    console.error(JSON.stringify({ ok: false, status: 'inconclusive', reason: 'HARNESS_DEP_MISSING: Playwright WebKit binary not installed' }));
    process.exit(2);
  }

  const url = args.url;
  const shotsDir = args['screenshots-dir'];
  if (!url) throw new Error('--url is required for s2-check');
  if (shotsDir) fs.mkdirSync(shotsDir, { recursive: true });

  const browser = await webkit.launch({ headless: true });
  try {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: 'networkidle', timeout: 20000 });
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, 'before.png') });

    const geomBefore = await checkGeometryAndHitTests(page);
    if (geomBefore.issues.length > 0) {
      throw new Error(`S2 geometry/hit-test issues (before): ${geomBefore.issues.join('; ')}`);
    }

    await page.keyboard.press('Tab');
    const activeTag = await page.evaluate(() => document.activeElement?.tagName || 'BODY');

    const axeResults = await new AxeBuilder({ page }).analyze();
    const seriousOrCrit = (axeResults.violations || []).filter(
      (v) => v.impact === 'critical' || v.impact === 'serious'
    );
    if (seriousOrCrit.length > 0) {
      throw new Error(`S2 a11y critical/serious violations (${seriousOrCrit.length}): ${seriousOrCrit.map((v) => v.id).join(', ')}`);
    }

    await page.setViewportSize({ width: 900, height: 700 });
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, 'during.png') });
    await page.setViewportSize({ width: 1024, height: 768 });
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, 'after.png') });

    console.log(JSON.stringify({
      ok: true,
      mode: 's2-check',
      viewport: '1024x768',
      activeTagAfterTab: activeTag,
      interactiveCount: geomBefore.interactiveCount,
      axeViolationsCriticalSerious: seriousOrCrit.length,
    }));
  } finally {
    await browser.close();
  }
}

async function runS2FaultProbe(args) {
  const { webkit } = resolveModule('playwright');
  const execPath = webkit.executablePath();
  if (!execPath || !fs.existsSync(execPath)) {
    console.error(JSON.stringify({ ok: false, status: 'inconclusive', reason: 'HARNESS_DEP_MISSING: Playwright WebKit binary not installed' }));
    process.exit(2);
  }

  const faultPath = args['fault-json'];
  if (!faultPath) throw new Error('--fault-json is required for s2-fault-probe');
  const fault = JSON.parse(fs.readFileSync(faultPath, 'utf8'));
  const inj = fault.injection_spec || {};
  const extraCss = (inj.defect_type === 'css_override' || inj.defect_type === 'css_overlay_occlusion') ? inj.rule || '' : '';
  const overlayHtml =
    inj.defect_type === 'dom_overlay'
      ? '<div data-testid="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,0.01);z-index:9999;"></div>'
      : inj.defect_type === 'css_overlay_occlusion'
        ? '<div class="occluder-overlay" data-testid="occluder-overlay"></div>'
        : '';

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><title>S2 Fault Probe</title>
<style>
  body { margin: 0; font-family: sans-serif; }
  .review-table-body { height: 220px; overflow: auto; }
  .review-table-footer { padding: 8px; background: #eee; }
  ${extraCss}
</style>
</head>
<body>
  <main>
    <h1>CSV Review</h1>
    <button data-testid="filter-btn">Parts</button>
    <div class="review-table-body" data-testid="review-table-body"><div>A1 Parts 10.50</div></div>
    <div class="review-table-footer review-footer-total" data-testid="totals-footer">Total: 35.75</div>
  </main>
  ${overlayHtml}
</body>
</html>`;

  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const browser = await webkit.launch({ headless: true });
  try {
    const vp = inj.viewport || { width: 1024, height: 768 };
    const context = await browser.newContext({ viewport: vp });
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' });
    const geom = await checkGeometryAndHitTests(page);
    if (geom.issues.length === 0) {
      console.error(JSON.stringify({ ok: false, caught: false, variant_id: fault.variant_id }));
      process.exit(1);
    }
    console.log(JSON.stringify({ ok: true, caught: true, variant_id: fault.variant_id, issues: geom.issues }));
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function runRefereeBatch(args) {
  const { webkit } = resolveModule('playwright');
  const execPath = webkit.executablePath();
  if (!execPath || !fs.existsSync(execPath)) {
    console.error(JSON.stringify({ ok: false, status: 'inconclusive', reason: 'HARNESS_DEP_MISSING: Playwright WebKit binary not installed' }));
    process.exit(2);
  }

  const manifestPath = args.manifest;
  const outJsonPath = args['out-json'];
  if (!manifestPath || !outJsonPath) {
    throw new Error('--manifest and --out-json are required for referee-batch');
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const rendererDist = path.resolve(repoRoot, 'packages/renderer/dist');
  if (!fs.existsSync(path.join(rendererDist, 'index.html'))) {
    throw new Error(`SUT_MISSING: ${rendererDist}/index.html not found`);
  }

  const mimeTypes = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
  };

  const server = http.createServer((req, res) => {
    const reqPath = (req.url || '/').split('?')[0];
    const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
    const filePath = path.resolve(rendererDist, rel);
    if (!filePath.startsWith(rendererDist) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, { 'content-type': mimeTypes[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}/`;

  const browser = await webkit.launch({ headless: true });
  const results = [];
  try {
    for (const c of manifest.cases || []) {
      const shotsDir = c.screenshots_dir;
      fs.mkdirSync(shotsDir, { recursive: true });
      const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
      try {
        const page = await context.newPage();
        await page.addInitScript((initData) => {
          const sanitizePage = (p) => {
            const out = {
              rows: Array.isArray(p && p.rows) ? p.rows : [],
              filteredTotalMinor: String((p && p.filteredTotalMinor) ?? '0'),
            };
            if (p && typeof p.next === 'string' && p.next.length > 0) {
              out.next = p.next;
            }
            if (p && p.filteredTotalsByCurrency && typeof p.filteredTotalsByCurrency === 'object') {
              out.filteredTotalsByCurrency = p.filteredTotalsByCurrency;
            }
            return out;
          };
          window.__ANTROPIC_HOST_HANDSHAKE__ = { sdkMajor: 1 };
          window.__ANTROPIC_APP_SPEC__ = initData.appSpec;
          window.__ANTROPIC_APP_TITLE__ = initData.title || 'CSV Review';
          window.desktopHost = {
            records: {
              list: async (q) => {
                if (q && q.category && initData.filteredPages && initData.filteredPages[q.category]) {
                  return sanitizePage(initData.filteredPages[q.category]);
                }
                return sanitizePage(initData.allPage);
              },
              update: async (q) => {
                const match = (initData.allPage.rows || []).find((r) => r.id === q.id);
                return match || { id: q.id, category: 'Parts', amountMinor: '0', currency: 'USD', status: 'new', note: '', revision: q.expectedRevision + 1 };
              },
            },
            files: {
              importTable: async () => ({ batchId: '', rows: 0, canceled: true }),
              exportView: async () => ({ written: 0, canceled: true }),
            },
            ai: {
              suggest: async () => ({ suggestion: 'Reviewed', route: 'local', receiptId: 'ref-rcpt' }),
            },
            lifecycle: {
              ready: async () => {},
            },
          };
        }, {
          appSpec: c.app_spec,
          title: `CSV Review (${c.case_id})`,
          allPage: c.all_page,
          filteredPages: c.filtered_pages || {},
        });

        await page.goto(baseUrl, { waitUntil: 'networkidle', timeout: 20000 });
        await page.waitForSelector('[data-testid="review-table"], [data-testid="status-banner"]', { timeout: 10000 });

        const inj = c.fault_injection || null;
        if (inj) {
          if (inj.rule) {
            await page.addStyleTag({ content: inj.rule });
          }
          if (inj.overlay_html) {
            await page.evaluate((html) => {
              const wrap = document.createElement('div');
              wrap.innerHTML = html;
              while (wrap.firstChild) {
                document.body.appendChild(wrap.firstChild);
              }
            }, inj.overlay_html);
          }
        }

        const beforeShot = path.join(shotsDir, 'before.png');
        await page.screenshot({ path: beforeShot });
        const geomBefore = await checkGeometryAndHitTests(page);
        const stateBefore = await page.evaluate(() => {
          const rows = Array.from(document.querySelectorAll('[data-testid="review-table-body"] tr:not(.review-empty-row)'));
          const visRows = rows.filter((tr) => {
            const st = window.getComputedStyle(tr);
            const r = tr.getBoundingClientRect();
            return st.display !== 'none' && st.visibility !== 'hidden' && r.height > 0;
          }).length;
          const ft = document.querySelector('[data-testid="footer-total-value"]');
          return {
            visibleRowCount: visRows,
            footerText: ft ? (ft.textContent || '').trim() : '',
          };
        });

        // During phase: apply category filter if available and unoccluded, else resize viewport
        let usedFilter = false;
        if (c.category_filter && geomBefore.issues.length === 0) {
          const selCount = await page.locator('[data-testid="category-filter"]').count();
          if (selCount > 0) {
            try {
              await page.selectOption('[data-testid="category-filter"]', c.category_filter, { timeout: 2000 });
              await page.waitForTimeout(80);
              usedFilter = true;
            } catch {
              usedFilter = false;
            }
          }
        }
        if (!usedFilter) {
          await page.setViewportSize({ width: 900, height: 700 });
          await page.waitForTimeout(50);
        }

        const duringShot = path.join(shotsDir, 'during.png');
        await page.screenshot({ path: duringShot });
        const geomDuring = await checkGeometryAndHitTests(page);
        const stateDuring = await page.evaluate(() => {
          const rows = Array.from(document.querySelectorAll('[data-testid="review-table-body"] tr:not(.review-empty-row)'));
          const visRows = rows.filter((tr) => {
            const st = window.getComputedStyle(tr);
            const r = tr.getBoundingClientRect();
            return st.display !== 'none' && st.visibility !== 'hidden' && r.height > 0;
          }).length;
          const ft = document.querySelector('[data-testid="footer-total-value"]');
          return {
            visibleRowCount: visRows,
            footerText: ft ? (ft.textContent || '').trim() : '',
          };
        });

        // After phase: clear filter or restore 1024x768 viewport
        if (usedFilter) {
          try {
            await page.click('[data-testid="clear-filter-btn"]', { timeout: 2000 });
            await page.waitForTimeout(80);
          } catch {
            await page.setViewportSize({ width: 1024, height: 768 });
          }
        } else {
          await page.setViewportSize({ width: 1024, height: 768 });
          await page.waitForTimeout(50);
        }

        const afterShot = path.join(shotsDir, 'after.png');
        await page.screenshot({ path: afterShot });
        const geomAfter = await checkGeometryAndHitTests(page);
        const stateAfter = await page.evaluate(() => {
          const rows = Array.from(document.querySelectorAll('[data-testid="review-table-body"] tr:not(.review-empty-row)'));
          const visRows = rows.filter((tr) => {
            const st = window.getComputedStyle(tr);
            const r = tr.getBoundingClientRect();
            return st.display !== 'none' && st.visibility !== 'hidden' && r.height > 0;
          }).length;
          const ft = document.querySelector('[data-testid="footer-total-value"]');
          return {
            visibleRowCount: visRows,
            footerText: ft ? (ft.textContent || '').trim() : '',
          };
        });

        results.push({
          case_id: c.case_id,
          screenshots: { before: beforeShot, during: duringShot, after: afterShot },
          before: { ...stateBefore, geomIssues: geomBefore.issues },
          during: { ...stateDuring, geomIssues: geomDuring.issues },
          after: { ...stateAfter, geomIssues: geomAfter.issues },
        });
      } finally {
        await context.close();
      }
    }
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }

  fs.mkdirSync(path.dirname(outJsonPath), { recursive: true });
  fs.writeFileSync(outJsonPath, JSON.stringify({ ok: true, count: results.length, cases: results }, null, 2));
  console.log(JSON.stringify({ ok: true, mode: 'referee-batch', count: results.length, out_json: outJsonPath }));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.mode === 'check-webkit') {
    await runCheckWebkit();
  } else if (args.mode === 's2-check') {
    await runS2Check(args);
  } else if (args.mode === 's2-fault-probe') {
    await runS2FaultProbe(args);
  } else if (args.mode === 'referee-batch') {
    await runRefereeBatch(args);
  } else {
    console.error('Usage: s2_webkit_probe.mjs --mode <check-webkit|s2-check|s2-fault-probe|referee-batch> ...');
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
