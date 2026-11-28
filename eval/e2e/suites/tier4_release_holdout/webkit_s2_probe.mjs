#!/usr/bin/env node
/**
 * Playwright WebKit S2 geometric bounds, hit-testing, keyboard navigation,
 * and @axe-core/playwright accessibility probe for tier4_release_holdout.
 *
 * Modes:
 *   --mode s2-check        Verify live/served guest or Studio page at 1024x768
 *   --mode s2-fault-probe  Verify S2 geometric & hit-test detector catches CSS/DOM faults
 */

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { webkit } = require(path.resolve(process.env.E2E_ROOT || '.', 'node_modules/playwright'));
const AxeBuilder = require(path.resolve(process.env.E2E_ROOT || '.', 'node_modules/@axe-core/playwright')).default;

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

    const interactive = document.querySelectorAll('button, input, select, a[href], [role="button"], [tabindex]:not([tabindex="-1"])');
    for (const el of interactive) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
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

async function runS2Check(args) {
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

    // Keyboard navigation probe
    await page.keyboard.press('Tab');
    const activeTag = await page.evaluate(() => document.activeElement?.tagName || 'BODY');

    // Run @axe-core/playwright accessibility scan
    const axeResults = await new AxeBuilder({ page }).analyze();
    const seriousOrCrit = (axeResults.violations || []).filter(
      (v) => v.impact === 'critical' || v.impact === 'serious'
    );
    if (seriousOrCrit.length > 0) {
      throw new Error(
        `S2 a11y critical/serious violations (${seriousOrCrit.length}): ${seriousOrCrit.map((v) => v.id).join(', ')}`
      );
    }

    // Resize & capture during/after
    await page.setViewportSize({ width: 900, height: 700 });
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, 'during.png') });
    await page.setViewportSize({ width: 1024, height: 768 });
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, 'after.png') });

    console.log(
      JSON.stringify({
        ok: true,
        mode: 's2-check',
        viewport: '1024x768',
        activeTagAfterTab: activeTag,
        interactiveCount: geomBefore.interactiveCount,
        axeViolationsCriticalSerious: seriousOrCrit.length,
      })
    );
  } finally {
    await browser.close();
  }
}

async function runS2FaultProbe(args) {
  const faultPath = args['fault-json'];
  if (!faultPath) throw new Error('--fault-json is required for s2-fault-probe');
  const fault = JSON.parse(fs.readFileSync(faultPath, 'utf8'));
  const inj = fault.injection_spec || {};

  // Serve synthetic page reproducing the exact layout_clipping injection_spec
  const extraCss =
    inj.defect_type === 'css_override' || inj.defect_type === 'css_overlay_occlusion'
      ? inj.rule || ''
      : '';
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
    <div class="review-table-body" data-testid="review-table-body">
      <div>A1 Parts 10.50</div>
    </div>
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
      console.error(JSON.stringify({ ok: false, error: 'Fault injection was NOT detected by S2 geometry checker', fault: fault.variant_id }));
      process.exit(1);
    }
    console.log(JSON.stringify({ ok: true, caught: true, variant_id: fault.variant_id, issues: geom.issues }));
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.mode === 's2-check') {
    await runS2Check(args);
  } else if (args.mode === 's2-fault-probe') {
    await runS2FaultProbe(args);
  } else {
    console.error('Usage: webkit_s2_probe.mjs --mode <s2-check|s2-fault-probe> ...');
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
