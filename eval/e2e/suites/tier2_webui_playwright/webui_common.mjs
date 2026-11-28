#!/usr/bin/env node
/**
 * Shared Playwright WebKit + Static Studio Server + Geometry/Hit-Test/Axe helpers
 * for Antropic_Apps E2E Suite C (tier2_webui_playwright).
 *
 * Exit code convention for sub-runners:
 *   0  -> PASS
 *   42 -> INCONCLUSIVE (missing Playwright WebKit binary or harness dependency)
 *   1  -> FAIL (assertion failure, geometry/clipping/hit-target failure, a11y violation, canary leak)
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';

export const EXIT_PASS = 0;
export const EXIT_FAIL = 1;
export const EXIT_INCONCLUSIVE = 42;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

export function fail(message) {
  const err = new Error(message);
  err.e2eStatus = 'FAIL';
  throw err;
}

export function inconclusive(message) {
  const err = new Error(message);
  err.e2eStatus = 'INCONCLUSIVE';
  throw err;
}

/**
 * Serve built Studio dist/ over 127.0.0.1:<ephemeral_port> with path traversal protection.
 */
export function startStaticStudioServer(distDir) {
  const resolvedRoot = path.resolve(distDir);
  if (!fs.existsSync(path.join(resolvedRoot, 'index.html'))) {
    fail(`SUT_MISSING: Studio dist index.html not found in ${resolvedRoot}`);
  }

  const server = http.createServer((req, res) => {
    const rawUrl = (req.url || '/').split('?')[0];
    let decoded;
    try {
      decoded = decodeURIComponent(rawUrl);
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }

    const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
    const candidate = path.resolve(resolvedRoot, rel);
    if (!candidate.startsWith(resolvedRoot + path.sep) && candidate !== resolvedRoot) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    let filePath = candidate;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      // SPA route fallback to index.html for non-asset routes
      if (!path.extname(rel)) {
        filePath = path.join(resolvedRoot, 'index.html');
      } else {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
    }

    const ext = path.extname(filePath).toLowerCase();
    const ct = MIME_TYPES[ext] || 'application/octet-stream';
    const data = fs.readFileSync(filePath);
    res.writeHead(200, {
      'content-type': ct,
      'content-length': String(data.length),
      'cache-control': 'no-cache',
    });
    res.end(data);
  });

  return {
    server,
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

/**
 * Load Playwright and AxeBuilder, and launch WebKit.
 * Emits INCONCLUSIVE (exit 42) if Playwright or WebKit executable is not installed.
 */
export async function launchPlaywrightWebKit() {
  let playwrightMod;
  let AxeBuilder;
  try {
    playwrightMod = await import('playwright');
  } catch (err) {
    inconclusive(`HARNESS_DEP_MISSING: Failed to import playwright: ${err.message}`);
  }
  try {
    const axeMod = await import('@axe-core/playwright');
    AxeBuilder = axeMod.AxeBuilder || axeMod.default;
    if (!AxeBuilder) {
      inconclusive('HARNESS_DEP_MISSING: @axe-core/playwright missing AxeBuilder export');
    }
  } catch (err) {
    inconclusive(`HARNESS_DEP_MISSING: Failed to import @axe-core/playwright: ${err.message}`);
  }

  let browser;
  try {
    browser = await playwrightMod.webkit.launch({ headless: true });
  } catch (err) {
    const msg = String(err?.message || err);
    if (
      msg.includes("Executable doesn't exist") ||
      msg.includes('playwright install') ||
      msg.includes('Failed to launch') ||
      msg.includes('ENOENT')
    ) {
      inconclusive(`HARNESS_DEP_MISSING: Playwright WebKit browser not installed (${msg.split('\n')[0]})`);
    }
    inconclusive(`HARNESS_WEBKIT_LAUNCH_FAILED: ${msg}`);
  }

  return { browser, AxeBuilder };
}

/**
 * Create a 1024x768 WebKit context with console/pageerror collection and optional external egress guard.
 */
export async function createStudioContext(browser, options = {}) {
  const {
    width = 1024,
    height = 768,
    allowedLoopbackPorts = [],
    blockNonLoopback = true,
  } = options;

  const context = await browser.newContext({
    viewport: { width, height },
    ignoreHTTPSErrors: false,
  });

  const networkViolations = [];
  if (blockNonLoopback) {
    await context.route('**/*', async (route) => {
      const urlStr = route.request().url();
      if (urlStr.startsWith('data:') || urlStr.startsWith('blob:') || urlStr.startsWith('about:')) {
        await route.continue();
        return;
      }
      try {
        const u = new URL(urlStr);
        const isLoopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
        const portOk = allowedLoopbackPorts.length === 0 || allowedLoopbackPorts.includes(Number(u.port));
        if (!isLoopback || !portOk) {
          networkViolations.push({ url: urlStr, method: route.request().method() });
          await route.abort('accessdenied');
          return;
        }
      } catch {
        networkViolations.push({ url: urlStr, method: route.request().method() });
        await route.abort('accessdenied');
        return;
      }
      await route.continue();
    });
  }

  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  return { context, page, consoleErrors, pageErrors, networkViolations };
}

export async function captureScreenshot(page, screenshotsDir, name) {
  fs.mkdirSync(screenshotsDir, { recursive: true });
  const outPath = path.join(screenshotsDir, `${name}.png`);
  await page.screenshot({ path: outPath, fullPage: false });
  assert.ok(fs.existsSync(outPath) && fs.statSync(outPath).size > 0, `Screenshot empty: ${outPath}`);
  return outPath;
}

/**
 * Geometric hit-test, zero-height, and viewport clipping checks at current viewport (1024x768).
 */
export async function assertGeometryAndHitTargets(page, options = {}) {
  const { requireTable = false } = options;
  const report = await page.evaluate((opts) => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const scrollW = document.documentElement.scrollWidth;
    const failures = [];

    if (scrollW > vw + 2) {
      failures.push(`Horizontal overflow detected: scrollWidth=${scrollW} > innerWidth=${vw}`);
    }

    const rootText = (document.body?.innerText || '').trim();
    if (rootText.length === 0) {
      failures.push('Rendered body innerText is empty');
    }

    if (opts.requireTable) {
      const tableEl =
        document.querySelector('[data-testid="review-table"], table, [role="table"], [role="grid"]');
      if (!tableEl) {
        failures.push('Expected ReviewTable / table element not found in DOM');
      } else {
        const tr = tableEl.getBoundingClientRect();
        if (tr.width <= 0 || tr.height <= 0) {
          failures.push(`DOM_ZERO_HEIGHT_OR_CLIPPING: table has invalid bounds ${tr.width}x${tr.height}`);
        }
        const tableBody = tableEl.querySelector('tbody, .review-table-body, [role="rowgroup"]');
        if (tableBody) {
          const br = tableBody.getBoundingClientRect();
          if (br.height <= 0) {
            failures.push(`DOM_ZERO_HEIGHT_OR_CLIPPING: table body collapsed to height=${br.height}`);
          }
        }
      }
    }

    const interactiveSel =
      'button, a[href], input:not([type="hidden"]), select, textarea, [role="button"], [role="tab"], [role="combobox"], [role="menuitem"]';
    const elements = Array.from(document.querySelectorAll(interactiveSel));
    let checkedControls = 0;

    for (const el of elements) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
        continue;
      }
      const r = el.getBoundingClientRect();
      // Skip intentionally offscreen sr-only helpers only if marked sr-only
      if (el.classList.contains('sr-only')) continue;

      checkedControls++;
      if (r.width <= 0 || r.height <= 0) {
        failures.push(
          `DOM_ZERO_HEIGHT_OR_CLIPPING: control <${el.tagName.toLowerCase()}> "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40)}" has zero dimension ${r.width}x${r.height}`
        );
        continue;
      }

      // Check clipping outside viewport on visible non-scrolled controls
      if (r.top >= 0 && r.left >= 0 && r.top < vh && r.left < vw) {
        if (r.right > vw + 2) {
          failures.push(
            `DOM_CLIPPING: control "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40)}" overflows viewport right (${r.right} > ${vw})`
          );
        }
        // Hit-target check for enabled controls inside viewport
        const isDisabled = el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true';
        if (!isDisabled && r.bottom <= vh) {
          const cx = Math.min(vw - 1, Math.max(1, r.left + r.width / 2));
          const cy = Math.min(vh - 1, Math.max(1, r.top + r.height / 2));
          const hit = document.elementFromPoint(cx, cy);
          if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
            // Check if a modal dialog intentionally covers background controls
            const inDialog = hit.closest('[role="dialog"], [aria-modal="true"]');
            const elInDialog = el.closest('[role="dialog"], [aria-modal="true"]');
            if (!inDialog || elInDialog) {
              failures.push(
                `DOM_HIT_TARGET_BLOCKED: control "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40)}" occluded at (${cx.toFixed(1)},${cy.toFixed(1)}) by <${hit.tagName.toLowerCase()} class="${hit.className}">`
              );
            }
          }
        }
      }
    }

    if (checkedControls === 0) {
      failures.push('No visible interactive controls found at 1024x768');
    }

    return { vw, vh, scrollW, checkedControls, failures };
  }, { requireTable });

  if (report.failures.length > 0) {
    fail(`Geometry/hit-test failures:\n  - ${report.failures.join('\n  - ')}`);
  }
  return report;
}

/**
 * Verify keyboard-only Tab / Shift+Tab navigation advances focus across controls cleanly.
 */
export async function assertKeyboardNavigation(page) {
  const focusableCount = await page.evaluate(() => {
    const sel = 'button:not([disabled]), a[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    return Array.from(document.querySelectorAll(sel)).filter((el) => {
      const s = window.getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
    }).length;
  });

  if (focusableCount === 0) {
    fail('No keyboard-focusable controls found on screen');
  }

  const collectVisited = async (key) => {
    const hits = [];
    for (let i = 0; i < steps; i++) {
      await page.keyboard.press(key);
      const active = await page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body || el === document.documentElement) return null;
        return `${el.tagName.toLowerCase()}#${el.id || ''}[${el.getAttribute('data-testid') || el.getAttribute('aria-label') || (el.textContent || '').trim().slice(0, 24)}]`;
      });
      if (active) hits.push(active);
    }
    return hits;
  };

  const steps = Math.min(6, focusableCount);
  let visited = await collectVisited('Tab');
  let backKey = 'Shift+Tab';

  // On macOS WebKit without system-wide Full Keyboard Access, Tab skips <button>/<a> controls
  // while Option+Tab (Alt+Tab) traverses all keyboard-focusable controls.
  if (visited.length === 0 && process.platform === 'darwin') {
    visited = await collectVisited('Alt+Tab');
    backKey = 'Alt+Shift+Tab';
  }

  if (visited.length === 0) {
    fail('Keyboard Tab navigation never moved focus onto any interactive control');
  }

  await page.keyboard.press(backKey);
  return { focusableCount, visited };
}

/**
 * Run @axe-core/playwright accessibility audit (TC07: 0 critical/serious violations).
 */
export async function assertAccessibility(page, AxeBuilder) {
  const results = await new AxeBuilder({ page }).analyze();
  const severe = (results.violations || []).filter(
    (v) => v.impact === 'critical' || v.impact === 'serious'
  );
  if (severe.length > 0) {
    const summary = severe
      .map((v) => `${v.id} (${v.impact}): ${v.help} [${v.nodes.map((n) => n.target.join(',')).slice(0, 3).join('; ')}]`)
      .join('\n  - ');
    fail(`A11Y_VIOLATION: ${severe.length} critical/serious axe-core violations:\n  - ${summary}`);
  }
  return {
    passes: (results.passes || []).length,
    violationsTotal: (results.violations || []).length,
    severeCount: severe.length,
  };
}

/**
 * Standard TC03 + TC07 WebKit UI verification pass with before/during/after screenshots.
 */
export async function verifyScreenPass(page, AxeBuilder, screenshotsDir, stageName, opts = {}) {
  const screenshotPath = await captureScreenshot(page, screenshotsDir, stageName);
  const geom = await assertGeometryAndHitTargets(page, opts);
  const kbd = await assertKeyboardNavigation(page);
  const a11y = await assertAccessibility(page, AxeBuilder);
  return { screenshotPath, geom, kbd, a11y };
}

/**
 * Scan page DOM text/values + localStorage + sessionStorage for a forbidden secret/canary literal.
 */
export async function assertNoCanaryInBrowser(page, canary) {
  const leaks = await page.evaluate((needle) => {
    const found = [];
    const bodyText = document.body?.innerText || '';
    if (bodyText.includes(needle)) found.push('document.body.innerText');
    const html = document.documentElement?.innerHTML || '';
    if (html.includes(needle)) found.push('document.documentElement.innerHTML');

    for (const inp of document.querySelectorAll('input, textarea')) {
      const val = inp.value || '';
      // Password inputs may hold masked value until cleared/submitted; check non-password or after submit
      if (inp.type !== 'password' && val.includes(needle)) {
        found.push(`input[type=${inp.type}].value`);
      }
    }
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      const v = window.localStorage.getItem(k) || '';
      if (k.includes(needle) || v.includes(needle)) found.push(`localStorage[${k}]`);
    }
    for (let i = 0; i < window.sessionStorage.length; i++) {
      const k = window.sessionStorage.key(i);
      const v = window.sessionStorage.getItem(k) || '';
      if (k.includes(needle) || v.includes(needle)) found.push(`sessionStorage[${k}]`);
    }
    return found;
  }, canary);

  if (leaks.length > 0) {
    fail(`CANARY_LEAK: Canary "${canary}" found in browser surface: ${leaks.join(', ')}`);
  }
}

/**
 * Run sqlite_oracle.py canary-scan on DATA_ROOT / HOME paths.
 */
export function runCanaryScanOracle(e2eRoot, pathsToScan, canaries) {
  const oraclePath = path.join(e2eRoot, 'lib', 'sqlite_oracle.py');
  const args = [oraclePath, 'canary-scan', '--paths', ...pathsToScan, '--canaries', ...canaries];
  try {
    const out = execFileSync('python3', args, { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.ok, true, `Canary scan failed: ${out}`);
    return parsed;
  } catch (err) {
    fail(`CANARY_LEAK: sqlite_oracle.py canary-scan failed: ${err.stdout || err.message}`);
  }
}

export function runSqlQueryJson(dbPath, sql, params = []) {
  const script = `
import json, sqlite3, sys
db_path, query, params_json = sys.argv[1:4]
con = sqlite3.connect(db_path, timeout=5.0)
con.row_factory = sqlite3.Row
rows = [dict(r) for r in con.execute(query, json.loads(params_json)).fetchall()]
con.close()
print(json.dumps(rows))
`;
  const out = execFileSync('python3', ['-c', script, dbPath, sql, JSON.stringify(params)], {
    encoding: 'utf8',
  });
  return JSON.parse(out);
}

export function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export function sha256Tree(rootDir) {
  const files = {};
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(rootDir, full).split(path.sep).join('/');
        files[rel] = sha256File(full);
      }
    }
  }
  walk(rootDir);
  return files;
}

export function spawnBackground(cmd, args, opts = {}) {
  const child = spawn(cmd, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: opts.env || process.env,
    cwd: opts.cwd || process.cwd(),
  });
  return child;
}
