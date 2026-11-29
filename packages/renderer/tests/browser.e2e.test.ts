import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, type Browser, type Page as PwPage } from "playwright";
import AxeBuilder from "@axe-core/playwright";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const RENDERER_DIR = path.resolve(__dirname, "..");
const DIST_DIR = path.join(RENDERER_DIR, "dist");

function findCachedChromiumExecutable(): string | null {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    if (fs.existsSync(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH)) {
      return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    }
  }
  const cacheDir = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
  if (fs.existsSync(cacheDir)) {
    const dirs = fs
      .readdirSync(cacheDir)
      .filter((d) => d.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const dir of dirs) {
      const candidate = path.join(
        cacheDir,
        dir,
        "chrome-mac-arm64",
        "Google Chrome for Testing.app",
        "Contents",
        "MacOS",
        "Google Chrome for Testing",
      );
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
  }
  const pwDefault = chromium.executablePath();
  return pwDefault && fs.existsSync(pwDefault) ? pwDefault : null;
}

const SPEC_V1_0 = {
  specVersion: 1,
  archetype: "review-table",
  entity: "records",
  fields: [
    { id: "category", type: "text" },
    { id: "amountMinor", type: "money", currency: "USD", scale: 2 },
    { id: "status", type: "enum", values: ["new", "approved", "hold"] },
    { id: "note", type: "text", editable: true },
  ],
  views: [
    {
      id: "ledger",
      component: "ReviewTable",
      columns: ["category", "amountMinor", "status", "note"],
      footer: { aggregate: "sum", field: "amountMinor", scope: "all" },
    },
  ],
  actions: [{ id: "save-review", kind: "update", fields: ["status", "note"] }],
};

const SPEC_V1_1 = {
  specVersion: 1,
  archetype: "review-table",
  entity: "records",
  fields: SPEC_V1_0.fields,
  views: [
    {
      id: "ledger",
      component: "ReviewTable",
      columns: ["category", "amountMinor", "status", "note"],
      filter: { field: "category", operator: "equals", optional: true },
      footer: { aggregate: "sum", field: "amountMinor", scope: "filtered" },
    },
  ],
  actions: [
    { id: "save-review", kind: "update", fields: ["status", "note"] },
    { id: "anomaly-hint", kind: "ai.suggest", purpose: "review-anomaly", fields: ["category", "amountMinor", "note"] },
  ],
};

function startStaticDistServer(distDir: string): Promise<{ server: http.Server; url: string }> {
  const mime = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
  } as Record<string, string>;

  const server = http.createServer((req, res) => {
    const reqPath = (req.url ?? "/").split("?")[0] ?? "/";
    const rel = reqPath === "/" ? "index.html" : reqPath.replace(/^\/+/, "");
    const abs = path.resolve(distDir, rel);
    if (!abs.startsWith(distDir) || !fs.existsSync(abs) || fs.statSync(abs).isDirectory()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const ext = path.extname(abs);
    res.writeHead(200, { "content-type": mime[ext] ?? "application/octet-stream" });
    fs.createReadStream(abs).pipe(res);
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("Failed to bind server");
      }
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function installStatefulDesktopHost(
  page: PwPage,
  spec: unknown,
  initialMode: "golden" | "multi-currency" | "empty" = "golden",
) {
  await page.addInitScript(
    ({ appSpec, mode }) => {
      const seedRows =
        mode === "empty"
          ? []
          : mode === "multi-currency"
            ? [
                { id: "A1", category: "Parts", amountMinor: "3575", currency: "USD", status: "new", note: "", revision: 0 },
                { id: "B1", category: "Labor", amountMinor: "-1575", currency: "EUR", status: "new", note: "Credit", revision: 0 },
              ]
            : [
                { id: "A1", category: "Parts", amountMinor: "1050", currency: "USD", status: "new", note: "", revision: 0 },
                { id: "A2", category: "Labor", amountMinor: "2000", currency: "USD", status: "new", note: "", revision: 0 },
                { id: "A3", category: "Parts", amountMinor: "525", currency: "USD", status: "new", note: "", revision: 0 },
              ];

      const state = {
        rows: seedRows,
        readyCalls: 0,
        importArgCounts: [] as number[],
        exportQueries: [] as unknown[],
        aiBehavior: "ok" as "ok" | "offline" | "budget",
        importCanceled: false,
        exportCanceled: false,
        ops: new Map<string, unknown>(),
      };
      (window as unknown as Record<string, unknown>).__TEST_HOST_STATE__ = state;
      (window as unknown as Record<string, unknown>).__ANTROPIC_APP_SPEC__ = appSpec;
      (window as unknown as Record<string, unknown>).__ANTROPIC_HOST_HANDSHAKE__ = { sdkMajor: 1 };

      function computeTotals(rows: typeof seedRows) {
        const byCur: Record<string, bigint> = {};
        for (const r of rows) {
          byCur[r.currency] = (byCur[r.currency] ?? 0n) + BigInt(r.amountMinor);
        }
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(byCur)) {
          out[k] = v.toString();
        }
        const keys = Object.keys(out);
        return {
          filteredTotalMinor: keys.length === 1 ? (out[keys[0]!] ?? "0") : "0",
          filteredTotalsByCurrency: out,
        };
      }

      (window as unknown as Record<string, unknown>).desktopHost = {
        records: {
          async list(q: { category?: string; filterField?: "category" | "status"; filterValue?: string; limit: number }) {
            let filtered = state.rows;
            if (q.category) {
              filtered = filtered.filter((r) => r.category === q.category);
            } else if (q.filterField === "category" && q.filterValue) {
              filtered = filtered.filter((r) => r.category === q.filterValue);
            } else if (q.filterField === "status" && q.filterValue) {
              filtered = filtered.filter((r) => r.status === q.filterValue);
            }
            const totals = computeTotals(filtered);
            return {
              rows: filtered.slice(0, q.limit).map((r) => ({ ...r })),
              ...totals,
            };
          },
          async update(q: { id: string; expectedRevision: number; patch: { status?: "new" | "approved" | "hold"; note?: string }; operationId: string }) {
            const row = state.rows.find((r) => r.id === q.id);
            if (!row) {
              throw { code: "STORAGE_ERROR", retryable: false, requestId: "req-missing", message: "Row missing" };
            }
            if (row.revision !== q.expectedRevision) {
              throw {
                code: "REVISION_CONFLICT",
                retryable: true,
                requestId: "req-rev",
                currentRevision: row.revision,
                message: "Expected revision mismatch",
              };
            }
            if (q.patch.status !== undefined) row.status = q.patch.status;
            if (q.patch.note !== undefined) row.note = q.patch.note;
            row.revision += 1;
            return { ...row };
          },
        },
        files: {
          async importTable(...args: unknown[]) {
            state.importArgCounts.push(args.length);
            if (state.importCanceled) {
              return { batchId: "", rows: 0, canceled: true };
            }
            return { batchId: "batch-1", rows: state.rows.length };
          },
          async exportView(q: { category?: string; filterField?: "category" | "status"; filterValue?: string }) {
            state.exportQueries.push(q);
            if (state.exportCanceled) {
              return { written: 0, canceled: true };
            }
            let filtered = state.rows;
            if (q.category) {
              filtered = filtered.filter((r) => r.category === q.category);
            } else if (q.filterField === "category" && q.filterValue) {
              filtered = filtered.filter((r) => r.category === q.filterValue);
            } else if (q.filterField === "status" && q.filterValue) {
              filtered = filtered.filter((r) => r.status === q.filterValue);
            }
            return { written: filtered.length };
          },
        },
        ai: {
          async suggest(q: { purpose: "review-anomaly"; rowIds: string[] }) {
            if (state.aiBehavior === "offline") {
              throw {
                code: "CAPABILITY_UNAVAILABLE",
                retryable: false,
                requestId: "req-ai-off",
                reason: "OFFLINE",
                message: "Local AI offline",
              };
            }
            if (state.aiBehavior === "budget") {
              throw {
                code: "BUDGET_INSUFFICIENT",
                retryable: false,
                requestId: "req-ai-budget",
                reason: "QUOTA_EXCEEDED",
                message: "Daily cap reached",
              };
            }
            return {
              suggestion: `Verified ${q.rowIds.join(",")}`,
              route: "local" as const,
              receiptId: "rcpt-001",
            };
          },
        },
        lifecycle: {
          async ready() {
            state.readyCalls += 1;
          },
        },
      };
    },
    { appSpec: spec, mode: initialMode },
  );
}

async function assertGeometryAndA11y(page: PwPage, viewports: Array<{ width: number; height: number }>) {
  for (const vp of viewports) {
    await page.setViewportSize(vp);
    const report = await page.evaluate(() => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const issues: string[] = [];

      if (document.documentElement.scrollWidth > vw + 2) {
        issues.push(`Horizontal overflow ${document.documentElement.scrollWidth} > ${vw}`);
      }
      const table = document.querySelector('[data-testid="review-table"]');
      const tbody = document.querySelector('[data-testid="review-table-body"]');
      const tfoot = document.querySelector('[data-testid="totals-footer"]');
      if (!table || !tbody || !tfoot) {
        issues.push("Missing required table/tbody/tfoot selectors");
      } else {
        const br = tbody.getBoundingClientRect();
        const fr = tfoot.getBoundingClientRect();
        if (br.height <= 0) issues.push(`tbody height <= 0 (${br.height})`);
        if (fr.height <= 0) issues.push(`tfoot height <= 0 (${fr.height})`);
        if (fr.bottom > vh + 1 || fr.top < -1) {
          issues.push(`tfoot clipped outside viewport ${vh}: top=${fr.top}, bottom=${fr.bottom}`);
        }
      }

      const controls = document.querySelectorAll(
        'button, input:not([type="hidden"]), select, a[href], [tabindex]:not([tabindex="-1"])',
      );
      for (const el of controls) {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden") continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) {
          issues.push(`zero size control ${el.tagName}`);
          continue;
        }
        if (r.right > vw + 1 || r.bottom > vh + 1 || r.left < -1 || r.top < -1) {
          issues.push(`clipped control ${el.getAttribute("data-testid") ?? el.tagName}`);
        }
        const cx = Math.min(vw - 1, Math.max(1, r.left + r.width / 2));
        const cy = Math.min(vh - 1, Math.max(1, r.top + r.height / 2));
        const hit = document.elementFromPoint(cx, cy);
        if (!hit || (hit !== el && !el.contains(hit) && !hit.contains(el))) {
          issues.push(`occluded control ${el.getAttribute("data-testid") ?? el.tagName}`);
        }
      }
      return issues;
    });
    expect(report, `Geometry issues at ${vp.width}x${vp.height}`).toEqual([]);
  }

  const axe = await new AxeBuilder({ page }).analyze();
  const severe = axe.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  expect(severe).toEqual([]);
}

const CHROMIUM_EXE = findCachedChromiumExecutable();
const describeBrowser = CHROMIUM_EXE ? describe : describe.skip;

describe("@antropic/renderer bundle safety", () => {
  beforeAll(() => {
    execFileSync("npx", ["vite", "build"], { cwd: RENDERER_DIR, stdio: "pipe" });
  });

  it("produces deterministic static dist with zero external URLs or eval", () => {
    const html = fs.readFileSync(path.join(DIST_DIR, "index.html"), "utf8");
    const js = fs.readFileSync(path.join(DIST_DIR, "assets", "index.js"), "utf8");
    const css = fs.readFileSync(path.join(DIST_DIR, "assets", "style.css"), "utf8");

    expect(html).not.toMatch(/https?:\/\//i);
    expect(js).not.toMatch(/https?:\/\/cdn/i);
    expect(js).not.toContain("__TAURI__");
    expect(js).not.toMatch(/\beval\s*\(/);
    expect(js).not.toMatch(/new\s+Function\s*\(/);
    expect(css).toContain(".review-table-body");
    expect(css).toContain(".review-table-footer");
    expect(css).toContain(".review-footer-total");
  });
});

describeBrowser("@antropic/renderer Chromium DOM, geometry, keyboard & a11y", () => {
  let browser: Browser;
  let server: http.Server;
  let url: string;

  beforeAll(async () => {
    execFileSync("npx", ["vite", "build"], { cwd: RENDERER_DIR, stdio: "pipe" });
    const started = await startStaticDistServer(DIST_DIR);
    server = started.server;
    url = started.url;
    browser = await chromium.launch({
      headless: true,
      executablePath: CHROMIUM_EXE!,
    });
  }, 30000);

  afterAll(async () => {
    await browser?.close();
    if (server) {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 30000);

  it("renders v1.0.0 without filter, shows $35.75, passes geometry & axe-core at 1024x768/1280x800/900x700", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const networkViolations: string[] = [];
    await context.route("**/*", (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith(url) || reqUrl.startsWith("data:") || reqUrl.startsWith("blob:")) {
        return route.continue();
      }
      networkViolations.push(reqUrl);
      return route.abort("accessdenied");
    });

    const page = await context.newPage();
    const pageErrors: string[] = [];
    page.on("pageerror", (e) => pageErrors.push(e.message));
    await installStatefulDesktopHost(page, SPEC_V1_0, "golden");
    await page.goto(url, { waitUntil: "networkidle" });

    await page.locator('[data-testid="review-table"]').waitFor();
    expect(await page.locator('[data-testid="category-filter"]').count()).toBe(0);
    expect(await page.locator('[data-testid="totals-footer"]').innerText()).toContain("$35.75");
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__TAURI__)).toBeUndefined();
    expect(await page.evaluate(() => (window as unknown as { __TEST_HOST_STATE__: { readyCalls: number } }).__TEST_HOST_STATE__.readyCalls)).toBe(1);

    await page.keyboard.press("Tab");
    const activeTag = await page.evaluate(() => document.activeElement?.tagName);
    expect(activeTag).not.toBe("BODY");

    await assertGeometryAndA11y(page, [
      { width: 1024, height: 768 },
      { width: 1280, height: 800 },
      { width: 900, height: 700 },
    ]);

    expect(networkViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
    await context.close();
  }, 30000);

  it("supports v1.1.0 filter, persistence across reload, REVISION_CONFLICT merge, cross-window sync, and AI accept/dismiss", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    page.setDefaultTimeout(3000);
    await installStatefulDesktopHost(page, SPEC_V1_1, "golden");
    await page.goto(url, { waitUntil: "networkidle" });

    // Filter to Parts -> $15.75
    await page.selectOption('[data-testid="category-filter"]', "Parts");
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="totals-footer"]')?.textContent ?? "").includes("$15.75"),
    );

    // Reload -> filter preference persists
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="totals-footer"]')?.textContent ?? "").includes("$15.75"),
    );
    expect(await page.locator('[data-testid="category-filter"]').inputValue()).toBe("Parts");

    // Clear filter -> $35.75
    await page.click('[data-testid="clear-filter-btn"]');
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="totals-footer"]')?.textContent ?? "").includes("$35.75"),
    );

    // Cross-window sync preserves active unsaved draft on A2 while updating A3
    const noteInputs = page.locator('[data-testid="row-note-input"]');
    await noteInputs.nth(1).fill("Unsaved draft on A2");
    await noteInputs.nth(1).focus();
    await page.evaluate(() => {
      const st = (window as unknown as { __TEST_HOST_STATE__: { rows: Array<{ id: string; note: string; revision: number }> } }).__TEST_HOST_STATE__;
      const a3 = st.rows.find((r) => r.id === "A3")!;
      a3.note = "Peer window edit";
      a3.revision += 1;
      window.dispatchEvent(new CustomEvent("antropic:records-changed"));
    });
    await page.waitForFunction(() => {
      const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('[data-testid="row-note-input"]'));
      return inputs[2]?.value === "Peer window edit" && inputs[1]?.value === "Unsaved draft on A2";
    });

    // REVISION_CONFLICT on A1 -> preserve draft -> Reapply Draft merges at new revision
    await noteInputs.nth(0).fill("Local A1 note");
    await page.evaluate(() => {
      const st = (window as unknown as { __TEST_HOST_STATE__: { rows: Array<{ id: string; note: string; revision: number }> } }).__TEST_HOST_STATE__;
      const a1 = st.rows.find((r) => r.id === "A1")!;
      a1.note = "Server advanced";
      a1.revision = 3;
    });
    await page.locator('[data-testid="row-save-btn"]').nth(0).click();
    await page.locator('[data-testid="conflict-banner"]').waitFor({ state: "visible" });
    expect(await page.locator('[data-testid="conflict-banner"]').innerText()).toContain("v3");
    await page.click('[data-testid="conflict-reapply-btn"]');
    await page.locator('[data-testid="conflict-banner"]').waitFor({ state: "hidden" });
    expect(await noteInputs.nth(0).inputValue()).toBe("Local A1 note");

    // Import/Export canceled state + 0-arg importTable check
    await page.evaluate(() => {
      const st = (window as unknown as { __TEST_HOST_STATE__: { importCanceled: boolean; exportCanceled: boolean } }).__TEST_HOST_STATE__;
      st.importCanceled = true;
      st.exportCanceled = true;
    });
    await page.click('[data-testid="import-table-btn"]');
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="status-banner"]')?.textContent ?? "").includes("Import canceled"),
    );
    await page.click('[data-testid="export-view-btn"]');
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="status-banner"]')?.textContent ?? "").includes("Export canceled"),
    );
    const importArgs = await page.evaluate(
      () => (window as unknown as { __TEST_HOST_STATE__: { importArgCounts: number[] } }).__TEST_HOST_STATE__.importArgCounts,
    );
    expect(importArgs).toEqual([0]);

    // AI Suggest -> Dismiss -> Accept -> CAPABILITY_UNAVAILABLE keeps table usable
    await page.locator('[data-testid="row-select-checkbox"]').nth(0).check();
    await page.click('[data-testid="ai-suggest-btn"]');
    await page.locator('[data-testid="ai-suggestion-banner"]').waitFor({ state: "visible" });
    expect(await page.locator('[data-testid="ai-suggestion-banner"]').innerText()).toContain("rcpt-001");
    await page.click('[data-testid="ai-dismiss-btn"]');
    await page.locator('[data-testid="ai-suggestion-banner"]').waitFor({ state: "hidden" });
    expect(await noteInputs.nth(0).inputValue()).toBe("Local A1 note");

    await page.click('[data-testid="ai-suggest-btn"]');
    await page.click('[data-testid="ai-accept-btn"]');
    await page.waitForFunction(() => {
      const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('[data-testid="row-note-input"]'));
      return inputs[0]?.value === "Verified A1";
    });

    await page.evaluate(() => {
      (window as unknown as { __TEST_HOST_STATE__: { aiBehavior: string } }).__TEST_HOST_STATE__.aiBehavior = "offline";
    });
    await page.locator('[data-testid="row-select-checkbox"]').nth(0).check();
    await page.click('[data-testid="ai-suggest-btn"]');
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="status-banner"]')?.textContent ?? "").includes("OFFLINE"),
    );

    await assertGeometryAndA11y(page, [{ width: 1024, height: 768 }]);
    await context.close();
  }, 30000);

  it("renders empty table with non-zero tbody height and multi-currency buckets cleanly", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });

    const pageEmpty = await context.newPage();
    await installStatefulDesktopHost(pageEmpty, SPEC_V1_1, "empty");
    await pageEmpty.goto(url, { waitUntil: "networkidle" });
    await pageEmpty.locator('[data-testid="review-table"]').waitFor();
    await assertGeometryAndA11y(pageEmpty, [{ width: 1024, height: 768 }]);

    const pageMulti = await context.newPage();
    await installStatefulDesktopHost(pageMulti, SPEC_V1_1, "multi-currency");
    await pageMulti.goto(url, { waitUntil: "networkidle" });
    await pageMulti.locator('[data-testid="totals-footer"]').waitFor();
    const footerText = await pageMulti.locator('[data-testid="totals-footer"]').innerText();
    expect(footerText).toContain("EUR: -€15.75");
    expect(footerText).toContain("USD: $35.75");
    await assertGeometryAndA11y(pageMulti, [{ width: 1024, height: 768 }]);

    await context.close();
  }, 30000);

  it("renders status=hold filter with filtered vs all footer scope and reordered columns", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });

    const specStatusFiltered = {
      ...SPEC_V1_1,
      views: [
        {
          id: "ledger",
          component: "ReviewTable",
          columns: ["note", "status", "amountMinor", "category"],
          filter: { field: "status", operator: "equals", optional: true },
          footer: { aggregate: "sum", field: "amountMinor", scope: "filtered" },
        },
      ],
    };

    const page = await context.newPage();
    await installStatefulDesktopHost(page, specStatusFiltered, "golden");
    await page.addInitScript(() => {
      const st = (window as unknown as { __TEST_HOST_STATE__: { rows: Array<{ id: string; status: string }> } }).__TEST_HOST_STATE__;
      st.rows[1]!.status = "hold"; // A2 ($20.00)
      st.rows[2]!.status = "hold"; // A3 ($5.25)
    });
    await page.goto(url, { waitUntil: "networkidle" });

    // Column headers must reflect reordered columns (plus Select & Revision & Save)
    const headers = await page.locator("thead th").allInnerTexts();
    expect(headers).toEqual(["Select", "Note", "Status", "Amount", "Category", "Revision & Save"]);

    // Status filter control must exist with label "Status" and NOT category-filter
    expect(await page.locator('[data-testid="status-filter"]').count()).toBe(1);
    expect(await page.locator('[data-testid="category-filter"]').count()).toBe(0);

    await page.selectOption('[data-testid="status-filter"]', "hold");
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="totals-footer"]')?.textContent ?? "").includes("$25.25"),
    );
    expect(await page.locator('[data-testid="totals-footer"]').innerText()).toContain("Filtered Total (2 records)");

    // Export honors status filter
    await page.click('[data-testid="export-view-btn"]');
    await page.waitForFunction(() =>
      (document.querySelector('[data-testid="status-banner"]')?.textContent ?? "").includes("Exported 2 rows"),
    );
    const exportQueries = await page.evaluate(
      () => (window as unknown as { __TEST_HOST_STATE__: { exportQueries: unknown[] } }).__TEST_HOST_STATE__.exportQueries,
    );
    expect(exportQueries.at(-1)).toEqual({ filterField: "status", filterValue: "hold" });

    await context.close();
  }, 30000);

  it("verifies 7-row invoice dataset across all 5 filter and footer scope DOM configurations", async () => {
    const sevenRows = [
      { id: "R01", category: "Parts", amountMinor: "1234", currency: "USD", status: "new", note: "", revision: 0 },
      { id: "R02", category: "Labor", amountMinor: "2005", currency: "USD", status: "hold", note: "", revision: 0 },
      { id: "R03", category: "Parts", amountMinor: "10", currency: "USD", status: "new", note: "", revision: 0 },
      { id: "R04", category: "Freight", amountMinor: "849", currency: "USD", status: "new", note: "", revision: 0 },
      { id: "R05", category: "Labor", amountMinor: "1102", currency: "USD", status: "new", note: "", revision: 0 },
      { id: "R06", category: "Parts", amountMinor: "375", currency: "USD", status: "hold", note: "", revision: 0 },
      { id: "R07", category: "Freight", amountMinor: "25", currency: "USD", status: "new", note: "", revision: 0 },
    ] as const;

    const configs = [
      {
        name: "status+filtered",
        columns: ["status", "category", "amountMinor", "note"],
        expectedHeaders: ["Status", "Category", "Amount", "Note", "Revision & Save"],
        filter: { field: "status", operator: "equals", optional: false },
        footer: { aggregate: "sum", field: "amountMinor", scope: "filtered" as const },
        unfilteredLabel: "Filtered Total (7 records)",
        filterTestId: '[data-testid="status-filter"]',
        absentTestId: '[data-testid="category-filter"]',
        selectVal: "hold",
        filteredRows: 2,
        filteredLabel: "Filtered Total (2 records)",
        filteredAmount: "$23.80",
      },
      {
        name: "status+all",
        columns: ["category", "amountMinor", "status", "note"],
        expectedHeaders: ["Category", "Amount", "Status", "Note", "Revision & Save"],
        filter: { field: "status", operator: "equals", optional: false },
        footer: { aggregate: "sum", field: "amountMinor", scope: "all" as const },
        unfilteredLabel: "Total (all 7 records)",
        filterTestId: '[data-testid="status-filter"]',
        absentTestId: '[data-testid="category-filter"]',
        selectVal: "hold",
        filteredRows: 2,
        filteredLabel: "Total (all 7 records)",
        filteredAmount: "$56.00",
      },
      {
        name: "category+filtered",
        columns: ["category", "amountMinor", "status", "note"],
        expectedHeaders: ["Category", "Amount", "Status", "Note", "Revision & Save"],
        filter: { field: "category", operator: "equals", optional: true },
        footer: { aggregate: "sum", field: "amountMinor", scope: "filtered" as const },
        unfilteredLabel: "Filtered Total (7 records)",
        filterTestId: '[data-testid="category-filter"]',
        absentTestId: '[data-testid="status-filter"]',
        selectVal: "Parts",
        filteredRows: 3,
        filteredLabel: "Filtered Total (3 records)",
        filteredAmount: "$16.19",
      },
      {
        name: "category+all",
        columns: ["note", "category", "amountMinor", "status"],
        expectedHeaders: ["Note", "Category", "Amount", "Status", "Revision & Save"],
        filter: { field: "category", operator: "equals", optional: true },
        footer: { aggregate: "sum", field: "amountMinor", scope: "all" as const },
        unfilteredLabel: "Total (all 7 records)",
        filterTestId: '[data-testid="category-filter"]',
        absentTestId: '[data-testid="status-filter"]',
        selectVal: "Parts",
        filteredRows: 3,
        filteredLabel: "Total (all 7 records)",
        filteredAmount: "$56.00",
      },
      {
        name: "no-filter",
        columns: ["category", "amountMinor", "status", "note"],
        expectedHeaders: ["Category", "Amount", "Status", "Note", "Revision & Save"],
        filter: undefined,
        footer: { aggregate: "sum", field: "amountMinor", scope: "all" as const },
        unfilteredLabel: "Total (all 7 records)",
        filterTestId: null,
        absentTestId: null,
        selectVal: null,
        filteredRows: 7,
        filteredLabel: "Total (all 7 records)",
        filteredAmount: "$56.00",
      },
    ];

    for (const cfg of configs) {
      const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
      const spec = {
        specVersion: 1,
        archetype: "review-table",
        entity: "records",
        fields: SPEC_V1_0.fields,
        views: [
          {
            id: "ledger",
            component: "ReviewTable",
            columns: cfg.columns,
            ...(cfg.filter ? { filter: cfg.filter } : {}),
            footer: cfg.footer,
          },
        ],
        actions: [{ id: "save-review", kind: "update", fields: ["status", "note"] }],
      };

      const page = await context.newPage();
      await installStatefulDesktopHost(page, spec, "golden");
      await page.addInitScript((rows) => {
        const st = (window as unknown as { __TEST_HOST_STATE__: { rows: unknown[] } }).__TEST_HOST_STATE__;
        st.rows = rows.map((r) => ({ ...r }));
      }, sevenRows);
      await page.goto(url, { waitUntil: "networkidle" });
      await page.locator('[data-testid="totals-footer"]').waitFor();

      const headers = await page.locator("thead th").allInnerTexts();
      expect(headers, `headers mismatch for ${cfg.name}`).toEqual(cfg.expectedHeaders);
      expect(await page.locator('tbody tr[data-row-id]').count(), `initial rows for ${cfg.name}`).toBe(7);

      const initFooter = await page.locator('[data-testid="totals-footer"]').innerText();
      expect(initFooter, `initial label for ${cfg.name}`).toContain(cfg.unfilteredLabel);
      expect(initFooter, `initial amount for ${cfg.name}`).toContain("$56.00");

      if (cfg.filterTestId && cfg.absentTestId && cfg.selectVal) {
        expect(await page.locator(cfg.filterTestId).count(), `present filter for ${cfg.name}`).toBe(1);
        expect(await page.locator(cfg.absentTestId).count(), `absent filter for ${cfg.name}`).toBe(0);

        await page.selectOption(cfg.filterTestId, cfg.selectVal);
        await page.waitForFunction(
          ({ expectedRows, expectedAmount }) => {
            const rows = document.querySelectorAll("tbody tr[data-row-id]").length;
            const ft = document.querySelector('[data-testid="totals-footer"]')?.textContent ?? "";
            return rows === expectedRows && ft.includes(expectedAmount);
          },
          { expectedRows: cfg.filteredRows, expectedAmount: cfg.filteredAmount },
        );
        const filteredFooter = await page.locator('[data-testid="totals-footer"]').innerText();
        expect(filteredFooter, `filtered label for ${cfg.name}`).toContain(cfg.filteredLabel);
        expect(filteredFooter, `filtered amount for ${cfg.name}`).toContain(cfg.filteredAmount);
      } else {
        expect(await page.locator('[data-testid="status-filter"]').count(), `status absent for ${cfg.name}`).toBe(0);
        expect(await page.locator('[data-testid="category-filter"]').count(), `category absent for ${cfg.name}`).toBe(0);
      }
      await context.close();
    }
  }, 45000);
});
