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
const STUDIO_DIR = path.resolve(__dirname, "..");
const DIST_DIR = path.join(STUDIO_DIR, "dist");
const DIST_BROWSER_FIXTURE_DIR = path.join(STUDIO_DIR, "dist-browser-fixture");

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

function startStaticDistServer(distDir: string): Promise<{ server: http.Server; url: string; port: number }> {
  const mime: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
  };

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
      resolve({ server, url: `http://127.0.0.1:${addr.port}`, port: addr.port });
    });
  });
}

function startMock401Server(): Promise<{ server: http.Server; port: number; requests: string[] }> {
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    // Respond cleanly with CORS + 401 echoing Authorization header to verify Studio never displays it
    const auth = req.headers.authorization ?? "none";
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "content-type,authorization",
        "access-control-allow-methods": "GET,POST,OPTIONS",
      });
      res.end();
      return;
    }
    res.writeHead(401, {
      "content-type": "application/json",
      "access-control-allow-origin": "*",
    });
    res.end(JSON.stringify({ error: { message: `Unauthorized header: ${auth}`, code: 401 } }));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("Failed to bind mock 401 server");
      resolve({ server, port: addr.port, requests });
    });
  });
}

function startMock200AiServer(): Promise<{
  server: http.Server;
  port: number;
  requests: Array<{ method: string; url: string; auth: string; body: string }>;
}> {
  const requests: Array<{ method: string; url: string; auth: string; body: string }> = [];
  const server = http.createServer((req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "content-type,authorization",
        "access-control-allow-methods": "GET,POST,OPTIONS",
      });
      res.end();
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", () => {
      requests.push({
        method: req.method ?? "",
        url: req.url ?? "",
        auth: req.headers.authorization ?? "",
        body: Buffer.concat(chunks).toString("utf8"),
      });
      res.writeHead(200, {
        "content-type": "application/json",
        "access-control-allow-origin": "*",
      });
      res.end(JSON.stringify({ id: "mock-resp", choices: [{ message: { content: "ok" } }] }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("Failed to bind mock 200 server");
      resolve({ server, port: addr.port, requests });
    });
  });
}

async function assertWebuiCommonHitTargets(page: PwPage, opts: { requireTable?: boolean } = {}) {
  const failures = await page.evaluate((innerOpts) => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const out: string[] = [];

    if (document.documentElement.scrollWidth > vw + 2) {
      out.push(`Horizontal overflow ${document.documentElement.scrollWidth} > ${vw}`);
    }
    if (innerOpts.requireTable) {
      const table = document.querySelector('[data-testid="review-table"]');
      const tbody = document.querySelector('[data-testid="review-table-body"]');
      if (!table || !tbody) {
        out.push("Missing table/tbody");
      } else {
        const tr = table.getBoundingClientRect();
        const br = tbody.getBoundingClientRect();
        if (tr.width <= 0 || tr.height <= 0 || br.height <= 0) {
          out.push("Table or tbody collapsed");
        }
      }
    }

    const sel =
      'button, a[href], input:not([type="hidden"]), select, textarea, [role="button"], [tabindex]:not([tabindex="-1"])';
    for (const el of document.querySelectorAll(sel)) {
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") continue;
      if (el.classList.contains("sr-only")) continue;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) {
        out.push(`DOM_ZERO_HEIGHT_OR_CLIPPING: ${el.tagName}`);
        continue;
      }
      if (r.top >= 0 && r.left >= 0 && r.top < vh && r.left < vw) {
        if (r.right > vw + 2) {
          out.push(`DOM_CLIPPING: ${el.tagName}`);
        }
        const isDisabled = el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true";
        if (!isDisabled && r.bottom <= vh) {
          const cx = Math.min(vw - 1, Math.max(1, r.left + r.width / 2));
          const cy = Math.min(vh - 1, Math.max(1, r.top + r.height / 2));
          const hit = document.elementFromPoint(cx, cy);
          if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
            const inDialog = hit.closest('[role="dialog"], [aria-modal="true"]');
            const elInDialog = el.closest('[role="dialog"], [aria-modal="true"]');
            if (!inDialog || elInDialog) {
              out.push(
                `DOM_HIT_TARGET_BLOCKED: ${el.getAttribute("data-testid") ?? el.tagName} occluded by ${hit.tagName}.${hit.className}`,
              );
            }
          }
        }
      }
    }
    return out;
  }, opts);
  expect(failures).toEqual([]);
}

async function assertStrictS2GeometryAndA11y(
  page: PwPage,
  viewports: Array<{ width: number; height: number }>,
  opts: { requireTable?: boolean; requireAllControlsInViewport?: boolean } = {},
) {
  for (const vp of viewports) {
    await page.setViewportSize(vp);
    const report = await page.evaluate((innerOpts) => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const issues: string[] = [];

      if (document.documentElement.scrollWidth > vw + 2) {
        issues.push(`Horizontal overflow ${document.documentElement.scrollWidth} > ${vw}`);
      }

      if (innerOpts.requireTable) {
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
      }

      const controls = document.querySelectorAll(
        'button, input, select, textarea, a[href], [role="button"], [tabindex]:not([tabindex="-1"])',
      );
      for (const el of controls) {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden") continue;
        if ((el as HTMLInputElement).type === "hidden") {
          issues.push(`Found forbidden input[type=hidden]: ${el.id || el.getAttribute("data-testid")}`);
          continue;
        }
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) {
          issues.push(`Zero dimension control ${el.getAttribute("data-testid") ?? el.tagName}`);
          continue;
        }
        if (r.right > vw + 1 || r.left < -1) {
          issues.push(`Horizontal clip ${el.getAttribute("data-testid") ?? el.tagName}: ${r.left}..${r.right} in ${vw}`);
        }
        if (innerOpts.requireAllControlsInViewport && (r.bottom > vh + 1 || r.top < -1)) {
          issues.push(`Vertical clip ${el.getAttribute("data-testid") ?? el.tagName}: ${r.top}..${r.bottom} in ${vh}`);
        }
        if (r.top >= 0 && r.bottom <= vh + 1 && !el.hasAttribute("disabled")) {
          const cx = Math.min(vw - 1, Math.max(0, r.left + r.width / 2));
          const cy = Math.min(vh - 1, Math.max(0, r.top + r.height / 2));
          const topEl = document.elementFromPoint(cx, cy);
          if (!topEl || (topEl !== el && !el.contains(topEl))) {
            issues.push(
              `Occluded control ${el.getAttribute("data-testid") ?? el.tagName} by ${topEl?.tagName ?? "null"}`,
            );
          }
        }
      }
      return issues;
    }, opts);
    expect(report, `Geometry issues at ${vp.width}x${vp.height}`).toEqual([]);
  }

  const axe = await new AxeBuilder({ page }).analyze();
  const severe = axe.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  expect(severe).toEqual([]);
}

async function assertNoSecretInBrowser(page: PwPage, needle: string) {
  const leaks = await page.evaluate((secret) => {
    const found: string[] = [];
    if ((document.body?.innerText ?? "").includes(secret)) found.push("innerText");
    if ((document.documentElement?.innerHTML ?? "").includes(secret)) found.push("innerHTML");
    for (const inp of document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea")) {
      if (inp.value.includes(secret)) found.push(`input(${inp.type}).value`);
    }
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i)!;
      const v = window.localStorage.getItem(k) ?? "";
      if (k.includes(secret) || v.includes(secret)) found.push(`localStorage[${k}]`);
    }
    for (let i = 0; i < window.sessionStorage.length; i++) {
      const k = window.sessionStorage.key(i)!;
      const v = window.sessionStorage.getItem(k) ?? "";
      if (k.includes(secret) || v.includes(secret)) found.push(`sessionStorage[${k}]`);
    }
    return found;
  }, needle);
  expect(leaks).toEqual([]);
}

const CHROMIUM_EXE = findCachedChromiumExecutable();
const describeBrowser = CHROMIUM_EXE ? describe : describe.skip;

describe("@antropic/studio bundle safety", () => {
  beforeAll(() => {
    execFileSync("npx", ["vite", "build"], {
      cwd: STUDIO_DIR,
      stdio: "pipe",
      env: { ...process.env, NODE_ENV: "production" },
    });
    execFileSync("npx", ["vite", "build", "--mode", "browser-fixture"], {
      cwd: STUDIO_DIR,
      stdio: "pipe",
      env: { ...process.env, NODE_ENV: "production" },
    });
  });

  it("builds deterministic dist files with zero external URLs, eval, new Function, __TAURI__, or browser-fixture code", () => {
    const html = fs.readFileSync(path.join(DIST_DIR, "index.html"), "utf8");
    const js = fs.readFileSync(path.join(DIST_DIR, "assets", "index.js"), "utf8");
    const css = fs.readFileSync(path.join(DIST_DIR, "assets", "style.css"), "utf8");

    expect(html).not.toMatch(/https?:\/\//i);
    expect(css).not.toMatch(/https?:\/\//i);
    // Strip standard W3C XML namespace URIs and React's prod error decoder prefix bundled inside react-dom
    const jsUserUrlsStripped = js
      .replace(/https?:\/\/www\.w3\.org\/[^\s"'`)]+/g, "")
      .replace(/https:\/\/react\.dev\/errors\//g, "");
    expect(jsUserUrlsStripped).not.toMatch(/https?:\/\//i);
    expect(js).not.toContain("__TAURI__");
    expect(js).not.toContain("BrowserFixtureBridge");
    expect(js).not.toContain("11111111-1111-4111-8111-111111111111");
    expect(js).not.toContain("golden-v1-0-0-digest");
    expect(js).not.toMatch(/\beval\s*\(/);
    expect(js).not.toMatch(/new\s+Function\s*\(/);
    expect(css).toContain(".studio-shell");
    expect(css).toContain(".review-table-footer");

    const fixtureJs = fs.readFileSync(
      path.join(DIST_BROWSER_FIXTURE_DIR, "assets", "index.js"),
      "utf8",
    );
    expect(fixtureJs).toContain("11111111-1111-4111-8111-111111111111");
  });
});

describeBrowser("@antropic/studio 8-screen Chromium E2E & axe-core", () => {
  let browser: Browser;
  let server: http.Server;
  let prodServer: http.Server;
  let url: string;
  let prodUrl: string;
  let serverPort: number;

  beforeAll(async () => {
    execFileSync("npx", ["vite", "build"], {
      cwd: STUDIO_DIR,
      stdio: "pipe",
      env: { ...process.env, NODE_ENV: "production" },
    });
    execFileSync("npx", ["vite", "build", "--mode", "browser-fixture"], {
      cwd: STUDIO_DIR,
      stdio: "pipe",
      env: { ...process.env, NODE_ENV: "production" },
    });
    const started = await startStaticDistServer(DIST_BROWSER_FIXTURE_DIR);
    server = started.server;
    url = started.url;
    serverPort = started.port;

    const startedProd = await startStaticDistServer(DIST_DIR);
    prodServer = startedProd.server;
    prodUrl = startedProd.url;

    browser = await chromium.launch({
      headless: true,
      executablePath: CHROMIUM_EXE!,
    });
  }, 30000);

  afterAll(async () => {
    await browser?.close();
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    if (prodServer) {
      await new Promise<void>((resolve) => prodServer.close(() => resolve()));
    }
  });

  it("renders Native Bridge Unavailable in production dist without __TAURI_INTERNALS__ and allows Sample Data only", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(prodUrl, { waitUntil: "networkidle" });

    await page.locator('[data-testid="native-bridge-unavailable"]').waitFor();
    const bodyText = await page.locator("body").innerText();
    expect(bodyText).toContain("Native Bridge Unavailable");
    expect(bodyText).not.toContain("Supplier CSV Review");
    expect(bodyText).not.toContain("11111111-1111-4111-8111-111111111111");
    expect(await page.locator('[data-testid="nav-install"]').count()).toBe(0);

    const axe = await new AxeBuilder({ page }).analyze();
    const serious = axe.violations.filter(
      (v) => v.impact === "critical" || v.impact === "serious",
    );
    expect(serious).toEqual([]);

    await page.click('[data-testid="try-sample-app"]');
    await page.locator('[data-testid="review-table"]').waitFor();
    const sampleBody = await page.locator("body").innerText();
    expect(sampleBody).toContain("Sample Data");
    expect(sampleBody).toContain("$35.75");

    await context.close();
  }, 30000);

  it("renders all 8 screens with zero clipping, zero occlusion, keyboard Tab, and 0 critical/serious axe violations", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    const pageErrors: string[] = [];
    page.on("pageerror", (e) => pageErrors.push(e.message));

    await page.goto(url, { waitUntil: "networkidle" });
    // Screen 1 strict S2 check: every interactive control fits inside 1024x768 and 900x700
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 1280, height: 800 },
        { width: 900, height: 700 },
      ],
      { requireAllControlsInViewport: true },
    );
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe("BODY");

    const screenConfigs: Array<{ testId: string; requireTable?: boolean }> = [
      { testId: "nav-create-spreadsheet" },
      { testId: "nav-draft-preview", requireTable: true },
      { testId: "nav-install" },
      { testId: "nav-installed-app", requireTable: true },
      { testId: "nav-ai-privacy" },
      { testId: "nav-history-recovery" },
      { testId: "nav-share-export" },
    ];

    for (const cfg of screenConfigs) {
      await page.click(`[data-testid="${cfg.testId}"]`);
      await assertStrictS2GeometryAndA11y(
        page,
        [
          { width: 1024, height: 768 },
          { width: 1280, height: 800 },
          { width: 900, height: 700 },
        ],
        { requireTable: cfg.requireTable },
      );
    }

    expect(pageErrors).toEqual([]);
    await context.close();
  }, 45000);

  it("covers Screen 1 (Sample App, secret hygiene, 401 probe, 8GB warning, strict local-only)", async () => {
    const mock401 = await startMock401Server();
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const networkViolations: string[] = [];
    await context.route("**/*", (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith("data:") || reqUrl.startsWith("blob:")) {
        return route.continue();
      }
      const u = new URL(reqUrl);
      if (u.hostname === "127.0.0.1" && (Number(u.port) === serverPort || Number(u.port) === mock401.port)) {
        return route.continue();
      }
      networkViolations.push(reqUrl);
      return route.abort("accessdenied");
    });

    const page = await context.newPage();
    await page.goto(url, { waitUntil: "networkidle" });

    // T1-F01-02 persistence across reload
    await page.selectOption('[data-testid="builder-provider-select"]', "google");
    await page.selectOption('[data-testid="inapp-provider-select"]', "off");
    await page.reload({ waitUntil: "networkidle" });
    expect(await page.locator('[data-testid="builder-provider-select"]').inputValue()).toBe("google");
    expect(await page.locator('[data-testid="inapp-provider-select"]').inputValue()).toBe("off");

    // T2-F01-01 & T2-F01-02 loopback 401 probe without secret leak
    const canaryKey = "sk-CANARY-SECRET-F01-9999";
    await page.selectOption('[data-testid="builder-provider-select"]', "openai");
    await page.fill('[data-testid="builder-endpoint-input"]', `http://127.0.0.1:${mock401.port}`);
    await page.fill('[data-testid="builder-api-key-input"]', canaryKey);
    await page.click('[data-testid="save-builder-key-btn"]');
    expect(await page.locator("body").innerText()).toMatch(/configured/i);
    await page.click('[data-testid="probe-builder-btn"]');
    await page.waitForFunction(() =>
      (document.body?.innerText ?? "").includes("401 Unauthorized"),
    );
    await assertNoSecretInBrowser(page, canaryKey);
    expect(mock401.requests.some((r) => r.startsWith("POST"))).toBe(true);

    // T1-F01-04 & T2-F01-03 local model + 8gb warning
    await page.selectOption('[data-testid="builder-provider-select"]', "ollama");
    await page.selectOption('[data-testid="hardware-profile-select"]', "8gb");
    await page.selectOption('[data-testid="local-model-select"]', "qwen2.5-coder:3b");
    expect(await page.locator("body").innerText()).toMatch(/sha256:/i);
    expect(await page.locator("body").innerText()).toMatch(/measured/i);
    await page.selectOption('[data-testid="local-model-select"]', "qwen2.5-coder:9b-fp16");
    expect(await page.locator("body").innerText()).toMatch(/memory warning/i);

    // T2-F01-04 inherit credential refusal & expanded Screen 1 viewport check with 8GB warning
    await page.selectOption('[data-testid="inapp-provider-select"]', "openai");
    await page.click('[data-testid="inherit-builder-cred"]');
    expect(await page.locator("body").innerText()).toMatch(/separate explicit in-app credential/i);
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireAllControlsInViewport: true },
    );

    // Save In-App AI credential (password input clears immediately, 0 canary leaks)
    const inAppSecret = "sk-INAPP-CANARY-SECRET-7788";
    expect(await page.locator('[data-testid="inapp-api-key-input"]').getAttribute("type")).toBe("password");
    await page.fill('[data-testid="inapp-api-key-input"]', inAppSecret);
    await page.click('[data-testid="save-inapp-key-btn"]');
    expect(await page.locator('[data-testid="inapp-api-key-input"]').inputValue()).toBe("");
    expect(await page.locator("body").innerText()).toMatch(/separate in-app ai credential configured/i);
    await assertNoSecretInBrowser(page, inAppSecret);

    // T3-01 strict local-only toggle blocks cloud probe + 0 network calls
    await page.selectOption('[data-testid="builder-provider-select"]', "openai");
    await page.click('[data-testid="strict-local-only-toggle"]');
    expect(
      await page.evaluate(() => document.activeElement?.getAttribute("data-testid")),
    ).toBe("strict-local-only-toggle");
    const beforeReqs = mock401.requests.length;
    await page.click('[data-testid="probe-builder-btn"]');
    expect(mock401.requests.length).toBe(beforeReqs);
    expect(await page.locator("body").innerText()).toMatch(/blocked by local-only policy/i);

    // T1-F01-01 Try Sample App ($35.75)
    await page.click('[data-testid="try-sample-app"]');
    await page.locator('[data-testid="review-table"]').waitFor();
    expect(await page.locator("body").innerText()).toContain("$35.75");
    await assertStrictS2GeometryAndA11y(page, [{ width: 1024, height: 768 }], { requireTable: true });

    expect(networkViolations).toEqual([]);
    await context.close();
    await new Promise<void>((resolve) => mock401.server.close(() => resolve()));
  }, 45000);

  it("covers Screen 2 reload persistence, TSV remap, 500 rows, canary privacy receipt, and Screens 3-8", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "networkidle" });

    // Screen 2: TSV + reload persistence
    await page.click('[data-testid="nav-create-spreadsheet"]');
    await page.locator('input[type="file"]').setInputFiles({
      name: "custom.tsv",
      mimeType: "text/tab-separated-values",
      buffer: Buffer.from(
        "Dept\tCost\tState\tMemo\nParts\t10.50\tnew\tBracket assembly\nLabor\t20.00\tnew\tWork\n",
      ),
    });
    await page.locator('[data-testid="map-col-Dept"]').waitFor();
    await page.selectOption('[data-testid="delimiter-select"]', "tab");
    await page.selectOption('[data-testid="map-col-Dept"]', "category");
    await page.selectOption('[data-testid="map-col-Cost"]', "amountMinor");
    await page.selectOption('[data-testid="map-col-State"]', "status");
    await page.selectOption('[data-testid="map-col-Memo"]', "note");
    expect(await page.locator("body").innerText()).toContain("Bracket assembly");

    await page.reload({ waitUntil: "networkidle" });
    expect(await page.locator('[data-testid="delimiter-select"]').inputValue()).toBe("tab");

    // 500-row CSV scale check (reset delimiter to auto for comma-separated CSV)
    await page.selectOption('[data-testid="delimiter-select"]', "auto");
    const lines500 = ["id,category,amount,currency,status,note"];
    for (let i = 1; i <= 500; i++) {
      lines500.push(`S-${String(i).padStart(4, "0")},Parts,1.00,USD,new,Item ${i}`);
    }
    await page.locator('input[type="file"]').setInputFiles({
      name: "scale_500rows.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(lines500.join("\n")),
    });
    await page.locator('[data-testid="review-table"]').waitFor({ timeout: 5000 });
    await page.waitForFunction(() => /500\s*rows/i.test(document.body?.innerText ?? ""));
    expect(await page.locator('[data-testid="totals-footer"]').innerText()).toContain("$500.00");
    expect(await page.locator("body").innerText()).toContain("Showing 1–3 of 500");
    await assertWebuiCommonHitTargets(page, { requireTable: true });
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireTable: true },
    );
    await page.click('[data-testid="table-next-page-btn"]');
    expect(await page.locator("body").innerText()).toContain("Showing 4–6 of 500");
    await page.click('[data-testid="table-prev-page-btn"]');
    expect(await page.locator("body").innerText()).toContain("Showing 1–3 of 500");
    await page.setViewportSize({ width: 1024, height: 768 });

    // Canary upload + space-containing path redaction + payload preview + privacy receipt modal
    await page.locator('input[type="file"]').setInputFiles({
      name: "canary.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(
        "id,category,amount,currency,status,note\nCN1,Parts,14.50,USD,new,CANARY_ROW_ACME_991\n",
      ),
    });
    await page.waitForFunction(() => /Loaded 1 rows.*canary\.csv/i.test(document.body?.innerText ?? ""));
    await page.fill(
      '[data-testid="goal-prompt-input"]',
      "Import /Users/armando silva/my secret/file.csv now",
    );
    await page.click('[data-testid="inspect-builder-payload-btn"]');
    const previewTxt = await page.locator('[data-testid="builder-payload-preview"]').innerText();
    expect(previewTxt).not.toContain("CANARY_ROW_ACME_991");
    expect(previewTxt).not.toContain("my secret");
    expect(previewTxt).not.toContain("armando silva");
    expect(previewTxt).toContain("<redacted-path>");
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireTable: true },
    );
    await page.click('[data-testid="close-payload-preview-btn"]');
    await page.locator('[data-testid="builder-payload-preview"]').waitFor({ state: "detached" });
    expect(await page.locator('[data-testid="builder-payload-preview"]').count()).toBe(0);
    await page.setViewportSize({ width: 1024, height: 768 });
    const storageDump = await page.evaluate(() =>
      JSON.stringify({ ls: window.localStorage, ss: window.sessionStorage }),
    );
    expect(storageDump).not.toContain("CANARY_ROW_ACME_991");

    await page.click('[data-testid="generate-appspec-btn"]');
    await assertWebuiCommonHitTargets(page);
    const modalTxt = await page.locator('[data-testid="privacy-receipt-modal"]').innerText();
    expect(modalTxt).not.toContain("CANARY_ROW_ACME_991");
    expect(modalTxt).not.toContain("my secret");
    await page.click('[data-testid="approve-receipt-btn"]');
    await page.locator('[data-testid="privacy-receipt-modal"]').waitFor({ state: "detached" });

    // Malformed CSV after valid CSV clears stale ReviewTable rows and row-count badge
    await page.locator('input[type="file"]').setInputFiles({
      name: "golden_3rows.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(
        "id,category,amount,currency,status,note\nA1,Parts,10.50,USD,new,ok\nA2,Labor,20.00,USD,new,ok\nA3,Parts,5.25,USD,new,ok\n",
      ),
    });
    await page.locator('[data-testid="review-table"]').waitFor();
    await page.waitForFunction(() => /3\s*rows detected/i.test(document.body?.innerText ?? ""));
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireTable: true },
    );
    await page.setViewportSize({ width: 1024, height: 768 });

    await page.locator('input[type="file"]').setInputFiles({
      name: "invalid_dup_headers.csv",
      mimeType: "text/csv",
      buffer: Buffer.from("id,category,amount,amount,status,note\nD1,Parts,10.00,10.00,new,dup\n"),
    });
    await page.waitForFunction(
      () =>
        /Duplicate column header/i.test(document.body?.innerText ?? "") &&
        document.querySelectorAll('[data-testid="review-table"]').length === 0,
    );
    expect(await page.locator('[data-testid="review-table"]').count()).toBe(0);
    expect(await page.locator("body").innerText()).not.toContain("rows detected");
    expect(await page.locator("body").innerText()).toMatch(/Duplicate column header/i);

    // Re-load valid CSV, then upload unclosed-quote CSV and verify stale rows clear again
    await page.locator('input[type="file"]').setInputFiles({
      name: "golden_3rows.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(
        "id,category,amount,currency,status,note\nA1,Parts,10.50,USD,new,ok\n",
      ),
    });
    await page.locator('[data-testid="review-table"]').waitFor();
    await page.locator('input[type="file"]').setInputFiles({
      name: "unclosed.csv",
      mimeType: "text/csv",
      buffer: Buffer.from('id,category,amount,currency,status,note\nU1,Parts,10.00,USD,new,"unterminated\n'),
    });
    await page.waitForFunction(
      () =>
        /Unterminated quoted CSV field/i.test(document.body?.innerText ?? "") &&
        document.querySelectorAll('[data-testid="review-table"]').length === 0,
    );
    expect(await page.locator('[data-testid="review-table"]').count()).toBe(0);
    expect(await page.locator("body").innerText()).not.toContain("rows detected");
    expect(await page.locator("body").innerText()).toMatch(/Unterminated quoted CSV field/i);

    // Invalid decimal/currency CSV surfaces row parse warnings banner
    await page.locator('input[type="file"]').setInputFiles({
      name: "invalid_mixed.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(
        "id,category,amount,currency,status,note\nM1,Parts,10.555,USD,new,bad dec\nM2,Labor,20.00,XYZ,new,bad cur\n",
      ),
    });
    await page.locator('[data-testid="spreadsheet-warnings-banner"]').waitFor();
    expect(await page.locator('[data-testid="spreadsheet-warnings-banner"]').innerText()).toMatch(
      /Row parse warnings/i,
    );

    // Screen 3: Draft Preview filter & rebuild
    await page.click('[data-testid="nav-draft-preview"]');
    await page.selectOption('[data-testid="category-filter"]', "Parts");
    expect(await page.locator('[data-testid="totals-footer"]').innerText()).toContain("$15.75");
    await page.selectOption('[data-testid="category-filter"]', "");
    expect(await page.locator('[data-testid="totals-footer"]').innerText()).toContain("$35.75");
    await page.click('[data-testid="rebuild-appspec-btn"]');
    expect(await page.locator("body").innerText()).toMatch(/preserved/i);

    // Screen 3 & 4 candidate gate checks
    await page.goto(`${url}/?candidate=failing_totals`, { waitUntil: "networkidle" });
    await page.click('[data-testid="nav-draft-preview"]');
    expect(await page.locator('[data-testid="preview-install-btn"]').isEnabled()).toBe(false);

    await page.goto(`${url}/?candidate=tampered_digest_after_verdict`, { waitUntil: "networkidle" });
    await page.click('[data-testid="nav-install"]');
    expect(
      await page.locator('[data-testid="import-preview-rows-checkbox"]').isChecked(),
    ).toBe(false);
    await page.click('[data-testid="sign-install-btn"]');
    await page.waitForFunction(() => /digest mismatch/i.test(document.body?.innerText ?? ""));
    expect(await page.locator("body").innerText()).toMatch(/digest mismatch/i);

    // Screen 4 normal install + traversal sanitization + Screen 5-8 copy
    await page.goto(`${url}/?mode=update`, { waitUntil: "networkidle" });
    await page.click('[data-testid="nav-install"]');
    expect(await page.locator("body").innerText()).toMatch(/unchanged/i);
    expect(await page.locator("body").innerText()).toMatch(/new capability/i);
    await page.fill('[data-testid="install-name-input"]', "../../evil\x00name");
    await page.click('[data-testid="sign-install-btn"]');
    await page.click('[data-testid="open-installed-app-btn"]');
    await page.locator('[data-testid="review-table"]').waitFor();

    await page.click('[data-testid="nav-ai-privacy"]');
    await page.click('[data-testid="ai-cancel-btn"]');
    await page.waitForFunction(
      () => document.activeElement?.getAttribute("data-testid") === "ai-row-select",
    );
    expect(await page.evaluate(() => document.activeElement?.getAttribute("data-testid"))).toBe("ai-row-select");

    await page.click('[data-testid="nav-history-recovery"]');
    expect(await page.locator("body").innerText()).toContain(
      "Restore version 1.0 and keep all 40 current records.",
    );

    await page.click('[data-testid="nav-share-export"]');
    const shareText = await page.locator("body").innerText();
    expect(shareText).toContain("0 selected business rows");
    expect(shareText).toContain("0 secrets/keys");
    expect(shareText).toContain("chooses their own AI model");

    await context.close();
  }, 60000);

  it("covers 40-row CSV geometry on Screens 2 & 3, and Screen 1 In-App key -> Screen 6 Send once & Use local", async () => {
    const mock200 = await startMock200AiServer();
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "networkidle" });

    // Configure In-App AI on Screen 1 with scheme-less loopback endpoint and separate In-App key
    const inAppKey = "sk-INAPP-LOOPBACK-CANARY-4455";
    await page.selectOption('[data-testid="inapp-provider-select"]', "openai");
    await page.fill('[data-testid="inapp-endpoint-input"]', `127.0.0.1:${mock200.port}`);
    await page.fill('[data-testid="inapp-api-key-input"]', inAppKey);
    await page.click('[data-testid="save-inapp-key-btn"]');
    await assertNoSecretInBrowser(page, inAppKey);

    // Upload 40-row CSV on Screen 2, check geometry/hit-targets at 1024x768 & 900x700, import to Screen 3
    await page.click('[data-testid="nav-create-spreadsheet"]');
    const lines40 = ["id,category,amount,currency,status,note"];
    for (let i = 1; i <= 40; i++) {
      lines40.push(`INV-${String(i).padStart(3, "0")},Parts,10.00,USD,new,Invoice item ${i}`);
    }
    await page.locator('input[type="file"]').setInputFiles({
      name: "invoice_40rows.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(lines40.join("\n")),
    });
    await page.locator('[data-testid="review-table"]').waitFor();
    await assertWebuiCommonHitTargets(page, { requireTable: true });
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireTable: true },
    );
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.click('[data-testid="confirm-mapping-import-btn"]');

    await page.click('[data-testid="nav-draft-preview"]');
    await assertWebuiCommonHitTargets(page, { requireTable: true });
    await assertStrictS2GeometryAndA11y(
      page,
      [
        { width: 1024, height: 768 },
        { width: 900, height: 700 },
      ],
      { requireTable: true },
    );
    await page.setViewportSize({ width: 1024, height: 768 });

    // Screen 6: Send once against real loopback HTTP server + Use local + real SHA-256 digest
    await page.click('[data-testid="nav-ai-privacy"]');
    const screen6Text = await page.locator("body").innerText();
    expect(screen6Text).toMatch(/Payload digest: sha256:[0-9a-f]{64}/);

    await page.click('[data-testid="ai-send-once-btn"]');
    await page.waitForFunction(() =>
      (document.body?.innerText ?? "").includes("APPROVED"),
    );
    expect(mock200.requests.length).toBeGreaterThanOrEqual(1);
    expect(mock200.requests[0]?.auth).toBe(`Bearer ${inAppKey}`);
    await assertNoSecretInBrowser(page, inAppKey);

    await page.click('[data-testid="ai-use-local-btn"]');
    await page.waitForFunction(() =>
      (document.body?.innerText ?? "").includes("LOCAL_ONLY"),
    );

    await context.close();
    await new Promise<void>((resolve) => mock200.server.close(() => resolve()));
  }, 45000);

  it("enforces duplicate-click suppression and cancels in-flight probe cleanly", async () => {
    let resolveSlow: (() => void) | null = null;
    const slowServer = http.createServer((req, res) => {
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "access-control-allow-origin": "*",
          "access-control-allow-headers": "content-type,authorization",
          "access-control-allow-methods": "GET,POST,OPTIONS",
        });
        res.end();
        return;
      }
      resolveSlow = () => {
        res.writeHead(200, {
          "content-type": "application/json",
          "access-control-allow-origin": "*",
        });
        res.end(JSON.stringify({ ok: true }));
      };
    });
    const slowPort = await new Promise<number>((resolve) => {
      slowServer.listen(0, "127.0.0.1", () => {
        const addr = slowServer.address();
        if (!addr || typeof addr === "string") throw new Error("slowServer bind failed");
        resolve(addr.port);
      });
    });

    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "networkidle" });

    await page.selectOption('[data-testid="builder-provider-select"]', "openai");
    await page.fill('[data-testid="builder-endpoint-input"]', `http://127.0.0.1:${slowPort}`);
    await page.fill('[data-testid="builder-api-key-input"]', "sk-SLOW-PROBE-1");
    await page.click('[data-testid="save-builder-key-btn"]');
    await page.click('[data-testid="probe-builder-btn"]');

    await page.locator('[data-testid="cancel-op-btn"]').waitFor();
    expect(await page.locator('[data-testid="probe-builder-btn"]').isDisabled()).toBe(true);
    expect(await page.locator('[data-testid="save-builder-key-btn"]').isDisabled()).toBe(true);

    await page.click('[data-testid="cancel-op-btn"]');
    await page.waitForFunction(() =>
      /\[Canceled\]/i.test(document.body?.innerText ?? ""),
    );
    expect(await page.locator('[data-testid="probe-builder-btn"]').isEnabled()).toBe(true);

    if (resolveSlow) (resolveSlow as () => void)();
    await context.close();
    await new Promise<void>((resolve) => slowServer.close(() => resolve()));
  }, 30000);

  it("exercises Screen 7 recovery/restore-cancel/pin/uninstall and Screen 8 export actions cleanly", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "networkidle" });

    // Screen 7: Update, Rollback, Restore Cancel (non-mutating), Restore Confirm, Recreate Launcher, Uninstall
    await page.click('[data-testid="nav-history-recovery"]');
    await page.click('[data-testid="apply-nl-update-btn"]');
    await page.waitForFunction(() =>
      /Applied bounded update/i.test(document.body?.innerText ?? ""),
    );

    await page.click('[data-testid="rollback-v1-btn"]');
    await page.waitForFunction(() =>
      /Restore version 1\.0 and keep all 40 current records\./i.test(
        document.querySelector('[data-testid="recovery-status-banner"]')?.textContent ?? "",
      ),
    );

    // Prepare restore -> Cancel -> must NOT mutate or emit rescue checkpoint
    await page.click('[data-testid="restore-backup-btn"]');
    await page.locator('[data-testid="restore-confirm-panel"]').waitFor();
    await page.click('[data-testid="cancel-restore-btn"]');
    await page.waitForFunction(() =>
      /canceled/i.test(
        document.querySelector('[data-testid="recovery-status-banner"]')?.textContent ?? "",
      ),
    );

    // Prepare restore -> Confirm -> creates rescue snapshot
    await page.click('[data-testid="restore-backup-btn"]');
    await page.locator('[data-testid="confirm-restore-btn"]').waitFor();
    await page.click('[data-testid="confirm-restore-btn"]');
    await page.waitForFunction(() =>
      /rescue-fixture-001/i.test(
        document.querySelector('[data-testid="recovery-status-banner"]')?.textContent ?? "",
      ),
    );

    await page.click('[data-testid="recreate-launcher-recovery-btn"]');
    await page.waitForFunction(() =>
      /Launcher repaired/i.test(
        document.querySelector('[data-testid="recovery-status-banner"]')?.textContent ?? "",
      ),
    );

    await page.click('[data-testid="uninstall-app-btn"]');
    await page.waitForFunction(() =>
      /Keep Data by default/i.test(
        document.querySelector('[data-testid="recovery-status-banner"]')?.textContent ?? "",
      ),
    );

    // Screen 8: Export .deskpkg, CSV, and Developer Source
    await page.click('[data-testid="nav-share-export"]');
    await page.click('[data-testid="export-deskpkg-btn"]');
    await page.waitForFunction(() =>
      /\.deskpkg/i.test(document.body?.innerText ?? "") &&
      /0 (business|selected business) rows/i.test(document.body?.innerText ?? ""),
    );
    await page.click('[data-testid="export-records-csv-btn"]');
    await page.waitForFunction(() =>
      /CSV/i.test(document.body?.innerText ?? ""),
    );
    await page.click('[data-testid="export-dev-source-btn"]');
    await page.waitForFunction(() =>
      /source|Cargo\.toml/i.test(document.body?.innerText ?? ""),
    );

    await context.close();
  }, 45000);

  it("reinstalls retained uninstalled AppX via studio_install_package without updating active AppY or passing uninstalled installId as edit base", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();

    const appXId = "11111111-1111-4111-8111-111111111111";
    const appYId = "22222222-2222-4222-8222-222222222222";
    const specJson = JSON.stringify({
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
          filter: { field: "category", operator: "equals", optional: true },
          footer: { aggregate: "sum", field: "amountMinor", scope: "all" },
        },
      ],
      actions: [{ id: "save-review", kind: "update", fields: ["status", "note"] }],
    });

    await page.addInitScript(
      ({ appXId, appYId, specJson }) => {
        const calls: Array<{ cmd: string; args: unknown }> = [];
        let reinstalled = false;
        (window as unknown as { __TAURI_CALLS__: typeof calls }).__TAURI_CALLS__ = calls;
        (window as unknown as { __TAURI_INTERNALS__: { invoke: (cmd: string, args?: unknown) => Promise<unknown> } }).__TAURI_INTERNALS__ = {
          invoke: async (cmd: string, args?: unknown) => {
            calls.push({ cmd, args });
            const req = (args as { request?: Record<string, unknown> } | undefined)?.request ?? {};
            if (cmd === "studio_get_bootstrap") {
              const appY = {
                installId: appYId,
                appId: appYId,
                displayName: "Active AppY",
                sanitizedName: "Active AppY",
                launcherPath: "~/Applications/Active AppY.app",
                version: "1.0.0",
                activeDigest: "sha256:digest-y-v1",
                mutationWatermark: 0,
                capabilities: ["records.read", "records.write"],
                installedAt: "2026-11-29T00:00:00Z",
                pinned: false,
                recordCount: 3,
                backupTimestamp: "",
                specJson,
                installState: "ACTIVE",
              };
              const appX = {
                installId: appXId,
                appId: appXId,
                displayName: "Retained AppX",
                sanitizedName: "Retained AppX",
                launcherPath: "",
                version: "1.0.0",
                activeDigest: reinstalled ? "sha256:rel-x-1" : "",
                mutationWatermark: 2,
                capabilities: ["records.read", "records.write"],
                installedAt: "2026-11-28T00:00:00Z",
                pinned: false,
                recordCount: 7,
                backupTimestamp: "",
                specJson,
                installState: reinstalled ? "ACTIVE" : "UNINSTALLED",
              };
              return {
                ok: true,
                schemaVersion: 6,
                dataRoot: "/tmp/dr",
                offline: false,
                strictLocalOnly: false,
                activeInstalledId: reinstalled ? appXId : appYId,
                installedApps: reinstalled ? [appY, appX] : [appY],
                retainedUninstalledApps: reinstalled ? [] : [appX],
                activeInstallHistory: [],
                grants: [],
                recentReceipts: [],
                keychain: {
                  backend: "mock",
                  unlocked: true,
                  builderConfigured: true,
                  inAppConfigured: false,
                },
                legacyLaunchEntries: [],
              };
            }
            if (cmd === "studio_list_backups") {
              return { ok: true, installId: req.installId, liveRowCount: 3, liveMutationWatermark: 0, backups: [] };
            }
            if (cmd === "studio_list_installed_records") {
              return { ok: true, installId: req.installId, activeDigest: "sha256:digest-y-v1", rows: [], totalRowCount: 3, filteredTotalMinor: "0" };
            }
            if (cmd === "studio_privacy_preview") {
              return {
                ok: true,
                canceled: false,
                receiptId: "rcpt-x-1",
                provider: "openai",
                model: "gpt-4o-mini",
                destination: "https://api.openai.com/v1",
                destinationDisplay: "OpenAI",
                purpose: "builder-generate",
                route: "cloud",
                dataCategories: ["goal"],
                realRowsIncluded: 0,
                estimatedTokens: 100,
                estimatedCostUsd: "$0.0001",
                sanitizedPayload: { goal: req.goal ?? "" },
                payloadText: "{}",
                payloadDigest: "a".repeat(64),
                expiresAt: "2026-11-30T00:00:00Z",
              };
            }
            if (cmd === "studio_generate_or_edit") {
              if (req.installId === appXId) {
                throw new Error("UNINSTALLED installId must not be passed as edit base");
              }
              return {
                ok: true,
                jobId: "job-x-1",
                operationId: req.operationId ?? "op-x-1",
                status: "succeeded",
                mode: "generate",
                installId: "33333333-3333-4333-8333-333333333333",
                candidateId: "cand-x-1",
                candidateDir: "/tmp/cand-x-1",
                candidatePackagePath: "/tmp/cand-x-1.deskpkg",
                releaseDigest: "sha256:rel-x-1",
                specHash: "b".repeat(64),
                treeDigest: "c".repeat(64),
                spec: JSON.parse(specJson),
                provider: "openai",
                model: "gpt-4o-mini",
                endpoint: "https://api.openai.com/v1",
                settledMicroUsd: 0,
                reservationHeld: false,
                costStatus: "final",
              };
            }
            if (cmd === "studio_evaluate_candidate") {
              return {
                ok: true,
                verdictId: "verd-x-1",
                candidateId: req.candidateId,
                releaseDigest: "sha256:rel-x-1",
                specHash: "b".repeat(64),
                treeDigest: "c".repeat(64),
                evaluatorRevision: "eval-v1",
                publisherVerified: true,
                publisherKeyId: "pub-1",
                publisherStatus: "verified publisher",
                disposition: "ACCEPTED",
                accepted: true,
                checksRun: ["appspec_v1_validation"],
                summary: "PASSED",
                verdictPath: "/tmp/v-1.json",
                webviewVerified: false,
              };
            }
            if (cmd === "studio_install_package") {
              reinstalled = true;
              return {
                ok: true,
                status: "succeeded",
                operationId: req.operationId,
                requestHash: req.requestHash ?? "h",
                installedApp: {
                  installId: req.installId,
                  appId: appXId,
                  displayName: "Retained AppX",
                  sanitizedName: "Retained AppX",
                  launcherPath: "~/Applications/Retained AppX.app",
                  version: "1.0.0",
                  activeDigest: "sha256:rel-x-1",
                  mutationWatermark: 2,
                  capabilities: ["records.read", "records.write"],
                  installedAt: "2026-11-29T00:00:00Z",
                  pinned: false,
                  recordCount: 7,
                  backupTimestamp: "",
                  specJson,
                  installState: "ACTIVE",
                },
              };
            }
            if (cmd === "studio_update_installed_app") {
              throw new Error("studio_update_installed_app must not be called for retained reinstall");
            }
            return { ok: true };
          },
        };
      },
      { appXId, appYId, specJson },
    );

    await page.goto(prodUrl, { waitUntil: "networkidle" });
    await page.click('[data-testid="nav-history-recovery"]');
    await page.locator(`[data-testid="reinstall-retained-${appXId}"]`).waitFor();
    await page.click(`[data-testid="reinstall-retained-${appXId}"]`);

    await page.click('[data-testid="nav-create-spreadsheet"]');
    await page.click('[data-testid="generate-appspec-btn"]');
    await page.locator('[data-testid="privacy-receipt-modal"]').waitFor();
    await page.click('[data-testid="approve-receipt-btn"]');
    await page.locator('[data-testid="privacy-receipt-modal"]').waitFor({ state: "detached" });

    await page.click('[data-testid="nav-draft-preview"]');
    await page.locator('[data-testid="preview-install-btn"]').waitFor();
    await page.click('[data-testid="preview-install-btn"]');

    const signBtn = page.locator('[data-testid="sign-install-btn"]');
    await signBtn.waitFor();
    expect(await signBtn.innerText()).toBe("Sign & Install");
    await signBtn.click();

    await page.waitForFunction(() =>
      /Installed Retained AppX/i.test(document.body?.innerText ?? ""),
    );

    const calls = await page.evaluate(
      () => (window as unknown as { __TAURI_CALLS__: Array<{ cmd: string; args: { request?: Record<string, unknown> } }> }).__TAURI_CALLS__,
    );
    const previewCalls = calls.filter((c) => c.cmd === "studio_privacy_preview");
    const genCalls = calls.filter((c) => c.cmd === "studio_generate_or_edit");
    const updateCalls = calls.filter((c) => c.cmd === "studio_update_installed_app");
    const installCalls = calls.filter((c) => c.cmd === "studio_install_package");

    expect(previewCalls).toHaveLength(1);
    expect(previewCalls[0]?.args?.request?.installId).toBeUndefined();
    expect(genCalls).toHaveLength(1);
    expect(genCalls[0]?.args?.request?.installId).toBeUndefined();
    expect(genCalls[0]?.args?.request?.appId).toBe(appXId);
    expect(updateCalls).toHaveLength(0);
    expect(installCalls).toHaveLength(1);
    expect(installCalls[0]?.args?.request?.installId).toBe(appXId);

    await context.close();
  }, 45000);

  it("isolates In-App AI endpoint from Builder endpoint across distinct providers and handles Screen 4 CAS_CONFLICT", async () => {
    const context = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    const page = await context.newPage();

    const appYId = "22222222-2222-4222-8222-222222222222";
    const specJson = JSON.stringify({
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
          filter: { field: "category", operator: "equals", optional: true },
          footer: { aggregate: "sum", field: "amountMinor", scope: "all" },
        },
      ],
      actions: [
        { id: "save-review", kind: "update", fields: ["status", "note"] },
        { id: "ai-review", kind: "ai.suggest", purpose: "review-anomaly", fields: ["category", "amountMinor"] },
      ],
    });

    await page.addInitScript(
      ({ appYId, specJson }) => {
        const calls: Array<{ cmd: string; args: unknown }> = [];
        let activeDigest = "sha256:digest-y-v1";
        (window as unknown as { __TAURI_CALLS__: typeof calls }).__TAURI_CALLS__ = calls;
        (window as unknown as { __TAURI_INTERNALS__: { invoke: (cmd: string, args?: unknown) => Promise<unknown> } }).__TAURI_INTERNALS__ = {
          invoke: async (cmd: string, args?: unknown) => {
            calls.push({ cmd, args });
            const req = (args as { request?: Record<string, unknown> } | undefined)?.request ?? {};
            if (cmd === "studio_get_bootstrap") {
              return {
                ok: true,
                schemaVersion: 6,
                dataRoot: "/tmp/dr",
                offline: false,
                strictLocalOnly: false,
                activeInstalledId: appYId,
                installedApps: [
                  {
                    installId: appYId,
                    appId: appYId,
                    displayName: "Active AppY",
                    sanitizedName: "Active AppY",
                    launcherPath: "~/Applications/Active AppY.app",
                    version: "1.0.0",
                    activeDigest,
                    mutationWatermark: 0,
                    capabilities: ["records.read", "records.write"],
                    installedAt: "2026-11-29T00:00:00Z",
                    pinned: false,
                    recordCount: 1,
                    backupTimestamp: "",
                    specJson,
                    installState: "ACTIVE",
                  },
                ],
                retainedUninstalledApps: [],
                activeInstallHistory: [],
                grants: [],
                recentReceipts: [],
                keychain: {
                  backend: "mock",
                  unlocked: true,
                  builderConfigured: true,
                  inAppConfigured: true,
                },
                legacyLaunchEntries: [],
              };
            }
            if (cmd === "studio_list_backups") {
              return { ok: true, installId: req.installId, liveRowCount: 1, liveMutationWatermark: 0, backups: [] };
            }
            if (cmd === "studio_list_installed_records") {
              return {
                ok: true,
                installId: req.installId,
                activeDigest,
                rows: [
                  {
                    id: "R01",
                    category: "Parts",
                    amountMinor: "1050",
                    currency: "USD",
                    status: "new",
                    note: "check",
                    revision: 0,
                  },
                ],
                totalRowCount: 1,
                filteredTotalMinor: "1050",
              };
            }
            if (cmd === "studio_set_in_app_ai_config") {
              return {
                ok: true,
                status: "succeeded",
                config: {
                  provider: req.provider,
                  model: "qwen2.5-coder:3b",
                  endpoint: req.endpoint ?? "",
                  destinationLabel: req.destinationLabel ?? "",
                  updatedAt: "2026-11-29T00:00:00Z",
                },
                keychain: {
                  backend: "mock",
                  unlocked: true,
                  builderConfigured: true,
                  inAppConfigured: false,
                },
              };
            }
            if (cmd === "studio_in_app_ai_suggest") {
              return {
                ok: true,
                status: "succeeded",
                canceled: false,
                suggestion: "ok",
                route: "local",
                settledMicroUsd: 0,
                dailyTokensUsed: 10,
                message: "Local suggestion ok",
              };
            }
            if (cmd === "studio_privacy_preview") {
              return {
                ok: true,
                canceled: false,
                receiptId: "rcpt-cas-1",
                provider: "openai",
                model: "gpt-4o-mini",
                destination: "https://api.openai.com/v1",
                destinationDisplay: "OpenAI",
                purpose: "builder-edit",
                route: "cloud",
                dataCategories: ["goal"],
                realRowsIncluded: 0,
                estimatedTokens: 100,
                estimatedCostUsd: "$0.0001",
                sanitizedPayload: { goal: req.goal ?? "" },
                payloadText: "{}",
                payloadDigest: "d".repeat(64),
                expiresAt: "2026-11-30T00:00:00Z",
              };
            }
            if (cmd === "studio_generate_or_edit") {
              return {
                ok: true,
                jobId: "job-cas-1",
                operationId: req.operationId ?? "op-cas-1",
                status: "succeeded",
                mode: "edit",
                installId: appYId,
                candidateId: "cand-cas-1",
                candidateDir: "/tmp/cand-cas-1",
                candidatePackagePath: "/tmp/cand-cas-1.deskpkg",
                releaseDigest: "sha256:rel-cas-2",
                specHash: "e".repeat(64),
                treeDigest: "f".repeat(64),
                spec: JSON.parse(specJson),
                provider: "openai",
                model: "gpt-4o-mini",
                endpoint: "https://api.openai.com/v1",
                settledMicroUsd: 0,
                reservationHeld: false,
                costStatus: "final",
              };
            }
            if (cmd === "studio_evaluate_candidate") {
              return {
                ok: true,
                verdictId: "verd-cas-1",
                candidateId: req.candidateId,
                releaseDigest: "sha256:rel-cas-2",
                specHash: "e".repeat(64),
                treeDigest: "f".repeat(64),
                evaluatorRevision: "eval-v1",
                publisherVerified: true,
                publisherKeyId: "pub-1",
                publisherStatus: "verified publisher",
                disposition: "ACCEPTED",
                accepted: true,
                checksRun: ["appspec_v1_validation"],
                summary: "PASSED",
                verdictPath: "/tmp/v-cas-1.json",
                webviewVerified: false,
              };
            }
            if (cmd === "studio_update_installed_app") {
              activeDigest = "sha256:digest-y-v2-winner";
              return {
                ok: false,
                status: "failed",
                operationId: req.operationId,
                requestHash: req.requestHash ?? "h",
                installId: appYId,
                oldDigest: "sha256:digest-y-v1",
                newDigest: activeDigest,
                version: "1.1.0",
                recordCount: 1,
                mutationWatermark: 0,
                activeInstallHistory: [],
                error: {
                  code: "CAS_CONFLICT",
                  category: "Conflict",
                  retryable: false,
                  requestId: "req-cas-1",
                  reason: "CAS_CONFLICT",
                  message: "Base digest changed concurrently; rebase required.",
                },
              };
            }
            return { ok: true };
          },
        };
      },
      { appYId, specJson },
    );

    await page.goto(prodUrl, { waitUntil: "networkidle" });
    await page.fill('[data-testid="builder-endpoint-input"]', "https://api.openai.com/v1");
    await page.selectOption('[data-testid="inapp-provider-select"]', "ollama");

    await page.click('[data-testid="nav-ai-privacy"]');
    await page.click('[data-testid="ai-send-once-btn"]');
    await page.waitForFunction(() =>
      /Local suggestion ok/i.test(document.body?.innerText ?? ""),
    );

    const aiCalls = await page.evaluate(
      () => (window as unknown as { __TAURI_CALLS__: Array<{ cmd: string; args: { request?: Record<string, unknown> } }> }).__TAURI_CALLS__,
    );
    const setCfgCalls = aiCalls.filter((c) => c.cmd === "studio_set_in_app_ai_config");
    const suggestCalls = aiCalls.filter((c) => c.cmd === "studio_in_app_ai_suggest");
    expect(setCfgCalls.length).toBeGreaterThanOrEqual(1);
    for (const c of setCfgCalls) {
      expect(c.args?.request?.endpoint).not.toBe("https://api.openai.com/v1");
    }
    expect(suggestCalls).toHaveLength(1);
    expect(suggestCalls[0]?.args?.request?.endpoint).not.toBe("https://api.openai.com/v1");

    // Screen 4 CAS_CONFLICT refresh & updateConflictState check
    await page.click('[data-testid="nav-history-recovery"]');
    await page.click('[data-testid="edit-in-draft-preview-btn"]');
    await page.click('[data-testid="nav-create-spreadsheet"]');
    await page.fill('[data-testid="goal-prompt-input"]', "Update AppY");
    await page.click('[data-testid="generate-appspec-btn"]');
    await page.locator('[data-testid="privacy-receipt-modal"]').waitFor();
    await page.click('[data-testid="approve-receipt-btn"]');
    await page.locator('[data-testid="privacy-receipt-modal"]').waitFor({ state: "detached" });

    await page.click('[data-testid="nav-draft-preview"]');
    await page.click('[data-testid="preview-install-btn"]');
    await page.click('[data-testid="sign-install-btn"]');

    await page.waitForFunction(() =>
      /rebase required/i.test(document.body?.innerText ?? ""),
    );
    await page.click('[data-testid="nav-history-recovery"]');
    expect(
      await page.locator('[data-testid="apply-nl-update-btn"]').innerText(),
    ).toBe("Rebase & Re-evaluate");

    const postCasBootstrapCount = await page.evaluate(
      () =>
        (window as unknown as { __TAURI_CALLS__: Array<{ cmd: string }> }).__TAURI_CALLS__.filter(
          (c) => c.cmd === "studio_get_bootstrap",
        ).length,
    );
    expect(postCasBootstrapCount).toBeGreaterThanOrEqual(2);

    await context.close();
  }, 45000);
});
