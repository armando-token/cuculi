import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateAppSpec } from "../sdk/app-spec.mjs";
import { bindDesktopHost } from "../sdk/desktop-host.mjs";
import { mountExportedApp } from "../src/app.mjs";
import { buildDist } from "../scripts/build.mjs";
import { createHostShim } from "../scripts/host-shim.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("AppSpec v1 validates offline", () => {
  const spec = JSON.parse(fs.readFileSync(path.join(ROOT, "app", "spec.json"), "utf8"));
  const validated = validateAppSpec(spec);
  assert.equal(validated.specVersion, 1);
  assert.equal(validated.archetype, "review-table");
});

test("Deterministic offline build produces dist/app artifacts and manifest", () => {
  const first = buildDist();
  const html1 = fs.readFileSync(path.join(ROOT, "dist", "app", "index.html"), "utf8");
  const js1 = fs.readFileSync(path.join(ROOT, "dist", "app", "assets", "app.js"), "utf8");
  const second = buildDist();
  const js2 = fs.readFileSync(path.join(ROOT, "dist", "app", "assets", "app.js"), "utf8");

  assert.equal(js1, js2);
  assert.deepEqual(first.files, second.files);
  assert.match(html1, /Review Table/);
  assert.ok(fs.existsSync(path.join(ROOT, "dist", "manifest.template.json")));
});

test("DesktopHostV1 shim + mountExportedApp execute round-trip with exact minor-unit totals", async () => {
  const spec = JSON.parse(fs.readFileSync(path.join(ROOT, "app", "spec.json"), "utf8"));
  const shim = createHostShim();
  const host = bindDesktopHost({
    __ANTROPIC_HOST_HANDSHAKE__: { sdkMajor: 1 },
    desktopHost: shim.host,
  });

  const mountEl = { innerHTML: "" };
  await mountExportedApp(host, spec, mountEl);
  assert.equal(shim.isReady(), true);
  assert.match(mountEl.innerHTML, /35\.75 USD/);

  const updated = await host.records.update({
    id: "A1",
    expectedRevision: 0,
    patch: { status: "approved", note: "Verified offline" },
    operationId: "op-source-test-1",
  });
  assert.equal(updated.revision, 1);
  assert.equal(updated.note, "Verified offline");

  const partsPage = await host.records.list({ category: "Parts", limit: 50 });
  assert.equal(partsPage.rows.length, 2);
  assert.equal(partsPage.filteredTotalMinor, "1575");
});
