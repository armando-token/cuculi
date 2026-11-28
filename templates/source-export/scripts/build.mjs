import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST = path.join(ROOT, "dist");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function copyIfExists(srcRel, dstRel) {
  const src = path.join(ROOT, srcRel);
  if (!fs.existsSync(src)) return null;
  const dst = path.join(DIST, dstRel);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  const bytes = fs.readFileSync(src);
  fs.writeFileSync(dst, bytes);
  return { path: dstRel, bytes: bytes.length, sha256: sha256Hex(bytes) };
}

export function buildDist() {
  fs.rmSync(DIST, { recursive: true, force: true });
  fs.mkdirSync(path.join(DIST, "app", "assets"), { recursive: true });

  const appMjs = fs.readFileSync(path.join(ROOT, "src", "app.mjs"), "utf8");
  const sdkSpecMjs = fs.readFileSync(path.join(ROOT, "sdk", "app-spec.mjs"), "utf8");
  const sdkHostMjs = fs.readFileSync(path.join(ROOT, "sdk", "desktop-host.mjs"), "utf8");

  // Deterministic self-contained guest bundle without external bundlers or network
  const bundledJs = [
    "// Deterministic Antropic Exported App Bundle",
    sdkSpecMjs.replace(/export\s+/g, ""),
    sdkHostMjs.replace(/export\s+/g, ""),
    appMjs.replace(/^import\s+.*?;\s*$/gm, "").replace(/export\s+/g, ""),
    `if (typeof window !== "undefined" && window.desktopHost) {`,
    `  fetch("./spec.json").then((r) => r.json()).then((spec) => {`,
    `    const host = bindDesktopHost(window);`,
    `    return mountExportedApp(host, spec, document.getElementById("review-mount"));`,
    `  }).catch((err) => console.error(err));`,
    `}`,
    "",
  ].join("\n");

  const indexHtml = fs.readFileSync(path.join(ROOT, "src", "index.html"), "utf8");
  const styleCss = fs.readFileSync(path.join(ROOT, "src", "styles.css"), "utf8");

  fs.writeFileSync(path.join(DIST, "app", "index.html"), indexHtml, "utf8");
  fs.writeFileSync(path.join(DIST, "app", "assets", "app.js"), bundledJs, "utf8");
  fs.writeFileSync(path.join(DIST, "app", "assets", "style.css"), styleCss, "utf8");

  const entries = [
    { path: "app/index.html", bytes: Buffer.byteLength(indexHtml), sha256: sha256Hex(Buffer.from(indexHtml)) },
    { path: "app/assets/app.js", bytes: Buffer.byteLength(bundledJs), sha256: sha256Hex(Buffer.from(bundledJs)) },
    { path: "app/assets/style.css", bytes: Buffer.byteLength(styleCss), sha256: sha256Hex(Buffer.from(styleCss)) },
  ];

  for (const rel of [
    ["app/spec.json", "app/spec.json"],
    ["schema/records.json", "schema/records.json"],
    ["assets/icon.png", "assets/icon.png"],
    ["notices/THIRD_PARTY.txt", "notices/THIRD_PARTY.txt"],
    ["sbom.cdx.json", "sbom.cdx.json"],
  ]) {
    const info = copyIfExists(rel[0], rel[1]);
    if (info) entries.push(info);
  }

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const manifestTpl = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.template.json"), "utf8"));
  manifestTpl.files = entries;
  fs.writeFileSync(
    path.join(DIST, "manifest.template.json"),
    JSON.stringify(manifestTpl, null, 2) + "\n",
    "utf8",
  );

  return { distDir: DIST, files: entries };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = buildDist();
  console.log(JSON.stringify({ ok: true, ...result }));
}
