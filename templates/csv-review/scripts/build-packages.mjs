import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const TEMPLATE_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(TEMPLATE_DIR, "../..");
const RENDERER_DIR = path.join(REPO_ROOT, "packages", "renderer");
const RENDERER_DIST = path.join(RENDERER_DIR, "dist");
const DIST_DIR = path.join(TEMPLATE_DIR, "dist");

const DEFAULT_DEV_KEY_SEED = "antropic-template-csv-review-dev-key-v1";
const PAYLOAD_ENTRIES = ["app", "assets", "schema", "notices", "sbom.cdx.json"];

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/**
 * Generates a deterministic 64x64 RGBA PNG icon with zero external tooling.
 */
export function buildDeterministicPngIcon(width = 64, height = 64) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = 1 + width * 4;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * stride;
    raw[rowStart] = 0; // filter type None
    for (let x = 0; x < width; x++) {
      const px = rowStart + 1 + x * 4;
      const inBorder = x < 4 || x >= width - 4 || y < 4 || y >= height - 4;
      const inHeader = y >= 10 && y < 20 && x >= 10 && x < width - 10;
      const inGrid =
        x >= 10 &&
        x < width - 10 &&
        y >= 24 &&
        y < height - 10 &&
        ((y - 24) % 10 < 2 || (x - 10) % 14 < 2);

      if (inBorder) {
        raw[px] = 15;
        raw[px + 1] = 76;
        raw[px + 2] = 129;
        raw[px + 3] = 255;
      } else if (inHeader) {
        raw[px] = 29;
        raw[px + 1] = 78;
        raw[px + 2] = 216;
        raw[px + 3] = 255;
      } else if (inGrid) {
        raw[px] = 148;
        raw[px + 1] = 163;
        raw[px + 2] = 184;
        raw[px + 3] = 255;
      } else {
        raw[px] = 248;
        raw[px + 1] = 250;
        raw[px + 2] = 252;
        raw[px + 3] = 255;
      }
    }
  }

  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    makePngChunk("IHDR", ihdr),
    makePngChunk("IDAT", idat),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function copyDirSorted(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  const entries = fs.readdirSync(src, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const entry of entries) {
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirSorted(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function runAntropicPkg(args) {
  const debugBin = path.join(REPO_ROOT, "target", "debug", "antropic-pkg");
  const env = {
    ...process.env,
    PATH: `${process.env.HOME ?? ""}/.cargo/bin:${process.env.HOME ?? ""}/.local/bin:${process.env.PATH ?? ""}`,
  };
  if (fs.existsSync(debugBin)) {
    return execFileSync(debugBin, args, { cwd: REPO_ROOT, env, encoding: "utf8" });
  }
  return execFileSync(
    "cargo",
    ["run", "-p", "antropic-contract", "--bin", "antropic-pkg", "--", ...args],
    { cwd: REPO_ROOT, env, encoding: "utf8" },
  );
}

function ensureRendererBuilt() {
  const indexHtml = path.join(RENDERER_DIST, "index.html");
  const jsAsset = path.join(RENDERER_DIST, "assets", "index.js");
  if (!fs.existsSync(indexHtml) || !fs.existsSync(jsAsset)) {
    const env = {
      ...process.env,
      PATH: `${process.env.HOME ?? ""}/.cargo/bin:${process.env.HOME ?? ""}/.local/bin:${process.env.PATH ?? ""}`,
    };
    execFileSync("pnpm", ["--filter", "@antropic/renderer", "build"], {
      cwd: REPO_ROOT,
      env,
      stdio: "inherit",
    });
  }
}

export function deriveTemplateSigningKeyHex() {
  const override = process.env.ANTROPIC_TEMPLATE_SIGNING_KEY_HEX;
  if (override && /^[0-9a-f]{64}$/i.test(override.trim())) {
    return override.trim().toLowerCase();
  }
  return crypto.createHash("sha256").update(DEFAULT_DEV_KEY_SEED, "utf8").digest("hex");
}

function syncVersionAssets(versionDir, pngBytes) {
  const appDir = path.join(versionDir, "app");
  const appAssetsDir = path.join(appDir, "assets");
  const assetsDir = path.join(versionDir, "assets");

  fs.mkdirSync(appDir, { recursive: true });
  fs.mkdirSync(assetsDir, { recursive: true });

  // Sync built renderer HTML + assets deterministically while preserving app/spec.json
  fs.copyFileSync(path.join(RENDERER_DIST, "index.html"), path.join(appDir, "index.html"));
  fs.rmSync(appAssetsDir, { recursive: true, force: true });
  copyDirSorted(path.join(RENDERER_DIST, "assets"), appAssetsDir);

  // Sync deterministic icon.png
  fs.writeFileSync(path.join(assetsDir, "icon.png"), pngBytes);
}

export function buildTemplatePackages() {
  ensureRendererBuilt();
  fs.mkdirSync(DIST_DIR, { recursive: true });

  const pngBytes = buildDeterministicPngIcon(64, 64);
  const keyHex = deriveTemplateSigningKeyHex();
  const stagingRoot = path.join(TEMPLATE_DIR, ".staging");
  fs.rmSync(stagingRoot, { recursive: true, force: true });

  const results = [];
  try {
    for (const version of ["1.0.0", "1.1.0"]) {
      const versionDir = path.join(TEMPLATE_DIR, `v${version}`);
      syncVersionAssets(versionDir, pngBytes);

      const stageDir = path.join(stagingRoot, `v${version}`);
      fs.mkdirSync(stageDir, { recursive: true });

      for (const rel of PAYLOAD_ENTRIES) {
        const src = path.join(versionDir, rel);
        const dst = path.join(stageDir, rel);
        const stat = fs.statSync(src);
        if (stat.isDirectory()) {
          copyDirSorted(src, dst);
        } else {
          fs.copyFileSync(src, dst);
        }
      }

      const outPkg = path.join(DIST_DIR, `csv-review-${version}.deskpkg`);
      const manifestTemplate = path.join(versionDir, "manifest.template.json");
      const specPath = path.join(versionDir, "app", "spec.json");

      runAntropicPkg(["validate-appspec", specPath]);
      const packStdout = runAntropicPkg([
        "pack",
        "--manifest",
        manifestTemplate,
        "--dir",
        stageDir,
        "--key",
        keyHex,
        "--out",
        outPkg,
      ]);
      const verifyStdout = runAntropicPkg(["verify", outPkg]);

      results.push({
        version,
        outPkg,
        pack: JSON.parse(packStdout.trim()),
        verify: JSON.parse(verifyStdout.trim()),
      });
    }
  } finally {
    fs.rmSync(stagingRoot, { recursive: true, force: true });
  }

  return results;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const built = buildTemplatePackages();
  console.log(JSON.stringify({ ok: true, packages: built }, null, 2));
}
