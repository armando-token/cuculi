import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.join(rootDir, "dist");
const studioDistDir = path.resolve(rootDir, "..", "studio", "dist");
const indexPath = path.join(distDir, "index.html");

if (fs.existsSync(path.join(studioDistDir, "index.html"))) {
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.cpSync(studioDistDir, distDir, { recursive: true });
  console.log(`Mirrored @antropic/studio dist into ${distDir}`);
} else {
  if (process.env.NODE_ENV === "production" || process.env.ANTROPIC_REQUIRE_STUDIO_DIST === "1") {
    console.error(`ERROR: missing @antropic/studio build at ${studioDistDir}; run pnpm --filter @antropic/studio build first.`);
    process.exit(1);
  }
  fs.mkdirSync(distDir, { recursive: true });
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Antropic Studio</title>
  </head>
  <body>
    <main id="studio-root" data-testid="native-bridge-unavailable" role="alert">
      <h1>Native Bridge Unavailable</h1>
      <p>Studio frontend dist was not built; run pnpm --filter @antropic/studio build.</p>
    </main>
  </body>
</html>
`;

  fs.writeFileSync(indexPath, html, "utf8");
  console.log(`Built Studio unavailable shell at ${indexPath}`);
}
