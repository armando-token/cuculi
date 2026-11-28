import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcTauriDir = path.join(desktopRoot, "src-tauri");

describe("@antropic/desktop security & config invariants", () => {
  it("omits global Tauri injection and test driver tokens from tauri.conf.json", () => {
    const confPath = path.join(srcTauriDir, "tauri.conf.json");
    const raw = fs.readFileSync(confPath, "utf8");
    const forbidden = [
      "withGlobalTauri",
      "tauri_plugin_webdriver",
      "wdio",
      "WebDriverServer",
      "e2e_test_driver",
      "webdriver_server",
      "tauri_driver_e2e_port",
    ];
    for (const token of forbidden) {
      expect(raw).not.toContain(token);
    }
    const parsed = JSON.parse(raw) as {
      productName?: string;
      app?: { security?: { csp?: string; capabilities?: string[] } };
      bundle?: { macOS?: { entitlements?: string } };
    };
    expect(parsed.productName).toBe("Studio");
    expect(parsed.app?.security?.csp).toContain("connect-src 'none'");
    expect(parsed.app?.security?.capabilities).toEqual(["studio", "guest", "preview"]);
    expect(parsed.bundle?.macOS?.entitlements).toBe("Entitlements.plist");
  });

  it("enforces disjoint capability files where guest and preview deny studio commands", () => {
    const readCap = (name: string) =>
      JSON.parse(fs.readFileSync(path.join(srcTauriDir, "capabilities", `${name}.json`), "utf8")) as {
        windows: string[];
        permissions: string[];
      };

    const studio = readCap("studio");
    const guest = readCap("guest");
    const preview = readCap("preview");

    expect(studio.windows).toEqual(["studio", "studio-*"]);
    expect(guest.windows).toEqual(["guest-*"]);
    expect(preview.windows).toEqual(["preview-*"]);

    for (const cap of [guest, preview]) {
      expect(cap.permissions).not.toContain("core:default");
      expect(cap.permissions).not.toContain("dialog:default");
      expect(cap.permissions).not.toContain("allow-studio-get-status");
      expect(cap.permissions).not.toContain("allow-studio-install-package");
      expect(cap.permissions).toContain("deny-studio-get-status");
      expect(cap.permissions).toContain("deny-studio-install-package");
    }
  });

  it("configures Entitlements.plist with com.apple.security.* and no get-task-allow", () => {
    const ent = fs.readFileSync(path.join(srcTauriDir, "Entitlements.plist"), "utf8");
    expect(ent).toContain("com.apple.security.network.client");
    expect(ent).toContain("com.apple.security.files.user-selected.read-write");
    expect(ent).not.toContain("get-task-allow");
  });
});
