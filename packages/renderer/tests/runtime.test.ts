import { describe, expect, it } from "vitest";
import { getDesktopHost } from "@antropic/sdk";
import {
  formatHostError,
  loadValidatedAppSpec,
  persistCategoryFilter,
  persistFilter,
  readPersistedCategoryFilter,
  readPersistedFilter,
} from "../src/index.js";

describe("@antropic/renderer unit contracts", () => {
  it("validates injected AppSpec without eval and rejects duplicate keys", async () => {
    await expect(
      loadValidatedAppSpec({
        __ANTROPIC_APP_SPEC__: '{"specVersion":1,"specVersion":1}',
      }),
    ).rejects.toThrow(/duplicate/i);

    const valid = await loadValidatedAppSpec({
      __ANTROPIC_APP_SPEC__: JSON.stringify({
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
      }),
    });
    expect(valid.views[0]?.footer?.scope).toBe("all");
  });

  it("enforces __ANTROPIC_HOST_HANDSHAKE__ via getDesktopHost", () => {
    expect(() =>
      getDesktopHost({
        desktopHost: {
          records: { list: async () => ({ rows: [], filteredTotalMinor: "0" }), update: async () => ({}) },
          files: { importTable: async () => ({ batchId: "b", rows: 0 }), exportView: async () => ({ written: 0 }) },
          ai: { suggest: async () => ({ suggestion: "ok", route: "local", receiptId: "r" }) },
          lifecycle: { ready: async () => {} },
        },
      }),
    ).toThrow(/__ANTROPIC_HOST_HANDSHAKE__/);
  });

  it("formats DesktopHostError codes and reasons cleanly", () => {
    expect(
      formatHostError({
        code: "CAPABILITY_UNAVAILABLE",
        retryable: false,
        requestId: "req-1",
        reason: "OFFLINE",
        message: "Offline mode active",
      }),
    ).toContain("OFFLINE");

    expect(
      formatHostError({
        code: "BUDGET_INSUFFICIENT",
        retryable: false,
        requestId: "req-2",
        reason: "QUOTA_EXCEEDED",
      }),
    ).toContain("QUOTA_EXCEEDED");

    expect(
      formatHostError({
        code: "REVISION_CONFLICT",
        retryable: true,
        requestId: "req-3",
        currentRevision: 4,
      }),
    ).toContain("v4");

    expect(
      formatHostError({
        code: "OPERATION_CONFLICT",
        retryable: false,
        requestId: "req-4",
      }),
    ).toContain("Operation conflict");
  });

  it("persists and restores category filter preference in localStorage and view prefs", () => {
    const store = new Map<string, string>();
    const fakeStorage = {
      get length() {
        return store.size;
      },
      clear: () => store.clear(),
      getItem: (k: string) => store.get(k) ?? null,
      key: (i: number) => Array.from(store.keys())[i] ?? null,
      removeItem: (k: string) => {
        store.delete(k);
      },
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
    } satisfies Storage;

    const fakeWin = { localStorage: fakeStorage, __ANTROPIC_VIEW_PREFS__: {} };
    persistCategoryFilter(fakeWin, "ledger", "Parts");
    expect(readPersistedCategoryFilter(fakeWin, "ledger")).toBe("Parts");

    persistCategoryFilter(fakeWin, "ledger", "");
    expect(readPersistedCategoryFilter(fakeWin, "ledger")).toBe("");

    persistFilter(fakeWin, "ledger", "status", "hold");
    expect(readPersistedFilter(fakeWin, "ledger", "status", ["new", "approved", "hold"])).toBe("hold");
    expect(readPersistedFilter(fakeWin, "ledger", "status", ["new", "approved"])).toBe("");
    persistFilter(fakeWin, "ledger", "status", "");
    expect(readPersistedFilter(fakeWin, "ledger", "status", ["new", "approved", "hold"])).toBe("");
  });
});
