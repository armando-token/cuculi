import { describe, expect, it } from "vitest";
import type { AppSpecV1 } from "@antropic/app-spec";
import type { Page, Row } from "@antropic/sdk";
import {
  COMPONENT_REGISTRY_CATALOG,
  computeComponentRegistryDigest,
  computeFooterTotals,
  formatMinorUnits,
} from "../src/index.js";

const SPEC_V1_0: AppSpecV1 = {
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

const SPEC_V1_1: AppSpecV1 = {
  ...SPEC_V1_0,
  views: [
    {
      id: "ledger",
      component: "ReviewTable",
      columns: ["category", "amountMinor", "status", "note"],
      filter: { field: "category", operator: "equals", optional: true },
      footer: { aggregate: "sum", field: "amountMinor", scope: "filtered" },
    },
  ],
};

const GOLDEN_ROWS: Row[] = [
  { id: "A1", category: "Parts", amountMinor: "1050", currency: "USD", status: "new", note: "", revision: 0 },
  { id: "A2", category: "Labor", amountMinor: "2000", currency: "USD", status: "new", note: "", revision: 0 },
  { id: "A3", category: "Parts", amountMinor: "525", currency: "USD", status: "new", note: "", revision: 0 },
];

describe("@antropic/component-registry", () => {
  it("formats minor-unit strings with exact BigInt arithmetic", () => {
    expect(formatMinorUnits("3575", "USD", 2)).toBe("$35.75");
    expect(formatMinorUnits("1575", "USD", 2)).toBe("$15.75");
    expect(formatMinorUnits("-1575", "USD", 2)).toBe("-$15.75");
    expect(formatMinorUnits("0", "USD", 2)).toBe("$0.00");
    expect(formatMinorUnits("1050", "EUR", 2)).toBe("€10.50");
    expect(formatMinorUnits("1050", "JPY", 0)).toBe("¥1050");
    expect(formatMinorUnits("1050", "CAD", 2)).toBe("CAD 10.50");
    // Beyond Number.MAX_SAFE_INTEGER (9007199254740991)
    expect(formatMinorUnits("900719925474099305", "USD", 2)).toBe("$9007199254740993.05");
  });

  it("rejects invalid minor-unit strings or currencies", () => {
    expect(() => formatMinorUnits("10.50", "USD", 2)).toThrow();
    expect(() => formatMinorUnits("-0", "USD", 2)).toThrow();
    expect(() => formatMinorUnits("100", "usd", 2)).toThrow();
    expect(() => formatMinorUnits("100", "USD", 5)).toThrow();
  });

  it("computes single-currency, filtered, all-scope, and multi-currency footer totals", () => {
    const pageAll: Page = {
      rows: GOLDEN_ROWS,
      filteredTotalMinor: "3575",
      filteredTotalsByCurrency: { USD: "3575" },
    };
    const v1Summary = computeFooterTotals(pageAll, GOLDEN_ROWS, SPEC_V1_0);
    expect(v1Summary.scope).toBe("all");
    expect(v1Summary.isMultiCurrency).toBe(false);
    expect(v1Summary.buckets).toEqual([
      { currency: "USD", amountMinor: "3575", formatted: "$35.75" },
    ]);

    const partsRows = GOLDEN_ROWS.filter((r) => r.category === "Parts");
    const pageParts: Page = {
      rows: partsRows,
      filteredTotalMinor: "1575",
      filteredTotalsByCurrency: { USD: "1575" },
    };
    const v11Filtered = computeFooterTotals(pageParts, partsRows, SPEC_V1_1);
    expect(v11Filtered.scope).toBe("filtered");
    expect(v11Filtered.rowCount).toBe(2);
    expect(v11Filtered.buckets).toEqual([
      { currency: "USD", amountMinor: "1575", formatted: "$15.75" },
    ]);

    // When scope is "all" and allTotals is provided, footer stays on unfiltered totals
    const v1AllWithAllTotals = computeFooterTotals(pageParts, partsRows, SPEC_V1_0, {
      totalMinor: "3575",
      totalsByCurrency: { USD: "3575" },
      rowCount: 3,
    });
    expect(v1AllWithAllTotals.buckets[0]?.formatted).toBe("$35.75");

    // Multi-currency renders separate buckets sorted alphabetically
    const mixedPage: Page = {
      rows: [
        GOLDEN_ROWS[0]!,
        { id: "B1", category: "Parts", amountMinor: "-1575", currency: "EUR", status: "new", note: "", revision: 0 },
      ],
      filteredTotalMinor: "0",
      filteredTotalsByCurrency: { USD: "1050", EUR: "-1575" },
    };
    const mixedSummary = computeFooterTotals(mixedPage, mixedPage.rows, SPEC_V1_1);
    expect(mixedSummary.isMultiCurrency).toBe(true);
    expect(mixedSummary.buckets).toEqual([
      { currency: "EUR", amountMinor: "-1575", formatted: "-€15.75" },
      { currency: "USD", amountMinor: "1050", formatted: "$10.50" },
    ]);

    // Empty page
    const emptySummary = computeFooterTotals({ rows: [], filteredTotalMinor: "0" }, [], SPEC_V1_1);
    expect(emptySummary.rowCount).toBe(0);
    expect(emptySummary.buckets[0]?.formatted).toBe("$0.00");
  });

  it("computes deterministic JCS SHA-256 catalog digest", async () => {
    const d1 = await computeComponentRegistryDigest(COMPONENT_REGISTRY_CATALOG);
    const d2 = await computeComponentRegistryDigest(COMPONENT_REGISTRY_CATALOG);
    expect(d1).toMatch(/^[0-9a-f]{64}$/);
    expect(d1).toBe(d2);

    const modified = {
      ...COMPONENT_REGISTRY_CATALOG,
      primitives: [...COMPONENT_REGISTRY_CATALOG.primitives.slice(0, 1)],
    };
    const d3 = await computeComponentRegistryDigest(modified);
    expect(d3).not.toBe(d1);
    const reviewTable = COMPONENT_REGISTRY_CATALOG.primitives.find((p) => p.id === "ReviewTable");
    expect(reviewTable?.selectors).toContain('[data-testid="status-filter"]');
    expect(reviewTable?.selectors).toContain('[data-testid="category-filter"]');
  });
});
