import { canonicalizeJcsBytes, sha256Hex } from "@antropic/sdk";

export type ComponentPrimitiveSpec = {
  id: string;
  version: string;
  role: string;
  selectors: readonly string[];
  capabilities: readonly string[];
};

export type ComponentRegistryCatalog = {
  catalogVersion: 1;
  packageName: "@antropic/component-registry";
  supportedSpecVersion: 1;
  archetype: "review-table";
  primitives: readonly ComponentPrimitiveSpec[];
};

export const COMPONENT_REGISTRY_CATALOG: ComponentRegistryCatalog = {
  catalogVersion: 1,
  packageName: "@antropic/component-registry",
  supportedSpecVersion: 1,
  archetype: "review-table",
  primitives: [
    {
      id: "ReviewTable",
      version: "1.0.0",
      role: "data-table",
      selectors: [
        '[data-testid="review-table"]',
        '[data-testid="review-table-body"]',
        '[data-testid="totals-footer"]',
        '[data-testid="category-filter"]',
        '[data-testid="status-filter"]',
        '[data-testid="clear-filter-btn"]',
        '[data-testid="row-status-select"]',
        '[data-testid="row-note-input"]',
        '[data-testid="row-save-btn"]',
        '[data-testid="import-table-btn"]',
        '[data-testid="export-view-btn"]',
      ],
      capabilities: ["records.read", "records.write", "file.import", "file.export"],
    },
    {
      id: "StatusBanner",
      version: "1.0.0",
      role: "live-region",
      selectors: ['[data-testid="status-banner"]'],
      capabilities: [],
    },
    {
      id: "ConflictBanner",
      version: "1.0.0",
      role: "alert",
      selectors: [
        '[data-testid="conflict-banner"]',
        '[data-testid="conflict-reapply-btn"]',
        '[data-testid="conflict-discard-btn"]',
      ],
      capabilities: ["records.write"],
    },
    {
      id: "AiSuggestionBanner",
      version: "1.0.0",
      role: "region",
      selectors: [
        '[data-testid="ai-suggest-btn"]',
        '[data-testid="ai-suggestion-banner"]',
        '[data-testid="ai-accept-btn"]',
        '[data-testid="ai-dismiss-btn"]',
      ],
      capabilities: ["ai.suggest", "records.write"],
    },
  ],
};

export async function computeComponentRegistryDigest(
  catalog: ComponentRegistryCatalog = COMPONENT_REGISTRY_CATALOG,
): Promise<string> {
  const bytes = canonicalizeJcsBytes(catalog);
  return sha256Hex(bytes);
}
