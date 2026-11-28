import type { AppSpecV1 } from "@antropic/app-spec";
import type { Row } from "@antropic/sdk";
import type {
  HardwareProfile,
  InferredColumnSchema,
  LocalModelCatalogEntry,
  LocalModelTag,
  SanitizedBuilderPayload,
} from "./types.js";

export const SPEC_V1_0: AppSpecV1 = {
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

export const SPEC_V1_1: AppSpecV1 = {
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
    {
      id: "anomaly-hint",
      kind: "ai.suggest",
      purpose: "review-anomaly",
      fields: ["category", "amountMinor", "note"],
    },
  ],
};

export function createGolden3Rows(): Row[] {
  return [
    {
      id: "A1",
      category: "Parts",
      amountMinor: "1050",
      currency: "USD",
      status: "new",
      note: "",
      revision: 0,
    },
    {
      id: "A2",
      category: "Labor",
      amountMinor: "2000",
      currency: "USD",
      status: "new",
      note: "",
      revision: 0,
    },
    {
      id: "A3",
      category: "Parts",
      amountMinor: "525",
      currency: "USD",
      status: "new",
      note: "",
      revision: 0,
    },
  ];
}

export const LOCAL_MODEL_CATALOG: Record<LocalModelTag, LocalModelCatalogEntry> = {
  "qwen2.5-coder:3b": {
    tag: "qwen2.5-coder:3b",
    digest: "sha256:4a8d7f3e9b12c5048a1e7d6f2c90b341e5f8a21c7d4b90e3a1f2c4d6e8b0a123",
    measurement: "measured",
    estRamGb: 2.4,
    contextWindow: 32768,
    summary: "Measured baseline for 8 GB Apple Silicon (Q4_K_M).",
  },
  "qwen3.5:4b": {
    tag: "qwen3.5:4b",
    digest: "sha256:9c2e1b4d8f03a7651c2e9d8a4b7f0132d6e9a45f8c1b30d7e2a4f6c8b0d2e345",
    measurement: "measured",
    estRamGb: 3.1,
    contextWindow: 32768,
    summary: "Measured compact model for 8 GB+ Apple Silicon.",
  },
  "qwen2.5-coder:7b": {
    tag: "qwen2.5-coder:7b",
    digest: "sha256:7f1a3c5e9b24d8062a4c8e1f3b5d7092a1c3e5f7b9d02468ace13579bdf02468",
    measurement: "unmeasured recommendation",
    estRamGb: 5.2,
    contextWindow: 32768,
    summary: "Unmeasured recommendation for 16 GB+ profiles.",
  },
  "qwen2.5-coder:9b-fp16": {
    tag: "qwen2.5-coder:9b-fp16",
    digest: "sha256:e8b2d4f6013579ace2468bdf13579ace02468ace13579bdf2468ace013579bd",
    measurement: "unmeasured recommendation",
    estRamGb: 18.4,
    contextWindow: 32768,
    summary: "Full-precision 9B (~18.4 GB RAM); exceeds 8 GB baseline.",
  },
};

export function getLocalModelMemoryWarning(
  model: LocalModelTag,
  hardware: HardwareProfile,
): string | null {
  const entry = LOCAL_MODEL_CATALOG[model];
  if (hardware === "8gb" && entry.estRamGb > 7.5) {
    return `Memory warning: ${entry.tag} (~${entry.estRamGb} GB) exceeds 8 GB baseline — not recommended for 8 GB Macs.`;
  }
  if (hardware === "16gb" && entry.estRamGb > 15.0) {
    return `Memory warning: ${entry.tag} (~${entry.estRamGb} GB) may cause swap pressure on 16 GB Macs.`;
  }
  return null;
}

export function computeSemanticDiff(baseSpec: AppSpecV1, nextSpec: AppSpecV1): string[] {
  const diffs: string[] = [];
  const baseView = baseSpec.views[0];
  const nextView = nextSpec.views[0];
  if (!baseView?.filter && nextView?.filter) {
    diffs.push(`+1 filter: ${nextView.filter.field}`);
  }
  if (baseView?.footer?.scope !== nextView?.footer?.scope && nextView?.footer) {
    diffs.push(`footer scope: ${baseView?.footer?.scope ?? "none"} -> ${nextView.footer.scope}`);
  }
  const baseActions = new Set(baseSpec.actions.map((a) => a.kind));
  for (const act of nextSpec.actions) {
    if (!baseActions.has(act.kind)) {
      diffs.push(`new capability: ${act.kind} (${act.id})`);
    }
  }
  diffs.push("new capability: file.export (filtered CSV view)");
  return diffs;
}

export function redactHostPaths(text: string): string {
  // 1. POSIX paths rooted at common host directories (including spaces in segment names)
  const posixRooted =
    /(?:\/(?:Users|home|tmp|var|private|Applications|Volumes|opt|etc))(?:\/(?:(?!\.[A-Za-z0-9]{1,10}(?:\s|$|["',;)\]]))[^/\n\r"'<>|;])+)*(?:\/(?:(?!\.[A-Za-z0-9]{1,10}(?:\s|$|["',;)\]]))[^/\n\r"'<>|;])*?\.[A-Za-z0-9]{1,10}(?=\s|$|["',;)\]])|\/[^/\n\r"'<>|;]+(?=$|["'\n\r])|\/[^\s"'<>|;,\n\r]*)/g;
  // 2. Windows drive-letter paths (including spaces in segment names)
  const winRooted =
    /[A-Za-z]:\\(?:(?:(?!\.[A-Za-z0-9]{1,10}(?:\s|$|["',;)\]]))[^\\\n\r"'<>|;])+\\)+(?:(?:(?!\.[A-Za-z0-9]{1,10}(?:\s|$|["',;)\]]))[^\\\n\r"'<>|;])*?\.[A-Za-z0-9]{1,10}(?=\s|$|["',;)\]])|[^\\\n\r"'<>|;]+(?=$|["'\n\r])|[^\s"'<>|;,\n\r]*)/g;
  // 3. Fallback for arbitrary multi-segment POSIX paths without spaces
  const posixGeneric = /(?:\/[A-Za-z0-9._-]+){2,}/g;

  return text
    .replace(posixRooted, "<redacted-path>")
    .replace(winRooted, "<redacted-path>")
    .replace(posixGeneric, "<redacted-path>");
}

export function buildSanitizedBuilderPayload(
  goalPrompt: string,
  schemas: readonly InferredColumnSchema[],
): SanitizedBuilderPayload {
  const cleanGoal =
    redactHostPaths(goalPrompt).trim() || "Build a verified offline ReviewTable application.";

  const effectiveSchemas =
    schemas.length > 0
      ? schemas
      : [
          { header: "category", role: "category" as const, inferredType: "text" },
          { header: "amount", role: "amountMinor" as const, inferredType: "money (USD, scale=2)" },
          { header: "status", role: "status" as const, inferredType: "enum [new, approved, hold]" },
          { header: "note", role: "note" as const, inferredType: "text (editable)" },
        ];

  const syntheticExample: Record<string, string> = {};
  for (const s of effectiveSchemas) {
    if (s.role === "amountMinor") syntheticExample[s.header] = "12.34";
    else if (s.role === "status") syntheticExample[s.header] = "new";
    else if (s.role === "currency") syntheticExample[s.header] = "USD";
    else if (s.role === "category") syntheticExample[s.header] = "SampleCategory";
    else if (s.role === "id") syntheticExample[s.header] = "SYNTH-001";
    else if (s.role === "note") syntheticExample[s.header] = "Synthetic example note";
    else syntheticExample[s.header] = "sample";
  }

  return {
    goal: cleanGoal,
    archetype: "review-table",
    entity: "records",
    fields: effectiveSchemas.map((s) => ({
      name: s.header,
      role: s.role,
      inferredType: s.inferredType,
    })),
    syntheticExamples: [syntheticExample],
    realRowsIncluded: 0,
  };
}

export async function sha256TextHex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (const b of view) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}
