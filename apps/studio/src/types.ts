import type { AppSpecV1 } from "@antropic/app-spec";
import type { Row } from "@antropic/sdk";

export type ScreenId =
  | "welcome"
  | "create-spreadsheet"
  | "draft-preview"
  | "install"
  | "installed-app"
  | "ai-privacy"
  | "history-recovery"
  | "share-export";

export type BuilderProvider =
  | "google"
  | "openai"
  | "anthropic"
  | "ollama"
  | "openai-compatible";

export type InAppProvider = "off" | "ollama" | "openai" | "google";

export type HardwareProfile = "8gb" | "16gb";

export type LocalModelTag =
  | "qwen2.5-coder:3b"
  | "qwen3.5:4b"
  | "qwen2.5-coder:7b"
  | "qwen2.5-coder:9b-fp16";

export type LocalModelCatalogEntry = {
  tag: LocalModelTag;
  digest: string;
  measurement: "measured" | "unmeasured recommendation";
  estRamGb: number;
  contextWindow: number;
  summary: string;
};

export type DelimiterOption = "auto" | "comma" | "tab" | "semicolon";

export type TargetColumnRole =
  | "id"
  | "category"
  | "amountMinor"
  | "currency"
  | "status"
  | "note"
  | "ignore";

export type InferredColumnSchema = {
  header: string;
  role: TargetColumnRole;
  inferredType: string;
};

export type SpreadsheetDraftMeta = {
  fileName: string;
  delimiter: DelimiterOption;
  detectedDelimiter: "comma" | "tab" | "semicolon";
  headers: string[];
  columnMappings: Record<string, TargetColumnRole>;
  inferredSchemas: InferredColumnSchema[];
  goalPrompt: string;
  rowCount: number;
};

export type CandidateMode =
  | "normal"
  | "failing_totals"
  | "tampered_digest_after_verdict";

export type PrivacyReceiptEntry = {
  receiptId: string;
  timestamp: string;
  purpose: string;
  destination: string;
  payloadDigest: string;
  estimatedTokens: number;
  estimatedCostUsd: string;
  expiry: string;
  outcome: "APPROVED" | "LOCAL_ONLY" | "CANCELED" | "BLOCKED";
};

export type InstalledAppRecord = {
  installId: string;
  displayName: string;
  sanitizedName: string;
  launcherPath: string;
  version: string;
  activeDigest: string;
  capabilities: string[];
  installedAt: string;
  pinned: boolean;
  recordCount: number;
  backupTimestamp: string;
};

export type VersionHistoryEntry = {
  version: string;
  digest: string;
  recordCount: number;
  backupTimestamp: string;
  note: string;
  pinned: boolean;
};

export type SanitizedBuilderPayload = {
  goal: string;
  archetype: "review-table";
  entity: "records";
  fields: Array<{
    name: string;
    role: TargetColumnRole;
    inferredType: string;
  }>;
  syntheticExamples: Array<Record<string, string>>;
  realRowsIncluded: 0;
};

export type StudioPersistentState = {
  activeScreen: ScreenId;
  builderProvider: BuilderProvider;
  inAppProvider: InAppProvider;
  builderEndpoint: string;
  destinationLabel: string;
  localModel: LocalModelTag;
  hardwareProfile: HardwareProfile;
  strictLocalOnly: boolean;
  spreadsheetDraftMeta: SpreadsheetDraftMeta;
};

export type InstallResult = {
  ok: boolean;
  category?: "Signing" | "Compatibility" | "Disk Capacity";
  message: string;
  installedApp?: InstalledAppRecord;
};

export type ParsedSpreadsheetResult = {
  delimiter: "comma" | "tab" | "semicolon";
  headers: string[];
  rawRows: string[][];
  columnMappings: Record<string, TargetColumnRole>;
  inferredSchemas: InferredColumnSchema[];
  mappedRows: Row[];
  warnings?: string[];
  error?: string;
};
