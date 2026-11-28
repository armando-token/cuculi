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
  specJson?: string | null;
  installState?: string;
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
  category?: StudioErrorCategory | "Disk Capacity";
  message: string;
  installedApp?: InstalledAppRecord;
};

export type StudioCommandStatus =
  | "accepted"
  | "running"
  | "succeeded"
  | "failed"
  | "blocked"
  | "canceled"
  | "unknown_billing";

export type StudioErrorCategory =
  | "Signing"
  | "Compatibility"
  | "DiskCapacity"
  | "Keychain"
  | "Policy"
  | "Conflict"
  | "NetworkProvider"
  | "NativeBridge"
  | "Canceled"
  | "Storage";

export type StudioCommandErrorDto = {
  code: string;
  category: StudioErrorCategory;
  retryable: boolean;
  requestId: string;
  reason?: string;
  currentRevision?: number;
  message: string;
};

export type KeychainScope = "builder" | "inapp";

export type KeychainVaultStatusDto = {
  backend: string;
  unlocked: boolean;
  builderConfigured: boolean;
  builderAccountKey?: string;
  inAppConfigured: boolean;
  inAppAccountKey?: string;
  errorCategory?: StudioErrorCategory;
  statusMessage?: string;
};

export type LegacyLauncherEntryDto = {
  bundleName: string;
  bundlePath: string;
  plistInstallId?: string | null;
  diagnostic: string;
};

export type StudioGrantDto = {
  installId: string;
  digest: string;
  capability: string;
  constrainedScope: string;
  state: "granted" | "revoked" | "pending";
  grantEpoch: number;
  updatedAt: string;
};

export type StudioBootstrapDto = {
  ok: true;
  schemaVersion: number;
  dataRoot: string;
  offline: boolean;
  strictLocalOnly: boolean;
  activeInstalledId: string | null;
  installedApps: InstalledAppRecord[];
  activeInstallHistory: VersionHistoryEntry[];
  grants: StudioGrantDto[];
  recentReceipts: PrivacyReceiptEntry[];
  keychain: KeychainVaultStatusDto;
  legacyLaunchEntries: LegacyLauncherEntryDto[];
};

export type StudioKeychainSetRequest = {
  scope: KeychainScope;
  provider: BuilderProvider | InAppProvider;
  destinationLabel?: string;
  secret: string;
};

export type StudioKeychainDeleteRequest = {
  scope: KeychainScope;
  provider: BuilderProvider | InAppProvider;
  destinationLabel?: string;
};

export type StudioKeychainStatusRequest = {
  scope: KeychainScope;
  provider: BuilderProvider | InAppProvider;
  destinationLabel?: string;
};

export type StudioKeychainMutationResult = {
  ok: boolean;
  status: StudioCommandStatus;
  keychain: KeychainVaultStatusDto;
  error?: StudioCommandErrorDto;
};

export type StudioProbeEndpointRequest = {
  operationId: string;
  requestHash: string;
  provider: BuilderProvider;
  scope?: KeychainScope;
  endpoint: string;
  destinationLabel?: string;
  strictLocalOnly: boolean;
  pendingSecret?: string;
};

export type StudioProbeEndpointResult = {
  ok: boolean;
  status: StudioCommandStatus;
  statusText: string;
  httpStatus?: number;
  error?: StudioCommandErrorDto;
};

export type StudioInstallPackageRequest = {
  operationId: string;
  requestHash: string;
  packagePath?: string;
  displayName?: string;
  installId?: string;
  candidateId?: string;
  candidatePath?: string;
  expectedCandidateDigest?: string;
  verdictPath?: string;
  updateMode: boolean;
  expectedBaseDigest?: string;
  importInitialRows?: Row[];
  importBatchId?: string;
  approve?: boolean;
};

export type StudioInstallPackageResult = {
  ok: boolean;
  status: StudioCommandStatus;
  operationId: string;
  requestHash: string;
  launcherRepairPending?: boolean;
  installedApp?: InstalledAppRecord;
  error?: StudioCommandErrorDto;
};

export type StudioListInstalledRecordsRequest = {
  installId: string;
  category?: string;
  cursor?: string;
  limit: number;
};

export type StudioListInstalledRecordsResult = {
  ok: boolean;
  installId: string;
  activeDigest: string;
  rows: Row[];
  next?: string;
  totalRowCount: number;
  filteredTotalMinor: string;
  filteredTotalsByCurrency?: Record<string, string>;
  error?: StudioCommandErrorDto;
};

export type StudioCancelOperationResult = {
  ok: boolean;
  operationId: string;
  status: StudioCommandStatus;
};

export type StudioSetLocalOnlyResult = {
  ok: boolean;
  strictLocalOnly: boolean;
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
