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
  appId?: string;
  displayName: string;
  sanitizedName: string;
  launcherPath: string;
  publisherKeyId?: string;
  version: string;
  activeDigest: string;
  capabilities: string[];
  installedAt: string;
  pinned: boolean;
  recordCount: number;
  backupTimestamp: string;
  specJson?: string | null;
  installState?: string;
  launcherRepairPending?: boolean;
  registrationStatus?: string;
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
  launcherRepairPending?: boolean;
  installOutcomeStatus?: string;
  installedApp?: InstalledAppRecord;
};

export type OpenInstalledAppResult = {
  ok: boolean;
  message: string;
  category?: StudioErrorCategory;
  code?: string;
  offerRepair?: boolean;
  action?: string;
  pid?: number;
  bundlePath?: string;
  activeDigest?: string;
  readinessVerified?: boolean;
};

export type StudioOpenInstalledAppResult = {
  ok: boolean;
  status: StudioCommandStatus;
  installId: string;
  action: string;
  pid: number;
  bundlePath: string;
  activeDigest: string;
  activeVersion: string;
  origin: string;
  windowLabel: string;
  readinessVerified: boolean;
  message: string;
  offerRepair?: boolean;
  error?: StudioCommandErrorDto;
};

export type StudioRecreateLauncherResult = {
  ok: boolean;
  status: StudioCommandStatus;
  installId: string;
  launcherBundlePath?: string;
  launcherRepairPending: boolean;
  registrationStatus: string;
  message: string;
  error?: StudioCommandErrorDto;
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
  installOutcomeStatus?: string;
  installedApp?: InstalledAppRecord;
  error?: StudioCommandErrorDto;
};

export type StudioListInstalledRecordsRequest = {
  installId: string;
  category?: string;
  filterField?: "category" | "status";
  filterValue?: string;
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


export type StudioSchemaFieldInput = {
  name: string;
  role: string;
  inferredType: string;
};

export type StudioPrivacyPreviewRequest = {
  goal: string;
  provider?: BuilderProvider;
  model?: string;
  endpoint?: string;
  destinationLabel?: string;
  installId?: string;
  purpose?: string;
  fields: StudioSchemaFieldInput[];
  ttlSeconds?: number;
  cancel?: boolean;
};

export type StudioPrivacyPreviewResult = {
  ok: boolean;
  canceled: boolean;
  receiptId: string;
  provider: string;
  model: string;
  destination: string;
  destinationDisplay: string;
  purpose: string;
  route: string;
  dataCategories: string[];
  realRowsIncluded: number;
  estimatedTokens: number;
  estimatedCostUsd: string;
  sanitizedPayload: Record<string, unknown>;
  payloadText: string;
  payloadDigest: string;
  expiresAt: string;
  grantEpoch?: number;
};

export type StudioGenerateOrEditRequest = {
  receiptId: string;
  payloadDigest: string;
  goal: string;
  provider?: BuilderProvider;
  model?: string;
  endpoint?: string;
  destinationLabel?: string;
  installId?: string;
  appName?: string;
  nextVersion?: string;
  workClass?: string;
  operationId?: string;
  deadlineMs?: number;
  fields: StudioSchemaFieldInput[];
  expectedColumns?: string[];
  expectedFilterField?: string;
  expectedFooterScope?: string;
};

export type StudioGenerateOrEditResult = {
  ok: boolean;
  jobId: string;
  operationId: string;
  status: string;
  mode: string;
  installId: string;
  candidateId: string;
  candidateDir: string;
  candidatePackagePath: string;
  releaseDigest: string;
  specHash: string;
  treeDigest: string;
  spec: Record<string, unknown>;
  provider: string;
  model: string;
  endpoint: string;
  settledMicroUsd: number;
  reservationHeld: boolean;
  costStatus: string;
  error?: StudioCommandErrorDto;
};

export type StudioJobStatusRequest = {
  jobId?: string;
  operationId?: string;
};

export type StudioJobStatusResult = {
  ok: boolean;
  found: boolean;
  jobId: string;
  operationId: string;
  status: string;
  mode: string;
  installId?: string;
  provider: string;
  model: string;
  destination: string;
  candidateId?: string;
  candidatePath?: string;
  releaseDigest?: string;
  specHash?: string;
  errorMessage?: string;
  createdAt: string;
  updatedAt: string;
};

export type StudioEvaluateCandidateRequest = {
  candidateId: string;
  candidatePackagePath: string;
  installId?: string;
  expectedColumns?: string[];
  expectedFilterField?: string;
  expectedFooterScope?: string;
  expectedSpecHash?: string;
};

export type StudioEvaluateCandidateResult = {
  ok: boolean;
  verdictId: string;
  candidateId: string;
  releaseDigest: string;
  specHash: string;
  treeDigest: string;
  evaluatorRevision: string;
  publisherVerified: boolean;
  publisherKeyId: string;
  publisherStatus: string;
  disposition: string;
  accepted: boolean;
  checksRun: string[];
  summary: string;
  failureSummary?: string;
  verdictPath: string;
  webviewVerified: boolean;
};

export type ActiveCandidateState = {
  candidateId: string;
  candidatePackagePath: string;
  releaseDigest: string;
  specHash: string;
  treeDigest: string;
  installId?: string;
  expectedColumns?: string[];
  expectedFilterField?: string;
  expectedFooterScope?: string;
  evaluationReport: StudioEvaluateCandidateResult | null;
};
