import type { AppSpecV1 } from "@antropic/app-spec";
import type { Row } from "@antropic/sdk";
import { sha256TextHex } from "./specs.js";
import type {
  BuilderProvider,
  CandidateMode,
  DelimiterOption,
  HardwareProfile,
  InAppProvider,
  InferredColumnSchema,
  InstallResult,
  KeychainScope,
  LocalModelTag,
  OpenInstalledAppResult,
  PrivacyReceiptEntry,
  SanitizedBuilderPayload,
  ScreenId,
  StudioBootstrapDto,
  StudioCancelOperationResult,
  StudioCommandErrorDto,
  StudioErrorCategory,
  StudioEvaluateCandidateRequest,
  StudioEvaluateCandidateResult,
  StudioExportPackageRequest,
  StudioExportPackageResult,
  StudioExportRecordsCsvRequest,
  StudioExportRecordsCsvResult,
  StudioExportSourceRequest,
  StudioExportSourceResult,
  StudioGenerateOrEditRequest,
  StudioGenerateOrEditResult,
  StudioJobStatusRequest,
  StudioJobStatusResult,
  StudioListBackupsResult,
  StudioListInstalledRecordsRequest,
  StudioListInstalledRecordsResult,
  StudioPersistentState,
  StudioPinVersionRequest,
  StudioPinVersionResult,
  StudioPrivacyPreviewRequest,
  StudioPrivacyPreviewResult,
  StudioRecreateLauncherResult,
  StudioRestoreDataBackupRequest,
  StudioRestoreDataBackupResult,
  StudioRollbackInstalledAppRequest,
  StudioRollbackInstalledAppResult,
  StudioSetInAppAiConfigRequest,
  StudioSetInAppAiConfigResult,
  StudioUninstallAppRequest,
  StudioUninstallAppResult,
  StudioUpdateInstalledAppRequest,
  StudioUpdateInstalledAppResult,
  TargetColumnRole,
} from "./types.js";

export const STORAGE_KEY = "antropic.studio.state.v1";

export const VALID_SCREENS = new Set<ScreenId>([
  "welcome",
  "create-spreadsheet",
  "draft-preview",
  "install",
  "installed-app",
  "ai-privacy",
  "history-recovery",
  "share-export",
]);

const VALID_BUILDER_PROVIDERS = new Set<BuilderProvider>([
  "google",
  "openai",
  "anthropic",
  "ollama",
  "openai-compatible",
]);

const VALID_INAPP_PROVIDERS = new Set<InAppProvider>([
  "off",
  "ollama",
  "openai",
  "google",
]);

const VALID_LOCAL_MODELS = new Set<LocalModelTag>([
  "qwen2.5-coder:3b",
  "qwen3.5:4b",
  "qwen2.5-coder:7b",
  "qwen2.5-coder:9b-fp16",
]);

const VALID_DELIMITERS = new Set<DelimiterOption>([
  "auto",
  "comma",
  "tab",
  "semicolon",
]);

const VALID_ROLES = new Set<TargetColumnRole>([
  "id",
  "category",
  "amountMinor",
  "currency",
  "status",
  "note",
  "ignore",
]);

export const DEFAULT_PERSISTENT_STATE: StudioPersistentState = {
  activeScreen: "welcome",
  builderProvider: "openai",
  inAppProvider: "off",
  builderEndpoint: "",
  inAppEndpoint: "",
  destinationLabel: "",
  localModel: "qwen2.5-coder:3b",
  hardwareProfile: "8gb",
  strictLocalOnly: false,
  spreadsheetDraftMeta: {
    fileName: "",
    delimiter: "auto",
    detectedDelimiter: "comma",
    headers: [],
    columnMappings: {},
    inferredSchemas: [],
    goalPrompt: "",
    rowCount: 0,
  },
};

export type TauriInternalsLike = {
  invoke?: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
};

export function getTauriInternals(): TauriInternalsLike | null {
  const key = "__TAURI" + "_INTERNALS__";
  const raw = (globalThis as Record<string, unknown>)[key];
  if (
    typeof raw === "object" &&
    raw !== null &&
    typeof (raw as TauriInternalsLike).invoke === "function"
  ) {
    return raw as TauriInternalsLike;
  }
  return null;
}

export function normalizeEndpointUrl(rawEndpoint: string): string {
  const trimmed = rawEndpoint.trim();
  if (!trimmed) return "";
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    if (/^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/.*)?$/i.test(trimmed)) {
      return ["http", "://", trimmed].join("");
    }
  }
  return trimmed;
}

export function isLoopbackEndpoint(rawEndpoint: string): boolean {
  const normalized = normalizeEndpointUrl(rawEndpoint);
  if (!normalized) return false;
  try {
    const u = new URL(normalized);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  } catch {
    return false;
  }
}

export function createUuidLike(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") {
    return c.randomUUID();
  }
  return `inst-${Date.now()}-${Math.floor(Math.random() * 100000)}`;
}

export async function computeRequestHash(payload: unknown): Promise<string> {
  return sha256TextHex(JSON.stringify(payload ?? {}));
}

export function sanitizeStudioUiPrefs(rawInput: unknown): StudioPersistentState {
  const base = structuredClone(DEFAULT_PERSISTENT_STATE);
  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return base;
  }
  const obj = rawInput as Record<string, unknown>;

  if (typeof obj.activeScreen === "string" && VALID_SCREENS.has(obj.activeScreen as ScreenId)) {
    base.activeScreen = obj.activeScreen as ScreenId;
  }
  if (
    typeof obj.builderProvider === "string" &&
    VALID_BUILDER_PROVIDERS.has(obj.builderProvider as BuilderProvider)
  ) {
    base.builderProvider = obj.builderProvider as BuilderProvider;
  }
  if (
    typeof obj.inAppProvider === "string" &&
    VALID_INAPP_PROVIDERS.has(obj.inAppProvider as InAppProvider)
  ) {
    base.inAppProvider = obj.inAppProvider as InAppProvider;
  }
  if (typeof obj.builderEndpoint === "string") {
    base.builderEndpoint = obj.builderEndpoint;
  }
  if (typeof obj.inAppEndpoint === "string") {
    base.inAppEndpoint = obj.inAppEndpoint;
  }
  if (typeof obj.destinationLabel === "string") {
    base.destinationLabel = obj.destinationLabel;
  }
  if (
    typeof obj.localModel === "string" &&
    VALID_LOCAL_MODELS.has(obj.localModel as LocalModelTag)
  ) {
    base.localModel = obj.localModel as LocalModelTag;
  }
  if (obj.hardwareProfile === "8gb" || obj.hardwareProfile === "16gb") {
    base.hardwareProfile = obj.hardwareProfile as HardwareProfile;
  }
  if (typeof obj.strictLocalOnly === "boolean") {
    base.strictLocalOnly = obj.strictLocalOnly;
  }

  if (
    obj.spreadsheetDraftMeta &&
    typeof obj.spreadsheetDraftMeta === "object" &&
    !Array.isArray(obj.spreadsheetDraftMeta)
  ) {
    const meta = obj.spreadsheetDraftMeta as Record<string, unknown>;
    if (typeof meta.fileName === "string") {
      base.spreadsheetDraftMeta.fileName = meta.fileName;
    }
    if (typeof meta.delimiter === "string" && VALID_DELIMITERS.has(meta.delimiter as DelimiterOption)) {
      base.spreadsheetDraftMeta.delimiter = meta.delimiter as DelimiterOption;
    }
    if (
      meta.detectedDelimiter === "comma" ||
      meta.detectedDelimiter === "tab" ||
      meta.detectedDelimiter === "semicolon"
    ) {
      base.spreadsheetDraftMeta.detectedDelimiter = meta.detectedDelimiter;
    }
    if (Array.isArray(meta.headers)) {
      base.spreadsheetDraftMeta.headers = meta.headers.filter(
        (h): h is string => typeof h === "string",
      );
    }
    if (
      meta.columnMappings &&
      typeof meta.columnMappings === "object" &&
      !Array.isArray(meta.columnMappings)
    ) {
      const cleanedMappings: Record<string, TargetColumnRole> = {};
      for (const [k, v] of Object.entries(meta.columnMappings as Record<string, unknown>)) {
        if (typeof v === "string" && VALID_ROLES.has(v as TargetColumnRole)) {
          cleanedMappings[k] = v as TargetColumnRole;
        }
      }
      base.spreadsheetDraftMeta.columnMappings = cleanedMappings;
    }
    if (Array.isArray(meta.inferredSchemas)) {
      const cleanedSchemas: InferredColumnSchema[] = [];
      for (const item of meta.inferredSchemas) {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const rec = item as Record<string, unknown>;
          if (
            typeof rec.header === "string" &&
            typeof rec.role === "string" &&
            VALID_ROLES.has(rec.role as TargetColumnRole) &&
            typeof rec.inferredType === "string"
          ) {
            cleanedSchemas.push({
              header: rec.header,
              role: rec.role as TargetColumnRole,
              inferredType: rec.inferredType,
            });
          }
        }
      }
      base.spreadsheetDraftMeta.inferredSchemas = cleanedSchemas;
    }
    if (typeof meta.goalPrompt === "string") {
      base.spreadsheetDraftMeta.goalPrompt = meta.goalPrompt;
    }
    // Always reset ephemeral rowCount to 0 on reload; host/CSV parser sets actual count.
    base.spreadsheetDraftMeta.rowCount = 0;
  }

  return base;
}

export function loadStudioUiPrefs(): StudioPersistentState {
  try {
    const raw = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (!raw) return structuredClone(DEFAULT_PERSISTENT_STATE);
    const parsed: unknown = JSON.parse(raw);
    return sanitizeStudioUiPrefs(parsed);
  } catch {
    return structuredClone(DEFAULT_PERSISTENT_STATE);
  }
}

export function saveStudioUiPrefs(next: StudioPersistentState): void {
  try {
    const safePayload = sanitizeStudioUiPrefs(next);
    safePayload.spreadsheetDraftMeta.rowCount = next.spreadsheetDraftMeta.rowCount;
    globalThis.localStorage?.setItem(STORAGE_KEY, JSON.stringify(safePayload));
  } catch {
    // Ignore storage quota errors in restricted sandboxes.
  }
}

const VALID_CATEGORIES = new Set<StudioErrorCategory>([
  "Signing",
  "Compatibility",
  "DiskCapacity",
  "Keychain",
  "Policy",
  "Conflict",
  "NetworkProvider",
  "NativeBridge",
  "Canceled",
  "Storage",
]);

function mapCodeAndReasonToCategory(
  code: string,
  reason: string | undefined,
  message: string,
): StudioErrorCategory {
  const upperCode = code.toUpperCase();
  const upperReason = (reason ?? "").toUpperCase();
  const lowerMsg = message.toLowerCase();

  if (upperCode === "CANCELED" || upperReason === "STREAM_CANCELED") return "Canceled";
  if (upperCode === "OPERATION_CONFLICT" || upperCode === "REVISION_CONFLICT" || upperCode === "CAS_CONFLICT") {
    return "Conflict";
  }
  if (upperReason === "DISK_FULL" || upperCode === "DISK_FULL" || upperCode === "DISK_SPACE_INSUFFICIENT") {
    return "DiskCapacity";
  }
  if (upperCode === "SIGNING_REJECTED" || upperCode === "PUBLISHER_KEY_MISMATCH" || upperCode === "DIGEST_BLOCKED") {
    return "Signing";
  }
  if (upperCode === "SETTINGS_REPAIR" || upperCode === "PROVIDER_ERROR") {
    return "NetworkProvider";
  }
  if (upperCode === "LOCAL_ONLY_BLOCKED" || upperReason === "OFFLINE" || upperReason === "CAPABILITY_REVOKED") {
    return "Policy";
  }
  if (upperReason === "USER_DENIED") {
    if (
      lowerMsg.includes("keychain") ||
      lowerMsg.includes("vault") ||
      lowerMsg.includes("api key")
    ) {
      return "Keychain";
    }
    return "Policy";
  }
  if (upperCode === "CAPABILITY_UNAVAILABLE") {
    if (lowerMsg.includes("native studio bridge") || lowerMsg.includes("__tauri")) {
      return "NativeBridge";
    }
    if (lowerMsg.includes("keychain")) return "Keychain";
    return "Policy";
  }
  if (upperCode === "VALIDATION_ERROR" || upperCode === "COMPATIBILITY_REJECTED") {
    return "Compatibility";
  }
  if (upperCode === "STORAGE_ERROR" || upperCode === "NOT_FOUND") {
    return "Storage";
  }
  return "Storage";
}

export function parseStudioErrorPayload(err: unknown): StudioCommandErrorDto {
  if (err && typeof err === "object" && !Array.isArray(err) && !(err instanceof Error)) {
    const obj = err as Record<string, unknown>;
    if (
      typeof obj.code === "string" &&
      typeof obj.message === "string" &&
      typeof obj.category === "string" &&
      VALID_CATEGORIES.has(obj.category as StudioErrorCategory)
    ) {
      return {
        code: obj.code,
        category: obj.category as StudioErrorCategory,
        retryable: Boolean(obj.retryable),
        requestId: typeof obj.requestId === "string" ? obj.requestId : "req-unknown",
        reason: typeof obj.reason === "string" ? obj.reason : undefined,
        currentRevision:
          typeof obj.currentRevision === "number" ? obj.currentRevision : undefined,
        message: obj.message,
      };
    }
  }

  const rawText = err instanceof Error ? err.message : typeof err === "string" ? err : String(err);
  const trimmed = rawText.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const code = typeof parsed.code === "string" ? parsed.code : "STORAGE_ERROR";
      const reason = typeof parsed.reason === "string" ? parsed.reason : undefined;
      const message =
        typeof parsed.message === "string" ? parsed.message : trimmed;
      const category =
        typeof parsed.category === "string" &&
        VALID_CATEGORIES.has(parsed.category as StudioErrorCategory)
          ? (parsed.category as StudioErrorCategory)
          : mapCodeAndReasonToCategory(code, reason, message);
      return {
        code,
        category,
        retryable: Boolean(parsed.retryable),
        requestId: typeof parsed.requestId === "string" ? parsed.requestId : "req-host",
        reason,
        currentRevision:
          typeof parsed.currentRevision === "number" ? parsed.currentRevision : undefined,
        message,
      };
    } catch {
      // Fall through to plain-string classification
    }
  }

  const lower = trimmed.toLowerCase();
  let category: StudioErrorCategory = "Storage";
  let code = "STORAGE_ERROR";
  if (lower.includes("native studio bridge") || lower.includes("unavailable in this environment")) {
    category = "NativeBridge";
    code = "CAPABILITY_UNAVAILABLE";
  } else if (lower.includes("explicitly denied") || lower.includes("not allowed")) {
    category = "Policy";
    code = "CAPABILITY_UNAVAILABLE";
  } else if (lower.includes("keychain") && lower.includes("locked")) {
    category = "Keychain";
    code = "CAPABILITY_UNAVAILABLE";
  } else if (lower.includes("canceled")) {
    category = "Canceled";
    code = "CANCELED";
  }

  return {
    code,
    category,
    retryable: false,
    requestId: "req-ui",
    message: trimmed || "Unexpected Studio host error.",
  };
}

export interface StudioBridge {
  readonly mode: "tauri" | "browser-fixture";
  readonly isAvailable: boolean;
  loadPersistentState(): StudioPersistentState;
  savePersistentState(next: StudioPersistentState): void;
  getBootstrap(opts?: {
    activeInstallId?: string;
    builderProvider?: BuilderProvider;
    inAppProvider?: InAppProvider;
    destinationLabel?: string;
  }): Promise<StudioBootstrapDto>;
  listInstalledRecords(
    req: StudioListInstalledRecordsRequest,
  ): Promise<StudioListInstalledRecordsResult>;
  saveBuilderKey(
    secret: string,
    provider: BuilderProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }>;
  deleteBuilderKey(
    provider: BuilderProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }>;
  getKeychainStatus(opts: {
    scope: KeychainScope;
    provider: BuilderProvider | InAppProvider;
    destinationLabel?: string;
  }): Promise<{ ok: boolean; configured: boolean; backend: string; unlocked: boolean; statusText: string; category?: StudioErrorCategory }>;
  saveInAppKey(
    secret: string,
    provider: InAppProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }>;
  setLocalOnlyPolicy(enabled: boolean): Promise<{
    ok: boolean;
    strictLocalOnly: boolean;
    error?: StudioCommandErrorDto;
  }>;
  cancelOperation(operationId: string): Promise<StudioCancelOperationResult>;
  probeBuilder(opts: {
    operationId: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    destinationLabel: string;
    pendingSecret?: string;
  }): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }>;
  previewPrivacyDisclosure(
    req: StudioPrivacyPreviewRequest,
  ): Promise<StudioPrivacyPreviewResult>;
  generateOrEditAppSpec(
    req: StudioGenerateOrEditRequest,
  ): Promise<StudioGenerateOrEditResult>;
  getJobStatus(req: StudioJobStatusRequest): Promise<StudioJobStatusResult>;
  evaluateCandidate(
    req: StudioEvaluateCandidateRequest,
  ): Promise<StudioEvaluateCandidateResult>;
  dispatchGenerateAppSpec(opts: {
    operationId?: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    payload: SanitizedBuilderPayload;
    receiptId: string;
    destination: string;
  }): Promise<{ ok: boolean; spec: AppSpecV1; receipt: PrivacyReceiptEntry; message: string }>;
  installPackage(opts: {
    operationId: string;
    displayName: string;
    spec: AppSpecV1;
    candidateMode: CandidateMode;
    updateMode: boolean;
    recordCount: number;
    installId?: string;
    candidateId?: string;
    packagePath?: string;
    candidatePath?: string;
    expectedCandidateDigest?: string;
    verdictPath?: string;
    expectedBaseDigest?: string;
    importInitialRows?: Row[];
    importBatchId?: string;
  }): Promise<InstallResult>;
  openInstalledApp(installId: string): Promise<OpenInstalledAppResult>;
  recreateLauncher(installId: string): Promise<StudioRecreateLauncherResult>;
  updateInstalledApp(req: StudioUpdateInstalledAppRequest): Promise<StudioUpdateInstalledAppResult>;
  rollbackInstalledApp(
    req: StudioRollbackInstalledAppRequest,
  ): Promise<StudioRollbackInstalledAppResult>;
  listBackups(installId: string): Promise<StudioListBackupsResult>;
  restoreDataBackup(req: StudioRestoreDataBackupRequest): Promise<StudioRestoreDataBackupResult>;
  pinVersion(req: StudioPinVersionRequest): Promise<StudioPinVersionResult>;
  uninstallApp(req: StudioUninstallAppRequest): Promise<StudioUninstallAppResult>;
  exportPackage(req: StudioExportPackageRequest): Promise<StudioExportPackageResult>;
  exportRecordsCsv(req: StudioExportRecordsCsvRequest): Promise<StudioExportRecordsCsvResult>;
  exportSource(req: StudioExportSourceRequest): Promise<StudioExportSourceResult>;
  setInAppAiConfig(req: StudioSetInAppAiConfigRequest): Promise<StudioSetInAppAiConfigResult>;
  runInAppAiSuggest(opts: {
    operationId?: string;
    installId?: string;
    rowIds: string[];
    rows: readonly Row[];
    action: "send-once" | "use-local" | "cancel";
    strictLocalOnly: boolean;
    inAppProvider: InAppProvider;
    endpoint: string;
    destination: string;
    aiOfflineSimulated: boolean;
  }): Promise<{
    ok: boolean;
    suggestion?: string;
    route?: "local" | "cloud";
    receipt?: PrivacyReceiptEntry;
    settledMicroUsd?: number;
    dailyTokensUsed?: number;
    message: string;
    category?: StudioErrorCategory;
  }>;
}
