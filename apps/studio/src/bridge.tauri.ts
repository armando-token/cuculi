import { validateAppSpec, type AppSpecV1 } from "@antropic/app-spec";
import type { Row } from "@antropic/sdk";
import {
  computeRequestHash,
  getTauriInternals,
  loadStudioUiPrefs,
  normalizeEndpointUrl,
  parseStudioErrorPayload,
  saveStudioUiPrefs,
  type StudioBridge,
  type TauriInternalsLike,
} from "./bridge.shared.js";
import type {
  BuilderProvider,
  CandidateMode,
  InAppProvider,
  InstallResult,
  KeychainScope,
  OpenInstalledAppResult,
  PrivacyReceiptEntry,
  SanitizedBuilderPayload,
  StudioBootstrapDto,
  StudioCancelOperationResult,
  StudioCommandErrorDto,
  StudioErrorCategory,
  StudioEvaluateCandidateRequest,
  StudioEvaluateCandidateResult,
  StudioGenerateOrEditRequest,
  StudioGenerateOrEditResult,
  StudioInstallPackageResult,
  StudioJobStatusRequest,
  StudioJobStatusResult,
  StudioKeychainMutationResult,
  StudioListInstalledRecordsRequest,
  StudioListInstalledRecordsResult,
  StudioOpenInstalledAppResult,
  StudioPersistentState,
  StudioPrivacyPreviewRequest,
  StudioPrivacyPreviewResult,
  StudioProbeEndpointResult,
  StudioRecreateLauncherResult,
  StudioSetLocalOnlyResult,
} from "./types.js";

function nativeUnavailableError(): StudioCommandErrorDto {
  return {
    code: "CAPABILITY_UNAVAILABLE",
    category: "NativeBridge",
    retryable: false,
    requestId: "req-native-bridge",
    message: "Native Studio bridge is unavailable in this environment.",
  };
}

export class TauriStudioBridge implements StudioBridge {
  readonly mode = "tauri" as const;
  private readonly tauri: TauriInternalsLike | null;
  readonly isAvailable: boolean;

  constructor() {
    this.tauri = getTauriInternals();
    this.isAvailable = Boolean(this.tauri?.invoke);
  }

  private async invokeStrict<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    if (!this.tauri?.invoke) {
      throw nativeUnavailableError();
    }
    return (await this.tauri.invoke(cmd, args)) as T;
  }

  loadPersistentState(): StudioPersistentState {
    return loadStudioUiPrefs();
  }

  savePersistentState(next: StudioPersistentState): void {
    saveStudioUiPrefs(next);
  }

  async getBootstrap(opts?: {
    activeInstallId?: string;
    builderProvider?: BuilderProvider;
    inAppProvider?: InAppProvider;
    destinationLabel?: string;
  }): Promise<StudioBootstrapDto> {
    const request: Record<string, unknown> = {};
    if (opts?.activeInstallId) request.activeInstallId = opts.activeInstallId;
    if (opts?.builderProvider) request.builderProvider = opts.builderProvider;
    if (opts?.inAppProvider) request.inAppProvider = opts.inAppProvider;
    if (opts?.destinationLabel?.trim()) request.destinationLabel = opts.destinationLabel.trim();
    return this.invokeStrict<StudioBootstrapDto>("studio_get_bootstrap", { request });
  }

  async listInstalledRecords(
    req: StudioListInstalledRecordsRequest,
  ): Promise<StudioListInstalledRecordsResult> {
    return this.invokeStrict<StudioListInstalledRecordsResult>("studio_list_installed_records", {
      request: req,
    });
  }

  async saveBuilderKey(
    secret: string,
    provider: BuilderProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    const dest = destinationLabel.trim();
    if (provider === "openai-compatible" && !dest) {
      return {
        ok: false,
        category: "Keychain",
        statusText:
          "Custom OpenAI-compatible relay requires an explicit destination label and separate Keychain credential.",
      };
    }
    const clean = secret.trim();
    if (!clean && provider !== "ollama") {
      return {
        ok: false,
        category: "Keychain",
        statusText: "Unavailable — enter a Builder API key before saving.",
      };
    }
    try {
      const res = await this.invokeStrict<StudioKeychainMutationResult>("studio_keychain_set", {
        request: {
          scope: "builder",
          provider,
          ...(dest ? { destinationLabel: dest } : {}),
          secret: clean,
        },
      });
      return {
        ok: res.ok,
        statusText: res.ok
          ? `Configured (${res.keychain.backend} — masked)`
          : res.error?.message ?? "Failed to save Builder credential.",
        category: res.error?.category,
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        statusText: parsed.message,
      };
    }
  }

  async deleteBuilderKey(
    provider: BuilderProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    const dest = destinationLabel.trim();
    try {
      const res = await this.invokeStrict<StudioKeychainMutationResult>("studio_keychain_delete", {
        request: {
          scope: "builder",
          provider,
          ...(dest ? { destinationLabel: dest } : {}),
        },
      });
      return {
        ok: res.ok,
        statusText: "Unavailable — repair settings (Builder credential removed).",
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        statusText: parsed.message,
      };
    }
  }

  async getKeychainStatus(opts: {
    scope: KeychainScope;
    provider: BuilderProvider | InAppProvider;
    destinationLabel?: string;
  }): Promise<{
    ok: boolean;
    configured: boolean;
    backend: string;
    unlocked: boolean;
    statusText: string;
    category?: StudioErrorCategory;
  }> {
    if (opts.provider === "off") {
      return {
        ok: true,
        configured: false,
        backend: "none",
        unlocked: true,
        statusText: "In-App AI disabled.",
      };
    }
    const dest = opts.destinationLabel?.trim() ?? "";
    try {
      const res = await this.invokeStrict<StudioKeychainMutationResult>("studio_keychain_status", {
        request: {
          scope: opts.scope,
          provider: opts.provider,
          ...(dest ? { destinationLabel: dest } : {}),
        },
      });
      const configured =
        opts.scope === "builder" ? res.keychain.builderConfigured : res.keychain.inAppConfigured;
      const unlocked = res.keychain.unlocked;
      return {
        ok: res.ok,
        configured,
        backend: res.keychain.backend,
        unlocked,
        statusText: !unlocked
          ? res.keychain.statusMessage ?? "Keychain locked."
          : configured
            ? `Configured (${res.keychain.backend} — masked)`
            : opts.provider === "ollama"
              ? "Local Ollama runtime selected (0 cloud API keys required)."
              : "Unavailable — repair settings (no credential stored for selected provider).",
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        configured: false,
        backend: "unknown",
        unlocked: false,
        statusText: parsed.message,
        category: parsed.category,
      };
    }
  }

  async saveInAppKey(
    secret: string,
    provider: InAppProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    if (provider === "off") {
      return {
        ok: false,
        category: "Policy",
        statusText: "Select an In-App AI provider before saving a credential.",
      };
    }
    const clean = secret.trim();
    if (!clean && provider !== "ollama") {
      return {
        ok: false,
        category: "Keychain",
        statusText: "In-App AI credential not configured.",
      };
    }
    const dest = destinationLabel.trim();
    try {
      const res = await this.invokeStrict<StudioKeychainMutationResult>("studio_keychain_set", {
        request: {
          scope: "inapp",
          provider,
          ...(dest ? { destinationLabel: dest } : {}),
          secret: clean,
        },
      });
      return {
        ok: res.ok,
        statusText: res.ok
          ? `Separate In-App AI credential configured (${res.keychain.backend}).`
          : res.error?.message ?? "Failed to save In-App AI credential.",
        category: res.error?.category,
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        statusText: parsed.message,
      };
    }
  }

  async setLocalOnlyPolicy(enabled: boolean): Promise<{
    ok: boolean;
    strictLocalOnly: boolean;
    error?: StudioCommandErrorDto;
  }> {
    try {
      const res = await this.invokeStrict<StudioSetLocalOnlyResult>(
        "studio_set_local_only_policy",
        { request: { enabled } },
      );
      return { ok: res.ok, strictLocalOnly: res.strictLocalOnly };
    } catch (err) {
      return {
        ok: false,
        strictLocalOnly: !enabled,
        error: parseStudioErrorPayload(err),
      };
    }
  }

  async cancelOperation(operationId: string): Promise<StudioCancelOperationResult> {
    return this.invokeStrict<StudioCancelOperationResult>("studio_cancel_operation", {
      request: { operationId },
    });
  }

  async probeBuilder(opts: {
    operationId: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    destinationLabel: string;
    pendingSecret?: string;
  }): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    const dest = opts.destinationLabel.trim();
    const endpoint = normalizeEndpointUrl(opts.endpoint);
    const payloadForHash = {
      provider: opts.provider,
      endpoint,
      strictLocalOnly: opts.strictLocalOnly,
      destinationLabel: dest,
    };
    const requestHash = await computeRequestHash(payloadForHash);
    try {
      const res = await this.invokeStrict<StudioProbeEndpointResult>("studio_probe_endpoint", {
        request: {
          operationId: opts.operationId,
          requestHash,
          provider: opts.provider,
          scope: "builder",
          endpoint,
          ...(dest ? { destinationLabel: dest } : {}),
          strictLocalOnly: opts.strictLocalOnly,
          ...(opts.pendingSecret?.trim() ? { pendingSecret: opts.pendingSecret.trim() } : {}),
        },
      });
      return {
        ok: res.ok,
        statusText: res.statusText,
        category: res.error?.category,
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        statusText: parsed.message,
      };
    }
  }

  async previewPrivacyDisclosure(
    req: StudioPrivacyPreviewRequest,
  ): Promise<StudioPrivacyPreviewResult> {
    return this.invokeStrict<StudioPrivacyPreviewResult>("studio_privacy_preview", {
      request: req,
    });
  }

  async generateOrEditAppSpec(
    req: StudioGenerateOrEditRequest,
  ): Promise<StudioGenerateOrEditResult> {
    return this.invokeStrict<StudioGenerateOrEditResult>("studio_generate_or_edit", {
      request: req,
    });
  }

  async getJobStatus(req: StudioJobStatusRequest): Promise<StudioJobStatusResult> {
    return this.invokeStrict<StudioJobStatusResult>("studio_job_status", {
      request: req,
    });
  }

  async evaluateCandidate(
    req: StudioEvaluateCandidateRequest,
  ): Promise<StudioEvaluateCandidateResult> {
    return this.invokeStrict<StudioEvaluateCandidateResult>("studio_evaluate_candidate", {
      request: req,
    });
  }

  async dispatchGenerateAppSpec(opts: {
    operationId?: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    payload: SanitizedBuilderPayload;
    receiptId: string;
    destination: string;
  }): Promise<{ ok: boolean; spec: AppSpecV1; receipt: PrivacyReceiptEntry; message: string }> {
    const fields = opts.payload.fields.map((f) => ({
      name: f.name,
      role: f.role,
      inferredType: f.inferredType,
    }));
    const preview = await this.previewPrivacyDisclosure({
      goal: opts.payload.goal,
      provider: opts.provider,
      endpoint: opts.endpoint,
      destinationLabel: opts.destination,
      fields,
    });
    const generated = await this.generateOrEditAppSpec({
      receiptId: preview.receiptId,
      payloadDigest: preview.payloadDigest,
      goal: opts.payload.goal,
      provider: opts.provider,
      endpoint: opts.endpoint,
      destinationLabel: opts.destination,
      fields,
      operationId: opts.operationId,
    });
    const spec = validateAppSpec(generated.spec);
    return {
      ok: generated.ok,
      spec,
      receipt: {
        receiptId: preview.receiptId,
        timestamp: new Date().toISOString(),
        purpose: preview.purpose,
        destination: preview.destinationDisplay,
        payloadDigest: preview.payloadDigest,
        estimatedTokens: preview.estimatedTokens,
        estimatedCostUsd: preview.estimatedCostUsd,
        expiry: preview.expiresAt,
        outcome: preview.route === "local" ? "LOCAL_ONLY" : "APPROVED",
      },
      message: `Generated and compiled candidate ${generated.candidateId} (${generated.releaseDigest.slice(0, 16)}…).`,
    };
  }

  async installPackage(opts: {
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
  }): Promise<InstallResult> {
    const requestPayload = {
      displayName: opts.displayName,
      installId: opts.installId,
      candidateId: opts.candidateId,
      packagePath: opts.packagePath,
      candidatePath: opts.candidatePath,
      expectedCandidateDigest: opts.expectedCandidateDigest,
      verdictPath: opts.verdictPath,
      updateMode: opts.updateMode,
      expectedBaseDigest: opts.expectedBaseDigest,
      importBatchId: opts.importBatchId,
      approve: true,
    };
    const requestHash = await computeRequestHash(requestPayload);
    try {
      const res = await this.invokeStrict<StudioInstallPackageResult>("studio_install_package", {
        request: {
          operationId: opts.operationId,
          requestHash,
          displayName: opts.displayName,
          ...(opts.installId ? { installId: opts.installId } : {}),
          ...(opts.candidateId ? { candidateId: opts.candidateId } : {}),
          ...(opts.packagePath ? { packagePath: opts.packagePath } : {}),
          ...(opts.candidatePath ? { candidatePath: opts.candidatePath } : {}),
          ...(opts.expectedCandidateDigest
            ? { expectedCandidateDigest: opts.expectedCandidateDigest }
            : {}),
          ...(opts.verdictPath ? { verdictPath: opts.verdictPath } : {}),
          updateMode: opts.updateMode,
          ...(opts.expectedBaseDigest ? { expectedBaseDigest: opts.expectedBaseDigest } : {}),
          ...(opts.importInitialRows && opts.importInitialRows.length > 0
            ? { importInitialRows: opts.importInitialRows }
            : {}),
          ...(opts.importBatchId ? { importBatchId: opts.importBatchId } : {}),
          approve: true,
        },
      });
      if (!res.ok || !res.installedApp) {
        return {
          ok: false,
          category: res.error?.category ?? "Compatibility",
          message: res.error?.message ?? "Install failed without an installedApp outcome.",
        };
      }
      const repairPending = Boolean(
        res.launcherRepairPending || res.installedApp.launcherRepairPending,
      );
      const outcomeStatus =
        res.installOutcomeStatus ??
        (repairPending ? "installed_with_launcher_repair_pending" : "installed");
      const launcherSummary = repairPending
        ? "installed_with_launcher_repair_pending (open-in-runtime fallback; launcher repair available)"
        : res.installedApp.launcherPath;
      return {
        ok: true,
        launcherRepairPending: repairPending,
        installOutcomeStatus: outcomeStatus,
        installedApp: res.installedApp,
        message: `Installed ${res.installedApp.displayName} (${res.installedApp.installId}) -> ${launcherSummary}.`,
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        message: parsed.message,
      };
    }
  }

  async openInstalledApp(installId: string): Promise<OpenInstalledAppResult> {
    try {
      const res = await this.invokeStrict<StudioOpenInstalledAppResult>(
        "studio_open_installed_app",
        { request: { installId } },
      );
      if (!res.ok) {
        return {
          ok: false,
          category: res.error?.category ?? "Storage",
          code: res.error?.code,
          offerRepair: res.offerRepair,
          bundlePath: res.bundlePath,
          activeDigest: res.activeDigest,
          readinessVerified: res.readinessVerified,
          message:
            res.error?.message ??
            res.message ??
            `Unable to open installed app ${installId}.`,
        };
      }
      return {
        ok: true,
        action: res.action,
        pid: res.pid,
        bundlePath: res.bundlePath,
        activeDigest: res.activeDigest,
        readinessVerified: res.readinessVerified,
        message: res.message,
      };
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        category: parsed.category,
        code: parsed.code,
        message: parsed.message,
      };
    }
  }

  async recreateLauncher(installId: string): Promise<StudioRecreateLauncherResult> {
    try {
      return await this.invokeStrict<StudioRecreateLauncherResult>(
        "studio_recreate_launcher",
        { request: { installId } },
      );
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      return {
        ok: false,
        status: "failed",
        installId,
        launcherRepairPending: true,
        registrationStatus: "installed_with_launcher_repair_pending",
        message: parsed.message,
        error: parsed,
      };
    }
  }

  async runInAppAiSuggest(opts: {
    operationId?: string;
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
    message: string;
    category?: StudioErrorCategory;
  }> {
    if (opts.action === "cancel") {
      return {
        ok: false,
        category: "Canceled",
        message: "AI request canceled — 0 network calls, no failover, focus preserved.",
      };
    }
    return {
      ok: false,
      category: "NativeBridge",
      message:
        "Host-brokered guest_ai_suggest / In-App AI routing requires an active guest runtime session (M5); synthetic AI responses are disabled in production Studio.",
    };
  }
}
