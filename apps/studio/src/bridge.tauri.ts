import type { AppSpecV1 } from "@antropic/app-spec";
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
  PrivacyReceiptEntry,
  SanitizedBuilderPayload,
  StudioBootstrapDto,
  StudioCancelOperationResult,
  StudioCommandErrorDto,
  StudioErrorCategory,
  StudioInstallPackageResult,
  StudioKeychainMutationResult,
  StudioListInstalledRecordsRequest,
  StudioListInstalledRecordsResult,
  StudioPersistentState,
  StudioProbeEndpointResult,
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

  async dispatchGenerateAppSpec(_opts: {
    operationId?: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    payload: SanitizedBuilderPayload;
    receiptId: string;
    destination: string;
  }): Promise<{ ok: boolean; spec: AppSpecV1; receipt: PrivacyReceiptEntry; message: string }> {
    throw {
      code: "CAPABILITY_UNAVAILABLE",
      category: "NativeBridge",
      retryable: false,
      requestId: "req-m3-pending",
      message:
        "Live host generation & behavioral evaluation pipeline requires M3 studio_generate_or_edit / studio_evaluate_candidate commands; synthetic Spec fallback is disabled in production builds.",
    } satisfies StudioCommandErrorDto;
  }

  async installPackage(opts: {
    operationId: string;
    displayName: string;
    spec: AppSpecV1;
    candidateMode: CandidateMode;
    updateMode: boolean;
    recordCount: number;
    packagePath?: string;
    candidatePath?: string;
    expectedCandidateDigest?: string;
    importInitialRows?: Row[];
    importBatchId?: string;
  }): Promise<InstallResult> {
    const requestPayload = {
      displayName: opts.displayName,
      packagePath: opts.packagePath,
      candidatePath: opts.candidatePath,
      expectedCandidateDigest: opts.expectedCandidateDigest,
      updateMode: opts.updateMode,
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
          ...(opts.packagePath ? { packagePath: opts.packagePath } : {}),
          ...(opts.candidatePath ? { candidatePath: opts.candidatePath } : {}),
          ...(opts.expectedCandidateDigest
            ? { expectedCandidateDigest: opts.expectedCandidateDigest }
            : {}),
          updateMode: opts.updateMode,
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
      return {
        ok: true,
        installedApp: res.installedApp,
        message: `Installed ${res.installedApp.displayName} (${res.installedApp.installId}) -> ${res.installedApp.launcherPath}.`,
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

  async openInstalledApp(
    installId: string,
  ): Promise<{ ok: boolean; message: string; category?: StudioErrorCategory }> {
    try {
      const res = await this.listInstalledRecords({ installId, limit: 1 });
      if (!res.ok) {
        return {
          ok: false,
          category: res.error?.category ?? "Storage",
          message: res.error?.message ?? `Unable to verify installed app ${installId}.`,
        };
      }
      return {
        ok: true,
        message: `Verified installed app ${installId} (${res.totalRowCount} committed records) in Trusted Studio Workspace.`,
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
