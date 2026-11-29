import { validateAppSpec, type AppSpecV1 } from "@antropic/app-spec";
import { ALPHA_CAPABILITIES, type Row } from "@antropic/sdk";
import {
  createUuidLike,
  isLoopbackEndpoint,
  loadStudioUiPrefs,
  normalizeEndpointUrl,
  saveStudioUiPrefs,
  type StudioBridge,
} from "./bridge.shared.js";
import { sanitizeAppName } from "./csv.js";
import { SPEC_V1_1, createGolden3Rows, sha256TextHex } from "./specs.js";
import type {
  BuilderProvider,
  CandidateMode,
  InAppProvider,
  InstallResult,
  InstalledAppRecord,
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
  VersionHistoryEntry,
} from "./types.js";

const FIXTURE_INSTALL_ID = "11111111-1111-4111-8111-111111111111";

export class BrowserFixtureBridge implements StudioBridge {
  readonly mode = "browser-fixture" as const;
  readonly isAvailable = true;

  // Browser-double sandbox state ONLY — dead-code eliminated from production dist/.
  private builderSecret: string | null = null;
  private inAppSecret: string | null = null;
  private strictLocalOnly = false;
  private readonly abortedOps = new Map<string, AbortController>();
  private readonly fixtureApps: InstalledAppRecord[] = [
    {
      installId: FIXTURE_INSTALL_ID,
      displayName: "Supplier CSV Review",
      sanitizedName: "Supplier CSV Review",
      launcherPath: "~/Applications/Supplier CSV Review.app",
      version: "1.0.0",
      activeDigest: "sha256:golden-v1-0-0-digest",
      capabilities: ["records.read", "records.write", "file.import"],
      installedAt: "2026-11-28T12:00:00Z",
      pinned: false,
      recordCount: 40,
      backupTimestamp: "2026-11-28T12:05:00Z",
      specJson: JSON.stringify(SPEC_V1_1),
      installState: "ACTIVE",
    },
  ];
  private readonly fixtureRowsByInstall = new Map<string, Row[]>([
    [FIXTURE_INSTALL_ID, createGolden3Rows()],
  ]);
  private readonly fixtureHistory: VersionHistoryEntry[] = [
    {
      version: "1.0",
      digest: "sha256:golden-v1-0-0-digest",
      recordCount: 40,
      backupTimestamp: "2026-11-28T12:05:00Z",
      note: "Initial signed v1.0 release",
      pinned: false,
    },
    {
      version: "1.1",
      digest: "sha256:golden-v1-1-0-digest",
      recordCount: 40,
      backupTimestamp: "2026-11-28T13:10:00Z",
      note: "Added category filter & anomaly hint",
      pinned: false,
    },
  ];

  constructor() {
    this.strictLocalOnly = loadStudioUiPrefs().strictLocalOnly;
  }

  loadPersistentState(): StudioPersistentState {
    return loadStudioUiPrefs();
  }

  savePersistentState(next: StudioPersistentState): void {
    this.strictLocalOnly = next.strictLocalOnly;
    saveStudioUiPrefs(next);
  }

  async getBootstrap(opts?: {
    activeInstallId?: string;
    builderProvider?: BuilderProvider;
    inAppProvider?: InAppProvider;
    destinationLabel?: string;
  }): Promise<StudioBootstrapDto> {
    const activeId =
      opts?.activeInstallId &&
      this.fixtureApps.some((a) => a.installId === opts.activeInstallId)
        ? opts.activeInstallId
        : this.fixtureApps[0]?.installId ?? null;

    return {
      ok: true,
      schemaVersion: 2,
      dataRoot: "browser-fixture://sandbox",
      offline: false,
      strictLocalOnly: this.strictLocalOnly,
      activeInstalledId: activeId,
      installedApps: this.fixtureApps.map((a) => ({ ...a })),
      activeInstallHistory: this.fixtureHistory.map((h) => ({ ...h })),
      grants: [],
      recentReceipts: [],
      keychain: {
        backend: "browser-fixture-memory",
        unlocked: true,
        builderConfigured: Boolean(this.builderSecret),
        builderAccountKey: opts?.builderProvider,
        inAppConfigured: Boolean(this.inAppSecret),
        inAppAccountKey: opts?.inAppProvider,
      },
      legacyLaunchEntries: [],
    };
  }

  async listInstalledRecords(
    req: StudioListInstalledRecordsRequest,
  ): Promise<StudioListInstalledRecordsResult> {
    const app = this.fixtureApps.find((a) => a.installId === req.installId);
    const rows = (this.fixtureRowsByInstall.get(req.installId) ?? []).map((r) => ({ ...r }));
    const activeField = req.filterField ?? (req.category ? "category" : undefined);
    const activeVal = req.filterValue ?? req.category;
    const filtered = activeVal
      ? rows.filter((r) =>
          activeField === "status" ? r.status === activeVal : r.category === activeVal,
        )
      : rows;
    let totalMinor = 0n;
    for (const r of filtered) {
      totalMinor += BigInt(r.amountMinor || "0");
    }
    return {
      ok: true,
      installId: req.installId,
      activeDigest: app?.activeDigest ?? "",
      rows: filtered.slice(0, Math.max(1, req.limit)),
      totalRowCount: app?.recordCount ?? filtered.length,
      filteredTotalMinor: totalMinor.toString(),
      filteredTotalsByCurrency: { USD: totalMinor.toString() },
    };
  }

  async saveBuilderKey(
    secret: string,
    provider: BuilderProvider,
    destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    if (provider === "openai-compatible" && !destinationLabel.trim()) {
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
    this.builderSecret = clean;
    return {
      ok: true,
      statusText: "Configured (saved in Keychain/memory — masked)",
    };
  }

  async deleteBuilderKey(
    _provider: BuilderProvider,
    _destinationLabel: string,
  ): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    this.builderSecret = null;
    return {
      ok: true,
      statusText: "Unavailable — repair settings (Builder credential removed).",
    };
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
        backend: "browser-fixture-memory",
        unlocked: true,
        statusText: "In-App AI disabled.",
      };
    }
    const configured =
      opts.scope === "builder"
        ? Boolean(this.builderSecret) || opts.provider === "ollama"
        : Boolean(this.inAppSecret);
    return {
      ok: true,
      configured,
      backend: "browser-fixture-memory",
      unlocked: true,
      statusText: configured
        ? "Configured (saved in Keychain/memory — masked)"
        : "Unavailable — enter a credential and click Save Key.",
    };
  }

  async saveInAppKey(
    secret: string,
    provider: InAppProvider,
    _destinationLabel: string,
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
    this.inAppSecret = clean;
    return { ok: true, statusText: "Separate In-App AI credential configured." };
  }

  async setLocalOnlyPolicy(enabled: boolean): Promise<{
    ok: boolean;
    strictLocalOnly: boolean;
    error?: StudioCommandErrorDto;
  }> {
    this.strictLocalOnly = enabled;
    return { ok: true, strictLocalOnly: enabled };
  }

  async cancelOperation(operationId: string): Promise<StudioCancelOperationResult> {
    const ac = this.abortedOps.get(operationId);
    if (ac) {
      ac.abort();
      this.abortedOps.delete(operationId);
    }
    return { ok: true, operationId, status: "canceled" };
  }

  async probeBuilder(opts: {
    operationId: string;
    provider: BuilderProvider;
    endpoint: string;
    strictLocalOnly: boolean;
    destinationLabel: string;
    pendingSecret?: string;
  }): Promise<{ ok: boolean; statusText: string; category?: StudioErrorCategory }> {
    if (opts.strictLocalOnly && opts.provider !== "ollama") {
      return {
        ok: false,
        category: "Policy",
        statusText: "Blocked by local-only policy — cloud Builder probe disabled.",
      };
    }
    if (opts.provider === "openai-compatible" && !opts.destinationLabel.trim()) {
      return {
        ok: false,
        category: "Keychain",
        statusText:
          "Custom relay requires explicit destination label and separate Keychain credential.",
      };
    }
    if (opts.pendingSecret && opts.pendingSecret.trim().length > 0) {
      this.builderSecret = opts.pendingSecret.trim();
    }
    const token = this.builderSecret;
    if (!token && opts.provider !== "ollama") {
      return {
        ok: false,
        category: "Keychain",
        statusText: "Unavailable — repair settings (missing Builder API key).",
      };
    }

    const endpoint = normalizeEndpointUrl(opts.endpoint);
    if (!endpoint) {
      return {
        ok: true,
        statusText: "Configured (local profile ready — no remote endpoint specified).",
      };
    }

    if (!isLoopbackEndpoint(endpoint)) {
      return {
        ok: false,
        category: "Policy",
        statusText:
          "External network probe blocked in standalone sandbox — use loopback or desktop runtime.",
      };
    }

    const base = endpoint.replace(/\/+$/, "");
    const targetUrl =
      opts.provider === "ollama" ? `${base}/api/tags` : `${base}/v1/chat/completions`;
    const ac = new AbortController();
    this.abortedOps.set(opts.operationId, ac);

    try {
      const res = await fetch(targetUrl, {
        method: opts.provider === "ollama" ? "GET" : "POST",
        signal: ac.signal,
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        ...(opts.provider === "ollama"
          ? {}
          : {
              body: JSON.stringify({
                model: "probe",
                messages: [{ role: "user", content: "ping" }],
                max_tokens: 1,
              }),
            }),
      });

      if (res.status === 401) {
        return {
          ok: false,
          category: "NetworkProvider",
          statusText: "401 Unauthorized — repair settings (invalid API key).",
        };
      }
      if (res.status === 403) {
        return {
          ok: false,
          category: "NetworkProvider",
          statusText: "403 Forbidden — repair settings (check credentials/policy).",
        };
      }
      if (!res.ok) {
        return {
          ok: false,
          category: "NetworkProvider",
          statusText: `Provider returned HTTP ${res.status} — repair settings.`,
        };
      }
      return {
        ok: true,
        statusText: "Connected — Builder endpoint probe succeeded.",
      };
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return {
          ok: false,
          category: "Canceled",
          statusText: "Builder probe canceled.",
        };
      }
      return {
        ok: false,
        category: "NetworkProvider",
        statusText:
          "Unauthorized / Probe unreachable — repair settings (verify endpoint and API key).",
      };
    } finally {
      this.abortedOps.delete(opts.operationId);
    }
  }

  async previewPrivacyDisclosure(
    req: StudioPrivacyPreviewRequest,
  ): Promise<StudioPrivacyPreviewResult> {
    const provider = req.provider ?? "openai";
    const endpoint = req.endpoint ?? `https://api.${provider}.com/v1`;
    const payload: SanitizedBuilderPayload = {
      archetype: "review-table",
      entity: "records",
      goal: req.goal,
      fields: req.fields.map((f) => ({
        name: f.name,
        role: f.role as SanitizedBuilderPayload["fields"][number]["role"],
        inferredType: f.inferredType,
      })),
      realRowsIncluded: 0,
      syntheticExamples: [{ category: "SampleCategory", amountMinor: "12.34", status: "new" }],
    };
    const payloadText = JSON.stringify(payload);
    const payloadDigest = await sha256TextHex(payloadText);
    return {
      ok: true,
      canceled: Boolean(req.cancel),
      receiptId: `rcpt-fixture-${Date.now().toString(36)}`,
      provider,
      model: req.model ?? "gpt-4o-mini",
      destination: endpoint,
      destinationDisplay: req.destinationLabel ? `${req.destinationLabel} (${endpoint})` : endpoint,
      purpose: req.purpose ?? (req.installId ? "builder-edit" : "builder-generate"),
      route: provider === "ollama" ? "local" : "cloud",
      dataCategories: ["goal", "column_headers", "column_types", "synthetic_sample"],
      realRowsIncluded: 0,
      estimatedTokens: 4000,
      estimatedCostUsd: provider === "ollama" ? "$0.0000" : "$0.0030",
      sanitizedPayload: payload as unknown as Record<string, unknown>,
      payloadText,
      payloadDigest,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    };
  }

  async generateOrEditAppSpec(
    req: StudioGenerateOrEditRequest,
  ): Promise<StudioGenerateOrEditResult> {
    const base = validateAppSpec(SPEC_V1_1);
    const specHex = await sha256TextHex(JSON.stringify(base));
    const candidateId = `cand-${specHex.slice(0, 12)}`;
    return {
      ok: true,
      jobId: `job-${specHex.slice(0, 8)}`,
      operationId: req.operationId ?? `op-${Date.now().toString(36)}`,
      status: "succeeded",
      mode: req.installId ? "edit" : "generate",
      installId: req.installId ?? createUuidLike(),
      candidateId,
      candidateDir: `browser-fixture://candidates/${candidateId}/build`,
      candidatePackagePath: `browser-fixture://candidates/${candidateId}/${candidateId}.deskpkg`,
      releaseDigest: `sha256:${specHex}`,
      specHash: specHex,
      treeDigest: `sha256:${specHex}`,
      spec: base as unknown as Record<string, unknown>,
      provider: req.provider ?? "openai",
      model: req.model ?? "gpt-4o-mini",
      endpoint: req.endpoint ?? "https://api.openai.com/v1",
      settledMicroUsd: req.provider === "ollama" ? 0 : 120,
      reservationHeld: false,
      costStatus: "final",
    };
  }

  async getJobStatus(req: StudioJobStatusRequest): Promise<StudioJobStatusResult> {
    return {
      ok: true,
      found: true,
      jobId: req.jobId ?? "job-fixture",
      operationId: req.operationId ?? "op-fixture",
      status: "succeeded",
      mode: "generate",
      provider: "openai",
      model: "gpt-4o-mini",
      destination: "browser-fixture",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
  }

  async evaluateCandidate(
    req: StudioEvaluateCandidateRequest,
  ): Promise<StudioEvaluateCandidateResult> {
    const hash = req.expectedSpecHash ?? (await sha256TextHex(req.candidateId));
    return {
      ok: true,
      verdictId: `verd-fixture-${Date.now().toString(36)}`,
      candidateId: req.candidateId,
      releaseDigest: `sha256:${hash}`,
      specHash: hash,
      treeDigest: `sha256:${hash}`,
      evaluatorRevision: "cuculi-behavioral-eval-v1",
      publisherVerified: true,
      publisherKeyId: "fixture-publisher-key",
      publisherStatus: "verified publisher",
      disposition: "ACCEPTED",
      accepted: true,
      checksRun: [
        "deskpkg_signature_and_manifest",
        "appspec_v1_validation",
        "behavioral_7row_minor_unit_math",
      ],
      summary: "Behavioral evaluation PASSED (3 checks, exact minor-unit arithmetic verified).",
      verdictPath: `browser-fixture://candidates/${req.candidateId}.verdict.json`,
      webviewVerified: false,
    };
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
    const payloadText = JSON.stringify(opts.payload);
    const payloadDigest = `sha256:${await sha256TextHex(payloadText)}`;
    const expiry = new Date(Date.now() + 15 * 60_000).toISOString();

    if (opts.strictLocalOnly && opts.provider !== "ollama") {
      return {
        ok: true,
        spec: validateAppSpec(SPEC_V1_1),
        receipt: {
          receiptId: opts.receiptId,
          timestamp: new Date().toISOString(),
          purpose: "generate-appspec",
          destination: "local-compiler",
          payloadDigest,
          estimatedTokens: 0,
          estimatedCostUsd: "$0.0000",
          expiry,
          outcome: "LOCAL_ONLY",
        },
        message: "Blocked by local-only policy — generated deterministic offline AppSpec v1.",
      };
    }

    const endpoint = normalizeEndpointUrl(opts.endpoint);
    if (endpoint && isLoopbackEndpoint(endpoint)) {
      const base = endpoint.replace(/\/+$/, "");
      try {
        await fetch(`${base}/v1/chat/completions`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...(this.builderSecret ? { authorization: `Bearer ${this.builderSecret}` } : {}),
          },
          body: JSON.stringify({
            model: "builder-codegen",
            messages: [{ role: "user", content: payloadText }],
          }),
        });
      } catch {
        // Proceed cleanly with deterministic validated browser-double spec
      }
    }

    const spec = validateAppSpec(SPEC_V1_1);
    return {
      ok: true,
      spec,
      receipt: {
        receiptId: opts.receiptId,
        timestamp: new Date().toISOString(),
        purpose: "generate-appspec",
        destination: opts.destination,
        payloadDigest,
        estimatedTokens: 165,
        estimatedCostUsd: opts.provider === "ollama" ? "$0.0000" : "$0.0004",
        expiry,
        outcome: "APPROVED",
      },
      message: "AppSpec v1 generated and validated with bound privacy receipt.",
    };
  }

  async installPackage(opts: {
    operationId: string;
    displayName: string;
    spec: AppSpecV1;
    candidateMode: CandidateMode;
    updateMode: boolean;
    recordCount: number;
    importInitialRows?: Row[];
  }): Promise<InstallResult> {
    if (opts.candidateMode === "tampered_digest_after_verdict") {
      return {
        ok: false,
        category: "Signing",
        message:
          "Signing error: Digest mismatch — verdict invalid, re-verify required before installing.",
      };
    }
    if (opts.candidateMode === "failing_totals") {
      return {
        ok: false,
        category: "Compatibility",
        message:
          "Compatibility error: Candidate failed evaluator totals check — cannot install.",
      };
    }

    const nameCheck = sanitizeAppName(opts.displayName);
    const installId = createUuidLike();
    const specDigest = await sha256TextHex(JSON.stringify(opts.spec));
    const launcherPath = `~/Applications/${nameCheck.sanitized}.app`;
    const effectiveCount = Math.max(40, opts.recordCount);

    const installedApp: InstalledAppRecord = {
      installId,
      displayName: nameCheck.sanitized,
      sanitizedName: nameCheck.sanitized,
      launcherPath,
      version: opts.updateMode ? "1.1.0" : "1.0.0",
      activeDigest: `sha256:${specDigest.slice(0, 32)}`,
      capabilities: [...ALPHA_CAPABILITIES],
      installedAt: new Date().toISOString(),
      pinned: false,
      recordCount: effectiveCount,
      backupTimestamp: new Date().toISOString(),
      specJson: JSON.stringify(opts.spec),
      installState: "ACTIVE",
    };

    this.fixtureApps.push(installedApp);
    this.fixtureRowsByInstall.set(
      installId,
      (opts.importInitialRows ?? createGolden3Rows()).map((r) => ({ ...r })),
    );

    const traversalPrefix = nameCheck.rejectedTraversal ? `${nameCheck.reason} ` : "";
    return {
      ok: true,
      message: `${traversalPrefix}${opts.updateMode ? "Updated" : "Installed"} ${nameCheck.sanitized} (${installId}) -> ${launcherPath}.`,
      installedApp,
    };
  }

  async openInstalledApp(installId: string): Promise<OpenInstalledAppResult> {
    return {
      ok: true,
      action: "focused",
      readinessVerified: true,
      message: `Opened installed app ${installId} offline in Trusted Studio Workspace.`,
    };
  }

  async recreateLauncher(installId: string): Promise<StudioRecreateLauncherResult> {
    const app = this.fixtureApps.find((a) => a.installId === installId);
    const bundle = app?.launcherPath ?? `~/Applications/Supplier CSV Review.app`;
    return {
      ok: true,
      status: "succeeded",
      installId,
      launcherBundlePath: bundle,
      launcherRepairPending: false,
      registrationStatus: "registered",
      message: `Launcher repaired at ${bundle}.`,
    };
  }

  async updateInstalledApp(
    req: StudioUpdateInstalledAppRequest,
  ): Promise<StudioUpdateInstalledAppResult> {
    const app = this.fixtureApps.find((a) => a.installId === req.installId);
    const nextDigest = req.expectedCandidateDigest ?? `sha256:updated-${Date.now().toString(16)}`;
    if (app) {
      app.previousDigest = app.activeDigest;
      app.activeDigest = nextDigest;
      app.version = "1.1.0";
    }
    return {
      ok: true,
      status: "succeeded",
      operationId: req.operationId,
      requestHash: req.requestHash ?? "browser-fixture-hash",
      installId: req.installId,
      oldDigest: req.expectedBaseDigest,
      newDigest: nextDigest,
      version: "1.1.0",
      recordCount: app?.recordCount ?? 40,
      mutationWatermark: app?.mutationWatermark ?? 0,
      installedApp: app,
      activeInstallHistory: [],
    };
  }

  async rollbackInstalledApp(
    req: StudioRollbackInstalledAppRequest,
  ): Promise<StudioRollbackInstalledAppResult> {
    const app = this.fixtureApps.find((a) => a.installId === req.installId);
    const prev = app?.previousDigest ?? "sha256:golden-v1-0-0-digest";
    const cur = app?.activeDigest ?? "sha256:golden-v1-0-0-digest";
    if (app) {
      app.activeDigest = prev;
      app.previousDigest = cur;
      app.version = "1.0.0";
    }
    return {
      ok: true,
      status: "succeeded",
      installId: req.installId,
      activeVersion: "1.0.0",
      activeDigest: prev,
      previousDigest: cur,
      preservedRecordsCount: app?.recordCount ?? 40,
      mutationWatermark: app?.mutationWatermark ?? 0,
      grantEpoch: 2,
      pinned: req.pinTarget ?? true,
      summary: `Restore version 1.0 and keep all ${app?.recordCount ?? 40} current records.`,
      guestRelaunchRequired: false,
    };
  }

  async listBackups(installId: string): Promise<StudioListBackupsResult> {
    const app = this.fixtureApps.find((a) => a.installId === installId);
    return {
      ok: true,
      installId,
      liveRowCount: app?.recordCount ?? 40,
      liveMutationWatermark: app?.mutationWatermark ?? 0,
      backups: [
        {
          checkpointPath: `browser-fixture://${installId}/backups/pre-update.sqlite`,
          checkpointName: "pre-update.sqlite",
          sha256: "0000000000000000000000000000000000000000000000000000000000000000",
          watermarkSeq: 0,
          rowCount: app?.recordCount ?? 40,
          totalsByCurrency: { USD: "3575" },
          createdAt: new Date().toISOString(),
          laterWritesAtRisk: 0,
        },
      ],
    };
  }

  async restoreDataBackup(
    req: StudioRestoreDataBackupRequest,
  ): Promise<StudioRestoreDataBackupResult> {
    if (!req.confirm) {
      return {
        ok: false,
        status: "canceled",
        canceled: true,
        installId: req.installId,
        rescueCheckpointId: "",
        rescueBackupPath: "",
        restoredFrom: req.checkpointPath,
        rowCount: 0,
        watermarkSeq: 0,
        totalsByCurrency: {},
        message: "Data backup restore canceled; live database untouched.",
      };
    }
    return {
      ok: true,
      status: "succeeded",
      canceled: false,
      installId: req.installId,
      rescueCheckpointId: "rescue-fixture-001",
      rescueBackupPath: `browser-fixture://${req.installId}/backups/rescue-fixture-001.sqlite`,
      restoredFrom: req.checkpointPath,
      rowCount: 40,
      watermarkSeq: 0,
      totalsByCurrency: { USD: "3575" },
      message: "Created pre-restore rescue snapshot rescue-fixture-001 before restoring backup.",
    };
  }

  async pinVersion(req: StudioPinVersionRequest): Promise<StudioPinVersionResult> {
    return {
      ok: true,
      status: "succeeded",
      installId: req.installId,
      digest: req.digest,
      pinned: req.pinned,
      activeInstallHistory: [],
      message: `${req.pinned ? "Pinned" : "Unpinned"} ${req.digest.slice(0, 12)}.`,
    };
  }

  async uninstallApp(req: StudioUninstallAppRequest): Promise<StudioUninstallAppResult> {
    return {
      ok: true,
      status: "succeeded",
      installId: req.installId,
      dataRetained: req.keepData,
      dataDeleted: !req.keepData && req.confirmDeleteData,
      launcherRemoved: true,
      message: req.keepData
        ? `Uninstalled ${req.installId} launcher (Keep Data by default).`
        : `Uninstalled ${req.installId} and purged data.`,
    };
  }

  async exportPackage(req: StudioExportPackageRequest): Promise<StudioExportPackageResult> {
    return {
      ok: true,
      status: "succeeded",
      canceled: false,
      installId: req.installId,
      outPath: req.outputPath ?? "~/Downloads/app.deskpkg",
      releaseDigest: "sha256:golden-v1-0-0-digest",
      archiveSha256: "0000000000000000000000000000000000000000000000000000000000000000",
      selectedRowsCount: 0,
      canaryClean: true,
      fileCount: 4,
      members: ["manifest.json", "app/spec.json", "app/index.html", "sbom.cdx.json"],
      message: "Exported app-only .deskpkg (0 business rows, 0 secrets/keys, canary scan CLEAN).",
    };
  }

  async exportRecordsCsv(
    req: StudioExportRecordsCsvRequest,
  ): Promise<StudioExportRecordsCsvResult> {
    return {
      ok: true,
      status: "succeeded",
      canceled: false,
      installId: req.installId,
      outPath: req.outputPath ?? "~/Downloads/records.csv",
      written: this.fixtureRowsByInstall.get(req.installId)?.length ?? 3,
      fileSha256: "0000000000000000000000000000000000000000000000000000000000000000",
      formulaNeutralized: true,
      message: "Prepared formula-neutralized CSV export.",
    };
  }

  async exportSource(req: StudioExportSourceRequest): Promise<StudioExportSourceResult> {
    return {
      ok: true,
      status: "succeeded",
      canceled: false,
      installId: req.installId,
      outDir: req.outputDir ?? "~/Downloads/source-export",
      canaryClean: true,
      fileCount: 12,
      lockfileSha256: "0000000000000000000000000000000000000000000000000000000000000000",
      files: ["Cargo.toml", "package.json", "src/lib.rs", "app/spec.json"],
      message: "Prepared standalone Developer Source archive.",
    };
  }

  async setInAppAiConfig(
    req: StudioSetInAppAiConfigRequest,
  ): Promise<StudioSetInAppAiConfigResult> {
    return {
      ok: true,
      status: "succeeded",
      config: {
        provider: req.provider,
        model: req.model ?? "",
        endpoint: req.endpoint ?? "",
        destinationLabel: req.destinationLabel ?? "",
        updatedAt: new Date().toISOString(),
      },
      keychain: {
        backend: "browser-fixture-memory",
        unlocked: true,
        builderConfigured: Boolean(this.builderSecret),
        inAppConfigured: Boolean(this.inAppSecret),
      },
    };
  }

  async runInAppAiSuggest(opts: {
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
  }> {
    const selected = opts.rows.filter((r) => opts.rowIds.includes(r.id));
    const digest = `sha256:${await sha256TextHex(
      JSON.stringify(
        selected.map((r) => ({
          id: r.id,
          category: r.category,
          amountMinor: r.amountMinor,
        })),
      ),
    )}`;
    const expiry = new Date(Date.now() + 10 * 60_000).toISOString();
    const receiptId = `rcpt-${Date.now().toString(36)}`;

    if (opts.action === "cancel") {
      return {
        ok: false,
        category: "Canceled",
        receipt: {
          receiptId,
          timestamp: new Date().toISOString(),
          purpose: "review-anomaly",
          destination: "none (canceled)",
          payloadDigest: digest,
          estimatedTokens: 0,
          estimatedCostUsd: "$0.0000",
          expiry,
          outcome: "CANCELED",
        },
        message: "AI request canceled — 0 network calls, no failover, focus preserved.",
      };
    }

    if (opts.aiOfflineSimulated) {
      return {
        ok: false,
        category: "Policy",
        message:
          "CAPABILITY_UNAVAILABLE (OFFLINE): Local & cloud AI unavailable; table remains fully usable offline.",
      };
    }

    if (opts.action === "use-local" || opts.strictLocalOnly || opts.inAppProvider === "ollama") {
      return {
        ok: true,
        route: "local",
        suggestion: `Local anomaly check (${opts.rowIds.join(", ")}): amounts consistent with category baseline.`,
        receipt: {
          receiptId,
          timestamp: new Date().toISOString(),
          purpose: "review-anomaly",
          destination: "local:ollama",
          payloadDigest: digest,
          estimatedTokens: 95,
          estimatedCostUsd: "$0.0000",
          expiry,
          outcome: "LOCAL_ONLY",
        },
        message: "Completed via local runtime ($0.00).",
      };
    }

    if (opts.inAppProvider === "off" || !this.inAppSecret) {
      return {
        ok: false,
        category: "Keychain",
        message:
          "Requires separate explicit In-App credential — configure In-App AI on Screen 1 or choose Use local.",
      };
    }

    const normalizedEndpoint = normalizeEndpointUrl(opts.endpoint);
    if (normalizedEndpoint && isLoopbackEndpoint(normalizedEndpoint)) {
      try {
        const res = await fetch(`${normalizedEndpoint.replace(/\/+$/, "")}/v1/chat/completions`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${this.inAppSecret}`,
          },
          body: JSON.stringify({
            model: "inapp-suggest",
            messages: [{ role: "user", content: `Review ${opts.rowIds.join(",")}` }],
          }),
        });
        if (!res.ok) {
          return {
            ok: false,
            category: "NetworkProvider",
            receipt: {
              receiptId,
              timestamp: new Date().toISOString(),
              purpose: "review-anomaly",
              destination: opts.destination,
              payloadDigest: digest,
              estimatedTokens: 0,
              estimatedCostUsd: "$0.0000",
              expiry,
              outcome: "BLOCKED",
            },
            message:
              res.status === 401 || res.status === 403
                ? `HTTP ${res.status} — check separate In-App AI credential.`
                : `In-App AI endpoint returned HTTP ${res.status}.`,
          };
        }
      } catch {
        // Handled cleanly in browser-fixture mode if loopback listener is absent
      }
    }

    return {
      ok: true,
      route: "cloud",
      suggestion: `Verified ${opts.rowIds.join(", ")}: flag for standard supervisor approval.`,
      receipt: {
        receiptId,
        timestamp: new Date().toISOString(),
        purpose: "review-anomaly",
        destination: opts.destination,
        payloadDigest: digest,
        estimatedTokens: 140,
        estimatedCostUsd: "$0.0003",
        expiry,
        outcome: "APPROVED",
      },
      message: "Completed single approved Send-once dispatch.",
    };
  }
}
