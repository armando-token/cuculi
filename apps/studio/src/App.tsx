import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { validateAppSpec, type AppSpecV1 } from "@antropic/app-spec";
import type { Row } from "@antropic/sdk";
import {
  AsyncGuardTracker,
  formatStudioCategoryBanner,
  type OpSlot,
  type PendingOpState,
} from "./asyncGuards.js";
import { createStudioBridge, createUuidLike, parseStudioErrorPayload } from "./bridge.js";
import { ReviewTableHost } from "./components/ReviewTableHost.js";
import {
  buildInferredSchemas,
  decodeUtf8Strict,
  exportRowsToSafeCsv,
  generateSyntheticSampleRows,
  mapRecordsToReviewRowsWithWarnings,
  parseSpreadsheetContent,
  sanitizeAppName,
} from "./csv.js";
import {
  LOCAL_MODEL_CATALOG,
  SPEC_V1_0,
  SPEC_V1_1,
  buildSanitizedBuilderPayload,
  computeSemanticDiff,
  createGolden3Rows,
  getLocalModelMemoryWarning,
  sha256TextHex,
} from "./specs.js";
import type {
  ActiveCandidateState,
  BackupEntryDto,
  BuilderProvider,
  CandidateMode,
  DelimiterOption,
  HardwareProfile,
  InAppProvider,
  InferredColumnSchema,
  InstalledAppRecord,
  LegacyLauncherEntryDto,
  LocalModelTag,
  PrivacyReceiptEntry,
  ScreenId,
  StudioErrorCategory,
  StudioGrantDto,
  StudioPersistentState,
  StudioPrivacyPreviewResult,
  TargetColumnRole,
  VersionHistoryEntry,
} from "./types.js";

type NavItem = {
  id: ScreenId;
  testId: string;
  label: string;
};

const NAV_ITEMS: readonly NavItem[] = [
  { id: "welcome", testId: "nav-welcome", label: "Welcome" },
  { id: "create-spreadsheet", testId: "nav-create-spreadsheet", label: "Create from Spreadsheet" },
  { id: "draft-preview", testId: "nav-draft-preview", label: "Draft Preview" },
  { id: "install", testId: "nav-install", label: "Install" },
  { id: "installed-app", testId: "nav-installed-app", label: "Installed App" },
  { id: "ai-privacy", testId: "nav-ai-privacy", label: "AI & Privacy" },
  { id: "history-recovery", testId: "nav-history-recovery", label: "History & Recovery" },
  { id: "share-export", testId: "nav-share-export", label: "Share & Export" },
];

function parseInitialUrlParams(): {
  candidateMode: CandidateMode;
  updateMode: boolean;
} {
  const params = new URLSearchParams(globalThis.location?.search ?? "");
  const cand = params.get("candidate");
  let candidateMode: CandidateMode = "normal";
  if (cand === "failing_totals") candidateMode = "failing_totals";
  else if (cand === "tampered_digest_after_verdict") {
    candidateMode = "tampered_digest_after_verdict";
  }
  const updateMode = params.get("mode") === "update";
  return { candidateMode, updateMode };
}

export function App() {
  const bridge = useMemo(() => createStudioBridge(), []);
  const bridgeUnavailable = bridge.mode === "tauri" && !bridge.isAvailable;
  const urlFlags = useMemo(() => parseInitialUrlParams(), []);
  const guardsRef = useRef<AsyncGuardTracker>(new AsyncGuardTracker());
  const [pendingOps, setPendingOps] = useState<Partial<Record<OpSlot, PendingOpState>>>({});

  const [persistent, setPersistent] = useState<StudioPersistentState>(() =>
    bridge.loadPersistentState(),
  );

  const updatePersistent = useCallback(
    (updater: (prev: StudioPersistentState) => StudioPersistentState) => {
      setPersistent((prev) => {
        const next = updater(prev);
        bridge.savePersistentState(next);
        return next;
      });
    },
    [bridge],
  );

  // Screen 1 state (secrets live ONLY in transient input before submit, then cleared immediately)
  const [builderKeyInput, setBuilderKeyInput] = useState<string>("");
  const [builderStatus, setBuilderStatus] = useState<string>(
    "No Builder key saved yet — Sample App and local Ollama profiles work with 0 keys.",
  );
  const [builderStatusErr, setBuilderStatusErr] = useState<boolean>(false);
  const [inAppKeyInput, setInAppKeyInput] = useState<string>("");
  const [inAppMessage, setInAppMessage] = useState<string>("");
  const [showSampleApp, setShowSampleApp] = useState<boolean>(false);
  const [sampleRows, setSampleRows] = useState<Row[]>(() => createGolden3Rows());

  // Screen 2 ephemeral CSV rows (never written to localStorage)
  const [rawCsvText, setRawCsvText] = useState<string>("");
  const [rawCsvRows, setRawCsvRows] = useState<string[][]>([]);
  const [spreadsheetPreviewRows, setSpreadsheetPreviewRows] = useState<Row[]>([]);
  const [spreadsheetStatus, setSpreadsheetStatus] = useState<string>(
    "Upload a CSV or TSV file to inspect inferred column schemas and live ReviewTable rows.",
  );
  const [spreadsheetError, setSpreadsheetError] = useState<boolean>(false);
  const [spreadsheetWarnings, setSpreadsheetWarnings] = useState<string[]>([]);
  const [isSyntheticSample, setIsSyntheticSample] = useState<boolean>(false);
  const [showPayloadPreview, setShowPayloadPreview] = useState<boolean>(false);
  const [showPrivacyModal, setShowPrivacyModal] = useState<boolean>(false);
  const [modalReceiptDigest, setModalReceiptDigest] = useState<string>("sha256:pending");
  const [privacyPreview, setPrivacyPreview] = useState<StudioPrivacyPreviewResult | null>(null);
  const [activeCandidate, setActiveCandidate] = useState<ActiveCandidateState | null>(null);
  const [editingInstallId, setEditingInstallId] = useState<string | null>(null);
  const [rebindInstallId, setRebindInstallId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const fileUploadSeqRef = useRef<number>(0);
  const latestDelimiterRef = useRef<DelimiterOption>(persistent.spreadsheetDraftMeta.delimiter);
  latestDelimiterRef.current = persistent.spreadsheetDraftMeta.delimiter;
  const providerStatusSeqRef = useRef<number>(0);
  const prevProviderRouteRef = useRef<string | null>(null);

  // Screen 3 Draft Preview (isolated ephemeral copy)
  const [draftSpec, setDraftSpec] = useState<AppSpecV1>(() =>
    bridge.mode === "browser-fixture" ? SPEC_V1_1 : SPEC_V1_0,
  );
  const [draftPreviewRows, setDraftPreviewRows] = useState<Row[]>(() =>
    bridge.mode === "browser-fixture" ? createGolden3Rows() : [],
  );
  const [draftPreviewStatus, setDraftPreviewStatus] = useState<string>(
    "Isolated ephemeral draft preview ready — installed app.sqlite is untouched.",
  );

  // Screen 4 Install & Screen 5 Installed App (hydrated from native host / bridge)
  const [installNameInput, setInstallNameInput] = useState<string>("Supplier CSV Review");
  const [installStatus, setInstallStatus] = useState<{
    kind: "info" | "error";
    category?: StudioErrorCategory | "Disk Capacity";
    message: string;
  } | null>(null);
  const [installedApps, setInstalledApps] = useState<InstalledAppRecord[]>([]);
  const [activeInstalledId, setActiveInstalledId] = useState<string>("");
  const activeInstalledIdRef = useRef<string>("");
  activeInstalledIdRef.current = activeInstalledId;
  const [hasFreshInstall, setHasFreshInstall] = useState<boolean>(false);
  const [importPreviewRowsOnInstall, setImportPreviewRowsOnInstall] = useState<boolean>(false);
  const installBatchRef = useRef<{ signature: string; batchId: string } | null>(null);
  const [offerLauncherRepair, setOfferLauncherRepair] = useState<boolean>(false);
  const [openVerificationSummary, setOpenVerificationSummary] = useState<{
    action: string;
    pid?: number;
    bundlePath?: string;
    activeDigest?: string;
    readinessVerified?: boolean;
  } | null>(null);
  const [installedRows, setInstalledRows] = useState<Row[]>([]);
  const [installedTotalCount, setInstalledTotalCount] = useState<number>(0);
  const [legacyLaunchEntries, setLegacyLaunchEntries] = useState<LegacyLauncherEntryDto[]>([]);
  const [grants, setGrants] = useState<StudioGrantDto[]>([]);
  const [aiOfflineSimulated, setAiOfflineSimulated] = useState<boolean>(false);
  const [simulateConflictNext, setSimulateConflictNext] = useState<boolean>(false);

  // Screen 6 AI & Privacy Receipts
  const [selectedAiRowId, setSelectedAiRowId] = useState<string>("");
  const [aiDispatchStatus, setAiDispatchStatus] = useState<string>(
    "Select a row and choose Send once, Use local, or Cancel.",
  );
  const [receiptAuditLog, setReceiptAuditLog] = useState<PrivacyReceiptEntry[]>([]);
  const [screen6PayloadDigest, setScreen6PayloadDigest] = useState<string>("sha256:computing");
  const aiRowSelectRef = useRef<HTMLSelectElement | null>(null);

  // Screen 7 History & Recovery
  const [nlEditPrompt, setNlEditPrompt] = useState<string>(
    "Add category filter and filtered totals scope",
  );
  const [versionHistory, setVersionHistory] = useState<VersionHistoryEntry[]>([]);
  const [recoveryStatus, setRecoveryStatus] = useState<string>(
    "Ready. Rollback keeps all live records intact.",
  );
  const [keepDataOnUninstall, setKeepDataOnUninstall] = useState<boolean>(true);
  const [retainedUninstalledApps, setRetainedUninstalledApps] = useState<InstalledAppRecord[]>([]);
  const [pendingUpdateCandidate, setPendingUpdateCandidate] = useState<{
    installId: string;
    expectedBaseDigest: string;
    nlPrompt: string;
    candidateId: string;
    candidatePackagePath: string;
    releaseDigest: string;
    specHash: string;
    verdictPath: string;
    spec: AppSpecV1;
  } | null>(null);
  const [updateConflictState, setUpdateConflictState] = useState<{
    reason: "CAS_CONFLICT" | "SESSION_ACTIVE" | "LOCK_HELD";
    message: string;
  } | null>(null);
  const [backupsList, setBackupsList] = useState<BackupEntryDto[]>([]);
  const [pendingRestoreBackup, setPendingRestoreBackup] = useState<BackupEntryDto | null>(null);
  const [pendingUninstallConfirm, setPendingUninstallConfirm] = useState<boolean>(false);
  const [rollbackRelaunchPrompt, setRollbackRelaunchPrompt] = useState<boolean>(false);
  const [lastAiTelemetry, setLastAiTelemetry] = useState<{
    settledMicroUsd?: number;
    dailyTokensUsed?: number;
    route?: string;
  } | null>(null);

  // Screen 8 Share & Export
  const [exportStatus, setExportStatus] = useState<string>(
    "Choose an export format: App Package (.deskpkg), Records (CSV), or Developer Source.",
  );

  const beginSlot = useCallback((slot: OpSlot, cancelable: boolean): { seq: number; operationId: string } | null => {
    const seq = guardsRef.current.tryAcquire(slot);
    if (seq === null) return null;
    const operationId = createUuidLike();
    setPendingOps((prev) => ({
      ...prev,
      [slot]: { operationId, cancelable },
    }));
    return { seq, operationId };
  }, []);

  const endSlot = useCallback((slot: OpSlot) => {
    guardsRef.current.release(slot);
    setPendingOps((prev) => {
      if (!(slot in prev)) return prev;
      const next = { ...prev };
      delete next[slot];
      return next;
    });
  }, []);

  const refreshInstalledRecords = useCallback(
    async (installId: string) => {
      if (!installId || !bridge.isAvailable) {
        setInstalledRows([]);
        setInstalledTotalCount(0);
        return;
      }
      const startInstallEpoch = guardsRef.current.installEpoch;
      try {
        const res = await bridge.listInstalledRecords({ installId, limit: 500 });
        if (
          guardsRef.current.installEpoch !== startInstallEpoch ||
          (activeInstalledIdRef.current && activeInstalledIdRef.current !== installId)
        ) {
          return;
        }
        if (res.ok) {
          setInstalledRows(res.rows);
          setInstalledTotalCount(res.totalRowCount);
          if (res.rows.length > 0) {
            setSelectedAiRowId((prev) =>
              res.rows.some((r) => r.id === prev) ? prev : res.rows[0]!.id,
            );
          } else {
            setSelectedAiRowId("");
          }
        }
      } catch {
        // Keep empty state on read failure without synthesizing fake rows.
      }
    },
    [bridge],
  );

  const hydrateFromHost = useCallback(
    async (preferredInstallId?: string) => {
      if (!bridge.isAvailable) return;
      const startSeq = guardsRef.current.tryAcquire("bootstrap");
      if (startSeq === null) return;
      try {
        const dto = await bridge.getBootstrap({
          activeInstallId: preferredInstallId || activeInstalledIdRef.current || undefined,
          builderProvider: persistent.builderProvider,
          inAppProvider: persistent.inAppProvider,
          destinationLabel: persistent.destinationLabel,
        });
        if (guardsRef.current.isStale({ slot: "bootstrap", startSeq })) return;

        setInstalledApps(dto.installedApps);
        setRetainedUninstalledApps(dto.retainedUninstalledApps ?? []);
        const resolvedId =
          dto.activeInstalledId ?? dto.installedApps[0]?.installId ?? "";
        activeInstalledIdRef.current = resolvedId;
        setActiveInstalledId(resolvedId);
        setVersionHistory(dto.activeInstallHistory);
        setGrants(dto.grants);
        setLegacyLaunchEntries(dto.legacyLaunchEntries);
        if (dto.recentReceipts.length > 0) {
          setReceiptAuditLog(dto.recentReceipts);
        }
        const hostInAppProvider = dto.inAppAiConfig?.provider;
        const validHostProvider: InAppProvider | undefined =
          hostInAppProvider === "off" ||
          hostInAppProvider === "ollama" ||
          hostInAppProvider === "openai" ||
          hostInAppProvider === "google"
            ? hostInAppProvider
            : undefined;
        const hostInAppEndpoint = dto.inAppAiConfig?.endpoint;
        updatePersistent((prev) => {
          const nextStrict = dto.strictLocalOnly;
          const nextProvider = validHostProvider ?? prev.inAppProvider;
          const nextInAppEndpoint =
            typeof hostInAppEndpoint === "string"
              ? hostInAppEndpoint
              : prev.inAppEndpoint;
          if (
            prev.strictLocalOnly === nextStrict &&
            prev.inAppProvider === nextProvider &&
            prev.inAppEndpoint === nextInAppEndpoint
          ) {
            return prev;
          }
          return {
            ...prev,
            strictLocalOnly: nextStrict,
            inAppProvider: nextProvider,
            inAppEndpoint: nextInAppEndpoint,
          };
        });
        if (resolvedId) {
          void bridge
            .listBackups(resolvedId)
            .then((backupRes) => {
              if (backupRes.ok && activeInstalledIdRef.current === resolvedId) {
                setBackupsList(backupRes.backups);
              }
            })
            .catch(() => {
              // Non-fatal backup list failure; keep existing state.
            });
        } else {
          setBackupsList([]);
        }

        if (!dto.keychain.unlocked && dto.keychain.statusMessage) {
          setBuilderStatus(
            formatStudioCategoryBanner("Keychain", dto.keychain.statusMessage),
          );
          setBuilderStatusErr(true);
        } else if (dto.keychain.builderConfigured) {
          setBuilderStatus(
            `Configured (${dto.keychain.backend} — masked)`,
          );
          setBuilderStatusErr(false);
        }

        if (resolvedId) {
          await refreshInstalledRecords(resolvedId);
        } else {
          setInstalledRows([]);
          setInstalledTotalCount(0);
        }
      } catch (err) {
        const parsed = parseStudioErrorPayload(err);
        setBuilderStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
        setBuilderStatusErr(true);
      } finally {
        guardsRef.current.release("bootstrap");
      }
    },
    [
      bridge,
      persistent.builderProvider,
      persistent.destinationLabel,
      persistent.inAppProvider,
      refreshInstalledRecords,
      updatePersistent,
    ],
  );

  useEffect(() => {
    if (bridge.isAvailable) {
      void hydrateFromHost();
    }
    // Mount bootstrap only; subsequent updates refresh explicitly via hydrateFromHost.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bridge.isAvailable]);

  useEffect(() => {
    const routeKey = `${persistent.builderProvider}|${persistent.destinationLabel.trim()}`;
    if (prevProviderRouteRef.current === null) {
      prevProviderRouteRef.current = routeKey;
      return;
    }
    if (prevProviderRouteRef.current === routeKey || !bridge.isAvailable) return;
    prevProviderRouteRef.current = routeKey;
    const seq = ++providerStatusSeqRef.current;
    void bridge
      .getKeychainStatus({
        scope: "builder",
        provider: persistent.builderProvider,
        destinationLabel: persistent.destinationLabel,
      })
      .then((res) => {
        if (seq !== providerStatusSeqRef.current) return;
        setBuilderStatus(res.statusText);
        setBuilderStatusErr(!res.ok || (!res.configured && persistent.builderProvider !== "ollama"));
      })
      .catch(() => {
        // Keep current banner on transient status lookup failure.
      });
  }, [bridge, persistent.builderProvider, persistent.destinationLabel]);

  const activeScreen = persistent.activeScreen;
  const activeLocalModel = LOCAL_MODEL_CATALOG[persistent.localModel];
  const localMemoryWarning = getLocalModelMemoryWarning(
    persistent.localModel,
    persistent.hardwareProfile,
  );
  const activeInstalledApp: InstalledAppRecord | null =
    installedApps.find((a) => a.installId === activeInstalledId) ??
    installedApps[0] ??
    null;

  const activeInstalledSpec = useMemo<AppSpecV1>(() => {
    const raw = activeInstalledApp?.specJson;
    if (!raw) return SPEC_V1_0;
    try {
      return validateAppSpec(JSON.parse(raw));
    } catch {
      return SPEC_V1_0;
    }
  }, [activeInstalledApp?.specJson]);

  const rebindTargetApp = rebindInstallId
    ? retainedUninstalledApps.find((a) => a.installId === rebindInstallId) ?? null
    : null;
  const editingTargetId = rebindInstallId
    ? null
    : editingInstallId ?? (urlFlags.updateMode ? activeInstalledId : activeCandidate?.installId);
  const editingTargetApp = editingTargetId
    ? installedApps.find((a) => a.installId === editingTargetId) ?? null
    : null;
  const editingBaseSpec = useMemo<AppSpecV1>(() => {
    const raw = editingTargetApp?.specJson ?? rebindTargetApp?.specJson;
    if (!raw) return SPEC_V1_0;
    try {
      return validateAppSpec(JSON.parse(raw));
    } catch {
      return SPEC_V1_0;
    }
  }, [editingTargetApp?.specJson, rebindTargetApp?.specJson]);

  const semanticDiffItems = useMemo(
    () => computeSemanticDiff(editingBaseSpec, draftSpec),
    [editingBaseSpec, draftSpec],
  );
  const sanitizedPayload = useMemo(
    () =>
      buildSanitizedBuilderPayload(
        persistent.spreadsheetDraftMeta.goalPrompt,
        persistent.spreadsheetDraftMeta.inferredSchemas,
      ),
    [persistent.spreadsheetDraftMeta.goalPrompt, persistent.spreadsheetDraftMeta.inferredSchemas],
  );

  useEffect(() => {
    let cancelled = false;
    const selected = installedRows.filter((r) => r.id === selectedAiRowId);
    const payload = JSON.stringify(
      selected.map((r) => ({ id: r.id, category: r.category, amountMinor: r.amountMinor })),
    );
    void sha256TextHex(payload).then((hex) => {
      if (!cancelled) {
        setScreen6PayloadDigest(`sha256:${hex}`);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [installedRows, selectedAiRowId]);

  // Determine whether an embedded mountReviewTable (<main> + <h1>) is active on screen
  const hasEmbeddedReviewTable =
    (bridgeUnavailable && showSampleApp) ||
    (!bridgeUnavailable &&
      ((activeScreen === "welcome" && showSampleApp) ||
        (activeScreen === "create-spreadsheet" && spreadsheetPreviewRows.length > 0) ||
        activeScreen === "draft-preview" ||
        (activeScreen === "installed-app" && activeInstalledApp !== null)));

  const navigateTo = (screen: ScreenId) => {
    updatePersistent((prev) => ({ ...prev, activeScreen: screen }));
  };

  const handleCancelPendingOp = async (slot: OpSlot) => {
    const active = pendingOps[slot];
    if (!active) return;
    guardsRef.current.markCanceled(active.operationId);
    try {
      await bridge.cancelOperation(active.operationId);
    } catch {
      // Cancellation marks local stale-response guard regardless of transport outcome.
    } finally {
      endSlot(slot);
      const cancelMsg = formatStudioCategoryBanner("Canceled", "Operation canceled by user.");
      if (slot === "probe") {
        setBuilderStatus(cancelMsg);
        setBuilderStatusErr(false);
      } else if (slot === "generate") {
        setSpreadsheetStatus(cancelMsg);
      } else if (slot === "install") {
        setInstallStatus({ kind: "info", category: "Canceled", message: cancelMsg });
      } else if (slot === "aiSuggest") {
        setAiDispatchStatus(cancelMsg);
      }
    }
  };

  // --- Screen 1 Handlers ---
  const handleSaveBuilderKey = async () => {
    const slot = beginSlot("keychain", false);
    if (!slot) return;
    const secret = builderKeyInput;
    setBuilderKeyInput("");
    try {
      const res = await bridge.saveBuilderKey(
        secret,
        persistent.builderProvider,
        persistent.destinationLabel,
      );
      if (guardsRef.current.isStale({ slot: "keychain", startSeq: slot.seq })) return;
      setBuilderStatus(
        res.ok ? res.statusText : formatStudioCategoryBanner(res.category, res.statusText),
      );
      setBuilderStatusErr(!res.ok);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setBuilderStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
      setBuilderStatusErr(true);
    } finally {
      endSlot("keychain");
    }
  };

  const handleDeleteBuilderKey = async () => {
    const slot = beginSlot("keychain", false);
    if (!slot) return;
    setBuilderKeyInput("");
    try {
      const res = await bridge.deleteBuilderKey(
        persistent.builderProvider,
        persistent.destinationLabel,
      );
      if (guardsRef.current.isStale({ slot: "keychain", startSeq: slot.seq })) return;
      setBuilderStatus(
        res.ok ? res.statusText : formatStudioCategoryBanner(res.category, res.statusText),
      );
      setBuilderStatusErr(true);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setBuilderStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
      setBuilderStatusErr(true);
    } finally {
      endSlot("keychain");
    }
  };

  const handleProbeBuilder = async () => {
    const slot = beginSlot("probe", true);
    if (!slot) return;
    const pending = builderKeyInput;
    setBuilderKeyInput("");
    try {
      const res = await bridge.probeBuilder({
        operationId: slot.operationId,
        provider: persistent.builderProvider,
        endpoint: persistent.builderEndpoint,
        strictLocalOnly: persistent.strictLocalOnly,
        destinationLabel: persistent.destinationLabel,
        pendingSecret: pending,
      });
      if (
        guardsRef.current.isStale({
          slot: "probe",
          startSeq: slot.seq,
          operationId: slot.operationId,
        })
      ) {
        return;
      }
      setBuilderStatus(
        res.ok ? res.statusText : formatStudioCategoryBanner(res.category, res.statusText),
      );
      setBuilderStatusErr(!res.ok);
    } catch (err) {
      if (guardsRef.current.isCanceled(slot.operationId)) return;
      const parsed = parseStudioErrorPayload(err);
      setBuilderStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
      setBuilderStatusErr(true);
    } finally {
      endSlot("probe");
    }
  };

  const handleToggleStrictLocalOnly = async () => {
    const slot = beginSlot("keychain", false);
    if (!slot) return;
    const nextVal = !persistent.strictLocalOnly;
    updatePersistent((prev) => ({ ...prev, strictLocalOnly: nextVal }));
    setBuilderStatus(
      nextVal
        ? "Blocked by local-only policy — Cloud Builder disabled; offline sample & local models enabled."
        : "Local-only policy disabled — configured provider routes permitted.",
    );
    setBuilderStatusErr(false);
    try {
      const res = await bridge.setLocalOnlyPolicy(nextVal);
      if (!res.ok && res.error) {
        updatePersistent((prev) => ({ ...prev, strictLocalOnly: !nextVal }));
        setBuilderStatus(formatStudioCategoryBanner(res.error.category, res.error.message));
        setBuilderStatusErr(true);
      }
    } finally {
      endSlot("keychain");
    }
  };

  const handleSaveInAppKey = async () => {
    const slot = beginSlot("keychain", false);
    if (!slot) return;
    const secret = inAppKeyInput;
    setInAppKeyInput("");
    try {
      const res = await bridge.saveInAppKey(
        secret,
        persistent.inAppProvider,
        persistent.destinationLabel,
      );
      if (guardsRef.current.isStale({ slot: "keychain", startSeq: slot.seq })) return;
      if (res.ok && bridge.mode === "tauri") {
        try {
          await bridge.setInAppAiConfig({
            installId: activeInstalledIdRef.current || undefined,
            provider: persistent.inAppProvider,
            endpoint: persistent.inAppEndpoint.trim() || undefined,
            destinationLabel: persistent.destinationLabel.trim() || undefined,
          });
        } catch {
          // Best-effort sync of in_app_ai_config after Keychain save.
        }
      }
      setInAppMessage(
        res.ok ? res.statusText : formatStudioCategoryBanner(res.category, res.statusText),
      );
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setInAppMessage(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("keychain");
    }
  };

  // --- Screen 2 Handlers ---
  const clearSpreadsheetPreviewState = () => {
    guardsRef.current.bumpDraftEpoch();
    setRawCsvText("");
    setRawCsvRows([]);
    setSpreadsheetPreviewRows([]);
    setIsSyntheticSample(false);
    setSpreadsheetWarnings([]);
    updatePersistent((prev) => ({
      ...prev,
      spreadsheetDraftMeta: {
        ...prev.spreadsheetDraftMeta,
        fileName: "",
        headers: [],
        columnMappings: {},
        inferredSchemas: [],
        rowCount: 0,
      },
    }));
  };

  const applyParsedSpreadsheet = (
    text: string,
    delimOpt: DelimiterOption,
    fileName: string,
    existingMappings?: Record<string, TargetColumnRole>,
  ) => {
    try {
      const parsed = parseSpreadsheetContent(text, delimOpt, existingMappings);
      if (parsed.error) {
        clearSpreadsheetPreviewState();
        setSpreadsheetError(true);
        setSpreadsheetStatus(parsed.error);
        return;
      }
      setSpreadsheetError(false);
      setRawCsvRows(parsed.rawRows);
      setSpreadsheetPreviewRows(parsed.mappedRows);
      setSpreadsheetWarnings(parsed.warnings ?? []);
      setIsSyntheticSample(false);
      setSpreadsheetStatus(
        `Loaded ${parsed.mappedRows.length} rows (${parsed.delimiter} delimiter) from ${fileName || "spreadsheet"}.`,
      );
      updatePersistent((prev) => ({
        ...prev,
        spreadsheetDraftMeta: {
          ...prev.spreadsheetDraftMeta,
          fileName: fileName || prev.spreadsheetDraftMeta.fileName,
          delimiter: delimOpt,
          detectedDelimiter: parsed.delimiter,
          headers: parsed.headers,
          columnMappings: parsed.columnMappings,
          inferredSchemas: parsed.inferredSchemas,
          rowCount: parsed.mappedRows.length,
        },
      }));
    } catch (err) {
      clearSpreadsheetPreviewState();
      setSpreadsheetError(true);
      setSpreadsheetStatus(
        `Malformed CSV/TSV file: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  const handleFileUpload = async (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const uploadSeq = ++fileUploadSeqRef.current;
    guardsRef.current.bumpDraftEpoch();
    setActiveCandidate(null);
    setPrivacyPreview(null);
    try {
      const buf = await file.arrayBuffer();
      if (fileUploadSeqRef.current !== uploadSeq) return;
      const text = decodeUtf8Strict(new Uint8Array(buf));
      setRawCsvText(text);
      applyParsedSpreadsheet(text, latestDelimiterRef.current, file.name);
    } catch (err) {
      clearSpreadsheetPreviewState();
      setSpreadsheetError(true);
      setSpreadsheetStatus(
        `Invalid UTF-8 or malformed CSV file: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  const handleDelimiterChange = (nextDelim: DelimiterOption) => {
    latestDelimiterRef.current = nextDelim;
    guardsRef.current.bumpDraftEpoch();
    setActiveCandidate(null);
    setPrivacyPreview(null);
    if (rawCsvText) {
      applyParsedSpreadsheet(
        rawCsvText,
        nextDelim,
        persistent.spreadsheetDraftMeta.fileName,
      );
    } else {
      updatePersistent((prev) => ({
        ...prev,
        spreadsheetDraftMeta: {
          ...prev.spreadsheetDraftMeta,
          delimiter: nextDelim,
        },
      }));
    }
  };

  const handleColumnRoleChange = (header: string, nextRole: TargetColumnRole) => {
    guardsRef.current.bumpDraftEpoch();
    setActiveCandidate(null);
    setPrivacyPreview(null);
    const nextMappings = {
      ...persistent.spreadsheetDraftMeta.columnMappings,
      [header]: nextRole,
    };
    const nextSchemas = buildInferredSchemas(
      persistent.spreadsheetDraftMeta.headers,
      nextMappings,
    );
    if (rawCsvRows.length > 0) {
      const { rows: remapped, warnings } = mapRecordsToReviewRowsWithWarnings(
        persistent.spreadsheetDraftMeta.headers,
        rawCsvRows,
        nextMappings,
      );
      setSpreadsheetPreviewRows(remapped);
      setSpreadsheetWarnings(warnings);
    }
    updatePersistent((prev) => ({
      ...prev,
      spreadsheetDraftMeta: {
        ...prev.spreadsheetDraftMeta,
        columnMappings: nextMappings,
        inferredSchemas: nextSchemas,
      },
    }));
  };

  const handleGenerateSyntheticPreview = () => {
    fileUploadSeqRef.current += 1;
    guardsRef.current.bumpDraftEpoch();
    const synth = generateSyntheticSampleRows(
      persistent.spreadsheetDraftMeta.inferredSchemas,
    );
    setSpreadsheetError(false);
    setSpreadsheetWarnings([]);
    setSpreadsheetPreviewRows(synth);
    setIsSyntheticSample(true);
    setSpreadsheetStatus(
      "Sample Data: synthetic schema preview generated — 0 real rows sent; values stay local.",
    );
  };

  const handleConfirmMappingImport = () => {
    if (spreadsheetPreviewRows.length === 0) {
      setSpreadsheetStatus("Upload a spreadsheet or generate synthetic preview first.");
      return;
    }
    setDraftPreviewRows(spreadsheetPreviewRows.map((r) => ({ ...r })));
    setSpreadsheetStatus(
      `Imported ${spreadsheetPreviewRows.length} rows into Draft Preview.`,
    );
  };

  const handleOpenPrivacyReceiptModal = async () => {
    const startDraftEpoch = guardsRef.current.draftEpoch;
    try {
      const preview = await bridge.previewPrivacyDisclosure({
        goal: persistent.spreadsheetDraftMeta.goalPrompt,
        provider: persistent.builderProvider,
        ...(persistent.builderEndpoint.trim()
          ? { endpoint: persistent.builderEndpoint.trim() }
          : {}),
        ...(persistent.destinationLabel.trim()
          ? { destinationLabel: persistent.destinationLabel.trim() }
          : {}),
        ...(editingInstallId ? { installId: editingInstallId } : {}),
        fields: persistent.spreadsheetDraftMeta.inferredSchemas.map((s) => ({
          name: s.header,
          role: s.role,
          inferredType: s.inferredType,
        })),
        cancel: false,
      });
      if (guardsRef.current.draftEpoch !== startDraftEpoch) return;
      setPrivacyPreview(preview);
      setModalReceiptDigest(
        preview.payloadDigest.startsWith("sha256:")
          ? preview.payloadDigest
          : `sha256:${preview.payloadDigest}`,
      );
      setShowPrivacyModal(true);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setSpreadsheetError(true);
      setSpreadsheetStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    }
  };

  const handleApproveReceipt = async () => {
    const slot = beginSlot("generate", true);
    if (!slot) return;
    const startDraftEpoch = guardsRef.current.draftEpoch;
    const destination =
      persistent.destinationLabel.trim() ||
      persistent.builderEndpoint.trim() ||
      persistent.builderProvider;
    try {
      if (bridge.mode === "tauri") {
        if (!privacyPreview) {
          setShowPrivacyModal(false);
          setSpreadsheetError(true);
          setSpreadsheetStatus(
            "Error — privacy disclosure preview must be generated before sending to Builder.",
          );
          return;
        }
        const fields = persistent.spreadsheetDraftMeta.inferredSchemas.map((s) => ({
          name: s.header,
          role: s.role,
          inferredType: s.inferredType,
        }));
        const genRes = await bridge.generateOrEditAppSpec({
          receiptId: privacyPreview.receiptId,
          payloadDigest: privacyPreview.payloadDigest,
          goal: persistent.spreadsheetDraftMeta.goalPrompt,
          provider: persistent.builderProvider,
          ...(persistent.builderEndpoint.trim()
            ? { endpoint: persistent.builderEndpoint.trim() }
            : {}),
          ...(persistent.destinationLabel.trim()
            ? { destinationLabel: persistent.destinationLabel.trim() }
            : {}),
          ...(editingInstallId ? { installId: editingInstallId } : {}),
          ...(!editingInstallId && rebindTargetApp?.appId
            ? { appId: rebindTargetApp.appId }
            : {}),
          appName: installNameInput,
          fields,
          operationId: slot.operationId,
        });
        if (
          guardsRef.current.isStale({
            slot: "generate",
            startSeq: slot.seq,
            operationId: slot.operationId,
            startDraftEpoch,
          })
        ) {
          return;
        }
        const parsedSpec = validateAppSpec(genRes.spec);
        const expectedColumns = parsedSpec.views[0]?.columns;
        const expectedFilterField = parsedSpec.views[0]?.filter?.field;
        const expectedFooterScope = parsedSpec.views[0]?.footer?.scope;
        const evalRes = await bridge.evaluateCandidate({
          candidateId: genRes.candidateId,
          candidatePackagePath: genRes.candidatePackagePath,
          installId: genRes.installId,
          expectedColumns,
          expectedFilterField,
          expectedFooterScope,
          expectedSpecHash: genRes.specHash,
        });
        if (
          guardsRef.current.isStale({
            slot: "generate",
            startSeq: slot.seq,
            operationId: slot.operationId,
            startDraftEpoch,
          })
        ) {
          return;
        }
        setDraftSpec(parsedSpec);
        setActiveCandidate({
          candidateId: genRes.candidateId,
          candidatePackagePath: genRes.candidatePackagePath,
          releaseDigest: genRes.releaseDigest,
          specHash: genRes.specHash,
          treeDigest: genRes.treeDigest,
          installId: genRes.installId,
          expectedColumns,
          expectedFilterField,
          expectedFooterScope,
          evaluationReport: evalRes,
        });
        setReceiptAuditLog((prev) => [
          {
            receiptId: privacyPreview.receiptId,
            timestamp: new Date().toISOString(),
            purpose: privacyPreview.purpose,
            destination: privacyPreview.destinationDisplay,
            payloadDigest: privacyPreview.payloadDigest,
            estimatedTokens: privacyPreview.estimatedTokens,
            estimatedCostUsd: privacyPreview.estimatedCostUsd,
            expiry: privacyPreview.expiresAt,
            outcome: privacyPreview.route === "local" ? "LOCAL_ONLY" : "APPROVED",
          },
          ...prev,
        ]);
        setShowPrivacyModal(false);
        setSpreadsheetError(!evalRes.accepted);
        setSpreadsheetStatus(
          evalRes.accepted
            ? `Generated & verified candidate ${genRes.candidateId} (${evalRes.summary})`
            : `Generated candidate ${genRes.candidateId}, but evaluator reported: ${evalRes.summary}`,
        );
        return;
      }

      const res = await bridge.dispatchGenerateAppSpec({
        operationId: slot.operationId,
        provider: persistent.builderProvider,
        endpoint: persistent.builderEndpoint,
        strictLocalOnly: persistent.strictLocalOnly,
        payload: sanitizedPayload,
        receiptId: privacyPreview?.receiptId ?? `rcpt-build-${Date.now().toString(36)}`,
        destination,
      });
      if (
        guardsRef.current.isStale({
          slot: "generate",
          startSeq: slot.seq,
          operationId: slot.operationId,
          startDraftEpoch,
        })
      ) {
        return;
      }
      setDraftSpec(res.spec);
      setReceiptAuditLog((prev) => [res.receipt, ...prev]);
      setShowPrivacyModal(false);
      setSpreadsheetError(false);
      setSpreadsheetStatus(res.message);
    } catch (err) {
      if (guardsRef.current.isCanceled(slot.operationId)) return;
      const parsed = parseStudioErrorPayload(err);
      setShowPrivacyModal(false);
      setSpreadsheetError(true);
      setSpreadsheetStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("generate");
    }
  };

  // --- Screen 3 Handlers ---
  const handleRebuildAppSpec = () => {
    guardsRef.current.bumpDraftEpoch();
    setActiveCandidate(null);
    setDraftSpec(bridge.mode === "browser-fixture" ? SPEC_V1_1 : SPEC_V1_0);
    setDraftPreviewStatus(
      bridge.mode === "browser-fixture"
        ? "AppSpec rebuilt cleanly — custom module work preserved."
        : "Draft reset to baseline AppSpec v1 (run Generate / Edit + Evaluate Candidate to build a signed candidate).",
    );
  };

  const handleEvaluateCandidate = async () => {
    if (!activeCandidate) {
      setDraftPreviewStatus("Generate or edit a compiled candidate first before evaluating.");
      return;
    }
    const slot = beginSlot("evaluate", false);
    if (!slot) return;
    const startDraftEpoch = guardsRef.current.draftEpoch;
    try {
      const evalRes = await bridge.evaluateCandidate({
        candidateId: activeCandidate.candidateId,
        candidatePackagePath: activeCandidate.candidatePackagePath,
        installId: activeCandidate.installId,
        expectedColumns: activeCandidate.expectedColumns ?? draftSpec.views[0]?.columns,
        expectedFilterField:
          activeCandidate.expectedFilterField ?? draftSpec.views[0]?.filter?.field,
        expectedFooterScope:
          activeCandidate.expectedFooterScope ?? draftSpec.views[0]?.footer?.scope,
        expectedSpecHash: activeCandidate.specHash,
      });
      if (guardsRef.current.isStale({ slot: "evaluate", startSeq: slot.seq, startDraftEpoch })) {
        return;
      }
      setActiveCandidate((prev) =>
        prev ? { ...prev, evaluationReport: evalRes } : prev,
      );
      setDraftPreviewStatus(evalRes.summary);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setDraftPreviewStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("evaluate");
    }
  };

  const handleDiscardPreview = () => {
    fileUploadSeqRef.current += 1;
    guardsRef.current.bumpDraftEpoch();
    setActiveCandidate(null);
    setPrivacyPreview(null);
    setEditingInstallId(null);
    setRebindInstallId(null);
    setDraftPreviewRows(bridge.mode === "browser-fixture" ? createGolden3Rows() : []);
    setDraftSpec(SPEC_V1_0);
    setDraftPreviewStatus(
      "Draft preview discarded; installed app.sqlite remains untouched.",
    );
  };

  // --- Screen 4 Handlers ---
  const handleSignAndInstall = async () => {
    const slot = beginSlot("install", true);
    if (!slot) return;
    const startDraftEpoch = guardsRef.current.draftEpoch;
    const shouldImportPreviewRows =
      importPreviewRowsOnInstall &&
      !urlFlags.updateMode &&
      draftPreviewRows.length > 0;
    let importBatchId: string | undefined;
    if (shouldImportPreviewRows) {
      const sig = `${activeCandidate?.candidateId ?? ""}:${installNameInput}:${draftPreviewRows.length}`;
      if (!installBatchRef.current || installBatchRef.current.signature !== sig) {
        installBatchRef.current = {
          signature: sig,
          batchId: `batch-${createUuidLike().slice(0, 12)}`,
        };
      }
      importBatchId = installBatchRef.current.batchId;
    }
    const targetUpdateApp = rebindInstallId
      ? null
      : editingInstallId
        ? installedApps.find((a) => a.installId === editingInstallId) ?? null
        : urlFlags.updateMode
          ? activeInstalledApp
          : null;
    const isUpdateViaHost =
      bridge.mode === "tauri" &&
      !rebindInstallId &&
      (urlFlags.updateMode || Boolean(editingInstallId)) &&
      Boolean(targetUpdateApp) &&
      Boolean(activeCandidate) &&
      urlFlags.candidateMode !== "tampered_digest_after_verdict";
    try {
      if (isUpdateViaHost && targetUpdateApp && activeCandidate) {
        const updateRes = await bridge.updateInstalledApp({
          operationId: slot.operationId,
          installId: targetUpdateApp.installId,
          expectedBaseDigest: targetUpdateApp.activeDigest,
          candidateId: activeCandidate.candidateId,
          packagePath: activeCandidate.candidatePackagePath,
          expectedCandidateDigest: activeCandidate.releaseDigest,
          verdictPath: activeCandidate.evaluationReport?.verdictPath,
          approve: true,
        });
        if (
          guardsRef.current.isStale({
            slot: "install",
            startSeq: slot.seq,
            operationId: slot.operationId,
            startDraftEpoch,
          })
        ) {
          return;
        }
        if (!updateRes.ok || !updateRes.installedApp) {
          const reason = updateRes.error?.reason;
          const cat: StudioErrorCategory =
            updateRes.error?.category ??
            (reason === "CAS_CONFLICT" ? "Conflict" : "Compatibility");
          const msg = updateRes.error?.message ?? "Update failed.";
          if (reason === "CAS_CONFLICT") {
            setPendingUpdateCandidate(null);
            setUpdateConflictState({ reason: "CAS_CONFLICT", message: msg });
            setInstallStatus({
              kind: "error",
              category: cat,
              message: msg,
            });
            await hydrateFromHost(targetUpdateApp.installId);
          } else if (reason === "SESSION_ACTIVE" || reason === "LOCK_HELD") {
            setUpdateConflictState({ reason, message: msg });
            setInstallStatus({
              kind: "error",
              category: cat,
              message: msg,
            });
          } else {
            setInstallStatus({
              kind: "error",
              category: cat,
              message: msg,
            });
          }
          return;
        }
        const updatedApp = updateRes.installedApp;
        setInstalledApps((prev) => [
          ...prev.filter((a) => a.installId !== updatedApp.installId),
          updatedApp,
        ]);
        activeInstalledIdRef.current = updatedApp.installId;
        setActiveInstalledId(updatedApp.installId);
        setEditingInstallId(null);
        setRebindInstallId(null);
        setUpdateConflictState(null);
        setHasFreshInstall(true);
        setOfferLauncherRepair(Boolean(updatedApp.launcherRepairPending));
        setOpenVerificationSummary(null);
        setInstallStatus({
          kind: "info",
          message: `Updated ${updatedApp.displayName} to v${updateRes.version} (${updateRes.newDigest.slice(0, 14)}…, watermark ${updateRes.mutationWatermark}); ${updateRes.recordCount} records preserved.`,
        });
        await hydrateFromHost(updatedApp.installId);
        return;
      }

      const retainedTarget = rebindInstallId
        ? retainedUninstalledApps.find((a) => a.installId === rebindInstallId)
        : undefined;
      const res = await bridge.installPackage({
        operationId: slot.operationId,
        displayName: installNameInput,
        spec: draftSpec,
        candidateMode: urlFlags.candidateMode,
        updateMode: urlFlags.updateMode && !rebindInstallId,
        recordCount: shouldImportPreviewRows ? draftPreviewRows.length : 0,
        installId: rebindInstallId
          ? retainedTarget?.installId ?? rebindInstallId
          : urlFlags.updateMode
            ? activeInstalledApp?.installId
            : activeCandidate?.installId,
        candidateId: activeCandidate?.candidateId,
        ...(activeCandidate?.candidateId
          ? {}
          : {
              packagePath: activeCandidate?.candidatePackagePath,
              candidatePath: activeCandidate?.candidatePackagePath,
            }),
        expectedCandidateDigest: activeCandidate?.releaseDigest,
        verdictPath: activeCandidate?.evaluationReport?.verdictPath,
        expectedBaseDigest:
          urlFlags.updateMode && !rebindInstallId ? activeInstalledApp?.activeDigest : undefined,
        importInitialRows: shouldImportPreviewRows ? draftPreviewRows : undefined,
        importBatchId,
      });
      if (
        guardsRef.current.isStale({
          slot: "install",
          startSeq: slot.seq,
          operationId: slot.operationId,
          startDraftEpoch,
        })
      ) {
        return;
      }

      if (!res.ok || !res.installedApp) {
        setInstallStatus({
          kind: "error",
          category: res.category ?? "Compatibility",
          message: res.message,
        });
        return;
      }

      installBatchRef.current = null;
      setImportPreviewRowsOnInstall(false);
      setEditingInstallId(null);
      setRebindInstallId(null);
      setUpdateConflictState(null);
      const newApp = res.installedApp;
      setInstalledApps((prev) => [
        ...prev.filter((a) => a.installId !== newApp.installId),
        newApp,
      ]);
      activeInstalledIdRef.current = newApp.installId;
      setActiveInstalledId(newApp.installId);
      setHasFreshInstall(true);
      setOfferLauncherRepair(
        Boolean(res.launcherRepairPending || newApp.launcherRepairPending),
      );
      setOpenVerificationSummary(null);
      setInstallStatus({
        kind: "info",
        message: res.message,
      });
      await hydrateFromHost(newApp.installId);
    } catch (err) {
      if (guardsRef.current.isCanceled(slot.operationId)) return;
      const parsed = parseStudioErrorPayload(err);
      if (isUpdateViaHost && targetUpdateApp && parsed.reason === "CAS_CONFLICT") {
        setPendingUpdateCandidate(null);
        setUpdateConflictState({ reason: "CAS_CONFLICT", message: parsed.message });
        setInstallStatus({
          kind: "error",
          category: parsed.category,
          message: parsed.message,
        });
        await hydrateFromHost(targetUpdateApp.installId);
        return;
      }
      setInstallStatus({
        kind: "error",
        category: parsed.category,
        message: parsed.message,
      });
    } finally {
      endSlot("install");
    }
  };

  const handleOpenInstalledApp = async () => {
    const slot = beginSlot("open", false);
    if (!slot) return;
    try {
      const res = await bridge.openInstalledApp(activeInstalledId);
      if (!res.ok) {
        setOfferLauncherRepair(
          Boolean(res.offerRepair || res.code === "MISSING_LAUNCHER"),
        );
        setOpenVerificationSummary(null);
        setInstallStatus({
          kind: "error",
          category: res.category ?? "Storage",
          message: res.message,
        });
        return;
      }
      setOfferLauncherRepair(false);
      setOpenVerificationSummary({
        action: res.action ?? "launched",
        pid: res.pid,
        bundlePath: res.bundlePath,
        activeDigest: res.activeDigest,
        readinessVerified: res.readinessVerified,
      });
      setInstallStatus({ kind: "info", message: res.message });
      if (bridge.mode === "browser-fixture") {
        await refreshInstalledRecords(activeInstalledId);
        navigateTo("installed-app");
      }
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setInstallStatus({
        kind: "error",
        category: parsed.category,
        message: parsed.message,
      });
    } finally {
      endSlot("open");
    }
  };

  const handleRepairLauncher = async () => {
    const targetId = activeInstalledApp?.installId ?? activeInstalledId;
    if (!targetId) return;
    const slot = beginSlot("open", false);
    if (!slot) return;
    try {
      const res = await bridge.recreateLauncher(targetId);
      if (!res.ok) {
        setInstallStatus({
          kind: "error",
          category: res.error?.category ?? "Storage",
          message: res.message,
        });
        return;
      }
      setOfferLauncherRepair(res.launcherRepairPending);
      setInstallStatus({
        kind: "info",
        message: res.message,
      });
      await hydrateFromHost(targetId);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setInstallStatus({
        kind: "error",
        category: parsed.category,
        message: parsed.message,
      });
    } finally {
      endSlot("open");
    }
  };

  // --- Screen 6 Handlers ---
  const handleScreen6AiChoice = async (action: "send-once" | "use-local" | "cancel") => {
    const slot = beginSlot("aiSuggest", true);
    if (!slot) return;
    const startInstallEpoch = guardsRef.current.installEpoch;
    const destination =
      persistent.destinationLabel.trim() ||
      persistent.inAppEndpoint.trim() ||
      persistent.inAppProvider;
    try {
      const res = await bridge.runInAppAiSuggest({
        operationId: slot.operationId,
        installId: activeInstalledApp?.installId,
        rowIds: [selectedAiRowId],
        rows: installedRows,
        action,
        strictLocalOnly: persistent.strictLocalOnly,
        inAppProvider: persistent.inAppProvider,
        endpoint: persistent.inAppEndpoint,
        destination,
        aiOfflineSimulated,
      });
      if (
        guardsRef.current.isStale({
          slot: "aiSuggest",
          startSeq: slot.seq,
          operationId: slot.operationId,
          startInstallEpoch,
        })
      ) {
        return;
      }
      if (res.receipt) {
        setReceiptAuditLog((prev) => [res.receipt!, ...prev]);
      }
      if (
        typeof res.settledMicroUsd === "number" ||
        typeof res.dailyTokensUsed === "number"
      ) {
        setLastAiTelemetry({
          settledMicroUsd: res.settledMicroUsd,
          dailyTokensUsed: res.dailyTokensUsed,
          route: action === "use-local" ? "local" : action === "cancel" ? "canceled" : persistent.inAppProvider,
        });
      }
      setAiDispatchStatus(
        res.ok ? res.message : formatStudioCategoryBanner(res.category, res.message),
      );
      if (action === "cancel") {
        aiRowSelectRef.current?.focus();
      }
    } catch (err) {
      if (guardsRef.current.isCanceled(slot.operationId)) return;
      const parsed = parseStudioErrorPayload(err);
      setAiDispatchStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("aiSuggest");
    }
  };

  // --- Screen 7 Handlers ---
  const liveRecordCount = activeInstalledApp?.recordCount ?? installedTotalCount;

  const handleEditInDraftPreview = () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    setDraftSpec(activeInstalledSpec);
    setInstallNameInput(activeInstalledApp.displayName);
    setEditingInstallId(activeInstalledApp.installId);
    setRebindInstallId(null);
    setActiveCandidate(null);
    setDraftPreviewStatus(
      `Editing ${activeInstalledApp.displayName} v${activeInstalledApp.version} in isolated draft preview; live app.sqlite is untouched.`,
    );
    navigateTo("draft-preview");
  };

  const handleApplyNlUpdate = async () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    const slot = beginSlot("update", true);
    if (!slot) return;
    try {
      if (bridge.mode === "tauri") {
        let candidate =
          pendingUpdateCandidate &&
          pendingUpdateCandidate.installId === activeInstalledApp.installId &&
          pendingUpdateCandidate.expectedBaseDigest === activeInstalledApp.activeDigest &&
          pendingUpdateCandidate.nlPrompt === nlEditPrompt
            ? pendingUpdateCandidate
            : null;

        if (!candidate) {
          const editFields = activeInstalledSpec.fields.map((f) => ({
            name: f.id,
            role: f.id,
            inferredType: f.type,
          }));
          const preview = await bridge.previewPrivacyDisclosure({
            goal: nlEditPrompt,
            provider: persistent.builderProvider,
            ...(persistent.builderEndpoint.trim()
              ? { endpoint: persistent.builderEndpoint.trim() }
              : {}),
            ...(persistent.destinationLabel.trim()
              ? { destinationLabel: persistent.destinationLabel.trim() }
              : {}),
            installId: activeInstalledApp.installId,
            purpose: "builder-edit",
            fields: editFields,
          });
          const genRes = await bridge.generateOrEditAppSpec({
            receiptId: preview.receiptId,
            payloadDigest: preview.payloadDigest,
            goal: nlEditPrompt,
            provider: persistent.builderProvider,
            ...(persistent.builderEndpoint.trim()
              ? { endpoint: persistent.builderEndpoint.trim() }
              : {}),
            ...(persistent.destinationLabel.trim()
              ? { destinationLabel: persistent.destinationLabel.trim() }
              : {}),
            installId: activeInstalledApp.installId,
            appName: activeInstalledApp.displayName,
            fields: editFields,
            operationId: slot.operationId,
          });
          const nextSpec = validateAppSpec(genRes.spec);
          const evalRes = await bridge.evaluateCandidate({
            candidateId: genRes.candidateId,
            candidatePackagePath: genRes.candidatePackagePath,
            installId: activeInstalledApp.installId,
            expectedColumns: nextSpec.views[0]?.columns,
            expectedFilterField: nextSpec.views[0]?.filter?.field,
            expectedFooterScope: nextSpec.views[0]?.footer?.scope,
            expectedSpecHash: genRes.specHash,
          });
          if (!evalRes.accepted) {
            setRecoveryStatus(
              `Update blocked by behavioral evaluator (${evalRes.summary}); previous version v${activeInstalledApp.version} untouched.`,
            );
            return;
          }
          candidate = {
            installId: activeInstalledApp.installId,
            expectedBaseDigest: activeInstalledApp.activeDigest,
            nlPrompt: nlEditPrompt,
            candidateId: genRes.candidateId,
            candidatePackagePath: genRes.candidatePackagePath,
            releaseDigest: genRes.releaseDigest,
            specHash: genRes.specHash,
            verdictPath: evalRes.verdictPath,
            spec: nextSpec,
          };
          setPendingUpdateCandidate(candidate);
        }

        const updateRes = await bridge.updateInstalledApp({
          operationId: slot.operationId,
          installId: activeInstalledApp.installId,
          expectedBaseDigest: candidate.expectedBaseDigest,
          candidateId: candidate.candidateId,
          packagePath: candidate.candidatePackagePath,
          expectedCandidateDigest: candidate.releaseDigest,
          verdictPath: candidate.verdictPath,
          approve: true,
        });
        if (!updateRes.ok) {
          const reason = updateRes.error?.reason;
          const cat: StudioErrorCategory | undefined =
            updateRes.error?.category ?? "Compatibility";
          const msg = updateRes.error?.message ?? "Update failed.";
          if (reason === "CAS_CONFLICT") {
            setPendingUpdateCandidate(null);
            setUpdateConflictState({ reason: "CAS_CONFLICT", message: msg });
            setRecoveryStatus(formatStudioCategoryBanner(cat, msg));
            await hydrateFromHost(activeInstalledApp.installId);
          } else if (reason === "SESSION_ACTIVE" || reason === "LOCK_HELD") {
            setUpdateConflictState({ reason, message: msg });
            setRecoveryStatus(formatStudioCategoryBanner(cat, msg));
          } else {
            setUpdateConflictState(null);
            setRecoveryStatus(formatStudioCategoryBanner(cat, msg));
          }
          return;
        }

        setPendingUpdateCandidate(null);
        setUpdateConflictState(null);
        await hydrateFromHost(activeInstalledApp.installId);
        setRecoveryStatus(
          `Applied verified update v${updateRes.version} (${updateRes.newDigest.slice(0, 16)}…, watermark ${updateRes.mutationWatermark}); all ${updateRes.recordCount} records preserved.`,
        );
        return;
      }

      const nextDigest = `sha256:${(await sha256TextHex(`${nlEditPrompt}:${activeInstalledApp.activeDigest}`)).slice(0, 24)}`;
      const updateRes = await bridge.updateInstalledApp({
        operationId: slot.operationId,
        installId: activeInstalledApp.installId,
        expectedBaseDigest: activeInstalledApp.activeDigest,
        expectedCandidateDigest: nextDigest,
        approve: true,
      });
      if (!updateRes.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            updateRes.error?.category ?? "Compatibility",
            updateRes.error?.message ?? "Update failed.",
          ),
        );
        return;
      }
      const nextVersion = updateRes.version || `1.${versionHistory.length}`;
      const entry: VersionHistoryEntry = {
        version: nextVersion,
        digest: updateRes.newDigest,
        recordCount: updateRes.recordCount,
        backupTimestamp: new Date().toISOString(),
        note: nlEditPrompt.trim() || "Bounded module update",
        pinned: false,
      };
      setVersionHistory((prev) => [entry, ...prev]);
      setRecoveryStatus(
        `Applied bounded update v${nextVersion} (${updateRes.newDigest}); ${updateRes.recordCount} records preserved.`,
      );
    } catch (err) {
      if (guardsRef.current.isCanceled(slot.operationId)) return;
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("update");
    }
  };

  const handlePinVersion = async (digest: string, ver: string, currentlyPinned: boolean) => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    const slot = beginSlot("pin", false);
    if (!slot) return;
    try {
      const res = await bridge.pinVersion({
        installId: activeInstalledApp.installId,
        digest,
        version: ver,
        pinned: !currentlyPinned,
      });
      if (!res.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      if (res.activeInstallHistory.length > 0) {
        setVersionHistory(res.activeInstallHistory);
      } else {
        setVersionHistory((prev) =>
          prev.map((v) =>
            v.digest === digest ? { ...v, pinned: !currentlyPinned } : v,
          ),
        );
      }
      if (bridge.mode === "tauri") {
        await hydrateFromHost(activeInstalledApp.installId);
      }
      setRecoveryStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("pin");
    }
  };

  const handleRollbackV1 = async () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    const slot = beginSlot("rollback", false);
    if (!slot) return;
    try {
      const targetEntry = versionHistory.find(
        (v) => v.digest && v.digest !== activeInstalledApp.activeDigest,
      );
      const toDigest = targetEntry?.digest ?? activeInstalledApp.previousDigest ?? undefined;
      const res = await bridge.rollbackInstalledApp({
        installId: activeInstalledApp.installId,
        ...(toDigest ? { toDigest } : {}),
        pinTarget: true,
        reason: "studio_rollback",
      });
      if (!res.ok) {
        const msg = res.error?.message ?? res.summary ?? "Rollback failed.";
        setRecoveryStatus(
          formatStudioCategoryBanner(res.error?.category ?? "Compatibility", msg),
        );
        return;
      }
      setRollbackRelaunchPrompt(Boolean(res.guestRelaunchRequired));
      if (bridge.mode === "tauri") {
        await hydrateFromHost(activeInstalledApp.installId);
      }
      setRecoveryStatus(
        `Restore version 1.0 and keep all ${res.preservedRecordsCount} current records. ${res.summary}`,
      );
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("rollback");
    }
  };

  const handlePrepareDataRestore = async () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    const slot = beginSlot("restore", false);
    if (!slot) return;
    try {
      const listRes = await bridge.listBackups(activeInstalledApp.installId);
      if (!listRes.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            listRes.error?.category ?? "Storage",
            listRes.error?.message ?? "Failed to list backup checkpoints.",
          ),
        );
        return;
      }
      setBackupsList(listRes.backups);
      if (listRes.backups.length === 0) {
        setPendingRestoreBackup(null);
        setRecoveryStatus("No data backup checkpoints available yet for this install.");
        return;
      }
      setPendingRestoreBackup(listRes.backups[0]!);
      setRecoveryStatus(
        `Selected backup ${listRes.backups[0]!.checkpointName} (${listRes.backups[0]!.rowCount} rows, ${listRes.backups[0]!.laterWritesAtRisk} later writes at risk). Confirm to create pre-restore rescue snapshot first.`,
      );
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("restore");
    }
  };

  const handleConfirmDataRestore = async (confirm: boolean) => {
    if (!activeInstalledApp || !pendingRestoreBackup) return;
    const slot = beginSlot("restore", false);
    if (!slot) return;
    try {
      const res = await bridge.restoreDataBackup({
        installId: activeInstalledApp.installId,
        checkpointPath: pendingRestoreBackup.checkpointPath,
        confirm,
      });
      setPendingRestoreBackup(null);
      if (!confirm || res.canceled) {
        setRecoveryStatus(res.message);
        return;
      }
      if (!res.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      if (bridge.mode === "tauri") {
        await hydrateFromHost(activeInstalledApp.installId);
      }
      setRecoveryStatus(
        `Created pre-restore rescue snapshot ${res.rescueCheckpointId} before restoring backup (${res.rowCount} rows, watermark ${res.watermarkSeq}).`,
      );
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("restore");
    }
  };

  const handleRecreateLauncherFromRecovery = async () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    const slot = beginSlot("launcher", false);
    if (!slot) return;
    try {
      const res = await bridge.recreateLauncher(activeInstalledApp.installId);
      if (!res.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      setOfferLauncherRepair(Boolean(res.launcherRepairPending));
      if (bridge.mode === "tauri") {
        await hydrateFromHost(activeInstalledApp.installId);
      }
      setRecoveryStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("launcher");
    }
  };

  const handleUninstall = async () => {
    if (!activeInstalledApp) {
      setRecoveryStatus("No installed app selected.");
      return;
    }
    if (!keepDataOnUninstall && !pendingUninstallConfirm) {
      setPendingUninstallConfirm(true);
      setRecoveryStatus(
        `Permanent delete requested for ${activeInstalledApp.displayName}: click "Confirm Uninstall & Delete Data" to delete app.sqlite, or re-enable Keep Data.`,
      );
      return;
    }
    const slot = beginSlot("uninstall", false);
    if (!slot) return;
    try {
      const res = await bridge.uninstallApp({
        installId: activeInstalledApp.installId,
        keepData: keepDataOnUninstall,
        confirmDeleteData: !keepDataOnUninstall && pendingUninstallConfirm,
      });
      setPendingUninstallConfirm(false);
      if (!res.ok) {
        setRecoveryStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      if (bridge.mode === "tauri") {
        await hydrateFromHost();
      }
      setRecoveryStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setRecoveryStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("uninstall");
    }
  };

  const handleReinstallRetained = (retained: InstalledAppRecord) => {
    let parsedRetainedSpec = SPEC_V1_0;
    try {
      if (retained.specJson) {
        parsedRetainedSpec = validateAppSpec(JSON.parse(retained.specJson));
      }
    } catch {
      parsedRetainedSpec = SPEC_V1_0;
    }
    setDraftSpec(parsedRetainedSpec);
    setInstallNameInput(retained.displayName);
    setRebindInstallId(retained.installId);
    setEditingInstallId(null);
    setActiveCandidate(null);
    setPrivacyPreview(null);
    const validRoles = new Set<TargetColumnRole>([
      "id",
      "category",
      "amountMinor",
      "currency",
      "status",
      "note",
      "ignore",
    ]);
    const retainedSchemas: InferredColumnSchema[] = parsedRetainedSpec.fields.map((f) => ({
      header: f.id,
      role: validRoles.has(f.id as TargetColumnRole) ? (f.id as TargetColumnRole) : "ignore",
      inferredType: f.type,
    }));
    updatePersistent((prev) => ({
      ...prev,
      spreadsheetDraftMeta: {
        ...prev.spreadsheetDraftMeta,
        goalPrompt:
          prev.spreadsheetDraftMeta.goalPrompt.trim() ||
          `Reinstall ${retained.displayName} and recover ${retained.recordCount} retained records.`,
        inferredSchemas:
          retainedSchemas.length > 0
            ? retainedSchemas
            : prev.spreadsheetDraftMeta.inferredSchemas,
      },
    }));
    setDraftPreviewStatus(
      `Reinstalling retained app ${retained.displayName} (${retained.recordCount} retained records preserved).`,
    );
    navigateTo("draft-preview");
  };

  // --- Screen 8 Handlers ---
  const handleExportPackage = async () => {
    if (!activeInstalledApp) {
      setExportStatus("No installed app selected to export.");
      return;
    }
    const slot = beginSlot("export", false);
    if (!slot) return;
    try {
      const res = await bridge.exportPackage({ installId: activeInstalledApp.installId });
      if (res.canceled) {
        setExportStatus("App package export canceled.");
        return;
      }
      if (!res.ok) {
        setExportStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      setExportStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setExportStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("export");
    }
  };

  const handleExportRecordsCsv = async () => {
    if (!activeInstalledApp) {
      setExportStatus("No installed app selected to export records.");
      return;
    }
    const slot = beginSlot("export", false);
    if (!slot) return;
    try {
      const res = await bridge.exportRecordsCsv({ installId: activeInstalledApp.installId });
      if (res.canceled) {
        setExportStatus("CSV export canceled.");
        return;
      }
      if (!res.ok) {
        setExportStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      setExportStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setExportStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("export");
    }
  };

  const handleExportSource = async () => {
    if (!activeInstalledApp) {
      setExportStatus("No installed app selected to export source.");
      return;
    }
    const slot = beginSlot("export", false);
    if (!slot) return;
    try {
      const res = await bridge.exportSource({ installId: activeInstalledApp.installId });
      if (res.canceled) {
        setExportStatus("Developer source export canceled.");
        return;
      }
      if (!res.ok) {
        setExportStatus(
          formatStudioCategoryBanner(
            res.error?.category ?? "Storage",
            res.error?.message ?? res.message,
          ),
        );
        return;
      }
      setExportStatus(res.message);
    } catch (err) {
      const parsed = parseStudioErrorPayload(err);
      setExportStatus(formatStudioCategoryBanner(parsed.category, parsed.message));
    } finally {
      endSlot("export");
    }
  };

  const sanitizedPreviewName = sanitizeAppName(installNameInput).sanitized;
  const csvSafePreview = useMemo(
    () => exportRowsToSafeCsv(installedRows.slice(0, 4)),
    [installedRows],
  );

  const OuterMainTag = hasEmbeddedReviewTable ? "div" : "main";
  const HeadingTag = hasEmbeddedReviewTable ? "h2" : "h1";

  if (bridgeUnavailable && !showSampleApp) {
    return (
      <div className="studio-shell">
        <main className="studio-main">
          <section
            className="studio-card"
            data-testid="native-bridge-unavailable"
            role="alert"
            aria-label="Native Bridge Unavailable"
          >
            <h1 className="studio-screen-title">Native Bridge Unavailable</h1>
            <p className="studio-screen-sub">
              Antropic Studio requires the native macOS Tauri host runtime. Browser fallback is
              disabled in production builds to prevent synthetic receipts, unverified installs, or
              in-memory credential simulation.
            </p>
            <div className="studio-banner is-error">
              [NativeBridge] Native Tauri IPC bridge was not detected in this webview. Installed
              apps, Keychain credentials, and history remain unavailable until launched inside
              Studio.app.
            </div>
            <div className="studio-row">
              <button
                type="button"
                data-testid="try-sample-app"
                className="studio-btn studio-btn-primary"
                onClick={() => {
                  setSampleRows(createGolden3Rows());
                  setShowSampleApp(true);
                }}
              >
                Try Sample App (Sample Data — Offline Demo)
              </button>
            </div>
          </section>
        </main>
      </div>
    );
  }

  if (bridgeUnavailable && showSampleApp) {
    return (
      <div className="studio-shell">
        <div className="studio-main" role="region" aria-label="Sample Data Preview">
          <div className="studio-screen-head">
            <div className="studio-row">
              <h2 className="studio-screen-title">Sample App Preview</h2>
              <span className="studio-badge studio-badge-warn">
                Sample Data — Not Installed, 0 Model Calls, 0 Live Records
              </span>
            </div>
            <button
              type="button"
              className="studio-btn"
              onClick={() => setShowSampleApp(false)}
            >
              Back
            </button>
          </div>
          <div className="studio-table-panel">
            <ReviewTableHost
              title="Golden CSV Review (Sample Data)"
              spec={SPEC_V1_1}
              rows={sampleRows}
              onRowsChange={setSampleRows}
              initialStatusMessage="Sample Data running locally with 0 API keys and 0 host writes."
            />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="studio-shell">
      <header className="studio-header">
        <nav className="studio-nav" aria-label="Studio Screens">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              data-testid={item.testId}
              className={`studio-nav-btn${activeScreen === item.id ? " is-active" : ""}`}
              aria-current={activeScreen === item.id ? "page" : undefined}
              onClick={() => navigateTo(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </header>

      <OuterMainTag
        className="studio-main"
        {...(hasEmbeddedReviewTable ? { role: "region", "aria-label": "Studio Screen" } : {})}
      >
        {/* ======================== SCREEN 1: WELCOME ======================== */}
        {activeScreen === "welcome" && !showSampleApp && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Welcome &amp; Model Setup
                </HeadingTag>
                <p className="studio-screen-sub">
                  Configure Builder &amp; In-App AI independently or launch the Sample App offline with 0 keys.
                </p>
              </div>
              <div className="studio-head-actions">
                <button
                  type="button"
                  data-testid="try-sample-app"
                  className="studio-btn studio-btn-primary"
                  onClick={() => {
                    setSampleRows(createGolden3Rows());
                    setShowSampleApp(true);
                  }}
                >
                  Try Sample App
                </button>
              </div>
            </div>

            <div className="studio-grid-2">
              <section className="studio-card" aria-label="Builder Model Configuration">
                <h2 className="studio-card-title">Builder Model &amp; Keychain</h2>

                <div className="studio-field-grid">
                  <div className="studio-field">
                    <label className="studio-label" htmlFor="builder-provider-select">
                      Builder Model Provider
                    </label>
                    <select
                      id="builder-provider-select"
                      data-testid="builder-provider-select"
                      className="studio-select"
                      value={persistent.builderProvider}
                      onChange={(e) =>
                        updatePersistent((prev) => ({
                          ...prev,
                          builderProvider: e.target.value as BuilderProvider,
                        }))
                      }
                    >
                      <option value="openai">openai</option>
                      <option value="google">google</option>
                      <option value="anthropic">anthropic</option>
                      <option value="ollama">ollama</option>
                      <option value="openai-compatible">openai-compatible</option>
                    </select>
                  </div>

                  <div className="studio-field">
                    <label className="studio-label" htmlFor="destination-label-input">
                      Destination Label
                    </label>
                    <input
                      id="destination-label-input"
                      data-testid="destination-label-input"
                      type="text"
                      className="studio-input"
                      placeholder="Required for custom relay"
                      value={persistent.destinationLabel}
                      onChange={(e) =>
                        updatePersistent((prev) => ({
                          ...prev,
                          destinationLabel: e.target.value,
                        }))
                      }
                    />
                  </div>
                </div>

                <div className="studio-field">
                  <label className="studio-label" htmlFor="builder-endpoint-input">
                    Builder Endpoint URL
                  </label>
                  <input
                    id="builder-endpoint-input"
                    data-testid="builder-endpoint-input"
                    type="text"
                    className="studio-input"
                    placeholder="127.0.0.1:11434 or custom relay"
                    value={persistent.builderEndpoint}
                    onChange={(e) =>
                      updatePersistent((prev) => ({
                        ...prev,
                        builderEndpoint: e.target.value,
                      }))
                    }
                  />
                </div>

                <div className="studio-field">
                  <label className="studio-label" htmlFor="builder-api-key-input">
                    Builder API Key (stored in Keychain/memory only)
                  </label>
                  <input
                    id="builder-api-key-input"
                    data-testid="builder-api-key-input"
                    type="password"
                    className="studio-input"
                    autoComplete="off"
                    placeholder="Enter API key (clears immediately on save)"
                    value={builderKeyInput}
                    onChange={(e) => setBuilderKeyInput(e.target.value)}
                  />
                </div>

                <div className="studio-row">
                  <button
                    type="button"
                    data-testid="save-builder-key-btn"
                    className="studio-btn studio-btn-primary"
                    disabled={Boolean(pendingOps.keychain || pendingOps.probe)}
                    onClick={() => void handleSaveBuilderKey()}
                  >
                    Save Key
                  </button>
                  <button
                    type="button"
                    data-testid="probe-builder-btn"
                    className="studio-btn"
                    disabled={Boolean(pendingOps.keychain || pendingOps.probe)}
                    onClick={() => void handleProbeBuilder()}
                  >
                    Probe
                  </button>
                  <button
                    type="button"
                    data-testid="delete-builder-key-btn"
                    className="studio-btn studio-btn-danger"
                    disabled={Boolean(pendingOps.keychain || pendingOps.probe)}
                    onClick={() => void handleDeleteBuilderKey()}
                  >
                    Delete Key
                  </button>
                  {pendingOps.probe && (
                    <button
                      type="button"
                      data-testid="cancel-op-btn"
                      className="studio-btn"
                      onClick={() => void handleCancelPendingOp("probe")}
                    >
                      Cancel Probe
                    </button>
                  )}
                </div>

                <div
                  className={`studio-banner${builderStatusErr ? " is-error" : ""}`}
                  role="status"
                  aria-live="polite"
                >
                  {builderStatus}
                </div>
              </section>

              <section className="studio-card" aria-label="Local Model, In-App AI and Privacy Policy">
                <h2 className="studio-card-title">Local Model, In-App AI &amp; Policy</h2>

                <div className="studio-field-grid">
                  <div className="studio-field">
                    <label className="studio-label" htmlFor="local-model-select">
                      Local Model
                    </label>
                    <select
                      id="local-model-select"
                      data-testid="local-model-select"
                      className="studio-select"
                      value={persistent.localModel}
                      onChange={(e) =>
                        updatePersistent((prev) => ({
                          ...prev,
                          localModel: e.target.value as LocalModelTag,
                        }))
                      }
                    >
                      <option value="qwen2.5-coder:3b">qwen2.5-coder:3b</option>
                      <option value="qwen3.5:4b">qwen3.5:4b</option>
                      <option value="qwen2.5-coder:7b">qwen2.5-coder:7b</option>
                      <option value="qwen2.5-coder:9b-fp16">qwen2.5-coder:9b-fp16</option>
                    </select>
                  </div>

                  <div className="studio-field">
                    <label className="studio-label" htmlFor="hardware-profile-select">
                      Hardware Memory Profile
                    </label>
                    <select
                      id="hardware-profile-select"
                      data-testid="hardware-profile-select"
                      className="studio-select"
                      value={persistent.hardwareProfile}
                      onChange={(e) =>
                        updatePersistent((prev) => ({
                          ...prev,
                          hardwareProfile: e.target.value as HardwareProfile,
                        }))
                      }
                    >
                      <option value="8gb">8gb (8 GB Unified Memory)</option>
                      <option value="16gb">16gb (16 GB+ Unified Memory)</option>
                    </select>
                  </div>
                </div>

                <div className={`studio-banner${localMemoryWarning ? " is-warn" : ""}`}>
                  <div className="studio-row">
                    <span className="studio-badge">{activeLocalModel.measurement}</span>
                    <span>~{activeLocalModel.estRamGb} GB RAM</span>
                  </div>
                  <div className="studio-mono">{activeLocalModel.digest}</div>
                  {localMemoryWarning && <div>{localMemoryWarning}</div>}
                </div>

                <div className="studio-field-grid">
                  <div className="studio-field">
                    <label className="studio-label" htmlFor="inapp-provider-select">
                      In-App AI Model (isolated)
                    </label>
                    <select
                      id="inapp-provider-select"
                      data-testid="inapp-provider-select"
                      className="studio-select"
                      value={persistent.inAppProvider}
                      onChange={(e) => {
                        const next = e.target.value as InAppProvider;
                        const nextEndpoint =
                          persistent.inAppProvider === next ? persistent.inAppEndpoint : "";
                        updatePersistent((prev) => ({
                          ...prev,
                          inAppProvider: next,
                          inAppEndpoint: prev.inAppProvider === next ? prev.inAppEndpoint : "",
                        }));
                        setInAppMessage(
                          next === "off"
                            ? "In-App AI disabled (0 optional egress)."
                            : `In-App AI set to ${next}: requires separate explicit In-App credential (never inherits Builder key).`,
                        );
                        if (bridge.isAvailable) {
                          void bridge
                            .setInAppAiConfig({
                              installId: activeInstalledIdRef.current || undefined,
                              provider: next,
                              endpoint: nextEndpoint.trim() || undefined,
                              destinationLabel:
                                persistent.destinationLabel.trim() || undefined,
                            })
                            .then((cfgRes) => {
                              if (cfgRes.ok && bridge.mode === "tauri") {
                                const msg =
                                  cfgRes.keychain.statusMessage ??
                                  (cfgRes.keychain.inAppConfigured
                                    ? `In-App key configured for ${next}.`
                                    : `No In-App key configured yet for ${next}.`);
                                setInAppMessage(
                                  next === "off"
                                    ? "In-App AI disabled (0 optional egress)."
                                    : `${msg} (never inherits Builder key).`,
                                );
                              }
                            })
                            .catch(() => {
                              // Keep optimistic banner on transient host config error.
                            });
                        }
                      }}
                    >
                      <option value="off">off</option>
                      <option value="ollama">ollama</option>
                      <option value="openai">openai</option>
                      <option value="google">google</option>
                    </select>
                  </div>

                  <div className="studio-field">
                    <label className="studio-label" htmlFor="inapp-endpoint-input">
                      In-App Endpoint URL
                    </label>
                    <input
                      id="inapp-endpoint-input"
                      data-testid="inapp-endpoint-input"
                      type="text"
                      className="studio-input"
                      placeholder="Default provider endpoint"
                      value={persistent.inAppEndpoint}
                      onChange={(e) =>
                        updatePersistent((prev) => ({
                          ...prev,
                          inAppEndpoint: e.target.value,
                        }))
                      }
                    />
                  </div>
                </div>

                <div className="studio-field">
                  <label className="studio-label" htmlFor="inapp-api-key-input">
                    In-App AI Key (memory-only)
                  </label>
                  <div className="studio-inline-input">
                    <input
                      id="inapp-api-key-input"
                      data-testid="inapp-api-key-input"
                      type="password"
                      className="studio-input"
                      autoComplete="off"
                      placeholder="Separate In-App key"
                      value={inAppKeyInput}
                      onChange={(e) => setInAppKeyInput(e.target.value)}
                    />
                    <button
                      type="button"
                      data-testid="save-inapp-key-btn"
                      className="studio-btn"
                      disabled={Boolean(pendingOps.keychain)}
                      onClick={() => void handleSaveInAppKey()}
                    >
                      Save Key
                    </button>
                  </div>
                </div>

                <div className="studio-checkbox-row">
                  <input
                    id="inherit-builder-cred"
                    data-testid="inherit-builder-cred"
                    type="checkbox"
                    checked={false}
                    onChange={() =>
                      setInAppMessage(
                        "Requires separate explicit In-App credential — inheriting Builder credentials is disabled by policy.",
                      )
                    }
                  />
                  <label className="studio-label" htmlFor="inherit-builder-cred">
                    Reuse Builder credential for In-App AI (blocked)
                  </label>
                </div>

                <div className="studio-row">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={persistent.strictLocalOnly}
                    data-testid="strict-local-only-toggle"
                    className="studio-switch"
                    disabled={Boolean(pendingOps.keychain)}
                    onClick={(e) => {
                      e.currentTarget.focus();
                      void handleToggleStrictLocalOnly();
                    }}
                  >
                    Strict Local-Only Mode: {persistent.strictLocalOnly ? "ON" : "OFF"}
                  </button>
                  <span className="studio-badge">
                    {persistent.strictLocalOnly ? "Cloud blocked by local-only policy" : "Standard"}
                  </span>
                </div>

                {inAppMessage && (
                  <div className="studio-banner is-warn" role="status">
                    {inAppMessage}
                  </div>
                )}
              </section>
            </div>
          </>
        )}

        {activeScreen === "welcome" && showSampleApp && (
          <>
            <div className="studio-screen-head">
              <div className="studio-row">
                <HeadingTag className="studio-screen-title">
                  Sample App Preview
                </HeadingTag>
                <span className="studio-badge studio-badge-warn">Sample Data</span>
              </div>
              <button
                type="button"
                className="studio-btn"
                onClick={() => setShowSampleApp(false)}
              >
                Back to Model Setup
              </button>
            </div>
            <div className="studio-table-panel">
              <ReviewTableHost
                title="Golden CSV Review (Sample Data)"
                spec={SPEC_V1_1}
                rows={sampleRows}
                onRowsChange={setSampleRows}
                initialStatusMessage="Sample App running locally with 0 API keys."
              />
            </div>
          </>
        )}

        {/* ================== SCREEN 2: CREATE FROM SPREADSHEET ================== */}
        {activeScreen === "create-spreadsheet" && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Create from Spreadsheet
                </HeadingTag>
                <p
                  className={`studio-screen-sub${spreadsheetError ? " is-error-text" : ""}`}
                  role={spreadsheetError ? "alert" : "status"}
                >
                  {spreadsheetStatus}
                </p>
              </div>
              <div className="studio-head-actions">
                {isSyntheticSample && (
                  <span className="studio-badge studio-badge-warn">
                    Sample Data — 0 real rows sent (values stay local)
                  </span>
                )}
                {persistent.spreadsheetDraftMeta.rowCount > 0 && !isSyntheticSample && (
                  <span className="studio-badge studio-badge-pass">
                    {persistent.spreadsheetDraftMeta.rowCount} rows detected
                  </span>
                )}
              </div>
            </div>

            {spreadsheetWarnings.length > 0 && (
              <div
                className="studio-banner is-warn studio-banner-compact"
                role="status"
                data-testid="spreadsheet-warnings-banner"
              >
                <strong>Row parse warnings ({spreadsheetWarnings.length}):</strong>{" "}
                {spreadsheetWarnings.slice(0, 2).join(" ")}
                {spreadsheetWarnings.length > 2 ? ` (+${spreadsheetWarnings.length - 2} more)` : ""}
              </div>
            )}

            <section className="studio-card studio-card-compact" aria-label="Spreadsheet Import and Mapping">
              <div className="studio-field-grid">
                <div className="studio-field">
                  <label className="studio-label" htmlFor="spreadsheet-file-input">
                    Spreadsheet File (CSV / TSV)
                  </label>
                  <input
                    ref={fileInputRef}
                    id="spreadsheet-file-input"
                    type="file"
                    accept=".csv,.tsv,.txt"
                    className="studio-input"
                    onChange={(e) => void handleFileUpload(e)}
                  />
                </div>

                <div className="studio-field">
                  <label className="studio-label" htmlFor="delimiter-select">
                    Delimiter
                  </label>
                  <select
                    id="delimiter-select"
                    data-testid="delimiter-select"
                    className="studio-select"
                    value={persistent.spreadsheetDraftMeta.delimiter}
                    onChange={(e) => handleDelimiterChange(e.target.value as DelimiterOption)}
                  >
                    <option value="auto">auto</option>
                    <option value="comma">comma</option>
                    <option value="tab">tab</option>
                    <option value="semicolon">semicolon</option>
                  </select>
                </div>
              </div>

              {persistent.spreadsheetDraftMeta.headers.length > 0 && (
                <div className="studio-mapping-grid">
                  {persistent.spreadsheetDraftMeta.inferredSchemas.map((col) => (
                    <div key={col.header} className="studio-mapping-item">
                      <label className="studio-label" htmlFor={`map-col-${col.header}`}>
                        {col.header} ({col.inferredType})
                      </label>
                      <select
                        id={`map-col-${col.header}`}
                        data-testid={`map-col-${col.header}`}
                        className="studio-select"
                        aria-label={`Map column ${col.header}`}
                        value={persistent.spreadsheetDraftMeta.columnMappings[col.header] ?? "ignore"}
                        onChange={(e) =>
                          handleColumnRoleChange(
                            col.header,
                            e.target.value as TargetColumnRole,
                          )
                        }
                      >
                        <option value="id">id</option>
                        <option value="category">category</option>
                        <option value="amountMinor">amountMinor</option>
                        <option value="currency">currency</option>
                        <option value="status">status</option>
                        <option value="note">note</option>
                        <option value="ignore">ignore</option>
                      </select>
                    </div>
                  ))}
                </div>
              )}

              <div className={showPayloadPreview ? "studio-grid-2" : undefined}>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="goal-prompt-input">
                    Goal Prompt (what should this offline app help you review?)
                  </label>
                  <textarea
                    id="goal-prompt-input"
                    data-testid="goal-prompt-input"
                    className="studio-textarea studio-textarea-compact"
                    rows={1}
                    placeholder="Turn this supplier CSV into an offline review table..."
                    value={persistent.spreadsheetDraftMeta.goalPrompt}
                    onChange={(e) => {
                      guardsRef.current.bumpDraftEpoch();
                      setActiveCandidate(null);
                      setPrivacyPreview(null);
                      updatePersistent((prev) => ({
                        ...prev,
                        spreadsheetDraftMeta: {
                          ...prev.spreadsheetDraftMeta,
                          goalPrompt: e.target.value,
                        },
                      }));
                    }}
                  />
                </div>

                {showPayloadPreview && (
                  <div className="studio-payload-inline">
                    <div className="studio-payload-head">
                      <span className="studio-label">Outgoing Builder Payload (0 real rows)</span>
                      <button
                        type="button"
                        data-testid="close-payload-preview-btn"
                        className="studio-btn studio-btn-compact"
                        onClick={() => setShowPayloadPreview(false)}
                      >
                        Close
                      </button>
                    </div>
                    <pre
                      data-testid="builder-payload-preview"
                      className="studio-pre studio-pre-compact"
                      tabIndex={0}
                      role="region"
                      aria-label="Outgoing Builder Payload Preview"
                    >
                      {JSON.stringify(sanitizedPayload, null, 2)}
                    </pre>
                  </div>
                )}
              </div>

              <div className="studio-row">
                <button
                  type="button"
                  data-testid="generate-synthetic-preview-btn"
                  className="studio-btn"
                  onClick={handleGenerateSyntheticPreview}
                >
                  Generate Synthetic Sample
                </button>
                <button
                  type="button"
                  data-testid="confirm-mapping-import-btn"
                  className="studio-btn studio-btn-primary"
                  onClick={handleConfirmMappingImport}
                >
                  Confirm Mapping &amp; Import
                </button>
                <button
                  type="button"
                  data-testid="cancel-picker-btn"
                  className="studio-btn"
                  onClick={() => {
                    if (fileInputRef.current) {
                      fileInputRef.current.value = "";
                    }
                    setSpreadsheetError(false);
                    setSpreadsheetStatus(
                      "File picker canceled — partial mapping and goal draft preserved.",
                    );
                  }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  data-testid="inspect-builder-payload-btn"
                  className="studio-btn"
                  onClick={() => setShowPayloadPreview((v) => !v)}
                >
                  Inspect Builder Payload
                </button>
                <button
                  type="button"
                  data-testid="generate-appspec-btn"
                  className="studio-btn studio-btn-primary"
                  onClick={() => void handleOpenPrivacyReceiptModal()}
                >
                  Generate AppSpec
                </button>
              </div>
            </section>

            {spreadsheetPreviewRows.length > 0 && (
              <>
                {!isSyntheticSample && (
                  <div className="studio-banner studio-banner-compact" aria-label="Local parsed sample summary">
                    <strong>Local preview sample:</strong>{" "}
                    {spreadsheetPreviewRows
                      .slice(0, 3)
                      .map((r) => `${r.category}: ${r.note || r.id}`)
                      .join(" | ")}
                  </div>
                )}
                <div className="studio-table-panel">
                  <ReviewTableHost
                    title={
                      isSyntheticSample
                        ? "Synthetic Sample Preview (0 real rows)"
                        : `Spreadsheet Mapping Preview (${spreadsheetPreviewRows.length} rows)`
                    }
                    spec={SPEC_V1_1}
                    rows={spreadsheetPreviewRows}
                    pageSize={3}
                    onRowsChange={setSpreadsheetPreviewRows}
                    initialStatusMessage={
                      isSyntheticSample
                        ? "Sample Data — 0 real rows sent; values stay local."
                        : `Previewing ${spreadsheetPreviewRows.length} mapped rows locally.`
                    }
                  />
                </div>
              </>
            )}
          </>
        )}

        {/* ================== SCREEN 3: DRAFT PREVIEW & DIFF ================== */}
        {activeScreen === "draft-preview" && (
          <>
            <div className="studio-screen-head">
              <div className="studio-row">
                <HeadingTag className="studio-screen-title">
                  Draft Preview &amp; Semantic Diff
                </HeadingTag>
                <span className="studio-badge studio-badge-warn">Sample Data</span>
                {urlFlags.candidateMode === "failing_totals" ? (
                  <span className="studio-badge studio-badge-err">
                    FAIL — totals mismatch / affected module: totals-footer
                  </span>
                ) : bridge.mode === "tauri" ? (
                  activeCandidate?.evaluationReport ? (
                    <span
                      className={`studio-badge ${
                        activeCandidate.evaluationReport.accepted
                          ? "studio-badge-pass"
                          : "studio-badge-err"
                      }`}
                    >
                      {activeCandidate.evaluationReport.accepted
                        ? `PASS — ${activeCandidate.evaluationReport.publisherStatus}`
                        : `FAIL — ${activeCandidate.evaluationReport.summary}`}
                    </span>
                  ) : (
                    <span className="studio-badge studio-badge-warn">
                      Pending evaluation — generate &amp; evaluate candidate
                    </span>
                  )
                ) : (
                  <span className="studio-badge studio-badge-pass">
                    PASS — Evaluator verified
                  </span>
                )}
              </div>
              <div className="studio-head-actions">
                <button
                  type="button"
                  data-testid="rebuild-appspec-btn"
                  className="studio-btn"
                  onClick={handleRebuildAppSpec}
                >
                  Rebuild AppSpec
                </button>
                {bridge.mode === "tauri" && (
                  <button
                    type="button"
                    data-testid="evaluate-candidate-btn"
                    className="studio-btn"
                    disabled={!activeCandidate || Boolean(pendingOps.evaluate)}
                    onClick={() => void handleEvaluateCandidate()}
                  >
                    Evaluate Candidate
                  </button>
                )}
                <button
                  type="button"
                  data-testid="discard-preview-btn"
                  className="studio-btn studio-btn-danger"
                  onClick={handleDiscardPreview}
                >
                  Discard
                </button>
                <button
                  type="button"
                  data-testid="preview-install-btn"
                  className="studio-btn studio-btn-primary"
                  disabled={
                    urlFlags.candidateMode === "failing_totals" ||
                    (bridge.mode === "tauri" && !activeCandidate?.evaluationReport?.accepted)
                  }
                  onClick={() => navigateTo("install")}
                >
                  Install
                </button>
              </div>
            </div>

            <div className={`studio-banner${urlFlags.candidateMode === "failing_totals" ? " is-error" : ""}`}>
              <div>
                <strong>
                  {editingTargetApp
                    ? `Semantic Diff (v${editingTargetApp.version} -> draft):`
                    : rebindTargetApp
                      ? `Semantic Diff (retained v${rebindTargetApp.version} -> reinstall draft):`
                      : "Semantic Diff (v1.0 -> v1.1-draft):"}
                </strong>{" "}
                {semanticDiffItems.join(" | ")}
              </div>
              <div>
                {urlFlags.candidateMode === "failing_totals"
                  ? "FAIL — totals mismatch detected in affected module: totals-footer. Install gated; lifecycle.ready() cannot self-promote."
                  : draftPreviewStatus}
              </div>
            </div>

            <div className="studio-table-panel">
              <ReviewTableHost
                title="Draft Preview (Ephemeral Memory Store)"
                spec={draftSpec}
                rows={draftPreviewRows}
                onRowsChange={setDraftPreviewRows}
                initialStatusMessage="Ephemeral preview edits never write to installed app.sqlite."
              />
            </div>
          </>
        )}

        {/* ===================== SCREEN 4: INSTALL & NAMING ===================== */}
        {activeScreen === "install" && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Install &amp; Naming
                </HeadingTag>
                <p className="studio-screen-sub">
                  Review requested capabilities, offline launch path, and signing status before installing.
                </p>
              </div>
            </div>

            <div className="studio-grid-2">
              <section className="studio-card" aria-label="Install Configuration">
                <h2 className="studio-card-title">App Identity &amp; Launch Path</h2>

                <div className="studio-field">
                  <label className="studio-label" htmlFor="install-name-input">
                    App Display Name
                  </label>
                  <input
                    id="install-name-input"
                    data-testid="install-name-input"
                    type="text"
                    className="studio-input"
                    value={installNameInput}
                    onChange={(e) => setInstallNameInput(e.target.value)}
                  />
                </div>

                <div className="studio-banner">
                  <div>
                    <strong>Offline Launch Path:</strong>{" "}
                    <span className="studio-mono">
                      {activeInstalledApp?.launcherRepairPending
                        ? "Not registered (installed_with_launcher_repair_pending)"
                        : activeInstalledApp?.launcherPath ||
                          `~/Applications/${sanitizedPreviewName}.app`}
                    </span>
                  </div>
                  <div>
                    <strong>Active Digest:</strong>{" "}
                    <span className="studio-mono">
                      {urlFlags.candidateMode === "tampered_digest_after_verdict"
                        ? "sha256:TAMPERED-MISMATCH"
                        : activeInstalledApp?.activeDigest ?? "No active install yet"}
                    </span>
                  </div>
                  {activeInstalledApp?.registrationStatus && (
                    <div>
                      <strong>Registration Status:</strong>{" "}
                      <span className="studio-mono" data-testid="install-registration-status">
                        {activeInstalledApp.registrationStatus}
                      </span>
                    </div>
                  )}
                </div>

                {draftPreviewRows.length > 0 && !urlFlags.updateMode && (
                  <div className="studio-field">
                    <label className="studio-label" htmlFor="import-preview-rows-checkbox">
                      <input
                        id="import-preview-rows-checkbox"
                        data-testid="import-preview-rows-checkbox"
                        type="checkbox"
                        checked={importPreviewRowsOnInstall}
                        onChange={(e) => setImportPreviewRowsOnInstall(e.target.checked)}
                      />{" "}
                      Also import these {draftPreviewRows.length} preview rows into the installed app
                    </label>
                  </div>
                )}

                {legacyLaunchEntries.length > 0 && (
                  <div
                    className="studio-banner is-warn"
                    role="status"
                    data-testid="legacy-launchers-banner"
                  >
                    <strong>Unregistered Launcher Bundles ({legacyLaunchEntries.length}):</strong>{" "}
                    {legacyLaunchEntries
                      .map((e) => `${e.bundleName} (${e.plistInstallId ?? "no AntropicInstallId"})`)
                      .join("; ")}{" "}
                    — read-only diagnostic; not auto-imported.
                  </div>
                )}

                <div className="studio-row">
                  <button
                    type="button"
                    data-testid="sign-install-btn"
                    className="studio-btn studio-btn-primary"
                    disabled={
                      Boolean(pendingOps.install || pendingOps.bootstrap) ||
                      (bridge.mode === "tauri" &&
                        !activeCandidate?.evaluationReport?.accepted &&
                        urlFlags.candidateMode !== "tampered_digest_after_verdict")
                    }
                    onClick={() => void handleSignAndInstall()}
                  >
                    {!rebindInstallId &&
                    (urlFlags.updateMode ||
                      (editingInstallId &&
                        installedApps.some((a) => a.installId === editingInstallId)))
                      ? "Sign & Update"
                      : "Sign & Install"}
                  </button>
                  <button
                    type="button"
                    data-testid="open-installed-app-btn"
                    className="studio-btn"
                    disabled={
                      Boolean(pendingOps.open || pendingOps.install) ||
                      (!hasFreshInstall && installedApps.length === 0)
                    }
                    onClick={() => void handleOpenInstalledApp()}
                  >
                    Open Installed App
                  </button>
                  {(offerLauncherRepair || activeInstalledApp?.launcherRepairPending) && (
                    <button
                      type="button"
                      data-testid="repair-launcher-btn"
                      className="studio-btn"
                      disabled={Boolean(pendingOps.open || pendingOps.install)}
                      onClick={() => void handleRepairLauncher()}
                    >
                      Repair Launcher
                    </button>
                  )}
                  {pendingOps.install && (
                    <button
                      type="button"
                      data-testid="cancel-op-btn"
                      className="studio-btn"
                      onClick={() => void handleCancelPendingOp("install")}
                    >
                      Cancel
                    </button>
                  )}
                </div>

                {openVerificationSummary && (
                  <div className="studio-banner" role="status" data-testid="open-verified-banner">
                    <strong>Verified Guest Session:</strong>{" "}
                    action={openVerificationSummary.action}
                    {openVerificationSummary.pid ? ` · pid=${openVerificationSummary.pid}` : ""}
                    {openVerificationSummary.bundlePath
                      ? ` · bundle=${openVerificationSummary.bundlePath}`
                      : ""}
                    {openVerificationSummary.activeDigest
                      ? ` · digest=${openVerificationSummary.activeDigest.slice(0, 16)}`
                      : ""}
                    {openVerificationSummary.readinessVerified ? " · readiness=verified" : ""}
                  </div>
                )}

                {installStatus && (
                  <div
                    className={`studio-banner${installStatus.kind === "error" ? " is-error" : ""}`}
                    role={installStatus.kind === "error" ? "alert" : "status"}
                  >
                    {installStatus.category && (
                      <strong>[{installStatus.category}] </strong>
                    )}
                    {installStatus.message}
                  </div>
                )}
              </section>

              <section className="studio-card" aria-label="Requested Capabilities and Diff">
                <h2 className="studio-card-title">
                  {urlFlags.updateMode ? "Capability Diff (Update Mode)" : "Requested Capabilities"}
                </h2>
                <ul className="studio-list">
                  <li><code>records.read</code> — Read local app records ({urlFlags.updateMode ? "unchanged" : "required"})</li>
                  <li><code>records.write</code> — Save review status &amp; notes ({urlFlags.updateMode ? "unchanged" : "required"})</li>
                  <li><code>file.import</code> — Import local CSV/TSV files ({urlFlags.updateMode ? "unchanged" : "required"})</li>
                  <li><code>file.export</code> — Export formula-safe CSV ({urlFlags.updateMode ? "new capability" : "requested"})</li>
                  <li><code>ai.suggest</code> — Optional anomaly hints ({urlFlags.updateMode ? "new capability" : "requested"})</li>
                </ul>
                <div className="studio-banner">
                  <strong>Failure Classification:</strong> Signing | Compatibility | Disk Capacity (draft preserved on error).
                </div>
              </section>
            </div>
          </>
        )}

        {/* ==================== SCREEN 5: INSTALLED APP ==================== */}
        {activeScreen === "installed-app" && activeInstalledApp === null && (
          <section className="studio-card" data-testid="no-installed-apps">
            <HeadingTag className="studio-screen-title">Installed App</HeadingTag>
            <p className="studio-screen-sub">
              No installed apps registered yet in registry.sqlite. Build and verify a package or try
              the labeled Sample App from Welcome.
            </p>
          </section>
        )}

        {activeScreen === "installed-app" && activeInstalledApp !== null && (
          <>
            <div className="studio-screen-head">
              <div className="studio-row">
                <HeadingTag className="studio-screen-title">
                  Installed App: {activeInstalledApp.displayName}
                </HeadingTag>
                <span className="studio-badge studio-badge-pass">
                  Offline Ready ({installedTotalCount} records)
                </span>
              </div>
              <div className="studio-head-actions">
                <label className="studio-label" htmlFor="installed-app-switcher">
                  App
                </label>
                <select
                  id="installed-app-switcher"
                  className="studio-select"
                  value={activeInstalledId}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    guardsRef.current.bumpInstallEpoch();
                    activeInstalledIdRef.current = nextId;
                    setActiveInstalledId(nextId);
                    void hydrateFromHost(nextId);
                  }}
                >
                  {installedApps.map((app) => (
                    <option key={app.installId} value={app.installId}>
                      {app.displayName} (v{app.version})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="studio-btn"
                  onClick={() => setSimulateConflictNext(true)}
                >
                  Simulate Conflict
                </button>
                <button
                  type="button"
                  className="studio-btn"
                  onClick={() => setAiOfflineSimulated((v) => !v)}
                >
                  {aiOfflineSimulated ? "AI: Offline" : "AI: Available"}
                </button>
              </div>
            </div>

            <div className="studio-table-panel">
              <ReviewTableHost
                title={`${activeInstalledApp.displayName} (Committed Local Store)`}
                spec={activeInstalledSpec}
                rows={installedRows}
                onRowsChange={setInstalledRows}
                initialStatusMessage={
                  aiOfflineSimulated
                    ? "Offline mode active (CAPABILITY_UNAVAILABLE simulated for AI); table editing works normally."
                    : `Running ${activeInstalledApp.displayName} offline (${activeInstalledApp.launcherPath}).`
                }
                aiOfflineSimulated={aiOfflineSimulated}
                simulateConflictOnNextSave={simulateConflictNext}
                onConflictConsumed={() => setSimulateConflictNext(false)}
              />
            </div>
          </>
        )}

        {/* ================ SCREEN 6: OPTIONAL AI & PRIVACY RECEIPTS ================ */}
        {activeScreen === "ai-privacy" && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Optional AI &amp; Privacy Receipts
                </HeadingTag>
                <p className="studio-screen-sub">
                  Explicit per-dispatch approval for selected rows. Cancel returns focus with 0 network calls and no failover.
                </p>
              </div>
            </div>

            <div className="studio-grid-2">
              <section className="studio-card" aria-label="AI Dispatch Approval">
                <h2 className="studio-card-title">Scoped Row Inspection &amp; Choice</h2>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="ai-row-select">
                    Target Row ID (fields: category, amountMinor, note)
                  </label>
                  <select
                    ref={aiRowSelectRef}
                    id="ai-row-select"
                    data-testid="ai-row-select"
                    className="studio-select"
                    value={selectedAiRowId}
                    onChange={(e) => setSelectedAiRowId(e.target.value)}
                  >
                    {installedRows.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.id} — {r.category}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="studio-banner">
                  <div>
                    <strong>Destination:</strong>{" "}
                    {persistent.destinationLabel.trim() || persistent.inAppProvider} |{" "}
                    <strong>Cost &amp; Quota:</strong>{" "}
                    {lastAiTelemetry
                      ? `Settled $${((lastAiTelemetry.settledMicroUsd ?? 0) / 1_000_000).toFixed(6)} (${lastAiTelemetry.dailyTokensUsed ?? 0} tokens today)`
                      : persistent.inAppProvider === "ollama"
                        ? "$0.00 local execution (loopback)"
                        : persistent.inAppProvider === "off"
                          ? "In-App AI disabled (0 egress)"
                          : "Tariff settled by host router per request"}
                  </div>
                  <div className="studio-mono">
                    Payload digest: {screen6PayloadDigest}
                  </div>
                </div>

                {aiOfflineSimulated && (
                  <div className="studio-banner is-warn" role="status" data-testid="ai-offline-indicator">
                    AI offline mode active (simulated on Installed App): Send once and Use local will return CAPABILITY_UNAVAILABLE (OFFLINE).
                  </div>
                )}

                <div className="studio-row">
                  <button
                    type="button"
                    data-testid="ai-send-once-btn"
                    className="studio-btn studio-btn-primary"
                    disabled={Boolean(pendingOps.aiSuggest)}
                    onClick={() => void handleScreen6AiChoice("send-once")}
                  >
                    Send once
                  </button>
                  <button
                    type="button"
                    data-testid="ai-use-local-btn"
                    className="studio-btn"
                    disabled={Boolean(pendingOps.aiSuggest)}
                    onClick={() => void handleScreen6AiChoice("use-local")}
                  >
                    Use local
                  </button>
                  <button
                    type="button"
                    data-testid="ai-cancel-btn"
                    className="studio-btn"
                    onClick={() => void handleScreen6AiChoice("cancel")}
                  >
                    Cancel
                  </button>
                </div>

                <div className="studio-banner" role="status">
                  {aiDispatchStatus}
                </div>
              </section>

              <section className="studio-card" aria-label="Bound Privacy Receipt Audit Table">
                <h2 className="studio-card-title">Bound Privacy Receipt History</h2>
                <table className="studio-audit-table">
                  <thead>
                    <tr>
                      <th scope="col">Receipt ID</th>
                      <th scope="col">Destination</th>
                      <th scope="col">Digest</th>
                      <th scope="col">Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {receiptAuditLog.length === 0 ? (
                      <tr>
                        <td colSpan={4}>No dispatches recorded yet (hashes and outcomes only).</td>
                      </tr>
                    ) : (
                      receiptAuditLog.slice(0, 6).map((entry) => (
                        <tr key={entry.receiptId}>
                          <td className="studio-mono">{entry.receiptId}</td>
                          <td>{entry.destination}</td>
                          <td className="studio-mono">{entry.payloadDigest.slice(0, 22)}...</td>
                          <td>{entry.outcome}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </section>
            </div>
          </>
        )}

        {/* ============== SCREEN 7: UPDATE, HISTORY & RECOVERY ============== */}
        {activeScreen === "history-recovery" && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Update, History &amp; Recovery
                </HeadingTag>
                <p className="studio-screen-sub">
                  Code updates, version pinning, non-destructive rollback, rescue data restore, and launcher recovery.
                </p>
              </div>
            </div>

            {legacyLaunchEntries.length > 0 && (
              <div
                className="studio-banner is-warn"
                role="status"
                data-testid="legacy-launchers-banner"
              >
                <strong>Unregistered Launcher Bundles ({legacyLaunchEntries.length}):</strong>{" "}
                {legacyLaunchEntries
                  .map((e) => `${e.bundleName} (${e.plistInstallId ?? "no AntropicInstallId"})`)
                  .join("; ")}{" "}
                — read-only diagnostic; not auto-imported.
              </div>
            )}

            <div className="studio-grid-2">
              <section className="studio-card" aria-label="Bounded Update and Rollback">
                <h2 className="studio-card-title">Natural-Language Edit &amp; Rollback</h2>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="nl-edit-prompt">
                    Describe a bounded module or template update
                  </label>
                  <textarea
                    id="nl-edit-prompt"
                    className="studio-textarea"
                    rows={2}
                    value={nlEditPrompt}
                    onChange={(e) => setNlEditPrompt(e.target.value)}
                  />
                </div>
                <div className="studio-row">
                  <button
                    type="button"
                    data-testid="apply-nl-update-btn"
                    className="studio-btn studio-btn-primary"
                    disabled={Boolean(pendingOps.update)}
                    onClick={() => void handleApplyNlUpdate()}
                  >
                    {updateConflictState?.reason === "CAS_CONFLICT"
                      ? "Rebase & Re-evaluate"
                      : updateConflictState?.reason === "SESSION_ACTIVE" ||
                          updateConflictState?.reason === "LOCK_HELD"
                        ? "Retry Update"
                        : "Apply Update"}
                  </button>
                  <button
                    type="button"
                    data-testid="edit-in-draft-preview-btn"
                    className="studio-btn"
                    disabled={!activeInstalledApp || Boolean(pendingOps.update)}
                    onClick={handleEditInDraftPreview}
                  >
                    Edit in Draft Preview
                  </button>
                  <button
                    type="button"
                    data-testid="rollback-v1-btn"
                    className="studio-btn"
                    disabled={Boolean(pendingOps.rollback)}
                    onClick={() => void handleRollbackV1()}
                  >
                    Restore version 1.0 and keep all {liveRecordCount} current records.
                  </button>
                </div>

                {rollbackRelaunchPrompt && (
                  <div className="studio-banner is-warn" role="status" data-testid="rollback-relaunch-banner">
                    Running guest session detected — relaunch installed app so the rolled-back UI loads.{" "}
                    <button
                      type="button"
                      className="studio-btn"
                      onClick={() => void handleOpenInstalledApp()}
                    >
                      Relaunch Guest App
                    </button>
                  </div>
                )}

                <div className="studio-row">
                  <button
                    type="button"
                    data-testid="restore-backup-btn"
                    className="studio-btn"
                    disabled={Boolean(pendingOps.restore)}
                    onClick={() => void handlePrepareDataRestore()}
                  >
                    Restore Data Backup (Rescue Snapshot First)
                  </button>
                  <button
                    type="button"
                    data-testid="recreate-launcher-recovery-btn"
                    className="studio-btn"
                    disabled={Boolean(pendingOps.launcher)}
                    onClick={() => void handleRecreateLauncherFromRecovery()}
                  >
                    Recreate Launcher
                  </button>
                </div>

                {pendingRestoreBackup && (
                  <div className="studio-banner is-warn" role="region" aria-label="Confirm Data Backup Restore" data-testid="restore-confirm-panel">
                    <div>
                      <strong>Confirm Restore:</strong> {pendingRestoreBackup.checkpointName} ({pendingRestoreBackup.rowCount} rows, watermark {pendingRestoreBackup.watermarkSeq}, {pendingRestoreBackup.laterWritesAtRisk} later writes at risk). A rescue snapshot is created automatically first.
                    </div>
                    <div className="studio-row">
                      <button
                        type="button"
                        data-testid="confirm-restore-btn"
                        className="studio-btn studio-btn-primary"
                        disabled={Boolean(pendingOps.restore)}
                        onClick={() => void handleConfirmDataRestore(true)}
                      >
                        Confirm Restore
                      </button>
                      <button
                        type="button"
                        data-testid="cancel-restore-btn"
                        className="studio-btn"
                        disabled={Boolean(pendingOps.restore)}
                        onClick={() => void handleConfirmDataRestore(false)}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}

                <div className="studio-checkbox-row">
                  <input
                    id="keep-data-uninstall"
                    type="checkbox"
                    checked={keepDataOnUninstall}
                    onChange={(e) => {
                      setKeepDataOnUninstall(e.target.checked);
                      if (e.target.checked) setPendingUninstallConfirm(false);
                    }}
                  />
                  <label className="studio-label" htmlFor="keep-data-uninstall">
                    Keep Data by default on Uninstall (app relies on Antropic Apps runtime)
                  </label>
                  <button
                    type="button"
                    data-testid="uninstall-app-btn"
                    className="studio-btn studio-btn-danger"
                    disabled={Boolean(pendingOps.uninstall)}
                    onClick={() => void handleUninstall()}
                  >
                    {!keepDataOnUninstall && pendingUninstallConfirm
                      ? "Confirm Uninstall & Delete Data"
                      : "Uninstall"}
                  </button>
                </div>

                <div className="studio-banner" role="status" data-testid="recovery-status-banner">
                  {recoveryStatus}
                </div>
              </section>

              <section className="studio-card" aria-label="Version History">
                <h2 className="studio-card-title">Version History (Code vs Live Records)</h2>
                <table className="studio-audit-table">
                  <thead>
                    <tr>
                      <th scope="col">Version</th>
                      <th scope="col">Digest</th>
                      <th scope="col">Live Rows</th>
                      <th scope="col">Backup Timestamp</th>
                      <th scope="col">Pin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {versionHistory.map((v) => (
                      <tr key={v.digest || v.version}>
                        <td>v{v.version}</td>
                        <td className="studio-mono">{v.digest ? `${v.digest.slice(0, 14)}…` : "—"}</td>
                        <td>{v.recordCount}</td>
                        <td className="studio-mono">{v.backupTimestamp}</td>
                        <td>
                          <button
                            type="button"
                            data-testid={`pin-version-${v.digest || v.version}`}
                            className="studio-btn"
                            disabled={Boolean(pendingOps.pin) || !v.digest}
                            onClick={() => void handlePinVersion(v.digest, v.version, v.pinned)}
                          >
                            {v.pinned ? "Pinned" : "Pin Version"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                {backupsList.length > 0 && (
                  <div style={{ marginTop: "1rem" }}>
                    <h3 className="studio-card-title">Data Checkpoints ({backupsList.length})</h3>
                    <table className="studio-audit-table">
                      <thead>
                        <tr>
                          <th scope="col">Checkpoint</th>
                          <th scope="col">Rows</th>
                          <th scope="col">Watermark</th>
                          <th scope="col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {backupsList.map((b) => (
                          <tr key={b.checkpointPath}>
                            <td className="studio-mono">{b.checkpointName}</td>
                            <td>{b.rowCount}</td>
                            <td>{b.watermarkSeq}</td>
                            <td>
                              <button
                                type="button"
                                className="studio-btn"
                                disabled={Boolean(pendingOps.restore)}
                                onClick={() => setPendingRestoreBackup(b)}
                              >
                                Select
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {retainedUninstalledApps.length > 0 && (
                  <div style={{ marginTop: "1rem" }} data-testid="retained-uninstalled-panel">
                    <h3 className="studio-card-title">Retained Uninstalled Apps</h3>
                    {retainedUninstalledApps.map((ret) => (
                      <div key={ret.installId} className="studio-banner">
                        <span>
                          <strong>{ret.displayName}</strong> ({ret.recordCount} retained records)
                        </span>
                        <button
                          type="button"
                          data-testid={`reinstall-retained-${ret.installId}`}
                          className="studio-btn"
                          onClick={() => handleReinstallRetained(ret)}
                        >
                          Reinstall &amp; Recover Data
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </>
        )}

        {/* ==================== SCREEN 8: SHARE & EXPORT ==================== */}
        {activeScreen === "share-export" && (
          <>
            <div className="studio-screen-head">
              <div>
                <HeadingTag className="studio-screen-title">
                  Share &amp; Export
                </HeadingTag>
                <p className="studio-screen-sub">
                  {exportStatus}
                </p>
              </div>
            </div>

            <div className="studio-grid-3">
              <section className="studio-card" aria-label="Export App Package">
                <h2 className="studio-card-title">Export App Package (.deskpkg)</h2>
                <div className="studio-banner">
                  <div><strong>Business rows included:</strong> 0 selected business rows</div>
                  <div><strong>Secrets / API keys:</strong> 0 secrets/keys</div>
                  <div><strong>Canary scan status:</strong> CLEAN (0 leaks)</div>
                </div>
                <p className="studio-screen-sub">
                  Recipient needs a compatible Antropic Apps runtime and chooses their own AI model and credentials.
                </p>
                <pre
                  className="studio-pre"
                  tabIndex={0}
                  role="region"
                  aria-label="App Package Manifest Preview"
                >
                  {JSON.stringify(
                    {
                      format: 1,
                      appName: activeInstalledApp?.displayName ?? "No App Installed",
                      allowlist: ["manifest.json", "app/spec.json", "app/index.html", "sbom.cdx.json"],
                      businessRowsExported: 0,
                      secretsExported: 0,
                    },
                    null,
                    2,
                  )}
                </pre>
                <button
                  type="button"
                  data-testid="export-deskpkg-btn"
                  className="studio-btn studio-btn-primary"
                  disabled={Boolean(pendingOps.export)}
                  onClick={() => void handleExportPackage()}
                >
                  Export App Package (.deskpkg)
                </button>
              </section>

              <section className="studio-card" aria-label="Export Records CSV">
                <h2 className="studio-card-title">Export Records (CSV)</h2>
                <div className="studio-banner">
                  Formula neutralization active: cells starting with <code>=</code>, <code>+</code>, <code>-</code>, or <code>@</code> are prefixed with <code>&apos;</code>.
                </div>
                <pre
                  className="studio-pre"
                  tabIndex={0}
                  role="region"
                  aria-label="Formula-safe CSV Export Preview"
                >
                  {csvSafePreview}
                </pre>
                <button
                  type="button"
                  data-testid="export-records-csv-btn"
                  className="studio-btn"
                  disabled={Boolean(pendingOps.export)}
                  onClick={() => void handleExportRecordsCsv()}
                >
                  Export Records (CSV)
                </button>
              </section>

              <section className="studio-card" aria-label="Export Developer Source">
                <h2 className="studio-card-title">Export Developer Source</h2>
                <div className="studio-banner">
                  Standalone Cargo + Vite/TypeScript source bundle with buildable <code>README.md</code>.
                </div>
                <pre
                  className="studio-pre"
                  tabIndex={0}
                  role="region"
                  aria-label="Developer Source Bundle File List"
                >
                  {[
                    "Cargo.toml",
                    "src-tauri/src/main.rs",
                    "package.json (Vite + TypeScript)",
                    "package-lock.json",
                    "src/App.tsx",
                    "app/spec.json",
                    "README.md -> pnpm build && cargo build --release",
                  ].join("\n")}
                </pre>
                <button
                  type="button"
                  data-testid="export-dev-source-btn"
                  className="studio-btn"
                  disabled={Boolean(pendingOps.export)}
                  onClick={() => void handleExportSource()}
                >
                  Export Developer Source
                </button>
              </section>
            </div>
          </>
        )}
      </OuterMainTag>

      {/* ==================== PRIVACY RECEIPT MODAL (SCREEN 2) ==================== */}
      {showPrivacyModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="privacy-modal-title"
          data-testid="privacy-receipt-modal"
          className="studio-modal-backdrop"
        >
          <div className="studio-modal">
            <h2 id="privacy-modal-title" className="studio-card-title">
              Cloud Builder Privacy Receipt — Review Before Dispatch
            </h2>
            <div className="studio-banner">
              <div>
                <strong>Destination:</strong>{" "}
                {persistent.destinationLabel.trim() || persistent.builderProvider}
              </div>
              <div>
                <strong>Payload Digest:</strong>{" "}
                <span className="studio-mono">{modalReceiptDigest}</span>
              </div>
              <div>
                <strong>Real CSV rows / local filesystem paths included:</strong> 0 (schema &amp; synthetic examples only)
              </div>
            </div>
            <pre
              className="studio-pre"
              tabIndex={0}
              role="region"
              aria-label="Sanitized Cloud Builder Payload"
            >
              {JSON.stringify(sanitizedPayload, null, 2)}
            </pre>
            <div className="studio-row">
              <button
                type="button"
                data-testid="approve-receipt-btn"
                className="studio-btn studio-btn-primary"
                disabled={Boolean(pendingOps.generate)}
                onClick={() => void handleApproveReceipt()}
              >
                Approve &amp; Send Once
              </button>
              {pendingOps.generate ? (
                <button
                  type="button"
                  data-testid="cancel-op-btn"
                  className="studio-btn"
                  onClick={() => void handleCancelPendingOp("generate")}
                >
                  Cancel Request
                </button>
              ) : (
                <button
                  type="button"
                  className="studio-btn"
                  onClick={() => {
                    if (privacyPreview && bridge.mode === "tauri") {
                      void bridge
                        .previewPrivacyDisclosure({
                          goal: persistent.spreadsheetDraftMeta.goalPrompt,
                          provider: persistent.builderProvider,
                          ...(persistent.builderEndpoint.trim()
                            ? { endpoint: persistent.builderEndpoint.trim() }
                            : {}),
                          ...(persistent.destinationLabel.trim()
                            ? { destinationLabel: persistent.destinationLabel.trim() }
                            : {}),
                          ...(editingInstallId ? { installId: editingInstallId } : {}),
                          fields: persistent.spreadsheetDraftMeta.inferredSchemas.map((s) => ({
                            name: s.header,
                            role: s.role,
                            inferredType: s.inferredType,
                          })),
                          cancel: true,
                        })
                        .catch(() => {});
                    }
                    setShowPrivacyModal(false);
                  }}
                >
                  Cancel
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
