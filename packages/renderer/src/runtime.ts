import {
  AppSpecValidationError,
  parseAndValidateAppSpec,
  validateAppSpec,
  type AppSpecV1,
} from "@antropic/app-spec";
import {
  createOperationId,
  mountReviewTable,
  type AiSuggestionState,
  type ConflictState,
  type ReviewTableController,
  type ReviewTableState,
  type RowDraft,
  type StatusBannerState,
  type TotalsInput,
} from "@antropic/component-registry";
import {
  DesktopHostValidationError,
  MAX_LIST_LIMIT,
  getDesktopHost,
  validateDesktopHostError,
  type DesktopHostError,
  type DesktopHostV1,
  type HostWindowLike,
  type Page,
  type ReviewPatch,
  type Row,
} from "@antropic/sdk";

export type GuestWindowLike = HostWindowLike & {
  __ANTROPIC_APP_SPEC__?: unknown;
  __ANTROPIC_APP_TITLE__?: unknown;
  __ANTROPIC_VIEW_PREFS__?: Record<string, unknown>;
  localStorage?: Storage;
  addEventListener?: (type: string, listener: EventListenerOrEventListenerObject) => void;
  removeEventListener?: (type: string, listener: EventListenerOrEventListenerObject) => void;
  dispatchEvent?: (event: Event) => boolean;
  document?: Document;
  fetch?: typeof fetch;
};

export type GuestRuntimeHandle = {
  refresh: (reason?: string) => Promise<void>;
  destroy: () => void;
  getSpec: () => AppSpecV1;
};

export function tryParseDesktopHostError(err: unknown): DesktopHostError | null {
  if (typeof err !== "object" || err === null) return null;
  const candidate = err as Record<string, unknown>;
  if (typeof candidate.code !== "string") return null;
  try {
    return validateDesktopHostError({
      code: candidate.code,
      retryable: typeof candidate.retryable === "boolean" ? candidate.retryable : false,
      requestId:
        typeof candidate.requestId === "string" && candidate.requestId.length > 0
          ? candidate.requestId
          : "unknown-request",
      ...(candidate.currentRevision !== undefined
        ? { currentRevision: candidate.currentRevision }
        : {}),
      ...(candidate.reason !== undefined ? { reason: candidate.reason } : {}),
      ...(candidate.message !== undefined ? { message: candidate.message } : {}),
    });
  } catch {
    return null;
  }
}

export function formatHostError(err: unknown): string {
  const hostErr = tryParseDesktopHostError(err);
  if (hostErr) {
    const reasonTag = hostErr.reason ? ` (${hostErr.reason})` : "";
    const detail = hostErr.message ? `: ${hostErr.message}` : "";
    switch (hostErr.code) {
      case "CAPABILITY_UNAVAILABLE":
        return `Capability unavailable${reasonTag}${detail}`;
      case "BUDGET_INSUFFICIENT":
        return `AI budget insufficient${reasonTag}${detail}`;
      case "OPERATION_CONFLICT":
        return `Operation conflict${reasonTag}${detail}`;
      case "REVISION_CONFLICT":
        return `Revision conflict (server at v${String(hostErr.currentRevision ?? "?")})${detail}`;
      case "VALIDATION_ERROR":
        return `Validation error${reasonTag}${detail}`;
      case "STORAGE_ERROR":
        return `Storage error${reasonTag}${detail}`;
    }
  }
  if (err instanceof DesktopHostValidationError) {
    return `Validation error (${err.reason}): ${err.message}`;
  }
  if (err instanceof AppSpecValidationError) {
    return `Invalid AppSpec: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}

export async function loadValidatedAppSpec(win: GuestWindowLike): Promise<AppSpecV1> {
  if (win.__ANTROPIC_APP_SPEC__ !== undefined) {
    if (typeof win.__ANTROPIC_APP_SPEC__ === "string") {
      return parseAndValidateAppSpec(win.__ANTROPIC_APP_SPEC__);
    }
    return validateAppSpec(win.__ANTROPIC_APP_SPEC__);
  }

  const fetchFn = win.fetch ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Unable to load ./spec.json: fetch is not available");
  }
  const res = await fetchFn("./spec.json", { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to load ./spec.json (HTTP ${res.status})`);
  }
  const rawJson = await res.text();
  return parseAndValidateAppSpec(rawJson);
}

function getPrefStorageKey(viewId: string, filterField: string = "category"): string {
  return `antropic:view_prefs:${viewId}:${filterField}`;
}

function getInjectedPrefKey(filterField: string): string {
  return filterField === "status" ? "status_filter" : "category_filter";
}

export function readPersistedFilter(
  win: GuestWindowLike,
  viewId: string,
  filterField: string = "category",
  allowedValues?: readonly string[],
): string {
  const key = getPrefStorageKey(viewId, filterField);
  const injectedKey = getInjectedPrefKey(filterField);
  const injected = win.__ANTROPIC_VIEW_PREFS__;
  let raw = "";
  if (injected && typeof injected === "object") {
    const val = injected[injectedKey] ?? injected[key];
    if (typeof val === "string") {
      raw = val;
    }
  }
  if (!raw) {
    try {
      const stored = win.localStorage?.getItem(key);
      if (typeof stored === "string") {
        raw = stored;
      }
    } catch {
      raw = "";
    }
  }
  if (raw && allowedValues && allowedValues.length > 0 && !allowedValues.includes(raw)) {
    return "";
  }
  return raw;
}

export function persistFilter(
  win: GuestWindowLike,
  viewId: string,
  filterField: string,
  value: string,
): void {
  const key = getPrefStorageKey(viewId, filterField);
  const injectedKey = getInjectedPrefKey(filterField);
  if (win.__ANTROPIC_VIEW_PREFS__ && typeof win.__ANTROPIC_VIEW_PREFS__ === "object") {
    win.__ANTROPIC_VIEW_PREFS__[injectedKey] = value;
    win.__ANTROPIC_VIEW_PREFS__[key] = value;
  }
  try {
    if (value === "") {
      win.localStorage?.removeItem(key);
    } else {
      win.localStorage?.setItem(key, value);
    }
  } catch {
    // Ignore storage quota/security errors in restricted environments
  }
  if (typeof win.dispatchEvent === "function" && typeof CustomEvent === "function") {
    win.dispatchEvent(
      new CustomEvent("antropic:view-pref-changed", {
        detail: { key: injectedKey, viewId, value },
      }),
    );
  }
}

export function readPersistedCategoryFilter(win: GuestWindowLike, viewId: string): string {
  return readPersistedFilter(win, viewId, "category");
}

export function persistCategoryFilter(win: GuestWindowLike, viewId: string, category: string): void {
  persistFilter(win, viewId, "category", category);
}

async function listAllPages(
  host: DesktopHostV1,
  filterField?: "category" | "status",
  filterValue?: string,
): Promise<{ page: Page; rows: Row[] }> {
  const filterQuery =
    filterValue && filterValue.length > 0
      ? filterField === "status"
        ? { filterField: "status" as const, filterValue }
        : { category: filterValue }
      : {};

  const firstPage = await host.records.list({
    ...filterQuery,
    limit: MAX_LIST_LIMIT,
  });
  const allRows: Row[] = [...firstPage.rows];
  let cursor = firstPage.next;
  let guard = 0;

  while (cursor !== undefined && guard < 50) {
    guard += 1;
    const nextPage = await host.records.list({
      ...filterQuery,
      cursor,
      limit: MAX_LIST_LIMIT,
    });
    allRows.push(...nextPage.rows);
    if (nextPage.next === cursor) break;
    cursor = nextPage.next;
  }

  return {
    page: {
      rows: allRows,
      filteredTotalMinor: firstPage.filteredTotalMinor,
      ...(firstPage.filteredTotalsByCurrency !== undefined
        ? { filteredTotalsByCurrency: firstPage.filteredTotalsByCurrency }
        : {}),
    },
    rows: allRows,
  };
}

function renderFatalBootError(container: HTMLElement, message: string): void {
  const doc = container.ownerDocument;
  container.replaceChildren();

  const main = doc.createElement("main");
  main.className = "review-app";

  const header = doc.createElement("header");
  header.className = "review-header";
  const h1 = doc.createElement("h1");
  h1.className = "review-title";
  h1.textContent = "CSV Review — Unavailable";
  header.append(h1);

  const alert = doc.createElement("div");
  alert.className = "review-status-banner is-error";
  alert.dataset.testid = "status-banner";
  alert.setAttribute("role", "alert");
  alert.textContent = message;

  main.append(header, alert);
  container.append(main);
}

export async function mountGuestApp(
  container: HTMLElement,
  win: GuestWindowLike = globalThis as unknown as GuestWindowLike,
): Promise<GuestRuntimeHandle> {
  let host: DesktopHostV1;
  let spec: AppSpecV1;

  try {
    host = getDesktopHost(win);
    spec = await loadValidatedAppSpec(win);
  } catch (err) {
    renderFatalBootError(container, formatHostError(err));
    throw err;
  }

  const view = spec.views[0];
  if (!view) {
    const err = new AppSpecValidationError("AppSpec contains no views");
    renderFatalBootError(container, err.message);
    throw err;
  }

  const filterEnabled = view.filter !== undefined;
  const filterField: "category" | "status" =
    view.filter?.field === "status" ? "status" : "category";
  const statusFieldSpec = spec.fields.find((f) => f.id === "status");
  const statusEnumValues =
    statusFieldSpec?.type === "enum" ? statusFieldSpec.values : ["new", "approved", "hold"];

  let activeFilterValue = filterEnabled
    ? readPersistedFilter(
        win,
        view.id,
        filterField,
        filterField === "status" ? statusEnumValues : undefined,
      )
    : "";
  const drafts = new Map<string, RowDraft>();
  const selectedRowIds = new Set<string>();
  const knownCategories = new Set<string>();

  let currentPage: Page = { rows: [], filteredTotalMinor: "0" };
  let currentRows: Row[] = [];
  let allTotals: TotalsInput | undefined;
  let conflict: ConflictState | null = null;
  let aiSuggestion: AiSuggestionState | null = null;
  let statusBanner: StatusBannerState = { kind: "info", message: "Loading records..." };
  let busy = false;
  let controller: ReviewTableController | null = null;

  const title =
    typeof win.__ANTROPIC_APP_TITLE__ === "string" && win.__ANTROPIC_APP_TITLE__.trim().length > 0
      ? win.__ANTROPIC_APP_TITLE__.trim()
      : "CSV Review";

  function buildState(): ReviewTableState {
    const sortedCats = Array.from(knownCategories).sort((a, b) => a.localeCompare(b));
    const availableFilterValues =
      filterField === "status" ? [...statusEnumValues] : sortedCats;
    return {
      title,
      spec,
      page: currentPage,
      rows: currentRows,
      allTotals,
      availableCategories: sortedCats,
      activeCategory: filterField === "category" ? activeFilterValue : "",
      availableFilterValues,
      activeFilterValue,
      drafts,
      selectedRowIds,
      statusBanner,
      conflict,
      aiSuggestion,
      busy,
    };
  }

  function syncView(): void {
    if (controller) {
      controller.update(buildState());
    }
  }

  async function fetchRecordsAndCategories(includeUnfilteredMetadata: boolean): Promise<void> {
    const queryValue =
      filterEnabled && activeFilterValue.length > 0 ? activeFilterValue : undefined;
    const { page, rows } = await listAllPages(host, filterField, queryValue);
    currentPage = page;
    currentRows = rows;

    if (queryValue === undefined) {
      knownCategories.clear();
      for (const r of rows) {
        knownCategories.add(r.category);
      }
      allTotals = {
        totalMinor: page.filteredTotalMinor,
        totalsByCurrency: page.filteredTotalsByCurrency,
        rowCount: rows.length,
      };
    } else if (includeUnfilteredMetadata || view?.footer?.scope === "all") {
      const unfiltered = await listAllPages(host, undefined, undefined);
      knownCategories.clear();
      for (const r of unfiltered.rows) {
        knownCategories.add(r.category);
      }
      allTotals = {
        totalMinor: unfiltered.page.filteredTotalMinor,
        totalsByCurrency: unfiltered.page.filteredTotalsByCurrency,
        rowCount: unfiltered.rows.length,
      };
    } else {
      for (const r of rows) {
        knownCategories.add(r.category);
      }
    }

    // Reconcile drafts against latest committed rows without clobbering clean edits
    const rowById = new Map<string, Row>(rows.map((r) => [r.id, r]));
    for (const [rowId, draft] of drafts.entries()) {
      const serverRow = rowById.get(rowId);
      if (serverRow && serverRow.revision !== draft.baseRevision) {
        conflict = {
          rowId,
          currentRevision: serverRow.revision,
          serverRow,
          draft,
          message: `Row ${rowId} was updated externally (v${draft.baseRevision} -> v${serverRow.revision}).`,
        };
      }
    }

    // Prune selected IDs no longer in view
    for (const sid of Array.from(selectedRowIds)) {
      if (!rowById.has(sid)) {
        selectedRowIds.delete(sid);
      }
    }
  }

  async function refresh(reason?: string): Promise<void> {
    try {
      await fetchRecordsAndCategories(knownCategories.size === 0 || reason === "import");
      if (reason && statusBanner.kind !== "error") {
        statusBanner = {
          kind: "info",
          message: `${reason} — ${currentRows.length} record${currentRows.length === 1 ? "" : "s"} visible.`,
        };
      }
    } catch (err) {
      statusBanner = { kind: "error", message: formatHostError(err) };
    }
    syncView();
  }

  try {
    await fetchRecordsAndCategories(true);
    statusBanner = {
      kind: "info",
      message: `Ready — ${currentRows.length} record${currentRows.length === 1 ? "" : "s"} loaded.`,
    };
  } catch (err) {
    renderFatalBootError(container, formatHostError(err));
    throw err;
  }

  controller = mountReviewTable(container, buildState(), {
    onFilterChange(nextFilterValue: string) {
      if (!filterEnabled) return;
      activeFilterValue = nextFilterValue;
      persistFilter(win, view.id, filterField, nextFilterValue);
      statusBanner = {
        kind: "info",
        message: nextFilterValue
          ? `Filtering by ${filterField} "${nextFilterValue}"...`
          : `Showing all ${filterField === "status" ? "statuses" : "categories"}...`,
      };
      syncView();
      void refresh(nextFilterValue ? `Filtered by "${nextFilterValue}"` : "Filter cleared");
    },

    async onSaveRow(
      rowId: string,
      expectedRevision: number,
      patch: ReviewPatch,
      operationId: string,
    ) {
      busy = true;
      statusBanner = { kind: "info", message: `Saving row ${rowId}...` };
      syncView();

      try {
        const updated = await host.records.update({
          id: rowId,
          expectedRevision,
          patch,
          operationId,
        });
        drafts.delete(rowId);
        if (conflict?.rowId === rowId) {
          conflict = null;
        }
        await fetchRecordsAndCategories(false);
        statusBanner = {
          kind: "info",
          message: `Saved row ${updated.id} (v${updated.revision}).`,
        };
      } catch (err) {
        const hostErr = tryParseDesktopHostError(err);
        if (hostErr?.code === "REVISION_CONFLICT" && hostErr.currentRevision !== undefined) {
          const existingDraft = drafts.get(rowId) ?? {
            baseRevision: expectedRevision,
            status: patch.status ?? currentRows.find((r) => r.id === rowId)?.status ?? "new",
            note: patch.note ?? currentRows.find((r) => r.id === rowId)?.note ?? "",
          };
          drafts.set(rowId, existingDraft);
          try {
            await fetchRecordsAndCategories(false);
          } catch {
            // Keep conflict banner even if secondary refresh fails
          }
          const serverRow = currentRows.find((r) => r.id === rowId);
          conflict = {
            rowId,
            currentRevision: hostErr.currentRevision,
            serverRow,
            draft: existingDraft,
            message: `Revision conflict saving row ${rowId}.`,
          };
          statusBanner = {
            kind: "error",
            message: formatHostError(err),
          };
        } else {
          statusBanner = {
            kind: "error",
            message: formatHostError(err),
          };
        }
      } finally {
        busy = false;
        syncView();
      }
    },

    async onConflictReapply(activeConflict: ConflictState, operationId: string) {
      busy = true;
      syncView();
      try {
        const patch: ReviewPatch = {
          status: activeConflict.draft.status,
          note: activeConflict.draft.note,
        };
        const updated = await host.records.update({
          id: activeConflict.rowId,
          expectedRevision: activeConflict.currentRevision,
          patch,
          operationId,
        });
        drafts.delete(activeConflict.rowId);
        conflict = null;
        await fetchRecordsAndCategories(false);
        statusBanner = {
          kind: "info",
          message: `Merged draft onto row ${updated.id} (v${updated.revision}).`,
        };
      } catch (err) {
        const hostErr = tryParseDesktopHostError(err);
        if (hostErr?.code === "REVISION_CONFLICT" && hostErr.currentRevision !== undefined) {
          try {
            await fetchRecordsAndCategories(false);
          } catch {
            // ignore secondary error
          }
          const serverRow = currentRows.find((r) => r.id === activeConflict.rowId);
          conflict = {
            ...activeConflict,
            currentRevision: hostErr.currentRevision,
            serverRow,
            message: `Revision conflict persisted for row ${activeConflict.rowId}.`,
          };
        }
        statusBanner = { kind: "error", message: formatHostError(err) };
      } finally {
        busy = false;
        syncView();
      }
    },

    onConflictDiscard(rowId: string) {
      drafts.delete(rowId);
      if (conflict?.rowId === rowId) {
        conflict = null;
      }
      statusBanner = {
        kind: "info",
        message: `Refreshed row ${rowId} from latest committed state.`,
      };
      void refresh();
    },

    async onImportTable() {
      busy = true;
      statusBanner = { kind: "info", message: "Importing CSV..." };
      syncView();
      try {
        // Must invoke files.importTable() with strictly 0 arguments per DesktopHostV1 contract
        const res = await host.files.importTable();
        if (res.canceled === true) {
          statusBanner = { kind: "info", message: "Import canceled." };
        } else {
          drafts.clear();
          conflict = null;
          await fetchRecordsAndCategories(true);
          statusBanner = {
            kind: "info",
            message: `Imported ${res.rows} row${res.rows === 1 ? "" : "s"} (batch ${res.batchId}).`,
          };
        }
      } catch (err) {
        statusBanner = { kind: "error", message: formatHostError(err) };
      } finally {
        busy = false;
        syncView();
      }
    },

    async onExportView(filterValue: string) {
      busy = true;
      statusBanner = { kind: "info", message: "Exporting view..." };
      syncView();
      try {
        const exportQuery =
          filterEnabled && filterValue.length > 0
            ? filterField === "status"
              ? { filterField: "status" as const, filterValue }
              : { category: filterValue }
            : {};
        const res = await host.files.exportView(exportQuery);
        if (res.canceled === true) {
          statusBanner = { kind: "info", message: "Export canceled." };
        } else {
          statusBanner = {
            kind: "info",
            message: `Exported ${res.written} row${res.written === 1 ? "" : "s"}.`,
          };
        }
      } catch (err) {
        statusBanner = { kind: "error", message: formatHostError(err) };
      } finally {
        busy = false;
        syncView();
      }
    },

    async onAiSuggest(rowIds: string[]) {
      if (rowIds.length === 0) {
        statusBanner = {
          kind: "error",
          message: "Select at least one row to request an AI suggestion.",
        };
        syncView();
        return;
      }
      busy = true;
      statusBanner = { kind: "info", message: "Requesting AI suggestion..." };
      syncView();
      try {
        const result = await host.ai.suggest({
          purpose: "review-anomaly",
          rowIds,
        });
        aiSuggestion = {
          ...result,
          rowIds,
        };
        statusBanner = {
          kind: "info",
          message: `AI suggestion ready (${result.route}, receipt ${result.receiptId}). Review and Accept or Dismiss.`,
        };
      } catch (err) {
        statusBanner = { kind: "error", message: formatHostError(err) };
      } finally {
        busy = false;
        syncView();
      }
    },

    async onAiAccept(suggestion: AiSuggestionState) {
      busy = true;
      statusBanner = { kind: "info", message: "Applying AI suggestion..." };
      syncView();
      try {
        for (const rowId of suggestion.rowIds) {
          const row = currentRows.find((r) => r.id === rowId);
          if (!row) continue;
          await host.records.update({
            id: row.id,
            expectedRevision: row.revision,
            patch: { note: suggestion.suggestion },
            operationId: createOperationId(),
          });
          drafts.delete(row.id);
        }
        aiSuggestion = null;
        await fetchRecordsAndCategories(false);
        statusBanner = {
          kind: "info",
          message: `Applied AI suggestion (receipt ${suggestion.receiptId}).`,
        };
      } catch (err) {
        statusBanner = { kind: "error", message: formatHostError(err) };
      } finally {
        busy = false;
        syncView();
      }
    },

    onAiDismiss() {
      aiSuggestion = null;
      statusBanner = { kind: "info", message: "Dismissed AI suggestion." };
      syncView();
    },
  });

  const onRecordsChanged: EventListener = () => {
    void refresh("Synchronized updates");
  };
  const onFocus: EventListener = () => {
    void refresh();
  };
  const onVisibilityChange: EventListener = () => {
    const doc = win.document;
    if (!doc || doc.visibilityState === "visible") {
      void refresh();
    }
  };

  win.addEventListener?.("antropic:records-changed", onRecordsChanged);
  win.addEventListener?.("focus", onFocus);
  win.document?.addEventListener?.("visibilitychange", onVisibilityChange);

  await host.lifecycle.ready();

  return {
    refresh,
    getSpec: () => spec,
    destroy() {
      win.removeEventListener?.("antropic:records-changed", onRecordsChanged);
      win.removeEventListener?.("focus", onFocus);
      win.document?.removeEventListener?.("visibilitychange", onVisibilityChange);
      controller?.destroy();
    },
  };
}
