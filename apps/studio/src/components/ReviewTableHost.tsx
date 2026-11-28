import { useEffect, useRef, useState } from "react";
import type { AppSpecV1 } from "@antropic/app-spec";
import {
  mountReviewTable,
  type AiSuggestionState,
  type ConflictState,
  type ReviewTableController,
  type RowDraft,
  type StatusBannerState,
} from "@antropic/component-registry";
import type { ReviewPatch, Row } from "@antropic/sdk";
import { computePageTotals, exportRowsToSafeCsv } from "../csv.js";

export type ReviewTableHostProps = {
  title: string;
  spec: AppSpecV1;
  rows: Row[];
  onRowsChange: (nextRows: Row[]) => void;
  initialStatusMessage: string;
  pageSize?: number;
  aiOfflineSimulated?: boolean;
  simulateConflictOnNextSave?: boolean;
  onConflictConsumed?: () => void;
  onAiRequest?: (rowIds: string[]) => Promise<{
    ok: boolean;
    suggestion?: string;
    route?: "local" | "cloud";
    receiptId?: string;
    message: string;
  }>;
};

export function ReviewTableHost({
  title,
  spec,
  rows,
  onRowsChange,
  initialStatusMessage,
  pageSize = 5,
  aiOfflineSimulated = false,
  simulateConflictOnNextSave = false,
  onConflictConsumed,
  onAiRequest,
}: ReviewTableHostProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const controllerRef = useRef<ReviewTableController | null>(null);

  const [activeCategory, setActiveCategory] = useState<string>("");
  const [pageIndex, setPageIndex] = useState<number>(0);
  const [statusBanner, setStatusBanner] = useState<StatusBannerState>({
    kind: "info",
    message: initialStatusMessage,
  });
  const [conflict, setConflict] = useState<ConflictState | null>(null);
  const [aiSuggestion, setAiSuggestion] = useState<AiSuggestionState | null>(null);

  const draftsRef = useRef<Map<string, RowDraft>>(new Map());
  const selectedIdsRef = useRef<Set<string>>(new Set());
  const rowsRef = useRef<Row[]>(rows);
  rowsRef.current = rows;

  const activeCategoryRef = useRef(activeCategory);
  activeCategoryRef.current = activeCategory;

  const pageIndexRef = useRef(pageIndex);
  pageIndexRef.current = pageIndex;

  const pageSizeRef = useRef(Math.max(1, pageSize));
  pageSizeRef.current = Math.max(1, pageSize);

  const aiOfflineRef = useRef(aiOfflineSimulated);
  aiOfflineRef.current = aiOfflineSimulated;

  const conflictFlagRef = useRef(simulateConflictOnNextSave);
  conflictFlagRef.current = simulateConflictOnNextSave;

  useEffect(() => {
    setStatusBanner({ kind: "info", message: initialStatusMessage });
  }, [initialStatusMessage]);

  const filterField: "category" | "status" =
    spec.views[0]?.filter?.field === "status" ? "status" : "category";
  const filterFieldRef = useRef<"category" | "status">(filterField);
  filterFieldRef.current = filterField;

  const effectivePageSize = Math.max(1, pageSize);
  const filteredTotalCount = activeCategory
    ? rows.filter((r) =>
        filterField === "status" ? r.status === activeCategory : r.category === activeCategory,
      ).length
    : rows.length;
  const totalPages = Math.max(1, Math.ceil(filteredTotalCount / effectivePageSize));
  const safePageIndex = Math.min(pageIndex, totalPages - 1);

  useEffect(() => {
    setActiveCategory("");
    setPageIndex(0);
  }, [filterField]);

  useEffect(() => {
    if (pageIndex > totalPages - 1) {
      setPageIndex(Math.max(0, totalPages - 1));
    }
  }, [pageIndex, totalPages]);

  const buildTableState = (
    currentRows: Row[],
    filterVal: string,
    idx: number,
    banner: StatusBannerState,
    currentConflict: ConflictState | null,
    currentAi: AiSuggestionState | null,
  ) => {
    const activeField: "category" | "status" =
      spec.views[0]?.filter?.field === "status" ? "status" : "category";
    const categories = Array.from(new Set(currentRows.map((r) => r.category))).sort((a, b) =>
      a.localeCompare(b),
    );
    const availableFilterValues =
      activeField === "status" ? ["new", "approved", "hold"] : categories;
    const allTotalsPage = computePageTotals(currentRows, "", activeField);
    const filteredPage = computePageTotals(currentRows, filterVal, activeField);
    const size = pageSizeRef.current;
    const maxIdx = Math.max(0, Math.ceil(filteredPage.rows.length / size) - 1);
    const clampedIdx = Math.min(Math.max(0, idx), maxIdx);
    const start = clampedIdx * size;
    const pagedRows = filteredPage.rows.slice(start, start + size);

    return {
      title,
      spec,
      page: {
        ...filteredPage,
        rows: pagedRows,
      },
      rows: pagedRows,
      allTotals: {
        totalMinor: allTotalsPage.filteredTotalMinor,
        totalsByCurrency: allTotalsPage.filteredTotalsByCurrency,
        rowCount: currentRows.length,
      },
      availableCategories: categories,
      activeCategory: activeField === "category" ? filterVal : "",
      availableFilterValues,
      activeFilterValue: filterVal,
      drafts: draftsRef.current,
      selectedRowIds: selectedIdsRef.current,
      statusBanner: banner,
      conflict: currentConflict,
      aiSuggestion: currentAi,
    };
  };

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const controller = mountReviewTable(
      el,
      buildTableState(
        rowsRef.current,
        activeCategoryRef.current,
        pageIndexRef.current,
        statusBanner,
        conflict,
        aiSuggestion,
      ),
      {
        onFilterChange(nextFilterValue) {
          const fld = filterFieldRef.current;
          setActiveCategory(nextFilterValue);
          setPageIndex(0);
          setStatusBanner({
            kind: "info",
            message: nextFilterValue
              ? `Filtered by ${fld}: ${nextFilterValue}`
              : `Showing all ${fld === "status" ? "statuses" : "categories"}`,
          });
        },
        onDraftChange(rowId, draft) {
          if (draft) {
            draftsRef.current.set(rowId, draft);
          } else {
            draftsRef.current.delete(rowId);
          }
        },
        onSelectionChange(ids) {
          selectedIdsRef.current = new Set(ids);
        },
        async onSaveRow(rowId, expectedRevision, patch: ReviewPatch) {
          const target = rowsRef.current.find((r) => r.id === rowId);
          if (!target) {
            setStatusBanner({ kind: "error", message: `Row ${rowId} not found.` });
            return;
          }
          if (conflictFlagRef.current) {
            const advancedRow: Row = {
              ...target,
              revision: target.revision + 1,
              note: target.note || "Peer update v" + (target.revision + 1),
            };
            const updated = rowsRef.current.map((r) => (r.id === rowId ? advancedRow : r));
            onRowsChange(updated);
            onConflictConsumed?.();
            const draft = draftsRef.current.get(rowId) ?? {
              baseRevision: expectedRevision,
              status: patch.status ?? target.status,
              note: patch.note ?? target.note,
            };
            setConflict({
              rowId,
              currentRevision: advancedRow.revision,
              serverRow: advancedRow,
              draft,
              message: `REVISION_CONFLICT on ${rowId}: expected v${expectedRevision}.`,
            });
            setStatusBanner({
              kind: "error",
              message: `Revision conflict on ${rowId} (server is v${advancedRow.revision}).`,
            });
            return;
          }

          if (target.revision !== expectedRevision) {
            const draft = draftsRef.current.get(rowId) ?? {
              baseRevision: expectedRevision,
              status: patch.status ?? target.status,
              note: patch.note ?? target.note,
            };
            setConflict({
              rowId,
              currentRevision: target.revision,
              serverRow: target,
              draft,
              message: `REVISION_CONFLICT on ${rowId}: expected v${expectedRevision}.`,
            });
            return;
          }

          const nextRow: Row = {
            ...target,
            status: patch.status ?? target.status,
            note: patch.note ?? target.note,
            revision: target.revision + 1,
          };
          draftsRef.current.delete(rowId);
          onRowsChange(rowsRef.current.map((r) => (r.id === rowId ? nextRow : r)));
          setStatusBanner({
            kind: "info",
            message: `Saved ${rowId} (v${nextRow.revision}).`,
          });
        },
        onConflictReapply(activeConflict) {
          const target = rowsRef.current.find((r) => r.id === activeConflict.rowId);
          if (!target) return;
          const nextRow: Row = {
            ...target,
            status: activeConflict.draft.status,
            note: activeConflict.draft.note,
            revision: target.revision + 1,
          };
          draftsRef.current.delete(activeConflict.rowId);
          onRowsChange(rowsRef.current.map((r) => (r.id === activeConflict.rowId ? nextRow : r)));
          setConflict(null);
          setStatusBanner({
            kind: "info",
            message: `Merged draft onto ${nextRow.id} (v${nextRow.revision}).`,
          });
        },
        onConflictDiscard(rowId) {
          draftsRef.current.delete(rowId);
          setConflict(null);
          setStatusBanner({
            kind: "info",
            message: `Discarded conflicting draft on ${rowId}; refreshed server state.`,
          });
        },
        onImportTable() {
          setStatusBanner({
            kind: "info",
            message: "Use Screen 2 (Create from Spreadsheet) to import additional CSV/TSV files.",
          });
        },
        onExportView(filterVal) {
          const fld = filterFieldRef.current;
          const filtered = filterVal
            ? rowsRef.current.filter((r) =>
                fld === "status" ? r.status === filterVal : r.category === filterVal,
              )
            : rowsRef.current;
          const csv = exportRowsToSafeCsv(filtered);
          setStatusBanner({
            kind: "info",
            message: `Prepared formula-safe CSV export (${filtered.length} rows, ${csv.length} bytes).`,
          });
        },
        async onAiSuggest(rowIds) {
          const targets = rowIds.length > 0 ? rowIds : rowsRef.current.slice(0, 1).map((r) => r.id);
          if (targets.length === 0) {
            setStatusBanner({ kind: "error", message: "No rows available for AI suggestion." });
            return;
          }
          if (aiOfflineRef.current) {
            setStatusBanner({
              kind: "error",
              message: "CAPABILITY_UNAVAILABLE (OFFLINE): AI unavailable — table remains editable offline.",
            });
            return;
          }
          if (onAiRequest) {
            const res = await onAiRequest(targets);
            if (!res.ok || !res.suggestion || !res.route || !res.receiptId) {
              setStatusBanner({ kind: "error", message: res.message });
              return;
            }
            setAiSuggestion({
              rowIds: targets,
              suggestion: res.suggestion,
              route: res.route,
              receiptId: res.receiptId,
            });
            setStatusBanner({ kind: "info", message: res.message });
            return;
          }
          setAiSuggestion({
            rowIds: targets,
            suggestion: `Review ${targets.join(", ")}: amounts match category pattern.`,
            route: "local",
            receiptId: `rcpt-local-${Date.now().toString(36)}`,
          });
        },
        onAiAccept(suggestion) {
          const idSet = new Set(suggestion.rowIds);
          const nextRows = rowsRef.current.map((r) =>
            idSet.has(r.id)
              ? { ...r, note: suggestion.suggestion, revision: r.revision + 1 }
              : r,
          );
          for (const rid of suggestion.rowIds) {
            draftsRef.current.delete(rid);
          }
          onRowsChange(nextRows);
          setAiSuggestion(null);
          setStatusBanner({
            kind: "info",
            message: `Applied AI suggestion (${suggestion.receiptId}).`,
          });
        },
        onAiDismiss() {
          setAiSuggestion(null);
          setStatusBanner({ kind: "info", message: "AI suggestion dismissed." });
        },
      },
    );

    controllerRef.current = controller;
    return () => {
      controller.destroy();
      controllerRef.current = null;
    };
    // Mount once per ReviewTableHost instance; subsequent state updates go through controller.update()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    controllerRef.current?.update(
      buildTableState(rows, activeCategory, safePageIndex, statusBanner, conflict, aiSuggestion),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [title, spec, rows, activeCategory, safePageIndex, effectivePageSize, statusBanner, conflict, aiSuggestion]);

  const rangeStart = filteredTotalCount === 0 ? 0 : safePageIndex * effectivePageSize + 1;
  const rangeEnd = Math.min(filteredTotalCount, (safePageIndex + 1) * effectivePageSize);

  return (
    <div className="review-table-host-wrap">
      <div className="review-table-host" ref={containerRef} />
      {filteredTotalCount > effectivePageSize && (
        <div className="studio-pagination-bar" role="navigation" aria-label="Table pagination">
          <span className="studio-pagination-info">
            Showing {rangeStart}–{rangeEnd} of {filteredTotalCount}
          </span>
          <div className="studio-row">
            <button
              type="button"
              data-testid="table-prev-page-btn"
              className="studio-btn studio-btn-compact"
              disabled={safePageIndex <= 0}
              onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
            >
              Prev
            </button>
            <button
              type="button"
              data-testid="table-next-page-btn"
              className="studio-btn studio-btn-compact"
              disabled={safePageIndex >= totalPages - 1}
              onClick={() => setPageIndex((p) => Math.min(totalPages - 1, p + 1))}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
