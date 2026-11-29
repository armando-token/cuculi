import type { AppSpecV1, FieldSpec, ViewSpec } from "@antropic/app-spec";
import type { AiSuggestResult, Page, ReviewPatch, Row, Status } from "@antropic/sdk";
import { computeFooterTotals, findPrimaryMoneyField, formatMinorUnits, type TotalsInput } from "./money.js";

export type RowDraft = {
  baseRevision: number;
  status: Status;
  note: string;
};

export type StatusBannerState = {
  kind: "info" | "error";
  message: string;
};

export type ConflictState = {
  rowId: string;
  currentRevision: number;
  serverRow?: Row;
  draft: RowDraft;
  message: string;
};

export type AiSuggestionState = AiSuggestResult & {
  rowIds: string[];
};

export type ReviewTableState = {
  title?: string;
  spec: AppSpecV1;
  page: Page;
  rows: Row[];
  allTotals?: TotalsInput;
  availableCategories: string[];
  activeCategory: string;
  availableFilterValues?: string[];
  activeFilterValue?: string;
  drafts: Map<string, RowDraft>;
  selectedRowIds: Set<string>;
  statusBanner: StatusBannerState;
  conflict: ConflictState | null;
  aiSuggestion: AiSuggestionState | null;
  busy?: boolean;
};

export type ReviewTableCallbacks = {
  onFilterChange: (category: string) => void;
  onSaveRow: (
    rowId: string,
    expectedRevision: number,
    patch: ReviewPatch,
    operationId: string,
  ) => void | Promise<void>;
  onImportTable: () => void | Promise<void>;
  onExportView: (category: string) => void | Promise<void>;
  onAiSuggest?: (rowIds: string[]) => void | Promise<void>;
  onSelectionChange?: (rowIds: string[]) => void;
  onDraftChange?: (rowId: string, draft: RowDraft | null) => void;
  onConflictReapply?: (conflict: ConflictState, operationId: string) => void | Promise<void>;
  onConflictDiscard?: (rowId: string) => void;
  onAiAccept?: (suggestion: AiSuggestionState) => void | Promise<void>;
  onAiDismiss?: () => void;
};

export type ReviewTableController = {
  update: (nextState: ReviewTableState) => void;
  destroy: () => void;
};

export function createOperationId(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") {
    return c.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (c && typeof c.getRandomValues === "function") {
    c.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = (Date.now() + i * 31) & 0xff;
    }
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function getColumnHeaderLabel(fieldId: string): string {
  switch (fieldId) {
    case "category":
      return "Category";
    case "amountMinor":
      return "Amount";
    case "status":
      return "Status";
    case "note":
      return "Note";
    default:
      return fieldId;
  }
}

function getEditableUpdateFields(spec: AppSpecV1): Set<string> {
  const editable = new Set<string>();
  const fieldMap = new Map<string, FieldSpec>(spec.fields.map((f) => [f.id, f]));
  for (const action of spec.actions) {
    if (action.kind !== "update") continue;
    for (const fid of action.fields) {
      const f = fieldMap.get(fid);
      if (!f || f.type === "money") continue;
      if (f.type === "text" && f.editable !== true) continue;
      if (f.type === "enum" && f.editable === false) continue;
      editable.add(fid);
    }
  }
  return editable;
}

function hasAiSuggestAction(spec: AppSpecV1): boolean {
  return spec.actions.some((action) => action.kind === "ai.suggest");
}

function getViewSpec(spec: AppSpecV1): ViewSpec {
  const first = spec.views[0];
  if (!first) {
    throw new Error("AppSpecV1 must contain at least one view");
  }
  return first;
}

type RowDomRefs = {
  tr: HTMLTableRowElement;
  selectCheckbox?: HTMLInputElement;
  categoryCell?: HTMLTableCellElement;
  amountCell?: HTMLTableCellElement;
  statusSelect?: HTMLSelectElement;
  noteInput?: HTMLInputElement;
  revisionSpan: HTMLSpanElement;
  saveBtn: HTMLButtonElement;
};

export function mountReviewTable(
  container: HTMLElement,
  initialState: ReviewTableState,
  callbacks: ReviewTableCallbacks,
): ReviewTableController {
  const doc = container.ownerDocument;
  let state = initialState;

  container.replaceChildren();

  const main = doc.createElement("main");
  main.className = "review-app";

  const header = doc.createElement("header");
  header.className = "review-header";
  const heading = doc.createElement("h1");
  heading.className = "review-title";
  const subtitle = doc.createElement("p");
  subtitle.className = "review-subtitle";
  header.append(heading, subtitle);

  const toolbar = doc.createElement("section");
  toolbar.className = "review-toolbar";
  toolbar.setAttribute("role", "toolbar");
  toolbar.setAttribute("aria-label", "Table controls");

  const filterGroup = doc.createElement("div");
  filterGroup.className = "review-toolbar-group";
  const filterLabel = doc.createElement("label");
  filterLabel.className = "review-label";
  filterLabel.htmlFor = "category-filter-select";
  filterLabel.textContent = "Category";
  const filterSelect = doc.createElement("select");
  filterSelect.id = "category-filter-select";
  filterSelect.className = "review-select";
  filterSelect.dataset.testid = "category-filter";
  filterSelect.setAttribute("aria-label", "Filter by category");

  const clearFilterBtn = doc.createElement("button");
  clearFilterBtn.type = "button";
  clearFilterBtn.className = "review-btn";
  clearFilterBtn.dataset.testid = "clear-filter-btn";
  clearFilterBtn.textContent = "Clear filter";

  filterGroup.append(filterLabel, filterSelect, clearFilterBtn);

  const actionGroup = doc.createElement("div");
  actionGroup.className = "review-toolbar-group";

  const importBtn = doc.createElement("button");
  importBtn.type = "button";
  importBtn.className = "review-btn";
  importBtn.dataset.testid = "import-table-btn";
  importBtn.textContent = "Import CSV";

  const exportBtn = doc.createElement("button");
  exportBtn.type = "button";
  exportBtn.className = "review-btn";
  exportBtn.dataset.testid = "export-view-btn";
  exportBtn.textContent = "Export CSV";

  const aiSuggestBtn = doc.createElement("button");
  aiSuggestBtn.type = "button";
  aiSuggestBtn.className = "review-btn review-btn-primary";
  aiSuggestBtn.dataset.testid = "ai-suggest-btn";
  aiSuggestBtn.textContent = "AI Suggest";

  actionGroup.append(importBtn, exportBtn, aiSuggestBtn);
  toolbar.append(filterGroup, actionGroup);

  const statusBanner = doc.createElement("div");
  statusBanner.className = "review-status-banner";
  statusBanner.dataset.testid = "status-banner";
  statusBanner.setAttribute("role", "status");
  statusBanner.setAttribute("aria-live", "polite");

  const conflictBanner = doc.createElement("div");
  conflictBanner.className = "review-conflict-banner";
  conflictBanner.dataset.testid = "conflict-banner";
  conflictBanner.setAttribute("role", "alert");
  conflictBanner.hidden = true;

  const aiBanner = doc.createElement("div");
  aiBanner.className = "review-ai-banner";
  aiBanner.dataset.testid = "ai-suggestion-banner";
  aiBanner.setAttribute("role", "region");
  aiBanner.setAttribute("aria-label", "AI Suggestion");
  aiBanner.hidden = true;

  const tableScroll = doc.createElement("div");
  tableScroll.className = "review-table-scroll";

  const table = doc.createElement("table");
  table.className = "review-table";
  table.dataset.testid = "review-table";
  table.setAttribute("aria-label", "CSV Review Records");

  const thead = doc.createElement("thead");
  const headRow = doc.createElement("tr");
  thead.append(headRow);

  const tbody = doc.createElement("tbody");
  tbody.className = "review-table-body";
  tbody.dataset.testid = "review-table-body";

  const tfoot = doc.createElement("tfoot");
  tfoot.className = "review-table-footer";
  tfoot.dataset.testid = "totals-footer";

  table.append(thead, tbody, tfoot);
  tableScroll.append(table);
  main.append(header, toolbar, statusBanner, conflictBanner, aiBanner, tableScroll);
  container.append(main);

  const rowRefs = new Map<string, RowDomRefs>();
  let renderedColumnsKey = "";
  let renderedHasAi = false;

  const onFilterSelectChange = () => {
    callbacks.onFilterChange(filterSelect.value);
  };
  const onClearFilterClick = () => {
    filterSelect.value = "";
    callbacks.onFilterChange("");
  };
  const onImportClick = () => {
    void callbacks.onImportTable();
  };
  const onExportClick = () => {
    void callbacks.onExportView(state.activeFilterValue ?? state.activeCategory);
  };
  const onAiSuggestClick = () => {
    if (callbacks.onAiSuggest) {
      void callbacks.onAiSuggest(Array.from(state.selectedRowIds));
    }
  };

  filterSelect.addEventListener("change", onFilterSelectChange);
  clearFilterBtn.addEventListener("click", onClearFilterClick);
  importBtn.addEventListener("click", onImportClick);
  exportBtn.addEventListener("click", onExportClick);
  aiSuggestBtn.addEventListener("click", onAiSuggestClick);

  function commitRow(row: Row): void {
    const draft = state.drafts.get(row.id);
    const nextStatus = draft?.status ?? row.status;
    const nextNote = draft?.note ?? row.note;
    const patch: ReviewPatch = {};
    if (nextStatus !== row.status) {
      patch.status = nextStatus;
    }
    if (nextNote !== row.note) {
      patch.note = nextNote;
    }
    if (patch.status === undefined && patch.note === undefined) {
      // Allow explicit save click on clean row to send no-op status update or ignore cleanly;
      // only submit when changed to avoid unnecessary revision bumps.
      statusBanner.className = "review-status-banner";
      statusBanner.setAttribute("role", "status");
      statusBanner.textContent = `Row ${row.id} has no unsaved changes.`;
      return;
    }
    void callbacks.onSaveRow(row.id, row.revision, patch, createOperationId());
  }

  function renderHeaderColumns(
    view: ViewSpec,
    showAi: boolean,
    editableFields: Set<string>,
  ): void {
    const editableKey = Array.from(editableFields).sort().join(",");
    const colKey = `${showAi ? "ai:" : ""}${view.columns.join(",")}|edit:${editableKey}`;
    if (colKey === renderedColumnsKey && showAi === renderedHasAi) {
      return;
    }
    renderedColumnsKey = colKey;
    renderedHasAi = showAi;
    rowRefs.clear();
    tbody.replaceChildren();
    headRow.replaceChildren();

    if (showAi) {
      const thSel = doc.createElement("th");
      thSel.scope = "col";
      thSel.textContent = "Select";
      headRow.append(thSel);
    }

    for (const col of view.columns) {
      const th = doc.createElement("th");
      th.scope = "col";
      th.textContent = getColumnHeaderLabel(col);
      headRow.append(th);
    }

    const thAct = doc.createElement("th");
    thAct.scope = "col";
    thAct.textContent = "Revision & Save";
    headRow.append(thAct);
  }

  function buildRowElement(row: Row, view: ViewSpec, showAi: boolean, editableFields: Set<string>): RowDomRefs {
    const tr = doc.createElement("tr");
    tr.dataset.rowId = row.id;

    const refs: Partial<RowDomRefs> & { tr: HTMLTableRowElement } = { tr };

    if (showAi) {
      const tdSel = doc.createElement("td");
      const cb = doc.createElement("input");
      cb.type = "checkbox";
      cb.className = "review-checkbox";
      cb.dataset.testid = "row-select-checkbox";
      cb.setAttribute("aria-label", `Select row ${row.id}`);
      cb.addEventListener("change", () => {
        if (cb.checked) {
          state.selectedRowIds.add(row.id);
        } else {
          state.selectedRowIds.delete(row.id);
        }
        callbacks.onSelectionChange?.(Array.from(state.selectedRowIds));
      });
      tdSel.append(cb);
      tr.append(tdSel);
      refs.selectCheckbox = cb;
    }

    const statusField = state.spec.fields.find((f) => f.id === "status");
    const statusValues = statusField?.type === "enum" ? statusField.values : ["new", "approved", "hold"];

    for (const col of view.columns) {
      const td = doc.createElement("td");
      if (col === "category") {
        refs.categoryCell = td;
      } else if (col === "amountMinor") {
        td.className = "review-amount-cell";
        refs.amountCell = td;
      } else if (col === "status") {
        if (editableFields.has("status")) {
          const sel = doc.createElement("select");
          sel.className = "review-select";
          sel.dataset.testid = "row-status-select";
          sel.setAttribute("aria-label", `Status for ${row.id}`);
          for (const val of statusValues) {
            const opt = doc.createElement("option");
            opt.value = val;
            opt.textContent = val;
            sel.append(opt);
          }
          sel.addEventListener("change", () => {
            const currentRow = state.rows.find((r) => r.id === row.id);
            if (!currentRow) return;
            const prevDraft = state.drafts.get(row.id);
            const nextNote = prevDraft?.note ?? currentRow.note;
            const nextStatus = sel.value as Status;
            const isDirty = nextStatus !== currentRow.status || nextNote !== currentRow.note;
            if (isDirty) {
              const nextDraft: RowDraft = {
                baseRevision: prevDraft?.baseRevision ?? currentRow.revision,
                status: nextStatus,
                note: nextNote,
              };
              state.drafts.set(row.id, nextDraft);
              callbacks.onDraftChange?.(row.id, nextDraft);
            } else {
              state.drafts.delete(row.id);
              callbacks.onDraftChange?.(row.id, null);
            }
            syncRowVisualState(currentRow, refs as RowDomRefs);
          });
          td.append(sel);
          refs.statusSelect = sel;
        }
      } else if (col === "note") {
        if (editableFields.has("note")) {
          const inp = doc.createElement("input");
          inp.type = "text";
          inp.className = "review-input";
          inp.dataset.testid = "row-note-input";
          inp.setAttribute("aria-label", `Note for ${row.id}`);
          inp.addEventListener("input", () => {
            const currentRow = state.rows.find((r) => r.id === row.id);
            if (!currentRow) return;
            const prevDraft = state.drafts.get(row.id);
            const nextStatus = prevDraft?.status ?? currentRow.status;
            const nextNote = inp.value;
            const isDirty = nextStatus !== currentRow.status || nextNote !== currentRow.note;
            if (isDirty) {
              const nextDraft: RowDraft = {
                baseRevision: prevDraft?.baseRevision ?? currentRow.revision,
                status: nextStatus,
                note: nextNote,
              };
              state.drafts.set(row.id, nextDraft);
              callbacks.onDraftChange?.(row.id, nextDraft);
            } else {
              state.drafts.delete(row.id);
              callbacks.onDraftChange?.(row.id, null);
            }
            syncRowVisualState(currentRow, refs as RowDomRefs);
          });
          inp.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter") {
              ev.preventDefault();
              const currentRow = state.rows.find((r) => r.id === row.id);
              if (currentRow) {
                commitRow(currentRow);
              }
            }
          });
          td.append(inp);
          refs.noteInput = inp;
        }
      }
      tr.append(td);
    }

    const tdAction = doc.createElement("td");
    const actionWrap = doc.createElement("div");
    actionWrap.className = "review-row-actions";

    const revSpan = doc.createElement("span");
    revSpan.className = "review-revision-badge";
    revSpan.dataset.testid = "row-revision";

    const saveBtn = doc.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "review-btn";
    saveBtn.dataset.testid = "row-save-btn";
    saveBtn.setAttribute("aria-label", `Save row ${row.id}`);
    saveBtn.textContent = "Save";
    saveBtn.addEventListener("click", () => {
      const currentRow = state.rows.find((r) => r.id === row.id);
      if (currentRow) {
        commitRow(currentRow);
      }
    });

    actionWrap.append(revSpan, saveBtn);
    tdAction.append(actionWrap);
    tr.append(tdAction);

    refs.revisionSpan = revSpan;
    refs.saveBtn = saveBtn;

    return refs as RowDomRefs;
  }

  function syncRowVisualState(row: Row, refs: RowDomRefs): void {
    const draft = state.drafts.get(row.id);
    const isDirty = draft !== undefined;
    refs.tr.classList.toggle("is-dirty", isDirty);
    refs.revisionSpan.textContent = `v${row.revision}`;
    refs.saveBtn.textContent = isDirty ? "Save *" : "Save";
    refs.saveBtn.className = isDirty ? "review-btn review-btn-primary" : "review-btn";
  }

  function render(nextState: ReviewTableState): void {
    state = nextState;
    const view = getViewSpec(state.spec);
    const showAi = hasAiSuggestAction(state.spec);
    const editableFields = getEditableUpdateFields(state.spec);
    const moneyField = findPrimaryMoneyField(state.spec);

    heading.textContent = state.title ?? "CSV Review";
    subtitle.textContent = `${state.rows.length} visible record${state.rows.length === 1 ? "" : "s"}`;

    // Filter controls (only mounted in DOM when view.filter is defined)
    const hasFilter = view.filter !== undefined;
    if (hasFilter && view.filter) {
      if (filterGroup.parentElement !== toolbar) {
        toolbar.prepend(filterGroup);
      }
      filterGroup.hidden = false;
      filterSelect.disabled = Boolean(state.busy);
      clearFilterBtn.disabled = Boolean(state.busy);

      const filterField = view.filter.field;
      const activeValue = state.activeFilterValue ?? state.activeCategory;
      filterSelect.replaceChildren();
      const allOpt = doc.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All";
      filterSelect.append(allOpt);

      if (filterField === "status") {
        filterLabel.htmlFor = "status-filter-select";
        filterLabel.textContent = "Status";
        filterSelect.id = "status-filter-select";
        filterSelect.dataset.testid = "status-filter";
        filterSelect.setAttribute("aria-label", "Filter by status");

        const statusSpec = state.spec.fields.find((f) => f.id === "status");
        const baseValues =
          state.availableFilterValues && state.availableFilterValues.length > 0
            ? state.availableFilterValues
            : statusSpec?.type === "enum"
              ? statusSpec.values
              : ["new", "approved", "hold"];
        for (const val of baseValues) {
          const opt = doc.createElement("option");
          opt.value = val;
          opt.textContent =
            val === "new"
              ? "New"
              : val === "approved"
                ? "Approved"
                : val === "hold"
                  ? "Hold"
                  : val;
          filterSelect.append(opt);
        }
      } else {
        filterLabel.htmlFor = "category-filter-select";
        filterLabel.textContent = "Category";
        filterSelect.id = "category-filter-select";
        filterSelect.dataset.testid = "category-filter";
        filterSelect.setAttribute("aria-label", "Filter by category");

        const catSet = new Set<string>(state.availableFilterValues ?? state.availableCategories);
        if (activeValue.length > 0) {
          catSet.add(activeValue);
        }
        for (const r of state.rows) {
          catSet.add(r.category);
        }
        const sortedCats = Array.from(catSet).sort((a, b) => a.localeCompare(b));
        for (const cat of sortedCats) {
          const opt = doc.createElement("option");
          opt.value = cat;
          opt.textContent = cat;
          filterSelect.append(opt);
        }
      }
      filterSelect.value = activeValue;
    } else if (filterGroup.parentElement === toolbar) {
      filterGroup.remove();
    }

    if (showAi) {
      if (aiSuggestBtn.parentElement !== actionGroup) {
        actionGroup.append(aiSuggestBtn);
      }
      aiSuggestBtn.hidden = false;
      aiSuggestBtn.disabled = Boolean(state.busy);
    } else if (aiSuggestBtn.parentElement === actionGroup) {
      aiSuggestBtn.remove();
    }
    importBtn.disabled = Boolean(state.busy);
    exportBtn.disabled = Boolean(state.busy);

    // Status banner
    statusBanner.className =
      state.statusBanner.kind === "error"
        ? "review-status-banner is-error"
        : "review-status-banner";
    statusBanner.setAttribute("role", state.statusBanner.kind === "error" ? "alert" : "status");
    statusBanner.textContent = state.statusBanner.message;

    // Conflict banner
    if (state.conflict) {
      const conflict = state.conflict;
      conflictBanner.hidden = false;
      conflictBanner.replaceChildren();

      const msgP = doc.createElement("div");
      const serverDetails = conflict.serverRow
        ? ` Server row is now v${conflict.currentRevision} (status: ${conflict.serverRow.status}, note: "${conflict.serverRow.note}").`
        : ` Server revision is v${conflict.currentRevision}.`;
      msgP.textContent = `${conflict.message}${serverDetails} Your unsaved draft (status: ${conflict.draft.status}, note: "${conflict.draft.note}") was preserved.`;

      const btnRow = doc.createElement("div");
      btnRow.className = "review-banner-actions";

      const reapplyBtn = doc.createElement("button");
      reapplyBtn.type = "button";
      reapplyBtn.className = "review-btn review-btn-primary";
      reapplyBtn.dataset.testid = "conflict-reapply-btn";
      reapplyBtn.textContent = `Reapply Draft (v${conflict.currentRevision})`;
      reapplyBtn.addEventListener("click", () => {
        if (callbacks.onConflictReapply) {
          void callbacks.onConflictReapply(conflict, createOperationId());
        }
      });

      const discardBtn = doc.createElement("button");
      discardBtn.type = "button";
      discardBtn.className = "review-btn";
      discardBtn.dataset.testid = "conflict-discard-btn";
      discardBtn.textContent = "Refresh / Discard Draft";
      discardBtn.addEventListener("click", () => {
        callbacks.onConflictDiscard?.(conflict.rowId);
      });

      btnRow.append(reapplyBtn, discardBtn);
      conflictBanner.append(msgP, btnRow);
    } else {
      conflictBanner.hidden = true;
      conflictBanner.replaceChildren();
    }

    // AI Suggestion banner
    if (state.aiSuggestion) {
      const ai = state.aiSuggestion;
      aiBanner.hidden = false;
      aiBanner.replaceChildren();

      const msgDiv = doc.createElement("div");
      msgDiv.textContent = `AI Suggestion (${ai.route}, receipt ${ai.receiptId}) for [${ai.rowIds.join(", ")}]: ${ai.suggestion}`;

      const btnRow = doc.createElement("div");
      btnRow.className = "review-banner-actions";

      const acceptBtn = doc.createElement("button");
      acceptBtn.type = "button";
      acceptBtn.className = "review-btn review-btn-primary";
      acceptBtn.dataset.testid = "ai-accept-btn";
      acceptBtn.textContent = "Accept Suggestion";
      acceptBtn.addEventListener("click", () => {
        if (callbacks.onAiAccept) {
          void callbacks.onAiAccept(ai);
        }
      });

      const dismissBtn = doc.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "review-btn";
      dismissBtn.dataset.testid = "ai-dismiss-btn";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", () => {
        callbacks.onAiDismiss?.();
      });

      btnRow.append(acceptBtn, dismissBtn);
      aiBanner.append(msgDiv, btnRow);
    } else {
      aiBanner.hidden = true;
      aiBanner.replaceChildren();
    }

    // Table columns & rows
    renderHeaderColumns(view, showAi, editableFields);
    const totalColumns = view.columns.length + (showAi ? 1 : 0) + 1;

    if (state.rows.length === 0) {
      rowRefs.clear();
      tbody.replaceChildren();
      const emptyTr = doc.createElement("tr");
      emptyTr.className = "review-empty-row";
      const emptyTd = doc.createElement("td");
      emptyTd.className = "review-empty-cell";
      emptyTd.colSpan = totalColumns;
      emptyTd.textContent = "No records to display.";
      emptyTr.append(emptyTd);
      tbody.append(emptyTr);
    } else {
      // Remove empty row if present
      const emptyRow = tbody.querySelector(".review-empty-row");
      if (emptyRow) emptyRow.remove();

      const liveIds = new Set(state.rows.map((r) => r.id));
      for (const [id, refs] of rowRefs.entries()) {
        if (!liveIds.has(id)) {
          refs.tr.remove();
          rowRefs.delete(id);
        }
      }

      const activeEl = doc.activeElement;

      for (const row of state.rows) {
        let refs = rowRefs.get(row.id);
        if (!refs) {
          refs = buildRowElement(row, view, showAi, editableFields);
          rowRefs.set(row.id, refs);
        }
        if (refs.tr.parentElement !== tbody) {
          tbody.append(refs.tr);
        }

        const draft = state.drafts.get(row.id);
        if (refs.selectCheckbox) {
          refs.selectCheckbox.checked = state.selectedRowIds.has(row.id);
          refs.selectCheckbox.disabled = Boolean(state.busy);
        }
        if (refs.categoryCell) {
          refs.categoryCell.textContent = row.category;
        }
        if (refs.amountCell) {
          refs.amountCell.textContent = formatMinorUnits(
            row.amountMinor,
            row.currency,
            moneyField.scale,
          );
        }
        if (refs.statusSelect) {
          const desiredStatus = draft?.status ?? row.status;
          if (activeEl !== refs.statusSelect && refs.statusSelect.value !== desiredStatus) {
            refs.statusSelect.value = desiredStatus;
          }
          refs.statusSelect.disabled = Boolean(state.busy);
        }
        if (refs.noteInput) {
          const desiredNote = draft?.note ?? row.note;
          if (activeEl !== refs.noteInput && refs.noteInput.value !== desiredNote) {
            refs.noteInput.value = desiredNote;
          }
          refs.noteInput.disabled = Boolean(state.busy);
        }
        refs.saveBtn.disabled = Boolean(state.busy);
        syncRowVisualState(row, refs);
      }

      // Ensure DOM row order matches state.rows
      for (let i = 0; i < state.rows.length; i++) {
        const row = state.rows[i];
        if (!row) continue;
        const refs = rowRefs.get(row.id);
        if (!refs) continue;
        const currentAtIdx = tbody.children[i];
        if (currentAtIdx !== refs.tr) {
          tbody.insertBefore(refs.tr, currentAtIdx ?? null);
        }
      }
    }

    // Footer totals
    const summary = computeFooterTotals(state.page, state.rows, state.spec, state.allTotals);
    tfoot.replaceChildren();
    const footTr = doc.createElement("tr");
    const footTd = doc.createElement("td");
    footTd.colSpan = totalColumns;

    const footWrap = doc.createElement("div");
    footWrap.className = "review-footer-row";

    const scopeLabel = doc.createElement("span");
    scopeLabel.textContent =
      summary.scope === "all"
        ? `Total (all ${summary.rowCount} record${summary.rowCount === 1 ? "" : "s"})`
        : `Filtered Total (${summary.rowCount} record${summary.rowCount === 1 ? "" : "s"})`;

    const totalSpan = doc.createElement("span");
    totalSpan.className = "review-footer-total";
    totalSpan.dataset.testid = "footer-total-value";

    if (summary.isMultiCurrency) {
      for (const bucket of summary.buckets) {
        const bSpan = doc.createElement("span");
        bSpan.className = "review-footer-bucket";
        bSpan.dataset.currency = bucket.currency;
        bSpan.textContent = `${bucket.currency}: ${bucket.formatted}`;
        totalSpan.append(bSpan);
      }
    } else {
      const only = summary.buckets[0];
      totalSpan.textContent = only ? only.formatted : "$0.00";
    }

    footWrap.append(scopeLabel, totalSpan);
    footTd.append(footWrap);
    footTr.append(footTd);
    tfoot.append(footTr);
  }

  render(initialState);

  return {
    update(nextState: ReviewTableState): void {
      render(nextState);
    },
    destroy(): void {
      filterSelect.removeEventListener("change", onFilterSelectChange);
      clearFilterBtn.removeEventListener("click", onClearFilterClick);
      importBtn.removeEventListener("click", onImportClick);
      exportBtn.removeEventListener("click", onExportClick);
      aiSuggestBtn.removeEventListener("click", onAiSuggestClick);
      container.replaceChildren();
    },
  };
}
