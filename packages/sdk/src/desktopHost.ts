export const SDK_MAJOR_VERSION = 1 as const;
export const MAX_LIST_LIMIT = 500;
export const MAX_NOTE_BYTES = 65_536;
export const MAX_AI_ROW_IDS = 100;

export const FORBIDDEN_AUTHORITY_KEYS = [
  "appId",
  "providerUrl",
  "url",
  "sql",
  "path",
  "filePath",
  "grantScope",
  "scope",
  "windowLabel",
] as const;

export type Status = "new" | "approved" | "hold";
export type FilterField = "category" | "status";

export type Row = {
  id: string;
  category: string;
  amountMinor: string;
  currency: string;
  status: Status;
  note: string;
  revision: number;
};

export type Page = {
  rows: Row[];
  next?: string;
  filteredTotalMinor: string;
  filteredTotalsByCurrency?: Record<string, string>;
};

export type ReviewPatch = {
  status?: Status;
  note?: string;
};

export type RecordsListQuery = {
  category?: string;
  filterField?: FilterField;
  filterValue?: string;
  cursor?: string;
  limit: number;
};

export type RecordsUpdateQuery = {
  id: string;
  expectedRevision: number;
  patch: ReviewPatch;
  operationId: string;
};

export type FilesImportTableResult = {
  batchId: string;
  rows: number;
  canceled?: boolean;
};

export type FilesExportViewQuery = {
  category?: string;
  filterField?: FilterField;
  filterValue?: string;
};

export type FilesExportViewResult = {
  written: number;
  canceled?: boolean;
};

export type AiSuggestQuery = {
  purpose: "review-anomaly";
  rowIds: string[];
};

export type AiSuggestResult = {
  suggestion: string;
  route: "local" | "cloud";
  receiptId: string;
};

export type VersionHandshake = {
  sdkMajor: number;
};

export type DesktopHostErrorCode =
  | "OPERATION_CONFLICT"
  | "REVISION_CONFLICT"
  | "CAPABILITY_UNAVAILABLE"
  | "BUDGET_INSUFFICIENT"
  | "VALIDATION_ERROR"
  | "STORAGE_ERROR";

export type DesktopHostErrorReason =
  | "OFFLINE"
  | "USER_DENIED"
  | "CONSENT_EXPIRED"
  | "MODEL_MISSING"
  | "CAPABILITY_REVOKED"
  | "QUOTA_EXCEEDED"
  | "DISK_FULL"
  | "INVALID_DATA"
  | "FORBIDDEN_AUTHORITY"
  | "UNSUPPORTED_VERSION";

export type DesktopHostError = {
  code: DesktopHostErrorCode;
  retryable: boolean;
  requestId: string;
  currentRevision?: number;
  reason?: DesktopHostErrorReason;
  message?: string;
};

export interface DesktopHostV1 {
  records: {
    list(q: RecordsListQuery): Promise<Page>;
    update(q: RecordsUpdateQuery): Promise<Row>;
  };
  files: {
    importTable(): Promise<FilesImportTableResult>;
    exportView(q: FilesExportViewQuery): Promise<FilesExportViewResult>;
  };
  ai: {
    suggest(q: AiSuggestQuery): Promise<AiSuggestResult>;
  };
  lifecycle: {
    ready(): Promise<void>;
  };
}

export class DesktopHostValidationError extends Error {
  readonly code = "VALIDATION_ERROR" as const;
  readonly reason: DesktopHostErrorReason;

  constructor(message: string, reason: DesktopHostErrorReason = "INVALID_DATA") {
    super(message);
    this.name = "DesktopHostValidationError";
    this.reason = reason;
  }
}

const MINOR_UNITS_RE = /^-?(0|[1-9][0-9]*)$/;
const ISO4217_RE = /^[A-Z]{3}$/;
const I64_MIN = -9223372036854775808n;
const I64_MAX = 9223372036854775807n;
const UTF8_ENCODER = new TextEncoder();

function utf8ByteLength(s: string): number {
  return UTF8_ENCODER.encode(s).length;
}

const VALID_STATUSES: readonly Status[] = ["new", "approved", "hold"];
const VALID_ERROR_CODES: readonly DesktopHostErrorCode[] = [
  "OPERATION_CONFLICT",
  "REVISION_CONFLICT",
  "CAPABILITY_UNAVAILABLE",
  "BUDGET_INSUFFICIENT",
  "VALIDATION_ERROR",
  "STORAGE_ERROR",
];
const VALID_ERROR_REASONS: readonly DesktopHostErrorReason[] = [
  "OFFLINE",
  "USER_DENIED",
  "CONSENT_EXPIRED",
  "MODEL_MISSING",
  "CAPABILITY_REVOKED",
  "QUOTA_EXCEEDED",
  "DISK_FULL",
  "INVALID_DATA",
  "FORBIDDEN_AUTHORITY",
  "UNSUPPORTED_VERSION",
];

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function checkNoForbiddenAuthorityKeys(value: unknown): void {
  if (Array.isArray(value)) {
    for (const item of value) checkNoForbiddenAuthorityKeys(item);
    return;
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      if ((FORBIDDEN_AUTHORITY_KEYS as readonly string[]).includes(key)) {
        throw new DesktopHostValidationError(
          `Forbidden authority parameter '${key}'`,
          "FORBIDDEN_AUTHORITY",
        );
      }
      checkNoForbiddenAuthorityKeys(value[key]);
    }
  }
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], ctx: string): void {
  checkNoForbiddenAuthorityKeys(obj);
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new DesktopHostValidationError(`${ctx}: unknown field '${key}'`);
    }
  }
}

export function parseMinorUnits(value: unknown): bigint {
  if (typeof value !== "string" || value === "-0" || !MINOR_UNITS_RE.test(value)) {
    throw new DesktopHostValidationError(
      `Invalid minor-unit integer string: ${JSON.stringify(value)}`,
    );
  }
  const parsed = BigInt(value);
  if (parsed < I64_MIN || parsed > I64_MAX) {
    throw new DesktopHostValidationError(`Minor-unit integer '${value}' exceeds signed 64-bit range`);
  }
  return parsed;
}

export function validateIso4217Currency(value: unknown): string {
  if (typeof value !== "string" || !ISO4217_RE.test(value)) {
    throw new DesktopHostValidationError(
      `Currency must be 3-letter uppercase ISO-4217 code, got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

export function validateVersionHandshake(input: unknown): VersionHandshake {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("VersionHandshake must be an object");
  }
  assertAllowedKeys(input, ["sdkMajor"], "VersionHandshake");
  if (input.sdkMajor !== SDK_MAJOR_VERSION) {
    throw new DesktopHostValidationError(
      `Unsupported SDK major version: expected ${SDK_MAJOR_VERSION}, got ${String(input.sdkMajor)}`,
      "UNSUPPORTED_VERSION",
    );
  }
  return { sdkMajor: 1 };
}

function validateFilterPair(
  input: Record<string, unknown>,
  ctx: string,
): { category?: string; filterField?: FilterField; filterValue?: string } {
  const hasCategory = input.category !== undefined;
  const hasField = input.filterField !== undefined;
  const hasValue = input.filterValue !== undefined;

  if (hasField !== hasValue) {
    throw new DesktopHostValidationError(
      `${ctx} filterField and filterValue must be provided together`,
    );
  }
  if (hasCategory && hasField) {
    throw new DesktopHostValidationError(
      `${ctx} cannot specify both category and filterField`,
    );
  }

  const out: { category?: string; filterField?: FilterField; filterValue?: string } = {};
  if (hasCategory) {
    if (
      typeof input.category !== "string" ||
      utf8ByteLength(input.category) === 0 ||
      utf8ByteLength(input.category) > 256
    ) {
      throw new DesktopHostValidationError(`${ctx} category must be 1..256 UTF-8 bytes`);
    }
    out.category = input.category;
  }
  if (hasField && hasValue) {
    if (input.filterField !== "category" && input.filterField !== "status") {
      throw new DesktopHostValidationError(
        `${ctx} unknown filterField '${String(input.filterField)}'`,
      );
    }
    if (
      typeof input.filterValue !== "string" ||
      utf8ByteLength(input.filterValue) === 0 ||
      utf8ByteLength(input.filterValue) > 256
    ) {
      throw new DesktopHostValidationError(`${ctx} filterValue must be 1..256 UTF-8 bytes`);
    }
    if (
      input.filterField === "status" &&
      !(VALID_STATUSES as readonly string[]).includes(input.filterValue)
    ) {
      throw new DesktopHostValidationError(
        `${ctx} invalid status filterValue '${input.filterValue}'`,
      );
    }
    out.filterField = input.filterField;
    out.filterValue = input.filterValue;
  }
  return out;
}

export function validateRecordsListRequest(input: unknown): RecordsListQuery {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("records.list request must be an object");
  }
  assertAllowedKeys(
    input,
    ["category", "filterField", "filterValue", "cursor", "limit"],
    "records.list",
  );
  if (
    typeof input.limit !== "number" ||
    !Number.isInteger(input.limit) ||
    input.limit < 1 ||
    input.limit > MAX_LIST_LIMIT
  ) {
    throw new DesktopHostValidationError(`records.list limit must be integer 1..${MAX_LIST_LIMIT}`);
  }
  const filter = validateFilterPair(input, "records.list");
  const out: RecordsListQuery = { limit: input.limit, ...filter };
  if (input.cursor !== undefined) {
    if (
      typeof input.cursor !== "string" ||
      utf8ByteLength(input.cursor) === 0 ||
      utf8ByteLength(input.cursor) > 1024
    ) {
      throw new DesktopHostValidationError("records.list cursor must be 1..1024 UTF-8 bytes");
    }
    out.cursor = input.cursor;
  }
  return out;
}

export function validateRecordsUpdateRequest(input: unknown): RecordsUpdateQuery {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("records.update request must be an object");
  }
  assertAllowedKeys(
    input,
    ["id", "expectedRevision", "patch", "operationId"],
    "records.update",
  );
  if (typeof input.id !== "string" || utf8ByteLength(input.id) === 0 || utf8ByteLength(input.id) > 256) {
    throw new DesktopHostValidationError("records.update id must be 1..256 UTF-8 bytes");
  }
  if (
    typeof input.expectedRevision !== "number" ||
    !Number.isSafeInteger(input.expectedRevision) ||
    input.expectedRevision < 0
  ) {
    throw new DesktopHostValidationError("records.update expectedRevision must be safe integer >= 0");
  }
  if (
    typeof input.operationId !== "string" ||
    utf8ByteLength(input.operationId) === 0 ||
    utf8ByteLength(input.operationId) > 256
  ) {
    throw new DesktopHostValidationError("records.update operationId must be 1..256 UTF-8 bytes");
  }
  if (!isPlainObject(input.patch)) {
    throw new DesktopHostValidationError("records.update patch must be an object");
  }
  assertAllowedKeys(input.patch, ["status", "note"], "records.update.patch");
  const patch: ReviewPatch = {};
  if (input.patch.status !== undefined) {
    if (
      typeof input.patch.status !== "string" ||
      !(VALID_STATUSES as readonly string[]).includes(input.patch.status)
    ) {
      throw new DesktopHostValidationError(`Invalid status '${String(input.patch.status)}'`);
    }
    patch.status = input.patch.status as Status;
  }
  if (input.patch.note !== undefined) {
    if (
      typeof input.patch.note !== "string" ||
      utf8ByteLength(input.patch.note) > MAX_NOTE_BYTES
    ) {
      throw new DesktopHostValidationError(`note must be string <= ${MAX_NOTE_BYTES} bytes`);
    }
    patch.note = input.patch.note;
  }
  if (patch.status === undefined && patch.note === undefined) {
    throw new DesktopHostValidationError("records.update patch must include status or note");
  }
  return {
    id: input.id,
    expectedRevision: input.expectedRevision,
    patch,
    operationId: input.operationId,
  };
}

export function validateFilesExportViewRequest(input: unknown): FilesExportViewQuery {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("files.exportView request must be an object");
  }
  assertAllowedKeys(input, ["category", "filterField", "filterValue"], "files.exportView");
  return validateFilterPair(input, "files.exportView");
}

export function validateAiSuggestRequest(input: unknown): AiSuggestQuery {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("ai.suggest request must be an object");
  }
  assertAllowedKeys(input, ["purpose", "rowIds"], "ai.suggest");
  if (input.purpose !== "review-anomaly") {
    throw new DesktopHostValidationError("ai.suggest purpose must be 'review-anomaly'");
  }
  if (!Array.isArray(input.rowIds) || input.rowIds.length === 0 || input.rowIds.length > MAX_AI_ROW_IDS) {
    throw new DesktopHostValidationError(`ai.suggest rowIds must have 1..${MAX_AI_ROW_IDS} items`);
  }
  const seen = new Set<string>();
  const rowIds: string[] = [];
  for (const rid of input.rowIds) {
    if (typeof rid !== "string" || utf8ByteLength(rid) === 0 || utf8ByteLength(rid) > 256) {
      throw new DesktopHostValidationError("ai.suggest rowId must be 1..256 UTF-8 bytes");
    }
    if (seen.has(rid)) {
      throw new DesktopHostValidationError(`ai.suggest duplicate rowId '${rid}'`);
    }
    seen.add(rid);
    rowIds.push(rid);
  }
  return { purpose: "review-anomaly", rowIds };
}

export function validateRow(input: unknown): Row {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("Row must be an object");
  }
  assertAllowedKeys(
    input,
    ["id", "category", "amountMinor", "currency", "status", "note", "revision"],
    "Row",
  );
  if (typeof input.id !== "string" || utf8ByteLength(input.id) === 0 || utf8ByteLength(input.id) > 256) {
    throw new DesktopHostValidationError("Row id invalid");
  }
  if (
    typeof input.category !== "string" ||
    utf8ByteLength(input.category) === 0 ||
    utf8ByteLength(input.category) > 256
  ) {
    throw new DesktopHostValidationError("Row category invalid");
  }
  parseMinorUnits(input.amountMinor);
  const currency = validateIso4217Currency(input.currency);
  if (
    typeof input.status !== "string" ||
    !(VALID_STATUSES as readonly string[]).includes(input.status)
  ) {
    throw new DesktopHostValidationError("Row status invalid");
  }
  if (
    typeof input.note !== "string" ||
    utf8ByteLength(input.note) > MAX_NOTE_BYTES
  ) {
    throw new DesktopHostValidationError("Row note invalid");
  }
  if (
    typeof input.revision !== "number" ||
    !Number.isSafeInteger(input.revision) ||
    input.revision < 0
  ) {
    throw new DesktopHostValidationError("Row revision invalid");
  }
  return {
    id: input.id,
    category: input.category,
    amountMinor: input.amountMinor as string,
    currency,
    status: input.status as Status,
    note: input.note,
    revision: input.revision,
  };
}

export function validatePage(input: unknown): Page {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("Page must be an object");
  }
  assertAllowedKeys(
    input,
    ["rows", "next", "filteredTotalMinor", "filteredTotalsByCurrency"],
    "Page",
  );
  if (!Array.isArray(input.rows)) {
    throw new DesktopHostValidationError("Page.rows must be an array");
  }
  const rows = input.rows.map(validateRow);
  const rowCurrencies = new Set<string>(rows.map((r) => r.currency));
  parseMinorUnits(input.filteredTotalMinor);
  const out: Page = {
    rows,
    filteredTotalMinor: input.filteredTotalMinor as string,
  };
  if (input.next !== undefined) {
    if (typeof input.next !== "string" || input.next.length === 0) {
      throw new DesktopHostValidationError("Page.next must be a non-empty string");
    }
    out.next = input.next;
  }
  if (rowCurrencies.size > 1 && input.filteredTotalsByCurrency === undefined) {
    throw new DesktopHostValidationError(
      "mixed-currency Page rows require filteredTotalsByCurrency",
    );
  }
  if (input.filteredTotalsByCurrency !== undefined) {
    if (!isPlainObject(input.filteredTotalsByCurrency)) {
      throw new DesktopHostValidationError("Page.filteredTotalsByCurrency must be an object");
    }
    const byCur: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.filteredTotalsByCurrency)) {
      validateIso4217Currency(k);
      parseMinorUnits(v);
      byCur[k] = v as string;
    }
    if (rows.length === 0 && Object.keys(byCur).length > 0) {
      throw new DesktopHostValidationError(
        "empty Page rows require empty filteredTotalsByCurrency",
      );
    }
    for (const cur of rowCurrencies) {
      if (!Object.hasOwn(byCur, cur)) {
        throw new DesktopHostValidationError(
          `filteredTotalsByCurrency missing currency '${cur}' present in rows`,
        );
      }
    }
    out.filteredTotalsByCurrency = byCur;
  }
  return out;
}

export function validateFilesImportTableResult(input: unknown): FilesImportTableResult {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("files.importTable result must be an object");
  }
  assertAllowedKeys(input, ["batchId", "rows", "canceled"], "files.importTable.result");
  if (typeof input.batchId !== "string") {
    throw new DesktopHostValidationError("batchId must be string");
  }
  if (typeof input.rows !== "number" || !Number.isSafeInteger(input.rows) || input.rows < 0) {
    throw new DesktopHostValidationError("rows must be non-negative safe integer");
  }
  if (input.canceled !== undefined && typeof input.canceled !== "boolean") {
    throw new DesktopHostValidationError("canceled must be boolean");
  }
  if (input.canceled === true) {
    if (input.batchId !== "" || input.rows !== 0) {
      throw new DesktopHostValidationError("canceled importTable must have batchId='' and rows=0");
    }
  } else if (input.batchId.length === 0) {
    throw new DesktopHostValidationError("non-canceled importTable must have non-empty batchId");
  }
  const out: FilesImportTableResult = { batchId: input.batchId, rows: input.rows };
  if (input.canceled !== undefined) out.canceled = input.canceled;
  return out;
}

export function validateFilesExportViewResult(input: unknown): FilesExportViewResult {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("files.exportView result must be an object");
  }
  assertAllowedKeys(input, ["written", "canceled"], "files.exportView.result");
  if (typeof input.written !== "number" || !Number.isSafeInteger(input.written) || input.written < 0) {
    throw new DesktopHostValidationError("written must be non-negative safe integer");
  }
  if (input.canceled !== undefined && typeof input.canceled !== "boolean") {
    throw new DesktopHostValidationError("canceled must be boolean");
  }
  if (input.canceled === true && input.written !== 0) {
    throw new DesktopHostValidationError("canceled exportView must have written=0");
  }
  const out: FilesExportViewResult = { written: input.written };
  if (input.canceled !== undefined) out.canceled = input.canceled;
  return out;
}

export function validateAiSuggestResult(input: unknown): AiSuggestResult {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("ai.suggest result must be an object");
  }
  assertAllowedKeys(input, ["suggestion", "route", "receiptId"], "ai.suggest.result");
  if (typeof input.suggestion !== "string" || input.suggestion.length === 0) {
    throw new DesktopHostValidationError("suggestion must be non-empty string");
  }
  if (input.route !== "local" && input.route !== "cloud") {
    throw new DesktopHostValidationError("route must be 'local' or 'cloud'");
  }
  if (typeof input.receiptId !== "string" || input.receiptId.length === 0) {
    throw new DesktopHostValidationError("receiptId must be non-empty string");
  }
  return { suggestion: input.suggestion, route: input.route, receiptId: input.receiptId };
}

export function validateDesktopHostError(input: unknown): DesktopHostError {
  if (!isPlainObject(input)) {
    throw new DesktopHostValidationError("DesktopHostError must be an object");
  }
  assertAllowedKeys(
    input,
    ["code", "retryable", "requestId", "currentRevision", "reason", "message"],
    "DesktopHostError",
  );
  if (
    typeof input.code !== "string" ||
    !(VALID_ERROR_CODES as readonly string[]).includes(input.code)
  ) {
    throw new DesktopHostValidationError(`Unknown DesktopHostError code '${String(input.code)}'`);
  }
  if (typeof input.retryable !== "boolean") {
    throw new DesktopHostValidationError("DesktopHostError.retryable must be boolean");
  }
  if (typeof input.requestId !== "string" || input.requestId.length === 0) {
    throw new DesktopHostValidationError("DesktopHostError.requestId must be non-empty");
  }
  if (input.code === "REVISION_CONFLICT") {
    if (
      typeof input.currentRevision !== "number" ||
      !Number.isSafeInteger(input.currentRevision) ||
      input.currentRevision < 0
    ) {
      throw new DesktopHostValidationError(
        "REVISION_CONFLICT error must include non-negative safe integer currentRevision",
      );
    }
  } else if (input.currentRevision !== undefined) {
    throw new DesktopHostValidationError("currentRevision is only valid for REVISION_CONFLICT");
  }
  if (
    input.reason !== undefined &&
    (typeof input.reason !== "string" ||
      !(VALID_ERROR_REASONS as readonly string[]).includes(input.reason))
  ) {
    throw new DesktopHostValidationError(`Unknown DesktopHostError reason '${String(input.reason)}'`);
  }
  if (input.message !== undefined && typeof input.message !== "string") {
    throw new DesktopHostValidationError("DesktopHostError.message must be string");
  }
  const out: DesktopHostError = {
    code: input.code as DesktopHostErrorCode,
    retryable: input.retryable,
    requestId: input.requestId,
  };
  if (input.currentRevision !== undefined) out.currentRevision = input.currentRevision;
  if (input.reason !== undefined) out.reason = input.reason as DesktopHostErrorReason;
  if (input.message !== undefined) out.message = input.message;
  return out;
}

export type HostWindowLike = {
  desktopHost?: unknown;
  __ANTROPIC_HOST_HANDSHAKE__?: unknown;
};

export type GetDesktopHostOptions = {
  /**
   * Explicit opt-out for unit-test mocks that do not inject `__ANTROPIC_HOST_HANDSHAKE__`.
   * Production hosts MUST supply `{ sdkMajor: 1 }`.
   */
  allowMissingHandshake?: boolean;
};

/**
 * Binds and validates `window.desktopHost` with explicit SDK major version handshake (`sdkMajor === 1`)
 * and runtime input/output validation on all 6 methods.
 */
export function getDesktopHost(
  win: HostWindowLike = (globalThis as unknown as HostWindowLike),
  options?: GetDesktopHostOptions,
): DesktopHostV1 {
  if (win.__ANTROPIC_HOST_HANDSHAKE__ === undefined) {
    if (options?.allowMissingHandshake !== true) {
      throw new DesktopHostValidationError(
        "Missing required __ANTROPIC_HOST_HANDSHAKE__ ({ sdkMajor: 1 })",
        "UNSUPPORTED_VERSION",
      );
    }
  } else {
    validateVersionHandshake(win.__ANTROPIC_HOST_HANDSHAKE__);
  }

  const raw = win.desktopHost;
  if (!isPlainObject(raw)) {
    throw new DesktopHostValidationError("window.desktopHost is not available", "UNSUPPORTED_VERSION");
  }
  if (
    !isPlainObject(raw.records) ||
    typeof raw.records.list !== "function" ||
    typeof raw.records.update !== "function" ||
    !isPlainObject(raw.files) ||
    typeof raw.files.importTable !== "function" ||
    typeof raw.files.exportView !== "function" ||
    !isPlainObject(raw.ai) ||
    typeof raw.ai.suggest !== "function" ||
    !isPlainObject(raw.lifecycle) ||
    typeof raw.lifecycle.ready !== "function"
  ) {
    throw new DesktopHostValidationError(
      "window.desktopHost does not implement DesktopHostV1 interface",
      "UNSUPPORTED_VERSION",
    );
  }

  const rawRecords = raw.records as DesktopHostV1["records"];
  const rawFiles = raw.files as DesktopHostV1["files"];
  const rawAi = raw.ai as DesktopHostV1["ai"];
  const rawLifecycle = raw.lifecycle as DesktopHostV1["lifecycle"];

  return {
    records: {
      async list(q: RecordsListQuery): Promise<Page> {
        const validated = validateRecordsListRequest(q);
        const res = await rawRecords.list(validated);
        return validatePage(res);
      },
      async update(q: RecordsUpdateQuery): Promise<Row> {
        const validated = validateRecordsUpdateRequest(q);
        const res = await rawRecords.update(validated);
        return validateRow(res);
      },
    },
    files: {
      async importTable(): Promise<FilesImportTableResult> {
        if (arguments.length > 0) {
          throw new DesktopHostValidationError(
            "files.importTable accepts no arguments",
            "FORBIDDEN_AUTHORITY",
          );
        }
        const res = await rawFiles.importTable();
        return validateFilesImportTableResult(res);
      },
      async exportView(q: FilesExportViewQuery): Promise<FilesExportViewResult> {
        const validated = validateFilesExportViewRequest(q);
        const res = await rawFiles.exportView(validated);
        return validateFilesExportViewResult(res);
      },
    },
    ai: {
      async suggest(q: AiSuggestQuery): Promise<AiSuggestResult> {
        const validated = validateAiSuggestRequest(q);
        const res = await rawAi.suggest(validated);
        return validateAiSuggestResult(res);
      },
    },
    lifecycle: {
      async ready(): Promise<void> {
        await rawLifecycle.ready();
      },
    },
  };
}
