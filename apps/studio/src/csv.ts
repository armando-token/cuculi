import { parseMinorUnits, validateIso4217Currency, type Page, type Row, type Status } from "@antropic/sdk";
import type {
  DelimiterOption,
  InferredColumnSchema,
  ParsedSpreadsheetResult,
  TargetColumnRole,
} from "./types.js";

const VALID_STATUSES = new Set<Status>(["new", "approved", "hold"]);
const FORMULA_PREFIXES = new Set(["=", "+", "-", "@", "\t", "\r"]);
const KNOWN_ISO4217_CURRENCIES: Set<string> = (() => {
  try {
    const fn = (Intl as { supportedValuesOf?: (key: string) => string[] }).supportedValuesOf;
    if (typeof fn === "function") {
      return new Set(fn("currency").map((c) => c.toUpperCase()));
    }
  } catch {
    // Fallback below
  }
  return new Set([
    "USD", "EUR", "GBP", "JPY", "CAD", "AUD", "CHF", "CNY", "HKD", "SGD",
    "NZD", "SEK", "NOK", "DKK", "INR", "BRL", "MXN", "KRW", "ZAR",
  ]);
})();

function validateRealIso4217Currency(rawCur: string): string {
  const iso = validateIso4217Currency(rawCur);
  if (!KNOWN_ISO4217_CURRENCIES.has(iso)) {
    throw new Error(`Unknown ISO-4217 currency code '${iso}'`);
  }
  return iso;
}

export function stripUtf8Bom(text: string): string {
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
}

export function decodeUtf8Strict(bytes: Uint8Array): string {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  return stripUtf8Bom(decoder.decode(bytes));
}

export function detectDelimiter(text: string): "comma" | "tab" | "semicolon" {
  const clean = stripUtf8Bom(text);
  let firstLine = "";
  let inQuotes = false;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if ((ch === "\n" || ch === "\r") && !inQuotes) {
      firstLine = clean.slice(0, i);
      break;
    }
  }
  if (!firstLine) {
    firstLine = clean;
  }
  const counts = {
    comma: (firstLine.match(/,/g) ?? []).length,
    tab: (firstLine.match(/\t/g) ?? []).length,
    semicolon: (firstLine.match(/;/g) ?? []).length,
  };
  if (counts.tab > counts.comma && counts.tab >= counts.semicolon) return "tab";
  if (counts.semicolon > counts.comma && counts.semicolon > counts.tab) return "semicolon";
  return "comma";
}

function delimiterChar(d: "comma" | "tab" | "semicolon"): string {
  if (d === "tab") return "\t";
  if (d === "semicolon") return ";";
  return ",";
}

/**
 * RFC-4180 compliant parser supporting UTF-8 BOM, CRLF/LF, multiline quoted cells,
 * and escaped double-quotes ("").
 */
export function parseDelimitedRecords(
  rawText: string,
  delimiterOpt: DelimiterOption = "auto",
): { delimiter: "comma" | "tab" | "semicolon"; records: string[][] } {
  const text = stripUtf8Bom(rawText);
  const resolved = delimiterOpt === "auto" ? detectDelimiter(text) : delimiterOpt;
  const sep = delimiterChar(resolved);

  const records: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let fieldStart = true;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (fieldStart && ch === '"') {
      inQuotes = true;
      fieldStart = false;
      continue;
    }

    if (ch === sep) {
      row.push(field);
      field = "";
      fieldStart = true;
      continue;
    }

    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") {
        i += 1;
      }
      row.push(field);
      // Skip completely trailing blank line
      if (!(row.length === 1 && row[0] === "" && i >= text.length - 1)) {
        records.push(row);
      }
      row = [];
      field = "";
      fieldStart = true;
      continue;
    }

    field += ch;
    fieldStart = false;
  }

  if (inQuotes) {
    throw new Error("Unterminated quoted CSV field");
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    records.push(row);
  }

  // Filter trailing completely empty rows
  while (records.length > 1) {
    const last = records[records.length - 1];
    if (last && last.length === 1 && last[0] === "") {
      records.pop();
    } else {
      break;
    }
  }

  return { delimiter: resolved, records };
}

export function inferColumnRole(header: string): TargetColumnRole {
  const norm = header.trim().toLowerCase();
  if (norm === "id" || norm === "row_id" || norm === "external_id" || norm === "ref") return "id";
  if (norm === "category" || norm === "dept" || norm === "department" || norm === "group") return "category";
  if (
    norm === "amount" ||
    norm === "amount_usd" ||
    norm === "amountusd" ||
    norm === "amountminor" ||
    norm === "amount_minor" ||
    norm === "cost" ||
    norm === "total" ||
    norm === "price"
  ) {
    return "amountMinor";
  }
  if (norm === "currency" || norm === "curr" || norm === "ccy") return "currency";
  if (norm === "status" || norm === "state" || norm === "review_status") return "status";
  if (norm === "note" || norm === "notes" || norm === "memo" || norm === "description") return "note";
  return "ignore";
}

/**
 * Exact decimal string -> base-10 minor unit integer string using BigInt only (scale=2 default).
 */
export function parseDecimalToMinorUnits(raw: string, scale = 2): string {
  const trimmed = raw.trim();
  if (!trimmed) return "0";
  const match = /^([+-])?(\d+)(?:\.(\d+))?$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid decimal money amount '${trimmed}'`);
  }
  const sign = match[1] === "-" ? "-" : "";
  const whole = match[2]!;
  const fracRaw = match[3] ?? "";
  if (fracRaw.length > scale) {
    throw new Error(`Amount '${trimmed}' exceeds scale=${scale} decimal places`);
  }
  const frac = fracRaw.padEnd(scale, "0");
  const combined = (whole + frac).replace(/^0+(?=\d)/, "");
  const out = combined === "0" ? "0" : `${sign}${combined}`;
  parseMinorUnits(out);
  return out;
}

export function buildInferredSchemas(
  headers: string[],
  mappings: Record<string, TargetColumnRole>,
): InferredColumnSchema[] {
  return headers.map((header) => {
    const role = mappings[header] ?? "ignore";
    let inferredType = "text";
    if (role === "amountMinor") {
      inferredType = "money (USD, scale=2)";
    } else if (role === "status") {
      inferredType = "enum [new, approved, hold]";
    } else if (role === "note") {
      inferredType = "text (editable)";
    } else if (role === "currency") {
      inferredType = "iso4217";
    }
    return { header, role, inferredType };
  });
}

export function mapRecordsToReviewRowsWithWarnings(
  headers: string[],
  dataRows: string[][],
  mappings: Record<string, TargetColumnRole>,
): { rows: Row[]; warnings: string[] } {
  const idxByRole = new Map<TargetColumnRole, number>();
  headers.forEach((h, idx) => {
    const role = mappings[h];
    if (role && role !== "ignore" && !idxByRole.has(role)) {
      idxByRole.set(role, idx);
    }
  });

  const out: Row[] = [];
  const warnings: string[] = [];
  for (let i = 0; i < dataRows.length; i++) {
    const cells = dataRows[i] ?? [];
    const getCell = (role: TargetColumnRole): string => {
      const idx = idxByRole.get(role);
      return idx !== undefined ? (cells[idx] ?? "") : "";
    };

    const rawId = getCell("id").trim();
    const id = rawId || `R-${String(i + 1).padStart(3, "0")}`;
    const rawCat = getCell("category").trim();
    const category = rawCat || "General";

    const rawAmount = getCell("amountMinor").trim();
    let amountMinor = "0";
    if (rawAmount) {
      try {
        amountMinor = parseDecimalToMinorUnits(rawAmount, 2);
      } catch {
        amountMinor = "0";
        warnings.push(`Row ${i + 1} (${id}): invalid decimal amount "${rawAmount}" defaulted to 0.00.`);
      }
    }

    const rawCur = getCell("currency").trim().toUpperCase();
    let currency = "USD";
    if (rawCur) {
      try {
        currency = validateRealIso4217Currency(rawCur);
      } catch {
        currency = "USD";
        warnings.push(`Row ${i + 1} (${id}): invalid currency "${rawCur}" defaulted to USD.`);
      }
    }

    const rawStatus = getCell("status").trim().toLowerCase() as Status;
    const status: Status = VALID_STATUSES.has(rawStatus) ? rawStatus : "new";
    const note = getCell("note");

    out.push({
      id,
      category,
      amountMinor,
      currency,
      status,
      note,
      revision: 0,
    });
  }
  return { rows: out, warnings };
}

export function mapRecordsToReviewRows(
  headers: string[],
  dataRows: string[][],
  mappings: Record<string, TargetColumnRole>,
): Row[] {
  return mapRecordsToReviewRowsWithWarnings(headers, dataRows, mappings).rows;
}

export function parseSpreadsheetContent(
  text: string,
  delimiterOpt: DelimiterOption = "auto",
  overrideMappings?: Record<string, TargetColumnRole>,
): ParsedSpreadsheetResult {
  const { delimiter, records } = parseDelimitedRecords(text, delimiterOpt);
  if (records.length === 0) {
    return {
      delimiter,
      headers: [],
      rawRows: [],
      columnMappings: {},
      inferredSchemas: [],
      mappedRows: [],
      warnings: [],
      error: "Spreadsheet is empty.",
    };
  }

  const headers = (records[0] ?? []).map((h) => h.trim());
  const seenHeaders = new Set<string>();
  for (const h of headers) {
    if (!h) {
      return {
        delimiter,
        headers,
        rawRows: [],
        columnMappings: {},
        inferredSchemas: [],
        mappedRows: [],
        warnings: [],
        error: "Spreadsheet contains an empty column header.",
      };
    }
    if (seenHeaders.has(h)) {
      return {
        delimiter,
        headers,
        rawRows: [],
        columnMappings: {},
        inferredSchemas: [],
        mappedRows: [],
        warnings: [],
        error: `Duplicate column header '${h}' detected.`,
      };
    }
    seenHeaders.add(h);
  }

  const columnMappings: Record<string, TargetColumnRole> = {};
  for (const h of headers) {
    columnMappings[h] = overrideMappings?.[h] ?? inferColumnRole(h);
  }

  const rawRows = records.slice(1);
  const inferredSchemas = buildInferredSchemas(headers, columnMappings);
  const { rows: mappedRows, warnings } = mapRecordsToReviewRowsWithWarnings(
    headers,
    rawRows,
    columnMappings,
  );

  return {
    delimiter,
    headers,
    rawRows,
    columnMappings,
    inferredSchemas,
    mappedRows,
    warnings,
  };
}

export function computePageTotals(
  rows: readonly Row[],
  filterValue = "",
  filterField: "category" | "status" = "category",
): Page {
  const filtered = filterValue
    ? rows.filter((r) => (filterField === "status" ? r.status === filterValue : r.category === filterValue))
    : [...rows];
  const byCur: Record<string, bigint> = {};
  for (const r of filtered) {
    byCur[r.currency] = (byCur[r.currency] ?? 0n) + parseMinorUnits(r.amountMinor);
  }
  const filteredTotalsByCurrency: Record<string, string> = {};
  for (const [k, v] of Object.entries(byCur)) {
    filteredTotalsByCurrency[k] = v.toString();
  }
  const keys = Object.keys(filteredTotalsByCurrency);
  return {
    rows: filtered,
    filteredTotalMinor: keys.length === 1 ? (filteredTotalsByCurrency[keys[0]!] ?? "0") : "0",
    filteredTotalsByCurrency,
  };
}

export function generateSyntheticSampleRows(schemas: readonly InferredColumnSchema[]): Row[] {
  const hasCategory = schemas.some((s) => s.role === "category") || schemas.length === 0;
  const catA = hasCategory ? "SampleCategoryA" : "General";
  const catB = hasCategory ? "SampleCategoryB" : "General";
  return [
    {
      id: "SYNTH-001",
      category: catA,
      amountMinor: "1250",
      currency: "USD",
      status: "new",
      note: "Synthetic schema preview row 1 (0 real rows)",
      revision: 0,
    },
    {
      id: "SYNTH-002",
      category: catB,
      amountMinor: "2400",
      currency: "USD",
      status: "approved",
      note: "Synthetic schema preview row 2 (values stay local)",
      revision: 0,
    },
  ];
}

export function neutralizeCsvFormula(cell: string): string {
  if (!cell) return "";
  const first = cell[0]!;
  if (FORMULA_PREFIXES.has(first)) {
    return `'${cell}`;
  }
  return cell;
}

function escapeCsvCell(value: string): string {
  if (value.includes(",") || value.includes('"') || value.includes("\n") || value.includes("\r")) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function exportRowsToSafeCsv(rows: readonly Row[]): string {
  const lines = ["id,category,amountMinor,currency,status,note"];
  for (const r of rows) {
    lines.push(
      [
        escapeCsvCell(neutralizeCsvFormula(r.id)),
        escapeCsvCell(neutralizeCsvFormula(r.category)),
        escapeCsvCell(r.amountMinor),
        escapeCsvCell(r.currency),
        escapeCsvCell(r.status),
        escapeCsvCell(neutralizeCsvFormula(r.note)),
      ].join(","),
    );
  }
  return lines.join("\n") + "\n";
}

export function sanitizeAppName(rawName: string): {
  sanitized: string;
  rejectedTraversal: boolean;
  reason?: string;
} {
  const hasNull = rawName.includes("\0");
  const hasTraversal =
    rawName.includes("..") || rawName.includes("/") || rawName.includes("\\");
  const withoutNull = rawName.replace(/\0/g, "");
  const segments = withoutNull.split(/[\\/]+/).filter(Boolean);
  const lastSeg = (segments[segments.length - 1] ?? withoutNull)
    .replace(/\.\./g, "")
    .replace(/[^a-zA-Z0-9 ._-]/g, "")
    .trim();
  const sanitized = lastSeg || "Untitled Review App";

  if (hasNull || hasTraversal) {
    return {
      sanitized,
      rejectedTraversal: true,
      reason: "Path traversal or null-byte input rejected — sanitized safe app name.",
    };
  }
  if (!rawName.trim()) {
    return {
      sanitized: "Supplier CSV Review",
      rejectedTraversal: false,
    };
  }
  return {
    sanitized,
    rejectedTraversal: false,
  };
}
