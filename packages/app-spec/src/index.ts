export type TextFieldSpec = {
  id: string;
  type: "text";
  editable?: boolean;
};

export type MoneyFieldSpec = {
  id: string;
  type: "money";
  currency: string;
  scale: number;
  editable?: false;
};

export type EnumFieldSpec = {
  id: string;
  type: "enum";
  values: string[];
  editable?: boolean;
};

export type FieldSpec = TextFieldSpec | MoneyFieldSpec | EnumFieldSpec;

export type FilterSpec = {
  field: string;
  operator: "equals";
  optional: boolean;
};

export type FooterSpec = {
  aggregate: "sum";
  field: string;
  scope: "filtered" | "all";
};

export type ViewSpec = {
  id: string;
  component: "ReviewTable";
  columns: string[];
  filter?: FilterSpec;
  footer?: FooterSpec;
};

export type UpdateActionSpec = {
  id: string;
  kind: "update";
  fields: string[];
};

export type AiSuggestActionSpec = {
  id: string;
  kind: "ai.suggest";
  purpose: "review-anomaly";
  fields: string[];
};

export type ActionSpec = UpdateActionSpec | AiSuggestActionSpec;

export type AppSpecV1 = {
  specVersion: 1;
  archetype: "review-table";
  entity: "records";
  fields: FieldSpec[];
  views: ViewSpec[];
  actions: ActionSpec[];
};

export class AppSpecValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppSpecValidationError";
  }
}

const IDENTIFIER_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,63}$/;
const ACTION_ID_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/;
const CURRENCY_RE = /^[A-Z]{3}$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], ctx: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new AppSpecValidationError(`${ctx}: unknown property '${key}'`);
    }
  }
}

function isFieldUpdatable(field: FieldSpec): boolean {
  if (field.type === "money") return false;
  if (field.type === "text") return field.editable === true;
  return field.editable !== false;
}

function assertNoLoneSurrogates(s: string, offset: number): string {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      throw new AppSpecValidationError(`Lone high surrogate in JSON string at offset ${offset}`);
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new AppSpecValidationError(`Lone low surrogate in JSON string at offset ${offset}`);
    }
  }
  return s;
}

/**
 * Pure TypeScript recursive-descent strict JSON parser that rejects duplicate object keys
 * at every nesting depth and lone surrogates (zero eval/Function for strict Tauri WKWebView CSP).
 */
export function parseStrictJsonForAppSpec(input: string): unknown {
  let pos = 0;

  function skipWs(): void {
    while (pos < input.length) {
      const ch = input.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    if (input.charCodeAt(pos) !== 0x22) {
      throw new AppSpecValidationError(`Invalid JSON string at offset ${pos}`);
    }
    const start = pos;
    pos += 1;
    while (pos < input.length) {
      const ch = input.charCodeAt(pos);
      if (ch === 0x22) {
        pos += 1;
        let decoded: string;
        try {
          decoded = JSON.parse(input.slice(start, pos)) as string;
        } catch {
          throw new AppSpecValidationError(`Invalid JSON string escape starting at offset ${start}`);
        }
        return assertNoLoneSurrogates(decoded, start);
      }
      if (ch === 0x5c) {
        pos += 2;
        continue;
      }
      if (ch < 0x20) {
        throw new AppSpecValidationError(`Unescaped control character in JSON string at offset ${pos}`);
      }
      pos += 1;
    }
    throw new AppSpecValidationError(`Unterminated JSON string starting at offset ${start}`);
  }

  function parseNumber(): number {
    const start = pos;
    if (input[pos] === "-") pos += 1;
    if (input[pos] === "0") {
      pos += 1;
    } else if (pos < input.length && input.charCodeAt(pos) >= 0x31 && input.charCodeAt(pos) <= 0x39) {
      while (pos < input.length && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      throw new AppSpecValidationError(`Invalid JSON number at offset ${start}`);
    }
    if (input[pos] === ".") {
      pos += 1;
      const fracStart = pos;
      while (pos < input.length && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
      if (pos === fracStart) {
        throw new AppSpecValidationError(`Invalid JSON fraction at offset ${start}`);
      }
    }
    if (input[pos] === "e" || input[pos] === "E") {
      pos += 1;
      if (input[pos] === "+" || input[pos] === "-") pos += 1;
      const expStart = pos;
      while (pos < input.length && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
      if (pos === expStart) {
        throw new AppSpecValidationError(`Invalid JSON exponent at offset ${start}`);
      }
    }
    const num = Number(input.slice(start, pos));
    if (!Number.isFinite(num)) {
      throw new AppSpecValidationError(`Non-finite JSON number at offset ${start}`);
    }
    return num;
  }

  function parseValue(): unknown {
    skipWs();
    if (pos >= input.length) {
      throw new AppSpecValidationError("Unexpected end of JSON input");
    }
    const ch = input[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      if (input[pos] === "}") {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) {
          throw new AppSpecValidationError(`Duplicate JSON key: "${key}"`);
        }
        seen.add(key);
        skipWs();
        if (input[pos] !== ":") {
          throw new AppSpecValidationError(`Expected ':' at offset ${pos}`);
        }
        pos += 1;
        const val = parseValue();
        Object.defineProperty(obj, key, {
          value: val,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        skipWs();
        if (input[pos] === "}") {
          pos += 1;
          return obj;
        }
        if (input[pos] !== ",") {
          throw new AppSpecValidationError(`Expected ',' or '}' at offset ${pos}`);
        }
        pos += 1;
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr: unknown[] = [];
      if (input[pos] === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (input[pos] === "]") {
          pos += 1;
          return arr;
        }
        if (input[pos] !== ",") {
          throw new AppSpecValidationError(`Expected ',' or ']' at offset ${pos}`);
        }
        pos += 1;
      }
    }
    if (ch === '"') return parseString();
    if (ch === "t" && input.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (ch === "f" && input.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (ch === "n" && input.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    return parseNumber();
  }

  const result = parseValue();
  skipWs();
  if (pos !== input.length) {
    throw new AppSpecValidationError(`Trailing content in JSON at offset ${pos}`);
  }
  return result;
}

export function validateAppSpec(input: unknown): AppSpecV1 {
  if (!isPlainObject(input)) {
    throw new AppSpecValidationError("AppSpec must be a JSON object");
  }
  assertAllowedKeys(
    input,
    ["specVersion", "archetype", "entity", "fields", "views", "actions"],
    "AppSpec",
  );

  if (input.specVersion !== 1) {
    throw new AppSpecValidationError(
      `Unsupported specVersion: expected 1, got ${String(input.specVersion)}`,
    );
  }
  if (input.archetype !== "review-table") {
    throw new AppSpecValidationError(
      `Unsupported archetype '${String(input.archetype)}': expected 'review-table'`,
    );
  }
  if (input.entity !== "records") {
    throw new AppSpecValidationError(
      `Unsupported entity '${String(input.entity)}': expected 'records'`,
    );
  }

  if (!Array.isArray(input.fields) || input.fields.length === 0) {
    throw new AppSpecValidationError("AppSpec.fields must be a non-empty array");
  }

  const fieldMap = new Map<string, FieldSpec>();
  const fields: FieldSpec[] = [];

  for (let i = 0; i < input.fields.length; i++) {
    const raw = input.fields[i];
    if (!isPlainObject(raw)) {
      throw new AppSpecValidationError(`fields[${i}] must be an object`);
    }
    if (typeof raw.id !== "string" || !IDENTIFIER_RE.test(raw.id)) {
      throw new AppSpecValidationError(`fields[${i}].id '${String(raw.id)}' is invalid`);
    }
    if (fieldMap.has(raw.id)) {
      throw new AppSpecValidationError(`Duplicate field id '${raw.id}'`);
    }
    if (raw.editable !== undefined && typeof raw.editable !== "boolean") {
      throw new AppSpecValidationError(`fields[${i}].editable must be boolean`);
    }

    let parsedField: FieldSpec;
    if (raw.type === "text") {
      assertAllowedKeys(raw, ["id", "type", "editable"], `fields[${i}]`);
      parsedField =
        raw.editable !== undefined
          ? { id: raw.id, type: "text", editable: raw.editable }
          : { id: raw.id, type: "text" };
    } else if (raw.type === "money") {
      assertAllowedKeys(raw, ["id", "type", "currency", "scale", "editable"], `fields[${i}]`);
      if (raw.editable === true) {
        throw new AppSpecValidationError(
          `money field '${raw.id}' cannot set editable: true in v1 review-table`,
        );
      }
      if (typeof raw.currency !== "string" || !CURRENCY_RE.test(raw.currency)) {
        throw new AppSpecValidationError(
          `money field '${raw.id}' currency must be 3-letter uppercase ISO-4217`,
        );
      }
      if (typeof raw.scale !== "number" || !Number.isInteger(raw.scale) || raw.scale < 0 || raw.scale > 4) {
        throw new AppSpecValidationError(`money field '${raw.id}' scale must be integer 0..4`);
      }
      parsedField =
        raw.editable === false
          ? {
              id: raw.id,
              type: "money",
              currency: raw.currency,
              scale: raw.scale,
              editable: false,
            }
          : { id: raw.id, type: "money", currency: raw.currency, scale: raw.scale };
    } else if (raw.type === "enum") {
      assertAllowedKeys(raw, ["id", "type", "values", "editable"], `fields[${i}]`);
      if (!Array.isArray(raw.values) || raw.values.length === 0) {
        throw new AppSpecValidationError(`enum field '${raw.id}' values must be non-empty array`);
      }
      const seenVals = new Set<string>();
      const vals: string[] = [];
      for (const v of raw.values) {
        if (typeof v !== "string" || v.length === 0 || v.trim() !== v) {
          throw new AppSpecValidationError(
            `enum field '${raw.id}' contains empty or untrimmed value`,
          );
        }
        if (seenVals.has(v)) {
          throw new AppSpecValidationError(
            `enum field '${raw.id}' contains duplicate value '${v}'`,
          );
        }
        seenVals.add(v);
        vals.push(v);
      }
      parsedField =
        raw.editable !== undefined
          ? { id: raw.id, type: "enum", values: vals, editable: raw.editable }
          : { id: raw.id, type: "enum", values: vals };
    } else {
      throw new AppSpecValidationError(
        `fields[${i}].type '${String(raw.type)}' is unsupported`,
      );
    }

    fieldMap.set(parsedField.id, parsedField);
    fields.push(parsedField);
  }

  if (!Array.isArray(input.views) || input.views.length === 0) {
    throw new AppSpecValidationError("AppSpec.views must be a non-empty array");
  }

  const viewIds = new Set<string>();
  const views: ViewSpec[] = [];

  for (let i = 0; i < input.views.length; i++) {
    const raw = input.views[i];
    if (!isPlainObject(raw)) {
      throw new AppSpecValidationError(`views[${i}] must be an object`);
    }
    assertAllowedKeys(raw, ["id", "component", "columns", "filter", "footer"], `views[${i}]`);
    if (typeof raw.id !== "string" || !ACTION_ID_RE.test(raw.id)) {
      throw new AppSpecValidationError(`views[${i}].id '${String(raw.id)}' is invalid`);
    }
    if (viewIds.has(raw.id)) {
      throw new AppSpecValidationError(`Duplicate view id '${raw.id}'`);
    }
    viewIds.add(raw.id);

    if (raw.component !== "ReviewTable") {
      throw new AppSpecValidationError(
        `views[${i}].component '${String(raw.component)}' must be 'ReviewTable'`,
      );
    }

    if (!Array.isArray(raw.columns) || raw.columns.length === 0) {
      throw new AppSpecValidationError(`view '${raw.id}' columns must be a non-empty array`);
    }
    const seenCols = new Set<string>();
    const columns: string[] = [];
    for (const col of raw.columns) {
      if (typeof col !== "string" || !fieldMap.has(col)) {
        throw new AppSpecValidationError(
          `view '${raw.id}' column '${String(col)}' references unknown field`,
        );
      }
      if (seenCols.has(col)) {
        throw new AppSpecValidationError(`view '${raw.id}' has duplicate column '${col}'`);
      }
      seenCols.add(col);
      columns.push(col);
    }

    let filter: FilterSpec | undefined;
    if (raw.filter !== undefined) {
      if (!isPlainObject(raw.filter)) {
        throw new AppSpecValidationError(`view '${raw.id}' filter must be an object`);
      }
      assertAllowedKeys(raw.filter, ["field", "operator", "optional"], `view '${raw.id}' filter`);
      if (typeof raw.filter.field !== "string" || !fieldMap.has(raw.filter.field)) {
        throw new AppSpecValidationError(
          `view '${raw.id}' filter references unknown field '${String(raw.filter.field)}'`,
        );
      }
      if (raw.filter.operator !== "equals") {
        throw new AppSpecValidationError(
          `view '${raw.id}' filter operator '${String(raw.filter.operator)}' must be 'equals'`,
        );
      }
      if (typeof raw.filter.optional !== "boolean") {
        throw new AppSpecValidationError(`view '${raw.id}' filter.optional must be boolean`);
      }
      filter = {
        field: raw.filter.field,
        operator: "equals",
        optional: raw.filter.optional,
      };
    }

    let footer: FooterSpec | undefined;
    if (raw.footer !== undefined) {
      if (!isPlainObject(raw.footer)) {
        throw new AppSpecValidationError(`view '${raw.id}' footer must be an object`);
      }
      assertAllowedKeys(raw.footer, ["aggregate", "field", "scope"], `view '${raw.id}' footer`);
      if (raw.footer.aggregate !== "sum") {
        throw new AppSpecValidationError(
          `view '${raw.id}' footer aggregate '${String(raw.footer.aggregate)}' must be 'sum'`,
        );
      }
      if (typeof raw.footer.field !== "string" || !fieldMap.has(raw.footer.field)) {
        throw new AppSpecValidationError(
          `view '${raw.id}' footer references unknown field '${String(raw.footer.field)}'`,
        );
      }
      const targetField = fieldMap.get(raw.footer.field)!;
      if (targetField.type !== "money") {
        throw new AppSpecValidationError(
          `view '${raw.id}' footer sum requires money field, got '${raw.footer.field}'`,
        );
      }
      if (raw.footer.scope !== "filtered" && raw.footer.scope !== "all") {
        throw new AppSpecValidationError(
          `view '${raw.id}' footer scope '${String(raw.footer.scope)}' must be 'filtered' or 'all'`,
        );
      }
      footer = {
        aggregate: "sum",
        field: raw.footer.field,
        scope: raw.footer.scope,
      };
    }

    const viewSpec: ViewSpec = {
      id: raw.id,
      component: "ReviewTable",
      columns,
    };
    if (filter !== undefined) viewSpec.filter = filter;
    if (footer !== undefined) viewSpec.footer = footer;
    views.push(viewSpec);
  }

  if (!Array.isArray(input.actions)) {
    throw new AppSpecValidationError("AppSpec.actions must be an array");
  }

  const actionIds = new Set<string>();
  const actions: ActionSpec[] = [];

  for (let i = 0; i < input.actions.length; i++) {
    const raw = input.actions[i];
    if (!isPlainObject(raw)) {
      throw new AppSpecValidationError(`actions[${i}] must be an object`);
    }
    if (typeof raw.id !== "string" || !ACTION_ID_RE.test(raw.id)) {
      throw new AppSpecValidationError(`actions[${i}].id '${String(raw.id)}' is invalid`);
    }
    if (actionIds.has(raw.id)) {
      throw new AppSpecValidationError(`Duplicate action id '${raw.id}'`);
    }
    actionIds.add(raw.id);

    if (raw.kind === "update") {
      assertAllowedKeys(raw, ["id", "kind", "fields"], `actions[${i}]`);
      if (!Array.isArray(raw.fields) || raw.fields.length === 0) {
        throw new AppSpecValidationError(`action '${raw.id}' fields must be a non-empty array`);
      }
      const seen = new Set<string>();
      const actionFields: string[] = [];
      for (const fname of raw.fields) {
        if (typeof fname !== "string" || !fieldMap.has(fname)) {
          throw new AppSpecValidationError(
            `action '${raw.id}' references unknown field '${String(fname)}'`,
          );
        }
        if (seen.has(fname)) {
          throw new AppSpecValidationError(
            `action '${raw.id}' contains duplicate field '${fname}'`,
          );
        }
        const fspec = fieldMap.get(fname)!;
        if (!isFieldUpdatable(fspec)) {
          throw new AppSpecValidationError(
            `action '${raw.id}' targets non-updatable or money field '${fname}'`,
          );
        }
        seen.add(fname);
        actionFields.push(fname);
      }
      actions.push({ id: raw.id, kind: "update", fields: actionFields });
    } else if (raw.kind === "ai.suggest") {
      assertAllowedKeys(raw, ["id", "kind", "purpose", "fields"], `actions[${i}]`);
      if (raw.purpose !== "review-anomaly") {
        throw new AppSpecValidationError(
          `action '${raw.id}' purpose '${String(raw.purpose)}' must be 'review-anomaly'`,
        );
      }
      if (!Array.isArray(raw.fields) || raw.fields.length === 0) {
        throw new AppSpecValidationError(`action '${raw.id}' fields must be a non-empty array`);
      }
      const seen = new Set<string>();
      const actionFields: string[] = [];
      for (const fname of raw.fields) {
        if (typeof fname !== "string" || !fieldMap.has(fname)) {
          throw new AppSpecValidationError(
            `action '${raw.id}' references unknown field '${String(fname)}'`,
          );
        }
        if (seen.has(fname)) {
          throw new AppSpecValidationError(
            `action '${raw.id}' contains duplicate field '${fname}'`,
          );
        }
        seen.add(fname);
        actionFields.push(fname);
      }
      actions.push({
        id: raw.id,
        kind: "ai.suggest",
        purpose: "review-anomaly",
        fields: actionFields,
      });
    } else {
      throw new AppSpecValidationError(
        `Unsupported action kind '${String(raw.kind)}' on action '${raw.id}'`,
      );
    }
  }

  return {
    specVersion: 1,
    archetype: "review-table",
    entity: "records",
    fields,
    views,
    actions,
  };
}

export function parseAndValidateAppSpec(rawJson: string): AppSpecV1 {
  const parsed = parseStrictJsonForAppSpec(rawJson);
  return validateAppSpec(parsed);
}
