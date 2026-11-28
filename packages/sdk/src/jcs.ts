export class StrictJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StrictJsonError";
  }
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
      throw new StrictJsonError(`Lone high surrogate in JSON string at offset ${offset}`);
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new StrictJsonError(`Lone low surrogate in JSON string at offset ${offset}`);
    }
  }
  return s;
}

/**
 * Pure TypeScript recursive-descent strict JSON parser that rejects duplicate object keys
 * at every object depth, non-finite numbers, lone surrogates, and trailing garbage (CSP-safe, zero eval).
 */
export function parseStrictJson(input: string): unknown {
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
      throw new StrictJsonError(`Invalid JSON string at offset ${pos}`);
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
          throw new StrictJsonError(`Invalid JSON string escape starting at offset ${start}`);
        }
        return assertNoLoneSurrogates(decoded, start);
      }
      if (ch === 0x5c) {
        pos += 2;
        continue;
      }
      if (ch < 0x20) {
        throw new StrictJsonError(`Unescaped control char in JSON string at offset ${pos}`);
      }
      pos += 1;
    }
    throw new StrictJsonError(`Unterminated JSON string starting at offset ${start}`);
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
      throw new StrictJsonError(`Invalid JSON number at offset ${start}`);
    }
    if (input[pos] === ".") {
      pos += 1;
      const fracStart = pos;
      while (pos < input.length && input.charCodeAt(pos) >= 0x30 && input.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
      if (pos === fracStart) {
        throw new StrictJsonError(`Invalid JSON fraction at offset ${start}`);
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
        throw new StrictJsonError(`Invalid JSON exponent at offset ${start}`);
      }
    }
    const num = Number(input.slice(start, pos));
    if (!Number.isFinite(num)) {
      throw new StrictJsonError(`Non-finite JSON number at offset ${start}`);
    }
    return Object.is(num, -0) ? 0 : num;
  }

  function parseValue(): unknown {
    skipWs();
    if (pos >= input.length) {
      throw new StrictJsonError("Unexpected end of JSON input");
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
          throw new StrictJsonError(`Duplicate JSON key: "${key}"`);
        }
        seen.add(key);
        skipWs();
        if (input[pos] !== ":") {
          throw new StrictJsonError(`Expected ':' at offset ${pos}`);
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
          throw new StrictJsonError(`Expected ',' or '}' at offset ${pos}`);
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
          throw new StrictJsonError(`Expected ',' or ']' at offset ${pos}`);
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

  const parsed = parseValue();
  skipWs();
  if (pos !== input.length) {
    throw new StrictJsonError(`Trailing content in JSON at offset ${pos}`);
  }
  return parsed;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca < cb ? -1 : 1;
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

function serializeJcsString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20) {
      out += `\\u00${code.toString(16).padStart(2, "0")}`;
    } else {
      // Handle surrogate pairs cleanly if present
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += s[i]! + s[i + 1]!;
          i += 1;
          continue;
        }
        throw new StrictJsonError("Lone high surrogate is forbidden in RFC 8785 JCS");
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        throw new StrictJsonError("Lone low surrogate is forbidden in RFC 8785 JCS");
      }
      out += s[i]!;
    }
  }
  out += '"';
  return out;
}

/**
 * Canonicalizes a JSON value per RFC 8785 (JCS).
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new StrictJsonError("Non-finite number cannot be canonicalized in RFC 8785");
    }
    if (value === 0) return "0";
    return value.toString();
  }
  if (typeof value === "string") {
    return serializeJcsString(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      if (item === undefined) {
        parts.push("null");
      } else {
        parts.push(canonicalizeJcs(item));
      }
    }
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16CodeUnits);
    const entries = keys.map((k) => `${serializeJcsString(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw new StrictJsonError(`Unsupported value type '${typeof value}' for RFC 8785 JCS`);
}

export function canonicalizeJcsBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalizeJcs(value));
}

export function parseAndCanonicalizeJcsBytes(rawJson: string): Uint8Array {
  return canonicalizeJcsBytes(parseStrictJson(rawJson));
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new Uint8Array(bytes));
  const view = new Uint8Array(digest);
  let hex = "";
  for (const b of view) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string, expectedBytes?: number): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    throw new StrictJsonError("Invalid lowercase hex string");
  }
  if (expectedBytes !== undefined && hex.length !== expectedBytes * 2) {
    throw new StrictJsonError(`Expected ${expectedBytes * 2} hex chars, got ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}
