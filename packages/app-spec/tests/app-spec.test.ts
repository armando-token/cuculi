import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import AjvModule from "ajv";
import addFormatsModule from "ajv-formats";
import { describe, expect, it } from "vitest";

import {
  AppSpecValidationError,
  parseAndValidateAppSpec,
  parseStrictJsonForAppSpec,
  validateAppSpec,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsDir = path.resolve(__dirname, "../../../crates/contract/vectors/app-spec");
const schemaPath = path.resolve(__dirname, "../schemas/app-spec.v1.schema.json");

type AjvLike = {
  compile: (schema: Record<string, unknown>) => (data: unknown) => boolean;
};
type AjvCtor = new (opts?: Record<string, unknown>) => AjvLike;

const Ajv = ((AjvModule as unknown as { default?: AjvCtor }).default ??
  (AjvModule as unknown as AjvCtor));
const addFormats =
  (addFormatsModule as unknown as { default?: (ajv: AjvLike) => void }).default ??
  (addFormatsModule as unknown as (ajv: AjvLike) => void);

describe("@antropic/app-spec", () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8")) as Record<string, unknown>;
  const ajv = new Ajv({ allErrors: true, strict: true });
  addFormats(ajv);
  const ajvValidate = ajv.compile(schema);

  it("validates golden CSV Review v1.0 and v1.1 specs in both runtime validator and JSON Schema", () => {
    for (const file of ["valid_csv_review_v1_0.json", "valid_csv_review_v1_1.json"]) {
      const raw = fs.readFileSync(path.join(vectorsDir, file), "utf8");
      const parsed = parseAndValidateAppSpec(raw);
      expect(parsed.specVersion).toBe(1);
      expect(parsed.archetype).toBe("review-table");
      expect(parsed.entity).toBe("records");
      expect(ajvValidate(parsed)).toBe(true);
    }
  });

  it("rejects all shared invalid golden AppSpec cases", () => {
    const raw = fs.readFileSync(path.join(vectorsDir, "invalid_app_specs.json"), "utf8");
    const suite = JSON.parse(raw) as { cases: Array<{ name: string; rawJson: string }> };

    for (const c of suite.cases) {
      expect(() => parseAndValidateAppSpec(c.rawJson), `case ${c.name}`).toThrow(
        AppSpecValidationError,
      );
      if (c.name === "unsupported_action_kind") {
        try {
          parseAndValidateAppSpec(c.rawJson);
        } catch (err) {
          expect(String(err)).toContain("delete");
        }
      }
      // Also confirm structural-only invalid cases fail JSON Schema
      if (
        c.name === "unsupported_spec_version" ||
        c.name === "unsupported_archetype_inventory" ||
        c.name === "unknown_top_level_field" ||
        c.name === "text_field_with_money_currency" ||
        c.name === "unsupported_action_kind" ||
        c.name === "money_field_editable_true_unused_in_action"
      ) {
        expect(ajvValidate(JSON.parse(c.rawJson)), `ajv case ${c.name}`).toBe(false);
      }
    }
  });

  it("rejects lone surrogates at parse time while accepting valid surrogate pairs", () => {
    for (const bad of ['{"x":"\\uD800"}', '{"x":"\\uDC00"}', '{"\\uD800":1}']) {
      expect(() => parseStrictJsonForAppSpec(bad), bad).toThrow(AppSpecValidationError);
    }
    expect(parseStrictJsonForAppSpec('{"x":"\\uD83D\\uDE00"}')).toEqual({ x: "😀" });
  });

  it("rejects dangling filter and footer field references", () => {
    const base = JSON.parse(
      fs.readFileSync(path.join(vectorsDir, "valid_csv_review_v1_0.json"), "utf8"),
    ) as Record<string, unknown>;
    const views = structuredClone(base.views) as Array<Record<string, unknown>>;
    views[0]!.filter = { field: "nonexistent", operator: "equals", optional: true };
    expect(() => validateAppSpec({ ...base, views })).toThrow(AppSpecValidationError);
  });
});
