import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render } from "@testing-library/preact";
import { isSecretKey, NeutralConfigInspector } from "../src/components/NeutralInspector";

interface JsonSchema {
  $ref?: string;
  $defs?: Record<string, JsonSchema>;
  definitions?: Record<string, JsonSchema>;
  type?: string | string[];
  properties?: Record<string, JsonSchema>;
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  enum?: unknown[];
}

describe("Recursive NeutralConfig Schema Completeness Gate", () => {
  it("renders every non-secret leaf sentinel in neutral_config.v1.schema.json and redacts all secrets", () => {
    const schemaPath = resolve(
      import.meta.dir,
      "../../../../schemas/neutral_config.v1.schema.json",
    );
    const rootSchema = JSON.parse(readFileSync(schemaPath, "utf8")) as JsonSchema;
    const defs = rootSchema.$defs ?? rootSchema.definitions ?? {};

    let seq = 0;
    const expectedNonSecretSentinels: string[] = [];
    const forbiddenSecretSentinels: string[] = [];

    function resolveRef(schema: JsonSchema): JsonSchema {
      if (!schema.$ref) return schema;
      const key = schema.$ref.replace(/^#\/(\$defs|definitions)\//, "");
      return defs[key] ?? {};
    }

    function synth(
      rawSchema: JsonSchema,
      fieldKey: string,
      depth: number,
      visited: Set<string>,
      inSecretScope = false,
    ): unknown {
      const secretScope = inSecretScope || isSecretKey(fieldKey);
      if (depth > 9) return `LEAF_DEPTH_${++seq}`;
      const refName = rawSchema.$ref;
      if (refName) {
        if (visited.has(refName)) return null;
        const nextVisited = new Set(visited);
        nextVisited.add(refName);
        return synth(resolveRef(rawSchema), fieldKey, depth + 1, nextVisited, secretScope);
      }

      if (rawSchema.anyOf && rawSchema.anyOf.length > 0) {
        const nonNull = rawSchema.anyOf.find((s) => s.type !== "null") ?? rawSchema.anyOf[0];
        if (nonNull) return synth(nonNull, fieldKey, depth, visited, secretScope);
      }
      if (rawSchema.oneOf && rawSchema.oneOf.length > 0) {
        const nonNull = rawSchema.oneOf.find((s) => s.type !== "null") ?? rawSchema.oneOf[0];
        if (nonNull) return synth(nonNull, fieldKey, depth, visited, secretScope);
      }

      const t = Array.isArray(rawSchema.type)
        ? (rawSchema.type.find((x) => x !== "null") ?? "string")
        : rawSchema.type;

      if (t === "object" || rawSchema.properties || rawSchema.additionalProperties) {
        const out: Record<string, unknown> = {};
        if (rawSchema.properties) {
          for (const [k, propSchema] of Object.entries(rawSchema.properties)) {
            out[k] = synth(propSchema, k, depth + 1, visited, secretScope);
          }
        }
        if (rawSchema.additionalProperties && typeof rawSchema.additionalProperties === "object") {
          const mapKey = `MAPKEY_${++seq}`;
          out[mapKey] = synth(
            rawSchema.additionalProperties,
            mapKey,
            depth + 1,
            visited,
            secretScope,
          );
        }
        return out;
      }

      if (t === "array" && rawSchema.items) {
        return [synth(rawSchema.items, fieldKey, depth + 1, visited, secretScope)];
      }

      if (t === "boolean") return true;
      if (t === "integer" || t === "number") return 4200 + ++seq;

      if (rawSchema.enum && rawSchema.enum.length > 0) {
        return rawSchema.enum[0];
      }

      const sentinel = `SENTINEL_${++seq}_${fieldKey}`;
      if (secretScope) {
        forbiddenSecretSentinels.push(sentinel);
      } else {
        expectedNonSecretSentinels.push(sentinel);
      }
      return sentinel;
    }

    const syntheticModel = synth(rootSchema, "root", 0, new Set()) as Record<string, unknown>;
    const { container } = render(<NeutralConfigInspector model={syntheticModel} />);
    const renderedText = container.textContent ?? "";

    expect(expectedNonSecretSentinels.length).toBeGreaterThan(50);
    for (const sentinel of expectedNonSecretSentinels) {
      expect(renderedText).toContain(sentinel);
    }
    for (const secret of forbiddenSecretSentinels) {
      expect(renderedText).not.toContain(secret);
    }
  });
});
