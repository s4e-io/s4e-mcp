import { describe, expect, it } from "vitest";
import { TOOL_DEFINITIONS } from "../src/tools/registry.js";

interface SchemaNode {
  def?: {
    type?: string;
    innerType?: SchemaNode;
    element?: SchemaNode;
    options?: SchemaNode[];
    valueType?: SchemaNode;
    checks?: { _zod?: { def?: { check?: string; maximum?: number } } }[];
  };
  shape?: Record<string, SchemaNode>;
  maxLength?: number | null;
  maxValue?: number | null;
}

function maxLengthOf(node: SchemaNode): number | null {
  if (typeof node.maxLength === "number") return node.maxLength;
  for (const check of node.def?.checks ?? []) {
    if (check._zod?.def?.check === "max_length" && typeof check._zod.def.maximum === "number") {
      return check._zod.def.maximum;
    }
  }
  return null;
}

function walk(node: SchemaNode, path: string, field: string, violations: string[]): void {
  const type = node.def?.type;
  if (!type) return;
  if (type === "string") {
    const max = maxLengthOf(node);
    if (max === null || max > 2048) violations.push(`${path} string has no max at or under 2048`);
    return;
  }
  if (type === "array") {
    const max = maxLengthOf(node);
    if (max === null || max > 512) violations.push(`${path} array has no max at or under 512`);
    if (node.def?.element) walk(node.def.element, path, field, violations);
    return;
  }
  if (type === "number") {
    if (field === "page" || field === "per_page") {
      if (node.maxValue !== 100) violations.push(`${path} must have max 100`);
    }
    return;
  }
  if (type === "object") {
    const shape = node.shape ?? {};
    for (const [key, child] of Object.entries(shape)) walk(child, `${path}.${key}`, key, violations);
    return;
  }
  if (type === "optional" || type === "default") {
    if (node.def?.innerType) walk(node.def.innerType, path, field, violations);
    return;
  }
  if (type === "union") {
    for (const option of node.def?.options ?? []) walk(option, path, field, violations);
    return;
  }
  if (type === "record") {
    if (node.def?.valueType) walk(node.def.valueType, path, field, violations);
    return;
  }
}

describe("schema input limits", () => {
  it("every array, string, page, and per_page in every tool schema is bounded", () => {
    const violations: string[] = [];
    for (const tool of TOOL_DEFINITIONS) {
      walk(tool.schema as SchemaNode, tool.name, "", violations);
    }
    expect(violations).toEqual([]);
  });

  it("rejects inputs over the bounds", () => {
    const findAssets = TOOL_DEFINITIONS.find((tool) => tool.name === "find_assets")!;
    expect(findAssets.schema.safeParse({ query: "x".repeat(2049) }).success).toBe(false);
    const listAssets = TOOL_DEFINITIONS.find((tool) => tool.name === "list_assets")!;
    expect(listAssets.schema.safeParse({ page: 101 }).success).toBe(false);
    expect(listAssets.schema.safeParse({ per_page: 101 }).success).toBe(false);
    const addAssets = TOOL_DEFINITIONS.find((tool) => tool.name === "add_assets")!;
    expect(
      addAssets.schema.safeParse({ assets: Array.from({ length: 513 }, (_, i) => `a-${i}.example.test`) }).success
    ).toBe(false);
  });
});
