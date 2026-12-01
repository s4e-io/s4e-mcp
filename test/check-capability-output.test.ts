import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";

function unwrap(result: unknown): Record<string, unknown> {
  if (
    result &&
    typeof result === "object" &&
    "content" in result &&
    Array.isArray((result as { content: unknown }).content)
  ) {
    const text = (result as { content: { text?: string }[] }).content[0]?.text;
    if (typeof text === "string") return JSON.parse(text) as Record<string, unknown>;
  }
  return result as Record<string, unknown>;
}

describe("check_capability output", () => {
  it("returns compact scan rows without protocol_ids", async () => {
    const tool = getToolByName("check_capability");
    expect(tool).toBeTruthy();
    if (!tool) return;
    const result = await tool.handler(
      asClient(new FixtureClient("owner")),
      tool.schema.parse({ query: "sql" })
    );
    const body = unwrap(result);
    expect(body.success).toBe(true);
    const scans = body.found_scans as Array<Record<string, unknown>>;
    expect(Array.isArray(scans)).toBe(true);
    expect(scans.length).toBeGreaterThan(0);
    for (const row of scans) {
      expect(Object.keys(row).sort()).toEqual(
        ["category", "matched_checks", "name", "slug"].sort()
      );
      expect(row.protocol_ids).toBeUndefined();
      expect(typeof row.matched_checks).toBe("number");
    }
  });
});
