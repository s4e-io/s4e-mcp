import { describe, expect, it } from "vitest";
import {
  findingGroupKey,
  groupFindingRows,
  normalizeFindingLocation,
  normalizeFindingName,
} from "../src/tools/findings-group.js";
import { getToolByName } from "../src/tools/registry.js";
import { FIXTURE_EVAL_ENV, FixtureClient, asClient } from "../src/fixture/index.js";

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

describe("finding grouping", () => {
  it("normalizes names and locations to deterministic keys", () => {
    expect(normalizeFindingName("SQL Injection Scanner")).toBe("sql injection");

    const first = findingGroupKey({
      name: "SQL Injection Scanner",
      asset: "alpha.example.test",
      location: "https://alpha.example.test/orders/100?user=alice&id=100",
      port: 443,
    });
    const second = findingGroupKey({
      name: "SQL injection checker",
      asset: "alpha.example.test",
      location: "https://alpha.example.test/orders/999?user=bob&id=999",
      port: 443,
    });
    expect(first.key).toBe(second.key);
    expect(normalizeFindingLocation("http://alpha.example.test/elmah.axd?request=111", 80)).toBe(
      normalizeFindingLocation("https://alpha.example.test/elmah.axd?request=222", 443)
    );
  });

  it("groups duplicated findings and keeps largest first", () => {
    const groups = groupFindingRows([
      {
        slug: "a",
        name: "SQL Injection Scanner",
        asset: "alpha.example.test",
        location: "https://alpha.example.test/orders/100?user=alice&id=100",
        severity: 5,
        port: 443,
      },
      {
        slug: "b",
        name: "sql injection checker",
        asset: "alpha.example.test",
        location: "https://alpha.example.test/orders/101?user=bob&id=101",
        severity: 4,
        port: 443,
      },
      {
        slug: "c",
        name: "Elmah endpoint exposure",
        asset: "alpha.example.test",
        location: "http://alpha.example.test/elmah.axd?request=111",
        severity: 3,
        port: 80,
      },
      {
        slug: "d",
        name: "Elmah endpoint exposure",
        asset: "alpha.example.test",
        location: "https://alpha.example.test/elmah.axd?request=222",
        severity: 3,
        port: 443,
      },
    ]);

    expect(groups).toHaveLength(2);
    const memberSets = groups.map((group) => group.members.join(",")).sort();
    expect(memberSets).toEqual(["a,b", "c,d"]);
    expect(groups.every((group) => group.count === 2)).toBe(true);
    expect(groups.every((group) => group.unaddressable === 0)).toBe(true);
  });

  it("prefers uniq_report_value and tracks unaddressable rows", () => {
    const groups = groupFindingRows([
      {
        uniq_report_value: "uniq-1",
        slug: "legacy-slug",
        name: "SQL Injection",
        asset: "alpha.example.test",
        location: "https://alpha.example.test/orders/100?user=alice",
        severity: 5,
      },
      {
        name: "SQL Injection",
        asset: "alpha.example.test",
        location: "https://alpha.example.test/orders/101?user=bob",
        severity: 5,
      },
    ]);

    expect(groups).toHaveLength(1);
    expect(groups[0].members).toEqual(["uniq-1"]);
    expect(groups[0].unaddressable).toBe(1);
  });

  it("returns grouped output through group_findings", async () => {
    const tool = getToolByName("group_findings");
    expect(tool).toBeTruthy();
    if (!tool) return;
    const fixture = new FixtureClient("owner");
    const result = await tool.handler(
      asClient(fixture),
      tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset, status: 0 })
    );
    const body = unwrap(result);
    expect(body.success).toBe(true);
    const data = body.data as { groups: Array<{ name: string; count: number }>; total_groups: number };
    expect(data.total_groups).toBeGreaterThanOrEqual(2);
    expect(data.groups[0]?.name).toContain("sql injection");
    expect(data.groups[0]?.count).toBeGreaterThanOrEqual(7);
  });
});
