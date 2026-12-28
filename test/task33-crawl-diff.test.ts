import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("get_crawl_diff", () => {
  it("returns endpoint buckets for an asset", async () => {
    const tool = getToolByName("get_crawl_diff")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as { only_in_a?: { count?: number } }).only_in_a?.count).toBe(2);
  });

  it("rejects dates and unsupported metric filters", async () => {
    const tool = getToolByName("get_crawl_diff")!;
    const dated = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          asset: "alpha.example.test",
          from: "2024-01-01",
          to: "2024-02-01",
        })
      )
    );
    expect(dated).toMatchObject({ ok: false, code: "invalid_input" });

    const metric = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", metric: "total_urls" })
      )
    );
    expect(metric).toMatchObject({ ok: false, code: "invalid_input" });
  });
});
