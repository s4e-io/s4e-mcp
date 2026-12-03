import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("get_scan_region", () => {
  it("returns the region for an asset", async () => {
    const tool = getToolByName("get_scan_region")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as { region?: string }).region).toBe("eu-frankfurt");
  });

  it("requires an asset selector and drops configured filters", async () => {
    const tool = getToolByName("get_scan_region")!;
    const missing = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(missing).toMatchObject({ ok: false, code: "invalid_input" });

    const filtered = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", configured: false })
      )
    );
    expect(filtered).toMatchObject({ ok: false, code: "invalid_input" });
  });
});
