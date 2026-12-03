import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("list_integrations", () => {
  it("lists compact rows and forbids restricted tokens", async () => {
    const tool = getToolByName("list_integrations")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ category: "alert" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);

    const forbidden = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient("restricted")), tool.schema.parse({}))
    );
    expect(forbidden).toMatchObject({ ok: false, code: "forbidden" });
  });
});
