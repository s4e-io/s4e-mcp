import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("list_team_members", () => {
  it("lists members and rejects created filter", async () => {
    const tool = getToolByName("list_team_members")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ per_page: 10 }))
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);

    const rejected = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ created: ">= 2024-01-01" })
      )
    );
    expect(rejected).toMatchObject({ ok: false, code: "invalid_input" });

    const forbidden = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({ per_page: 5 })
      )
    );
    expect(forbidden).toMatchObject({ ok: false, code: "forbidden" });
  });
});
