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

describe("set_scan_region", () => {
  it("previews tag targets then writes previewed asset_ids after confirm", async () => {
    const tool = getToolByName("set_scan_region")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ region: "eu-frankfurt", tag: "prod" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { params?: { total?: number } }).params?.total).toBe(2);
    const previewIds = (preview.preview as { params?: { asset_ids?: number[] } }).params
      ?.asset_ids;
    expect(Array.isArray(previewIds) && previewIds.length).toBeTruthy();

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ region: "eu-frankfurt", tag: "prod", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    const call = writeClient.calls.find((row) => row.endpoint === "/scan/region/set");
    expect(call?.body.asset_ids).toEqual(previewIds);
    expect(call?.body.tag).toBeUndefined();
  });

  it("rejects a tag that matches zero assets", async () => {
    const tool = getToolByName("set_scan_region")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ region: "eu-frankfurt", tag: "missing-tag" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
  });
});

describe("list_ai_generated_scans", () => {
  it("lists scans and rejects unsupported filters", async () => {
    const tool = getToolByName("list_ai_generated_scans")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ status: "approved", per_page: 10 })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBe(1);

    const rejected = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test" })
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
