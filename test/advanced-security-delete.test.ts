import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("set_advanced_security", () => {
  it("previews by name and writes after confirm", async () => {
    const tool = getToolByName("set_advanced_security")!;
    const asset = FIXTURE_EVAL_ENV.asset!;
    const previewClient = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(previewClient),
        tool.schema.parse({ assets: [asset], if_premium: true })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(previewClient.calls.some((call) => call.endpoint === "/asset/settings/change-premium-status")).toBe(
      false
    );

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ assets: [asset], if_premium: true, confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(Array.isArray(written.changed_asset_ids)).toBe(true);
    expect(writeClient.calls.some((call) => call.endpoint === "/asset/settings/change-premium-status")).toBe(
      true
    );
  });

  it("resolves a tag for the preview list", async () => {
    const tool = getToolByName("set_advanced_security")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ tag: "prod", enabled: true })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((body.preview as { effect?: string }).effect)).toMatch(/Advanced Security on/);
  });

  it("rejects stop_scans unless turning premium off", () => {
    const tool = getToolByName("set_advanced_security")!;
    expect(
      tool.schema.safeParse({ assets: ["alpha.example.test"], if_premium: true, stop_scans: true }).success
    ).toBe(false);
    expect(
      tool.schema.safeParse({ assets: ["alpha.example.test"], if_premium: false, stop_scans: true }).success
    ).toBe(true);
  });

  it("returns ambiguous for a shared prefix name", async () => {
    const tool = getToolByName("set_advanced_security")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ assets: ["beta.example"], if_premium: false })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "ambiguous" });
    expect(Array.isArray(body.candidates)).toBe(true);
  });
});

describe("delete_assets", () => {
  it("previews deletion and never deletes without confirm", async () => {
    const tool = getToolByName("delete_assets")!;
    const asset = FIXTURE_EVAL_ENV.asset!;
    const previewClient = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(asClient(previewClient), tool.schema.parse({ assets: [asset] }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((preview.preview as { effect?: string }).effect)).toMatch(/cannot be undone/);
    expect(previewClient.calls.some((call) => call.endpoint === "/asset/handler/delete")).toBe(false);

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ assets: [asset], confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(writeClient.calls.some((call) => call.endpoint === "/asset/handler/delete")).toBe(true);
  });

  it("does not delete when a name is ambiguous", async () => {
    const tool = getToolByName("delete_assets")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ assets: ["beta"] }))
    );
    expect(body).toMatchObject({ ok: false, code: "ambiguous" });
  });
});
