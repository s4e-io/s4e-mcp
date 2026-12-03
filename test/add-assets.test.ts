import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("add_assets", () => {
  it("returns invalid_input when every value fails type check", async () => {
    const tool = getToolByName("add_assets")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ assets: ["alpha", "asdfasdf"] })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(body.message)).toMatch(/alpha/);
    expect(String(body.message)).toMatch(/asdfasdf/);
  });

  it("previews only values that passed type check in a mixed list", async () => {
    const tool = getToolByName("add_assets")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({ assets: ["alpha", "delta.example.test"] })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { params?: { assets?: string[] } }).params?.assets).toEqual([
      "delta.example.test",
    ]);
    expect(
      client.calls.some((call) => call.endpoint === "/asset/handler/bulk-asset-type-check")
    ).toBe(true);
    expect(
      client.calls.some((call) => call.endpoint === "/asset/handler/bulk-asset-add")
    ).toBe(false);
  });

  it("surfaces API skipped rows after confirm", async () => {
    const tool = getToolByName("add_assets")!;
    const client = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({ assets: ["alpha.example.test"], confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(String(written.message)).toMatch(/0 asset\(s\) added/);
    expect(String(written.message)).toMatch(/1 not added/);
    expect(String(written.message)).not.toMatch(/request sent/i);
    expect(String(written.formatted)).toMatch(
      /Not added: alpha\.example\.test \(Looks like you already have some assets\.\)/
    );
    expect((written.data as { not_added?: Array<{ asset: string }> }).not_added?.[0]?.asset).toBe(
      "alpha.example.test"
    );
  });
});
