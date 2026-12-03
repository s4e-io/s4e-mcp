import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("delete_tag", () => {
  it("previews asset count then deletes after confirm", async () => {
    const tool = getToolByName("delete_tag")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ tag: "prod" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { params?: { total?: number } }).params?.total).toBe(2);

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ tag: "prod", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(writeClient.calls.some((call) => call.endpoint === "/asset/tags/delete")).toBe(true);
  });

  it("forbids restricted deletes", async () => {
    const tool = getToolByName("delete_tag")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({ tag: "prod", confirm: true })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "forbidden" });
  });

  it("returns not_found when the tag matches zero assets", async () => {
    const tool = getToolByName("delete_tag")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ tag: "missing-tag" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "not_found" });
  });
});

describe("rename_tag", () => {
  it("previews then renames after confirm", async () => {
    const tool = getToolByName("rename_tag")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ tag: "prod", new_name: "production" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ tag: "prod", new_name: "production", confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});

describe("update_scan_frequency", () => {
  it("rejects interval_days and writes first_scan after confirm", async () => {
    const tool = getToolByName("update_scan_frequency")!;
    const rejected = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", first_scan: true, interval_days: 7 })
      )
    );
    expect(rejected).toMatchObject({ ok: false, code: "invalid_input" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", first_scan: true, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});

describe("set_security_txt_reporting", () => {
  it("previews then toggles after confirm", async () => {
    const tool = getToolByName("set_security_txt_reporting")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", enabled: true })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: "alpha.example.test", enabled: true, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});
