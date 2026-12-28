import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("generate_report", () => {
  it("previews then queues an executive risk PDF", async () => {
    const tool = getToolByName("generate_report")!;
    const previewClient = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(previewClient),
        tool.schema.parse({ report: "executive_summary" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((preview.preview as { target?: { name?: string } }).target?.name)).toMatch(
      /Executive risk \(pdf\)/
    );
    expect(previewClient.calls.some((call) => call.endpoint === "/report/generate")).toBe(false);

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ report: "exec-risk", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(writeClient.calls.some((call) => call.endpoint === "/report/generate")).toBe(true);
  });

  it("rejects crawl_coverage and disallowed formats", async () => {
    const tool = getToolByName("generate_report")!;
    const coverage = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ report: "crawl_coverage" })
      )
    );
    expect(coverage).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(coverage.message)).toMatch(/crawler-latest|crawler-uniq|crawler-history/);

    const badFormat = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ report: "exec-risk", format: "csv" })
      )
    );
    expect(badFormat).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(badFormat.message)).toMatch(/Allowed: pdf/);
  });

  it("forbids restricted writes", async () => {
    const tool = getToolByName("generate_report")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({
          report: "asset-inventory",
          asset: FIXTURE_EVAL_ENV.asset!,
          confirm: true,
        })
      )
    );
    expect(body.success === false || body.ok === false).toBe(true);
  });

  it("rejects out-of-range dates and spans over 366 days without throwing", async () => {
    const tool = getToolByName("generate_report")!;
    const tooWide = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          report: "exec-risk",
          date_from: Date.parse("2020-01-01T00:00:00Z"),
          date_to: Date.parse("2022-01-01T00:00:00Z"),
        })
      )
    );
    expect(tooWide).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(tooWide.message)).toMatch(/366/);

    expect(() =>
      tool.schema.parse({
        report: "exec-risk",
        date_from: 4102444800001,
        date_to: 4102444800001,
      })
    ).toThrow();
  });

  it("rejects a tag that matches no assets", async () => {
    const tool = getToolByName("generate_report")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ report: "asset-inventory", tag: "missing-tag" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(body.message)).toMatch(/matches no assets/);
  });
});

describe("list_security_txt_reports", () => {
  it("lists compact security.txt rows with paging", async () => {
    const tool = getToolByName("list_security_txt_reports")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ per_page: 10 }))
    );
    expect(body.success).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);
  });

  it("returns forbidden for the restricted profile", async () => {
    const tool = getToolByName("list_security_txt_reports")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient("restricted")), tool.schema.parse({}))
    );
    expect(body).toMatchObject({ ok: false, code: "forbidden" });
  });

  it("rejects format (export goes through generate_report)", async () => {
    const tool = getToolByName("list_security_txt_reports")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ format: "csv" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
  });
});
