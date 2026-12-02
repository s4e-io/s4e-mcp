import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("list_crawled_urls", () => {
  it("lists compact crawled URL rows with paging", async () => {
    const tool = getToolByName("list_crawled_urls")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset, per_page: 10 })
      )
    );
    expect(body.success).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);
    expect(body.data[0]).toMatchObject({
      asset: FIXTURE_EVAL_ENV.asset,
      endpoint: expect.any(String),
      method: expect.any(String),
    });
  });

  it("filters by method and status_code", async () => {
    const tool = getToolByName("list_crawled_urls")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ method: ["POST"], status_code: [403] })
      )
    );
    expect(body.success).toBe(true);
    expect(body.data).toEqual([
      expect.objectContaining({ method: "POST", status_code: 403 }),
    ]);
  });

  it("returns forbidden for restricted tokens", async () => {
    const tool = getToolByName("list_crawled_urls")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient("restricted")), tool.schema.parse({}))
    );
    expect(body).toMatchObject({ ok: false, code: "forbidden" });
  });
});

describe("get_crawler_stats", () => {
  it("merges monthly url, unique request, and extension surface into one object", async () => {
    const tool = getToolByName("get_crawler_stats")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset })
      )
    );
    expect(body.success).toBe(true);
    expect(body.data).toMatchObject({
      total_urls: 120,
      unique_requests: 80,
      change_from_previous_month: { total_urls: 20, unique_requests: 10 },
      extension_surface: expect.objectContaining({ scanable_url_count: 4 }),
    });
  });
});

describe("list_threat_intelligence", () => {
  it("never returns password values", async () => {
    const tool = getToolByName("list_threat_intelligence")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    const rows = body.data as Array<Record<string, unknown>>;
    expect(rows.length).toBe(2);
    expect(rows[0]).toMatchObject({ password_present: true });
    expect(rows[1]).toMatchObject({ password_present: false });
    expect(rows.every((row) => !("password" in row))).toBe(true);
  });

  it("rejects order_by password before calling the API", async () => {
    const tool = getToolByName("list_threat_intelligence")!;
    const fixture = new FixtureClient();
    const body = unwrapToolResult(
      await tool.handler(
        asClient(fixture),
        tool.schema.parse({ order_by: "password" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(fixture.calls.some((call) => call.endpoint === "/threatintelligence/list")).toBe(false);
    expect(fixture.calls).toHaveLength(0);
  });
});

describe("get_scan_terminal", () => {
  it("returns severity labels and cloud_ips metadata", async () => {
    const tool = getToolByName("get_scan_terminal")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ per_page: 5 }))
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBe(5);
    expect(body.cloud_ips).toEqual(["203.0.113.50", "203.0.113.51"]);
    expect(String((body.data as Array<{ severity: string }>)[0].severity)).toMatch(
      /Information|Low|Medium|High|Critical/
    );
  });

  it("uses (no message) instead of JSON.stringify for empty terminal lines", async () => {
    const tool = getToolByName("get_scan_terminal")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ per_page: 50 }))
    );
    expect(body.success).toBe(true);
    const lines = (body.data as Array<{ line: string }>).map((row) => row.line);
    expect(lines).toContain("(no message)");
    expect(lines.every((line) => !line.trim().startsWith("{"))).toBe(true);
  });
});

describe("get_monthly_stats", () => {
  it("returns monthly totals from get-monthly-total-stats", async () => {
    const tool = getToolByName("get_monthly_stats")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    expect(body.data).toMatchObject({
      scan_executions: 42,
      finished: 30,
      error: 4,
      inaccessible: 2,
      with_findings: 12,
    });
  });
});

describe("get_scan_timeline and get_port_changes", () => {
  it("returns timeline events for the default window", async () => {
    const tool = getToolByName("get_scan_timeline")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);
  });

  it("filters port open/close events from the same timeline endpoint", async () => {
    const tool = getToolByName("get_port_changes")!;
    const fixture = new FixtureClient();
    const body = unwrapToolResult(
      await tool.handler(asClient(fixture), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    expect(body.data).toEqual([
      expect.objectContaining({ port: 443, state: "active" }),
      expect.objectContaining({ port: 3389, state: "passive" }),
    ]);
    expect(fixture.calls.every((call) => call.endpoint === "/dashboard/timeline-list")).toBe(true);
  });

  it("clamps timeline spans to 90 days and rejects negative started_at", async () => {
    const tool = getToolByName("get_scan_timeline")!;
    expect(tool.schema.safeParse({ started_at: -1 }).success).toBe(false);

    const finishedAt = Date.parse("2026-06-01T00:00:00Z");
    const startedAt = finishedAt - 120 * 24 * 60 * 60 * 1000;
    const fixture = new FixtureClient();
    const body = unwrapToolResult(
      await tool.handler(
        asClient(fixture),
        tool.schema.parse({ started_at: startedAt, finished_at: finishedAt })
      )
    );
    expect(body.success).toBe(true);
    const call = fixture.calls.find((row) => row.endpoint === "/dashboard/timeline-list");
    expect(call).toBeTruthy();
    const sentStart = (call!.body as { started_at: number }).started_at;
    const sentFinish = (call!.body as { finished_at: number }).finished_at;
    expect(sentFinish - sentStart).toBe(90 * 24 * 60 * 60 * 1000);
    expect(sentStart).toBe(finishedAt - 90 * 24 * 60 * 60 * 1000);
  });
});
