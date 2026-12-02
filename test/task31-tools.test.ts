import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("task 31 reads", () => {
  it("returns insights summary metrics with deltas", async () => {
    const tool = getToolByName("get_insights_summary")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ period: "30d" }))
    );
    expect(body.success).toBe(true);
    expect(String(body.formatted)).toMatch(/Score:/);
    expect(String(body.formatted)).toMatch(/delta/);
  });

  it("filters category trends client side", async () => {
    const tool = getToolByName("get_category_trends")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ period: 30, category: "ssl" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBe(1);
  });

  it("filters risk changes by direction", async () => {
    const tool = getToolByName("get_risk_changes")!;
    const worsened = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ period: 30, direction: "worsened" })
      )
    );
    expect(worsened.success).toBe(true);
    expect((worsened.data as Array<{ risk_change?: number }>).every((row) => Number(row.risk_change) < 0)).toBe(
      true
    );
  });

  it("lists ssl expiry and inventory counts", async () => {
    const ssl = unwrapToolResult(
      await getToolByName("list_ssl_expiry")!.handler(
        asClient(new FixtureClient()),
        getToolByName("list_ssl_expiry")!.schema.parse({ within_days: 7, include_expired: false })
      )
    );
    expect(ssl.success).toBe(true);
    const inventory = unwrapToolResult(
      await getToolByName("get_inventory_counts")!.handler(asClient(new FixtureClient()), {})
    );
    expect(inventory.success).toBe(true);
    expect(inventory.data).toMatchObject({ live_domain_count: 2 });
  });

  it("lists notifications without mark_read support", async () => {
    const body = unwrapToolResult(
      await getToolByName("list_notifications")!.handler(
        asClient(new FixtureClient()),
        getToolByName("list_notifications")!.schema.parse({ type: "alert" })
      )
    );
    expect(body.success).toBe(true);
    expect(String((body.info as { note?: string }).note)).toMatch(/mark_read/);
  });

  it("strips former z.unknown fields from task31 schemas", () => {
    const insights = getToolByName("get_insights_summary")!.schema.parse({
      list: { nested: true },
      status: { open: true },
      period: 7,
    });
    expect(insights).not.toHaveProperty("list");
    expect(insights).not.toHaveProperty("status");
    const notes = getToolByName("list_notifications")!.schema.parse({
      mark_read: { all: true },
      delete: true,
      created: "2026-01-01",
      date: "2026-01-01",
      ids: [1, 2, 3],
      type: "alert",
    });
    expect(notes).not.toHaveProperty("mark_read");
    expect(notes).not.toHaveProperty("delete");
    expect(notes).not.toHaveProperty("created");
    expect(notes).not.toHaveProperty("date");
    expect(notes).not.toHaveProperty("ids");
  });

  it("returns auth session metadata without secrets", async () => {
    const body = unwrapToolResult(
      await getToolByName("get_auth_session")!.handler(
        asClient(new FixtureClient()),
        getToolByName("get_auth_session")!.schema.parse({ asset: FIXTURE_EVAL_ENV.asset! })
      )
    );
    expect(body.success).toBe(true);
    expect(body.data).toMatchObject({ present: true, valid: true });
    expect(JSON.stringify(body.data)).not.toMatch(/cookie|header/i);
  });

  it("lists scan categories and technology tags", async () => {
    const cats = unwrapToolResult(
      await getToolByName("get_scan_categories_with_count")!.handler(asClient(new FixtureClient()), {})
    );
    expect(cats.success).toBe(true);
    const tags = unwrapToolResult(
      await getToolByName("list_technology_tags")!.handler(asClient(new FixtureClient()), {})
    );
    expect(tags.success).toBe(true);
  });

  it("gets branding", async () => {
    const body = unwrapToolResult(
      await getToolByName("get_branding")!.handler(asClient(new FixtureClient()), {})
    );
    expect(body.success).toBe(true);
    expect(body.data).toMatchObject({ company_name: "Fixture Co" });
  });
});

describe("task 31 writes", () => {
  it("updates enrichment after confirm", async () => {
    const tool = getToolByName("update_enrichment_setting")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, enabled: false })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, enabled: false, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });

  it("removes included and excluded urls after confirm", async () => {
    for (const name of ["remove_included_urls", "remove_excluded_urls"] as const) {
      const tool = getToolByName(name)!;
      const written = unwrapToolResult(
        await tool.handler(
          asClient(new FixtureClient()),
          tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, urls: ["/x"], confirm: true })
        )
      );
      expect(written.success, name).toBe(true);
    }
  });

  it("starts verification after confirm", async () => {
    const tool = getToolByName("start_verification")!;
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, method: "meta", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(Array.isArray((written.data as { methods?: unknown[] }).methods)).toBe(true);
  });

  it("sets branding after confirm", async () => {
    const tool = getToolByName("set_branding")!;
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ company_name: "Acme", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(written.data).toMatchObject({ company_name: "Acme" });
  });
});

describe("get_vulnerabilities finding detail", () => {
  it("returns full output for a finding slug", async () => {
    const tool = getToolByName("get_vulnerabilities")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ finding: "sqli-1" }))
    );
    expect(body.success).toBe(true);
    expect(body.data).toMatchObject({ slug: "sqli-1", name: "SQL Injection Scanner" });
  });

  it("rejects finding_id together with list filters", async () => {
    const tool = getToolByName("get_vulnerabilities")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          finding_id: "sqli-1",
          asset: FIXTURE_EVAL_ENV.asset!,
          severity: [5],
        })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
  });
});
