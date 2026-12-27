import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("schedules", () => {
  it("lists the fixture schedule", async () => {
    const tool = getToolByName("list_schedules")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);
  });

  it("previews add_schedule and writes after confirm", async () => {
    const tool = getToolByName("add_schedule")!;
    const args = {
      asset: FIXTURE_EVAL_ENV.asset!,
      cron: "0 0-6 * * *",
      valid_until: Date.parse("2027-06-01T00:00:00Z"),
    };
    const previewClient = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(asClient(previewClient), tool.schema.parse(args))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(previewClient.calls.some((call) => call.endpoint === "/scan/schedule/add")).toBe(false);

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ ...args, confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(writeClient.calls.some((call) => call.endpoint === "/scan/schedule/add")).toBe(true);
  });

  it("rejects cron minutes other than 0", async () => {
    const tool = getToolByName("add_schedule")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, cron: "* * * * 0,6" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
  });

  it("pages add_schedule tag assets beyond 100 up to the schema cap", async () => {
    const tool = getToolByName("add_schedule")!;
    const fixture = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(fixture),
        tool.schema.parse({ tag: "bulk", cron: "0 0-6 * * *" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const previewBody = preview.preview as {
      target?: { name?: string };
      params?: { asset_ids?: number[] };
      effect?: string;
    };
    expect(previewBody.params?.asset_ids).toHaveLength(150);
    expect(String(previewBody.target?.name)).toMatch(/\(and 130 more\)/);
    expect(String(previewBody.effect)).toMatch(/\(and 130 more\)/);
    const listCalls = fixture.calls.filter((call) => call.endpoint === "/asset/info/list");
    expect(listCalls.length).toBeGreaterThan(1);
    expect(listCalls.some((call) => (call.body as { page?: number }).page === 2)).toBe(true);
  });

  it("disables a schedule after confirm", async () => {
    const tool = getToolByName("disable_schedule")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ id: 1001 }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ schedule_id: 1001, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });

  it("pages past the first 100 schedules and group scans when resolving by id or slug", async () => {
    const update = getToolByName("update_schedule")!;
    const updateFixture = new FixtureClient();
    const updatePreview = unwrapToolResult(
      await update.handler(
        asClient(updateFixture),
        update.schema.parse({ id: 1105, cron: "0 9-17 * * *" })
      )
    );
    expect(updatePreview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(
      updateFixture.calls.filter((call) => call.endpoint === "/scan/schedule/list").length
    ).toBeGreaterThan(1);

    const cancel = getToolByName("cancel_scan")!;
    const cancelFixture = new FixtureClient();
    const cancelPreview = unwrapToolResult(
      await cancel.handler(asClient(cancelFixture), cancel.schema.parse({ slug: "group-deep" }))
    );
    expect(cancelPreview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(
      cancelFixture.calls.filter((call) => call.endpoint === "/scan/history-group-scan").length
    ).toBeGreaterThan(1);
  });
});

describe("cancel_scan", () => {
  it("cancels a running group scan after confirm", async () => {
    const tool = getToolByName("cancel_scan")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ slug: "group-full" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ slug: "group-full", confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });

  it("refuses a single scan slug", async () => {
    const tool = getToolByName("cancel_scan")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ slug: "single-xss" }))
    );
    expect(body).toMatchObject({ ok: false, code: "not_cancellable" });
  });
});

describe("slow mode", () => {
  it("reads and sets slow mode", async () => {
    const getTool = getToolByName("get_slow_mode")!;
    const got = unwrapToolResult(await getTool.handler(asClient(new FixtureClient()), {}));
    expect(got.success).toBe(true);
    expect(got.data).toMatchObject({ enabled: false });

    const setTool = getToolByName("set_slow_mode")!;
    const preview = unwrapToolResult(
      await setTool.handler(
        asClient(new FixtureClient()),
        setTool.schema.parse({ enabled: true, workers: 4 })
      )
    );
    expect(String((preview.preview as { effect?: string }).effect)).toMatch(/at most 4 automatic scans/);
    const written = unwrapToolResult(
      await setTool.handler(
        asClient(new FixtureClient()),
        setTool.schema.parse({ enabled: true, max_concurrent: 4, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});

describe("emergency stop", () => {
  it("reads asset stops and sets an asset stop after confirm", async () => {
    const getTool = getToolByName("get_emergency_stop")!;
    const got = unwrapToolResult(await getTool.handler(asClient(new FixtureClient()), {}));
    expect(got.success).toBe(true);
    expect(got.data).toMatchObject({ ttl: 0 });
    expect((got.data as { asset_stops: unknown[] }).asset_stops.length).toBeGreaterThan(0);

    const setTool = getToolByName("set_emergency_stop")!;
    const preview = unwrapToolResult(
      await setTool.handler(
        asClient(new FixtureClient()),
        setTool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset! })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((preview.preview as { effect?: string }).effect)).toMatch(/five days/);

    const written = unwrapToolResult(
      await setTool.handler(
        asClient(new FixtureClient()),
        setTool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });

  it("previews set_emergency_stop by tag with asset names and total", async () => {
    const tool = getToolByName("set_emergency_stop")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ tag: "prod" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const body = preview.preview as { target?: { name?: string }; params?: { total?: number }; effect?: string };
    expect(String(body.target?.name)).toMatch(/alpha\.example\.test/);
    expect(String(body.target?.name)).toMatch(/192\.0\.2\.10/);
    expect(body.params?.total).toBe(2);
    expect(String(body.effect)).toMatch(/five days/);
  });

  it("rejects set_emergency_stop with no selector or an empty tag", async () => {
    const tool = getToolByName("set_emergency_stop")!;
    const none = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(none).toMatchObject({ ok: false, code: "invalid_input" });

    const emptyTag = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ tag: "no-such-tag" }))
    );
    expect(emptyTag).toMatchObject({ ok: false, code: "invalid_input" });
  });

  it("requires scope account for the account-wide emergency stop", async () => {
    const tool = getToolByName("set_emergency_stop")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ scope: "account" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((preview.preview as { target?: { name?: string } }).target?.name)).toMatch(
      /whole account/
    );
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ scope: "account", confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });

  it("cancels the account-wide stop after confirm", async () => {
    const tool = getToolByName("cancel_emergency_stop")!;
    const preview = unwrapToolResult(await tool.handler(asClient(new FixtureClient()), {}));
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ confirm: true }))
    );
    expect(written.success).toBe(true);
  });
});

describe("finding mail and integrations", () => {
  it("returns ambiguous when filters match more than one finding", async () => {
    const tool = getToolByName("send_finding_email")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          asset: FIXTURE_EVAL_ENV.asset!,
          severity: [5],
          to: ["user@example.test"],
        })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "ambiguous" });
    expect(Array.isArray(body.candidates)).toBe(true);
    expect((body.candidates as unknown[]).length).toBeGreaterThan(1);
    expect((body.candidates as unknown[]).length).toBeLessThanOrEqual(5);
  });

  it("queues a finding e-mail only to the requested recipients", async () => {
    const tool = getToolByName("send_finding_email")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ finding: "sqli-1", to: ["user@example.test"] })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(String((preview.preview as { effect?: string }).effect)).toContain("user@example.test");

    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ finding_id: "sqli-1", to: ["user@example.test"], confirm: true })
      )
    );
    expect(written.success).toBe(true);
    const call = writeClient.calls.find((row) => row.endpoint === "/mail-queue/add");
    expect(call?.body).toMatchObject({
      params: { to: ["user@example.test"], finding_id: "sqli-1" },
    });
    expect(call?.body).not.toHaveProperty("secret_onprem_key");
  });

  it("creates a shareable link", async () => {
    const tool = getToolByName("create_shareable_link")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ finding: "sqli-1" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ finding_id: "sqli-1", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(String((written.data as { link?: string }).link)).toMatch(/token=fixture-share/);
  });

  it("sends a Slack integration message", async () => {
    const tool = getToolByName("send_integration_message")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ integration: "slack", message: "hello" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const writeClient = new FixtureClient();
    const written = unwrapToolResult(
      await tool.handler(
        asClient(writeClient),
        tool.schema.parse({ integration: "slack", message: "hello", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(writeClient.calls[0]?.body).toMatchObject({
      integration_endpoint: "send-slack-message",
      param: { message: "hello" },
    });
  });

  it("forbids restricted writes", async () => {
    const tool = getToolByName("set_emergency_stop")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset!, confirm: true })
      )
    );
    expect(body.success === false || body.ok === false).toBe(true);
  });
});
