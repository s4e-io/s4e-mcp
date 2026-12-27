import { describe, expect, it } from "vitest";
import { WRITE_TOOL_NAMES } from "../src/tools/approval.js";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

function writeArgsByTool(): Record<string, Record<string, unknown>> {
  const asset = FIXTURE_EVAL_ENV.asset!;
  return {
    start_full_scan: { asset },
    start_light_scan: { asset },
    start_crawler_scan: { asset },
    start_single_scan: { asset, slug: "xss" },
    scan_http_request: {
      scan_slug: "xss",
      url: `https://${asset}/login`,
      method: "GET",
      headers: { Accept: "text/html" },
    },
    create_ai_scan: {
      description: "Detect exposed backup.zip files on web roots",
    },
    start_ai_analysis: { asset },
    stop_ai_analysis: { run_id: "a1".repeat(16) },
    review_finding_ai: { finding_slug: "sqli-1", consent: true },
    start_static_analysis: { archive_id: "b2".repeat(16), consent: true },
    add_assets: { assets: ["delta.example.test"] },
    add_excluded_urls: { asset, urls: ["/logout"] },
    add_included_urls: { asset, urls: ["https://alpha.example.test/admin"] },
    update_crawler_header: { asset, header_name: "Cookie", header_value: "session=abc" },
    assign_asset_tag: { asset, tag: "prod" },
    unassign_asset_tag: { asset, tag: "test" },
    update_asset_description: { asset, description: "fixture note" },
    update_asset_scan_categories: { asset, enable: ["ssl-controls"] },
    assign_action: {
      action_uniq_uuid: "action-uuid-1",
      custom_parameters: { server_ip: "192.0.2.10" },
    },
    update_action: { action_uniq_uuid: "action-uuid-1", interval: 60 },
    trigger_action: { action_uniq_uuid: "action-uuid-1" },
    delete_action: { action_uniq_uuid: "action-uuid-1" },
    set_service_scan_enabled: { if_scan_enabled: true, ports: [443] },
    set_finding_status: { findings: ["sqli-1", "xss-1"], status: "fixed" },
    generate_report: { report: "exec-risk" },
    delete_tag: { tag: "prod" },
    rename_tag: { tag: "prod", new_name: "production" },
    update_scan_frequency: { asset, first_scan: true },
    set_security_txt_reporting: { asset, enabled: true },
    set_scan_region: { region: "eu-frankfurt", asset },
    invite_team_member: { email: "member@example.test", privileges: ["View Report"] },
    update_team_member: { email: "member@example.test", privileges: ["Start Scan"] },
    remove_team_member: { email: "member@example.test" },
    configure_integration: { integration: "slack", enabled: false },
    update_user_settings: { theme: "dark" },
    create_api_token: { name: "operator", scope: "all" },
    revoke_api_token: { name: "operator" },
    create_support_ticket: {
      title: "Question about finding",
      description: "need help verifying this finding",
      finding: "sqli-1",
    },
    set_advanced_security: { assets: [asset], if_premium: true },
    delete_assets: { assets: [asset] },
    add_schedule: { asset, cron: "0 0-6 * * *", valid_until: Date.parse("2027-06-01T00:00:00Z") },
    update_schedule: { id: 1001, cron: "0 8-20 * * *" },
    disable_schedule: { schedule_id: 1001 },
    cancel_scan: { slug: "group-full" },
    set_slow_mode: { enabled: true, workers: 4 },
    set_emergency_stop: { asset },
    cancel_emergency_stop: {},
    send_finding_email: { finding_id: "sqli-1", to: ["user@example.test"] },
    create_shareable_link: { finding_id: "sqli-1" },
    send_integration_message: { integration: "slack", message: "S4E test message" },
    update_enrichment_setting: { asset, enabled: false },
    remove_included_urls: { asset, urls: ["/admin"] },
    remove_excluded_urls: { asset, urls: ["/logout"] },
    start_verification: { asset },
    set_branding: { company_name: "Acme" },
  };
}

describe("task32 preview content", () => {
  it("previews delete_assets by tag with names and total", async () => {
    const tool = getToolByName("delete_assets")!;
    const preview = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ tag: "prod" }))
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const body = preview.preview as { target?: { name?: string }; params?: { total?: number }; effect?: string };
    expect(String(body.target?.name)).toMatch(/alpha\.example\.test/);
    expect(body.params?.total).toBe(2);
    expect(String(body.effect)).toMatch(/cannot be undone/);
  });

  it("previews update_schedule with schedule id and cron effect", async () => {
    const tool = getToolByName("update_schedule")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ id: 1001, cron: "0 8-20 * * *" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const body = preview.preview as { target?: { id?: number }; effect?: string };
    expect(body.target?.id).toBe(1001);
    expect(String(body.effect)).toMatch(/Updates skip schedule #1001/);
  });

  it("previews cancel_emergency_stop resolved from asset", async () => {
    const tool = getToolByName("cancel_emergency_stop")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ asset: FIXTURE_EVAL_ENV.asset! })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const body = preview.preview as { target?: { id?: string; name?: string }; effect?: string };
    expect(body.target?.id).toBe("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    expect(String(body.effect)).toMatch(/Cancels asset emergency stop/);
  });
});

describe("task32 ambiguity", () => {
  const ambiguous = FIXTURE_EVAL_ENV.ambiguous!;

  for (const name of [
    "set_emergency_stop",
    "add_schedule",
    "remove_included_urls",
    "remove_excluded_urls",
    "start_verification",
  ] as const) {
    it(`${name} returns ambiguous for a shared asset prefix`, async () => {
      const tool = getToolByName(name)!;
      const base =
        name === "add_schedule"
          ? { asset: ambiguous, cron: "0 0-6 * * *" }
          : name === "set_emergency_stop"
            ? { asset: ambiguous }
            : name === "start_verification"
              ? { asset: ambiguous }
              : { asset: ambiguous, urls: ["/x"] };
      const body = unwrapToolResult(
        await tool.handler(asClient(new FixtureClient()), tool.schema.parse(base))
      );
      expect(body).toMatchObject({ ok: false, code: "ambiguous" });
      expect(Array.isArray(body.candidates)).toBe(true);
    });
  }
});

describe("task32 restricted writes", () => {
  const argsMap = writeArgsByTool();
  // Task 30/31 write tools onward in WRITE_TOOL_NAMES.
  const newWriteTools = WRITE_TOOL_NAMES.slice(WRITE_TOOL_NAMES.indexOf("add_schedule"));

  for (const name of newWriteTools) {
    it(`${name} is forbidden for the restricted profile`, async () => {
      const tool = getToolByName(name)!;
      const baseArgs = argsMap[name];
      expect(baseArgs, name).toBeTruthy();
      const body = unwrapToolResult(
        await tool.handler(
          asClient(new FixtureClient("restricted")),
          tool.schema.parse({ ...baseArgs, confirm: true })
        )
      );
      expect(body.success === false || body.ok === false, name).toBe(true);
      expect(String(body.code ?? body.error ?? body.message), name).toMatch(
        /forbidden|restricted|not allowed/i
      );
    });
  }
});
