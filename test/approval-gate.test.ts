import { describe, expect, it } from "vitest";
import { WRITE_TOOL_NAMES } from "../src/tools/approval.js";
import { getToolByName } from "../src/tools/registry.js";
import { FIXTURE_EVAL_ENV, FixtureClient, asClient } from "../src/fixture/index.js";

function unwrap(result: unknown): Record<string, unknown> {
  if (
    result &&
    typeof result === "object" &&
    "content" in result &&
    Array.isArray((result as { content: unknown }).content)
  ) {
    const text = (result as { content: { text?: string }[] }).content[0]?.text;
    if (typeof text === "string") return JSON.parse(text) as Record<string, unknown>;
  }
  return result as Record<string, unknown>;
}

const WRITE_ENDPOINTS = new Set([
  "/scan/start-group-scan",
  "/scan/start-single-scan",
  "/scan/start-with-request",
  "/scan/ai-generated/create",
  "/ai-analysis/start",
  "/ai-analysis/run/stop",
  "/ai-analysis/finding/review/start",
  "/ai-analysis/static/start",
  "/asset/handler/bulk-asset-add",
  "/crawler/add-excluded-urls",
  "/crawler/add-included-urls",
  "/crawler/update-header",
  "/asset/tags/assign",
  "/asset/tags/unassign",
  "/asset/settings/update-asset-desc",
  "/asset/settings/update-scan-categories",
  "/action/handler/assign",
  "/action/handler/update",
  "/action/handler/trigger",
  "/action/handler/delete",
  "/asset/service-tracking/bulk-set-scan-enabled",
  "/report/update-status",
  "/report/generate",
  "/asset/tags/delete",
  "/asset/tags/rename",
  "/asset/settings/update-scan-frequency",
  "/asset/settings/security-txt",
  "/scan/region/set",
  "/team/invite",
  "/team/update",
  "/team/remove",
  "/integration/configure",
  "/user/settings/update",
  "/token/create",
  "/token/revoke",
  "/support/ticket",
  "/asset/settings/change-premium-status",
  "/asset/handler/delete",
  "/scan/schedule/add",
  "/scan/schedule/update",
  "/scan/schedule/disable",
  "/scan/cancel-group-scan",
  "/scan/slow-mode/set",
  "/scan/emergency-stop/set",
  "/scan/emergency-stop/cancel",
  "/mail-queue/add",
  "/mail-queue/shareable-email/add",
  "/integrate/send",
  "/crawler/update-enrichment-setting",
  "/crawler/remove-included-urls",
  "/crawler/remove-excluded-urls",
  "/scan/start-verify",
  "/user/branding/set",
]);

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

describe("approval gate", () => {
  it("blocks every write tool without confirm and allows with confirm", async () => {
    const argsMap = writeArgsByTool();
    for (const name of WRITE_TOOL_NAMES) {
      const tool = getToolByName(name);
      expect(tool, name).toBeTruthy();
      if (!tool) continue;
      const baseArgs = argsMap[name];
      expect(baseArgs, name).toBeTruthy();

      const fixtureNoConfirm = new FixtureClient("owner");
      const noConfirm = await tool.handler(
        asClient(fixtureNoConfirm),
        tool.schema.parse(baseArgs) as Record<string, unknown>
      );
      const noConfirmBody = unwrap(noConfirm);
      expect(noConfirmBody.ok, `${name} no-confirm ok`).toBe(false);
      expect(noConfirmBody.code, `${name} no-confirm code`).toBe("needs_approval");
      expect(
        fixtureNoConfirm.calls.some((call) => WRITE_ENDPOINTS.has(call.endpoint)),
        `${name} no-confirm write call`
      ).toBe(false);

      const fixtureConfirm = new FixtureClient("owner");
      await tool.handler(
        asClient(fixtureConfirm),
        tool.schema.parse({ ...baseArgs, confirm: true }) as Record<string, unknown>
      );
      expect(
        fixtureConfirm.calls.some((call) => WRITE_ENDPOINTS.has(call.endpoint)),
        `${name} confirm write call`
      ).toBe(true);
    }
  });
});
