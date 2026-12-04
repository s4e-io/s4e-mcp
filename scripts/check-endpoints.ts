/**
 * List every public API endpoint the registry tools can call (via fixture recording
 * of a minimal call per tool), then optionally probe read endpoints live.
 *
 * Usage:
 *   npx tsx scripts/check-endpoints.ts
 *   S4E_API_URL=... MCP_TOKEN=... npx tsx scripts/check-endpoints.ts --live
 */

import { getToolByName, getToolNames, TOOL_DEFINITIONS } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { WRITE_TOOL_NAMES } from "../src/tools/approval.js";
import { S4EClient } from "../src/core/client.js";

const WRITE_SET = new Set<string>(WRITE_TOOL_NAMES);

const MINIMAL_ARGS: Record<string, Record<string, unknown>> = {
  verify_token: {},
  get_user_info: {},
  get_package_info: {},
  get_help: { topic: "overview" },
  list_topics: {},
  find_assets: { query: FIXTURE_EVAL_ENV.asset },
  list_assets: { per_page: 5 },
  query_assets: { query: "type = domain", per_page: 5 },
  get_asset_detail: { asset: FIXTURE_EVAL_ENV.asset },
  list_assets_by_tag: { tag: FIXTURE_EVAL_ENV.tag },
  list_assets_by_technology: { search: "nginx" },
  list_assets_by_cve: { cve: "CVE-2024-0001" },
  list_assets_by_port: { port: 443 },
  list_technologies: {},
  list_cves: {},
  get_vulnerabilities: { per_page: 5 },
  get_severity_summary: {},
  get_report_history: {},
  list_finding_statuses: {},
  export_report: { output_type: "pdf" },
  get_security_summary: {},
  get_scan_history: {},
  get_open_ports: {},
  get_user_risk: {},
  get_asset_risk: { asset: FIXTURE_EVAL_ENV.asset },
  list_risky_assets: {},
  list_scans: {},
  check_capability: { query: "xss" },
  get_scan_activity_logs: { scan_type: "full", slug: "group-full" },
  get_crawler_settings: { asset: FIXTURE_EVAL_ENV.asset },
  list_services: { per_page: 5 },
  count_services_by_port: {},
  count_services_by_protocol: {},
  list_actions: {},
  list_my_actions: {},
  get_action_output: { action_uniq_uuid: "action-uuid-1" },
  list_action_runs: { action_uniq_uuid: "action-uuid-1" },
  set_advanced_security: { assets: [FIXTURE_EVAL_ENV.asset!], if_premium: true },
  delete_assets: { assets: [FIXTURE_EVAL_ENV.asset!] },
  start_full_scan: { asset: FIXTURE_EVAL_ENV.asset },
  start_light_scan: { asset: FIXTURE_EVAL_ENV.asset },
  start_crawler_scan: { asset: FIXTURE_EVAL_ENV.asset },
  start_single_scan: { asset: FIXTURE_EVAL_ENV.asset, slug: "xss" },
  scan_http_request: {
    scan_slug: "xss",
    url: `https://${FIXTURE_EVAL_ENV.asset}/path`,
    method: "GET",
    headers: { Accept: "text/html" },
  },
  create_ai_scan: { description: "Detect exposed backup.zip files on web roots" },
  get_awareness_content: { kind: "bulletins", per_page: 5 },
  add_assets: { assets: ["delta.example.test"] },
  set_finding_status: { findings: ["sqli-1"], status: "fixed" },
  generate_report: { report: "exec-risk" },
  list_security_txt_reports: { per_page: 5 },
  delete_tag: { tag: "prod" },
  rename_tag: { tag: "prod", new_name: "production" },
  update_scan_frequency: { asset: FIXTURE_EVAL_ENV.asset, first_scan: true },
  set_security_txt_reporting: { asset: FIXTURE_EVAL_ENV.asset, enabled: true },
  get_scan_region: { asset: FIXTURE_EVAL_ENV.asset },
  set_scan_region: { region: "eu-frankfurt", asset: FIXTURE_EVAL_ENV.asset },
  list_ai_generated_scans: { per_page: 5 },
  get_crawl_diff: { asset: FIXTURE_EVAL_ENV.asset },
  list_team_members: { per_page: 5 },
  invite_team_member: { email: "member@example.test", privileges: ["View Report"] },
  update_team_member: { email: "member@example.test", privileges: ["Start Scan"] },
  remove_team_member: { email: "member@example.test" },
  list_integrations: { category: "alert" },
  configure_integration: { integration: "slack", enabled: false },
  update_user_settings: { theme: "dark" },
  list_api_tokens: { status: "active", per_page: 5 },
  create_api_token: { name: "operator", scope: "all" },
  revoke_api_token: { name: "operator" },
  create_support_ticket: {
    title: "Question about finding",
    description: "need help verifying this finding",
    finding: "sqli-1",
  },
  list_crawled_urls: { asset: FIXTURE_EVAL_ENV.asset, per_page: 5 },
  get_crawler_stats: { asset: FIXTURE_EVAL_ENV.asset },
  list_threat_intelligence: { per_page: 5 },
  get_scan_terminal: { per_page: 5 },
  get_monthly_stats: {},
  get_scan_timeline: {},
  get_port_changes: {},
  list_schedules: { asset: FIXTURE_EVAL_ENV.asset },
  add_schedule: {
    asset: FIXTURE_EVAL_ENV.asset,
    cron: "0 0-6 * * *",
    valid_until: Date.parse("2027-06-01T00:00:00Z"),
  },
  update_schedule: { id: 1001, cron: "0 8-20 * * *" },
  disable_schedule: { schedule_id: 1001 },
  cancel_scan: { slug: "group-full" },
  get_slow_mode: {},
  set_slow_mode: { enabled: true, workers: 4 },
  get_emergency_stop: {},
  set_emergency_stop: { asset: FIXTURE_EVAL_ENV.asset },
  cancel_emergency_stop: {},
  send_finding_email: { finding_id: "sqli-1", to: ["user@example.test"] },
  create_shareable_link: { finding_id: "sqli-1" },
  send_integration_message: { integration: "slack", message: "S4E test message" },
  get_insights_summary: { period: 30 },
  get_category_trends: { period: 30 },
  get_risk_changes: { period: 30 },
  list_ssl_expiry: { within_days: 7 },
  get_inventory_counts: {},
  list_notifications: { per_page: 5 },
  update_enrichment_setting: { asset: FIXTURE_EVAL_ENV.asset, enabled: false },
  remove_included_urls: { asset: FIXTURE_EVAL_ENV.asset, urls: ["/admin"] },
  remove_excluded_urls: { asset: FIXTURE_EVAL_ENV.asset, urls: ["/logout"] },
  get_auth_session: { asset: FIXTURE_EVAL_ENV.asset },
  get_scan_categories_with_count: {},
  start_verification: { asset: FIXTURE_EVAL_ENV.asset },
  get_branding: {},
  set_branding: { company_name: "Acme" },
  list_technology_tags: {},
};

const PRIORITY_ENDPOINTS = [
  "/asset/info/list",
  "/asset/settings/change-premium-status",
  "/asset/handler/delete",
  "/crawler/list-alls",
  "/threatintelligence/list",
  "/dashboard/get-monthly-total-url",
  "/dashboard/get-monthly-unique-request",
  "/crawler/extension-surface-stats",
  "/dashboard/terminal/v2",
  "/dashboard/get-monthly-total-stats",
  "/dashboard/timeline-list",
  "/dashboard/active-timeline",
  "/scan/schedule/list",
  "/scan/schedule/add",
  "/scan/cancel-group-scan",
  "/scan/slow-mode/get",
  "/scan/slow-mode/set",
  "/scan/emergency-stop/get",
  "/scan/emergency-stop/set",
  "/mail-queue/add",
  "/mail-queue/shareable-email/add",
  "/integrate/send",
  "/insights/summary",
  "/insights/category-trends",
  "/insights/risk-changes",
  "/insights/ssl-expiry",
  "/insights/inventory-counts",
  "/notification/list",
  "/crawler/update-enrichment-setting",
  "/crawler/remove-included-urls",
  "/crawler/remove-excluded-urls",
  "/crawler/auth-session/get",
  "/scan/scan-categories-with-count",
  "/scan/start-verify",
  "/user/branding/get",
  "/user/branding/set",
  "/technology/get-tags",
  "/report/single-scan-result",
];

async function collectFixtureEndpoints(): Promise<Map<string, Set<string>>> {
  const byEndpoint = new Map<string, Set<string>>();
  for (const name of getToolNames()) {
    const tool = getToolByName(name);
    if (!tool) continue;
    const args = MINIMAL_ARGS[name] ?? {};
    const parsed = tool.schema.safeParse(args);
    if (!parsed.success) continue;
    const fixture = new FixtureClient();
    try {
      await tool.handler(asClient(fixture), parsed.data as Record<string, unknown>);
      if (WRITE_SET.has(name)) {
        const confirmed = tool.schema.safeParse({ ...args, confirm: true });
        if (confirmed.success) {
          await tool.handler(asClient(fixture), confirmed.data as Record<string, unknown>);
        }
      }
      if (name === "get_scan_timeline") {
        const active = tool.schema.safeParse({ active_only: true });
        if (active.success) {
          await tool.handler(asClient(fixture), active.data as Record<string, unknown>);
        }
      }
      if (name === "get_vulnerabilities") {
        const detail = tool.schema.safeParse({ finding: "sqli-1" });
        if (detail.success) {
          await tool.handler(asClient(fixture), detail.data as Record<string, unknown>);
        }
      }
    } catch {
      // ignore handler errors; we only care about recorded calls
    }
    for (const call of fixture.calls) {
      const tools = byEndpoint.get(call.endpoint) ?? new Set<string>();
      tools.add(name);
      byEndpoint.set(call.endpoint, tools);
    }
  }
  return byEndpoint;
}

function verdict(httpStatus: number, apiCode: number | undefined): string {
  if (httpStatus === 404) return "not_found";
  if (httpStatus >= 500) return "upstream";
  if (apiCode === 403) return "forbidden";
  if (apiCode === 400) return "invalid_input";
  if (httpStatus >= 200 && httpStatus < 300 && (apiCode === undefined || apiCode === 200)) return "ok";
  if (apiCode === 200) return "ok";
  return "upstream";
}

async function main(): Promise<void> {
  const live = process.argv.includes("--live");
  const byEndpoint = await collectFixtureEndpoints();

  console.log("Endpoint coverage from fixture tool calls:\n");
  const endpoints = [...byEndpoint.keys()].sort();
  for (const endpoint of endpoints) {
    const tools = [...(byEndpoint.get(endpoint) ?? [])].sort().join(", ");
    const write = WRITE_SET.has([...byEndpoint.get(endpoint)!][0] ?? "") ? "write" : "read";
    console.log(`${endpoint}\t${write}\t${tools}`);
  }

  for (const endpoint of PRIORITY_ENDPOINTS) {
    if (!byEndpoint.has(endpoint)) {
      console.error(`Missing priority endpoint coverage: ${endpoint}`);
      process.exitCode = 1;
    }
  }

  const coveredTools = new Set<string>();
  for (const tools of byEndpoint.values()) for (const tool of tools) coveredTools.add(tool);
  const uncovered = TOOL_DEFINITIONS.map((tool) => tool.name).filter((name) => !coveredTools.has(name));
  if (uncovered.length) {
    console.log("\nTools with no recorded endpoint in this minimal pass:");
    for (const name of uncovered) console.log(`- ${name}`);
  }

  console.log(
    `\nPriority tools: query_assets, set_advanced_security, delete_assets -> ${PRIORITY_ENDPOINTS.join(", ")}`
  );

  if (!live) {
    console.log("\nPass --live with S4E_API_URL and MCP_TOKEN to probe read endpoints.");
    return;
  }

  const apiUrl = process.env.S4E_API_URL;
  const token = process.env.MCP_TOKEN;
  if (!apiUrl || !token) {
    console.error("S4E_API_URL and MCP_TOKEN are required for --live");
    process.exitCode = 1;
    return;
  }

  const client = new S4EClient({ apiUrl, token });
  console.log("\nLive read probes:\n");
  for (const endpoint of endpoints) {
    const tools = [...(byEndpoint.get(endpoint) ?? [])];
    const isWrite = tools.some((name) => WRITE_SET.has(name));
    if (isWrite) {
      console.log(`${endpoint}\t(write, not called)\t-`);
      continue;
    }
    try {
      const result = await client.request(endpoint, {});
      const apiCode = result.success ? 200 : undefined;
      const message = (result.message || result.error || "").slice(0, 80);
      const v = result.success ? "ok" : verdict(200, apiCode);
      console.log(`${endpoint}\t${tools.join(",")}\t${v}\t${message}`);
      if (v === "not_found" || v === "upstream") process.exitCode = 1;
    } catch (error) {
      console.log(`${endpoint}\t${tools.join(",")}\tupstream\t${error instanceof Error ? error.message : error}`);
      process.exitCode = 1;
    }
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
