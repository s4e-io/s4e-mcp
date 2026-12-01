import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("paged list tools", () => {
  const cases: Array<{ name: string; args: Record<string, unknown> }> = [
    { name: "list_asset_tags", args: { page: 1, per_page: 20 } },
    { name: "get_vulnerabilities", args: { page: 1, per_page: 20 } },
    { name: "get_scan_history", args: { page: 1, per_page: 10 } },
    { name: "get_report_history", args: { page: 1, per_page: 20 } },
    { name: "list_technologies", args: { page: 1, per_page: 20 } },
    { name: "list_assets_by_technology", args: { technology: "nginx", page: 1, per_page: 20 } },
    { name: "list_assets_by_cve", args: { cve: "CVE-2024-3094", page: 1, per_page: 20 } },
    { name: "list_assets_by_tag", args: { tag: "prod", page: 1, per_page: 20 } },
    { name: "list_assets_by_port", args: { ports: [443], page: 1, per_page: 20 } },
    { name: "get_asset_services", args: { asset: "alpha.example.test" } },
    { name: "list_scans", args: { page: 1, per_page: 20 } },
    { name: "list_risky_assets", args: { page: 1, per_page: 20 } },
  ];

  it("adds paging line and structured paging fields", async () => {
    for (const row of cases) {
      const tool = getToolByName(row.name);
      expect(tool, row.name).toBeTruthy();
      const body = unwrapToolResult(
        await tool!.handler(asClient(new FixtureClient()), row.args)
      );
      expect(body.success, row.name).toBe(true);
      expect(String(body.formatted), row.name).toMatch(/^Showing \d+-\d+ of \d+\./);
      expect(typeof body.total, row.name).toBe("number");
      expect(typeof body.page, row.name).toBe("number");
      expect(typeof body.per_page, row.name).toBe("number");
    }
  });
});
