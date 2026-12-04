import { describe, expect, it } from "vitest";
import { resolveAsset } from "../src/core/resolve.js";
import { clientAssetCatalog } from "../src/core/resolve-client.js";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

const MESSAGE = "This token is restricted and its assets are gone.";

const RESTRICTED_READ_CASES: Array<{ name: string; args: Record<string, unknown> }> = [
  { name: "list_threat_intelligence", args: {} },
  { name: "get_scan_terminal", args: {} },
  { name: "get_monthly_stats", args: {} },
  { name: "get_scan_timeline", args: {} },
  { name: "get_port_changes", args: {} },
  { name: "get_crawler_stats", args: {} },
  { name: "get_auth_session", args: { asset: FIXTURE_EVAL_ENV.asset! } },
  { name: "get_vulnerabilities", args: { finding_id: "sqli-1" } },
  { name: "get_branding", args: {} },
  { name: "get_slow_mode", args: {} },
  { name: "get_emergency_stop", args: {} },
  { name: "disable_schedule", args: { tag: "prod" } },
];

describe("restricted_empty", () => {
  it("the resolver returns forbidden with the exact upstream message", async () => {
    const result = await resolveAsset(
      clientAssetCatalog(asClient(new FixtureClient("restricted"))),
      "alpha.example.test"
    );
    expect(result).toEqual({ kind: "forbidden", message: MESSAGE });
  });

  for (const name of ["list_assets", "find_assets", "get_open_ports", "get_security_summary"]) {
    it(`${name} returns forbidden instead of an empty success`, async () => {
      const tool = getToolByName(name)!;
      const args = name === "find_assets" ? { query: "alpha.example.test" } : {};
      const body = unwrapToolResult(await tool.handler(asClient(new FixtureClient("restricted")), args));
      expect(body).toEqual({ ok: false, code: "forbidden", message: MESSAGE });
    });
  }

  for (const { name, args } of RESTRICTED_READ_CASES) {
    it(`${name} returns forbidden for the restricted profile`, async () => {
      const tool = getToolByName(name)!;
      const parsed = tool.schema.parse(args);
      const body = unwrapToolResult(
        await tool.handler(asClient(new FixtureClient("restricted")), parsed)
      );
      expect(body).toMatchObject({ ok: false, code: "forbidden" });
      expect(String(body.message)).toMatch(/restricted/i);
    });
  }
});
