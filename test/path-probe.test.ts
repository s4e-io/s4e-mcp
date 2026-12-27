import { afterEach, describe, expect, it } from "vitest";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { FIXTURE_APPROVAL_TOKEN_HASH, clearApprovalStore } from "../src/tools/approval-store.js";
import { runWithApprovalContext } from "../src/tools/approval.js";
import { getToolByName, PATH_PROBE_SLUG } from "../src/tools/registry.js";
import { unwrapToolResult } from "./eval/outcome.js";

const asset = FIXTURE_EVAL_ENV.asset!;

afterEach(() => clearApprovalStore());

async function run(name: string, args: Record<string, unknown>, fixture = new FixtureClient("owner")) {
  const tool = getToolByName(name)!;
  const parsed = tool.schema.parse(args);
  const result = await runWithApprovalContext({ tool: name, tokenHash: FIXTURE_APPROVAL_TOKEN_HASH }, () =>
    tool.handler(asClient(fixture), parsed)
  );
  return { body: unwrapToolResult(result), fixture };
}

async function startProbe(paths: string[]) {
  const fixture = new FixtureClient("owner");
  const args = { asset, slug: PATH_PROBE_SLUG, paths };
  const preview = await run("start_single_scan", args, fixture);
  expect(preview.body.code).toBe("needs_approval");
  const started = await run("start_single_scan", { ...args, confirm: true }, fixture);
  expect(started.body.ok ?? started.body.success).toBeTruthy();
  const slug = (started.body.data as { slug: string }).slug;
  const result = (await asClient(fixture).request("/report/single-scan-result", { scan_output_slug: slug })) as {
    success?: boolean;
    data?: Record<string, unknown>;
  };
  return { fixture, slug, result: result.data as { result: Record<string, unknown> } & Record<string, unknown> };
}

describe("path-probe-scanner in start_single_scan", () => {
  it("accepts 1 to 50 paths that start with a slash and nothing else", () => {
    const tool = getToolByName("start_single_scan")!;
    const base = { asset, slug: PATH_PROBE_SLUG };
    expect(tool.schema.safeParse({ ...base, paths: ["/backup.zip"] }).success).toBe(true);
    expect(tool.schema.safeParse({ ...base, paths: [] }).success).toBe(false);
    expect(tool.schema.safeParse({ ...base, paths: ["backup.zip"] }).success).toBe(false);
    expect(tool.schema.safeParse({ ...base, paths: Array.from({ length: 51 }, (_, i) => `/f${i}.zip`) }).success).toBe(false);
    expect(tool.schema.safeParse({ ...base, paths: Array.from({ length: 50 }, (_, i) => `/f${i}.zip`) }).success).toBe(true);
    expect(tool.schema.safeParse({ ...base, paths: ["/" + "a".repeat(200)] }).success).toBe(false);
  });

  it("names path-probe-scanner in the first line of the descriptions the operator sends", () => {
    for (const name of ["start_single_scan", "check_capability"]) {
      const first = getToolByName(name)!.description.split("\n")[0];
      expect(first, name).toContain("path-probe-scanner");
    }
  });

  it("the approval card lists every path and starts nothing", async () => {
    const paths = ["/backup.zip", "/.env", "/.git/HEAD"];
    const { body, fixture } = await run("start_single_scan", { asset, slug: PATH_PROBE_SLUG, paths });
    expect(body.code).toBe("needs_approval");
    const preview = body.preview as { params: Record<string, unknown>; effect: string };
    expect(preview.params.paths).toEqual(paths);
    expect(preview.params.slug).toBe(PATH_PROBE_SLUG);
    for (const path of paths) expect(preview.effect).toContain(path);
    expect(preview.effect).toContain("3 paths");
    expect(fixture.calls.some((call) => call.endpoint === "/scan/start-single-scan")).toBe(false);
  });

  it("a hidden scan is started by its exact slug without a scan list lookup", async () => {
    const { fixture } = await startProbe(["/backup.zip"]);
    expect(fixture.calls.some((call) => call.endpoint === "/scan/list")).toBe(false);
    const start = fixture.calls.find((call) => call.endpoint === "/scan/start-single-scan")!;
    expect(start.body.slug).toBe(PATH_PROBE_SLUG);
    expect(start.body.paths).toEqual(["/backup.zip"]);
  });

  it("answers found paths with asked and found counts", async () => {
    const { result } = await startProbe(["/backup.zip", "/.env", "/nothing-here.zip"]);
    const summary = result.result as { compact: string[]; detail: string[]; asked: number; found: number };
    expect(summary.asked).toBe(3);
    expect(summary.found).toBe(2);
    expect(summary.compact).toEqual(["Found"]);
    expect(summary.detail.join("\n")).toContain("Paths asked: 3, found: 2, protected: 0");
    expect(summary.detail.join("\n")).toContain("/backup.zip 200 application/zip");
  });

  it("answers none found with the counts and no finding", async () => {
    const { result } = await startProbe(["/nothing.zip", "/nope.sql"]);
    const summary = result.result as { compact: string[]; asked: number; found: number; video: string };
    expect(summary.asked).toBe(2);
    expect(summary.found).toBe(0);
    expect(summary.compact).toEqual([]);
    expect(summary.video).toContain("Paths asked: 2, found: 0, protected: 0");
    expect(result.severity).toBe(0);
  });

  it("reports a 403 path as protected and not as found", async () => {
    const { result } = await startProbe(["/admin/backup.sql", "/.env"]);
    const summary = result.result as { found: number; protected: number; video: string };
    expect(summary.found).toBe(1);
    expect(summary.protected).toBe(1);
    expect(summary.video).toContain("protected: /admin/backup.sql");
  });

  it("refuses the scan without paths and paths for any other scan", async () => {
    const noPaths = await run("start_single_scan", { asset, slug: PATH_PROBE_SLUG });
    expect(noPaths.body.code).toBe("invalid_input");
    expect(String(noPaths.body.message)).toContain("paths");
    const other = await run("start_single_scan", { asset, slug: "xss", paths: ["/a.zip"] });
    expect(other.body.code).toBe("invalid_input");
    expect(other.fixture.calls.some((call) => call.endpoint === "/scan/start-single-scan")).toBe(false);
  });

  it("other scans still go through the scan list and the old card", async () => {
    const { body } = await run("start_single_scan", { asset, slug: "xss" });
    expect(body.code).toBe("needs_approval");
    const preview = body.preview as { params: Record<string, unknown>; effect: string };
    expect(preview.params.paths).toBeUndefined();
    expect(preview.effect).toBe("Starts a xss single scan on 1 asset.");
  });
});

describe("check_capability for files and paths", () => {
  it.each(["is there a /backup.zip on my site", "can you check for exposed .env files", "does /.git/HEAD exist", "any sql dump left in the web root"])(
    "answers %s with the path probe scan",
    async (query) => {
      const { body } = await run("check_capability", { query });
      expect(body.success).toBe(true);
      const scans = body.found_scans as Array<Record<string, unknown>>;
      expect(scans[0].slug).toBe(PATH_PROBE_SLUG);
      expect(Object.keys(scans[0]).sort()).toEqual(["category", "matched_checks", "name", "slug"]);
      expect(String((body.info as { example: string }).example)).toContain("paths:");
    }
  );

  it.each(["SSL/TLS certificate", "tcp/ip ports", "path traversal"])("does not send %s to the path probe", async (query) => {
    const { body } = await run("check_capability", { query });
    const scans = (body.found_scans as Array<Record<string, unknown>> | undefined) ?? [];
    expect(scans.some((row) => row.slug === PATH_PROBE_SLUG)).toBe(false);
  });

  it("does not send a path traversal question to the path probe", async () => {
    const { body } = await run("check_capability", { query: "path traversal" });
    const scans = (body.found_scans as Array<Record<string, unknown>> | undefined) ?? [];
    expect(scans.some((row) => row.slug === PATH_PROBE_SLUG)).toBe(false);
  });

  it("leaves other questions to the scan catalog", async () => {
    const { body } = await run("check_capability", { query: "sql injection" });
    const scans = body.found_scans as Array<Record<string, unknown>>;
    expect(scans.some((row) => row.slug === PATH_PROBE_SLUG)).toBe(false);
    expect(scans.length).toBeGreaterThan(0);
  });
});
