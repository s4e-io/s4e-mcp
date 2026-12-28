import { describe, expect, it } from "vitest";
import { ALL_TOPICS } from "../src/tools/help/index.js";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("get_help topics", () => {
  for (const topic of [
    "ports",
    "scans",
    "ownership",
    "reports",
    "api",
    "remediation",
    "custom_scans",
    "availability",
    "scan:schedules",
  ]) {
    it(`has the ${topic} topic`, () => {
      expect(ALL_TOPICS[topic as keyof typeof ALL_TOPICS]).toBeTruthy();
    });
  }

  it("returns not_found for an unknown topic", async () => {
    const body = unwrapToolResult(
      await getToolByName("get_help")!.handler(asClient(new FixtureClient()), { topic: "no-such-topic" })
    );
    expect(body).toMatchObject({ ok: false, code: "not_found" });
  });

  it("request_custom_scan returns the handoff shape", async () => {
    const body = unwrapToolResult(
      await getToolByName("request_custom_scan")!.handler(asClient(new FixtureClient()), {
        description: "backup.zip check",
      })
    );
    expect(body.ok).toBe(false);
    expect(body.code).toBe("handoff");
    expect(body.next).toMatchObject({ kind: "custom_scan_builder" });
    expect(String((body.next as { url: string }).url)).toMatch(/\/scans\/custom$/);
  });
});
