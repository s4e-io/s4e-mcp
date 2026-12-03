import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { FixtureClient, asClient } from "../src/fixture/index.js";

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

describe("finding status tools", () => {
  it("lists known finding statuses", async () => {
    const tool = getToolByName("list_finding_statuses");
    expect(tool).toBeTruthy();
    if (!tool) return;
    const result = await tool.handler(asClient(new FixtureClient("owner")), tool.schema.parse({}));
    const body = unwrap(result);
    expect(body.success).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect((body.data as Array<{ id: number; name: string }>).length).toBe(9);
    expect((body.data as Array<{ id: number; name: string }>).some((row) => row.id === 8)).toBe(
      true
    );
  });

  it("accepts status 8 and in_progress", async () => {
    const tool = getToolByName("set_finding_status")!;
    for (const status of [8, "in_progress"] as const) {
      const fixture = new FixtureClient("owner");
      const body = unwrap(
        await tool.handler(
          asClient(fixture),
          tool.schema.parse({ findings: ["sqli-1"], status, confirm: true })
        )
      );
      expect(body.success, String(status)).toBe(true);
      const write = fixture.calls.find((call) => call.endpoint === "/report/update-status");
      expect(write?.body).toMatchObject({ report_status: 8 });
    }
  });

  it("rejects an unknown status name with invalid_input", async () => {
    const tool = getToolByName("set_finding_status");
    expect(tool).toBeTruthy();
    if (!tool) return;
    const result = await tool.handler(
      asClient(new FixtureClient("owner")),
      tool.schema.parse({
        findings: ["sqli-1"],
        status: "fp",
      })
    );
    const body = unwrap(result);
    expect(body.ok).toBe(false);
    expect(body.code).toBe("invalid_input");
  });

  it("returns needs_approval without confirm and writes with confirm", async () => {
    const tool = getToolByName("set_finding_status");
    expect(tool).toBeTruthy();
    if (!tool) return;

    const withoutConfirmClient = new FixtureClient("owner");
    const preview = await tool.handler(
      asClient(withoutConfirmClient),
      tool.schema.parse({
        findings: ["sqli-1", "xss-1", "elmah-80"],
        status: "false positive",
      })
    );
    const previewBody = unwrap(preview);
    expect(previewBody.ok).toBe(false);
    expect(previewBody.code).toBe("needs_approval");
    expect(withoutConfirmClient.calls.some((call) => call.endpoint === "/report/update-status")).toBe(false);

    const withConfirmClient = new FixtureClient("owner");
    const confirmed = await tool.handler(
      asClient(withConfirmClient),
      tool.schema.parse({
        findings: ["sqli-1", "xss-1", "elmah-80"],
        status: "false positive",
        confirm: true,
      })
    );
    const confirmedBody = unwrap(confirmed);
    expect(confirmedBody.success).toBe(true);
    expect(withConfirmClient.calls.some((call) => call.endpoint === "/report/update-status")).toBe(true);
  });
});
