import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("export_report tool", () => {
  it("returns binary metadata for a PDF export and no bytes", async () => {
    const body = unwrapToolResult(
      await getToolByName("export_report")!.handler(asClient(new FixtureClient()), {
        asset: "alpha.example.test",
        format: "pdf",
      })
    );
    expect(body).toMatchObject({
      ok: true,
      data: {
        content_type: "application/pdf",
        filename: "fixture-report.pdf",
      },
    });
    expect(typeof (body.data as { size_bytes: unknown }).size_bytes).toBe("number");
    expect((body.data as { size_bytes: number }).size_bytes).toBeGreaterThan(0);
    expect((body.data as { sha256: string }).sha256).toMatch(/^[a-f0-9]{64}$/);
    expect((body.data as Record<string, unknown>).bytes).toBeUndefined();
  });

  it("maps JSON export errors through the tool error contract", async () => {
    const body = unwrapToolResult(
      await getToolByName("export_report")!.handler(asClient(new FixtureClient()), {
        asset: "alpha.example.test",
        format: "json",
      })
    );
    expect(body.ok).toBe(false);
    expect(body.code).toBe("invalid_input");
    expect(String(body.message)).toContain("Parameter error");
  });
});
