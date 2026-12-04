import { describe, expect, it } from "vitest";
import { toToolError } from "../src/tools/errors.js";
import { TOOL_DEFINITIONS } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";

describe("toToolError", () => {
  const cases: [string, string][] = [
    ["This asset is not allowed for this token", "forbidden"],
    ["Access forbidden by the API", "forbidden"],
    ["This token is restricted to other assets", "forbidden"],
    ["Please verify from asset manager before scanning", "not_verified"],
    ["Asset is not verified yet", "not_verified"],
    ["Asset not found", "not_found"],
    ["No asset matches that query", "not_found"],
    ["That record does not exist", "not_found"],
    ["asset_id is not valid", "invalid_input"],
    ["Parameter error: page is missing", "invalid_input"],
    ["category_slugs should not be provided for this scan", "invalid_input"],
    ["Failed to generate report", "upstream"],
    ["Too many requests, slow down", "rate_limited"],
    ["Rate limit exceeded", "rate_limited"],
    ["The upstream service returned a broken response", "upstream"],
  ];

  for (const [message, code] of cases) {
    it(`maps "${message}" to ${code}`, () => {
      const body = toToolError({ success: false, error: message } as never);
      expect(body).toEqual({ ok: false, code, message });
      expect(Object.keys(body).sort()).toEqual(["code", "message", "ok"]);
    });
  }

  it("prefers the error text and keeps it unchanged", () => {
    const body = toToolError({ error: "Asset not found", message: "Failed to retrieve asset detail" });
    expect(body.message).toBe("Asset not found");
  });
});

function unwrap(result: unknown): Record<string, unknown> | null {
  if (result && typeof result === "object" && "content" in result) {
    const text = (result as { content: { text?: string }[] }).content[0]?.text;
    if (typeof text !== "string") return null;
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  return (result ?? {}) as Record<string, unknown>;
}

describe("registry error contract", () => {
  it("no tool returns success false at the top level", async () => {
    const offenders: string[] = [];
    let checked = 0;
    for (const tool of TOOL_DEFINITIONS) {
      let raw: unknown;
      try {
        raw = await tool.handler(asClient(new FixtureClient()), {});
      } catch {
        continue;
      }
      const body = unwrap(raw);
      if (!body) continue;
      checked++;
      if (body.success === false) offenders.push(tool.name);
      if (body.ok === false) {
        if (body.code === "needs_approval") {
          expect(Object.keys(body), tool.name).toEqual(
            expect.arrayContaining(["ok", "code", "preview", "confirm_with"])
          );
        } else {
          expect(Object.keys(body), tool.name).toEqual(
            expect.arrayContaining(["ok", "code", "message"])
          );
        }
      }
    }
    expect(checked).toBeGreaterThan(30);
    expect(offenders).toEqual([]);
  });
});
