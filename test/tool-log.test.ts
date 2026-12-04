import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { formatToolCallLog, tokenLogId } from "../src/core/tool-log.js";

const TOKEN = "TESTTOKEN-argument-free-9876543210";

describe("tool call log line", () => {
  it("contains no argument values and no token characters", () => {
    const line = formatToolCallLog({
      tool: "update_asset_description",
      token: TOKEN,
      params: { asset: "alpha.example.test", asset_id: 1001, description: "a secret argument value" },
      result: {
        content: [
          {
            type: "text",
            text: JSON.stringify({ success: true, data: { note: "a secret response value" } }),
          },
        ],
      },
      ms: 12,
      now: new Date("2026-11-30T00:00:00.000Z"),
    });
    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed).toEqual({
      ts: "2026-11-30T00:00:00.000Z",
      tool: "update_asset_description",
      token_id: createHash("sha256").update(TOKEN).digest("hex").slice(0, 8),
      asset_id: 1001,
      outcome: "ok",
      ms: 12,
    });
    expect(line).not.toContain(TOKEN);
    expect(line).not.toContain("TESTTOKEN");
    expect(line).not.toContain("alpha.example.test");
    expect(line).not.toContain("a secret argument value");
    expect(line).not.toContain("a secret response value");
    expect(line).not.toContain(tokenLogId(TOKEN).slice(0, 0) + TOKEN.slice(0, 4));
  });

  it("logs the error code as the outcome without the message", () => {
    const line = formatToolCallLog({
      tool: "get_asset_detail",
      token: TOKEN,
      params: { asset: "alpha.example.test" },
      result: { ok: false, code: "forbidden", message: "a secret upstream message" },
      ms: 3,
    });
    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed.outcome).toBe("forbidden");
    expect(parsed).not.toHaveProperty("asset_id");
    expect(line).not.toContain("a secret upstream message");
    expect(line).not.toContain(TOKEN);
  });
});
