import { describe, expect, it } from "vitest";
import { boundToolResult } from "../src/core/tool-output.js";

function parseText(result: { content: { text: string }[] }): Record<string, unknown> {
  return JSON.parse(result.content[0].text) as Record<string, unknown>;
}

describe("tool output body parsing", () => {
  it("keeps non-json text as ok text", () => {
    const bounded = boundToolResult({
      content: [{ type: "text", text: "plain text response" }],
    });
    const body = parseText(bounded.toolResult);
    expect(body).toEqual({ ok: true, text: "plain text response" });
  });

  it("keeps error shape for isError text results", () => {
    const bounded = boundToolResult({
      isError: true,
      content: [{ type: "text", text: "MCP error -32602: Invalid arguments" }],
    });
    const body = parseText(bounded.toolResult);
    expect(body).toEqual({
      ok: false,
      code: "upstream",
      message: "MCP error -32602: Invalid arguments",
    });
  });
});
