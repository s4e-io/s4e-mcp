import { describe, expect, it } from "vitest";
import { classifyOutcome } from "./outcome.js";

describe("eval outcome classifier", () => {
  it("treats MCP validation errors as error_code", () => {
    const result = {
      isError: true,
      content: [{ type: "text", text: "MCP error -32602: Invalid arguments for tool" }],
    };
    expect(classifyOutcome(result, false)).toBe("error_code");
  });

  it("treats plain text tool output as error_code", () => {
    const result = {
      content: [{ type: "text", text: "This is not JSON" }],
    };
    expect(classifyOutcome(result, false)).toBe("error_code");
  });

  it("keeps JSON success output as ok", () => {
    const result = {
      content: [{ type: "text", text: JSON.stringify({ success: true, data: {} }) }],
    };
    expect(classifyOutcome(result, false)).toBe("ok");
  });
});
