import { describe, expect, it } from "vitest";
import { TOOL_DEFINITIONS } from "../src/tools/registry.js";
import { WRITE_TOOL_NAMES } from "../src/tools/approval.js";

describe("tool descriptions", () => {
  it("every description has three short lines: use, do not use, example", () => {
    const writeTools = new Set<string>(WRITE_TOOL_NAMES);
    for (const tool of TOOL_DEFINITIONS) {
      const lines = tool.description.split("\n");
      expect(lines, tool.name).toHaveLength(3);
      expect(lines[0], tool.name).toMatch(/^Use when: /);
      if (writeTools.has(tool.name)) {
        expect(lines[0], tool.name).toMatch(/\(write, needs approval\)\.$/);
      }
      expect(lines[1], tool.name).toMatch(/^Do not use when: /);
      expect(lines[2], tool.name).toMatch(/^Example: "/);
      for (const line of lines) expect(line.length, `${tool.name}: ${line}`).toBeLessThan(120);
    }
  });

  it("every first line is concise and model-ready", () => {
    for (const tool of TOOL_DEFINITIONS) {
      const firstLine = tool.description.split("\n")[0] ?? "";
      expect(firstLine, tool.name).toMatch(/^Use when: /);
      expect(firstLine.length, tool.name).toBeLessThan(120);
    }
  });

  it("no two tools share the same first line", () => {
    const seen = new Map<string, string>();
    for (const tool of TOOL_DEFINITIONS) {
      const firstLine = tool.description.split("\n")[0] ?? "";
      expect(seen.get(firstLine), `${tool.name} repeats the first line of ${seen.get(firstLine)}`).toBeUndefined();
      seen.set(firstLine, tool.name);
    }
  });

  it("check_capability only searches the scan catalog", () => {
    const tool = TOOL_DEFINITIONS.find((row) => row.name === "check_capability");
    expect(tool?.description).toContain("only searches the scan catalog");
  });

  it("get_scan_activity_logs lists the scan_type values", () => {
    const tool = TOOL_DEFINITIONS.find((row) => row.name === "get_scan_activity_logs");
    expect(tool?.description).toContain("full, light, crawler, single");
  });
});
