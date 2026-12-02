import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { REPORT_STATUS_LABELS } from "../src/tools/reports/types.js";

describe("get_vulnerabilities status filter", () => {
  it("accepts the full 0..8 status id range", () => {
    const tool = getToolByName("get_vulnerabilities")!;
    expect(tool.schema.safeParse({ status: [0, 1, 3, 4, 6, 7, 8] }).success).toBe(true);
    expect(tool.schema.safeParse({ status: [9] }).success).toBe(false);
    expect(tool.schema.safeParse({ status: [-1] }).success).toBe(false);
  });

  it("documents the report status names used by the API", () => {
    expect(REPORT_STATUS_LABELS[0]).toBe("Open");
    expect(REPORT_STATUS_LABELS[3]).toBe("Accepted Risk");
    expect(REPORT_STATUS_LABELS[6]).toBe("No Action Required");
    expect(REPORT_STATUS_LABELS[7]).toBe("Reopened");
    expect(REPORT_STATUS_LABELS[8]).toBe("In Progress");
  });
});
