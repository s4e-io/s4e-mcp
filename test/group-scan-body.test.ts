import { describe, expect, it } from "vitest";
import { buildGroupScanBody } from "../src/tools/scans/group-scan.js";

describe("buildGroupScanBody", () => {
  it("sends category slugs for a full scan", () => {
    const body = buildGroupScanBody("full-scan", 7, ["dns-controls"]);
    expect(body.category_slugs).toEqual(["dns-controls"]);
    expect(body.assets).toEqual([{ id: 7, port: null, protocol_id: null }]);
  });

  it("omits category slugs for half-scan", () => {
    const body = buildGroupScanBody("half-scan", 7, ["dns-controls", "ssl-controls"]);
    expect(body).not.toHaveProperty("category_slugs");
    expect(body.slug).toBe("half-scan");
  });

  it("omits category slugs for crawl-only", () => {
    const body = buildGroupScanBody("crawl-only", 7, ["ssl-controls"]);
    expect(body).not.toHaveProperty("category_slugs");
  });
});
