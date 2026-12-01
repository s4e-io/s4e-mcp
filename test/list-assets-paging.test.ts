import { describe, expect, it } from "vitest";
import type { S4EClient } from "../src/core/client.js";
import { getToolByName } from "../src/tools/registry.js";

function stubClient47(): S4EClient {
  const rows = Array.from({ length: 47 }, (_, index) => ({
    id: 1001 + index,
    asset: `host-${index}.example.test`,
    asset_type: "domain",
  }));
  return {
    async request(endpoint: string, body: Record<string, unknown> = {}) {
      if (endpoint === "/asset/info/list") {
        const page = Number(body.page ?? 1);
        const perPage = Number(body.per_page ?? 20);
        const start = (page - 1) * perPage;
        return {
          success: true,
          data: { asset: rows.slice(start, start + perPage), count: rows.length },
        };
      }
      if (endpoint === "/risk/asset-score") {
        return { success: true, data: { asset_risk: [], count: 0 } };
      }
      return { success: false, message: `stub has no ${endpoint}`, error: `stub has no ${endpoint}` };
    },
  } as unknown as S4EClient;
}

function bodyOf(result: unknown): Record<string, unknown> {
  const text = (result as { content: { text: string }[] }).content[0].text;
  return JSON.parse(text) as Record<string, unknown>;
}

describe("list_assets paging", () => {
  it("shows the range and total from a 47 row fixture", async () => {
    const tool = getToolByName("list_assets")!;
    const body = bodyOf(await tool.handler(stubClient47(), {}));
    expect(body.formatted).toMatch(/^Showing 1-20 of 47\. Pass page=2 for more\./);
    expect(body.total).toBe(47);
    expect(body.page).toBe(1);
    expect(body.per_page).toBe(20);
    expect(body.data).toHaveLength(20);
  });

  it("shows the last page range without a next page hint", async () => {
    const tool = getToolByName("list_assets")!;
    const body = bodyOf(await tool.handler(stubClient47(), { page: 3 }));
    expect(body.formatted).toMatch(/^Showing 41-47 of 47\./);
    expect(body.formatted).not.toContain("Pass page=");
    expect(body.total).toBe(47);
    expect(body.page).toBe(3);
  });

  it("shows beyond-last-page message when page has no rows", async () => {
    const tool = getToolByName("list_assets")!;
    const body = bodyOf(await tool.handler(stubClient47(), { page: 4 }));
    expect(body.formatted).toMatch(/^Showing 0 of 47 \(page beyond the last page\)\./);
    expect(body.total).toBe(47);
    expect(body.page).toBe(4);
    expect(body.data).toHaveLength(0);
  });
});
