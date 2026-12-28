import { describe, expect, it } from "vitest";
import type { S4EClient } from "../src/core/client.js";
import { getToolByName } from "../src/tools/registry.js";

const ROWS = [
  { id: 1001, asset: "alpha.example.test", asset_type: "domain", if_verified: true },
  { id: 1002, asset: "beta.example.test", asset_type: "domain", if_verified: false },
  { id: 1003, asset: "beta.other.test", asset_type: "domain", if_verified: true },
];

function stubClient(captured: Record<string, unknown>[]): S4EClient {
  return {
    async request(endpoint: string, body: Record<string, unknown> = {}) {
      if (endpoint === "/asset/info/list") {
        captured.push(body);
        let rows = ROWS;
        if (typeof body.if_verified === "boolean") {
          rows = rows.filter((row) => row.if_verified === body.if_verified);
        }
        if (typeof body.search_text === "string") {
          rows = rows.filter((row) => row.asset.includes(body.search_text as string));
        }
        return { success: true, data: { asset: rows, count: rows.length } };
      }
      if (endpoint === "/risk/asset-score") {
        return { success: true, data: { asset_risk: [], count: 0 } };
      }
      return { success: false, message: "stub", error: "stub" };
    },
  } as unknown as S4EClient;
}

function bodyOf(result: unknown): Record<string, unknown> {
  const text = (result as { content: { text: string }[] }).content[0].text;
  return JSON.parse(text) as Record<string, unknown>;
}

describe("list_assets filters", () => {
  it("passes the verified filter to the API, which supports if_verified", async () => {
    const captured: Record<string, unknown>[] = [];
    const body = bodyOf(
      await getToolByName("list_assets")!.handler(stubClient(captured), { verified: true })
    );
    expect(captured[0].if_verified).toBe(true);
    const data = body.data as { name: string }[];
    expect(data.map((row) => row.name)).toEqual(["alpha.example.test", "beta.other.test"]);
  });

  it("keeps substring semantics for search", async () => {
    const captured: Record<string, unknown>[] = [];
    const body = bodyOf(
      await getToolByName("list_assets")!.handler(stubClient(captured), { search: "beta" })
    );
    expect(captured[0].search_text).toBe("beta");
    const data = body.data as { name: string }[];
    expect(data.map((row) => row.name)).toEqual(["beta.example.test", "beta.other.test"]);
  });
});
