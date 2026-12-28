import { describe, expect, it, vi } from "vitest";
import type { S4EClient } from "../src/core/client.js";
import { resolveAsset, type AssetCatalog } from "../src/core/resolve.js";
import { clientAssetCatalog } from "../src/core/resolve-client.js";

describe("resolver cost", () => {
  it("an exact name costs one list call", async () => {
    const list = vi.fn(async (_limit: number, searchText?: string) => {
      if (searchText) {
        return { assets: [{ id: 1001, name: "alpha.example.test", type: "domain" }] };
      }
      return {
        assets: Array.from({ length: 512 }, (_, index) => ({
          id: index + 1,
          name: `host-${index}.example`,
          type: "domain",
        })),
      };
    });
    const catalog: AssetCatalog = { list };
    const result = await resolveAsset(catalog, "https://www.alpha.example.test/");
    expect(result).toEqual({
      kind: "exact",
      asset: { id: 1001, name: "alpha.example.test", type: "domain" },
    });
    expect(list).toHaveBeenCalledTimes(1);
    expect(list).toHaveBeenCalledWith(512, "alpha.example.test");
  });

  it("falls back to the full catalog for the similarity pass", async () => {
    const list = vi.fn(async (_limit: number, searchText?: string) => {
      if (searchText) return { assets: [] };
      return { assets: [{ id: 1001, name: "alpha.example.test", type: "domain" }] };
    });
    const catalog: AssetCatalog = { list };
    const result = await resolveAsset(catalog, "blpha.example.test");
    expect(result.kind).toBe("similar");
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("passes search_text to the list endpoint on the exact path", async () => {
    const bodies: Record<string, unknown>[] = [];
    const stub = {
      async request(endpoint: string, body: Record<string, unknown> = {}) {
        bodies.push({ endpoint, ...body });
        if (endpoint === "/asset/info/list" && body.search_text) {
          return {
            success: true,
            data: { asset: [{ id: 1001, asset: "alpha.example.test", asset_type: "domain" }], count: 1 },
          };
        }
        return {
          success: true,
          data: {
            asset: Array.from({ length: 100 }, (_, index) => ({
              id: index + 1,
              asset: `host-${index}.example`,
              asset_type: "domain",
            })),
            count: 600,
          },
        };
      },
    } as unknown as S4EClient;
    const result = await resolveAsset(clientAssetCatalog(stub), "alpha.example.test");
    expect(result.kind).toBe("exact");
    const listCalls = bodies.filter((body) => body.endpoint === "/asset/info/list");
    expect(listCalls).toHaveLength(1);
    expect(listCalls[0].search_text).toBe("alpha.example.test");
  });
});
