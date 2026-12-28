import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { evaluateAssetQuery } from "../src/fixture/asset-query.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("query_assets", () => {
  it("filters fixture assets by type and echoes the query", async () => {
    const tool = getToolByName("query_assets")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ query: "type = ipv4" }))
    );
    expect(body.success).toBe(true);
    expect(body.query).toBe("type = ipv4");
    expect(body.data).toEqual([
      expect.objectContaining({ id: 30, name: "192.0.2.10", type: "ipv4" }),
    ]);
  });

  it("supports tag, verified, premium, AND, and parentheses", async () => {
    const tool = getToolByName("query_assets")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ query: "(tag = prod OR tag = test) AND verified = true" })
      )
    );
    expect(body.success).toBe(true);
    const names = (body.data as Array<{ name: string }>).map((row) => row.name).sort();
    expect(names).toEqual(["192.0.2.10", "alpha.example.test", "beta.example.test"]);
  });

  it("supports startsWith, endsWith, IN, and created shortcuts", async () => {
    const tool = getToolByName("query_assets")!;
    const prefix = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ query: 'asset startsWith "beta"' })
      )
    );
    expect((prefix.data as unknown[]).length).toBe(2);

    const suffix = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ query: 'asset endsWith ".example.test"' })
      )
    );
    expect((suffix.data as unknown[]).length).toBe(3);

    const created = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ query: "created >= -7d" })
      )
    );
    expect(created.success).toBe(true);
    expect((created.data as unknown[]).length).toBeGreaterThan(0);
  });

  it("returns invalid_query with hint for unknown fields and bad operators", async () => {
    const tool = getToolByName("query_assets")!;
    const unknown = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ query: "owner = ali" }))
    );
    expect(unknown).toMatchObject({
      ok: false,
      code: "invalid_query",
      position: expect.any(Number),
    });
    expect(String(unknown.hint)).toContain("Fields:");

    const badOp = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ query: "tag == prod" }))
    );
    expect(badOp).toMatchObject({ ok: false, code: "invalid_query" });
  });

  it("returns forbidden for restricted_empty", async () => {
    const tool = getToolByName("query_assets")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({ query: "type = domain" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "forbidden" });
  });

  it("evaluates ip CIDR membership in the fixture helper", () => {
    const rows = [
      {
        id: 1,
        asset: "192.0.2.10",
        asset_type: "ipv4",
        if_verified: true,
        ips: ["192.0.2.10"],
      },
      {
        id: 2,
        asset: "198.51.100.11",
        asset_type: "ipv4",
        if_verified: true,
        ips: ["198.51.100.11"],
      },
    ];
    const hit = evaluateAssetQuery("ip IN 192.0.2.0/24", rows);
    expect(hit.ok).toBe(true);
    if (hit.ok) expect(hit.rows.map((row) => row.id)).toEqual([1]);
  });
});
