import { describe, expect, it } from "vitest";
import { resolveAsset } from "../src/core/resolve.js";
import { clientAssetCatalog } from "../src/core/resolve-client.js";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

const MESSAGE = "This token is restricted and its assets are gone.";

describe("restricted_empty", () => {
  it("the resolver returns forbidden with the exact upstream message", async () => {
    const result = await resolveAsset(
      clientAssetCatalog(asClient(new FixtureClient("restricted"))),
      "alpha.example.test"
    );
    expect(result).toEqual({ kind: "forbidden", message: MESSAGE });
  });

  for (const name of ["list_assets", "find_assets", "get_open_ports", "get_security_summary"]) {
    it(`${name} returns forbidden instead of an empty success`, async () => {
      const tool = getToolByName(name)!;
      const args = name === "find_assets" ? { query: "alpha.example.test" } : {};
      const body = unwrapToolResult(await tool.handler(asClient(new FixtureClient("restricted")), args));
      expect(body).toEqual({ ok: false, code: "forbidden", message: MESSAGE });
    });
  }
});
