import { describe, expect, it } from "vitest";
import { startFullScan } from "../src/tools/scans/group-scan.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";

describe("startFullScan error contract", () => {
  it("returns structured candidates for an ambiguous name and does not call start-group-scan", async () => {
    const fixture = new FixtureClient();
    const result = await startFullScan(asClient(fixture), { asset: "beta" });
    expect(result).toMatchObject({
      ok: false,
      code: "ambiguous",
      candidates: [
        { id: 12, name: "beta.other.test", type: "domain" },
        { id: 11, name: "beta.example.test", type: "domain" },
      ],
    });
    expect(fixture.calls.some((call) => call.endpoint === "/scan/start-group-scan")).toBe(false);
  });

  it("returns structured not_found for an unknown name", async () => {
    const fixture = new FixtureClient();
    const result = await startFullScan(asClient(fixture), { asset: "no-such-host.example" });
    expect(result).toMatchObject({ ok: false, code: "not_found" });
    expect(fixture.calls.some((call) => call.endpoint === "/scan/start-group-scan")).toBe(false);
  });

  it("returns structured invalid_input when no asset is given", async () => {
    const fixture = new FixtureClient();
    const result = await startFullScan(asClient(fixture), {});
    expect(result).toMatchObject({ ok: false, code: "invalid_input" });
  });
});
