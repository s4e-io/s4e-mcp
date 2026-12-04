import { describe, expect, it } from "vitest";
import type { S4EClient } from "../src/core/client.js";
import { resolveAsset } from "../src/core/resolve.js";
import { clientAssetCatalog, isForbidden } from "../src/core/resolve-client.js";

function stubClient(message: string): S4EClient {
  return {
    async request() {
      return { success: false, message, error: message };
    },
  } as unknown as S4EClient;
}

describe("isForbidden", () => {
  it("does not match a validation error", () => {
    expect(isForbidden("asset_id is not valid")).toBe(false);
    expect(isForbidden("This token is not allowed to read that asset")).toBe(true);
    expect(isForbidden("forbidden")).toBe(true);
    expect(isForbidden("restricted token")).toBe(true);
  });

  it("a validation error resolves to invalid_input, not forbidden", async () => {
    const result = await resolveAsset(
      clientAssetCatalog(stubClient("asset_id is not valid")),
      "alpha.example.test"
    );
    expect(result).toEqual({ kind: "invalid_input", message: "The asset query is not valid." });
  });

  it("a validation error on an id lookup resolves to invalid_input, not forbidden", async () => {
    const result = await resolveAsset(
      clientAssetCatalog(stubClient("asset_id is not valid")),
      "1001"
    );
    expect(result.kind).toBe("invalid_input");
  });

  it("a not allowed error still resolves to forbidden", async () => {
    const result = await resolveAsset(
      clientAssetCatalog(stubClient("This token is not allowed to list assets")),
      "alpha.example.test"
    );
    expect(result.kind).toBe("forbidden");
  });
});
