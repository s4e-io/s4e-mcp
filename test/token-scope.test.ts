import { describe, expect, it } from "vitest";
import type { S4EClient } from "../src/core/client.js";
import { getToolByName } from "../src/tools/registry.js";

function stubClient(data: Record<string, unknown>): S4EClient {
  return {
    async request() {
      return { success: true, data, message: "" };
    },
  } as unknown as S4EClient;
}

function bodyOf(result: unknown): Record<string, unknown> {
  const text = (result as { content: { text: string }[] }).content[0].text;
  return JSON.parse(text) as Record<string, unknown>;
}

const scoped = {
  id: 7,
  email: "user@example.test",
  privileges: [],
  scope: "assets",
  asset_ids: [1001, 1002, 1003],
  expires_at: 1798761600000,
  permissions: { read: true, write: true },
};

describe("token scope display", () => {
  for (const name of ["verify_token", "get_user_info"]) {
    it(`${name} shows scope, expiry, and permissions when present`, async () => {
      const body = bodyOf(await getToolByName(name)!.handler(stubClient(scoped), {}));
      expect(body.formatted).toBe(
        "Scope: 3 assets\nExpires: 2027-01-01T00:00:00.000Z\nPermissions: read, write"
      );
      expect(body.scope).toBe("assets");
      expect(body.asset_ids).toEqual([1001, 1002, 1003]);
      expect(body.expires_at).toBe(1798761600000);
      expect(body.permissions).toEqual({ read: true, write: true });
    });

    it(`${name} prints nothing about scope when the fields are absent`, async () => {
      const { scope: _scope, asset_ids: _ids, expires_at: _exp, permissions: _perm, ...plain } = scoped;
      const body = bodyOf(await getToolByName(name)!.handler(stubClient(plain), {}));
      expect(body).not.toHaveProperty("formatted");
      expect(body).not.toHaveProperty("scope");
    });
  }

  it("shows Scope: all and Expires: never", async () => {
    const body = bodyOf(
      await getToolByName("verify_token")!.handler(
        stubClient({ ...scoped, scope: "all", asset_ids: [], expires_at: null, permissions: { read: true, write: false } }),
        {}
      )
    );
    expect(body.formatted).toBe("Scope: all\nExpires: never\nPermissions: read");
  });

  it("shows the restricted scope line", async () => {
    const body = bodyOf(
      await getToolByName("get_user_info")!.handler(
        stubClient({ ...scoped, scope: "restricted_empty", asset_ids: [] }),
        {}
      )
    );
    expect(String(body.formatted)).toContain("Scope: restricted, mapped assets are gone");
  });
});
