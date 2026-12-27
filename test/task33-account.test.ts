import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("list_integrations", () => {
  it("lists compact rows and forbids restricted tokens", async () => {
    const tool = getToolByName("list_integrations")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ category: "alert" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);

    const forbidden = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient("restricted")), tool.schema.parse({}))
    );
    expect(forbidden).toMatchObject({ ok: false, code: "forbidden" });
  });
});

describe("configure_integration", () => {
  it("rejects category-only and surfaces not_configurable", async () => {
    const tool = getToolByName("configure_integration")!;
    const categoryOnly = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ category: "alert", enabled: false })
      )
    );
    expect(categoryOnly).toMatchObject({ ok: false, code: "invalid_input" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ integration: "slack", enabled: false, confirm: true })
      )
    );
    expect(written.success).toBe(true);

    const notConfigurable = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          integration: "dns-cloudflare",
          enabled: true,
          auto_add: true,
          confirm: true,
        })
      )
    );
    expect(notConfigurable).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(notConfigurable.message)).toMatch(/\/integrations/);
  });
});

describe("update_user_settings", () => {
  it("rejects password and unknown alert keys", async () => {
    const tool = getToolByName("update_user_settings")!;
    const password = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ theme: "dark", password: "x" })
      )
    );
    expect(password).toMatchObject({ ok: false, code: "invalid_input" });

    const alerts = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ alerts: { weekly_digest: false } })
      )
    );
    expect(alerts).toMatchObject({ ok: false, code: "invalid_input" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ theme: "dark", confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});

describe("list_api_tokens", () => {
  it("lists masked tokens only", async () => {
    const tool = getToolByName("list_api_tokens")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ status: "active", per_page: 10 })
      )
    );
    expect(body.success).toBe(true);
    const row = (body.data as Array<Record<string, unknown>>)[0];
    expect(row.masked_token).toMatch(/^\*\*\*\*/);
    expect(row.token).toBeUndefined();
  });
});

describe("create_api_token", () => {
  it("rejects scope read and returns the secret once after confirm", async () => {
    const tool = getToolByName("create_api_token")!;
    const rejected = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ name: "ops", scope: "read", tags: ["prod"] })
      )
    );
    expect(rejected).toMatchObject({ ok: false, code: "invalid_input" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ name: "operator", scope: "all", confirm: true })
      )
    );
    expect(written.success).toBe(true);
    expect(String(written.formatted)).toMatch(/fixture-token-ONCE/);
    expect(String(written.formatted)).toMatch(/not shown again/i);
    expect((written.data as { token?: string }).token).toBeUndefined();
    expect((written.data as { name?: string; masked_token?: string }).name).toBe("operator");
    expect((written.data as { masked_token?: string }).masked_token).toMatch(/^\*\*\*\*/);
  });

  it("rejects expires_at in the past", async () => {
    const tool = getToolByName("create_api_token")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          name: "operator",
          scope: "all",
          expires_at: Date.parse("2020-01-01T00:00:00Z"),
        })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
  });
});

describe("revoke_api_token", () => {
  it("previews then revokes and maps self-revoke to invalid_input", async () => {
    const tool = getToolByName("revoke_api_token")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ name: "operator" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });

    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ name: "operator", confirm: true })
      )
    );
    expect(written.success).toBe(true);

    const selfRevoke = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ name: "self", confirm: true })
      )
    );
    expect(selfRevoke).toMatchObject({ ok: false, code: "invalid_input" });
  });
});

describe("create_support_ticket", () => {
  it("previews then creates after confirm", async () => {
    const tool = getToolByName("create_support_ticket")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          title: "Question about finding",
          description: "need help verifying this finding",
          finding: "sqli-1",
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          title: "Question about finding",
          description: "need help verifying this finding",
          finding: "sqli-1",
          confirm: true,
        })
      )
    );
    expect(written.success).toBe(true);
  });
});
