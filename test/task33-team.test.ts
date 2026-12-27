import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

describe("list_team_members", () => {
  it("lists members and rejects created filter", async () => {
    const tool = getToolByName("list_team_members")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({ per_page: 10 }))
    );
    expect(body.success).toBe(true);
    expect((body.data as unknown[]).length).toBeGreaterThan(0);

    const rejected = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ created: ">= 2024-01-01" })
      )
    );
    expect(rejected).toMatchObject({ ok: false, code: "invalid_input" });

    const forbidden = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient("restricted")),
        tool.schema.parse({ per_page: 5 })
      )
    );
    expect(forbidden).toMatchObject({ ok: false, code: "forbidden" });
  });
});

describe("invite_team_member", () => {
  it("maps role member and export_report then invites after confirm", async () => {
    const tool = getToolByName("invite_team_member")!;
    const member = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ email: "new@example.test", role: "member", confirm: true })
      )
    );
    expect(member.success).toBe(true);

    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          email: "ops@example.test",
          privileges: ["start_scan", "export_report"],
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { params?: { privileges?: string[] } }).params?.privileges).toEqual([
      "Start Scan",
      "Export",
    ]);

    const badRole = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ email: "x@example.test", role: "admin" })
      )
    );
    expect(badRole).toMatchObject({ ok: false, code: "invalid_input" });
  });

  it("rejects admin privileges before any preview or request", async () => {
    const tool = getToolByName("invite_team_member")!;
    for (const privileges of [["admin"], ["Admin"]] as string[][]) {
      const client = new FixtureClient();
      const body = unwrapToolResult(
        await tool.handler(
          asClient(client),
          tool.schema.parse({ email: "ops@example.test", privileges })
        )
      );
      expect(body).toMatchObject({ ok: false, code: "invalid_input" });
      expect(String(body.message)).toMatch(/Admin is never granted through invite/i);
      expect(String(body.message)).toMatch(/Team Settings/);
      expect(client.calls).toEqual([]);
    }
  });
});

describe("update_team_member", () => {
  it("previews then updates privileges after confirm", async () => {
    const tool = getToolByName("update_team_member")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ email: "member@example.test", privileges: ["start_scan"] })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          email: "member@example.test",
          remove_privileges: ["asset_config"],
          confirm: true,
        })
      )
    );
    expect(written.success).toBe(true);
  });
});

describe("remove_team_member", () => {
  it("previews the member then removes after confirm", async () => {
    const tool = getToolByName("remove_team_member")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ email: "member@example.test" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { target?: { name?: string } }).target?.name).toBe(
      "member@example.test"
    );
    const written = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ email: "member@example.test", confirm: true })
      )
    );
    expect(written.success).toBe(true);
  });
});
