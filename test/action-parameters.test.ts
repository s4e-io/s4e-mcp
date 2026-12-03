import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";
import {
  formatActionCatalog,
  formatMyActions,
  normalizeSuggestedCustomParameters,
} from "../src/tools/action/index.js";

describe("action parameters", () => {
  it("formats catalog parameters for array, secret, and JSON-string shapes", async () => {
    const tool = getToolByName("list_actions")!;
    const client = asClient(new FixtureClient());
    const bodies = [];
    for (const uuid of ["action-uuid-1", "action-uuid-secret", "action-uuid-json"]) {
      bodies.push(
        unwrapToolResult(
          await tool.handler(client, tool.schema.parse({ action_uniq_uuid: uuid }))
        )
      );
    }
    const formatted = bodies.map((body) => String(body.formatted)).join("\n");
    expect(bodies.every((body) => body.success)).toBe(true);
    expect(formatted).toMatch(/\[Fixture Synthetic\] Param Sweep/);
    expect(formatted).toMatch(/Parameters:/);
    expect(formatted).toMatch(/server_ip \(string, required\): Target host IP/);
    expect(formatted).toMatch(/interval_minutes \(number, optional\): Optional repeat interval/);
    expect(formatted).toMatch(/\[Fixture Synthetic\] Webhook Notifier/);
    expect(formatted).toMatch(/api_token \(string, required\): set in the app/);
    expect(formatted).toMatch(/\[Fixture Synthetic\] JSON Params Action/);
    expect(formatted).toMatch(/label \(string, optional\)/);

    const defsFromJson = normalizeSuggestedCustomParameters(
      JSON.stringify([{ key: "label", type: "string", required: false, description: "Optional label" }])
    );
    expect(defsFromJson).toEqual([
      { key: "label", type: "string", required: false, description: "Optional label" },
    ]);
    expect(formatActionCatalog([])).toBe("No actions found.");
  });

  it("formats my actions with stored values and masks secrets", async () => {
    const tool = getToolByName("list_my_actions")!;
    const body = unwrapToolResult(
      await tool.handler(asClient(new FixtureClient()), tool.schema.parse({}))
    );
    expect(body.success).toBe(true);
    const formatted = String(body.formatted);
    expect(formatted).toMatch(/Stored:/);
    expect(formatted).toMatch(/server_ip: "192\.0\.2\.10"/);
    expect(formatted).toMatch(/subscriptions:/);
    expect(formatted).toMatch(/label: "fixture"/);
    expect(formatMyActions([])).toBe("No action assignments found.");
  });

  it("rejects assign with unknown key, missing required, wrong type, and secret key", async () => {
    const tool = getToolByName("assign_action")!;
    const client = new FixtureClient();

    const unknown = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-1",
          custom_parameters: { server_ip: "192.0.2.1", nope: 1 },
        })
      )
    );
    expect(unknown).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(unknown.message)).toMatch(/unknown parameter "nope"/);
    expect(String(unknown.message)).toMatch(/server_ip, interval_minutes/);

    const missing = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({ action_uniq_uuid: "action-uuid-1" })
      )
    );
    expect(missing).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(missing.message)).toMatch(/missing required parameter "server_ip"/);

    const wrongType = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-1",
          custom_parameters: { server_ip: 22 },
        })
      )
    );
    expect(wrongType).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(wrongType.message)).toMatch(/server_ip.*string/);

    const secret = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-secret",
          custom_parameters: { api_token: "leak-me" },
        })
      )
    );
    expect(secret).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(secret.message)).toMatch(/set in the app at \/actions\/library\/action-uuid-secret/);
    expect(client.calls.some((call) => call.endpoint === "/action/handler/assign")).toBe(false);
  });

  it("previews assign on the happy path without writing", async () => {
    const tool = getToolByName("assign_action")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-1",
          custom_parameters: { server_ip: "192.0.2.10", interval_minutes: 15 },
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect((preview.preview as { params?: { custom_parameters?: Record<string, unknown> } }).params)
      .toMatchObject({
        action_uniq_uuid: "action-uuid-1",
        custom_parameters: { server_ip: "192.0.2.10", interval_minutes: 15 },
      });
    expect(client.calls.some((call) => call.endpoint === "/action/info/list")).toBe(true);
    expect(client.calls.some((call) => call.endpoint === "/action/handler/assign")).toBe(false);
  });

  it("names dropped stored keys when update replaces custom_parameters", async () => {
    const tool = getToolByName("update_action")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-1",
          custom_parameters: { server_ip: "192.0.2.99" },
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const effect = String((preview.preview as { effect?: string }).effect);
    expect(effect).toMatch(/replaces the stored parameters/);
    expect(effect).toMatch(/drops: interval_minutes/);
    expect(client.calls.some((call) => call.endpoint === "/action/handler/update")).toBe(false);
  });

  it("allows trigger when stored values satisfy required parameters", async () => {
    const tool = getToolByName("trigger_action")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({ action_uniq_uuid: "action-uuid-1" })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(client.calls.some((call) => call.endpoint === "/action/handler/list-my")).toBe(true);
    expect(client.calls.some((call) => call.endpoint === "/action/handler/trigger")).toBe(false);
  });

  it("leaves restricted profile approval gate unchanged for assign_action", async () => {
    const tool = getToolByName("assign_action")!;
    const client = new FixtureClient("restricted");
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "action-uuid-1",
          custom_parameters: { server_ip: "192.0.2.10" },
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(client.calls.some((call) => call.endpoint === "/action/handler/assign")).toBe(false);
  });

  it("infers array type for Insights Emailer example-value object params", async () => {
    const defs = normalizeSuggestedCustomParameters({
      subscriptions: [{ email: ["ops@example.test"], label: "weekly" }],
    });
    expect(defs).toEqual([
      { key: "subscriptions", type: "array", required: false, description: "" },
    ]);

    const tool = getToolByName("assign_action")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "insights-mailer",
          custom_parameters: {
            subscriptions: [{ email: ["ops@example.test"], label: "weekly" }],
          },
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(
      (preview.preview as { params?: { custom_parameters?: { subscriptions?: unknown } } }).params
        ?.custom_parameters?.subscriptions
    ).toEqual([{ email: ["ops@example.test"], label: "weekly" }]);
    expect(String(preview.message || "")).not.toMatch(/must be type string/);
  });

  it("treats Asset Custom Tag Adder keyed examples as a free-form mapping", async () => {
    const list = getToolByName("list_actions")!;
    const listed = unwrapToolResult(
      await list.handler(
        asClient(new FixtureClient()),
        list.schema.parse({ action_uniq_uuid: "b1c2d3e4-f5a6-7890-abcd-ef1234567890" })
      )
    );
    expect(listed.success).toBe(true);
    expect(String(listed.formatted)).toMatch(
      /Parameters: free-form mapping \(example: \*\.example\.com: tag_name\)/
    );

    const tool = getToolByName("assign_action")!;
    const client = new FixtureClient();
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(client),
        tool.schema.parse({
          action_uniq_uuid: "asset-custom-tag-adder",
          custom_parameters: { "ops.example.com": "ops", "10.0.0.0/8": "internal" },
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(
      (preview.preview as { params?: { custom_parameters?: Record<string, string> } }).params
        ?.custom_parameters
    ).toEqual({ "ops.example.com": "ops", "10.0.0.0/8": "internal" });
  });
});
