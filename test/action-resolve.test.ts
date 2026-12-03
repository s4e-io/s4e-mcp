import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";
import { matchActions, slugifyAction } from "../src/tools/action/resolve.js";

const FIXTURE_ITEMS = [
  {
    action_uniq_uuid: "insights-mailer",
    name: "Insights Emailer",
  },
  {
    action_uniq_uuid: "f0893288-d0a0-4969-9626-c854ea4eabb3",
    name: "Live Host Sweep",
  },
  {
    action_uniq_uuid: "findings-mailer",
    name: "Findings Emailer",
  },
  {
    action_uniq_uuid: "action-uuid-1",
    name: "[Fixture Synthetic] Param Sweep",
  },
];

describe("action resolve", () => {
  it("matches uuid, exact name, slug of the name, and unique substring", () => {
    expect(matchActions("insights-mailer", FIXTURE_ITEMS)).toMatchObject({
      kind: "exact",
      action: { action_uniq_uuid: "insights-mailer", name: "Insights Emailer" },
    });
    expect(matchActions("Live Host Sweep", FIXTURE_ITEMS)).toMatchObject({
      kind: "exact",
      action: { action_uniq_uuid: "f0893288-d0a0-4969-9626-c854ea4eabb3" },
    });
    expect(slugifyAction("Insights Emailer")).toBe("insights-emailer");
    expect(matchActions("insights-emailer", FIXTURE_ITEMS)).toMatchObject({
      kind: "exact",
      action: { action_uniq_uuid: "insights-mailer", name: "Insights Emailer" },
    });
    expect(matchActions("param sweep", FIXTURE_ITEMS)).toMatchObject({
      kind: "exact",
      action: { action_uniq_uuid: "action-uuid-1" },
    });
  });

  it("returns ambiguous for a shared substring and not_found with suggestions", () => {
    const ambiguous = matchActions("Emailer", FIXTURE_ITEMS);
    expect(ambiguous.kind).toBe("ambiguous");
    if (ambiguous.kind === "ambiguous") {
      expect(ambiguous.candidates.map((c) => c.action_uniq_uuid).sort()).toEqual([
        "findings-mailer",
        "insights-mailer",
      ]);
    }

    const missing = matchActions("no-such-action-xyz", FIXTURE_ITEMS);
    expect(missing.kind).toBe("not_found");
    if (missing.kind === "not_found") {
      expect(missing.suggestions.length).toBeGreaterThan(0);
      expect(missing.suggestions.length).toBeLessThanOrEqual(5);
    }
  });

  it("resolves assign_action by name and slug before the approval preview", async () => {
    const tool = getToolByName("assign_action")!;
    const byName = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ action_uniq_uuid: "Insights Emailer" })
      )
    );
    expect(byName).toMatchObject({ ok: false, code: "needs_approval" });
    expect((byName.preview as { target?: { id?: string; name?: string } }).target).toEqual({
      id: "insights-mailer",
      name: "Insights Emailer",
    });

    const bySlug = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ action_uniq_uuid: "insights-emailer" })
      )
    );
    expect(bySlug).toMatchObject({ ok: false, code: "needs_approval" });
    expect(
      (bySlug.preview as { params?: { action_uniq_uuid?: string } }).params?.action_uniq_uuid
    ).toBe("insights-mailer");
  });

  it("returns not_found with candidates for an unknown action query", async () => {
    const tool = getToolByName("assign_action")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ action_uniq_uuid: "definitely-missing-action" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "not_found" });
    expect(Array.isArray((body as { candidates?: unknown[] }).candidates)).toBe(true);
    expect(((body as { candidates?: unknown[] }).candidates || []).length).toBeGreaterThan(0);
  });

  it("returns ambiguous when more than one action name matches", async () => {
    const tool = getToolByName("list_actions")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ action_uniq_uuid: "Tag Report" })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "ambiguous" });
    expect(((body as { candidates?: unknown[] }).candidates || []).length).toBeGreaterThan(1);
  });

  it("lists a single action when the filter resolves by slug", async () => {
    const tool = getToolByName("list_actions")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ action_uniq_uuid: "live-host-sweep" })
      )
    );
    expect(body.success).toBe(true);
    expect((body.data as Array<{ action_uniq_uuid: string }>)[0]?.action_uniq_uuid).toBe(
      "f0893288-d0a0-4969-9626-c854ea4eabb3"
    );
  });
});
