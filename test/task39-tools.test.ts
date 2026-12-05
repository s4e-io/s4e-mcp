import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";

const asset = FIXTURE_EVAL_ENV.asset!;
const SECRET = "super-secret-token-value";

describe("scan_http_request", () => {
  it("rejects zod mutual exclusion both ways", () => {
    const tool = getToolByName("scan_http_request")!;
    const structuredMissing = tool.schema.safeParse({
      scan_slug: "xss",
      url: `https://${asset}/x`,
      method: "GET",
    });
    expect(structuredMissing.success).toBe(false);

    const mixed = tool.schema.safeParse({
      scan_slug: "xss",
      url: `https://${asset}/x`,
      method: "GET",
      headers: { Accept: "text/html" },
      raw_request: "GET / HTTP/1.1",
      target: asset,
    });
    expect(mixed.success).toBe(false);

    const rawOnly = tool.schema.safeParse({
      scan_slug: "xss",
      raw_request: "GET / HTTP/1.1\nHost: x",
    });
    expect(rawOnly.success).toBe(false);
  });

  it("preview never contains a header value or body text", async () => {
    const tool = getToolByName("scan_http_request")!;
    const bodyText = `password=${SECRET}&x=1`;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          scan_slug: "xss",
          url: `https://${asset}/login`,
          method: "POST",
          headers: { Authorization: `Bearer ${SECRET}`, "Content-Type": "text/plain" },
          body: bodyText,
        })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const previewBlob = JSON.stringify((preview as { preview?: unknown }).preview);
    expect(previewBlob).not.toContain(SECRET);
    expect(previewBlob).not.toContain(bodyText);
    expect(previewBlob).toMatch(/Authorization,\s*Content-Type|Content-Type,\s*Authorization/);
    expect(previewBlob).toMatch(/\d+ bytes/);
  });

  it("adds a DELETE effect warning", async () => {
    const tool = getToolByName("scan_http_request")!;
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          scan_slug: "xss",
          url: `https://${asset}/item/1`,
          method: "DELETE",
          headers: { Accept: "*/*" },
        })
      )
    );
    expect(String((preview.preview as { effect?: string }).effect)).toMatch(
      /may change data on the target/
    );
  });
});

describe("create_ai_scan", () => {
  it("preview target is name only (title or first 60 of description)", async () => {
    const tool = getToolByName("create_ai_scan")!;
    const longDescription =
      "Detect exposed backup.zip files on web roots and report missing security headers carefully";
    const preview = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ description: longDescription })
      )
    );
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const target = (preview.preview as { target: Record<string, unknown> }).target;
    expect(target).toEqual({ name: longDescription.slice(0, 60) });
    expect(target).not.toHaveProperty("id");

    const withTitle = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          description: longDescription,
          title: "Backup zip finder",
        })
      )
    );
    expect((withTitle.preview as { target: { name: string } }).target).toEqual({
      name: "Backup zip finder",
    });
  });

  it("refuses team_review with runtime fields", () => {
    const tool = getToolByName("create_ai_scan")!;
    const parsed = tool.schema.safeParse({
      description: "Detect exposed backup.zip files on web roots",
      deploy_mode: "team_review",
      enabled: true,
    });
    expect(parsed.success).toBe(false);
    expect(JSON.stringify(parsed.error?.issues || [])).toMatch(/applies after approval/);
  });

  it("maps own_infrastructure cloud 400 with a team_review hint", async () => {
    const tool = getToolByName("create_ai_scan")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          description: "Detect exposed backup.zip files on web roots",
          deploy_mode: "own_infrastructure",
          run_on_all: true,
          confirm: true,
        })
      )
    );
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(String(body.message)).toMatch(/own_infrastructure is not available/);
    expect(String(body.hint)).toMatch(/team_review/);
  });

  it("maps AI generation 502 failures", async () => {
    const tool = getToolByName("create_ai_scan")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({
          description: "FORCE_AI_FAIL detect missing security headers",
          confirm: true,
        })
      )
    );
    expect(body).toMatchObject({
      ok: false,
      code: "upstream",
      message: "AI generation failed, nothing was created",
    });
  });
});

describe("get_awareness_content", () => {
  it("formats bulletin list and detail", async () => {
    const tool = getToolByName("get_awareness_content")!;
    const listed = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ kind: "bulletins" })
      )
    );
    expect(listed.success).toBe(true);
    expect(String(listed.formatted)).toMatch(/Phishing Awareness Bulletin/);
    expect(String(listed.formatted)).toMatch(/bulletin-phishing/);

    const detail = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ slug: "bulletin-phishing" })
      )
    );
    expect(detail.success).toBe(true);
    expect(String(detail.formatted)).toMatch(/title: Phishing Awareness Bulletin/);
    expect(String(detail.formatted)).toMatch(/category: phishing/);
  });

  it("formats quizzes without answer fields", async () => {
    const tool = getToolByName("get_awareness_content")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ kind: "quizzes" })
      )
    );
    expect(body.success).toBe(true);
    expect(String(body.formatted)).toMatch(/a\.\s/);
    const blob = JSON.stringify(body);
    expect(blob).not.toMatch(/"answer"|correct_answer|"correct"/);
  });
});

describe("task39 restricted profile", () => {
  it("allows awareness reads and forbids writes", async () => {
    const awareness = getToolByName("get_awareness_content")!;
    const read = unwrapToolResult(
      await awareness.handler(
        asClient(new FixtureClient("restricted")),
        awareness.schema.parse({ kind: "bulletins" })
      )
    );
    expect(read.success).toBe(true);

    for (const name of ["scan_http_request", "create_ai_scan"] as const) {
      const tool = getToolByName(name)!;
      const args =
        name === "scan_http_request"
          ? {
              scan_slug: "xss",
              url: `https://${asset}/login`,
              method: "GET",
              headers: { Accept: "text/html" },
              confirm: true,
            }
          : {
              description: "Detect exposed backup.zip files on web roots",
              confirm: true,
            };
      const body = unwrapToolResult(
        await tool.handler(asClient(new FixtureClient("restricted")), tool.schema.parse(args))
      );
      expect(body.ok === false || body.success === false).toBe(true);
      expect(String(body.code ?? body.message)).toMatch(/forbidden|restricted/i);
    }
  });
});
