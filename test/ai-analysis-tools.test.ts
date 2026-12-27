import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import { unwrapToolResult } from "./eval/outcome.js";
import { estimateDynamicCredits } from "../src/tools/ai-analysis-tools.js";

const asset = FIXTURE_EVAL_ENV.asset!;

async function call(client: FixtureClient, name: string, args: Record<string, unknown>) {
  const tool = getToolByName(name)!;
  expect(tool, name).toBeTruthy();
  return unwrapToolResult(await tool.handler(asClient(client), tool.schema.parse(args) as Record<string, unknown>));
}

describe("ai analysis tools: registration", () => {
  it("registers all nine tools", () => {
    for (const name of [
      "get_ai_analysis_options",
      "start_ai_analysis",
      "list_ai_analyses",
      "get_ai_analysis_status",
      "get_ai_analysis_result",
      "stop_ai_analysis",
      "review_finding_ai",
      "plan_static_analysis",
      "start_static_analysis",
    ]) {
      expect(getToolByName(name), name).toBeTruthy();
    }
  });

  it("the awareness tool is gone", () => {
    expect(getToolByName("get_awareness_content")).toBeUndefined();
  });
});

describe("start_ai_analysis", () => {
  it("previews first with credits and separate rows that default to false", async () => {
    const client = new FixtureClient();
    const preview = await call(client, "start_ai_analysis", { asset });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const card = preview.preview as { params: Record<string, unknown>; effect: string };
    expect(card.params.active).toBe(false);
    expect(card.params.login).toBe(false);
    expect(card.params.agentic).toBe(false);
    expect(card.params.estimated_credits_max).toBe(75);
    expect(card.params.balance).toBe(1200);
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/start")).toBe(false);
  });

  it("never infers active or login: they show as true only when asked", async () => {
    const client = new FixtureClient();
    const preview = await call(client, "start_ai_analysis", { asset, agentic: true, login: true, active: true });
    const card = preview.preview as { params: Record<string, unknown>; effect: string };
    expect(card.params).toMatchObject({ agentic: true, login: true, active: true });
    expect(card.effect).toMatch(/active testing/);
    expect(card.effect).toMatch(/saved crawler login/);
  });

  it("rejects settings that need agentic mode", () => {
    const tool = getToolByName("start_ai_analysis")!;
    expect(tool.schema.safeParse({ asset, active: true }).success).toBe(false);
    expect(tool.schema.safeParse({ asset, login: true }).success).toBe(false);
    expect(tool.schema.safeParse({ asset, testers: 2 }).success).toBe(false);
    expect(tool.schema.safeParse({ asset, scheme: "https" }).success).toBe(false);
    expect(tool.schema.safeParse({}).success).toBe(false);
    expect(tool.schema.safeParse({ asset, testers: 4, agentic: true }).success).toBe(false);
  });

  it("starts after confirmation and sends the resolved asset id", async () => {
    const client = new FixtureClient();
    const done = await call(client, "start_ai_analysis", { asset, confirm: true });
    expect(done.ok).toBe(true);
    const sent = client.calls.find((c) => c.endpoint === "/ai-analysis/start")!;
    expect(typeof sent.body.asset_id).toBe("number");
    expect(sent.body.active).toBe(false);
    expect((done.data as { run_id: string }).run_id).toMatch(/^run_fixture_/);
  });

  it("estimates credits from the published rates", () => {
    const terms = { dynamic_per_finding: 3, dynamic_max_findings: 25, agent_per_finding: 12, agent_max_findings: 10, review_per_finding: 4, author_per_finding: 3 };
    expect(estimateDynamicCredits(terms, { agentic: false, review: false, author: false })).toBe(75);
    expect(estimateDynamicCredits(terms, { agentic: true, review: true, author: false })).toBe(295);
    expect(estimateDynamicCredits({}, { agentic: false, review: false, author: false })).toBeUndefined();
  });
});

describe("run lifecycle", () => {
  it("moves queued, running, finished and returns findings", async () => {
    const client = new FixtureClient();
    const started = await call(client, "start_ai_analysis", { asset, confirm: true });
    const runId = (started.data as { run_id: string }).run_id;

    const queued = await call(client, "get_ai_analysis_result", { run_id: runId });
    expect(queued.data).toMatchObject({ status: "queued", total_findings: 0 });

    const running = await call(client, "get_ai_analysis_status", { run_id: runId });
    expect(running.data).toMatchObject({ status: "running" });

    const finished = await call(client, "get_ai_analysis_status", { run_id: runId });
    expect(finished.data).toMatchObject({ status: "finished" });

    const result = await call(client, "get_ai_analysis_result", { run_id: runId });
    expect(result.data).toMatchObject({ status: "finished", total_findings: 3, risk: "high" });
    expect(String(result.formatted)).toMatch(/SQL injection/);
    expect((result.data as { verdicts: Record<string, number> }).verdicts.confirmed).toBe(1);
  });

  it("status without a run id reports counts and unfinished runs", async () => {
    const client = new FixtureClient();
    const body = await call(client, "get_ai_analysis_status", {});
    expect(body.ok).toBe(true);
    expect(String(body.message)).toMatch(/dynamic 1/);
  });

  it("lists runs and filters by asset", async () => {
    const client = new FixtureClient();
    const all = await call(client, "list_ai_analyses", {});
    expect((all.data as unknown[]).length).toBe(1);
    const none = await call(client, "list_ai_analyses", { asset: FIXTURE_EVAL_ENV.asset!, order_by: "risk" });
    expect(none.ok).toBe(true);
  });

  it("prepares the PDF without putting bytes in the answer", async () => {
    const client = new FixtureClient();
    const body = await call(client, "get_ai_analysis_result", { run_id: "run_seed01", format: "pdf" });
    expect(body.ok).toBe(true);
    expect(body.data).toMatchObject({ content_type: "application/pdf", filename: "ai-analysis.pdf" });
    expect(JSON.stringify(body)).not.toMatch(/%PDF/);
  });

  it("reports an unknown run as an error", async () => {
    const body = await call(new FixtureClient(), "get_ai_analysis_result", { run_id: "nope1234" });
    expect(body.ok).toBe(false);
  });
});

describe("stop_ai_analysis", () => {
  it("previews, stops after confirmation, then refuses an ended run", async () => {
    const client = new FixtureClient();
    const preview = await call(client, "stop_ai_analysis", { run_id: "run_seed01" });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/run/stop")).toBe(false);

    const done = await call(client, "stop_ai_analysis", { run_id: "run_seed01", confirm: true });
    expect(done.data).toMatchObject({ status: "stopped" });

    const again = await call(client, "stop_ai_analysis", { run_id: "run_seed01" });
    expect(again).toMatchObject({ ok: false, code: "invalid_input" });
  });
});

describe("review_finding_ai", () => {
  it("never runs without consent, even when confirmed", async () => {
    const client = new FixtureClient();
    const body = await call(client, "review_finding_ai", { finding_slug: "sqli-1", confirm: true });
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/finding/review")).toBe(false);
  });

  it("previews with consent, then reviews after confirmation", async () => {
    const client = new FixtureClient();
    const preview = await call(client, "review_finding_ai", { finding_slug: "sqli-1", consent: true });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const done = await call(client, "review_finding_ai", { finding_slug: "sqli-1", consent: true, confirm: true });
    expect(done.ok).toBe(true);
    expect(String(done.formatted)).toMatch(/verdict: likely/);
  });
});

describe("static analysis", () => {
  it("plans an uploaded archive with its hash and credits", async () => {
    const body = await call(new FixtureClient(), "plan_static_analysis", { archive_id: "arch_fixture01" });
    expect(body.ok).toBe(true);
    expect(body.data).toMatchObject({ files: 142, model: "best" });
    expect(String(body.formatted)).toMatch(/archive_sha256: 9f2c/);
  });

  it("stages an upload then plans and starts it", async () => {
    const client = new FixtureClient();
    const staged = unwrapToolResult(await client.request("/ai-analysis/static/upload", { filename: "app.apk", size: 204_800 })) as {
      data: { archive_id: string; expires_in_seconds: number };
    };
    const archiveId = staged.data.archive_id;
    expect(staged.data.expires_in_seconds).toBe(3600);

    const plan = await call(client, "plan_static_analysis", { archive_id: archiveId, agentic: true });
    expect(plan.ok).toBe(true);
    const preview = await call(client, "start_static_analysis", { archive_id: archiveId, consent: true, agentic: true });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const card = preview.preview as { params: Record<string, unknown>; effect: string };
    expect(card.params).toMatchObject({ consent: true, agentic: true, fix: false, archive_id: archiveId });
    expect(card.params.estimated_credits).toBeGreaterThan(0);
    expect(card.params.archive_sha256).toBeTruthy();

    const done = await call(client, "start_static_analysis", { archive_id: archiveId, consent: true, agentic: true, confirm: true });
    expect(done.data).toMatchObject({ kind: "static", status: "queued" });
  });

  it("refuses to start without consent and for an unknown archive", async () => {
    const client = new FixtureClient();
    const noConsent = await call(client, "start_static_analysis", { archive_id: "arch_fixture01", confirm: true });
    expect(noConsent).toMatchObject({ ok: false, code: "invalid_input" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/static/start")).toBe(false);

    const unknown = await call(client, "plan_static_analysis", { archive_id: "arch_missing" });
    expect(unknown.ok).toBe(false);
    expect(String(unknown.message)).toMatch(/expired|not found/);
  });
});

describe("get_ai_analysis_options", () => {
  it("summarises balance, model and rates", async () => {
    const body = await call(new FixtureClient(), "get_ai_analysis_options", {});
    expect(body.ok).toBe(true);
    expect(String(body.formatted)).toMatch(/balance: 1200/);
    expect(body.data).toMatchObject({ models: ["best", "medium", "low"], model: "best" });
  });
});
