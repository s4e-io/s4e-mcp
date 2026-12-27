import { describe, expect, it } from "vitest";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient, FIXTURE_AI_ARCHIVE_ID, FIXTURE_AI_RUN_ID, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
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
    expect((done.data as { run_id: string }).run_id).toMatch(/^[0-9a-f]{32}$/);
  });

  it("estimates credits the way s4e-core counts a start", () => {
    const terms = {
      dynamic_per_finding: 3, dynamic_max_findings: 25, agent_per_finding: 12, agent_findings_cap: 0, leads_credits: 303,
      max_leads: 25, review_per_finding: 3, author_per_finding: 3, model_factors: { big: 1.5 },
    };
    const off = { agentic: false, review: false, author: false };
    expect(estimateDynamicCredits(terms, off)).toBe(75);
    expect(estimateDynamicCredits(terms, off, "big")).toBe(113);
    expect(estimateDynamicCredits(terms, { ...off, agentic: true })).toBe(678);
    expect(estimateDynamicCredits(terms, { agentic: true, review: true, author: true })).toBe(978);
    expect(estimateDynamicCredits({}, off)).toBeUndefined();
  });
});

describe("run lifecycle", () => {
  it("moves queued, running, finished and returns findings", async () => {
    const client = new FixtureClient();
    const started = await call(client, "start_ai_analysis", { asset, confirm: true });
    const runId = (started.data as { run_id: string }).run_id;

    const early = await call(client, "get_ai_analysis_result", { run_id: runId });
    expect(early.data).toMatchObject({ status: "queued", total_findings: 0, risk_level: null });

    for (const status of ["queued", "running", "done"]) {
      const live = await call(client, "get_ai_analysis_status", { run_id: runId });
      expect(live.data).toMatchObject({ status });
    }

    const result = await call(client, "get_ai_analysis_result", { run_id: runId });
    expect(result.data).toMatchObject({
      status: "done",
      total_findings: 3,
      risk_level: "high",
      verdicts: { confirmed: 1, likely: 1, false_positive: 1 },
    });
    expect((result.data as { findings: unknown[] }).findings[0]).toMatchObject({
      title: "SQL injection in /search",
      target: "https://alpha.example.test/search",
      severity: "high",
      verdict: "confirmed",
    });

    const listed = await call(client, "list_ai_analyses", {});
    expect(String(listed.formatted)).toMatch(/done alpha\.example\.test risk=high findings=3 confirmed_or_likely=2/);
  });

  it("falls back to the evidence when the report was not written", async () => {
    const client = new FixtureClient();
    const real = client.request.bind(client);
    client.request = (async (endpoint: string, body: Record<string, unknown> = {}) =>
      endpoint === "/ai-analysis/run"
        ? {
            success: true,
            data: {
              run_id: body.run_id, kind: "dynamic", status: "failed", error_code: "report_failed",
              outputs: { validate: { results: [{ finding_id: "f1", verdict: "likely", severity: "low", reasoning: "r" }], evidence: { f1: { target: "https://t", scan_slug: "xss" } } } },
            },
          }
        : real(endpoint, body)) as typeof client.request;
    const body = await call(client, "get_ai_analysis_result", { run_id: FIXTURE_AI_RUN_ID });
    expect(String(body.formatted)).toMatch(/status: failed \(report_failed\)/);
    expect((body.data as { findings: unknown[] }).findings).toEqual([{ title: "xss", target: "https://t", severity: "low", verdict: "likely", reasoning: "r" }]);
  });

  it("status without a run id reports counts and unfinished runs", async () => {
    const client = new FixtureClient();
    const body = await call(client, "get_ai_analysis_status", {});
    expect(body.ok).toBe(true);
    expect(String(body.message)).toMatch(/dynamic 1/);
  });

  it("lists runs and filters by asset", async () => {
    const client = new FixtureClient();
    expect((await call(client, "list_ai_analyses", { asset, order_by: "risk" })).data).toHaveLength(1);
    const other = await call(client, "list_ai_analyses", { asset: FIXTURE_EVAL_ENV.asset_ip });
    expect(other).toMatchObject({ ok: true, data: [] });
  });

  it("prepares the PDF without putting bytes in the answer", async () => {
    const client = new FixtureClient();
    const body = await call(client, "get_ai_analysis_result", { run_id: FIXTURE_AI_RUN_ID, format: "pdf" });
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
    const preview = await call(client, "stop_ai_analysis", { run_id: FIXTURE_AI_RUN_ID });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/run/stop")).toBe(false);

    const done = await call(client, "stop_ai_analysis", { run_id: FIXTURE_AI_RUN_ID, confirm: true });
    expect(done.data).toMatchObject({ status: "failed", error_code: "stopped" });
    const status = await call(client, "get_ai_analysis_status", { run_id: FIXTURE_AI_RUN_ID });
    expect(String(status.formatted)).toMatch(/status: failed \(stopped\)/);

    const again = await call(client, "stop_ai_analysis", { run_id: FIXTURE_AI_RUN_ID });
    expect(again).toMatchObject({ ok: false, code: "invalid_input" });
  });
});

describe("review_finding_ai", () => {
  it("never runs without consent, even when confirmed", async () => {
    const client = new FixtureClient();
    const body = await call(client, "review_finding_ai", { finding_slug: "sqli-1", confirm: true });
    expect(body).toMatchObject({ ok: false, code: "invalid_input" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/finding/review/start")).toBe(false);
  });

  it("previews with consent, then reviews after confirmation", async () => {
    const client = new FixtureClient();
    const preview = await call(client, "review_finding_ai", { finding_slug: "sqli-1", consent: true });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const done = await call(client, "review_finding_ai", { finding_slug: "sqli-1", consent: true, confirm: true });
    expect(done.ok).toBe(true);
    expect(String(done.formatted)).toMatch(/verdict: likely/);
    expect(client.calls.find((c) => c.endpoint === "/ai-analysis/finding/review/start")?.body).toEqual({ finding_slug: "sqli-1", consent: true });
    // The next card says the finding was already checked.
    const again = await call(client, "review_finding_ai", { finding_slug: "sqli-1", consent: true });
    expect((again.preview as { params: Record<string, unknown> }).params.last_check).toMatch(/^likely/);
  });
});

describe("static analysis", () => {
  it("plans an uploaded archive with its hash and credits", async () => {
    const body = await call(new FixtureClient(), "plan_static_analysis", { archive_id: FIXTURE_AI_ARCHIVE_ID });
    expect(body.ok).toBe(true);
    expect(body.data).toMatchObject({ files_scanned: 142, model: "model-a", estimated_credits: 30, balance: 1200 });
    expect(String(body.formatted)).toMatch(/archive_sha256: 9f2c/);
  });

  it("stages an upload then plans and starts it", async () => {
    const client = new FixtureClient();
    const form = new FormData();
    form.set("token", "fixture-token");
    form.set("archive", new File(["PK fixture"], "app.zip"));
    const staged = await client.uploadArchive(form);
    expect(Object.keys(staged.data!).sort()).toEqual(["archive_id", "expires_in", "filename", "sha256", "size"]);
    expect(staged.data).toMatchObject({ filename: "app.zip", size: 10, expires_in: 3600 });
    const archiveId = String(staged.data!.archive_id);

    const plan = await call(client, "plan_static_analysis", { archive_id: archiveId, agentic: true });
    expect(plan.ok).toBe(true);
    const preview = await call(client, "start_static_analysis", { archive_id: archiveId, consent: true, agentic: true });
    expect(preview).toMatchObject({ ok: false, code: "needs_approval" });
    const card = preview.preview as { params: Record<string, unknown>; effect: string };
    expect(card.params).toMatchObject({ consent: true, agentic: true, fix: false, archive_id: archiveId });
    expect(card.params.estimated_credits).toBeGreaterThan(0);
    expect(card.params.archive_sha256).toBeTruthy();

    const done = await call(client, "start_static_analysis", { archive_id: archiveId, consent: true, agentic: true, confirm: true });
    expect(done.data).toMatchObject({ kind: "static", status: "queued", name: "app.zip" });

    const runId = (done.data as { run_id: string }).run_id;
    for (let i = 0; i < 2; i++) await call(client, "get_ai_analysis_status", { run_id: runId });
    const result = await call(client, "get_ai_analysis_result", { run_id: runId });
    expect(result.data).toMatchObject({ kind: "static", risk_level: "high", verdicts: { confirmed: 1, not_reviewed: 1 } });
    expect(String(result.formatted)).toMatch(/app\/search\.py:42/);

    // The start spent the archive.
    expect((await call(client, "plan_static_analysis", { archive_id: archiveId })).ok).toBe(false);
  });

  it("refuses to start without consent and for an unknown archive", async () => {
    const client = new FixtureClient();
    const noConsent = await call(client, "start_static_analysis", { archive_id: FIXTURE_AI_ARCHIVE_ID, confirm: true });
    expect(noConsent).toMatchObject({ ok: false, code: "invalid_input" });
    expect(client.calls.some((c) => c.endpoint === "/ai-analysis/static/start")).toBe(false);

    const unknown = await call(client, "plan_static_analysis", { archive_id: "c3".repeat(16) });
    expect(unknown.ok).toBe(false);
    expect(String(unknown.message)).toMatch(/not found/);
    expect(getToolByName("plan_static_analysis")!.schema.safeParse({ archive_id: "a1b2c3d4" }).success).toBe(false);
  });
});

describe("get_ai_analysis_options", () => {
  it("summarises balance, model and rates", async () => {
    const body = await call(new FixtureClient(), "get_ai_analysis_options", {});
    expect(body.ok).toBe(true);
    expect(String(body.formatted)).toMatch(/balance: 1200/);
    expect(body.data).toMatchObject({ models: ["model-a", "model-b"], account: "model-a", credits: { balance: 1200 } });
  });
});
