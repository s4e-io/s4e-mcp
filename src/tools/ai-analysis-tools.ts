/**
 * AI analysis tools: dynamic analysis of one asset and static analysis of an uploaded archive.
 *
 * Static analysis never takes a file through the model: the chat client uploads the zip or APK
 * and hands the tool an archive_id. Settings that widen what the AI may do (active, login,
 * consent) default to false and are shown as their own rows on the approval card.
 */

import { createHash } from "node:crypto";
import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { toToolError } from "./errors.js";
import { requireAssetId } from "./asset-gate.js";
import { isConfirmed, needsApproval } from "./approval.js";
import {
  getAiAnalysisLive,
  getAiAnalysisOptions,
  getAiAnalysisPdf,
  getAiAnalysisRun,
  getAiAnalysisRunning,
  getFindingReview,
  listAiAnalyses,
  planStaticAnalysis,
  reviewFindingAi,
  startAiAnalysis,
  startStaticAnalysis,
  stopAiAnalysis,
} from "./ai-analysis/index.js";

type ToolDefinition = {
  name: string;
  description: string;
  schema: z.ZodType;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
};

type Obj = Record<string, unknown>;

// Run statuses: waiting, queued, running, done, failed. A stopped run is "failed" with error_code "stopped".
const ENDED = new Set(["done", "failed"]);

const ARCHIVE_ID = z
  .string()
  .max(32)
  .regex(/^[0-9a-f]{32}$/, "archive_id is the 32 character id the upload returned")
  .describe("Id the upload step returned");
const RUN_ID = z.string().min(1).max(64);

function obj(value: unknown): Obj {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Obj) : {};
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function text(value: unknown, fallback = ""): string {
  return typeof value === "string" || typeof value === "number" ? String(value) : fallback;
}

function isEnded(run: Obj): boolean {
  return ENDED.has(text(run.status));
}

function statusText(run: Obj): string {
  const code = text(run.error_code);
  return `${text(run.status, "?")}${code ? ` (${code})` : ""}`;
}

/** The most a dynamic run may need, as s4e-core counts it before a start; undefined when the rates are missing. */
export function estimateDynamicCredits(
  terms: Obj,
  flags: { agentic: boolean; review: boolean; author: boolean },
  model?: string
): number | undefined {
  const perFinding = num(terms.dynamic_per_finding);
  const findings = num(terms.dynamic_max_findings);
  if (perFinding === undefined || findings === undefined) return undefined;
  let total = perFinding * findings;
  if (flags.agentic) {
    const cap = num(terms.agent_findings_cap) || findings;
    const investigated = Math.min(findings, cap);
    const withLeads = investigated + (num(terms.max_leads) ?? 0);
    total += (num(terms.agent_per_finding) ?? 0) * investigated + (num(terms.leads_credits) ?? 0);
    if (flags.review) total += (num(terms.review_per_finding) ?? 0) * withLeads;
    if (flags.author) total += (num(terms.author_per_finding) ?? 0) * withLeads;
  }
  return Math.ceil(total * (num(obj(terms.model_factors)[model ?? ""]) ?? 1));
}

function runLine(run: Obj): string {
  const target = text(run.asset_name ?? run.name, "-");
  return (
    `- ${text(run.run_id)} ${text(run.kind)} ${statusText(run)} ${target} ` +
    `risk=${text(run.risk_level, "-")} findings=${text(run.finding_count, "-")} confirmed_or_likely=${text(run.confirmed_count, "-")}`
  );
}

/** The findings of one run: outputs.validate.results of a dynamic run, outputs.static.findings of a static one. */
function runFindings(run: Obj): { title: string; target: string; severity: string; verdict: string; reasoning: string }[] {
  const outputs = obj(run.outputs);
  if (run.kind === "static") {
    return rowsOf(obj(outputs.static).findings).map((finding) => ({
      title: text(finding.title, "?"),
      target: `${text(finding.file)}:${text(finding.line)}`,
      severity: text(finding.severity),
      // Without a second look nobody judged the finding; under the threshold the look was not sure enough.
      verdict: finding.below_threshold ? "below_threshold" : text(finding.verdict, "not_reviewed"),
      reasoning: text(finding.verdict_reasoning) || text(finding.description),
    }));
  }
  const validate = obj(outputs.validate);
  // A result carries only its finding_id; the title is on the report section, the target on the evidence.
  const titles = new Map(rowsOf(obj(outputs.report).sections).map((row) => [text(row.finding_id), text(row.title)]));
  const evidence = obj(validate.evidence);
  return rowsOf(validate.results).map((result) => {
    const id = text(result.finding_id);
    const seen = obj(evidence[id]);
    return {
      title: titles.get(id) || text(seen.scan_slug) || id,
      target: text(seen.target),
      severity: text(result.severity),
      verdict: text(result.verdict),
      reasoning: text(result.reasoning),
    };
  });
}

/** The live view without its pictures and step bodies: only what tells how far the run is. */
function liveView(live: Obj): Obj {
  const agent = live.agent ? obj(live.agent) : null;
  const reading = live.reading ? obj(live.reading) : null;
  return {
    run_id: live.run_id,
    status: live.status,
    stage: live.stage,
    kind: live.kind,
    created_at: live.created_at,
    agentic: live.agentic,
    usage: live.usage ?? null,
    ...(live.queue ? { queue: live.queue } : {}),
    ...(reading ? { reading: { total: reading.total, read: reading.read, findings: reading.findings } } : {}),
    events: rowsOf(live.events).slice(-5),
    agent: agent && {
      done: agent.done,
      seconds: agent.seconds,
      findings: rowsOf(agent.findings).map((finding) => ({
        title: finding.title,
        status: finding.status,
        verdict: finding.verdict,
        steps: rowsOf(finding.steps).length,
      })),
    },
  };
}

function eventLine(event: Obj): string {
  const details = Object.entries(obj(event.data))
    .filter(([, value]) => typeof value === "string" || typeof value === "number")
    .map(([key, value]) => `${key}=${value}`);
  return [`- ${text(event.code)}`, ...details].join(" ");
}

function rowsOf(data: unknown): Obj[] {
  return Array.isArray(data) ? data.map(obj) : [];
}

function consentNeeded(what: string): Obj {
  return {
    ok: false,
    code: "invalid_input",
    message: `consent is required: ${what} Ask the user and call again with consent: true only if they agree.`,
  };
}

export const AI_ANALYSIS_TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "get_ai_analysis_options",
    description: `Use when: the user asks which AI models, credit balance or costs apply to an AI analysis.
Do not use when: they want to start or read a run; use start_ai_analysis or get_ai_analysis_status.
Example: "how many AI credits do I have for analysis"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getAiAnalysisOptions(client);
      if (!result.success || !result.data) return toToolError(result);
      const info = result.data;
      const terms = obj(info.credits);
      const models = Array.isArray(info.models) ? (info.models as unknown[]).map(String) : [];
      const lines = [
        `balance: ${text(terms.balance, "?")} credits`,
        `can_start: ${terms.can_start === true}`,
        `model: ${text(info.account, "?")}, static: ${text(info.static_account, "?")}${info.account_error ? ` (problem: ${text(info.account_error)})` : ""}`,
        models.length ? `models: ${models.join(", ")}` : "",
        `runs today: ${text(terms.runs_today, "?")} of ${text(terms.daily_limit, "no limit")}`,
        `dynamic: ${text(terms.dynamic_per_finding, "?")} credits per finding, up to ${text(terms.dynamic_max_findings, "?")} findings`,
        `agentic: ${text(terms.agent_per_finding, "?")} per finding plus ${text(terms.leads_credits, "?")} for candidates, testers up to ${text(terms.max_testers, "?")}`,
        `static: ${text(terms.static_per_100kb, "?")} credits per 100 KB of code, verify x${text(terms.verify_multiplier, "?")}`,
      ].filter(Boolean);
      return {
        ok: true,
        message: `AI credits: ${text(terms.balance, "?")}`,
        formatted: lines.join("\n"),
        data: info,
      };
    },
  },
  {
    name: "start_ai_analysis",
    description: `Use when: the user wants an AI dynamic analysis of one verified asset (write, needs approval).
Do not use when: they have a zip or APK of source code; use start_static_analysis.
Example: "start an AI dynamic analysis on abc.com"`,
    schema: z
      .object({
        asset: z.string().min(1).max(300).optional().describe("Asset name"),
        asset_id: z.number().int().min(1).optional(),
        agentic: z
          .boolean()
          .optional()
          .default(false)
          .describe("The AI agent re-tests findings with read-only requests; spends more credits"),
        review: z.boolean().optional().default(false).describe("With agentic: a second agent checks each confirmed finding"),
        author: z.boolean().optional().default(false).describe("With agentic: a test plan is written per finding"),
        testers: z.number().int().min(1).max(3).optional().default(1).describe("With agentic: findings tested at the same time"),
        login: z
          .boolean()
          .optional()
          .default(false)
          .describe("With agentic: send the saved crawler login. Only when the user asked for it"),
        active: z
          .boolean()
          .optional()
          .default(false)
          .describe("With agentic: the asset is a test system, the agent may send POST, PUT, DELETE. Only when the user said so"),
        crawl: z.boolean().optional().default(false).describe("Crawl first when no crawled pages exist"),
        discover: z.boolean().optional().default(false).describe("Find open services and crawl before analysing"),
        port: z.number().int().min(1).max(65535).optional(),
        scheme: z.enum(["http", "https"]).optional(),
        confirm: z.boolean().optional().default(false),
      })
      .superRefine((value, ctx) => {
        if (!value.asset && value.asset_id === undefined) {
          ctx.addIssue({ code: "custom", message: "provide asset or asset_id", path: ["asset"] });
        }
        if (value.scheme && value.port === undefined) {
          ctx.addIssue({ code: "custom", message: "scheme needs port", path: ["scheme"] });
        }
        if (!value.agentic) {
          for (const key of ["review", "author", "login", "active"] as const) {
            if (value[key]) {
              ctx.addIssue({ code: "custom", message: `${key} needs agentic`, path: [key] });
            }
          }
          if ((value.testers ?? 1) > 1) {
            ctx.addIssue({ code: "custom", message: "testers needs agentic", path: ["testers"] });
          }
        }
      }),
    handler: async (client, params) => {
      const resolved = await requireAssetId(client, params);
      if (typeof resolved !== "number") return resolved.body;
      const assetLabel = text(params.asset, String(resolved));
      const flags = {
        agentic: params.agentic === true,
        review: params.review === true,
        author: params.author === true,
        testers: typeof params.testers === "number" ? params.testers : 1,
        login: params.login === true,
        active: params.active === true,
        crawl: params.crawl === true,
        discover: params.discover === true,
      };
      const port = typeof params.port === "number" ? params.port : undefined;
      const scheme = port !== undefined && typeof params.scheme === "string" ? params.scheme : undefined;

      if (!isConfirmed(params)) {
        const options = await getAiAnalysisOptions(client);
        if (!options.success || !options.data) return toToolError(options);
        const terms = obj(options.data.credits);
        if (terms.can_start === false) {
          return {
            ok: false,
            code: "forbidden",
            message: "This account may not start AI analyses (the Use AI privilege is needed).",
          };
        }
        const estimate = estimateDynamicCredits(terms, flags, text(options.data.account));
        const effectParts = [
          `starts an AI analysis of ${assetLabel}: its findings are validated and explained by the model; spends AI credits${
            estimate !== undefined ? ` (up to about ${estimate} of ${text(terms.balance, "?")} available)` : ""
          }`,
        ];
        if (flags.agentic) effectParts.push("the AI agent re-tests findings with read-only requests to the asset");
        if (flags.login) effectParts.push("the agent sends the saved crawler login with its requests");
        if (flags.active) {
          effectParts.push("active testing: the agent may submit forms and send POST, PUT and DELETE requests, only safe on a test system");
        }
        if (flags.crawl || flags.discover) effectParts.push("may crawl the asset first");
        return needsApproval(
          {
            action: "start_ai_analysis",
            target: { id: resolved, name: assetLabel },
            params: {
              asset: assetLabel,
              agentic: flags.agentic,
              review: flags.review,
              author: flags.author,
              testers: flags.testers,
              login: flags.login,
              active: flags.active,
              crawl: flags.crawl,
              discover: flags.discover,
              ...(port !== undefined ? { port } : {}),
              ...(scheme ? { scheme } : {}),
              estimated_credits_max: estimate ?? "unknown",
              balance: terms.balance ?? "unknown",
            },
            effect: effectParts.join("; "),
          },
          params
        );
      }

      const result = await startAiAnalysis(client, {
        asset_id: resolved,
        agentic: flags.agentic,
        review: flags.review,
        author: flags.author,
        testers: flags.testers,
        login: flags.login,
        active: flags.active,
        crawl: flags.crawl,
        discover: flags.discover,
        ...(port !== undefined ? { port } : {}),
        ...(scheme ? { scheme } : {}),
      });
      if (!result.success) return toToolError(result);
      const run = obj(result.data);
      const runId = text(run.run_id);
      return {
        ok: true,
        message: `AI analysis started: ${runId} (${text(run.status, "?")})`,
        formatted: [`run_id: ${runId}`, `status: ${text(run.status, "?")}`, `asset: ${assetLabel}`].join("\n"),
        data: { run_id: runId, status: run.status, kind: run.kind, asset: assetLabel },
      };
    },
  },
  {
    name: "list_ai_analyses",
    description: `Use when: the user wants to list recent AI analyses, optionally for one asset.
Do not use when: they ask how one run is going or want its result; use get_ai_analysis_status.
Example: "list my AI analyses sorted by risk"`,
    schema: z.object({
      asset: z.string().min(1).max(300).optional(),
      asset_id: z.number().int().min(1).optional(),
      order_by: z.enum(["started", "risk", "findings"]).optional().default("started"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
    }),
    handler: async (client, params) => {
      let assetId: number | undefined;
      if (params.asset !== undefined || params.asset_id !== undefined) {
        const resolved = await requireAssetId(client, params);
        if (typeof resolved !== "number") return resolved.body;
        assetId = resolved;
      }
      const result = await listAiAnalyses(client, {
        ...(assetId !== undefined ? { asset_id: assetId } : {}),
        order_by: text(params.order_by, "started"),
        order_type: text(params.order_type, "desc"),
      });
      if (!result.success) return toToolError(result);
      const rows = rowsOf(result.data);
      return {
        ok: true,
        message: `${rows.length} AI analysis run(s)`,
        formatted: rows.length ? rows.map(runLine).join("\n") : "No AI analyses.",
        data: rows,
      };
    },
  },
  {
    name: "get_ai_analysis_status",
    description: `Use when: the user asks whether an AI analysis is running or how far one run is.
Do not use when: they want the findings of a finished run; use get_ai_analysis_result.
Example: "is my AI analysis on abc.com done"`,
    schema: z.object({
      run_id: RUN_ID.optional().describe("Run id; omit to see what is running now"),
    }),
    handler: async (client, params) => {
      const runId = typeof params.run_id === "string" ? params.run_id.trim() : "";
      if (runId) {
        const live = await getAiAnalysisLive(client, runId);
        if (!live.success || !live.data) return toToolError(live);
        const row = obj(live.data);
        const usage = obj(row.usage);
        const queue = obj(row.queue);
        let status = text(row.status, "?");
        if (row.status === "failed") {
          // The live view does not carry the reason; the run does.
          const run = await getAiAnalysisRun(client, runId);
          if (run.success && run.data) status = statusText(run.data);
        }
        const events = rowsOf(row.events).slice(-5);
        return {
          ok: true,
          message: `${runId}: ${status}, stage ${text(row.stage, "-")}`,
          formatted: [
            `run_id: ${runId}`,
            `kind: ${text(row.kind)}`,
            `status: ${status}`,
            `stage: ${text(row.stage, "-")}`,
            ...(row.queue ? [`queue: ${text(queue.ahead, "0")} run(s) ahead`] : []),
            ...(row.usage ? [`credits used: ${text(usage.credits, "0")}`] : []),
            ...(events.length ? ["latest events:", ...events.map(eventLine)] : []),
          ].join("\n"),
          data: liveView(row),
        };
      }
      const [running, recent] = await Promise.all([
        getAiAnalysisRunning(client),
        listAiAnalyses(client, { order_by: "started", order_type: "desc" }),
      ]);
      if (!running.success) return toToolError(running);
      if (!recent.success) return toToolError(recent);
      const counts = obj(running.data);
      const active = rowsOf(recent.data).filter((run) => !isEnded(run));
      return {
        ok: true,
        message: `running: dynamic ${text(counts.dynamic, "0")}, static ${text(counts.static, "0")}`,
        formatted: [
          `running: dynamic ${text(counts.dynamic, "0")}, static ${text(counts.static, "0")}`,
          ...(active.length ? active.map(runLine) : ["No unfinished runs in the latest list."]),
        ].join("\n"),
        data: { counts, active },
      };
    },
  },
  {
    name: "get_ai_analysis_result",
    description: `Use when: the user wants the findings, risk or PDF report of a finished AI analysis run.
Do not use when: they only ask whether it is still running; use get_ai_analysis_status.
Example: "show the result of AI analysis run 9f2c"`,
    schema: z.object({
      run_id: RUN_ID,
      format: z.enum(["summary", "pdf"]).optional().default("summary"),
      max_findings: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const runId = text(params.run_id).trim();
      if (params.format === "pdf") {
        const binary = await getAiAnalysisPdf(client, runId);
        if (binary.kind === "json") return toToolError(binary.response);
        const filename = binary.filename || `ai-analysis-${runId}.pdf`;
        return {
          ok: true,
          message: `AI analysis PDF prepared: ${filename} (${binary.bytes.length} bytes)`,
          data: {
            content_type: binary.contentType,
            size_bytes: binary.bytes.length,
            sha256: createHash("sha256").update(binary.bytes).digest("hex"),
            filename,
          },
        };
      }
      const result = await getAiAnalysisRun(client, runId);
      if (!result.success || !result.data) return toToolError(result);
      const run = obj(result.data);
      const report = obj(obj(run.outputs).report);
      const all = runFindings(run);
      const limit = typeof params.max_findings === "number" ? params.max_findings : 20;
      const shown = all.slice(0, limit).map((finding) => ({ ...finding, reasoning: finding.reasoning.slice(0, 300) }));
      const verdicts: Record<string, number> = {};
      for (const { verdict } of all) verdicts[verdict] = (verdicts[verdict] ?? 0) + 1;
      const ended = isEnded(run);
      return {
        ok: true,
        message: `${runId}: ${statusText(run)}, ${all.length} finding(s)`,
        formatted: [
          `run_id: ${runId}`,
          `kind: ${text(run.kind)}`,
          `target: ${text(run.asset_name ?? run.name, "-")}`,
          `status: ${statusText(run)}${ended ? "" : " (not finished, result may be partial)"}`,
          `risk_level: ${text(report.risk_level, "-")}`,
          `verdicts: ${Object.entries(verdicts).map(([k, v]) => `${k}=${v}`).join(", ") || "none"}`,
          ...shown.map((f) => `- [${f.severity}] ${f.title} (${f.verdict})${f.target ? ` ${f.target}` : ""}`),
          all.length > shown.length ? `... ${all.length - shown.length} more` : "",
        ]
          .filter(Boolean)
          .join("\n"),
        data: {
          run_id: runId,
          kind: run.kind,
          status: run.status,
          error_code: run.error_code ?? null,
          risk_level: report.risk_level ?? null,
          summary: report.summary ?? null,
          verdicts,
          findings: shown,
          total_findings: all.length,
        },
      };
    },
  },
  {
    name: "stop_ai_analysis",
    description: `Use when: the user wants to stop an AI analysis that is still running (write, needs approval).
Do not use when: they only want to know its progress; use get_ai_analysis_status.
Example: "stop AI analysis run 9f2c"`,
    schema: z.object({
      run_id: RUN_ID,
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const runId = text(params.run_id).trim();
      if (!isConfirmed(params)) {
        const current = await getAiAnalysisRun(client, runId);
        if (!current.success || !current.data) return toToolError(current);
        const run = obj(current.data);
        if (isEnded(run)) {
          return { ok: false, code: "invalid_input", message: `Run ${runId} already ended: ${statusText(run)}.` };
        }
        return needsApproval(
          {
            action: "stop_ai_analysis",
            target: { id: runId, name: text(run.asset_name ?? run.name, runId) },
            params: { run_id: runId, stage: text(run.stage, "-") },
            effect: "stops the analysis; what it wrote so far stays on the run, and the AI credits already used are spent",
          },
          params
        );
      }
      const result = await stopAiAnalysis(client, runId);
      if (!result.success) return toToolError(result);
      const run = obj(result.data);
      return {
        ok: true,
        message: `AI analysis stopped: ${runId}`,
        data: { run_id: runId, status: run.status, error_code: run.error_code },
      };
    },
  },
  {
    name: "review_finding_ai",
    description: `Use when: the user wants the AI to check one finding against its evidence (write, needs approval).
Do not use when: they want a whole asset analysed; use start_ai_analysis.
Example: "ask the AI whether finding sqli-1 is a false positive"`,
    schema: z.object({
      finding_slug: z.string().min(1).max(128).describe("Finding slug"),
      consent: z
        .boolean()
        .optional()
        .default(false)
        .describe("The evidence is sent anonymised to the S4E cloud. Only true when the user agreed"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const slug = text(params.finding_slug).trim();
      if (params.consent !== true) {
        return consentNeeded("the finding's evidence is sent (anonymised) to the S4E cloud for the AI check and spends AI credits.");
      }
      if (!isConfirmed(params)) {
        // Shown on the card so nobody pays for a check that already exists; {} when there was none.
        const latest = await getFindingReview(client, slug);
        if (!latest.success) return toToolError(latest);
        const last = obj(latest.data);
        return needsApproval(
          {
            action: "review_finding_ai",
            target: { name: slug },
            params: {
              finding_slug: slug,
              consent: true,
              last_check: last.verdict ? `${text(last.verdict)} (${text(last.created_at)})` : "none",
            },
            effect:
              "the AI checks this finding against its evidence: confirmed, likely, false positive or needs manual review; the evidence is sent anonymised to the S4E cloud, the consent is logged, AI credits are spent; the finding status is not changed",
          },
          params
        );
      }
      const result = await reviewFindingAi(client, { finding_slug: slug, consent: true });
      if (!result.success) return toToolError(result);
      const review = obj(result.data);
      return {
        ok: true,
        message: `AI check of ${slug}: ${text(review.verdict, "?")}`,
        formatted: [
          `verdict: ${text(review.verdict, "?")} (confidence ${text(review.confidence, "?")})`,
          `severity: ${text(review.severity, "?")}`,
          `reasoning: ${text(review.reasoning)}`,
          `remediation: ${text(review.remediation, "-")}`,
        ].join("\n"),
        data: review,
      };
    },
  },
  {
    name: "plan_static_analysis",
    description: `Use when: the user wants the scope and credit estimate of a static analysis of an uploaded archive.
Do not use when: no archive_id exists yet; the chat client must upload the zip or APK first.
Example: "how much would a static analysis of the archive I uploaded cost"`,
    schema: z.object({
      archive_id: ARCHIVE_ID,
      verify: z.boolean().optional().default(false),
      agentic: z.boolean().optional().default(false),
      fix: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const result = await planStaticAnalysis(client, {
        archive_id: text(params.archive_id).trim(),
        verify: params.verify === true,
        agentic: params.agentic === true,
        fix: params.fix === true,
      });
      if (!result.success || !result.data) return toToolError(result);
      const plan = obj(result.data);
      return {
        ok: true,
        message: `Static analysis plan: ${text(plan.estimated_credits, "?")} credits`,
        formatted: [
          `files: ${text(plan.files_scanned, "?")} of ${text(plan.files_in_archive, "?")} in the archive, lines: ${text(plan.lines_scanned, "?")}, left out: ${text(plan.skipped_count, "?")}`,
          `model: ${text(plan.model, "?")}`,
          `estimated_credits: ${text(plan.estimated_credits, "?")} (balance ${text(plan.balance, "?")})`,
          `estimates: ${Object.entries(obj(plan.estimates)).map(([mode, credits]) => `${mode}=${credits}`).join(", ") || "-"}`,
          `archive_sha256: ${text(plan.archive_sha256, "?")}`,
        ].join("\n"),
        data: plan,
      };
    },
  },
  {
    name: "start_static_analysis",
    description: `Use when: the user wants a static source code analysis of an uploaded archive (write, needs approval).
Do not use when: they want a running asset tested; use start_ai_analysis.
Example: "start a static analysis of the archive I uploaded"`,
    schema: z.object({
      archive_id: ARCHIVE_ID,
      consent: z
        .boolean()
        .optional()
        .default(false)
        .describe("The code is sent to the S4E cloud. Only true when the user agreed"),
      verify: z.boolean().optional().default(false).describe("Second pass judging every finding; more credits"),
      agentic: z.boolean().optional().default(false).describe("The AI agent follows the most severe findings through the code"),
      fix: z.boolean().optional().default(false).describe("Ask for a patch for the most severe findings; not for APKs"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const archiveId = text(params.archive_id).trim();
      const options = {
        verify: params.verify === true,
        agentic: params.agentic === true,
        fix: params.fix === true,
      };
      if (params.consent !== true) {
        return consentNeeded("the source code is read, never executed, but it is sent to the S4E cloud and spends AI credits.");
      }
      if (!isConfirmed(params)) {
        const planned = await planStaticAnalysis(client, { archive_id: archiveId, ...options });
        if (!planned.success || !planned.data) return toToolError(planned);
        const plan = obj(planned.data);
        return needsApproval(
          {
            action: "start_static_analysis",
            target: { id: archiveId, name: archiveId },
            params: {
              archive_id: archiveId,
              consent: true,
              verify: options.verify,
              agentic: options.agentic,
              // The plan answers false where a patch cannot be made (an APK, or no agent).
              fix: plan.fix === true,
              files: plan.files_scanned ?? "unknown",
              archive_sha256: plan.archive_sha256 ?? "unknown",
              model: plan.model ?? "unknown",
              estimated_credits: plan.estimated_credits ?? "unknown",
              balance: plan.balance ?? "unknown",
            },
            effect:
              "reads the code of the archive, never executes it, and sends it to the S4E cloud for analysis; the consent is logged with the archive SHA-256; AI credits are spent",
          },
          params
        );
      }
      const result = await startStaticAnalysis(client, { archive_id: archiveId, consent: true, ...options });
      if (!result.success) return toToolError(result);
      const run = obj(result.data);
      const runId = text(run.run_id);
      return {
        ok: true,
        message: `Static analysis started: ${runId} (${text(run.status, "?")})`,
        formatted: [`run_id: ${runId}`, `status: ${text(run.status, "?")}`].join("\n"),
        data: { run_id: runId, status: run.status, kind: run.kind, name: run.name },
      };
    },
  },
];
