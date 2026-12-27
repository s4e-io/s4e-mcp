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

const ENDED = /^(finished|done|completed|stopped|failed|error|interrupted|timeout|time_limit)$/i;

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
  return ENDED.test(text(run.status));
}

function creditTerms(data: Obj): Obj {
  return obj(data.credits ?? data);
}

function modelInfo(data: Obj): Obj {
  const models = data.models;
  return Array.isArray(models) ? data : obj(models ?? data);
}

/** Upper bound of the credits of a dynamic run, from the published rates; undefined when they are missing. */
export function estimateDynamicCredits(
  terms: Obj,
  flags: { agentic: boolean; review: boolean; author: boolean }
): number | undefined {
  const perFinding = num(terms.dynamic_per_finding);
  const maxFindings = num(terms.dynamic_max_findings);
  if (perFinding === undefined || maxFindings === undefined) return undefined;
  let total = perFinding * maxFindings;
  if (flags.agentic) {
    total += (num(terms.agent_per_finding) ?? 0) * Math.min(num(terms.agent_max_findings) ?? maxFindings, maxFindings);
    if (flags.review) total += (num(terms.review_per_finding) ?? 0) * maxFindings;
    if (flags.author) total += (num(terms.author_per_finding) ?? 0) * maxFindings;
  }
  return Math.round(total * 100) / 100;
}

function runLine(run: Obj): string {
  const id = text(run.run_id ?? run.id);
  const kind = text(run.kind, "dynamic");
  const target = text(run.asset ?? run.asset_name ?? run.archive_name ?? run.filename, "-");
  const risk = text(run.overall_risk ?? run.risk, "-");
  const findings = text(run.findings_count ?? (Array.isArray(run.findings) ? run.findings.length : undefined), "-");
  return `- ${id} ${kind} ${text(run.status, "?")} ${target} risk=${risk} findings=${findings}`;
}

function rowsOf(data: unknown): Obj[] {
  const direct = Array.isArray(data) ? data : obj(data).runs ?? obj(data).data;
  return Array.isArray(direct) ? (direct as unknown[]).map(obj) : [];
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
      const terms = creditTerms(result.data);
      const info = modelInfo(result.data);
      const models = Array.isArray(info.models) ? (info.models as unknown[]).map(String) : [];
      const lines = [
        `balance: ${text(terms.balance, "?")} credits`,
        `can_start: ${terms.can_start === true}`,
        `model: ${text(info.account ?? info.default, "?")}${info.account_error ? ` (problem: ${text(info.account_error)})` : ""}`,
        models.length ? `models: ${models.join(", ")}` : "",
        `runs today: ${text(terms.runs_today, "?")} of ${text(terms.daily_limit, "no limit")}`,
        `dynamic: ${text(terms.dynamic_per_finding, "?")} credits per finding, up to ${text(terms.dynamic_max_findings, "?")} findings`,
        `agentic: ${text(terms.agent_per_finding, "?")} per finding (max ${text(terms.agent_max_findings, "?")}), testers up to ${text(terms.max_testers, "?")}`,
        `static: ${text(terms.static_per_100kb, "?")} credits per 100 KB of code, verify x${text(terms.verify_multiplier, "?")}`,
      ].filter(Boolean);
      return {
        ok: true,
        message: `AI credits: ${text(terms.balance, "?")}`,
        formatted: lines.join("\n"),
        data: { ...terms, models, model: info.account ?? info.default ?? null },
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
        const terms = options.success && options.data ? creditTerms(options.data) : {};
        if (terms.can_start === false) {
          return {
            ok: false,
            code: "forbidden",
            message: "This account may not start AI analyses (Use AI and Start scan privileges are needed).",
          };
        }
        const estimate = estimateDynamicCredits(terms, flags);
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
      const runId = text(run.run_id ?? run.id);
      return {
        ok: true,
        message: `AI analysis started: ${runId} (${text(run.status, "queued")})`,
        formatted: [`run_id: ${runId}`, `status: ${text(run.status, "queued")}`, `asset: ${assetLabel}`].join("\n"),
        data: { run_id: runId, status: run.status ?? "queued", kind: run.kind ?? "dynamic", asset: assetLabel },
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
      run_id: z.string().min(4).max(128).optional().describe("Run id; omit to see what is running now"),
    }),
    handler: async (client, params) => {
      const runId = typeof params.run_id === "string" ? params.run_id.trim() : "";
      if (runId) {
        const live = await getAiAnalysisLive(client, runId);
        if (!live.success || !live.data) return toToolError(live);
        const row = obj(live.data);
        const steps = Array.isArray(row.steps) ? (row.steps as unknown[]).slice(-5).map((s) => text(obj(s).text ?? s)) : [];
        return {
          ok: true,
          message: `${runId}: ${text(row.status, "?")} (${text(row.stage, "no stage")})`,
          formatted: [
            `run_id: ${runId}`,
            `status: ${text(row.status, "?")}`,
            `stage: ${text(row.stage, "-")}`,
            ...(steps.length ? ["latest steps:", ...steps.map((s) => `- ${s}`)] : []),
          ].join("\n"),
          data: row,
        };
      }
      const [running, recent] = await Promise.all([
        getAiAnalysisRunning(client),
        listAiAnalyses(client, { order_by: "started", order_type: "desc" }),
      ]);
      if (!running.success) return toToolError(running);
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
      run_id: z.string().min(4).max(128),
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
      const all = Array.isArray(run.findings) ? (run.findings as unknown[]).map(obj) : [];
      const limit = typeof params.max_findings === "number" ? params.max_findings : 20;
      const shown = all.slice(0, limit).map((finding) => ({
        title: text(finding.title ?? finding.name, "?"),
        severity: text(finding.severity, ""),
        verdict: text(finding.verdict ?? finding.status, ""),
        reasoning: text(finding.reasoning ?? finding.explanation, "").slice(0, 300),
      }));
      const verdicts: Record<string, number> = {};
      for (const finding of all) {
        const key = text(finding.verdict ?? finding.status, "unknown");
        verdicts[key] = (verdicts[key] ?? 0) + 1;
      }
      const ended = isEnded(run);
      return {
        ok: true,
        message: `${runId}: ${text(run.status, "?")}, ${all.length} finding(s)`,
        formatted: [
          `run_id: ${runId}`,
          `kind: ${text(run.kind, "dynamic")}`,
          `status: ${text(run.status, "?")}${ended ? "" : " (not finished, result may be partial)"}`,
          `risk: ${text(run.overall_risk ?? run.risk, "-")}`,
          `verdicts: ${Object.entries(verdicts).map(([k, v]) => `${k}=${v}`).join(", ") || "none"}`,
          ...shown.map((f) => `- [${f.severity}] ${f.title} (${f.verdict})`),
          all.length > shown.length ? `... ${all.length - shown.length} more` : "",
        ]
          .filter(Boolean)
          .join("\n"),
        data: {
          run_id: runId,
          kind: run.kind ?? "dynamic",
          status: run.status,
          risk: run.overall_risk ?? run.risk ?? null,
          summary: run.summary ?? null,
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
      run_id: z.string().min(4).max(128),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const runId = text(params.run_id).trim();
      if (!isConfirmed(params)) {
        const current = await getAiAnalysisRun(client, runId);
        if (!current.success || !current.data) return toToolError(current);
        const run = obj(current.data);
        if (isEnded(run)) {
          return { ok: false, code: "invalid_input", message: `Run ${runId} already ended (${text(run.status)}).` };
        }
        return needsApproval(
          {
            action: "stop_ai_analysis",
            target: { id: runId, name: text(run.asset ?? run.archive_name, runId) },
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
        data: { run_id: runId, status: run.status ?? "stopped" },
      };
    },
  },
  {
    name: "review_finding_ai",
    description: `Use when: the user wants the AI to check one finding against its evidence (write, needs approval).
Do not use when: they want a whole asset analysed; use start_ai_analysis.
Example: "ask the AI whether finding sqli-1 is a false positive"`,
    schema: z.object({
      finding_slug: z.string().min(2).max(300).describe("Finding slug"),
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
        return needsApproval(
          {
            action: "review_finding_ai",
            target: { name: slug },
            params: { finding_slug: slug, consent: true },
            effect:
              "the AI checks this finding against its evidence: confirmed, likely, false positive or needs manual review; the evidence is sent anonymised to the S4E cloud, the consent is logged, AI credits are spent; the finding status is not changed",
          },
          params
        );
      }
      const result = await reviewFindingAi(client, { slug, consent: true });
      if (!result.success) return toToolError(result);
      const review = obj(result.data);
      return {
        ok: true,
        message: `AI check of ${slug}: ${text(review.verdict ?? review.status, "done")}`,
        formatted: [`verdict: ${text(review.verdict ?? review.status, "?")}`, `reasoning: ${text(review.reasoning, "").slice(0, 600)}`].join("\n"),
        data: review,
      };
    },
  },
  {
    name: "plan_static_analysis",
    description: `Use when: the user wants the scope and credit estimate of a static analysis of an uploaded archive.
Do not use when: no archive_id exists yet; the chat client must upload the zip or APK first.
Example: "how much would a static analysis of archive a1b2c3d4 cost"`,
    schema: z.object({
      archive_id: z.string().min(6).max(128).describe("Id the upload step returned"),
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
          `files: ${text(plan.files, "?")}, lines: ${text(plan.lines, "?")}`,
          `model: ${text(plan.model, "?")}`,
          `estimated_credits: ${text(plan.estimated_credits, "?")} (balance ${text(plan.balance, "?")})`,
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
Example: "start a static analysis of archive a1b2c3d4"`,
    schema: z.object({
      archive_id: z.string().min(6).max(128).describe("Id the upload step returned"),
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
            target: { id: archiveId, name: text(plan.archive_name, archiveId) },
            params: {
              archive_id: archiveId,
              consent: true,
              verify: options.verify,
              agentic: options.agentic,
              fix: options.fix,
              files: plan.files ?? "unknown",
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
      const runId = text(run.run_id ?? run.id);
      return {
        ok: true,
        message: `Static analysis started: ${runId} (${text(run.status, "queued")})`,
        formatted: [`run_id: ${runId}`, `status: ${text(run.status, "queued")}`].join("\n"),
        data: { run_id: runId, status: run.status ?? "queued", kind: run.kind ?? "static" },
      };
    },
  },
];
