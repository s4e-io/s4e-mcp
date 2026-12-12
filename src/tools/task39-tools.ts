/**
 * Task 39 tools: scan_http_request, create_ai_scan, get_awareness_content.
 */

import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { APP_ORIGIN } from "../core/config.js";
import { createToolResult } from "../core/index.js";
import { requireExactAsset } from "./asset-gate.js";
import { toToolError } from "./errors.js";
import { APPROVAL_LINE, isConfirmed, needsApproval } from "./approval.js";
import { listScans, startScanWithRequest } from "./scans/index.js";
import {
  createAiGeneratedScan,
  getAwarenessBulletinDetail,
  listAwareness,
} from "./account/index.js";
import { levenshtein } from "../core/resolve.js";

type ToolDefinition = {
  name: string;
  description: string;
  schema: z.ZodType;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
};

const HTTP_METHODS = [
  "GET",
  "POST",
  "PATCH",
  "HEAD",
  "PUT",
  "DELETE",
  "CONNECT",
  "OPTIONS",
  "TRACE",
] as const;

const MUTATING_METHODS = new Set(["DELETE", "PUT", "PATCH", "POST"]);

function hostFromUrlOrTarget(value: string): string {
  const trimmed = value.trim();
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname;
  } catch {
    return trimmed.replace(/^https?:\/\//i, "").split("/")[0]?.split(":")[0] || trimmed;
  }
}

interface ScanCandidate {
  slug: string;
  name: string;
}

type ScanResolveResult =
  | { kind: "exact"; scan: ScanCandidate }
  | { kind: "similar"; candidates: ScanCandidate[] }
  | { kind: "not_found" }
  | { kind: "invalid_input"; message: string };

function normalizeScanQuery(raw: string): string {
  return raw.trim().toLowerCase().replace(/\s+/g, " ");
}

function scanCandidates(rows: Array<Record<string, unknown>>, query: string): ScanResolveResult {
  const trimmed = normalizeScanQuery(query);
  if (!trimmed) return { kind: "invalid_input", message: "Scan query is empty." };

  const scans = rows
    .map((row) => ({
      slug: String(row.slug ?? "").trim(),
      name: String(row.name ?? row.slug ?? "").trim(),
    }))
    .filter((row) => row.slug.length > 0);

  const exact = scans.filter((row) => {
    const slug = normalizeScanQuery(row.slug);
    const name = normalizeScanQuery(row.name);
    const slugWords = normalizeScanQuery(row.slug.replace(/-/g, " "));
    return slug === trimmed || name === trimmed || slugWords === trimmed;
  });
  if (exact.length === 1) return { kind: "exact", scan: exact[0] };
  if (exact.length > 1) return { kind: "similar", candidates: exact.slice(0, 5) };

  const scored = scans
    .map((row) => {
      const slug = normalizeScanQuery(row.slug);
      const name = normalizeScanQuery(row.name);
      const includeHit = slug.includes(trimmed) || name.includes(trimmed);
      const distance = Math.min(levenshtein(trimmed, slug), levenshtein(trimmed, name));
      return { row, includeHit, distance };
    })
    .filter((entry) => entry.includeHit || entry.distance <= 2)
    .sort(
      (left, right) =>
        Number(right.includeHit) - Number(left.includeHit) ||
        left.distance - right.distance ||
        left.row.slug.localeCompare(right.row.slug)
    )
    .slice(0, 5)
    .map((entry) => entry.row);

  if (scored.length === 0) return { kind: "not_found" };
  return { kind: "similar", candidates: scored };
}

async function resolveScanSlug(client: S4EClient, query: string): Promise<ScanResolveResult> {
  const trimmed = query.trim();
  if (!trimmed) return { kind: "invalid_input", message: "Scan query is empty." };

  const searched = await listScans(client, { query: trimmed, page: 1, per_page: 100 });
  if (!searched.success || !searched.data) return { kind: "not_found" };
  const searchedRows = (searched.data.scans || searched.data.data || []) as Array<
    Record<string, unknown>
  >;
  const early = scanCandidates(searchedRows, trimmed);
  if (early.kind === "exact") return early;

  const full = await listScans(client, { page: 1, per_page: 100 });
  if (!full.success || !full.data) return early.kind === "similar" ? early : { kind: "not_found" };
  const fullRows = (full.data.scans || full.data.data || []) as Array<Record<string, unknown>>;
  return scanCandidates(fullRows, trimmed);
}

function rawFirstLine(raw: string): string {
  const line = raw.split(/\r?\n/).find((row) => row.trim().length > 0) || "";
  return line.trim().slice(0, 200);
}

const scanHttpRequestSchema = z
  .object({
    scan_slug: z.string().min(1).max(200).describe("Scan slug or name"),
    url: z.string().min(1).max(2048).optional().describe("Absolute http or https URL"),
    method: z.enum(HTTP_METHODS).optional().describe("HTTP method"),
    headers: z
      .record(z.string().max(256), z.string().max(2048))
      .optional()
      .describe("Request headers"),
    body: z.string().max(2048).optional().describe("Request body"),
    http_version: z.enum(["HTTP/1.1", "HTTP/2"]).optional().default("HTTP/1.1"),
    port: z.number().int().min(1).max(65535).optional(),
    raw_request: z.string().min(1).max(2048).optional().describe("Raw HTTP request text"),
    target: z.string().min(1).max(500).optional().describe("Host or URL for raw_request mode"),
    confirm: z.boolean().optional().default(false),
  })
  .superRefine((value, ctx) => {
    const rawMode = value.raw_request !== undefined || value.target !== undefined;
    const structuredMode =
      value.url !== undefined || value.method !== undefined || value.headers !== undefined;

    if (rawMode) {
      if (!value.raw_request || !value.target) {
        ctx.addIssue({
          code: "custom",
          message: "raw_request and target must be sent together",
          path: ["raw_request"],
        });
      }
      if (structuredMode || value.body !== undefined) {
        ctx.addIssue({
          code: "custom",
          message: "do not send url, method, headers, body or http_version with raw_request",
          path: ["raw_request"],
        });
      }
      return;
    }

    if (!value.url || !value.method || value.headers === undefined) {
      ctx.addIssue({
        code: "custom",
        message: "send url, method and headers, or raw_request with target",
        path: ["url"],
      });
    }
    if (value.url) {
      try {
        const parsed = new URL(value.url);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          ctx.addIssue({
            code: "custom",
            message: "url must be an absolute http or https URL",
            path: ["url"],
          });
        }
      } catch {
        ctx.addIssue({
          code: "custom",
          message: "url must be an absolute http or https URL",
          path: ["url"],
        });
      }
    }
    if ((value.method === "GET" || value.method === "HEAD") && value.body) {
      ctx.addIssue({
        code: "custom",
        message: "body is forbidden for GET and HEAD",
        path: ["body"],
      });
    }
  });

export const TASK39_TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "scan_http_request",
    description: `Use when: the user wants to replay one custom HTTP request against a URL (write, needs approval).
Do not use when: a normal single scan without a custom HTTP request is enough.
Example: "replay this POST to https://alpha.example.test/login with xss"`,
    schema: scanHttpRequestSchema,
    handler: async (client, params) => {
      const resolvedScan = await resolveScanSlug(client, String(params.scan_slug ?? ""));
      if (resolvedScan.kind === "invalid_input") {
        return { ok: false, code: "invalid_input", message: resolvedScan.message };
      }
      if (resolvedScan.kind === "not_found") {
        return {
          ok: false,
          code: "not_found",
          message: `No scan matches "${String(params.scan_slug ?? "")}".`,
        };
      }
      if (resolvedScan.kind === "similar") {
        return {
          ok: false,
          code: "ambiguous",
          message: "More than one scan matches. Ask the user which slug to run.",
          candidates: resolvedScan.candidates,
        };
      }

      const scanSlug = resolvedScan.scan.slug;
      const scanName = resolvedScan.scan.name || scanSlug;
      const rawRequest =
        typeof params.raw_request === "string" ? params.raw_request : undefined;
      const target = typeof params.target === "string" ? params.target : undefined;
      const url = typeof params.url === "string" ? params.url : undefined;
      const method = typeof params.method === "string" ? params.method : undefined;
      const headers =
        params.headers && typeof params.headers === "object" && !Array.isArray(params.headers)
          ? (params.headers as Record<string, string>)
          : undefined;
      const body = typeof params.body === "string" ? params.body : undefined;
      const httpVersion =
        typeof params.http_version === "string" ? params.http_version : "HTTP/1.1";
      const port = typeof params.port === "number" ? params.port : undefined;

      const hostSource = rawRequest ? String(target) : String(url);
      const host = hostFromUrlOrTarget(hostSource);
      const resolvedAsset = await requireExactAsset(client, host);
      if (!resolvedAsset.ok) {
        if (resolvedAsset.body.code === "not_found") {
          return {
            ok: false,
            code: "not_found",
            message: `No asset matches "${host}". Add and verify it from Asset Manager before scanning.`,
          };
        }
        return resolvedAsset.body;
      }

      const previewUrl = url || target || host;
      const previewMethod = method || (rawRequest ? rawFirstLine(rawRequest).split(/\s+/)[0] || "RAW" : "GET");
      const headerKeys = headers ? Object.keys(headers) : [];
      const previewParams: Record<string, unknown> = {
        scan_slug: scanSlug,
        ...(rawRequest
          ? {
              raw_request: rawFirstLine(rawRequest),
              target,
            }
          : {
              url: previewUrl,
              method: previewMethod,
              ...(headerKeys.length ? { headers: headerKeys.join(", ") } : {}),
              ...(body !== undefined ? { body: `${Buffer.byteLength(body, "utf8")} bytes` } : {}),
              http_version: httpVersion,
              ...(port !== undefined ? { port } : {}),
            }),
      };

      let effect = `starts ${scanName} against ${previewMethod} ${previewUrl}; the request is replayed as given`;
      if (MUTATING_METHODS.has(String(previewMethod).toUpperCase())) {
        effect += "; this method may change data on the target";
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "scan_http_request",
            target: { id: resolvedAsset.asset.id, name: resolvedAsset.asset.name },
            params: previewParams,
            effect,
          },
          {
            ...params,
            scan_slug: scanSlug,
            confirm: false,
          }
        );
      }

      const result = await startScanWithRequest(client, {
        scan_slug: scanSlug,
        ...(rawRequest
          ? { raw_request: rawRequest, target: String(target) }
          : {
              url: String(url),
              method: String(method),
              headers: headers || {},
              ...(body !== undefined ? { body } : {}),
              http_version: httpVersion,
              ...(port !== undefined ? { port } : {}),
            }),
      });

      if (!result.success) {
        const message = result.error || result.message || "";
        if (/not found/i.test(message)) {
          return { ok: false, code: "not_found", message };
        }
        return { ok: false, code: "invalid_input", message };
      }

      const data = (result.data || {}) as Record<string, unknown>;
      const slug = String(data.slug ?? "");
      const outUrl = String(data.url ?? previewUrl);
      const outMethod = String(data.method ?? previewMethod);
      const outScanSlug = String(data.scan_slug ?? scanSlug);
      return createToolResult({
        success: true,
        message: `Started ${outScanSlug} ${outMethod} ${outUrl}`,
        formatted: [
          `slug: ${slug}`,
          `scan_slug: ${outScanSlug}`,
          `url: ${outUrl}`,
          `method: ${outMethod}`,
          `result: ${APP_ORIGIN}/result/detail/${slug}`,
        ].join("\n"),
        data: {
          slug,
          scan_slug: outScanSlug,
          url: outUrl,
          method: outMethod,
        },
        info: {
          result_url: `${APP_ORIGIN}/result/detail/${slug}`,
        },
      });
    },
  },
  {
    name: "create_ai_scan",
    description: `Use when: the user wants to generate an AI scan from a description (write, needs approval).
Do not use when: they only need the custom-scan builder link; use request_custom_scan.
Example: "generate an AI scan that flags backup.zip on my sites"`,
    schema: z
      .object({
        description: z
          .string()
          .min(10)
          .max(2048)
          .describe("What the scan should detect (AI prompt)"),
        title: z.string().min(3).max(100).optional(),
        max_score: z.number().int().min(0).max(10).optional(),
        interval_hours: z.number().int().min(1).max(9000).optional(),
        labels: z
          .array(
            z.object({
              key: z.string().min(1).max(100),
              value: z.string().max(500),
            })
          )
          .max(50)
          .optional(),
        deploy_mode: z.enum(["team_review", "own_infrastructure"]).optional().default("team_review"),
        protocol: z.string().min(1).max(100).optional(),
        run_on_all: z.boolean().optional(),
        asset: z.string().min(1).max(300).optional(),
        asset_ids: z.array(z.number().int().min(1)).max(200).optional(),
        enabled: z.boolean().optional(),
        confirm: z.boolean().optional().default(false),
      })
      .superRefine((value, ctx) => {
        const mode = value.deploy_mode || "team_review";
        const runtimeKeys = ["protocol", "run_on_all", "asset", "asset_ids", "enabled"] as const;
        if (mode === "team_review") {
          for (const key of runtimeKeys) {
            if (value[key] !== undefined) {
              ctx.addIssue({
                code: "custom",
                message: `${key} applies after approval`,
                path: [key],
              });
            }
          }
        } else if (mode === "own_infrastructure") {
          if (value.run_on_all === false && !value.asset && !(value.asset_ids && value.asset_ids.length)) {
            ctx.addIssue({
              code: "custom",
              message: "provide asset or asset_ids when run_on_all is false",
              path: ["asset_ids"],
            });
          }
        }
      }),
    handler: async (client, params) => {
      const deployMode =
        params.deploy_mode === "own_infrastructure" ? "own_infrastructure" : "team_review";
      const description = String(params.description ?? "");
      const title =
        typeof params.title === "string" && params.title.trim()
          ? params.title.trim()
          : description.slice(0, 100);
      const maxScore = typeof params.max_score === "number" ? params.max_score : 1;
      const intervalHours =
        typeof params.interval_hours === "number" ? params.interval_hours : undefined;
      const labels = Array.isArray(params.labels) ? params.labels : undefined;

      let assetName: string | undefined;
      let assetIds: number[] | undefined;
      if (deployMode === "own_infrastructure") {
        if (typeof params.asset === "string" && params.asset.trim()) {
          const resolved = await requireExactAsset(client, params.asset.trim());
          if (!resolved.ok) return resolved.body;
          assetName = resolved.asset.name;
          assetIds = [resolved.asset.id];
        } else if (Array.isArray(params.asset_ids)) {
          assetIds = params.asset_ids as number[];
        }
      }

      const enabled = params.enabled === undefined ? true : params.enabled === true;
      const runOnAll = params.run_on_all === true;
      const assetCount = runOnAll ? "all assets" : `${assetIds?.length || 0} assets`;
      const enabledLabel = enabled ? "enabled" : "disabled";

      let effect =
        deployMode === "team_review"
          ? "generates the scan code with AI and sends it to the S4E team for review; it runs only after approval"
          : `generates and deploys the scan on this installation; ${enabledLabel}, ${assetCount}`;
      effect += "; one AI generation per confirm, no retry on failure";

      const previewParams: Record<string, unknown> = {
        description: description.slice(0, 200),
        title,
        max_score: maxScore,
        deploy_mode: deployMode,
        ...(intervalHours !== undefined ? { interval_hours: intervalHours } : {}),
        ...(labels ? { labels } : {}),
        ...(deployMode === "own_infrastructure"
          ? {
              ...(typeof params.protocol === "string" ? { protocol: params.protocol } : {}),
              run_on_all: runOnAll,
              ...(assetName ? { asset: assetName } : {}),
              ...(assetIds ? { asset_ids: assetIds } : {}),
              enabled,
            }
          : {}),
        ai_generation_cost: "one generation per confirm, no retry on failure",
      };

      if (!isConfirmed(params)) {
        const previewName =
          typeof params.title === "string" && params.title.trim()
            ? params.title.trim()
            : description.slice(0, 60);
        return needsApproval(
          {
            action: "create_ai_scan",
            target: { name: previewName },
            params: previewParams,
            effect,
          },
          params
        );
      }

      const result = await createAiGeneratedScan(client, {
        description,
        title,
        max_score: maxScore,
        deploy_mode: deployMode,
        ...(intervalHours !== undefined ? { interval_hours: intervalHours } : {}),
        ...(labels ? { labels } : {}),
        ...(deployMode === "own_infrastructure"
          ? {
              ...(typeof params.protocol === "string" ? { protocol: params.protocol } : {}),
              ...(params.run_on_all !== undefined ? { run_on_all: runOnAll } : {}),
              ...(assetName ? { asset: assetName } : {}),
              ...(assetIds ? { asset_ids: assetIds } : {}),
              enabled,
            }
          : {}),
      });

      if (!result.success) {
        const message = result.error || result.message || "";
        if (/AI generation failed/i.test(message)) {
          return {
            ok: false,
            code: "upstream",
            message: "AI generation failed, nothing was created",
          };
        }
        if (/own_infrastructure is not available/i.test(message) || /self.?deploy/i.test(message)) {
          return {
            ok: false,
            code: "invalid_input",
            message,
            hint: "Use deploy_mode team_review on this environment.",
          };
        }
        return toToolError(result);
      }

      const data = (result.data || {}) as Record<string, unknown>;
      const customScanSlug = String(data.custom_scan_slug ?? "");
      const status = String(data.status ?? "");
      const outMode = String(data.deploy_mode ?? deployMode);
      const outScore = data.max_score ?? maxScore;
      const scanInterval = data.scan_interval ?? intervalHours ?? null;
      return createToolResult({
        success: true,
        message: `AI scan created: ${customScanSlug} (${status})`,
        formatted: [
          `custom_scan_slug: ${customScanSlug}`,
          `title: ${data.title ?? title}`,
          `status: ${status}`,
          `deploy_mode: ${outMode}`,
          `max_score: ${outScore}`,
          `scan_interval: ${scanInterval} hours`,
          `page: ${APP_ORIGIN}/scan-manager/create-with-ai`,
        ].join("\n"),
        data: {
          custom_scan_slug: customScanSlug,
          title: data.title ?? title,
          status,
          deploy_mode: outMode,
          max_score: outScore,
          scan_interval: scanInterval,
        },
        info: {
          page_url: `${APP_ORIGIN}/scan-manager/create-with-ai`,
        },
      });
    },
  },
  {
    name: "get_awareness_content",
    description: `Use when: they want security bulletins or awareness quizzes to read.
Do not use when: they want account findings or scan results.
Example: "list recent security bulletins about phishing"`,
    schema: z
      .object({
        kind: z.enum(["bulletins", "quizzes"]).optional(),
        query: z.string().min(3).max(300).optional(),
        category: z.union([z.string().max(100), z.number().int()]).optional(),
        tag: z.string().min(1).max(100).optional(),
        difficulty: z.union([z.string().max(50), z.number().int()]).optional(),
        page: z.number().int().min(1).max(100).optional().default(1),
        per_page: z.number().int().min(1).max(100).optional().default(20),
        slug: z.string().min(3).max(400).optional().describe("Bulletin detail slug"),
      })
      .superRefine((value, ctx) => {
        if (value.slug) return;
        if (!value.kind) {
          ctx.addIssue({
            code: "custom",
            message: "kind is required unless slug is given",
            path: ["kind"],
          });
        }
        if (typeof value.per_page === "number" && value.per_page > 50) {
          ctx.addIssue({
            code: "custom",
            message: "per_page max is 50 for awareness content",
            path: ["per_page"],
          });
        }
      }),
    handler: async (client, params) => {
      const slug = typeof params.slug === "string" ? params.slug.trim() : "";
      if (slug) {
        const result = await getAwarenessBulletinDetail(client, { slug });
        if (!result.success) return toToolError(result);
        const row = (result.data || {}) as Record<string, unknown>;
        const text = String(row.security_bulletin ?? row.text ?? row.body ?? "");
        const truncated = text.length > 4000;
        const body = truncated ? `${text.slice(0, 4000)}…` : text;
        return createToolResult({
          success: true,
          message: String(row.title ?? slug),
          formatted: [
            `title: ${row.title ?? slug}`,
            `date: ${row.date ?? row.published_at ?? ""}`,
            `category: ${row.category ?? ""}`,
            truncated ? "text: truncated" : "text:",
            body,
          ].join("\n"),
          data: {
            ...row,
            security_bulletin: body,
            ...(truncated ? { truncated: true } : {}),
          },
        });
      }

      const kind = params.kind === "quizzes" ? "quizzes" : "bulletins";
      const page = (params.page as number) || 1;
      const perPage = Math.min((params.per_page as number) || 20, 50);
      const result = await listAwareness(client, {
        kind,
        page,
        per_page: perPage,
        ...(kind === "bulletins"
          ? {
              ...(typeof params.query === "string" ? { query: params.query } : {}),
              ...(params.category !== undefined ? { category: params.category } : {}),
            }
          : {
              ...(typeof params.tag === "string" ? { tag: params.tag } : {}),
              ...(params.difficulty !== undefined ? { difficulty: params.difficulty } : {}),
            }),
      });
      if (!result.success) return toToolError(result);
      const rows = Array.isArray(result.data?.data)
        ? (result.data!.data as Array<Record<string, unknown>>)
        : Array.isArray(result.data?.items)
          ? (result.data!.items as Array<Record<string, unknown>>)
          : [];

      if (kind === "bulletins") {
        const formatted = rows.length
          ? rows
              .map((row) => {
                const title = String(row.title ?? "?");
                const category = String(row.category ?? "");
                const date = String(row.date ?? row.published_at ?? "");
                const score = row.score ?? "";
                const rowSlug = String(row.slug ?? "");
                return `- ${title} (${category}, ${date}, ${score}) ${rowSlug}`;
              })
              .join("\n")
          : "No bulletins.";
        return createToolResult({
          success: true,
          message: `${rows.length} bulletin(s)`,
          formatted,
          data: rows,
        });
      }

      const formatted = rows.length
        ? rows
            .map((row) => {
              const question = String(row.question ?? row.title ?? "?");
              const options = Array.isArray(row.options) ? row.options : [];
              const letters = "abcdefghijklmnopqrstuvwxyz";
              const optionLines = options
                .map((opt, index) => {
                  const text =
                    typeof opt === "string"
                      ? opt
                      : String((opt as { text?: unknown; label?: unknown }).text ?? (opt as { label?: unknown }).label ?? opt);
                  return `  ${letters[index] || "-"}. ${text}`;
                })
                .join("\n");
              return `- ${question}\n${optionLines}`;
            })
            .join("\n")
        : "No quizzes.";
      const sanitized = rows.map((row) => {
        const { answer: _a, correct: _c, correct_answer: _ca, ...rest } = row;
        return rest;
      });
      return createToolResult({
        success: true,
        message: `${rows.length} quiz(zes)`,
        formatted,
        data: sanitized,
      });
    },
  },
];
