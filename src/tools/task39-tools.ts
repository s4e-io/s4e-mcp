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
    description: `${APPROVAL_LINE}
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
];
