/**
 * Task 33 tools: reports hub, tags, region, AI scans, crawl diff, team,
 * integrations, settings, tokens, support.
 */

import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { createToolResult } from "../core/index.js";
import { assetQuery, requireExactAsset } from "./asset-gate.js";
import { restrictedEmpty, toToolError } from "./errors.js";
import { APPROVAL_LINE, isConfirmed, needsApproval } from "./approval.js";
import { buildPaging } from "./paging.js";
import {
  deleteAssetTag,
  listAssets,
  renameAssetTag,
  setSecurityTxtReporting,
  updateScanFrequency,
} from "./assets/index.js";
import { listFindingStatuses } from "./reports/index.js";
import {
  REPORT_CATALOG,
  REPORT_FORMATS,
  REPORT_MAX_SPAN_MS,
  assertFormatAllowed,
  defaultFormat,
  generateReport,
  listSecurityTxtReports,
  normalizeReportId,
} from "./reports/generate.js";
import {
  configureIntegration,
  createApiToken,
  createSupportTicket,
  getCrawlDiff,
  getScanRegion,
  inviteTeamMember,
  listAiGeneratedScans,
  listApiTokens,
  listIntegrations,
  listTeamMembers,
  removeTeamMember,
  revokeApiToken,
  setScanRegion,
  updateTeamMember,
  updateUserSettings,
} from "./account/index.js";

const EPOCH_MS_MAX = 4_102_444_800_000;
const epochMsNumberSchema = z.number().int().min(0).max(EPOCH_MS_MAX);
const epochMsInputSchema = z.union([epochMsNumberSchema, z.string().min(1).max(64)]);

function parseEpochMs(
  value: unknown,
  label: string
): { ok: true; ms?: number } | { ok: false; message: string } {
  if (value === undefined || value === null || value === "") return { ok: true };
  let ms: number | undefined;
  if (typeof value === "number" && Number.isFinite(value)) {
    ms = value;
  } else if (typeof value === "string" && value.trim()) {
    const trimmed = value.trim();
    if (/^\d{10,13}$/.test(trimmed)) ms = Number(trimmed);
    else {
      const parsed = Date.parse(trimmed);
      if (Number.isFinite(parsed)) ms = parsed;
    }
  }
  if (ms === undefined) {
    return { ok: false, message: `${label} must be epoch ms or an ISO date string.` };
  }
  if (!Number.isInteger(ms) || ms < 0 || ms > EPOCH_MS_MAX) {
    return {
      ok: false,
      message: `${label} must be between 0 and ${EPOCH_MS_MAX} epoch ms.`,
    };
  }
  return { ok: true, ms };
}

function safeIsoFromEpochMs(ms: number): string {
  try {
    if (ms < 0 || ms > EPOCH_MS_MAX) return String(ms);
    const iso = new Date(ms).toISOString();
    return iso;
  } catch {
    return String(ms);
  }
}

function parseExpiresAt(value: unknown): { ok: true; ms?: number } | { ok: false; message: string } {
  const parsed = parseEpochMs(value, "expires_at");
  if (!parsed.ok) return parsed;
  if (parsed.ms !== undefined && parsed.ms <= Date.now()) {
    return { ok: false, message: "expires_at must be in the future." };
  }
  return parsed;
}

const INTEGRATION_CATEGORIES = [
  "alert",
  "dns",
  "threat_intelligence",
  "network_access",
  "asset_inventory",
] as const;

const USER_ALERT_KEYS = new Set([
  "critical-alert",
  "high-alert",
  "medium-alert",
  "low-alert",
  "information-alert",
  "weekly-report",
  "weekly-stats",
  "srs-alert",
  "other-report",
  "s4e-campaign",
  "team-member-alert",
]);

function looksLikeDateSlug(value: string): boolean {
  const trimmed = value.trim();
  if (/^\d{10,13}$/.test(trimmed)) return true;
  if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) return true;
  return Number.isFinite(Date.parse(trimmed)) && /[/-]/.test(trimmed);
}

const PRIVILEGE_LABEL_TO_SLUG: Record<string, string> = {
  Admin: "admin",
  "View Report": "view_report",
  Export: "export",
  "Start Scan": "start_scan",
  "Asset Config": "asset_config",
  Support: "support",
  Compliance: "compliance",
  "Create Token": "create_token",
};
const PRIVILEGE_SLUG_TO_LABEL: Record<string, string> = Object.fromEntries(
  Object.entries(PRIVILEGE_LABEL_TO_SLUG).map(([label, slug]) => [slug, label])
);

function normalizePrivilegeToken(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed === "export_report") return "Export";
  if (PRIVILEGE_LABEL_TO_SLUG[trimmed]) return trimmed;
  if (PRIVILEGE_SLUG_TO_LABEL[trimmed]) return PRIVILEGE_SLUG_TO_LABEL[trimmed];
  const lower = trimmed.toLowerCase().replace(/[\s_-]+/g, "");
  for (const [label, slug] of Object.entries(PRIVILEGE_LABEL_TO_SLUG)) {
    if (label.toLowerCase().replace(/[\s_-]+/g, "") === lower) return label;
    if (slug.replace(/_/g, "") === lower) return label;
  }
  return null;
}

function normalizePrivilegeList(
  raw: unknown
): { ok: true; labels: string[] } | { ok: false; message: string } {
  if (!Array.isArray(raw) || raw.length === 0) {
    return { ok: false, message: "privileges must be a non-empty array." };
  }
  const labels: string[] = [];
  for (const item of raw) {
    const mapped = normalizePrivilegeToken(String(item));
    if (!mapped) return { ok: false, message: `Unknown privilege: ${String(item)}` };
    if (!labels.includes(mapped)) labels.push(mapped);
  }
  return { ok: true, labels };
}

const REGION_ASSET_CAP = 512;

async function listAssetsByTagPaged(
  client: S4EClient,
  tag: string
): Promise<
  | { ok: true; rows: Array<{ id: number; asset: string }>; total: number }
  | { ok: false; body: unknown }
> {
  const perPage = 100;
  const first = await listAssets(client, { tag, page: 1, per_page: perPage });
  const restricted = restrictedEmpty(first);
  if (restricted) return { ok: false, body: restricted };
  if (!first.success || !first.data) return { ok: false, body: toToolError(first) };
  const total = first.data.count ?? (first.data.asset || []).length;
  if (total > REGION_ASSET_CAP) {
    return {
      ok: false,
      body: {
        ok: false,
        code: "invalid_input",
        message: `Tag "${tag}" matches ${total} assets; the limit is ${REGION_ASSET_CAP}.`,
      },
    };
  }
  const rows = [...(first.data.asset || [])].map((row) => ({ id: row.id, asset: row.asset }));
  let page = 2;
  while (rows.length < total) {
    const next = await listAssets(client, { tag, page, per_page: perPage });
    if (!next.success || !next.data) return { ok: false, body: toToolError(next) };
    const batch = next.data.asset || [];
    if (batch.length === 0) break;
    for (const row of batch) rows.push({ id: row.id, asset: row.asset });
    page += 1;
    if (page > Math.ceil(REGION_ASSET_CAP / perPage) + 1) break;
  }
  return { ok: true, rows: rows.slice(0, total), total };
}

type ToolDefinition = {
  name: string;
  description: string;
  schema: z.ZodType;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
};

function normalizeStatusKey(value: string): string {
  return value.toLowerCase().replace(/[\s_-]+/g, "");
}

async function resolveStatusList(
  client: S4EClient,
  raw: unknown
): Promise<{ ok: true; ids: number[] } | { ok: false; body: unknown }> {
  if (!Array.isArray(raw) || raw.length === 0) return { ok: true, ids: [] };
  const listed = await listFindingStatuses(client);
  if (!listed.success || !listed.data) return { ok: false, body: toToolError(listed) };
  const source = listed.data as { statuses?: Array<{ id: number; name: string }> };
  const rows = Array.isArray(source.statuses) ? source.statuses : [];
  const ids: number[] = [];
  for (const item of raw) {
    if (typeof item === "number") {
      if (!rows.some((row) => row.id === item) && (item < 0 || item > 8)) {
        return {
          ok: false,
          body: { ok: false, code: "invalid_input", message: `Unknown finding status id: ${item}` },
        };
      }
      ids.push(item);
      continue;
    }
    const query = normalizeStatusKey(String(item));
    const hit = rows.find((row) => normalizeStatusKey(row.name) === query);
    if (!hit) {
      return {
        ok: false,
        body: {
          ok: false,
          code: "invalid_input",
          message: `Unknown finding status name: ${String(item)}`,
        },
      };
    }
    ids.push(hit.id);
  }
  return { ok: true, ids };
}

export const TASK33_TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "generate_report",
    description: `Use when: the user wants to create a report document (executive or technical PDF) (write, needs approval).
Do not use when: they only want finding rows in chat; use get_vulnerabilities.
Example: "generate the executive risk PDF for my assets"`,
    schema: z.object({
      report: z.string().min(1).max(64).optional(),
      type: z.string().min(1).max(64).optional(),
      report_type: z.string().min(1).max(64).optional(),
      format: z.enum(REPORT_FORMATS).optional(),
      asset: z.string().max(2048).optional(),
      tag: z.string().min(1).max(2048).optional(),
      severity: z.array(z.number().int().min(1).max(5)).max(5).optional(),
      status: z
        .union([
          z.array(z.union([z.number().int().min(0).max(8), z.string().min(1).max(64)])).max(9),
          z.number().int().min(0).max(8),
          z.string().min(1).max(64),
        ])
        .optional(),
      date_from: epochMsInputSchema.optional(),
      date_to: epochMsInputSchema.optional(),
      finding: z.string().min(1).max(400).optional(),
      scan_slug: z.string().min(1).max(400).optional(),
      scan_slug_a: z.string().min(1).max(400).optional(),
      scan_slug_b: z.string().min(1).max(400).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const reportRaw =
        (typeof params.report === "string" && params.report.trim()) ||
        (typeof params.type === "string" && params.type.trim()) ||
        (typeof params.report_type === "string" && params.report_type.trim()) ||
        "";
      if (!reportRaw) {
        return { ok: false, code: "invalid_input", message: "report is required." };
      }
      const normalized = normalizeReportId(String(reportRaw));
      if (!normalized.ok) {
        return { ok: false, code: "invalid_input", message: normalized.message };
      }
      const reportId = normalized.id;
      const formatRaw =
        typeof params.format === "string" && params.format.trim()
          ? params.format.trim()
          : defaultFormat(reportId);
      const formatCheck = assertFormatAllowed(reportId, formatRaw);
      if (!formatCheck.ok) {
        return { ok: false, code: "invalid_input", message: formatCheck.message };
      }

      let assetName: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetName = resolved.asset.name;
      }

      let tagName: string | undefined;
      if (typeof params.tag === "string" && params.tag.trim()) {
        tagName = params.tag.trim();
        const listed = await listAssets(client, { tag: tagName, page: 1, per_page: 1 });
        const restricted = restrictedEmpty(listed);
        if (restricted) return restricted;
        if (!listed.success || !listed.data) return toToolError(listed);
        const total = listed.data.count ?? (listed.data.asset || []).length;
        if (total === 0) {
          return {
            ok: false,
            code: "invalid_input",
            message: `Tag "${tagName}" matches no assets.`,
          };
        }
      }

      const statusInput = Array.isArray(params.status)
        ? params.status
        : params.status !== undefined
          ? [params.status]
          : undefined;
      const statusResolved = await resolveStatusList(client, statusInput);
      if (!statusResolved.ok) return statusResolved.body;

      const fromParsed = parseEpochMs(params.date_from, "date_from");
      if (!fromParsed.ok) return { ok: false, code: "invalid_input", message: fromParsed.message };
      const toParsed = parseEpochMs(params.date_to, "date_to");
      if (!toParsed.ok) return { ok: false, code: "invalid_input", message: toParsed.message };
      const dateFrom = fromParsed.ms;
      const dateTo = toParsed.ms;
      if ((dateFrom === undefined) !== (dateTo === undefined)) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Provide both date_from and date_to, or neither.",
        };
      }
      if (dateFrom !== undefined && dateTo !== undefined) {
        if (dateFrom > dateTo) {
          return { ok: false, code: "invalid_input", message: "date_from must be <= date_to." };
        }
        if (dateTo - dateFrom > REPORT_MAX_SPAN_MS) {
          return {
            ok: false,
            code: "invalid_input",
            message: "Date range must be at most 366 days.",
          };
        }
      }

      const filterBits = [
        assetName ? `asset ${assetName}` : null,
        tagName ? `tag ${tagName}` : null,
        Array.isArray(params.severity) && params.severity.length
          ? `severity ${params.severity.join(",")}`
          : null,
        statusResolved.ids.length ? `status ${statusResolved.ids.join(",")}` : null,
        dateFrom !== undefined ? `from ${safeIsoFromEpochMs(dateFrom)}` : null,
        dateTo !== undefined ? `to ${safeIsoFromEpochMs(dateTo)}` : null,
        typeof params.finding === "string" && params.finding.trim()
          ? `finding ${params.finding.trim()}`
          : null,
      ].filter(Boolean);
      const label = REPORT_CATALOG[reportId]!.label;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "generate_report",
            target: { id: reportId, name: `${label} (${formatCheck.format})` },
            params: {
              report: reportId,
              format: formatCheck.format,
              ...(assetName ? { asset: assetName } : {}),
              ...(tagName ? { tag: tagName } : {}),
              ...(Array.isArray(params.severity) ? { severity: params.severity } : {}),
              ...(statusResolved.ids.length ? { status: statusResolved.ids } : {}),
              ...(dateFrom !== undefined ? { date_from: dateFrom } : {}),
              ...(dateTo !== undefined ? { date_to: dateTo } : {}),
              ...(typeof params.finding === "string" && params.finding.trim()
                ? { finding: params.finding.trim() }
                : {}),
              ...(typeof params.scan_slug === "string" && params.scan_slug.trim()
                ? { scan_slug: params.scan_slug.trim() }
                : {}),
              ...(typeof params.scan_slug_a === "string" && params.scan_slug_a.trim()
                ? { scan_slug_a: params.scan_slug_a.trim() }
                : {}),
              ...(typeof params.scan_slug_b === "string" && params.scan_slug_b.trim()
                ? { scan_slug_b: params.scan_slug_b.trim() }
                : {}),
            },
            effect: `Queues ${label} as ${formatCheck.format}${
              filterBits.length ? ` (${filterBits.join("; ")})` : ""
            }. Delivery is by e-mail or the Reports page.`,
          },
          params
        );
      }

      const result = await generateReport(client, {
        report: reportId,
        format: formatCheck.format,
        ...(assetName ? { asset: assetName } : {}),
        ...(tagName ? { tag: tagName } : {}),
        ...(Array.isArray(params.severity) ? { severity: params.severity as number[] } : {}),
        ...(statusResolved.ids.length ? { status: statusResolved.ids } : {}),
        ...(dateFrom !== undefined ? { date_from: dateFrom } : {}),
        ...(dateTo !== undefined ? { date_to: dateTo } : {}),
        ...(typeof params.finding === "string" && params.finding.trim()
          ? { finding: params.finding.trim() }
          : {}),
        ...(typeof params.scan_slug === "string" && params.scan_slug.trim()
          ? { scan_slug: params.scan_slug.trim() }
          : {}),
        ...(typeof params.scan_slug_a === "string" && params.scan_slug_a.trim()
          ? { scan_slug_a: params.scan_slug_a.trim() }
          : {}),
        ...(typeof params.scan_slug_b === "string" && params.scan_slug_b.trim()
          ? { scan_slug_b: params.scan_slug_b.trim() }
          : {}),
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Report ${label} queued as ${formatCheck.format}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "list_security_txt_reports",
    description: `Use when: security.txt findings already collected for the account.
Do not use when: they want a PDF or CSV export; use generate_report.
Example: "list security.txt reports"`,
    schema: z.object({
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      format: z.string().max(16).optional(),
    }),
    handler: async (client, params) => {
      if (typeof params.format === "string" && params.format.trim()) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "format is not supported on list_security_txt_reports; export through generate_report.",
        };
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listSecurityTxtReports(client, { page, per_page });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const rows = Array.isArray(result.data.rows)
        ? result.data.rows
        : Array.isArray(result.data.data)
          ? result.data.data
          : [];
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} security.txt row(s)`,
        formatted:
          `${paging.line}\n` +
          (rows.length
            ? rows
                .map((row) => {
                  const item = row as Record<string, unknown>;
                  return `- ${item.asset ?? item.url ?? "?"}`;
                })
                .join("\n")
            : "No security.txt rows."),
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "delete_tag",
    description: `Use when: the user wants to delete a tag (write, needs approval).
Do not use when: they only want to rename a tag; use rename_tag.
Example: "delete the prod tag"`,
    schema: z.object({
      tag: z.string().min(1).max(2048),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const tag = String(params.tag ?? "").trim();
      if (!tag) return { ok: false, code: "invalid_input", message: "tag is required." };
      const listed = await listAssets(client, { tag, page: 1, per_page: 1 });
      const restricted = restrictedEmpty(listed);
      if (restricted) return restricted;
      if (!listed.success || !listed.data) return toToolError(listed);
      const total = listed.data.count ?? (listed.data.asset || []).length;
      if (total === 0) {
        return {
          ok: false,
          code: "not_found",
          message: `Tag "${tag}" is not used by any asset.`,
        };
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "delete_tag",
            target: { id: tag, name: tag },
            params: { tag, total },
            effect: `Deletes tag "${tag}" used by ${total} asset(s).`,
          },
          params
        );
      }
      const result = await deleteAssetTag(client, tag);
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Tag "${tag}" deleted`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "rename_tag",
    description: `Use when: the user wants to rename a tag (write, needs approval).
Do not use when: they want to delete the tag; use delete_tag.
Example: "rename tag prod to production"`,
    schema: z.object({
      tag: z.string().min(1).max(2048),
      new_name: z.string().min(1).max(2048),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const tag = String(params.tag ?? "").trim();
      const newName = String(params.new_name ?? "").trim();
      if (!tag || !newName) {
        return { ok: false, code: "invalid_input", message: "tag and new_name are required." };
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "rename_tag",
            target: { id: tag, name: `${tag} -> ${newName}` },
            params: { tag, new_name: newName },
            effect: `Renames tag "${tag}" to "${newName}".`,
          },
          params
        );
      }
      const result = await renameAssetTag(client, { tag, new_name: newName });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Tag renamed to "${newName}"`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "update_scan_frequency",
    description: `Use when: the user wants to change scan frequency or first-scan flag of an asset (write, needs approval).
Do not use when: they want category cadence; that is package driven, not interval_days.
Example: "mark example.com as first scan done"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      first_scan: z.boolean(),
      interval_days: z.number().int().optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      if (params.interval_days !== undefined) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "interval_days is not supported; scan cadence is driven by package and categories.",
        };
      }
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const firstScan = Boolean(params.first_scan);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_scan_frequency",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset_id: resolved.asset.id, first_scan: firstScan },
            effect: firstScan
              ? `Marks ${resolved.asset.name} first_scan as true.`
              : `Marks ${resolved.asset.name} first_scan as false.`,
          },
          params
        );
      }
      const result = await updateScanFrequency(client, {
        asset_id: resolved.asset.id,
        asset: resolved.asset.name,
        first_scan: firstScan,
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Scan frequency updated for ${resolved.asset.name}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "set_security_txt_reporting",
    description: `Use when: the user wants to turn security.txt reporting on or off for an asset (write, needs approval).
Do not use when: they want the collected rows; use list_security_txt_reports.
Example: "turn on security.txt reporting for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      enabled: z.boolean(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const enabled = Boolean(params.enabled);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_security_txt_reporting",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset_id: resolved.asset.id, enabled },
            effect: enabled
              ? `Enables security.txt reporting for ${resolved.asset.name}.`
              : `Disables security.txt reporting for ${resolved.asset.name}.`,
          },
          params
        );
      }
      const result = await setSecurityTxtReporting(client, {
        asset_id: resolved.asset.id,
        asset: resolved.asset.name,
        enabled,
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `security.txt reporting ${enabled ? "enabled" : "disabled"} for ${resolved.asset.name}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "get_scan_region",
    description: `Use when: they ask which scan region an asset uses.
Do not use when: they want to change the region; use set_scan_region.
Example: "what scan region is example.com on"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      configured: z.boolean().optional(),
      created: z.string().max(128).optional(),
      created_after: epochMsInputSchema.optional(),
    }),
    handler: async (client, params) => {
      if (
        params.configured !== undefined ||
        params.created_after !== undefined ||
        params.created !== undefined
      ) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "configured, created and created_after are not supported; the region response has no those fields. Provide asset or asset_id.",
        };
      }
      const query = assetQuery(params);
      if (!query) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Provide asset or asset_id. Listing every asset region is not supported.",
        };
      }
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const result = await getScanRegion(client, {
        asset_id: resolved.asset.id,
        asset: resolved.asset.name,
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const row = result.data;
      return createToolResult({
        success: true,
        message: `Scan region for ${resolved.asset.name}: ${row.region ?? "none"}`,
        formatted: `- ${resolved.asset.name}: ${row.region_name ?? row.region ?? "none"} (${row.source ?? "?"})`,
        data: row,
      });
    },
  },
  {
    name: "set_scan_region",
    description: `Use when: the user wants to set the scan region of an asset (write, needs approval).
Do not use when: they only want to read the region; use get_scan_region.
Example: "set scan region eu-frankfurt for example.com"`,
    schema: z.object({
      region: z.string().min(1).max(128),
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      asset_ids: z.array(z.number().int().positive()).max(512).optional(),
      tag: z.string().min(1).max(2048).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const region = String(params.region ?? "").trim();
      if (!region) return { ok: false, code: "invalid_input", message: "region is required." };

      const hasAsset = typeof params.asset === "string" && params.asset.trim();
      const hasAssetId = typeof params.asset_id === "number";
      const hasAssetIds = Array.isArray(params.asset_ids) && params.asset_ids.length > 0;
      const hasTag = typeof params.tag === "string" && params.tag.trim();
      const selectors = [Boolean(hasAsset || hasAssetId), Boolean(hasAssetIds), Boolean(hasTag)].filter(
        Boolean
      ).length;
      if (selectors !== 1) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Send exactly one of asset|asset_id, asset_ids or tag.",
        };
      }

      let assetIds: number[] | undefined;
      let assetName: string | undefined;
      let tag: string | undefined;
      let names: string[] = [];
      let total = 0;

      if (hasTag) {
        tag = String(params.tag).trim();
        const listed = await listAssetsByTagPaged(client, tag);
        if (!listed.ok) return listed.body;
        if (listed.total === 0 || listed.rows.length === 0) {
          return {
            ok: false,
            code: "invalid_input",
            message: `Tag "${tag}" matches no assets.`,
          };
        }
        assetIds = listed.rows.map((row) => row.id);
        names = listed.rows.slice(0, 20).map((row) => row.asset);
        total = listed.total;
      } else if (hasAssetIds) {
        assetIds = params.asset_ids as number[];
        total = assetIds.length;
        names = assetIds.slice(0, 20).map((id) => `#${id}`);
      } else {
        const query = assetQuery(params);
        if (!query) {
          return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
        }
        const resolved = await requireExactAsset(client, query);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
        assetName = resolved.asset.name;
        names = [resolved.asset.name];
        total = 1;
      }

      const previewNames =
        total > names.length
          ? `${names.join(", ")} (and ${total - names.length} more)`
          : names.join(", ");
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_scan_region",
            target: { id: region, name: previewNames || region },
            params: {
              region,
              ...(assetIds ? { asset_ids: assetIds } : {}),
              ...(assetName ? { asset: assetName } : {}),
              ...(tag ? { tag, total } : {}),
              total,
            },
            effect: `Assigns scan region "${region}" to ${total} asset(s): ${previewNames}.`,
          },
          params
        );
      }

      const result = await setScanRegion(client, {
        region,
        ...(assetIds && assetIds.length
          ? { asset_ids: assetIds }
          : assetName
            ? { asset: assetName }
            : {}),
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Scan region "${region}" set for ${total} asset(s)`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "list_ai_generated_scans",
    description: `Use when: they ask for AI or custom scan definitions on the account.
Do not use when: they want to start a named scan; use start_single_scan.
Example: "list AI generated scans pending approval"`,
    schema: z.object({
      status: z.enum(["created", "pending_approval", "approved"]).optional(),
      custom_scan_slug: z.string().min(3).max(100).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      asset: z.string().max(2048).optional(),
      tags: z.array(z.string().min(1).max(2048)).max(50).optional(),
      enabled: z.boolean().optional(),
    }),
    handler: async (client, params) => {
      if (params.asset !== undefined || params.tags !== undefined || params.enabled !== undefined) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "asset, tags and enabled are not supported by list_ai_generated_scans; filter by status only.",
        };
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listAiGeneratedScans(client, {
        ...(typeof params.status === "string" ? { status: params.status } : {}),
        ...(typeof params.custom_scan_slug === "string"
          ? { custom_scan_slug: params.custom_scan_slug }
          : {}),
        page,
        per_page,
      });
      if (!result.success) return toToolError(result);
      const rows = Array.isArray(result.data?.scans) ? result.data!.scans! : [];
      const paging = buildPaging({
        total: result.data?.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} AI-generated scan(s)`,
        formatted:
          `${paging.line}\n` +
          (rows.length
            ? rows
                .map((row) => {
                  const item = row as Record<string, unknown>;
                  return `- ${item.name ?? item.id ?? "?"} (${item.status ?? "?"})`;
                })
                .join("\n")
            : "No AI-generated scans."),
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "get_crawl_diff",
    description: `Use when: they want what changed between two crawls for an asset.
Do not use when: they want a crawler report export; use generate_report.
Example: "diff the last two crawls for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      from: z.string().min(1).max(400).optional(),
      to: z.string().min(1).max(400).optional(),
      metric: z.string().max(64).optional(),
      direction: z.string().max(64).optional(),
    }),
    handler: async (client, params) => {
      if (params.metric !== undefined || params.direction !== undefined) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "metric and direction are not supported; the diff returns only_in_a, only_in_b and both endpoint buckets.",
        };
      }
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;

      const fromSlug =
        typeof params.from === "string" && params.from.trim() ? params.from.trim() : undefined;
      const toSlug =
        typeof params.to === "string" && params.to.trim() ? params.to.trim() : undefined;
      for (const [label, value] of [
        ["from", fromSlug],
        ["to", toSlug],
      ] as const) {
        if (value && looksLikeDateSlug(value)) {
          return {
            ok: false,
            code: "invalid_input",
            message: `${label} must be a crawl slug, not a date.`,
          };
        }
      }

      const result = await getCrawlDiff(client, {
        asset_id: resolved.asset.id,
        asset: resolved.asset.name,
        ...(fromSlug ? { from: fromSlug } : {}),
        ...(toSlug ? { to: toSlug } : {}),
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const data = result.data;
      const onlyA = (data.only_in_a as { count?: number })?.count ?? 0;
      const onlyB = (data.only_in_b as { count?: number })?.count ?? 0;
      const both = (data.both as { count?: number })?.count ?? 0;
      return createToolResult({
        success: true,
        message: `Crawl diff for ${resolved.asset.name}`,
        formatted: [
          `${resolved.asset.name}: ${data.slug_a ?? "?"} -> ${data.slug_b ?? "?"}`,
          `- only in a: ${onlyA}`,
          `- only in b: ${onlyB}`,
          `- both: ${both}`,
        ].join("\n"),
        data,
      });
    },
  },
  {
    name: "list_team_members",
    description: `Use when: they ask who is on the team or pending invitations.
Do not use when: they want to invite someone; use invite_team_member.
Example: "list team members with Start Scan"`,
    schema: z.object({
      search: z.string().min(1).max(300).optional(),
      privilege: z.string().min(1).max(64).optional(),
      order_by: z.enum(["email", "name", "added_at", "status"]).optional().default("added_at"),
      order_type: z.enum(["asc", "desc"]).optional().default("asc"),
      page: z.coerce.number().int().min(1).max(100).optional().default(1),
      per_page: z.coerce.number().int().min(1).max(100).optional().default(20),
      created: z.string().max(128).optional(),
    }),
    handler: async (client, params) => {
      if (typeof params.created === "string" && params.created.trim()) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "created is not supported on list_team_members; filter by search, privilege or order_by instead.",
        };
      }
      let privilege: string | undefined;
      if (typeof params.privilege === "string" && params.privilege.trim()) {
        const mapped = normalizePrivilegeToken(params.privilege.trim());
        if (!mapped) {
          return {
            ok: false,
            code: "invalid_input",
            message: `Unknown privilege: ${params.privilege}`,
          };
        }
        privilege = mapped;
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listTeamMembers(client, {
        ...(typeof params.search === "string" && params.search.trim()
          ? { search: params.search.trim() }
          : {}),
        ...(privilege ? { privilege } : {}),
        order_by: (params.order_by as string) || "added_at",
        order_type: (params.order_type as string) || "asc",
        page,
        per_page,
      });
      if (!result.success) return toToolError(result);
      const rows = Array.isArray(result.data?.members) ? result.data!.members! : [];
      const paging = buildPaging({
        total: result.data?.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} team member(s)`,
        formatted:
          `${paging.line}\n` +
          (rows.length
            ? rows
                .map((row) => {
                  const item = row as Record<string, unknown>;
                  const privs = Array.isArray(item.privileges)
                    ? (item.privileges as string[]).join(", ")
                    : "";
                  return `- ${item.email ?? "?"} (${item.status ?? "?"})${privs ? `: ${privs}` : ""}`;
                })
                .join("\n")
            : "No team members."),
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "invite_team_member",
    description: `Use when: the user wants to invite a new member to the team (write, needs approval).
Do not use when: they want to change an existing member; use update_team_member.
Example: "invite member@example.com with Start Scan"`,
    schema: z.object({
      email: z.string().email().max(300),
      privileges: z.array(z.string().min(1).max(64)).max(20).optional(),
      role: z.string().max(64).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const email = String(params.email ?? "")
        .trim()
        .toLowerCase();
      if (!email) return { ok: false, code: "invalid_input", message: "email is required." };

      let labels: string[] = [];
      if (typeof params.role === "string" && params.role.trim()) {
        const role = params.role.trim().toLowerCase();
        if (role !== "member") {
          return {
            ok: false,
            code: "invalid_input",
            message: 'role is not an API field; only role "member" (no extra privileges) is accepted.',
          };
        }
        if (!Array.isArray(params.privileges) || params.privileges.length === 0) {
          labels = ["View Report"];
        }
      }
      if (Array.isArray(params.privileges) && params.privileges.length > 0) {
        const normalized = normalizePrivilegeList(params.privileges);
        if (!normalized.ok) {
          return { ok: false, code: "invalid_input", message: normalized.message };
        }
        labels = normalized.labels;
      }
      if (labels.length === 0) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Provide privileges, or role member for View Report only.",
        };
      }
      if (labels.includes("Admin")) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "Admin is never granted through invite; the account owner changes it in Team Settings.",
        };
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "invite_team_member",
            target: { id: email, name: email },
            params: { email, privileges: labels },
            effect: `Invites ${email} with privileges: ${labels.join(", ")}.`,
          },
          params
        );
      }
      const result = await inviteTeamMember(client, { email, privileges: labels });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Invitation sent to ${email}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "update_team_member",
    description: `Use when: the user wants to change the privileges of a team member (write, needs approval).
Do not use when: they want to remove the member; use remove_team_member.
Example: "give create_token to member@example.com"`,
    schema: z.object({
      email: z.string().email().max(300),
      privileges: z.array(z.string().min(1).max(64)).max(20).optional(),
      remove_privileges: z.array(z.string().min(1).max(64)).max(20).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const email = String(params.email ?? "")
        .trim()
        .toLowerCase();
      if (!email) return { ok: false, code: "invalid_input", message: "email is required." };
      const hasPriv = Array.isArray(params.privileges) && params.privileges.length > 0;
      const hasRemove =
        Array.isArray(params.remove_privileges) && params.remove_privileges.length > 0;
      if (hasPriv === hasRemove) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Send exactly one of privileges or remove_privileges.",
        };
      }
      let privileges: string[] | undefined;
      let removePrivileges: string[] | undefined;
      if (hasPriv) {
        const normalized = normalizePrivilegeList(params.privileges);
        if (!normalized.ok) {
          return { ok: false, code: "invalid_input", message: normalized.message };
        }
        privileges = normalized.labels;
      } else {
        const normalized = normalizePrivilegeList(params.remove_privileges);
        if (!normalized.ok) {
          return { ok: false, code: "invalid_input", message: normalized.message };
        }
        removePrivileges = normalized.labels;
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_team_member",
            target: { id: email, name: email },
            params: {
              email,
              ...(privileges ? { privileges } : {}),
              ...(removePrivileges ? { remove_privileges: removePrivileges } : {}),
            },
            effect: privileges
              ? `Sets privileges for ${email} to: ${privileges.join(", ")}.`
              : `Removes privileges from ${email}: ${removePrivileges!.join(", ")}.`,
          },
          params
        );
      }
      const result = await updateTeamMember(client, {
        email,
        ...(privileges ? { privileges } : {}),
        ...(removePrivileges ? { remove_privileges: removePrivileges } : {}),
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Team member ${email} updated`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "remove_team_member",
    description: `Use when: the user wants to remove a member from the team (write, needs approval).
Do not use when: they want to change privileges; use update_team_member.
Example: "remove member@example.com from the team"`,
    schema: z.object({
      email: z.string().email().max(300),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const email = String(params.email ?? "")
        .trim()
        .toLowerCase();
      if (!email) return { ok: false, code: "invalid_input", message: "email is required." };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "remove_team_member",
            target: { id: email, name: email },
            params: { email },
            effect: `Removes ${email} from the team.`,
          },
          params
        );
      }
      const result = await removeTeamMember(client, { email });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Removed ${email} from the team`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "list_integrations",
    description: `Use when: they ask which integrations exist or are connected.
Do not use when: they want to change one; use configure_integration.
Example: "list threat intelligence integrations"`,
    schema: z.object({
      category: z.enum(INTEGRATION_CATEGORIES).optional(),
      integration: z.string().min(1).max(128).optional(),
    }),
    handler: async (client, params) => {
      const result = await listIntegrations(client, {
        ...(typeof params.category === "string" ? { category: params.category } : {}),
        ...(typeof params.integration === "string" && params.integration.trim()
          ? { integration: params.integration.trim() }
          : {}),
      });
      if (!result.success) return toToolError(result);
      const rows = Array.isArray(result.data?.integrations) ? result.data!.integrations! : [];
      return createToolResult({
        success: true,
        message: `${rows.length} integration(s)`,
        formatted: rows.length
          ? rows
              .map((row) => {
                const item = row as Record<string, unknown>;
                return `- ${item.slug ?? "?"} (${item.category ?? "?"}) connected=${item.connected ? "yes" : "no"}${
                  item.beta ? " beta" : ""
                }`;
              })
              .join("\n")
          : "No integrations.",
        data: rows,
        total: result.data?.count ?? rows.length,
      });
    },
  },
  {
    name: "configure_integration",
    description: `Use when: the user wants to enable, disable or configure an integration (write, needs approval).
Do not use when: they only want the catalog; use list_integrations.
Example: "disable slack alerts"`,
    schema: z.object({
      integration: z.string().min(1).max(128).optional(),
      category: z.enum(INTEGRATION_CATEGORIES).optional(),
      enabled: z.boolean().optional(),
      min_severity: z.number().int().min(1).max(5).optional(),
      channel: z.string().min(1).max(64).optional(),
      auto_add: z.boolean().optional(),
      tag: z.string().min(1).max(255).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      if ((!params.integration || !String(params.integration).trim()) && params.category) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            "category alone is not a configure call; use list_integrations then pass integration.",
        };
      }
      const integration =
        typeof params.integration === "string" ? params.integration.trim() : "";
      if (!integration) {
        return { ok: false, code: "invalid_input", message: "integration is required." };
      }
      if (params.enabled === undefined) {
        return {
          ok: false,
          code: "invalid_input",
          message: "enabled is required.",
        };
      }
      const enabled = Boolean(params.enabled);
      const payload: Record<string, unknown> = {
        integration,
        enabled,
        ...(typeof params.min_severity === "number" ? { min_severity: params.min_severity } : {}),
        ...(typeof params.channel === "string" && params.channel.trim()
          ? { channel: params.channel.trim() }
          : {}),
        ...(params.auto_add !== undefined ? { auto_add: Boolean(params.auto_add) } : {}),
        ...(typeof params.tag === "string" && params.tag.trim() ? { tag: params.tag.trim() } : {}),
      };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "configure_integration",
            target: { id: integration, name: integration },
            params: payload,
            effect: enabled
              ? `Enables and configures integration ${integration}.`
              : `Disables integration ${integration}.`,
          },
          params
        );
      }
      const result = await configureIntegration(client, payload);
      if (!result.success) {
        const message = result.message || result.error || "";
        if (message.toLowerCase().includes("not_configurable")) {
          const uiPath =
            (result.data as { ui_path?: string } | undefined)?.ui_path || "/integrations";
          return {
            ok: false,
            code: "invalid_input",
            message: `not_configurable: set secrets in the app at ${uiPath}.`,
          };
        }
        return toToolError(result);
      }
      return createToolResult({
        success: true,
        message: `Integration ${integration} ${enabled ? "enabled" : "disabled"}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "update_user_settings",
    description: `Use when: the user wants to change user settings such as theme (write, needs approval).
Do not use when: they want password, email or MFA changes; those are rejected here.
Example: "switch theme to dark"`,
    schema: z.object({
      theme: z.enum(["light", "dark", "system"]).optional(),
      region: z.string().min(1).max(128).optional(),
      alerts: z.record(z.string().max(128), z.boolean()).optional(),
      name: z.string().min(2).max(100).optional(),
      password: z.string().max(2048).optional(),
      email: z.string().max(2048).optional(),
      mfa: z.union([z.boolean(), z.string().max(2048), z.number()]).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      for (const key of ["password", "email", "mfa"] as const) {
        if (params[key] !== undefined) {
          return {
            ok: false,
            code: "invalid_input",
            message: "password, email and mfa cannot be changed through update_user_settings.",
          };
        }
      }
      if (
        params.theme === undefined &&
        params.region === undefined &&
        params.alerts === undefined &&
        params.name === undefined
      ) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Provide at least one of theme, region, alerts or name.",
        };
      }
      if (params.alerts && typeof params.alerts === "object") {
        const unknown = Object.keys(params.alerts as Record<string, unknown>).filter(
          (key) => !USER_ALERT_KEYS.has(key)
        );
        if (unknown.length) {
          return {
            ok: false,
            code: "invalid_input",
            message: `Unknown alert keys: ${unknown.join(", ")}`,
          };
        }
      }
      const payload = {
        ...(params.theme ? { theme: params.theme } : {}),
        ...(typeof params.region === "string" && params.region.trim()
          ? { region: params.region.trim() }
          : {}),
        ...(params.alerts ? { alerts: params.alerts } : {}),
        ...(typeof params.name === "string" && params.name.trim()
          ? { name: params.name.trim() }
          : {}),
      };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_user_settings",
            target: { id: "settings", name: "user settings" },
            params: payload,
            effect: `Updates user settings: ${Object.keys(payload).join(", ")}.`,
          },
          params
        );
      }
      const result = await updateUserSettings(client, payload);
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: "User settings updated",
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "list_api_tokens",
    description: `Use when: they ask which API tokens exist or expire soon.
Do not use when: they want to create one; use create_api_token.
Example: "list active API tokens"`,
    schema: z.object({
      status: z.enum(["active", "expired", "revoked"]).optional(),
      expiring_within_days: z.number().int().min(1).max(3650).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listApiTokens(client, {
        ...(typeof params.status === "string" ? { status: params.status } : {}),
        ...(typeof params.expiring_within_days === "number"
          ? { expiring_within_days: params.expiring_within_days }
          : {}),
        page,
        per_page,
      });
      if (!result.success) return toToolError(result);
      const rows = Array.isArray(result.data?.tokens) ? result.data!.tokens! : [];
      const paging = buildPaging({
        total: result.data?.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} API token(s)`,
        formatted:
          `${paging.line}\n` +
          (rows.length
            ? rows
                .map((row) => {
                  const item = row as Record<string, unknown>;
                  return `- ${item.name ?? "?"} (${item.status ?? "?"}) ${item.masked_token ?? ""}`;
                })
                .join("\n")
            : "No API tokens."),
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "create_api_token",
    description: `Use when: the user wants to create an API token (write, needs approval).
Do not use when: they want to revoke a token; use revoke_api_token.
Example: "create an API token named operator for all assets"`,
    schema: z.object({
      name: z.string().min(3).max(300).optional(),
      scope: z.string().min(1).max(32).optional(),
      assets: z.array(z.string().min(1).max(300)).max(512).optional(),
      tags: z.array(z.string().min(1).max(255)).max(50).optional(),
      expires_at: epochMsInputSchema.optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const name = typeof params.name === "string" ? params.name.trim() : "";
      if (!name) return { ok: false, code: "invalid_input", message: "name is required." };
      const assets = Array.isArray(params.assets)
        ? (params.assets as string[]).map((row) => row.trim()).filter(Boolean)
        : [];
      const tags = Array.isArray(params.tags)
        ? (params.tags as string[]).map((row) => row.trim()).filter(Boolean)
        : [];
      const scopeRaw =
        typeof params.scope === "string" && params.scope.trim()
          ? params.scope.trim()
          : assets.length || tags.length
            ? "assets"
            : "all";
      if (scopeRaw === "read") {
        return {
          ok: false,
          code: "invalid_input",
          message:
            'scope "read" is not supported; tokens are read-only or write by the app toggle. Use scope all or assets.',
        };
      }
      if (scopeRaw !== "all" && scopeRaw !== "assets") {
        return {
          ok: false,
          code: "invalid_input",
          message: 'scope must be "all" or "assets".',
        };
      }
      const expires = parseExpiresAt(params.expires_at);
      if (!expires.ok) return { ok: false, code: "invalid_input", message: expires.message };
      if (scopeRaw === "assets" && assets.length === 0 && tags.length === 0) {
        return {
          ok: false,
          code: "invalid_input",
          message: "scope=assets requires assets or tags.",
        };
      }
      if (scopeRaw === "all" && (assets.length > 0 || tags.length > 0)) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Do not send assets or tags when scope=all.",
        };
      }
      const payload = {
        name,
        scope: scopeRaw,
        ...(assets.length ? { assets } : {}),
        ...(tags.length ? { tags } : {}),
        ...(expires.ms !== undefined ? { expires_at: expires.ms } : {}),
      };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "create_api_token",
            target: { id: name, name },
            params: payload,
            effect: `Creates API token "${name}" with scope ${scopeRaw}. The secret is shown once.`,
          },
          params
        );
      }
      const result = await createApiToken(client, payload);
      if (!result.success) return toToolError(result);
      const raw = (result.data || {}) as Record<string, unknown>;
      const tokenValue = typeof raw.token === "string" ? raw.token : "";
      const masked =
        typeof raw.masked_token === "string"
          ? raw.masked_token
          : tokenValue
            ? `****${tokenValue.slice(-4)}`
            : undefined;
      const safeData = {
        name: typeof raw.name === "string" ? raw.name : name,
        ...(masked ? { masked_token: masked } : {}),
        ...(raw.expires_at !== undefined ? { expires_at: raw.expires_at } : {}),
      };
      return createToolResult({
        success: true,
        message: `API token "${name}" created. Store this token now. It is not shown again.`,
        formatted: tokenValue
          ? `Token: ${tokenValue}\nStore this token now. It is not shown again.`
          : "Token created.",
        data: safeData,
      });
    },
  },
  {
    name: "revoke_api_token",
    description: `Use when: the user wants to revoke an API token (write, needs approval).
Do not use when: they want to create a token; use create_api_token.
Example: "revoke the operator API token"`,
    schema: z.object({
      name: z.string().min(1).max(300).optional(),
      id: z.number().int().optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const hasName = typeof params.name === "string" && params.name.trim();
      const hasId = typeof params.id === "number";
      if (Boolean(hasName) === Boolean(hasId)) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Send exactly one of name or id.",
        };
      }
      const name = hasName ? String(params.name).trim() : undefined;
      const id = hasId ? (params.id as number) : undefined;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "revoke_api_token",
            target: { id: id ?? name!, name: name ?? `token #${id}` },
            params: { ...(name ? { name } : {}), ...(id !== undefined ? { id } : {}) },
            effect: `Revokes API token ${name ?? `#${id}`}.`,
          },
          params
        );
      }
      const result = await revokeApiToken(client, {
        ...(name ? { name } : {}),
        ...(id !== undefined ? { id } : {}),
      });
      if (!result.success) {
        const message = (result.message || result.error || "").toLowerCase();
        if (message.includes("cannot revoke itself") || message.includes("calling token")) {
          return {
            ok: false,
            code: "invalid_input",
            message: result.message || result.error || "The calling token cannot revoke itself.",
          };
        }
        return toToolError(result);
      }
      return createToolResult({
        success: true,
        message: `API token ${name ?? `#${id}`} revoked`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "create_support_ticket",
    description: `Use when: the user wants to open a support ticket (write, needs approval).
Do not use when: they only want finding details; use get_vulnerabilities.
Example: "open a support ticket about finding sqli-1"`,
    schema: z.object({
      title: z.string().min(3).max(200),
      description: z.string().min(10).max(2048),
      finding: z.string().min(1).max(400).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const title = String(params.title ?? "").trim();
      const description = String(params.description ?? "").trim();
      if (!title || !description) {
        return {
          ok: false,
          code: "invalid_input",
          message: "title and description are required.",
        };
      }
      const finding =
        typeof params.finding === "string" && params.finding.trim()
          ? params.finding.trim()
          : undefined;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "create_support_ticket",
            target: { id: finding ?? title, name: title },
            params: { title, description, ...(finding ? { finding } : {}) },
            effect: finding
              ? `Creates a support ticket "${title}" linked to finding ${finding}.`
              : `Creates a support ticket "${title}".`,
          },
          params
        );
      }
      const result = await createSupportTicket(client, {
        title,
        description,
        ...(finding ? { finding } : {}),
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Support ticket created: ${title}`,
        data: result.data ?? { ok: true },
      });
    },
  },
];
