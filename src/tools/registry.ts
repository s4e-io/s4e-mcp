/**
 * Tool Registry - Central tool definitions
 * Used by the HTTP entry point (src/http.ts).
 */

import { z } from "zod";
import { createHash } from "node:crypto";
import { S4EClient } from "../core/client.js";
import { APP_ORIGIN } from "../core/config.js";
import { createToolResult } from "../core/index.js";
import { clientAssetCatalog } from "../core/resolve-client.js";
import { levenshtein, resolveAsset } from "../core/resolve.js";
import { assetQuery, requireAssetId, requireExactAsset, resolveQueries } from "./asset-gate.js";
import { restrictedEmpty, toToolError } from "./errors.js";
import { explainOwnership, ownershipMessage } from "./ownership.js";
import { buildPaging } from "./paging.js";
import { APPROVAL_LINE, isConfirmed, needsApproval } from "./approval.js";
import {
  // User tools
  verifyToken,
  getUserInfo,
  getPackageInfo,
  // Help tools
  getHelp,
  listTopics,
  resolveTopic,
  // Scan tools
  startFullScan,
  startLightScan,
  startCrawlerScan,
  startSingleScan,
  listScans,
  formatScanList,
  getScanActivityLogs,
  SCAN_CATEGORY_SLUGS,
  ScanCategory,
  // Asset tools
  listAssets,
  getAssetDetail,
  addAssets,
  checkAssetOwnership,
  checkAssetType,
  getTagsWithAssetIds,
  assignAssetTag,
  unassignAssetTag,
  updateAssetScanCategories,
  updateAssetDescription,
  changePremiumStatus,
  deleteAssets,
  formatAssetList,
  QUERY_FIELD_HINT,
  ASSET_DESCRIPTION_MIN_LENGTH,
  ASSET_DESCRIPTION_MAX_LENGTH,
  // Risk tools
  getAssetRiskScoreV2,
  listRiskyAssets,
  AssetRiskItem,
  // Crawler tools
  getCrawlerSettings,
  addExcludedUrls,
  addIncludedUrls,
  updateCrawlerHeader,
  formatCrawlerSettings,
  // Report tools
  getVulnerabilities,
  getFindingOutput,
  getSeveritySummary,
  exportReportBinary,
  getReportHistory,
  listFindingStatuses,
  updateFindingStatus,
  formatVulnerabilityList,
  formatSeveritySummary,
  Severity,
  ReportStatus,
  // Dashboard tools
  getScanHistoryGroup,
  getScanHistorySingle,
  getCrawlerHistory,
  getOpenPorts,
  getUserRiskScore,
  getMonthlyTotalStats,
  getScanTerminal,
  getTimelineList,
  getActiveTimeline,
  isPortChangeEvent,
  resolveTimelineWindow,
  formatGroupScanHistory,
  formatOpenPorts,
  formatSecuritySummary,
  GROUP_SCAN_STATUS_LABELS,
  SEVERITY_LABELS,
  listCrawledUrls,
  getExtensionSurfaceStats,
  getMonthlyTotalUrl,
  getMonthlyUniqueRequest,
  HTTP_METHODS,
  listThreatIntelligence,
  compactThreatRows,
  THREAT_INTELLIGENCE_SLUGS,
  // Action tools
  listActionsCatalog,
  listMyActions,
  assignAction,
  triggerAction,
  deleteAction,
  updateAction,
  getActionOutput,
  listActionRuns,
  formatActionCatalog,
  formatMyActions,
  formatActionRuns,
  normalizeSuggestedCustomParameters,
  validateActionCustomParameters,
  maskCustomParametersForPreview,
  requireExactCatalogAction,
  requireExactAssignedOrCatalogAction,
  ACTION_STATUS_LABELS,
  ACTION_OUTPUT_STATUS_LABELS,
  listServices,
  countServicesByPort,
  countServicesByProtocol,
  setServiceScanEnabled,
  formatServiceList,
  formatPortCounts,
  formatProtocolCounts,
  getTechnologies,
  getTechnologyAssets,
  getTechnologyCves,
} from "./index.js";
import { groupFindingRows } from "./findings-group.js";
import type { AssetRiskDetail } from "./index.js";
import { OPS_TOOL_DEFINITIONS } from "./ops-tools.js";
import { TASK31_TOOL_DEFINITIONS } from "./task31-tools.js";
import { TASK33_TOOL_DEFINITIONS } from "./task33-tools.js";
import { TASK39_TOOL_DEFINITIONS } from "./task39-tools.js";
import { AI_ANALYSIS_TOOL_DEFINITIONS } from "./ai-analysis-tools.js";

// Tool definition type
export interface ToolDefinition {
  name: string;
  description: string;
  schema: z.ZodObject<z.ZodRawShape>;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
}

// Risk Score interpretation
// High score = Secure (good), Low score = Risky (bad)
// 100 = Most secure, 0 = Not yet scanned, 1-39 = Critical risk
interface RiskInterpretation {
  level: string;
  emoji: string;
  description: string;
  color: "green" | "yellow" | "orange" | "red" | "gray";
}

function buildRiskAnalysis(riskItem?: AssetRiskItem | null) {
  const riskScore = riskItem?.risk_score ?? 0;
  const riskInterpretation = interpretRiskScore(riskScore);
  const params = riskItem?.parameters;

  return {
    score: riskScore,
    interpretation: `${riskInterpretation.emoji} ${riskInterpretation.level}`,
    description: riskInterpretation.description,
    calculated_at: riskItem?.calculated_at ?? null,
    severities: params
      ? {
          critical: params.critical_count ?? 0,
          high: params.high_count ?? 0,
          medium: params.medium_count ?? 0,
          low: params.low_count ?? 0,
          info: params.info_count ?? 0,
        }
      : null,
    parameters: params ?? null,
    note: "High score = Secure (100 is best), Low score = Risky (closer to 0 is worse)",
  };
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** `days` to an epoch ms start bound for /report/list and /report/export. */
function startedAtFromDays(days: unknown): number | undefined {
  return typeof days === "number" && days > 0 ? Date.now() - days * DAY_MS : undefined;
}

const TOKEN_SCOPE_KEYS = ["scope", "asset_ids", "expires_at", "permissions"] as const;

function tokenScopeFields(data: unknown): Record<string, unknown> {
  if (!data || typeof data !== "object") return {};
  const source = data as Record<string, unknown>;
  const fields: Record<string, unknown> = {};
  for (const key of TOKEN_SCOPE_KEYS) {
    if (source[key] !== undefined) fields[key] = source[key];
  }
  return fields;
}

function tokenScopeLines(data: unknown): string[] {
  if (!data || typeof data !== "object") return [];
  const source = data as Record<string, unknown>;
  const lines: string[] = [];
  if (typeof source.scope === "string") {
    if (source.scope === "all") lines.push("Scope: all");
    else if (source.scope === "assets") {
      const count = Array.isArray(source.asset_ids) ? source.asset_ids.length : 0;
      lines.push(`Scope: ${count} assets`);
    } else if (source.scope === "restricted_empty") {
      lines.push("Scope: restricted, mapped assets are gone");
    } else lines.push(`Scope: ${source.scope}`);
  }
  if (source.expires_at !== undefined) {
    lines.push(
      source.expires_at === null
        ? "Expires: never"
        : `Expires: ${new Date(source.expires_at as number).toISOString()}`
    );
  }
  if (source.permissions && typeof source.permissions === "object") {
    const granted = Object.entries(source.permissions as Record<string, unknown>)
      .filter(([, value]) => value === true)
      .map(([key]) => key);
    if (granted.length > 0) lines.push(`Permissions: ${granted.join(", ")}`);
  }
  return lines;
}

// The core API answers a started scan with {slug}: the scan_output / scan_group_output slug.
// Older fixtures used scan_id, so both are read.
function startedScanSlug(data: { slug?: unknown; scan_id?: unknown } | undefined): string | undefined {
  const value = data?.slug ?? data?.scan_id;
  if (value === undefined || value === null || value === "None") return undefined;
  return String(value);
}

function normalizeCveCode(raw: string): string | null {
  // Accept the usual spoken or typed variants: "cve 2024 3094", "2024-3094", "CVE_2024_3094".
  const match = /^(?:CVE)?[\s_-]*(\d{4})[\s_-]+(\d{4,})$/.exec(raw.trim().toUpperCase());
  return match ? `CVE-${match[1]}-${match[2]}` : null;
}

function tagCandidates(tags: Array<{ id?: number; name?: string }>, query: string) {
  const needle = query.trim().toLowerCase();
  return tags
    .map((tag) => {
      const name = String(tag.name ?? "");
      const lower = name.toLowerCase();
      return {
        id: Number(tag.id ?? 0),
        name,
        score: lower.includes(needle) ? 0 : levenshtein(needle, lower),
      };
    })
    .filter((row) => row.name)
    .sort((left, right) => left.score - right.score || left.name.localeCompare(right.name))
    .slice(0, 5)
    .map((row) => ({ id: row.id, name: row.name, type: "tag" }));
}

interface FindingStatusRow {
  id: number;
  name: string;
}

function normalizeStatusName(value: string): string {
  return value.toLowerCase().replace(/[\s_-]+/g, "");
}

function parseFindingStatuses(data: unknown): FindingStatusRow[] {
  if (!data || typeof data !== "object") return [];
  const source = data as Record<string, unknown>;
  const rows = [source.statuses, source.data, source.value].find(Array.isArray) as
    | unknown[]
    | undefined;
  if (!rows) return [];
  return rows
    .map((row) => ({
      id: Number((row as { id?: unknown }).id),
      name: String((row as { name?: unknown }).name ?? ""),
    }))
    .filter((row) => Number.isInteger(row.id) && row.name.trim().length > 0);
}

function resolveFindingStatus(
  statuses: FindingStatusRow[],
  statusInput: number | string
): { ok: true; id: number; name: string } | { ok: false; message: string } {
  if (typeof statusInput === "number") {
    const hit = statuses.find((row) => row.id === statusInput);
    if (hit) return { ok: true, id: hit.id, name: hit.name };
    return { ok: false, message: `Unknown finding status id: ${statusInput}` };
  }
  const query = normalizeStatusName(statusInput);
  const hit = statuses.find((row) => normalizeStatusName(row.name) === query);
  if (hit) return { ok: true, id: hit.id, name: hit.name };
  return { ok: false, message: `Unknown finding status name: ${statusInput}` };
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

/**
 * The path probe scan is hidden from the scan list (the web app has no field for its path list), so
 * resolveScan cannot find it. It is addressed by its exact slug only.
 */
export const PATH_PROBE_SLUG = "path-probe-scanner";
const MAX_PROBE_PATHS = 50;

const PATH_QUESTION =
  /(^|\s)\/[\w.~-]|\.(env|git|zip|sql|bak|log|ds_store)\b|\b(backup|dump|dotfile|exposed files?|sensitive files?|config file|git folder)\b/i;

async function resolveScan(client: S4EClient, query: string): Promise<ScanResolveResult> {
  const trimmed = query.trim();
  if (!trimmed) return { kind: "invalid_input", message: "Scan query is empty." };

  const searched = await listScans(client, { query: trimmed, page: 1, per_page: 100 });
  if (!searched.success || !searched.data) return { kind: "not_found" };
  const searchedRows = (searched.data.scans || searched.data.data || []) as Array<Record<string, unknown>>;
  const early = scanCandidates(searchedRows, trimmed);
  if (early.kind === "exact") return early;

  const full = await listScans(client, { page: 1, per_page: 100 });
  if (!full.success || !full.data) return early.kind === "similar" ? early : { kind: "not_found" };
  const fullRows = (full.data.scans || full.data.data || []) as Array<Record<string, unknown>>;
  return scanCandidates(fullRows, trimmed);
}

async function fetchRiskScoresByAssetIds(
  client: S4EClient,
  assetIds: number[]
): Promise<Map<number, AssetRiskItem>> {
  const riskMap = new Map<number, AssetRiskItem>();
  if (assetIds.length === 0) return riskMap;

  const result = await getAssetRiskScoreV2(client, {
    asset_ids: assetIds,
    per_page: Math.min(assetIds.length, 50),
    page: 1,
    order_by: "calculated_at",
    order_type: "desc",
    if_unique: true,
  });

  if (result.success && result.data?.asset_risk) {
    for (const item of result.data.asset_risk) {
      riskMap.set(item.asset_id, item);
    }
  }

  return riskMap;
}

function interpretRiskScore(score: number): RiskInterpretation {
  if (score === 0) {
    return {
      level: "Not Scanned",
      emoji: "⚪",
      description: "No security scan has been performed yet",
      color: "gray",
    };
  }
  if (score >= 80) {
    return {
      level: "Low Risk",
      emoji: "🟢",
      description: "Security posture is good - No critical vulnerabilities",
      color: "green",
    };
  }
  if (score >= 60) {
    return {
      level: "Medium Risk",
      emoji: "🟡",
      description: "Some improvements recommended",
      color: "yellow",
    };
  }
  if (score >= 40) {
    return {
      level: "High Risk",
      emoji: "🟠",
      description: "Attention needed - Security vulnerabilities present",
      color: "orange",
    };
  }
  return {
    level: "Critical Risk",
    emoji: "🔴",
    description: "Urgent action required - Serious security vulnerabilities detected",
    color: "red",
  };
}

// ============================================
// Tool Definitions
// ============================================

export const TOOL_DEFINITIONS: ToolDefinition[] = [
  // ==================== USER TOOLS ====================
  {
    name: "verify_token",
    description: `Use when: the user asks whether their S4E API token works.
Do not use when: they want account data; use get_user_info for that.
Example: "is my token valid?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await verifyToken(client);
      if (result.success && result.data) {
        const lines = tokenScopeLines(result.data);
        return createToolResult({
          success: true,
          message: "Token is valid",
          user: result.data,
          ...tokenScopeFields(result.data),
          ...(lines.length > 0 ? { formatted: lines.join("\n") } : {}),
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "get_user_info",
    description: `Use when: the user asks which account or user this token belongs to.
Do not use when: they ask about plan or quota; use get_package_info.
Example: "which account is this?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getUserInfo(client);
      if (!result.success) return toToolError(result);
      const lines = tokenScopeLines(result.data);
      return createToolResult({
        ...result,
        ...tokenScopeFields(result.data),
        ...(lines.length > 0 ? { formatted: lines.join("\n") } : {}),
      });
    },
  },

  // ==================== HELP TOOLS ====================
  {
    name: "get_help",
    description: `Use when: the user asks what S4E can do, how a feature works, or which help topics exist.
Do not use when: they want live account data, findings, or a scan.
Example: "how do I start a scan?" (topic "list" lists topics)`,
    schema: z.object({
      topic: z.string().max(2048).optional().default("overview").describe("Help topic"),
    }),
    handler: async (_client, params) => {
      const requested = (params.topic as string) || "overview";
      if (requested === "list") {
        return createToolResult({ success: true, topics: listTopics() });
      }
      const topic = resolveTopic(requested);
      if (!topic) {
        return {
          ok: false,
          code: "not_found",
          message: `Topic "${requested}" not found. Use topic "list" to see the topics.`,
        };
      }
      const helpText = getHelp(topic);
      return createToolResult({
        success: true,
        topic,
        text: helpText,
      });
    },
  },

  // ==================== SCAN TOOLS ====================
  {
    name: "start_full_scan",
    description: `Use when: the user wants to start a full scan on an asset (write, needs approval).
Do not use when: the name is ambiguous, or the user did not approve.
Example: "start a full scan on example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain or IP (e.g. example.com). Server resolves to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips lookup."),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "start_full_scan",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset: resolved.asset.name },
            effect: "Starts a full scan on 1 asset.",
          },
          params
        );
      }
      const result = await startFullScan(client, { assetId: resolved.asset.id });
      if ("ok" in result) return result;
      if (result.success && result.data) {
        const scanId = startedScanSlug(result.data);
        return createToolResult({
          success: true,
          message: `Full scan started: ${resolved.asset.name}${scanId ? `. Scan slug: ${scanId}` : ""}`,
          data: { ...result.data, ...(scanId ? { slug: scanId } : {}), asset: resolved.asset.name, scan_type: "full" },
          info: {
            scan_type: "Full Scan",
            description: "Comprehensive security scan with 10,000+ vulnerability checks",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/group-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "start_light_scan",
    description: `Use when: the user wants to start a light scan on an asset (write, needs approval).
Do not use when: the name is ambiguous, or the user did not approve.
Example: "run a light scan on example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain or IP (e.g. example.com). Server resolves to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips lookup."),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "start_light_scan",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset: resolved.asset.name },
            effect: "Starts a light scan on 1 asset.",
          },
          params
        );
      }
      const result = await startLightScan(client, { assetId: resolved.asset.id });
      if ("ok" in result) return result;
      if (result.success && result.data) {
        const scanId = startedScanSlug(result.data);
        return createToolResult({
          success: true,
          message: `Light scan started: ${resolved.asset.name}${scanId ? `. Scan slug: ${scanId}` : ""}`,
          data: { ...result.data, ...(scanId ? { slug: scanId } : {}), asset: resolved.asset.name, scan_type: "light" },
          info: {
            scan_type: "Light Scan",
            description: "Quick scan with basic security checks",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/group-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "start_crawler_scan",
    description: `Use when: the user wants to crawl an asset to map its URLs (write, needs approval).
Do not use when: they want security tests; a crawler only maps URLs.
Example: "crawl example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain to crawl (e.g. example.com). Server will resolve to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips the lookup step — use when you already know it."),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "start_crawler_scan",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset: resolved.asset.name },
            effect: "Starts a crawler scan on 1 asset.",
          },
          params
        );
      }
      const result = await startCrawlerScan(client, { assetId: resolved.asset.id });
      if ("ok" in result) return result;
      if (result.success && result.data) {
        const scanId = startedScanSlug(result.data);
        return createToolResult({
          success: true,
          message: `Crawler scan started: ${resolved.asset.name}${scanId ? `. Scan slug: ${scanId}` : ""}`,
          data: { ...result.data, ...(scanId ? { slug: scanId } : {}), asset: resolved.asset.name, scan_type: "crawler" },
          info: {
            scan_type: "Crawler Scan",
            description: "URL discovery scan that maps site structure",
            note: "This scan does NOT perform security tests",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/crawl-only/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "check_capability",
    description: `Use when: asks if S4E can scan an issue or find files like /backup.zip (path-probe-scanner).
Do not use when: it is a product question; this only searches the scan catalog.
Example: "can S4E scan for SQL injection?"`,
    schema: z.object({
      query: z.string().max(2048).describe("Security feature to search for (e.g. 'sql injection', 'xss', 'ssl certificate', 'cve')"),
    }),
    handler: async (client, params) => {
      const query = params.query as string;

      // A question about files or paths ("is there a /backup.zip") is answered by the path probe scan. It is
      // hidden from the scan list, so the catalog search below would never find it.
      if (PATH_QUESTION.test(query)) {
        const row = { slug: PATH_PROBE_SLUG, name: "Path Probe Scanner", category: "file-exposure", matched_checks: 1 };
        return createToolResult({
          success: true,
          message: `Yes! S4E can check whether the files or paths in "${query}" exist (path-probe-scanner)`,
          answer: `✅ S4E supports this feature!`,
          found_scans: [row],
          formatted: `# Can S4E Check "${query}"?\n\n✅ **YES!** Path Probe Scanner asks whether the paths you name exist and look like the file they promise.\n\n- **${row.name}**\n  Slug: \`${row.slug}\``,
          info: {
            how_to_use: `Use start_single_scan with slug path-probe-scanner and the paths (1 to ${MAX_PROBE_PATHS}) the user named`,
            example: `start_single_scan(asset: "example.com", slug: "${PATH_PROBE_SLUG}", paths: ["/backup.zip", "/.env"])`,
          },
        });
      }

      // Try different search terms
      const searchTerms = [query];

      // Common mappings
      const mappings: Record<string, string[]> = {
        "sql": ["sql", "injection", "sqli"],
        "xss": ["xss", "cross-site", "script"],
        "ssl": ["ssl", "tls", "certificate", "https"],
        "dns": ["dns", "record", "zone"],
        "subdomain": ["subdomain", "dns", "enumeration"],
        "port": ["port", "network", "tcp", "udp"],
        "cve": ["cve"],
        "log4j": ["log4j", "cve-2021-44228"],
        "rce": ["rce", "remote", "command", "execution"],
        "lfi": ["lfi", "local", "file", "inclusion"],
        "ssrf": ["ssrf", "server-side", "request"],
        "xxe": ["xxe", "xml", "entity"],
        "csrf": ["csrf", "cross-site", "request", "forgery"],
      };

      // Add matching mappings
      for (const [key, values] of Object.entries(mappings)) {
        if (query.toLowerCase().includes(key)) {
          searchTerms.push(...values);
        }
      }

      // Run all searches and merge results
      const allScans: Array<Record<string, unknown>> = [];
      const seenSlugs = new Set<string>();

      for (const term of [...new Set(searchTerms)].slice(0, 3)) {
        const result = await listScans(client, { query: term, per_page: 10 });
        if (result.success && result.data) {
          const scans = result.data.scans || result.data.data || [];
          for (const scan of scans) {
            if (!seenSlugs.has(scan.slug)) {
              seenSlugs.add(scan.slug);
              allScans.push(scan);
            }
          }
        }
      }

      if (allScans.length > 0) {
        const compactScans = allScans.slice(0, 10).map((scan) => {
          const protocolIds = Array.isArray(scan.protocol_ids) ? scan.protocol_ids : [];
          const matchedChecks =
            typeof scan.matched_checks === "number"
              ? scan.matched_checks
              : protocolIds.length;
          return {
            slug: String(scan.slug ?? ""),
            name: String(scan.name ?? scan.slug ?? ""),
            category: String(scan.scan_category_slug ?? scan.category ?? ""),
            matched_checks: matchedChecks,
          };
        });
        const scanList = compactScans
          .map((scan) => `- **${scan.name}**\n  Slug: \`${scan.slug}\` | Category: ${scan.category || "unknown"} | Matched checks: ${scan.matched_checks}`)
          .join("\n");

        return createToolResult({
          success: true,
          message: `Yes! S4E can perform ${allScans.length} different checks related to "${query}"`,
          answer: `✅ S4E supports this feature!`,
          found_scans: compactScans,
          formatted: `# Can S4E Check "${query}"?\n\n✅ **YES!** ${allScans.length} related scan(s) found:\n\n${scanList}`,
          info: {
            how_to_use: `To start one of these scans, use the start_single_scan tool`,
            example: `start_single_scan(asset: "example.com", slug: "${compactScans[0].slug}")`,
          },
        });
      }

      // Try category-based search
      const categories: ScanCategory[] = [
        "dns-controls", "ssl-controls", "web-vulnerabilities",
        "network-vulnerabilities", "misconfiguration"
      ];

      let categoryMatch = null;
      if (query.toLowerCase().includes("dns")) categoryMatch = "dns-controls";
      else if (query.toLowerCase().includes("ssl") || query.toLowerCase().includes("tls")) categoryMatch = "ssl-controls";
      else if (query.toLowerCase().includes("web")) categoryMatch = "web-vulnerabilities";
      else if (query.toLowerCase().includes("network") || query.toLowerCase().includes("port")) categoryMatch = "network-vulnerabilities";

      if (categoryMatch) {
        const categoryResult = await listScans(client, { scan_category_slug: categoryMatch as ScanCategory, per_page: 5 });
        if (categoryResult.success && categoryResult.data) {
          const scans = categoryResult.data.scans || categoryResult.data.data || [];
          if (scans.length > 0) {
            const compactScans = scans.slice(0, 5).map((scan) => ({
              slug: String(scan.slug ?? ""),
              name: String(scan.name ?? scan.slug ?? ""),
              category: String(scan.scan_category_slug ?? scan.category ?? ""),
              matched_checks: Array.isArray(scan.protocol_ids) ? scan.protocol_ids.length : 0,
            }));
            return createToolResult({
              success: true,
              message: `No direct results for "${query}" but related scans found in "${categoryMatch}" category`,
              answer: `🔍 No direct match, but a related category was found`,
              found_scans: compactScans,
              info: {
                category: categoryMatch,
                suggestion: "Try a more specific term or use list_scans to see all scans",
              },
            });
          }
        }
      }

      return createToolResult({
        success: true,
        message: `No scan matched "${query}" in the scan catalog`,
        data: { checks: [] },
      });
    },
  },
  {
    name: "list_scans",
    description: `Use when: the user wants available scan types or a slug for one check.
Do not use when: they want to start a scan or test one asset now.
Example: "list the DNS scans"`,
    schema: z.object({
      query: z.string().max(2048).optional().describe("Search text (e.g. 'cve', 'sql', 'xss')"),
      category: z.string().max(2048).optional().describe("Category filter (e.g. 'dns-controls')"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
    }),
    handler: async (client, params) => {
      const query = params.query as string | undefined;
      const category = params.category as ScanCategory | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;

      const result = await listScans(client, {
        query,
        scan_category_slug: category,
        page,
        per_page,
      });

      if (result.success && result.data) {
        const scans = result.data.scans || result.data.data || [];
        const paging = buildPaging({
          total: result.data.total_count ?? scans.length,
          page,
          perPage: per_page,
          shown: scans.length,
        });
        return createToolResult({
          success: true,
          message: `${scans.length} scan type(s) found`,
          formatted: `${paging.line}\n${formatScanList(scans)}`,
          data: scans,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            total_count: result.data.total_count,
            categories: [
              "dns-controls", "ssl-controls", "misconfiguration",
              "network-vulnerabilities", "web-vulnerabilities",
              "information-scans", "exposed-panels", "ai-generated"
            ],
            usage: "To start a specific scan, use the start_single_scan tool",
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "start_single_scan",
    description: `Use when: running one named scan, or checking files like /backup.zip (path-probe-scanner) (write, needs approval).
Do not use when: they want a full, light, or crawler scan.
Example: "run txt-record-lookup on example.com"`,
    schema: z.object({
      asset: z.string().max(2048).describe("Domain, IP, or asset id"),
      slug: z.string().max(2048).describe("Scan slug (e.g. txt-record-lookup)"),
      port: z.number().int().min(1).max(65535).optional().describe("Port number (optional)"),
      paths: z
        .array(z.string().min(1).max(200).regex(/^\//, "each path must start with /"))
        .min(1)
        .max(MAX_PROBE_PATHS)
        .optional()
        .describe(
          `Only for slug path-probe-scanner: the paths to ask about, 1 to ${MAX_PROBE_PATHS}, e.g. ["/backup.zip", "/.env"]. Use only paths the user named.`
        ),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const paths = params.paths as string[] | undefined;
      const wantsPathProbe = String(params.slug ?? "").trim() === PATH_PROBE_SLUG;
      if (wantsPathProbe && !paths) {
        return {
          ok: false,
          code: "invalid_input",
          message: `${PATH_PROBE_SLUG} needs a paths list (1 to ${MAX_PROBE_PATHS} paths such as /backup.zip). Ask the user which paths to check.`,
        };
      }
      if (!wantsPathProbe && paths) {
        return { ok: false, code: "invalid_input", message: `paths is only supported for the ${PATH_PROBE_SLUG} scan.` };
      }
      const resolvedScan: ScanResolveResult = wantsPathProbe
        ? { kind: "exact", scan: { slug: PATH_PROBE_SLUG, name: "Path Probe Scanner" } }
        : await resolveScan(client, String(params.slug ?? ""));
      if (resolvedScan.kind === "invalid_input") {
        return { ok: false, code: "invalid_input", message: resolvedScan.message };
      }
      if (resolvedScan.kind === "not_found") {
        return { ok: false, code: "not_found", message: `No scan matches "${String(params.slug ?? "")}".` };
      }
      if (resolvedScan.kind === "similar") {
        return {
          ok: false,
          code: "ambiguous",
          message: "More than one scan matches. Ask the user which slug to run.",
          candidates: resolvedScan.candidates,
        };
      }
      const slug = resolvedScan.scan.slug;
      const port = params.port as number | undefined;
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      const asset = resolved.asset.name;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "start_single_scan",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset, slug, ...(port !== undefined ? { port } : {}), ...(paths ? { paths } : {}) },
            effect: paths
              ? `Starts a ${slug} single scan on 1 asset that asks whether ${paths.length} path${paths.length === 1 ? "" : "s"} exist: ${paths.join(", ")}.`
              : `Starts a ${slug} single scan on 1 asset.`,
          },
          params
        );
      }

      const result = await startSingleScan(client, {
        asset,
        slug,
        ...(port ? { port } : {}),
        ...(paths ? { paths } : {}),
      });

      if (result.success && result.data) {
        const scanId = startedScanSlug(result.data);
        return createToolResult({
          success: true,
          message: `Single scan started: ${slug} -> ${asset}${paths ? ` (${paths.length} path${paths.length === 1 ? "" : "s"})` : ""}${scanId ? `. Scan slug: ${scanId} (scan: ${slug})` : ""}`,
          data: { ...result.data, ...(scanId ? { slug: scanId } : {}), scan: slug, asset, ...(port ? { port } : {}), ...(paths ? { paths } : {}) },
          info: {
            scan_type: "Single Scan",
            scan_slug: slug,
            asset,
            scan_result_url: scanId ? `${APP_ORIGIN}/result/single-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "find_scan",
    description: `Use when: the scan name or slug is loose, partial, or uncertain.
Do not use when: you must start a scan; resolve first then call start_single_scan.
Example: "find a scan for dns"`,
    schema: z.object({
      query: z.string().max(2048).describe("Scan slug, keyword, or name"),
    }),
    handler: async (client, params) => {
      const resolved = await resolveScan(client, String(params.query ?? ""));
      if (resolved.kind === "invalid_input") {
        return { ok: false, code: "invalid_input", message: resolved.message };
      }
      if (resolved.kind === "not_found") {
        return { ok: false, code: "not_found", message: `No scan matches "${String(params.query ?? "")}".` };
      }
      if (resolved.kind === "similar") {
        return {
          ok: true,
          data: {
            kind: "similar",
            candidates: resolved.candidates,
          },
        };
      }
      return {
        ok: true,
        data: {
          kind: "exact",
          scan: resolved.scan,
        },
      };
    },
  },

  {
    name: "request_custom_scan",
    description: `Use when: the user describes a condition, alarm, script, or monitoring need that no existing tool covers.
Do not use when: create_ai_scan fits, or a built-in scan covers it; use those instead.
Example: "alert me if backup.zip appears on my site"`,
    schema: z.object({
      description: z.string().max(2048).describe("What the custom scan should check"),
    }),
    handler: async (_client, params) => {
      const description = typeof params.description === "string" ? params.description : "";
      return {
        ok: false,
        code: "handoff",
        message: `The operator cannot author custom scans. Create "${description}" in the custom scan builder.`,
        next: { kind: "custom_scan_builder", url: `${APP_ORIGIN}/scans/custom` },
      };
    },
  },

  // ==================== ASSET TOOLS ====================
  {
    name: "find_assets",
    description: `Use when: one asset name or id (loose, mistyped, www, https): does it exist, is it registered or mine.
Do not use when: a similar result must be picked; return candidates and ask.
Example: "do I have an asset like example.com?"`,
    schema: z.object({
      query: z.string().max(2048).describe("Asset id, domain, or partial name"),
    }),
    handler: async (client, params) => {
      const query = typeof params.query === "string" ? params.query : "";
      const resolved = await resolveAsset(clientAssetCatalog(client), query);
      if (resolved.kind === "exact" || resolved.kind === "similar") {
        return { ok: true, data: resolved };
      }
      if (resolved.kind === "not_found") {
        return {
          ok: false,
          code: "not_found",
          message: `No asset matches "${query}".`,
        };
      }
      if (resolved.kind === "forbidden") {
        return { ok: false, code: "forbidden", message: resolved.message };
      }
      return { ok: false, code: "invalid_input", message: resolved.message };
    },
  },
  {
    name: "list_assets",
    description: `Use when: the user asks what assets they have.
Do not use when: they named one site; use find_assets or get_asset_detail.
Example: "list my assets"`,
    schema: z.object({
      search: z.string().max(2048).optional().describe("Search text"),
      verified: z.boolean().optional().describe("Only verified assets"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
    }),
    handler: async (client, params) => {
      const search = params.search as string | undefined;
      const verified = params.verified as boolean | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;

      const result = await listAssets(client, {
        page,
        per_page,
        ...(search ? { search_text: search } : {}),
        ...(verified !== undefined ? { if_verified: verified } : {}),
      });

      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }

      if (result.success && result.data) {
        const assets = result.data.asset || [];
        const assetIds = assets.map((a: { id: number }) => a.id);
        const riskMap = await fetchRiskScoresByAssetIds(client, assetIds);
        const compact = assets.map((row: { id: number; asset?: string; asset_type?: string; last_scan?: unknown }) => ({
          id: row.id,
          name: row.asset ?? null,
          type: row.asset_type ?? null,
          risk: riskMap.get(row.id)?.risk_score ?? null,
          last_scan: row.last_scan ?? null,
        }));
        const paging = buildPaging({
          total: result.data.count ?? assets.length,
          page,
          perPage: per_page,
          shown: assets.length,
        });
        return createToolResult({
          success: true,
          message: `${assets.length} asset(s) found`,
          formatted: `${paging.line}\n${formatAssetList(assets)}`,
          data: compact,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            total_count: result.data.count,
            page,
            per_page,
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "query_assets",
    description: `Use when: filter with q: asset,tag,type,ip,source,verified,premium,private,created; = != ~ IN AND OR.
Do not use when: one named asset (find_assets) or a plain list (list_assets).
Example: "tag = prod AND verified = false"`,
    schema: z.object({
      query: z.string().min(1).max(2048).describe("Asset Manager query language string"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
    }),
    handler: async (client, params) => {
      const query = String(params.query ?? "");
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listAssets(client, { q: query, page, per_page });
      if (!result.success) {
        const data = result.data as { query_error?: boolean; position?: number } | undefined;
        if (data?.query_error) {
          return {
            ok: false,
            code: "invalid_query",
            message: result.message || "Invalid query filter",
            position: data.position ?? 0,
            hint: QUERY_FIELD_HINT,
          };
        }
        return toToolError(result);
      }
      if (result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (result.data) {
        const assets = result.data.asset || [];
        const assetIds = assets.map((a: { id: number }) => a.id);
        const riskMap = await fetchRiskScoresByAssetIds(client, assetIds);
        const compact = assets.map((row: { id: number; asset?: string; asset_type?: string; last_scan?: unknown }) => ({
          id: row.id,
          name: row.asset ?? null,
          type: row.asset_type ?? null,
          risk: riskMap.get(row.id)?.risk_score ?? null,
          last_scan: row.last_scan ?? null,
        }));
        const paging = buildPaging({
          total: result.data.count ?? assets.length,
          page,
          perPage: per_page,
          shown: assets.length,
        });
        return createToolResult({
          success: true,
          message: `${assets.length} asset(s) found`,
          query,
          formatted: `${paging.line}\n${formatAssetList(assets)}`,
          data: compact,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          paging,
          info: {
            total_count: result.data.count,
            page,
            per_page,
            query,
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "set_advanced_security",
    description: `Use when: the user wants to turn Advanced Security on or off for an asset (write, needs approval).
Do not use when: they only want a temporary stop; use emergency stop guidance instead.
Example: "enable advanced security on example.com"`,
    schema: z
      .object({
        if_premium: z.boolean().optional().describe("Turn Advanced Security on (true) or off (false)"),
        enabled: z.boolean().optional().describe("Alias for if_premium"),
        asset_ids: z.array(z.number().int()).max(200).optional(),
        assets: z.array(z.string().max(2048)).max(200).optional().describe("Asset names to resolve to ids"),
        tag: z.string().min(1).max(2048).optional(),
        scope: z.literal("all").optional().describe("Apply to every reachable asset"),
        stop_scans: z.boolean().optional().describe("Only with if_premium false; stop running scans"),
        confirm: z.boolean().optional().default(false),
      })
      .superRefine((value, ctx) => {
        if (value.if_premium === undefined && value.enabled === undefined) {
          ctx.addIssue({ code: "custom", message: "if_premium is required", path: ["if_premium"] });
        }
        const selectors = [
          value.asset_ids && value.asset_ids.length > 0 ? "asset_ids" : null,
          value.assets && value.assets.length > 0 ? "assets" : null,
          value.tag ? "tag" : null,
          value.scope === "all" ? "scope" : null,
        ].filter(Boolean);
        if (selectors.length !== 1) {
          ctx.addIssue({
            code: "custom",
            message: "Provide exactly one of asset_ids, assets, tag, or scope: all",
            path: ["asset_ids"],
          });
        }
        const premium = value.if_premium ?? value.enabled;
        if (value.stop_scans && premium !== false) {
          ctx.addIssue({
            code: "custom",
            message: "stop_scans is only valid when if_premium is false",
            path: ["stop_scans"],
          });
        }
      }),
    handler: async (client, params) => {
      const ifPremium = (params.if_premium ?? params.enabled) as boolean;
      const stopScans = params.stop_scans === true;
      let assetIds: number[] | undefined;
      let tag: string | undefined;
      let previewNames: string[] = [];
      let total = 0;

      if (typeof params.tag === "string" && params.tag.trim()) {
        tag = params.tag.trim();
        const listed = await listAssets(client, { tag, page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        if ((listed.data as { scope?: string }).scope === "restricted_empty") {
          return {
            ok: false,
            code: "forbidden",
            message: listed.message || "This token is restricted and its assets are gone.",
          };
        }
        const rows = listed.data.asset || [];
        total = listed.data.count ?? rows.length;
        previewNames = rows.slice(0, 20).map((row) => row.asset);
      } else if (params.scope === "all") {
        const listed = await listAssets(client, { page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        if ((listed.data as { scope?: string }).scope === "restricted_empty") {
          return {
            ok: false,
            code: "forbidden",
            message: listed.message || "This token is restricted and its assets are gone.",
          };
        }
        const rows = listed.data.asset || [];
        assetIds = rows.map((row) => row.id);
        total = listed.data.count ?? rows.length;
        previewNames = rows.slice(0, 20).map((row) => row.asset);
      } else if (Array.isArray(params.assets) && params.assets.length > 0) {
        const resolved = await resolveQueries(client, params.assets as string[]);
        if (!resolved.ok) return resolved.body;
        assetIds = resolved.assets.map((row) => row.id);
        total = resolved.assets.length;
        previewNames = resolved.assets.map((row) => row.name);
      } else if (Array.isArray(params.asset_ids) && params.asset_ids.length > 0) {
        assetIds = params.asset_ids as number[];
        const listed = await listAssets(client, { asset_ids: assetIds, page: 1, per_page: 100 });
        if (listed.success && listed.data?.asset) {
          previewNames = listed.data.asset.map((row) => row.asset);
          total = listed.data.count ?? listed.data.asset.length;
        } else {
          previewNames = assetIds.map(String);
          total = assetIds.length;
        }
      } else {
        return { ok: false, code: "invalid_input", message: "Provide asset_ids, assets, tag, or scope: all." };
      }

      if (!isConfirmed(params)) {
        const namesLine =
          previewNames.length === 0
            ? "no matching assets"
            : previewNames.length < total
              ? `${previewNames.join(", ")} (and ${total - previewNames.length} more)`
              : previewNames.join(", ");
        return needsApproval(
          {
            action: "set_advanced_security",
            target: { id: tag ?? assetIds?.[0] ?? "all", name: namesLine },
            params: {
              if_premium: ifPremium,
              ...(tag ? { tag } : { asset_ids: assetIds }),
              ...(stopScans ? { stop_scans: true } : {}),
              total,
            },
            effect: `Turns Advanced Security ${ifPremium ? "on" : "off"} for ${total} asset(s)${
              stopScans ? " and stops their scans" : ""
            }.`,
          },
          params
        );
      }

      const result = await changePremiumStatus(client, {
        if_premium: ifPremium,
        ...(tag ? { tag } : { asset_ids: assetIds }),
        ...(stopScans ? { stop_scans: true } : {}),
      });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Advanced Security ${ifPremium ? "enabled" : "disabled"}`,
        changed_asset_ids: result.data.changed_asset_ids ?? [],
        skipped: result.data.skipped ?? [],
        data: result.data,
      });
    },
  },
  {
    name: "delete_assets",
    description: `Use when: the user wants to delete assets from the inventory (write, needs approval).
Do not use when: the name is ambiguous; resolve it first with find_assets.
Example: "delete example.com from the inventory"`,
    schema: z
      .object({
        asset_ids: z.array(z.number().int()).max(200).optional(),
        assets: z.array(z.string().max(2048)).max(200).optional().describe("Asset names to resolve to ids"),
        tag: z.string().min(1).max(2048).optional(),
        confirm: z.boolean().optional().default(false),
      })
      .superRefine((value, ctx) => {
        const selectors = [
          value.asset_ids && value.asset_ids.length > 0 ? "asset_ids" : null,
          value.assets && value.assets.length > 0 ? "assets" : null,
          value.tag ? "tag" : null,
        ].filter(Boolean);
        if (selectors.length !== 1) {
          ctx.addIssue({
            code: "custom",
            message: "Provide exactly one of asset_ids, assets, or tag",
            path: ["asset_ids"],
          });
        }
      }),
    handler: async (client, params) => {
      let assetIds: number[] | undefined;
      let tag: string | undefined;
      let previewNames: string[] = [];
      let total = 0;

      if (typeof params.tag === "string" && params.tag.trim()) {
        tag = params.tag.trim();
        const listed = await listAssets(client, { tag, page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        if ((listed.data as { scope?: string }).scope === "restricted_empty") {
          return {
            ok: false,
            code: "forbidden",
            message: listed.message || "This token is restricted and its assets are gone.",
          };
        }
        const rows = listed.data.asset || [];
        total = listed.data.count ?? rows.length;
        previewNames = rows.slice(0, 20).map((row) => row.asset);
      } else if (Array.isArray(params.assets) && params.assets.length > 0) {
        const resolved = await resolveQueries(client, params.assets as string[]);
        if (!resolved.ok) return resolved.body;
        assetIds = resolved.assets.map((row) => row.id);
        total = resolved.assets.length;
        previewNames = resolved.assets.map((row) => row.name);
      } else if (Array.isArray(params.asset_ids) && params.asset_ids.length > 0) {
        assetIds = params.asset_ids as number[];
        const listed = await listAssets(client, { asset_ids: assetIds, page: 1, per_page: 100 });
        if (listed.success && listed.data?.asset) {
          previewNames = listed.data.asset.map((row) => row.asset);
          total = listed.data.count ?? listed.data.asset.length;
        } else {
          previewNames = assetIds.map(String);
          total = assetIds.length;
        }
      } else {
        return { ok: false, code: "invalid_input", message: "Provide asset_ids, assets, or tag." };
      }

      if (!isConfirmed(params)) {
        const namesLine =
          previewNames.length === 0
            ? "no matching assets"
            : previewNames.length < total
              ? `${previewNames.join(", ")} (and ${total - previewNames.length} more)`
              : previewNames.join(", ");
        return needsApproval(
          {
            action: "delete_assets",
            target: { id: tag ?? assetIds?.[0] ?? "assets", name: namesLine },
            params: {
              ...(tag ? { tag } : { asset_ids: assetIds }),
              total,
            },
            effect: `Permanently deletes ${total} asset(s), including findings and history. This cannot be undone.`,
          },
          params
        );
      }

      const result = await deleteAssets(client, {
        ...(tag ? { tag } : { asset_ids: assetIds }),
      });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Deleted ${result.data.results?.length ?? 0} asset(s)`,
        data: result.data,
      });
    },
  },
  {
    name: "list_technologies",
    description: `Use when: technologies or versions in use, or which assets run one named technology (wordpress, nginx).
Do not use when: the user wants findings or CVEs; use get_vulnerabilities.
Example: "assets running wordpress"`,
    schema: z.object({
      technology: z.string().min(1).max(2048).optional().describe("One technology name; returns the assets that run it. Omit to list all technologies."),
      search: z.string().max(2048).optional(),
      outdated_only: z.boolean().optional().describe("Only technologies with known CVEs (filtered client side with cve_count > 0)"),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      if (typeof params.technology === "string" && params.technology.length > 0) {
const technology = String(params.technology);
        const page = (params.page as number) || 1;
        const per_page = (params.per_page as number) || 20;
        const result = await getTechnologyAssets(client, { search: technology, page, per_page });
        if (!result.success || !result.data) return toToolError(result);
        const rows = (result.data.data || []) as Array<Record<string, unknown>>;
        const compact = rows.map((row) => ({
          asset: (row.asset as string | undefined) ?? null,
          asset_id: (row.asset_id as number | undefined) ?? null,
          vendor: (row.vendor as string | undefined) ?? null,
          product: (row.product as string | undefined) ?? null,
          version: (row.version as string | undefined) ?? null,
        }));
        const paging = buildPaging({
          total: result.data.count ?? rows.length,
          page,
          perPage: per_page,
          shown: compact.length,
        });
        return createToolResult({
          success: true,
          message:
            compact.length > 0
              ? `${compact.length} asset(s) matched technology "${technology}"`
              : `No assets matched technology "${technology}"`,
          formatted:
            `${paging.line}\n` +
            (compact.length === 0
              ? "No assets found."
              : compact
                  .map(
                    (row) =>
                      `- ${row.asset ?? "unknown"} (#${row.asset_id ?? "?"}) ${row.vendor ?? ""} ${row.product ?? ""} ${row.version ?? ""}`.trim()
                  )
                  .join("\n")),
          data: compact,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: { total_count: paging.total },
        });

      }
      const search = params.search as string | undefined;
      const outdatedOnly = Boolean(params.outdated_only);
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await getTechnologies(client, { search, page, per_page });
      if (!result.success || !result.data) return toToolError(result);
      const rows = (result.data.data || []) as Array<Record<string, unknown>>;
      const filtered = outdatedOnly
        ? rows.filter((row) => Number(row.cve_count ?? 0) > 0)
        : rows;
      const compact = filtered.map((row) => ({
        vendor: (row.vendor as string | undefined) ?? null,
        product: (row.product as string | undefined) ?? null,
        cve_count: (row.cve_count as number | undefined) ?? 0,
        score: (row.score as number | undefined) ?? null,
      }));
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} technologie(s) found`,
        formatted: `${paging.line}\n${compact.map((row) => `- ${row.vendor ?? "unknown"} / ${row.product ?? "unknown"} (cve_count: ${row.cve_count})`).join("\n") || "No technologies found."}`,
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        info: {
          total_count: paging.total,
          ...(outdatedOnly ? { note: "outdated_only is filtered client side using cve_count > 0" } : {}),
        },
      });
    },
  },
  {
    name: "list_assets_by_cve",
    description: `Use when: which of the user's assets are affected by a named CVE (not the findings list).
Do not use when: the CVE code format is unknown; confirm a valid CVE first.
Example: "assets affected by CVE-2024-3094"`,
    schema: z.object({
      cve: z.string().max(2048),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const code = normalizeCveCode(String(params.cve));
      if (!code) {
        return {
          ok: false,
          code: "invalid_input",
          message: "cve must match CVE-YYYY-NNNN",
        };
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await getTechnologyCves(client, { search: code, page, per_page });
      if (!result.success || !result.data) return toToolError(result);
      const rows = (result.data.data || []) as Array<Record<string, unknown>>;
      const compact = rows.map((row) => ({
        asset: (row.asset as string | undefined) ?? null,
        cve: (row.cve as string | undefined) ?? code,
        base_score: (row.base_score as number | undefined) ?? (row.score as number | undefined) ?? null,
        published_date:
          (row.published_date as string | undefined) ??
          (row.published_at as string | undefined) ??
          null,
      }));
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message:
          compact.length > 0
            ? `${compact.length} asset(s) matched ${code}`
            : `No assets matched ${code}`,
        formatted:
          `${paging.line}\n` +
          (compact.length === 0
            ? "No assets found."
            : compact
                .map(
                  (row) =>
                    `- ${row.asset ?? "unknown"} | ${row.cve ?? code} | base_score: ${row.base_score ?? "n/a"} | published: ${row.published_date ?? "n/a"}`
                )
                .join("\n")),
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        info: { total_count: paging.total },
      });
    },
  },
  {
    name: "get_asset_detail",
    description: `Use when: detail of one exact, resolved asset (loose or ambiguous name: find_assets first).
Do not use when: the name is ambiguous; resolve the candidates first.
Example: "show details for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).describe("Domain, IP, or asset id"),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      const asset = resolved.asset.name;
      const [result, riskResult] = await Promise.all([
        getAssetDetail(client, { asset_id: resolved.asset.id }),
        getAssetRiskScoreV2(client, {
          assets: [asset],
          page: 1,
          per_page: 1,
          order_by: "calculated_at",
          order_type: "desc",
        }),
      ]);

      if (result.success && result.data) {
        const riskItem = riskResult.success ? riskResult.data?.asset_risk?.[0] : undefined;
        const riskAnalysis = buildRiskAnalysis(riskItem);
        const historyResult = result.data.id
          ? await getReportHistory(client, {
              asset_id: result.data.id,
              order_by: "finished_at",
              order_type: "desc",
              page: 1,
              per_page: 10,
            })
          : null;
        // Running scans have no finished_at yet; take the newest finished one.
        const finishedTimes = (historyResult?.success ? historyResult.data?.report ?? [] : [])
          .map((row) => row.finished_at)
          .filter((t): t is number => typeof t === "number" && t > 0);
        const lastScanAt = finishedTimes.length ? Math.max(...finishedTimes) : null;

        return createToolResult({
          success: true,
          message: `Asset detail: ${asset}`,
          data: result.data,
          scan_status: {
            continuous_scan: Boolean(result.data.if_premium && result.data.if_verified),
            continuous_scan_note:
              "Continuous scan runs when the asset is verified and Advanced Security (if_premium) is on.",
            last_scan_at: lastScanAt ? new Date(lastScanAt).toISOString() : null,
            last_scan_at_ms: lastScanAt,
          },
          risk_analysis: riskAnalysis,
          info: {
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
            risk_source: riskItem ? "/risk/asset-score" : null,
            actions: [
              "To start a scan: 'start full scan'",
              "To see vulnerabilities: 'list vulnerabilities'",
              "To list riskiest assets: 'list risky assets'",
            ],
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "get_asset_risk_score",
    description: `Use when: current risk score of one named asset or all (riskiest: list_risky_assets).
Do not use when: they want the finding rows; use get_vulnerabilities.
Example: "what is the risk score of example.com?"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Single asset name, domain, or id"),
      assets: z.array(z.string().max(2048)).max(50).optional().describe("Asset names"),
      asset_ids: z.array(z.number()).max(50).optional().describe("Asset IDs to filter"),
      tag: z.string().max(2048).optional().describe("Tag to filter assets"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
      order_by: z.enum(["calculated_at", "asset_id", "risk_score"]).optional().default("calculated_at"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
      if_unique: z.boolean().optional().describe("Return only the latest score per asset"),
    }),
    handler: async (client, params) => {
      const asset = params.asset as string | undefined;
      const assetList = params.assets as string[] | undefined;
      const asset_ids = params.asset_ids as number[] | undefined;
      const tag = params.tag as string | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const order_by = (params.order_by as "calculated_at" | "asset_id" | "risk_score") || "calculated_at";
      const order_type = (params.order_type as "asc" | "desc") || "desc";
      const if_unique = params.if_unique as boolean | undefined;

      const requested = [...(asset ? [asset] : []), ...(assetList ?? [])];
      let assetNames: string[] = [];
      if (requested.length > 0) {
        const resolved = await resolveQueries(client, requested);
        if (!resolved.ok) return resolved.body;
        assetNames = resolved.assets.map((item) => item.name);
      }

      const result = await getAssetRiskScoreV2(client, {
        ...(asset_ids?.length ? { asset_ids } : {}),
        ...(assetNames.length ? { assets: assetNames } : {}),
        ...(tag ? { tag } : {}),
        page,
        per_page,
        order_by,
        order_type,
        ...(if_unique !== undefined ? { if_unique } : {}),
      });

      if (result.success && result.data) {
        const items = result.data.asset_risk || [];
        return createToolResult({
          success: true,
          message: `${items.length} asset risk score(s) found`,
          data: {
            asset_risk: items.map((item) => ({
              ...item,
              risk_analysis: buildRiskAnalysis(item),
            })),
            count: result.data.count,
          },
          info: {
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }

      return toToolError(result);
    },
  },
  {
    name: "list_risky_assets",
    description: `Use when: which assets are currently the riskiest (one asset score: get_asset_risk_score).
Do not use when: they need one asset score detail; use get_asset_risk_score.
Example: "which assets are the riskiest?"`,
    schema: z.object({
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
      order_by: z.enum(["calculated_at", "risk_score", "asset_id"]).optional().default("calculated_at"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
    }),
    handler: async (client, params) => {
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const order_by =
        (params.order_by as "calculated_at" | "risk_score" | "asset_id") || "calculated_at";
      const order_type = (params.order_type as "asc" | "desc") || "desc";

      const result = await listRiskyAssets(client, {
        page,
        per_page,
        order_by,
        order_type,
      });

      if (result.success && result.data) {
        const items = result.data.risky_assets || [];
        const paging = buildPaging({
          total: result.data.count ?? items.length,
          page,
          perPage: per_page,
          shown: items.length,
        });
        return createToolResult({
          success: true,
          message: `${items.length} risky asset(s) found`,
          formatted:
            `${paging.line}\n` +
            (items.length === 0
              ? "No risky assets found."
              : items
                  .map((item) => `- ${item.asset} (#${item.asset_id}) risk_score=${item.risk_score}`)
                  .join("\n")),
          data: {
            risky_assets: items.map((entry) => ({
              ...entry,
              risk_analysis: buildRiskAnalysis(entry),
            })),
            count: result.data.count,
          },
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }

      return toToolError(result);
    },
  },
  {
    name: "add_assets",
    description: `Use when: the user wants to add new assets to the account (write, needs approval).
Do not use when: ownership is unclear; check ownership first, then ask.
Example: "add example.com to my assets"`,
    schema: z.object({
      assets: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("Assets to add"),
      description: z.string().max(300).optional().describe("Asset description"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const description = params.description as string | undefined;
      const assetList = (params.assets as string[]) ?? [];

      if (assetList.length === 0) {
        return { ok: false, code: "invalid_input", message: "At least one asset is required" };
      }

      // 1. Type/format check before ownership
      const typeResult = await checkAssetType(client, { assets: assetList });
      const typeData = typeResult.data as unknown;
      const warningRows: Array<{ asset: string; reason: string }> = [];
      if (Array.isArray(typeData)) {
        for (const row of typeData) {
          if (!row || typeof row !== "object") continue;
          const item = row as Record<string, unknown>;
          const asset = typeof item.asset === "string" ? item.asset : "";
          if (!asset) continue;
          const reason = String(
            item.warning ?? item.reason ?? item.error ?? "Can not validate asset."
          );
          warningRows.push({ asset, reason });
        }
      } else if (
        typeData &&
        typeof typeData === "object" &&
        Array.isArray((typeData as { results?: unknown }).results)
      ) {
        for (const row of (typeData as { results: Array<Record<string, unknown>> }).results) {
          if (!row || row.valid !== false) continue;
          const asset = typeof row.asset === "string" ? row.asset : "";
          if (!asset) continue;
          warningRows.push({
            asset,
            reason: String(row.error ?? row.warning ?? row.reason ?? "Can not validate asset."),
          });
        }
      } else if (!typeResult.success) {
        return toToolError(typeResult);
      }

      const invalidByType = new Map<string, string>();
      for (const row of warningRows) {
        invalidByType.set(row.asset.toLowerCase(), row.reason);
      }
      const typeInvalid: Array<{ asset: string; reason: string }> = [];
      const typeValid: string[] = [];
      for (const asset of assetList) {
        const reason = invalidByType.get(asset.toLowerCase());
        if (reason) typeInvalid.push({ asset, reason });
        else typeValid.push(asset);
      }

      if (typeValid.length === 0) {
        return {
          ok: false,
          code: "invalid_input",
          message: typeInvalid
            .map((row) => `${row.asset}: ${row.reason}`)
            .join("; "),
        };
      }

      // 2. Ownership check on type-valid values only
      const ownershipResult = await checkAssetOwnership(client, { assets: typeValid });

      if (!ownershipResult.success) {
        return toToolError(ownershipResult);
      }

      const ownershipData = ownershipResult.data as {
        results?: Array<{ asset: string; available: boolean; reason?: string }>;
      } | null;
      const results = ownershipData?.results || [];

      const availableAssets: string[] = [];
      const unavailableAssets: Array<{ asset: string; reason: string }> = [];

      for (const assetToCheck of typeValid) {
        const ownershipInfo = results.find(
          (r) => r.asset.toLowerCase() === assetToCheck.toLowerCase()
        );
        if (ownershipInfo) {
          if (ownershipInfo.available) {
            availableAssets.push(assetToCheck);
          } else {
            unavailableAssets.push({
              asset: assetToCheck,
              reason: ownershipInfo.reason || "Already owned by another user",
            });
          }
        } else {
          availableAssets.push(assetToCheck);
        }
      }

      if (availableAssets.length === 0) {
        return {
          ok: false,
          code: "forbidden",
          message: "No assets could be added - all are already owned by others",
        };
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "add_assets",
            target: { id: "bulk", name: `${availableAssets.length} asset(s)` },
            params: {
              assets: availableAssets,
              ...(description ? { description } : {}),
              ...(typeInvalid.length ? { type_invalid: typeInvalid } : {}),
            },
            effect: `Adds ${availableAssets.length} asset(s) to the account.`,
          },
          params
        );
      }

      // 3. Add type+ownership-valid assets
      const addResult = await addAssets(client, {
        assets: availableAssets,
        source: "manuel",
        ...(description ? { description } : {}),
      });

      if (addResult.success) {
        const raw = (addResult.data || {}) as {
          added?: string[];
          skipped?: Array<{ asset?: string; reason?: string } | string>;
        };
        const added = Array.isArray(raw.added) ? raw.added : [];
        const skippedRows: Array<{ asset: string; reason: string }> = [];
        if (Array.isArray(raw.skipped)) {
          for (const row of raw.skipped) {
            if (typeof row === "string") {
              skippedRows.push({ asset: row, reason: "skipped" });
              continue;
            }
            if (row && typeof row === "object") {
              const asset = typeof row.asset === "string" ? row.asset : "";
              if (!asset) continue;
              skippedRows.push({
                asset,
                reason: typeof row.reason === "string" ? row.reason : "skipped",
              });
            }
          }
        }
        const notAdded = skippedRows;
        const formattedLines = [
          ...added.map((asset) => `- added ${asset}`),
          ...notAdded.map((row) => `Not added: ${row.asset} (${row.reason})`),
        ];
        return createToolResult({
          success: true,
          message: `${added.length} asset(s) added, ${notAdded.length} not added`,
          formatted: formattedLines.length ? formattedLines.join("\n") : undefined,
          data: {
            added,
            not_added: notAdded,
            available_assets: availableAssets,
            unavailable_assets: unavailableAssets.length > 0 ? unavailableAssets : undefined,
            type_invalid: typeInvalid.length > 0 ? typeInvalid : undefined,
          },
          info: {
            assets_added: added,
            assets_skipped: notAdded.length > 0
              ? `${notAdded.length} asset(s) were not added`
              : undefined,
            next_step: "You need to verify your assets. Unverified assets are automatically deleted after 24 hours.",
            verify_url: `${APP_ORIGIN}/asset-manager`,
            verify_note: `To verify, go to S4E Dashboard: select your asset on ${APP_ORIGIN}/asset-manager and click 'Verify'.`,
            integrations: {
              description: "You can add and auto-verify assets faster using integrations",
              integrations_url: `${APP_ORIGIN}/integrations`,
              available: [
                {
                  name: "DigitalOcean",
                  description: "Effortlessly manage and import your domains via DigitalOcean. You can choose between automatic syncing or manual addition of domains.",
                },
                {
                  name: "Cloudflare",
                  description: "Easily import and manage your domains through Cloudflare. You can choose to sync domains automatically or add them manually.",
                },
              ],
            },
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return toToolError(addResult);
    },
  },
  {
    name: "check_asset_ownership",
    description: `Use when: whether a name can be added or who owns it (already in my assets: find_assets).
Do not use when: they want the names added; use add_assets after approval.
Example: "can I add example.com?"`,
    schema: z.object({
      assets: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("Assets to check"),
    }),
    handler: async (client, params) => {
      const assetList = (params.assets as string[]) ?? [];
      const result = await checkAssetOwnership(client, { assets: assetList });
      const verdict = explainOwnership(result.message || result.error);
      const message = ownershipMessage(verdict, result.error || result.message);
      if (verdict === "available" || result.success) {
        return createToolResult({
          success: true,
          message,
          data: result.data ?? assetList,
        });
      }
      return {
        ok: false,
        code: verdict === "unknown" ? "upstream" : "forbidden",
        message,
        data: result.data ?? null,
      };
    },
  },
  {
    name: "check_asset_type",
    description: `Use when: the user wants the format or type of a domain, IP, or CIDR checked.
Do not use when: they ask about ownership; use check_asset_ownership.
Example: "is 192.0.2.0/24 a valid asset?"`,
    schema: z.object({
      assets: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("Assets to check"),
    }),
    handler: async (client, params) => {
      const assetList = (params.assets as string[]) ?? [];

      if (assetList.length === 0) {
        return { ok: false, code: "invalid_input", message: "At least one asset is required" };
      }

      const result = await checkAssetType(client, { assets: assetList });

      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: `Type check completed for ${assetList.length} asset(s)`,
          data: result.data,
          info: {
            valid_types: ["domain", "subdomain", "ipv4", "ipv6", "cidr"],
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== CRAWLER TOOLS ====================
  {
    name: "get_crawler_settings",
    description: `Use when: the user wants the crawler configuration of one exact asset.
Do not use when: they want to change headers or URL lists.
Example: "show crawler settings for example.com"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
    }),
    handler: async (client, params) => {
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const asset_id = resolvedId;
      const result = await getCrawlerSettings(client, { asset_id });
      
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: `Crawler settings: Asset ID ${asset_id}`,
          formatted: formatCrawlerSettings(result.data.data),
          data: result.data,
          info: {
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "add_excluded_urls",
    description: `Use when: the user wants to exclude URLs or paths from crawling an asset (write, needs approval).
Do not use when: URLs must be visited; use add_included_urls instead.
Example: "exclude /admin from crawling example.com"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("URLs to exclude"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const asset_id = resolved.asset.id;
      const urlList = (params.urls as string[]) ?? [];

      if (urlList.length === 0) {
        return { ok: false, code: "invalid_input", message: "At least one URL is required" };
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "add_excluded_urls",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { urls: urlList },
            effect: `Adds ${urlList.length} URL(s) to crawler exclude rules.`,
          },
          params
        );
      }

      const result = await addExcludedUrls(client, { asset_id, urls: urlList });

      if (result.success) {
        return createToolResult({
          success: true,
          message: `${urlList.length} URL(s) added to exclusion list`,
          data: result.data,
          info: {
            excluded_urls: urlList,
            note: "These URLs will not be scanned by the crawler",
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "add_included_urls",
    description: `Use when: the user wants to always include extra URLs when crawling an asset (write, needs approval).
Do not use when: URLs must be skipped; use add_excluded_urls instead.
Example: "always crawl https://example.com/eval"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("URLs to include"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const asset_id = resolved.asset.id;
      const urlList = (params.urls as string[]) ?? [];

      if (urlList.length === 0) {
        return { ok: false, code: "invalid_input", message: "At least one URL is required" };
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "add_included_urls",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { urls: urlList },
            effect: `Adds ${urlList.length} URL(s) to crawler include rules.`,
          },
          params
        );
      }

      const result = await addIncludedUrls(client, { asset_id, urls: urlList });

      if (result.success) {
        return createToolResult({
          success: true,
          message: `${urlList.length} URL(s) added to inclusion list`,
          data: result.data,
          info: {
            included_urls: urlList,
            note: "These URLs will always be scanned by the crawler",
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "update_crawler_header",
    description: `Use when: the user wants to set a custom header for the crawler of an asset (write, needs approval).
Do not use when: they only want to view crawler settings.
Example: "set the crawler header X-Test on example.com"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      header_name: z.string().max(2048).describe("Header name (e.g. Authorization)"),
      header_value: z.string().max(2048).describe("Header value"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const asset_id = resolved.asset.id;
      const header_name = params.header_name as string;
      const header_value = params.header_value as string;

      if (!header_name || !header_value) {
        return { ok: false, code: "invalid_input", message: "Header name and value are required" };
      }

      const headers: Record<string, string> = {
        [header_name]: header_value,
      };

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_crawler_header",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { header_name, header_value },
            effect: `Sets one crawler header on ${resolved.asset.name}.`,
          },
          params
        );
      }

      const result = await updateCrawlerHeader(client, { asset_id, headers });

      if (result.success) {
        return createToolResult({
          success: true,
          message: "Crawler header updated",
          data: result.data,
          info: {
            header: { [header_name]: header_value },
            note: "Header will be added to crawler requests",
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== REPORT TOOLS ====================
  {
    name: "get_vulnerabilities",
    description: `Use when: show or list findings in chat by status, severity, asset or last N days (a file is export_report).
Do not use when: the asset is ambiguous or only severity counts are wanted.
Example: "any critical findings on example.com?"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain, IP, or asset id"),
      name: z.string().max(2048).optional().describe("Substring of the finding name"),
      days: z
        .number()
        .int()
        .min(1)
        .max(3650)
        .optional()
        .describe("Only findings detected in the last N days (latest scan started within the window)"),
      finding: z.string().min(1).max(256).optional().describe("Scan output slug for full detail; ignores asset/severity/status"),
      finding_id: z.string().min(1).max(256).optional().describe("Alias for finding; ignores asset/severity/status"),
      severity: z.array(z.number().int()).max(512).optional(),
      status: z
        .array(z.number().int().min(0).max(8))
        .max(9)
        .optional()
        .describe("Report status ids 0..8 from /report/get-statuses"),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const findingId =
        (typeof params.finding_id === "string" && params.finding_id.trim()) ||
        (typeof params.finding === "string" && params.finding.trim()) ||
        "";
      if (findingId) {
        const hasListFilters =
          (typeof params.asset === "string" && params.asset.trim().length > 0) ||
          (Array.isArray(params.severity) && params.severity.length > 0) ||
          (Array.isArray(params.status) && params.status.length > 0);
        if (hasListFilters) {
          return {
            ok: false,
            code: "invalid_input",
            message:
              "Pass finding_id alone for detail, or asset/severity/status for a list, not both.",
          };
        }
        const detail = await getFindingOutput(client, { scan_output_slug: findingId });
        const restricted = restrictedEmpty(detail);
        if (restricted) return restricted;
        if (!detail.success || !detail.data) {
          if (detail.message && /not found/i.test(detail.message)) {
            return { ok: false, code: "not_found", message: `No finding matches "${findingId}".` };
          }
          return toToolError(detail);
        }
        const row = detail.data;
        return createToolResult({
          success: true,
          message: `Finding detail for ${findingId}`,
          formatted: `${row.name ?? findingId} on ${row.asset ?? "?"} (severity ${row.severity ?? "?"})`,
          data: row,
        });
      }

      const severity = params.severity as Severity[] | undefined;
      if (severity && severity.some((value) => value < 1 || value > 5)) {
        return {
          ok: false,
          code: "invalid_input",
          message: "severity values must be between 1 and 5",
        };
      }
      const name = typeof params.name === "string" ? params.name : undefined;
      const status = params.status as ReportStatus[] | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      let asset: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }

      const started_at = startedAtFromDays(params.days);
      const result = await getVulnerabilities(client, {
        page,
        per_page,
        ...(started_at !== undefined ? { started_at, order_by: "finished_at" as const } : {}),
        ...(asset ? { asset } : {}),
        ...(severity ? { severity } : {}),
        ...(status ? { report_status: status } : {}),
      });

      if (result.success && result.data) {
        const allReports = result.data.report || [];
        const reports = name
          ? allReports.filter((row) =>
              String((row as { name?: string }).name ?? "").toLowerCase().includes(name.toLowerCase())
            )
          : allReports;
        const total = name ? reports.length : (result.data.total_count ?? reports.length);
        const paging = buildPaging({
          total,
          page,
          perPage: per_page,
          shown: reports.length,
        });
        return createToolResult({
          success: true,
          message: `${reports.length} vulnerability(ies) found`,
          formatted: `${paging.line}\n${formatVulnerabilityList(reports)}`,
          data: reports,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            total_count: result.data.total_count,
            reports_url: `${APP_ORIGIN}/scan-reports`,
            overview_url: `${APP_ORIGIN}/scan-report-overview`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "get_severity_summary",
    description: `Use when: the user wants finding counts by severity.
Do not use when: they want the finding rows; use get_vulnerabilities.
Example: "how many critical findings do I have?"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain, IP, or asset id"),
    }),
    handler: async (client, params) => {
      let asset: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }
      const result = await getSeveritySummary(client, asset);

      if (result.success && result.data) {
        const summaries = result.data || [];
        return createToolResult({
          success: true,
          message: "Vulnerability summary",
          formatted: formatSeveritySummary(summaries),
          data: summaries,
          info: {
            interpretation: {
              "0 Critical/High": "Security posture is good",
              "1-5 Critical/High": "Attention needed",
              "5+ Critical/High": "Take urgent action",
            },
            overview_url: `${APP_ORIGIN}/scan-report-overview`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "group_findings",
    description: `Use when: duplicate or same findings must be grouped or merged (tekrar eden, aynı bulgu, birleştir, grupla).
Do not use when: they need raw rows; use get_vulnerabilities for that.
Example: "group my open findings by issue"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      severity: z.number().int().min(1).max(5).optional(),
      status: z.number().int().min(0).max(7).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
    }),
    handler: async (client, params) => {
      const page = (params.page as number) || 1;
      const perPage = 20;
      let asset: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }
      const severity = typeof params.severity === "number" ? [params.severity as Severity] : undefined;
      const status = typeof params.status === "number" ? [params.status as ReportStatus] : undefined;
      const findings: Array<Record<string, unknown>> = [];
      for (let fetchPage = 1; fetchPage <= 5 && findings.length < 500; fetchPage += 1) {
        const result = await getVulnerabilities(client, {
          page: fetchPage,
          per_page: 100,
          ...(asset ? { asset } : {}),
          ...(severity ? { severity } : {}),
          ...(status ? { report_status: status } : {}),
        });
        if (!result.success || !result.data) return toToolError(result);
        const rows = (result.data.report ?? []) as Array<Record<string, unknown>>;
        findings.push(...rows.slice(0, 500 - findings.length));
        const totalCount = result.data.total_count ?? rows.length;
        if (rows.length < 100 || fetchPage * 100 >= totalCount) break;
      }

      const groups = groupFindingRows(findings);
      const start = (page - 1) * perPage;
      const pagedGroups = groups.slice(start, start + perPage);
      const largest = groups[0];
      const summary =
        `${findings.length} findings fold into ${groups.length} groups; ` +
        `largest: ${largest ? `${largest.name} (${largest.count})` : "none"}.`;
      return createToolResult({
        success: true,
        message: summary,
        formatted:
          `${summary}\n` +
          (pagedGroups.length === 0
            ? "No grouped findings found."
            : pagedGroups
                .map((group) => `- ${group.name} | ${group.asset} | ${group.location} | count=${group.count}`)
                .join("\n")),
        data: {
          groups: pagedGroups,
          total_findings: findings.length,
          total_groups: groups.length,
        },
        total: groups.length,
        page,
        per_page: perPage,
      });
    },
  },
  {
    name: "list_finding_statuses",
    description: `Use when: the user asks which finding status names are available.
Do not use when: they ask to change status; use set_finding_status.
Example: "which statuses can a finding have?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await listFindingStatuses(client);
      if (!result.success || !result.data) return toToolError(result);
      const statuses = parseFindingStatuses(result.data);
      return createToolResult({
        success: true,
        message: `${statuses.length} finding status name(s) found`,
        formatted:
          statuses.length === 0
            ? "No finding statuses found."
            : statuses.map((row) => `- ${row.id}: ${row.name}`).join("\n"),
        data: statuses,
      });
    },
  },
  {
    name: "set_finding_status",
    description: `Use when: the user wants to change the status of findings (fixed, false positive, ...) (write, needs approval).
Do not use when: status is unknown; call list_finding_statuses first.
Example: "mark these findings as false positive"`,
    schema: z.object({
      findings: z.array(z.string().min(1).max(2048)).min(1).max(100),
      status: z.union([z.number().int().min(0).max(8), z.string().min(1).max(2048)]),
      description: z.string().max(2048).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const findings = (params.findings as string[]) ?? [];
      if (findings.length === 0) {
        return { ok: false, code: "invalid_input", message: "Provide at least one finding slug." };
      }
      const statusesResult = await listFindingStatuses(client);
      if (!statusesResult.success || !statusesResult.data) return toToolError(statusesResult);
      const statuses = parseFindingStatuses(statusesResult.data);
      if (statuses.length === 0) {
        return { ok: false, code: "upstream", message: "No finding statuses are available." };
      }

      const statusInput = params.status as number | string;
      const resolvedStatus = resolveFindingStatus(statuses, statusInput);
      if (!resolvedStatus.ok) {
        return { ok: false, code: "invalid_input", message: resolvedStatus.message };
      }

      const description =
        typeof params.description === "string" && params.description.trim()
          ? params.description
          : undefined;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_finding_status",
            target: { id: findings.length, name: `${findings.length} finding(s)` },
            params: {
              findings,
              status: resolvedStatus.name,
              ...(description ? { description } : {}),
            },
            effect: `Sets status ${resolvedStatus.name} on ${findings.length} findings.`,
          },
          params
        );
      }

      const result = await updateFindingStatus(client, {
        scan_output_slugs: findings,
        report_status: resolvedStatus.id,
        ...(description ? { description } : {}),
      });
      if (!result.success || !result.data) return toToolError(result);
      const items = Array.isArray(result.data.results)
        ? result.data.results
        : Array.isArray(result.data.data)
          ? result.data.data
          : [];
      return createToolResult({
        success: true,
        message: `Status ${resolvedStatus.name} set on ${findings.length} findings`,
        data: items,
      });
    },
  },
  {
    name: "export_report",
    description: `Use when: findings wanted as a PDF, CSV, JSON or HTML file (rows in chat: get_vulnerabilities).
Do not use when: they only want rows in chat; use get_vulnerabilities.
Example: "export critical findings as csv"`,
    schema: z.object({
      format: z.enum(["pdf", "csv", "json", "html"]).optional().default("pdf"),
      asset: z.string().max(2048).optional(),
      severity: z.array(z.number().int().min(1).max(5)).max(512).optional(),
      days: z.number().int().min(1).max(3650).optional().describe("Only findings detected in the last N days"),
    }),
    handler: async (client, params) => {
      const format = (params.format as "pdf" | "csv" | "json" | "html") || "pdf";
      const started_at = startedAtFromDays(params.days);
      const severity = params.severity as Severity[] | undefined;
      let asset: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }

      const binary = await exportReportBinary(client, {
        output_type: format,
        ...(started_at !== undefined ? { started_at } : {}),
        ...(asset ? { asset } : {}),
        ...(severity?.length ? { severity } : {}),
      });
      if (binary.kind === "json") {
        return toToolError(binary.response);
      }
      const bytes = binary.bytes;
      const filename = binary.filename || `report.${format}`;
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      return {
        ok: true,
        message: `Report export prepared: ${filename} (${bytes.length} bytes)`,
        data: {
          content_type: binary.contentType,
          size_bytes: bytes.length,
          sha256,
          filename,
        },
      };
    },
  },

  // ==================== DASHBOARD TOOLS ====================
  {
    name: "get_security_summary",
    description: `Use when: the user wants an overall summary of risk, severity, and open ports.
Do not use when: they ask about one asset in detail or its finding rows.
Example: "give me my security summary"`,
    schema: z.object({}),
    handler: async (client) => {
      const [severityResult, portsResult, assetsResult, riskResult] = await Promise.all([
        getSeveritySummary(client),
        getOpenPorts(client),
        listAssets(client, { per_page: 100 }),
        getUserRiskScore(client, { per_page: 1, order_by: "calculated_at", order_type: "desc" }),
      ]);

      const restrictedMessage =
        (assetsResult.data as { scope?: string } | undefined)?.scope === "restricted_empty"
          ? assetsResult.message || "This token is restricted and its assets are gone."
          : portsResult.success &&
              Array.isArray(portsResult.data) &&
              portsResult.data.length === 0 &&
              (portsResult.message || "").toLowerCase().includes("restricted")
            ? portsResult.message
            : null;
      if (restrictedMessage) {
        return { ok: false, code: "forbidden", message: restrictedMessage };
      }

      const severities = severityResult.success ? severityResult.data || [] : [];
      const ports = portsResult.success ? portsResult.data || [] : [];
      const assets = assetsResult.success && assetsResult.data
        ? assetsResult.data.asset || []
        : [];
      const totalAssets = assetsResult.success && assetsResult.data
        ? assetsResult.data.count || 0
        : 0;

      const riskEntry = riskResult.success && riskResult.data?.user_risk?.length
        ? riskResult.data.user_risk[0]
        : null;

      const assetMap = new Map<string, string>();
      for (const a of assets) {
        assetMap.set(String(a.id), a.asset);
      }

      let assetRiskDetails: AssetRiskDetail[] = [];
      if (riskEntry) {
        assetRiskDetails = Object.entries(riskEntry.parameters.asset_scores).map(
          ([assetId, score]) => ({
            asset_id: parseInt(assetId, 10),
            asset_name: assetMap.get(assetId) || `asset#${assetId}`,
            risk_score: score,
          })
        );
      }

      return createToolResult({
        success: true,
        message: "Security summary",
        formatted: formatSecuritySummary(severities, totalAssets, ports, riskEntry, assetRiskDetails),
        data: {
          overall_risk_score: riskEntry?.risk_score ?? null,
          calculation_method: riskEntry?.parameters.calculation_method ?? null,
          calculated_at: riskEntry?.calculated_at ?? null,
          asset_risk_scores: assetRiskDetails,
          severities,
          open_ports: ports.slice(0, 10),
          total_assets: totalAssets,
        },
        info: {
          risk_score_note: "High score = Secure (100 is best), Low score = Risky. 0 = Not scanned yet.",
          overview_url: `${APP_ORIGIN}/scan-report-overview`,
          reports_url: `${APP_ORIGIN}/scan-reports`,
          actions: [
            "To see vulnerabilities in detail: 'list vulnerabilities'",
            "To start a scan: 'start full scan [domain]'",
          ],
        },
      });
    },
  },
  {
    name: "get_scan_history",
    description: `Use when: recent scans, how many scans ran and their status (reports of one asset: get_report_history).
Do not use when: they want findings or report history for one asset.
Example: "show my recent scans"`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      scan_type: z.enum(["full", "light", "crawler", "single"]).optional().describe("Filter by scan type"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(10).describe("Results per page"),
    }),
    handler: async (client, params) => {
      const scanType = params.scan_type as "full" | "light" | "crawler" | "single" | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 10;
      let assetName: string | undefined;
      let assetId: number | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetName = resolved.asset.name;
        assetId = resolved.asset.id;
      }

      let result:
        | Awaited<ReturnType<typeof getScanHistoryGroup>>
        | Awaited<ReturnType<typeof getScanHistorySingle>>
        | Awaited<ReturnType<typeof getCrawlerHistory>>;
      if (scanType === "single") {
        result = await getScanHistorySingle(client, { page, per_page });
      } else if (scanType === "crawler") {
        result = await getCrawlerHistory(client, { page, per_page });
      } else {
        const mappedType = scanType === "full" ? [1 as const] : scanType === "light" ? [2 as const] : undefined;
        result = await getScanHistoryGroup(client, {
          page,
          per_page,
          ...(mappedType ? { scan_type: mappedType } : {}),
          ...(assetId !== undefined ? { asset_ids: [assetId] } : {}),
        });
      }

      if (result.success && result.data) {
        let scans = result.data.data || [];
        if (assetName) {
          scans = scans.filter(
            (row) =>
              (assetId !== undefined && (row as { asset_id?: number }).asset_id === assetId) ||
              String((row as { asset?: string }).asset ?? "") === assetName
          );
        }
        const total = assetName ? scans.length : (result.data.total_count ?? scans.length);
        const paging = buildPaging({
          total,
          page,
          perPage: per_page,
          shown: scans.length,
        });
        return createToolResult({
          success: true,
          message: `${scans.length} scan record(s) found`,
          formatted: `${paging.line}\n${formatGroupScanHistory(scans)}`,
          data: scans,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            status_legend: Object.fromEntries(
              Object.entries(GROUP_SCAN_STATUS_LABELS)
            ) as Record<string, string>,
            reports_url: `${APP_ORIGIN}/scan-manager/activity`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "get_open_ports",
    description: `Use when: the user asks which assets have a port open.
Do not use when: they want service rows per asset; use list_services.
Example: "which assets have port 443 open?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getOpenPorts(client);

      if (
        result.success &&
        Array.isArray(result.data) &&
        result.data.length === 0 &&
        (result.message || "").toLowerCase().includes("restricted")
      ) {
        return { ok: false, code: "forbidden", message: result.message };
      }

      if (result.success && result.data) {
        const ports = result.data || [];
        return createToolResult({
          success: true,
          message: `${ports.length} different open port(s) detected`,
          formatted: formatOpenPorts(ports),
          data: ports,
          info: {
            risk_levels: {
              high_risk: "FTP(21), Telnet(23), SMB(445), RDP(3389), VNC(5900)",
              medium_risk: "SSH(22), SMTP(25), MySQL(3306), PostgreSQL(5432)",
            },
            overview_url: `${APP_ORIGIN}/scan-report-overview`,
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== USER PACKAGE TOOLS ====================
  {
    name: "get_package_info",
    description: `Use when: the user asks about plan tier, scan quota, or plan expiry.
Do not use when: they ask who they are; use get_user_info for that.
Example: "when does my plan renew?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getPackageInfo(client);
      if (result.success) {
        return createToolResult({
          success: true,
          message: "Package info retrieved",
          data: result.data,
          info: {
            account_url: `${APP_ORIGIN}/account`,
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== ASSET MANAGEMENT EXTRAS ====================
  {
    name: "list_asset_tags",
    description: `Use when: the user asks what asset tags they have and their counts.
Do not use when: they want the assets under one tag; list assets instead.
Example: "what tags do I have?"`,
    schema: z.object({
      search: z.string().max(2048).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const result = await getTagsWithAssetIds(client, {
        search: params.search as string | undefined,
        page: params.page as number | undefined,
        per_page: params.per_page as number | undefined,
      });
      if (result.success) {
        const tags = result.data?.tags ?? [];
        const page = (params.page as number) || 1;
        const per_page = (params.per_page as number) || 20;
        const paging = buildPaging({
          total: result.data?.count ?? tags.length,
          page,
          perPage: per_page,
          shown: tags.length,
        });
        return createToolResult({
          success: true,
          message: `${tags.length} tag(s) found`,
          formatted:
            `${paging.line}\n` +
            (tags.length === 0
              ? "No tags found."
              : tags.map((tag) => `- ${tag.name} (#${tag.id ?? "?"})`).join("\n")),
          data: { tags, count: result.data?.count ?? tags.length },
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            asset_manager_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "list_assets_by_tag",
    description: `Use when: the user asks which assets have one named tag.
Do not use when: the tag is uncertain; return candidates and ask.
Example: "assets tagged prod"`,
    schema: z.object({
      tag: z.string().min(1).max(2048),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const tag = String(params.tag);
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const exactResult = await getTagsWithAssetIds(client, { search: tag, page: 1, per_page: 100 });
      if (!exactResult.success || !exactResult.data) return toToolError(exactResult);
      const tags = exactResult.data.tags ?? [];
      const exact = tags.find((row) => String(row.name ?? "").toLowerCase() === tag.toLowerCase());
      if (!exact?.id) {
        const allResult = await getTagsWithAssetIds(client, { page: 1, per_page: 100 });
        if (!allResult.success || !allResult.data) return toToolError(allResult);
        return {
          ok: false,
          code: "not_found",
          message: `Tag "${tag}" not found.`,
          candidates: tagCandidates(allResult.data.tags ?? [], tag),
        };
      }

      const assetsResult = await listAssets(client, { tag_ids: [exact.id], page, per_page });
      if (!assetsResult.success || !assetsResult.data) return toToolError(assetsResult);
      const rows = assetsResult.data.asset || [];
      const compact = rows.map((row) => ({
        id: row.id,
        name: row.asset,
        type: row.asset_type,
      }));
      const paging = buildPaging({
        total: assetsResult.data.count ?? compact.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} asset(s) tagged "${exact.name}"`,
        formatted:
          `${paging.line}\n` +
          (compact.length === 0
            ? "No assets found."
            : compact.map((row) => `- ${row.name} (#${row.id}) [${row.type}]`).join("\n")),
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
      });
    },
  },
  {
    name: "assign_asset_tag",
    description: `Use when: the user wants to add a tag to an asset (write, needs approval).
Do not use when: the asset is ambiguous or the tag is unknown.
Example: "add the prod tag to example.com"`,
    schema: z.object({
      asset: z.string().max(2048),
      tag: z.string().min(3).max(255),
      colour: z.string().max(2048).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "assign_asset_tag",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: {
              tag: String(params.tag),
              ...(typeof params.colour === "string" ? { colour: params.colour } : {}),
            },
            effect: `Assigns the "${String(params.tag)}" tag to 1 asset.`,
          },
          params
        );
      }
      const result = await assignAssetTag(client, {
        asset_ids: [resolved.asset.id],
        name: String(params.tag),
        ...(typeof params.colour === "string" ? { colour: params.colour } : {}),
      });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Tag "${params.tag as string}" processed for ${resolved.asset.name}`,
        data: result.data.results ?? [],
      });
    },
  },
  {
    name: "unassign_asset_tag",
    description: `Use when: the user wants to remove a tag from an asset (write, needs approval).
Do not use when: the asset is ambiguous or the tag is unknown.
Example: "remove the test tag from example.com"`,
    schema: z.object({
      asset: z.string().max(2048),
      tag: z.string().min(3).max(255),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "unassign_asset_tag",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { tag: String(params.tag) },
            effect: `Removes the "${String(params.tag)}" tag from 1 asset.`,
          },
          params
        );
      }
      const result = await unassignAssetTag(client, {
        asset_ids: [resolved.asset.id],
        name: String(params.tag),
      });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Tag "${params.tag as string}" processed for ${resolved.asset.name}`,
        data: result.data.results ?? [],
      });
    },
  },
  {
    name: "update_asset_description",
    description: `Use when: the user wants to change the description text of an asset (write, needs approval).
Do not use when: the name is similar but not exact.
Example: "set the description of example.com to eval note"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset ID (number). Optional when asset is provided."),
      asset: z.string().max(2048).optional().describe("Asset name/domain/IP. Used to resolve asset_id via get_asset_detail when asset_id is not provided."),
      description: z.string()
        .min(ASSET_DESCRIPTION_MIN_LENGTH)
        .max(ASSET_DESCRIPTION_MAX_LENGTH)
        .describe("New asset description"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const description = params.description as string;
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const assetId = resolved.asset.id;

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_asset_description",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { description },
            effect: "Updates the description of 1 asset.",
          },
          params
        );
      }

      const result = await updateAssetDescription(client, {
        asset_id: assetId,
        description,
      });

      if (result.success) {
        return createToolResult({
          success: true,
          message: "Asset description updated",
          data: result.data,
          info: {
            asset_id: assetId,
            asset_manager_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }

      return toToolError(result);
    },
  },
  {
    name: "update_asset_scan_categories",
    description: `Use when: the user wants to enable or disable scan categories for an asset (write, needs approval).
Do not use when: they want to start a scan now. Works with Advanced Security off too (stored, K17).
Example: "enable dns-controls for example.com"`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      enable: z.array(z.string().max(2048)).max(512).optional().describe("Category slugs to enable"),
      disable: z.array(z.string().max(2048)).max(512).optional().describe("Category slugs to disable. Use all to disable every category."),
      status_list: z.array(
        z.object({
          category_slug: z.string().max(2048),
          status: z.boolean(),
        })
      ).max(512).optional().describe("Per-category enable/disable list"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const assetId = resolved.asset.id;
      const statusList = params.status_list as { category_slug: ScanCategory; status: boolean }[] | undefined;

      const detailResult = await getAssetDetail(client, { asset_id: assetId });
      if (!detailResult.success || !detailResult.data?.asset) {
        return toToolError({
          ...detailResult,
          error: detailResult.error || detailResult.message || "Could not retrieve asset detail",
        });
      }

      // Categories are kept whatever if_premium is; CS only runs on Advanced Security assets (K17).
      const detailAsset = detailResult.data;
      const advancedSecurityEnabled = Boolean(detailAsset.if_premium);

      const enable = Array.isArray(params.enable)
        ? (params.enable as string[]).map((item) => item.trim()).filter(Boolean)
        : [];
      const disable = Array.isArray(params.disable)
        ? (params.disable as string[]).map((item) => item.trim()).filter(Boolean)
        : [];

      let normalizedStatusList = statusList ?? [];
      if (normalizedStatusList.length === 0 && (enable.length > 0 || disable.length > 0)) {
        const statusMap = new Map<string, boolean>();
        if (disable.some((item) => item.toLowerCase() === "all")) {
          for (const category of SCAN_CATEGORY_SLUGS) statusMap.set(category, false);
        }
        for (const item of disable) {
          if (item.toLowerCase() === "all") continue;
          statusMap.set(item, false);
        }
        for (const item of enable) statusMap.set(item, true);
        normalizedStatusList = [...statusMap.entries()].map(([category_slug, status]) => ({
          category_slug: category_slug as ScanCategory,
          status,
        }));
      }

      if (!normalizedStatusList || normalizedStatusList.length === 0) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Provide enable, disable, or status_list with at least one category",
        };
      }

      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_asset_scan_categories",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { status_list: normalizedStatusList },
            effect: `Updates ${normalizedStatusList.length} scan category setting(s) on 1 asset${advancedSecurityEnabled ? "" : " (Advanced Security is off: stored, applied to Continuous Security once it is on)"}.`,
          },
          params
        );
      }

      const result = await updateAssetScanCategories(client, {
        asset_id: assetId,
        status_list: normalizedStatusList,
      });
      if (result.success) {
        const ifPremium = result.data?.if_premium ?? advancedSecurityEnabled;
        return createToolResult({
          success: true,
          message: result.message || "Scan categories updated",
          data: result.data,
          info: {
            asset_id: assetId,
            asset: detailAsset.asset,
            if_premium: ifPremium,
            advanced_security_enabled: ifPremium,
            ...(ifPremium ? {} : { asset_manager_url: `${APP_ORIGIN}/asset-manager` }),
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== SCAN INTROSPECTION ====================
  {
    name: "get_scan_activity_logs",
    description: `Use when: user wants the step by step log of one group scan (activity log, ne oldu, adımlar), not scan lists.
Do not use when: scan_type is single; scan_type values are full, light, crawler, single.
Example: "show activity logs for this full scan"`,
    schema: z.object({
      slug: z.string().max(400).describe("Group scan slug"),
      scan_type: z.enum(["full", "light", "crawler", "single"]).optional().describe("full, light, or crawler. single is rejected."),
    }),
    handler: async (client, params) => {
      const slug = params.slug as string;
      const scanType = (params.scan_type as string) || "full";
      if (scanType === "single") {
        return {
          ok: false,
          code: "invalid_input",
          message: "Activity logs are for group scans (full, light, crawler). A single scan has no group activity log.",
        };
      }
      const result = await getScanActivityLogs(client, slug);

      const resultPathMap: Record<string, string> = {
        full: "result/group-scan",
        light: "result/group-scan",
        crawler: "result/crawl-only",
        single: "result/detail",
      };
      const resultPath = resultPathMap[scanType] || "result/group-scan";

      if (result.success) {
        const logs = result.data ?? [];
        return createToolResult({
          success: true,
          message: `${Array.isArray(logs) ? logs.length : 0} activity log entry/entries`,
          data: logs,
          info: {
            scan_result_url: `${APP_ORIGIN}/${resultPath}/${slug}`,
          },
        });
      }
      return toToolError(result);
    },
  },

  // ==================== REPORT EXTRAS ====================
  {
    name: "get_report_history",
    description: `Use when: past reports, or what changed since the last scan, for one asset (current: get_vulnerabilities).
Do not use when: they want current findings; use get_vulnerabilities.
Example: "when was example.com last reported on?"`,
    schema: z.object({
      scan_slug: z.string().max(2048).optional(),
      asset_id: z.number().optional(),
      asset: z.string().max(2048).optional(),
      uniq_report_value: z.string().max(2048).optional(),
      scan_output_slug: z.string().max(2048).optional(),
      port: z.number().optional(),
      show_changes: z.boolean().optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      order_by: z.enum(["scan_output_id", "started_at", "finished_at", "severity", "report_status", "asset", "name"]).optional(),
      order_type: z.enum(["asc", "desc"]).optional(),
    }),
    handler: async (client, params) => {
      const historyParams = { ...(params as Parameters<typeof getReportHistory>[1]) };
      const query = assetQuery(params);
      if (query) {
        const resolved = await requireExactAsset(client, query);
        if (!resolved.ok) return resolved.body;
        historyParams.asset_id = resolved.asset.id;
        historyParams.asset = resolved.asset.name;
      }
      const result = await getReportHistory(client, historyParams);
      if (result.success && result.data) {
        const reports = result.data.report ?? [];
        const page = result.data.page ?? ((historyParams.page as number | undefined) ?? 1);
        const per_page = result.data.per_page ?? ((historyParams.per_page as number | undefined) ?? 20);
        const paging = buildPaging({
          total: result.data.total_count ?? reports.length,
          page,
          perPage: per_page,
          shown: reports.length,
        });
        return createToolResult({
          success: true,
          message: `${reports.length} report(s) in history`,
          formatted:
            `${paging.line}\n` +
            (reports.length === 0
              ? "No report history found."
              : reports
                  .map((row) => `- ${(row as { name?: string }).name ?? "report"} | ${(row as { asset?: string }).asset ?? "unknown"}`)
                  .join("\n")),
          data: reports,
          total: paging.total,
          page: paging.page,
          per_page: paging.per_page,
          info: {
            total_count: result.data.total_count,
            reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return toToolError(result);
    },
  },
  // ==================== ACTION TOOLS ====================
  {
    name: "list_actions",
    description: `Use when: the user wants to browse the public action catalog.
Do not use when: they want their own assignments; use list_my_actions.
Example: "list available actions"`,
    schema: z.object({
      search_text: z.string().min(2).max(300).optional().describe("Search text"),
      action_uniq_uuid: z
        .string()
        .max(2048)
        .optional()
        .describe("Filter by action uuid, display name, or product slug"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page (max 100)"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
      assignment_filter: z.enum(["all", "assigned", "available"]).optional().default("all"),
    }),
    handler: async (client, params) => {
      const filter = typeof params.action_uniq_uuid === "string" ? params.action_uniq_uuid.trim() : "";
      if (filter) {
        const resolved = await requireExactCatalogAction(client, filter);
        if (!resolved.ok) return resolved.body;
        const item = resolved.action.catalog;
        if (!item) {
          return {
            ok: false,
            code: "not_found",
            message: `No action matches "${filter}".`,
            candidates: [],
          };
        }
        return createToolResult({
          success: true,
          message: `1 action(s) found`,
          formatted: formatActionCatalog([item]),
          data: [item],
          info: {
            total_count: 1,
            resolved: {
              action_uniq_uuid: resolved.action.action_uniq_uuid,
              name: resolved.action.name,
            },
            usage: "To assign an action, use the assign_action tool with its action_uniq_uuid",
          },
        });
      }
      const result = await listActionsCatalog(client, params as Parameters<typeof listActionsCatalog>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} action(s) found`,
          formatted: formatActionCatalog(items),
          data: items,
          info: {
            total_count: result.data.count,
            usage: "To assign an action, use the assign_action tool with its action_uniq_uuid",
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "list_my_actions",
    description: `Use when: the user wants their own action assignments and statuses.
Do not use when: they want the public catalog; use list_actions.
Example: "show my actions"`,
    schema: z.object({
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page (max 100)"),
      search_text: z.string().min(1).max(300).optional().describe("Search text"),
      status: z.array(z.union([z.literal(1), z.literal(2), z.literal(3)])).max(512).optional().describe("Filter by assignment status"),
      action_uniq_uuid: z.string().max(2048).optional().describe("Look up a single assignment"),
    }),
    handler: async (client, params) => {
      const result = await listMyActions(client, params as Parameters<typeof listMyActions>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} action assignment(s) found`,
          formatted: formatMyActions(items),
          data: items,
          info: {
            total_count: result.data.count,
            status_legend: ACTION_STATUS_LABELS,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "assign_action",
    description: `Use when: the user wants to assign an action from the catalog (write, needs approval).
Do not use when: the action uuid, name, or slug is unknown.
Example: "assign this action to me"`,
    schema: z.object({
      action_uniq_uuid: z
        .string()
        .min(3)
        .max(128)
        .describe("Catalog action uuid, display name, or product slug"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("Optional parameters overriding the action's suggested defaults"),
      interval: z.number().min(0).max(1000000).optional().describe("Optional automatic run interval, in minutes"),
      scan_slugs: z.array(z.string().max(2048)).max(5).optional().describe("Optional scan slugs that should auto-trigger this action once approved"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactCatalogAction(client, String(params.action_uniq_uuid));
      if (!resolved.ok) return resolved.body;
      const uuid = resolved.action.action_uniq_uuid;
      const name = resolved.action.name;
      const defs = normalizeSuggestedCustomParameters(resolved.action.suggested_custom_parameters);
      const customIn = params.custom_parameters as Record<string, unknown> | undefined;
      const validated = validateActionCustomParameters({
        customParameters: customIn,
        defs,
        mode: "assign",
        actionUuid: uuid,
      });
      if (!validated.ok) {
        return { ok: false, code: "invalid_input", message: validated.message };
      }
      const customParameters = validated.customParameters;
      const confirmParams = {
        ...params,
        action_uniq_uuid: uuid,
        ...(customParameters ? { custom_parameters: customParameters } : {}),
      };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "assign_action",
            target: { id: uuid, name },
            params: {
              action_uniq_uuid: uuid,
              name,
              ...(customParameters
                ? { custom_parameters: maskCustomParametersForPreview(customParameters, defs) }
                : {}),
              ...(params.interval !== undefined ? { interval: params.interval } : {}),
              ...(params.scan_slugs ? { scan_slugs: params.scan_slugs } : {}),
            },
            effect: "Assigns one action to your account.",
          },
          confirmParams
        );
      }
      const result = await assignAction(client, {
        action_uniq_uuid: uuid,
        ...(customParameters ? { custom_parameters: customParameters } : {}),
        ...(params.interval !== undefined ? { interval: params.interval as number } : {}),
        ...(params.scan_slugs ? { scan_slugs: params.scan_slugs as string[] } : {}),
      });
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assigned successfully",
          info: {
            action_uniq_uuid: uuid,
            name,
            note: "Assignment is pending approval (status=3) until approved in the S4E dashboard.",
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "update_action",
    description: `Use when: the user wants to change the schedule or settings of an assigned action (write, needs approval).
Do not use when: only the status should change.
Example: "run this action every 60 minutes"`,
    schema: z.object({
      action_uniq_uuid: z
        .string()
        .min(3)
        .max(128)
        .describe("Assigned action uuid, display name, or product slug"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("New custom parameters (replaces the stored ones)"),
      interval: z.number().int().min(0).max(1000000).optional().describe("Automatic run interval in minutes (e.g. 2880 = 2 days)"),
      scan_slugs: z.array(z.string().max(2048)).max(5).optional().describe("Scan slugs that auto-trigger this action"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAssignedOrCatalogAction(
        client,
        String(params.action_uniq_uuid)
      );
      if (!resolved.ok) return resolved.body;
      const uuid = resolved.action.action_uniq_uuid;
      const name = resolved.action.name;
      const defs = normalizeSuggestedCustomParameters(resolved.action.suggested_custom_parameters);
      const customIn = params.custom_parameters as Record<string, unknown> | undefined;
      const validated = validateActionCustomParameters({
        customParameters: customIn,
        defs,
        mode: "update",
        actionUuid: uuid,
      });
      if (!validated.ok) {
        return { ok: false, code: "invalid_input", message: validated.message };
      }
      const customParameters = validated.customParameters;
      let stored: Record<string, unknown> = {};
      if (customIn !== undefined) {
        const assignment = resolved.action.assignment;
        if (
          assignment?.custom_parameters &&
          typeof assignment.custom_parameters === "object" &&
          !Array.isArray(assignment.custom_parameters)
        ) {
          stored = assignment.custom_parameters as Record<string, unknown>;
        } else {
          const mine = await listMyActions(client, { action_uniq_uuid: uuid });
          if (mine.success && mine.data) {
            const row = (mine.data.data || [])[0];
            if (
              row?.custom_parameters &&
              typeof row.custom_parameters === "object" &&
              !Array.isArray(row.custom_parameters)
            ) {
              stored = row.custom_parameters as Record<string, unknown>;
            }
          }
        }
      }
      const newKeys = new Set(Object.keys(customParameters || customIn || {}));
      const dropped = Object.keys(stored).filter((key) => !newKeys.has(key));
      const confirmParams = { ...params, action_uniq_uuid: uuid };
      if (!isConfirmed(params)) {
        let effect = "Updates one action assignment.";
        if (customIn !== undefined) {
          effect =
            dropped.length > 0
              ? `Updates one action assignment; replaces the stored parameters (drops: ${dropped.join(", ")}).`
              : "Updates one action assignment; replaces the stored parameters.";
        }
        return needsApproval(
          {
            action: "update_action",
            target: { id: uuid, name },
            params: {
              action_uniq_uuid: uuid,
              name,
              ...(customParameters
                ? { custom_parameters: maskCustomParametersForPreview(customParameters, defs) }
                : customIn !== undefined
                  ? { custom_parameters: {} }
                  : {}),
              ...(params.interval !== undefined ? { interval: params.interval } : {}),
              ...(params.scan_slugs ? { scan_slugs: params.scan_slugs } : {}),
            },
            effect,
          },
          confirmParams
        );
      }
      const result = await updateAction(client, {
        action_uniq_uuid: uuid,
        ...(customIn !== undefined
          ? { custom_parameters: (customParameters || {}) as Record<string, unknown> }
          : {}),
        ...(params.interval !== undefined ? { interval: params.interval as number } : {}),
        ...(params.scan_slugs ? { scan_slugs: params.scan_slugs as string[] } : {}),
      });
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assignment updated successfully",
          info: { action_uniq_uuid: uuid, name },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "get_action_output",
    description: `Use when: the user wants the result of one action run by its slug.
Do not use when: they want all runs; use list_action_runs instead.
Example: "show the output of this action run"`,
    schema: z.object({
      slug: z.string().min(3).max(64).describe("Run slug returned by trigger_action"),
    }),
    handler: async (client, params) => {
      const result = await getActionOutput(client, params as unknown as Parameters<typeof getActionOutput>[1]);
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: `Run status: ${ACTION_OUTPUT_STATUS_LABELS[result.data.status] ?? result.data.status}`,
          data: result.data,
          info: { status_legend: ACTION_OUTPUT_STATUS_LABELS },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "list_action_runs",
    description: `Use when: the user wants past runs of one assigned action, newest first.
Do not use when: they want one run output; use get_action_output.
Example: "how many runs of this action failed?"`,
    schema: z.object({
      action_uniq_uuid: z
        .string()
        .min(3)
        .max(128)
        .describe("Assigned action uuid, display name, or product slug"),
      status: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]).optional().describe("Filter by run status"),
      search_text: z.string().min(2).max(300).optional().describe("Search in output content and action name"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page (max 100)"),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAssignedOrCatalogAction(
        client,
        String(params.action_uniq_uuid)
      );
      if (!resolved.ok) return resolved.body;
      const uuid = resolved.action.action_uniq_uuid;
      const result = await listActionRuns(client, {
        ...(params as unknown as Parameters<typeof listActionRuns>[1]),
        action_uniq_uuid: uuid,
      });
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} run(s) returned`,
          formatted: formatActionRuns(items),
          data: items,
          info: {
            total_count: result.data.count,
            resolved: { action_uniq_uuid: uuid, name: resolved.action.name },
            status_legend: ACTION_OUTPUT_STATUS_LABELS,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "trigger_action",
    description: `Use when: the user wants to run an assigned action now (write, needs approval).
Do not use when: the assignment is pending or disabled.
Example: "run this action now"`,
    schema: z.object({
      action_uniq_uuid: z
        .string()
        .min(3)
        .max(128)
        .describe("Assigned action uuid, display name, or product slug"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("Optional parameters overriding the stored ones for this run only"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAssignedOrCatalogAction(
        client,
        String(params.action_uniq_uuid)
      );
      if (!resolved.ok) return resolved.body;
      const uuid = resolved.action.action_uniq_uuid;
      const name = resolved.action.name;
      const defs = normalizeSuggestedCustomParameters(resolved.action.suggested_custom_parameters);
      let stored: Record<string, unknown> = {};
      const assignment = resolved.action.assignment;
      if (
        assignment?.custom_parameters &&
        typeof assignment.custom_parameters === "object" &&
        !Array.isArray(assignment.custom_parameters)
      ) {
        stored = assignment.custom_parameters as Record<string, unknown>;
      } else {
        const mine = await listMyActions(client, { action_uniq_uuid: uuid });
        if (mine.success && mine.data) {
          const row = (mine.data.data || [])[0];
          if (
            row?.custom_parameters &&
            typeof row.custom_parameters === "object" &&
            !Array.isArray(row.custom_parameters)
          ) {
            stored = row.custom_parameters as Record<string, unknown>;
          }
        }
      }
      const customIn = params.custom_parameters as Record<string, unknown> | undefined;
      const validated = validateActionCustomParameters({
        customParameters: customIn,
        defs,
        mode: "trigger",
        stored,
        actionUuid: uuid,
      });
      if (!validated.ok) {
        return { ok: false, code: "invalid_input", message: validated.message };
      }
      const customParameters = validated.customParameters;
      const confirmParams = { ...params, action_uniq_uuid: uuid };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "trigger_action",
            target: { id: uuid, name },
            params: {
              action_uniq_uuid: uuid,
              name,
              ...(customParameters
                ? { custom_parameters: maskCustomParametersForPreview(customParameters, defs) }
                : {}),
            },
            effect: "Triggers one assigned action run.",
          },
          confirmParams
        );
      }
      const result = await triggerAction(client, {
        action_uniq_uuid: uuid,
        ...(customParameters ? { custom_parameters: customParameters } : {}),
      });
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: result.message || "Action triggered successfully",
          data: result.data,
          info: { action_uniq_uuid: uuid, name },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "delete_action",
    description: `Use when: the user wants to delete an action assignment (write, needs approval).
Do not use when: the user only wants to pause an action temporarily.
Example: "delete this action assignment"`,
    schema: z.object({
      action_uniq_uuid: z
        .string()
        .min(3)
        .max(128)
        .describe("Assigned action uuid, display name, or product slug"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAssignedOrCatalogAction(
        client,
        String(params.action_uniq_uuid)
      );
      if (!resolved.ok) return resolved.body;
      const uuid = resolved.action.action_uniq_uuid;
      const name = resolved.action.name;
      const confirmParams = { ...params, action_uniq_uuid: uuid };
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "delete_action",
            target: { id: uuid, name },
            params: { action_uniq_uuid: uuid, name },
            effect: "Deletes one action assignment.",
          },
          confirmParams
        );
      }
      const result = await deleteAction(client, { action_uniq_uuid: uuid });
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assignment deleted successfully",
          info: { action_uniq_uuid: uuid, name },
        });
      }
      return toToolError(result);
    },
  },
  // ==================== SERVICE MANAGER TOOLS ====================
  {
    name: "get_asset_services",
    description: `Use when: which ports or services are open on one named asset.
Do not use when: the asset name is ambiguous; return candidates first.
Example: "is port 443 open on example.com?"`,
    schema: z.object({
      asset: z.string().max(2048),
      port: z.number().int().min(1).max(65535).optional(),
    }),
    handler: async (client, params) => {
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      const port = params.port as number | undefined;
      const result = await listServices(client, {
        asset_ids: [resolved.asset.id],
        presence_state: "active",
        ...(port !== undefined ? { ports: [port] } : {}),
        page: 1,
        per_page: 100,
      });
      if (!result.success || !result.data) return toToolError(result);
      const rows = result.data.data || [];
      const compact = rows.map((row) => ({
        port: row.port,
        protocol: row.protocol_name ?? row.protocol_id ?? null,
        last_seen_at: row.last_seen_at,
        seen_count: row.seen_count,
      }));
      const paging = buildPaging({
        total: result.data.count ?? compact.length,
        page: 1,
        perPage: 100,
        shown: compact.length,
      });
      const message =
        port === undefined
          ? `${compact.length} open service(s) found on ${resolved.asset.name}`
          : compact.length > 0
            ? `Port ${port} is open on ${resolved.asset.name}`
            : `Port ${port} is not seen open on ${resolved.asset.name}`;
      return createToolResult({
        success: true,
        message,
        formatted:
          `${paging.line}\n` +
          (compact.length === 0
            ? "No services found."
            : compact
                .map((row) => `- ${resolved.asset.name}:${row.port} ${String(row.protocol ?? "unknown")}`)
                .join("\n")),
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        info: { total_count: paging.total },
      });
    },
  },
  {
    name: "list_assets_by_port",
    description: `Use when: which or how many assets expose a port or service (one asset's ports: get_asset_services).
Do not use when: they ask services for one asset; use get_asset_services.
Example: "assets with 22, 80, or 443 open"`,
    schema: z.object({
      ports: z.array(z.number().int().min(1).max(65535)).min(1).max(100),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const ports = params.ports as number[];
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listServices(client, {
        ports,
        presence_state: "active",
        page,
        per_page,
      });
      if (!result.success || !result.data) return toToolError(result);
      const rows = result.data.data || [];
      const grouped = new Map<number, { asset_id: number; asset: string; ports: number[] }>();
      for (const row of rows) {
        const current = grouped.get(row.asset_id) ?? {
          asset_id: row.asset_id,
          asset: row.asset,
          ports: [],
        };
        if (!current.ports.includes(row.port)) current.ports.push(row.port);
        grouped.set(row.asset_id, current);
      }
      const data = [...grouped.values()]
        .map((row) => ({ ...row, ports: row.ports.sort((left, right) => left - right) }))
        .sort((left, right) => left.asset.localeCompare(right.asset));
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      const rowsText =
        data.length === 0
          ? "No assets found."
          : data.map((row) => `- ${row.asset} (#${row.asset_id}): ${row.ports.join(", ")}`).join("\n");
      return createToolResult({
        success: true,
        message: `${data.length} asset(s) matched the requested port(s)`,
        formatted: `${paging.line}\n${rowsText}`,
        data,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
      });
    },
  },
  {
    name: "list_services",
    description: `Use when: detected services as asset and port rows, with reachable (false: stopped answering, scans skip it).
Do not use when: they only want counts; use count_services_by_port.
Example: "which services stopped answering?" (reachable=false)`,
    schema: z.object({
      ports: z.array(z.number().int()).max(512).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).max(512).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).max(512).optional().describe("Only these protocol ids"),
      protocol_ids_exclude: z.array(z.number().int()).max(512).optional().describe("Exclude these protocol ids"),
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      reachable: z
        .boolean()
        .optional()
        .describe("false: services that stopped answering (scans skip them), true: services that answer"),
      asset_ids: z.array(z.number().int()).max(512).optional().describe("Only these asset ids"),
      assets: z.array(z.string().max(2048)).max(512).optional().describe("Only these asset names (e.g. example.com)"),
      tag_ids: z.array(z.number().int()).max(512).optional().describe("Only assets with these tag ids"),
      order_by: z
        .enum([
          "port",
          "protocol_id",
          "seen_count",
          "missing_count",
          "first_seen_at",
          "last_seen_at",
          "last_updated_at",
          "reachable",
        ])
        .optional()
        .describe("Sort field (default last_updated_at); reachable with asc puts the unreachable services first"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page (max 500)"),
    }),
    handler: async (client, params) => {
      const result = await listServices(client, params as unknown as Parameters<typeof listServices>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} service(s) returned`,
          formatted: formatServiceList(items),
          data: items,
          info: {
            total_count: result.data.count,
            service_manager_url: `${APP_ORIGIN}/service-manager`,
          },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "count_services_by_port",
    description: `Use when: counts of assets per open port (listing the assets: list_assets_by_port).
Do not use when: they want service rows; use list_services instead.
Example: "which ports are most common?"`,
    schema: z.object({
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      reachable: z
        .boolean()
        .optional()
        .describe("false: services that stopped answering (scans skip them), true: services that answer"),
      ports: z.array(z.number().int()).max(512).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).max(512).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).max(512).optional().describe("Only these protocol ids"),
      asset_ids: z.array(z.number().int()).max(512).optional().describe("Only these asset ids"),
      assets: z.array(z.string().max(2048)).max(512).optional().describe("Only these asset names"),
      order_by: z.enum(["port", "asset_count"]).optional().describe("Sort field (default asset_count)"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(10).describe("Results per page (max 500)"),
    }),
    handler: async (client, params) => {
      const result = await countServicesByPort(client, params as unknown as Parameters<typeof countServicesByPort>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} port(s) returned`,
          formatted: formatPortCounts(items),
          data: items,
          info: { total_count: result.data.count },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "count_services_by_protocol",
    description: `Use when: the user wants how many services use each protocol.
Do not use when: they want service rows; use list_services instead.
Example: "how many HTTPS services do I have?"`,
    schema: z.object({
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      reachable: z
        .boolean()
        .optional()
        .describe("false: services that stopped answering (scans skip them), true: services that answer"),
      ports: z.array(z.number().int()).max(512).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).max(512).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).max(512).optional().describe("Only these protocol ids"),
      asset_ids: z.array(z.number().int()).max(512).optional().describe("Only these asset ids"),
      assets: z.array(z.string().max(2048)).max(512).optional().describe("Only these asset names"),
      tag_ids: z.array(z.number().int()).min(1).max(50).optional().describe("Only assets with these tag ids"),
      order_by: z.enum(["protocol_name", "count"]).optional().describe("Sort field (default count)"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(10).describe("Results per page (max 500)"),
    }),
    handler: async (client, params) => {
      const result = await countServicesByProtocol(client, params as unknown as Parameters<typeof countServicesByProtocol>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} protocol(s) returned`,
          formatted: formatProtocolCounts(items),
          data: items,
          info: { total_count: result.data.count },
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "set_service_scan_enabled",
    description: `Use when: the user wants to enable or disable scanning of services by port (write, needs approval).
Do not use when: no filter is given; at least one is required.
Example: "enable scanning for port 443 services"`,
    schema: z.object({
      if_scan_enabled: z.boolean().describe("true: scan the services, false: stop scanning them"),
      asset_ids: z.array(z.number().int()).max(512).optional().describe("Only these asset ids"),
      ports: z.array(z.number().int()).max(512).optional().describe("Only these ports"),
      protocol_ids: z.array(z.number().int()).max(512).optional().describe("Only these protocol ids"),
      presence_state: z.enum(["active", "passive"]).optional().describe("Only active or passive services"),
      tag_ids: z.array(z.number().int()).max(512).optional().describe("Only assets with these tag ids"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const p = params as unknown as Parameters<typeof setServiceScanEnabled>[1];
      if (!(p.asset_ids?.length || p.ports?.length || p.protocol_ids?.length || p.presence_state || p.tag_ids?.length)) {
        return {
          ok: false,
          code: "invalid_input",
          message: "At least one filter is required: asset_ids, ports, protocol_ids, presence_state or tag_ids",
        };
      }
      if (!isConfirmed(params)) {
        const filterCount =
          (p.asset_ids?.length ?? 0) +
          (p.ports?.length ?? 0) +
          (p.protocol_ids?.length ?? 0) +
          (p.tag_ids?.length ?? 0) +
          (p.presence_state ? 1 : 0);
        return needsApproval(
          {
            action: "set_service_scan_enabled",
            target: { id: "service-filters", name: "matching services" },
            params: {
              if_scan_enabled: p.if_scan_enabled,
              ...(p.asset_ids ? { asset_ids: p.asset_ids } : {}),
              ...(p.ports ? { ports: p.ports } : {}),
              ...(p.protocol_ids ? { protocol_ids: p.protocol_ids } : {}),
              ...(p.presence_state ? { presence_state: p.presence_state } : {}),
              ...(p.tag_ids ? { tag_ids: p.tag_ids } : {}),
            },
            effect: `Turns scanning ${p.if_scan_enabled ? "on" : "off"} for ${filterCount} filter set(s).`,
          },
          params
        );
      }
      const result = await setServiceScanEnabled(client, p);
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: `Scanning ${p.if_scan_enabled ? "enabled" : "disabled"} for ${result.data.updated} service(s)`,
          data: result.data,
        });
      }
      return toToolError(result);
    },
  },
  {
    name: "list_crawled_urls",
    description: `Use when: which URLs or endpoints the crawler found, by asset, port, method, status or date.
Do not use when: they want to start a crawl (start_crawler_scan) or crawl settings.
Example: "show crawled URLs for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_ids: z.array(z.number().int()).max(200).optional(),
      tag_ids: z.array(z.number().int()).max(200).optional(),
      port: z.preprocess(
        (value) =>
          value === undefined || value === null
            ? undefined
            : (Array.isArray(value) ? value : [value]).map((item) => Number(item)),
        z.array(z.number().int()).max(10).optional()
      ),
      endpoint: z.string().min(3).max(500).optional(),
      url: z.string().min(3).max(500).optional().describe("Alias for endpoint"),
      search: z.string().min(3).max(500).optional().describe("Alias for endpoint"),
      method: z.preprocess(
        (value) =>
          value === undefined || value === null
            ? undefined
            : (Array.isArray(value) ? value : [value]).map((item) => String(item).toUpperCase()),
        z.array(z.enum(HTTP_METHODS)).max(5).optional()
      ),
      status_code: z.preprocess(
        (value) =>
          value === undefined || value === null
            ? undefined
            : (Array.isArray(value) ? value : [value]).map((item) => Number(item)),
        z.array(z.number().int().min(100).max(599)).max(50).optional()
      ),
      crawler_slug: z.string().max(2048).optional(),
      until_date: z.number().int().optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      order_by: z
        .enum(["status_code", "method", "asset", "total_url", "finished_at", "started_at"])
        .optional(),
      order_type: z.enum(["asc", "desc"]).optional(),
    }),
    handler: async (client, params) => {
      const endpoint =
        (typeof params.endpoint === "string" && params.endpoint) ||
        (typeof params.url === "string" && params.url) ||
        (typeof params.search === "string" && params.search) ||
        undefined;
      let asset = typeof params.asset === "string" ? params.asset : undefined;
      if (asset) {
        const resolved = await requireExactAsset(client, asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listCrawledUrls(client, {
        ...(asset ? { asset } : {}),
        ...(Array.isArray(params.asset_ids) ? { asset_ids: params.asset_ids as number[] } : {}),
        ...(Array.isArray(params.tag_ids) ? { tag_ids: params.tag_ids as number[] } : {}),
        ...(Array.isArray(params.port) ? { port: params.port as number[] } : {}),
        ...(endpoint ? { endpoint } : {}),
        ...(Array.isArray(params.method) ? { method: params.method as typeof HTTP_METHODS[number][] } : {}),
        ...(Array.isArray(params.status_code) ? { status_code: params.status_code as number[] } : {}),
        ...(typeof params.crawler_slug === "string" ? { crawler_slug: params.crawler_slug } : {}),
        ...(typeof params.until_date === "number" ? { until_date: params.until_date } : {}),
        page,
        per_page,
        ...(typeof params.order_by === "string"
          ? { order_by: params.order_by as "status_code" | "method" | "asset" | "total_url" | "finished_at" | "started_at" }
          : {}),
        ...(typeof params.order_type === "string" ? { order_type: params.order_type as "asc" | "desc" } : {}),
      });
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      const rows = result.data.data || [];
      const compact = rows.map((row) => ({
        asset: row.asset ?? null,
        port: row.port ?? null,
        endpoint: row.endpoint ?? null,
        method: row.method ?? null,
        status_code: row.status_code ?? null,
        enrichment: row.if_enrichment
          ? row.enrichment_result ?? { present: true }
          : null,
        last_detected: row.finished_at ?? row.started_at ?? null,
      }));
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} crawled URL(s)`,
        formatted: `${paging.line}\n${compact.map((row) => `- ${row.method ?? "?"} ${row.endpoint ?? "?"} (${row.status_code ?? "?"}) on ${row.asset ?? "unknown"}:${row.port ?? "?"}`).join("\n") || "No crawled URLs."}`,
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "get_crawler_stats",
    description: `Use when: crawler URL totals, unique requests, or extension surface counts are needed.
Do not use when: they want the URL rows; use list_crawled_urls.
Example: "how many URLs did we crawl this month?"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      month: z.number().int().min(1).max(12).optional(),
    }),
    handler: async (client, params) => {
      let assetId = typeof params.asset_id === "number" ? params.asset_id : undefined;
      let asset = typeof params.asset === "string" ? params.asset : undefined;
      if (asset && assetId === undefined) {
        const resolved = await requireExactAsset(client, asset);
        if (!resolved.ok) return resolved.body;
        assetId = resolved.asset.id;
        asset = resolved.asset.name;
      }
      const month = typeof params.month === "number" ? params.month : undefined;
      const [urlsResult, uniqResult, surfaceResult] = await Promise.all([
        getMonthlyTotalUrl(client, { ...(assetId !== undefined ? { asset_id: assetId } : {}), ...(month !== undefined ? { month } : {}) }),
        getMonthlyUniqueRequest(client, { ...(assetId !== undefined ? { asset_id: assetId } : {}), ...(month !== undefined ? { month } : {}) }),
        asset || assetId !== undefined
          ? getExtensionSurfaceStats(client, {
              ...(assetId !== undefined ? { asset_id: assetId } : {}),
              ...(asset ? { asset } : {}),
            })
          : Promise.resolve({ success: true, data: undefined as undefined }),
      ]);
      const urlsRestricted = restrictedEmpty(urlsResult);
      if (urlsRestricted) return urlsRestricted;
      const uniqRestricted = restrictedEmpty(uniqResult);
      if (uniqRestricted) return uniqRestricted;
      const surfaceRestricted = restrictedEmpty(surfaceResult);
      if (surfaceRestricted) return surfaceRestricted;
      if (!urlsResult.success) return toToolError(urlsResult);
      if (!uniqResult.success) return toToolError(uniqResult);
      const urlRows = Array.isArray(urlsResult.data) ? urlsResult.data : [];
      const uniqRows = Array.isArray(uniqResult.data) ? uniqResult.data : [];
      const currentUrl = urlRows[0] ?? {};
      const previousUrl = urlRows[1] ?? {};
      const currentUniq = uniqRows[0] ?? {};
      const previousUniq = uniqRows[1] ?? {};
      const totalUrls = Number(currentUrl.total_url ?? 0);
      const uniqueRequests = Number(currentUniq.total_uniq_request ?? 0);
      const prevUrls = Number(previousUrl.total_url ?? 0);
      const prevUniq = Number(previousUniq.total_uniq_request ?? 0);
      return createToolResult({
        success: true,
        message: "Crawler stats",
        data: {
          asset: asset ?? null,
          asset_id: assetId ?? null,
          month: currentUrl.month ?? currentUniq.month ?? month ?? null,
          total_urls: totalUrls,
          unique_requests: uniqueRequests,
          change_from_previous_month: {
            total_urls: totalUrls - prevUrls,
            unique_requests: uniqueRequests - prevUniq,
          },
          extension_surface:
            surfaceResult.success && surfaceResult.data ? surfaceResult.data : null,
        },
      });
    },
  },
  {
    name: "list_threat_intelligence",
    description: `Use when: leaked credentials for assets; leaked passwords are never shown (see app).
Do not use when: they want scan findings; use get_vulnerabilities.
Example: "any leaked credentials for my domains?"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_ids: z.array(z.number().int()).max(10).optional(),
      status: z.preprocess((value) => {
        if (value === undefined || value === null || value === "") return undefined;
        if (typeof value === "number") return value;
        const map: Record<string, number> = {
          open: 0,
          in_progress: 1,
          "in progress": 1,
          fixed: 2,
          false_positive: 3,
          "false positive": 3,
          no_action_required: 4,
          "no action required": 4,
        };
        const key = String(value).toLowerCase();
        return map[key] ?? Number(value);
      }, z.number().int().min(0).max(4).optional()),
      search_text: z.string().max(2048).optional(),
      integration_type_slug: z.enum(THREAT_INTELLIGENCE_SLUGS).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      order_by: z.preprocess(
        (value) => (value === "breached_date" ? "created_at" : value),
        z.string().max(32).optional()
      ),
      order_type: z.enum(["asc", "desc"]).optional(),
    }),
    handler: async (client, params) => {
      const orderByRaw =
        typeof params.order_by === "string" && params.order_by.trim() ? params.order_by.trim() : undefined;
      const allowedOrderBy = new Set(["created_at", "username", "data"]);
      if (orderByRaw && !allowedOrderBy.has(orderByRaw)) {
        return {
          ok: false,
          code: "invalid_input",
          message:
            orderByRaw === "password"
              ? 'order_by "password" is not allowed'
              : `order_by must be one of created_at, username, data`,
        };
      }
      let assetIds = Array.isArray(params.asset_ids) ? (params.asset_ids as number[]) : undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listThreatIntelligence(client, {
        ...(assetIds ? { asset_ids: assetIds } : {}),
        ...(typeof params.status === "number" ? { status: params.status } : {}),
        ...(typeof params.search_text === "string" ? { search_text: params.search_text } : {}),
        ...(typeof params.integration_type_slug === "string"
          ? { integration_type_slug: params.integration_type_slug as (typeof THREAT_INTELLIGENCE_SLUGS)[number] }
          : {}),
        page,
        per_page,
        ...(orderByRaw
          ? { order_by: orderByRaw as "created_at" | "username" | "data" }
          : {}),
        ...(typeof params.order_type === "string" ? { order_type: params.order_type as "asc" | "desc" } : {}),
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const compact = compactThreatRows(result.data.data || []);
      const paging = buildPaging({
        total: result.data.count ?? compact.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} threat intelligence row(s)`,
        formatted: `${paging.line}\n${compact.map((row) => `- ${row.username ?? "?"} @ ${row.url ?? row.asset ?? "?"} (${row.platform ?? "unknown"}; password_present=${row.password_present})`).join("\n") || "No threat intelligence rows."}`,
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
        info: {
          password_note: "Leaked passwords are never shown here; open Threat Intelligence in the app to view them.",
        },
      });
    },
  },
  {
    name: "get_scan_terminal",
    description: `Use when: live scan terminal lines, optionally by asset, severity or scan name.
Do not use when: they want finished findings; use get_vulnerabilities.
Example: "show the scan terminal for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      scan_name: z.string().max(2048).optional(),
      scan: z.string().max(2048).optional().describe("Alias for scan_name"),
      scan_group_output_slug: z.string().max(2048).optional(),
      severity: z.array(z.number().int().min(1).max(5)).max(5).optional(),
      scan_status: z.preprocess((value) => {
        if (value === undefined || value === null || value === "") return undefined;
        const map: Record<string, number> = {
          queued: 0,
          running: 1,
          ongoing: 0,
          finished: 1,
          completed: 2,
          error: 2,
          failed: 3,
          cancelled: 4,
          canceled: 4,
          timeout: 5,
        };
        const toCode = (item: unknown) => {
          if (typeof item === "number") return item;
          const key = String(item).toLowerCase();
          return map[key] ?? Number(item);
        };
        return (Array.isArray(value) ? value : [value]).map(toCode).filter((item) => Number.isFinite(item));
      }, z.array(z.number().int()).max(20).optional()),
      status: z.preprocess((value) => {
        if (value === undefined || value === null || value === "") return undefined;
        return Array.isArray(value) ? value : [value];
      }, z.array(z.union([z.number().int(), z.string().max(64)])).max(20).optional()).describe("Alias for scan_status"),
      source: z.array(z.number().int()).max(20).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      limit: z.number().int().min(1).max(100).optional().describe("Alias for per_page"),
    }),
    handler: async (client, params) => {
      let asset = typeof params.asset === "string" ? params.asset : undefined;
      if (asset) {
        const resolved = await requireExactAsset(client, asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }
      const page = (params.page as number) || 1;
      // Terminal UI caps page size at 50 even though schema allows up to 100.
      const per_page = Math.min((params.per_page as number) || (params.limit as number) || 20, 50);
      const scanName =
        (typeof params.scan_name === "string" && params.scan_name) ||
        (typeof params.scan === "string" && params.scan) ||
        undefined;
      const scanStatus = (params.scan_status as number[] | undefined) ?? (params.status as number[] | undefined);
      const result = await getScanTerminal(client, {
        ...(asset ? { asset } : {}),
        ...(scanName ? { scan_name: scanName } : {}),
        ...(typeof params.scan_group_output_slug === "string"
          ? { scan_group_output_slug: params.scan_group_output_slug }
          : {}),
        ...(Array.isArray(params.severity) ? { severity: params.severity as number[] } : {}),
        ...(scanStatus ? { scan_status: scanStatus } : {}),
        ...(Array.isArray(params.source) ? { source: params.source as number[] } : {}),
        page,
        per_page,
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const items = result.data.items || [];
      const compact = items.map((item) => {
        const data = (item.data as Record<string, unknown> | undefined) ?? item;
        const severity = Number(data.severity ?? data.severity_id ?? 0) as 1 | 2 | 3 | 4 | 5;
        return {
          timestamp: item.created_at ?? data.created_at ?? null,
          severity: SEVERITY_LABELS[severity] ?? String(data.severity ?? "unknown"),
          line: String(data.message ?? data.text ?? data.scan_name ?? data.name ?? "(no message)"),
        };
      });
      const meta = result.data.metadata ?? {};
      const paging = buildPaging({
        total: Number(meta.total ?? compact.length),
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} terminal line(s)`,
        formatted: `${paging.line}\n${compact.map((row) => `- [${row.severity}] ${row.line}`).join("\n") || "No terminal lines."}`,
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
        ...(Array.isArray(meta.cloud_ips) ? { cloud_ips: meta.cloud_ips, cloud_ips_note: "Allowlist these S4E Cloud IPs if scans are blocked." } : {}),
      });
    },
  },
  {
    name: "get_monthly_stats",
    description: `Use when: monthly scan totals (executions, finished, error, inaccessible, findings).
Do not use when: they want crawler URL totals; use get_crawler_stats.
Example: "monthly scan stats for this account"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      month: z.number().int().min(1).max(12).optional(),
      until_date: z.number().int().optional(),
    }),
    handler: async (client, params) => {
      let assetId = typeof params.asset_id === "number" ? params.asset_id : undefined;
      if (typeof params.asset === "string" && params.asset.trim() && assetId === undefined) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetId = resolved.asset.id;
      }
      const result = await getMonthlyTotalStats(client, {
        ...(assetId !== undefined ? { asset_id: assetId } : {}),
        ...(typeof params.month === "number" ? { month: params.month } : {}),
        ...(typeof params.until_date === "number" ? { until_date: params.until_date } : {}),
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const rows = Array.isArray(result.data) ? result.data : [result.data as Record<string, unknown>];
      const row = (rows[0] ?? {}) as Record<string, unknown>;
      return createToolResult({
        success: true,
        message: "Monthly stats",
        data: {
          month: row.month ?? params.month ?? null,
          scan_executions: row.scan_executions ?? row.total_scans ?? row.total ?? null,
          finished: row.finished ?? row.finished_count ?? null,
          error: row.error ?? row.error_count ?? null,
          inaccessible: row.inaccessible ?? row.inaccessible_count ?? null,
          with_findings: row.with_findings ?? row.findings_count ?? null,
          total_url: row.total_url ?? null,
          total_uniq_request: row.total_uniq_request ?? null,
          raw: row,
        },
      });
    },
  },
  {
    name: "get_scan_timeline",
    description: `Use when: the scan activity timeline for assets over a date range (default last 7 days, max 90).
Do not use when: they only want port open/close events; use get_port_changes.
Example: "show the scan timeline for the last week"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_ids: z.array(z.number().int()).max(200).optional(),
      started_at: z.number().int().min(0).optional(),
      finished_at: z.number().int().min(0).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
      active_only: z.boolean().optional(),
    }),
    handler: async (client, params) => {
      let assetIds = Array.isArray(params.asset_ids) ? (params.asset_ids as number[]) : undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
      }
      const window = resolveTimelineWindow({
        started_at: typeof params.started_at === "number" ? params.started_at : undefined,
        finished_at: typeof params.finished_at === "number" ? params.finished_at : undefined,
      });
      if (!window.ok) return { ok: false, code: window.code, message: window.message };
      const { startedAt, finishedAt } = window;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      if (params.active_only === true) {
        const active = await getActiveTimeline(client, {
          ...(assetIds ? { asset_ids: assetIds } : {}),
          started_at: startedAt,
          finished_at: finishedAt,
        });
        const activeRestricted = restrictedEmpty(active);
        if (activeRestricted) return activeRestricted;
        if (!active.success) return toToolError(active);
        return createToolResult({
          success: true,
          message: "Active timeline",
          data: {
            active_count: active.data?.total_count ?? 0,
            started_at: startedAt,
            finished_at: finishedAt,
          },
        });
      }
      // API timeline-list has no page/per_page; slice client-side.
      const result = await getTimelineList(client, {
        ...(assetIds ? { asset_ids: assetIds } : {}),
        started_at: startedAt,
        finished_at: finishedAt,
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const items = result.data.items || [];
      const compact = items.map((row) => ({
        time: row.start_at ?? row.started_at ?? row.time ?? null,
        asset: Array.isArray(row.assets)
          ? (row.assets as Array<{ asset?: string }>).map((a) => a.asset).filter(Boolean).join(", ")
          : row.asset ?? null,
        event: row.event ?? row.scan_status ?? row.source ?? "scan",
        detail: row.detail ?? (typeof row.total_scans === "number" ? `${row.total_scans} scan(s)` : null),
      }));
      const start = (page - 1) * per_page;
      const pageRows = compact.slice(start, start + per_page);
      const paging = buildPaging({ total: compact.length, page, perPage: per_page, shown: pageRows.length });
      return createToolResult({
        success: true,
        message: `${pageRows.length} timeline event(s)`,
        formatted: `${paging.line}\n${pageRows.map((row) => `- ${row.time}: ${row.asset ?? "?"} (${row.event})`).join("\n") || "No timeline events."}`,
        data: pageRows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "get_port_changes",
    description: `Use when: ports that opened or closed (active/passive) on assets in a date range (max 90 days).
Do not use when: they want the full scan timeline; use get_scan_timeline.
Example: "which ports changed in the last week?"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_ids: z.array(z.number().int()).max(200).optional(),
      started_at: z.number().int().min(0).optional(),
      finished_at: z.number().int().min(0).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      let assetIds = Array.isArray(params.asset_ids) ? (params.asset_ids as number[]) : undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
      }
      const window = resolveTimelineWindow({
        started_at: typeof params.started_at === "number" ? params.started_at : undefined,
        finished_at: typeof params.finished_at === "number" ? params.finished_at : undefined,
      });
      if (!window.ok) return { ok: false, code: window.code, message: window.message };
      const { startedAt, finishedAt } = window;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      // API timeline-list has no page/per_page; filter and slice client-side.
      const result = await getTimelineList(client, {
        ...(assetIds ? { asset_ids: assetIds } : {}),
        started_at: startedAt,
        finished_at: finishedAt,
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      const items = (result.data.items || []).filter((row) => isPortChangeEvent(row));
      const compact = items.map((row) => ({
        asset: (row.asset as string | undefined) ?? null,
        port: (row.port as number | undefined) ?? null,
        protocol: (row.protocol as string | undefined) ?? null,
        state: (row.state as string | undefined) ?? (row.event as string | undefined) ?? null,
        seen_at: row.seen_at ?? row.time ?? row.start_at ?? null,
      }));
      const start = (page - 1) * per_page;
      const pageRows = compact.slice(start, start + per_page);
      const paging = buildPaging({ total: compact.length, page, perPage: per_page, shown: pageRows.length });
      return createToolResult({
        success: true,
        message: `${pageRows.length} port change(s)`,
        formatted: `${paging.line}\n${pageRows.map((row) => `- ${row.asset ?? "?"}:${row.port ?? "?"} ${row.state ?? "?"}`).join("\n") || "No port changes."}`,
        data: pageRows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  ...(OPS_TOOL_DEFINITIONS as ToolDefinition[]),
  ...(TASK31_TOOL_DEFINITIONS as ToolDefinition[]),
  ...(TASK33_TOOL_DEFINITIONS as ToolDefinition[]),
  ...(TASK39_TOOL_DEFINITIONS as ToolDefinition[]),
  ...(AI_ANALYSIS_TOOL_DEFINITIONS as ToolDefinition[]),
];

// Find tool by name
export function getToolByName(name: string): ToolDefinition | undefined {
  return TOOL_DEFINITIONS.find((t) => t.name === name);
}

// Get all tool names
export function getToolNames(): string[] {
  return TOOL_DEFINITIONS.map((t) => t.name);
}
