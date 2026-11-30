/**
 * Tool Registry - Central tool definitions
 * Used by the HTTP entry point (src/http.ts).
 */

import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { APP_ORIGIN } from "../core/config.js";
import { createToolResult } from "../core/index.js";
import { clientAssetCatalog } from "../core/resolve-client.js";
import { resolveAsset } from "../core/resolve.js";
import { assetQuery, requireAssetId, requireExactAsset, resolveQueries } from "./asset-gate.js";
import { explainOwnership, ownershipMessage } from "./ownership.js";
import {
  // User tools
  verifyToken,
  getUserInfo,
  getPackageInfo,
  // Help tools
  getHelp,
  listTopics,
  HelpTopic,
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
  updateAssetScanCategories,
  updateAssetDescription,
  formatAssetList,
  ASSET_DESCRIPTION_MIN_LENGTH,
  ASSET_DESCRIPTION_MAX_LENGTH,
  // Risk tools
  getAssetRiskScoreV2,
  getAssetScoreHistory,
  AssetRiskItem,
  // Crawler tools
  getCrawlerSettings,
  addExcludedUrls,
  addIncludedUrls,
  updateCrawlerHeader,
  formatCrawlerSettings,
  // Report tools
  getVulnerabilities,
  getSeveritySummary,
  exportReport,
  getReportHistory,
  formatVulnerabilityList,
  formatSeveritySummary,
  Severity,
  ReportStatus,
  // Dashboard tools
  getScanHistoryGroup,
  getOpenPorts,
  getUserRiskScore,
  formatGroupScanHistory,
  formatOpenPorts,
  formatSecuritySummary,
  GROUP_SCAN_STATUS_LABELS,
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
  ACTION_STATUS_LABELS,
  ACTION_OUTPUT_STATUS_LABELS,
  listServices,
  countServicesByPort,
  countServicesByProtocol,
  setServiceScanEnabled,
  formatServiceList,
  formatPortCounts,
  formatProtocolCounts,
} from "./index.js";
import type { AssetRiskDetail } from "./index.js";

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

function buildScanCategoryStatusHelp() {
  return {
    categories: [...SCAN_CATEGORY_SLUGS],
    status_meaning: {
      true: "Enables the scan category for the asset",
      false: "Disables the scan category for the asset",
    },
    example_status_list: [
      {
        category_slug: "dns-controls",
        status: true,
      },
      {
        category_slug: "ssl-controls",
        status: false,
      },
    ],
  };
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

const NEEDS_APPROVAL =
  "Do not call this until the user has approved the exact target and the change.";

// ============================================
// Tool Definitions
// ============================================

export const TOOL_DEFINITIONS: ToolDefinition[] = [
  // ==================== USER TOOLS ====================
  {
    name: "verify_token",
    description: "Verify if the S4E.io API token is valid",
    schema: z.object({}),
    handler: async (client) => {
      const result = await verifyToken(client);
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: "Token is valid",
          user: result.data,
        });
      }
      return createToolResult({
        success: false,
        message: "Token is invalid",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_user_info",
    description: "Get S4E.io account information",
    schema: z.object({}),
    handler: async (client) => {
      const result = await getUserInfo(client);
      return createToolResult(result);
    },
  },

  // ==================== HELP TOOLS ====================
  {
    name: "get_help",
    description: `Get help about S4E.io. Topics: overview, quickstart, asset_guide, troubleshooting, about,
user:verify_token, user:info, user:api_token, scan:overview, scan:full_scan, scan:light_scan,
scan:crawler_scan, asset:overview, asset:list_assets, asset:asset_detail, asset:verify_asset,
asset:add_assets, asset:check_ownership, crawler:overview, crawler:get_settings, crawler:excluded_urls,
crawler:included_urls, crawler:custom_headers, report:overview, report:get_vulnerabilities,
report:severity_summary, report:export_report, report:vulnerability_categories, dashboard:overview,
dashboard:security_summary, dashboard:scan_history, dashboard:open_ports, dashboard:monthly_stats,
action:overview, action:catalog, action:assign, action:update, action:trigger, action:output, action:history,
action:delete, action:list_my, service:overview, service:list, service:counts, service:scan_enabled`,
    schema: z.object({
      topic: z.string().optional().default("overview").describe("Help topic"),
    }),
    handler: async (_client, params) => {
      const topic = (params.topic as string) || "overview";
      const helpText = getHelp(topic as HelpTopic);
      return { content: [{ type: "text" as const, text: helpText }] };
    },
  },
  {
    name: "list_help_topics",
    description: "List all available help topics",
    schema: z.object({}),
    handler: async () => {
      const topicList = listTopics();
      return { content: [{ type: "text" as const, text: topicList }] };
    },
  },

  // ==================== SCAN TOOLS ====================
  {
    name: "start_full_scan",
    description: `${NEEDS_APPROVAL}
Start a comprehensive security scan (Full Scan).
10,000+ vulnerability checks: SQL Injection, XSS, SSRF, CSRF, XXE, DNS, SSL, misconfiguration.
Pass either 'asset' (domain — resolved to asset_id) OR 'asset_id' directly to skip lookup.`,
    schema: z.object({
      asset: z.string().optional().describe("Domain or IP (e.g. example.com). Server resolves to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips lookup."),
    }),
    handler: async (client, params) => {
      const asset = params.asset as string | undefined;
      const assetId = params.asset_id as number | undefined;
      const result = await startFullScan(client, { asset, assetId });
      if ("ok" in result) return result;
      const label = asset ?? `asset_id ${assetId}`;
      if (result.success && result.data) {
        const scanId = result.data.scan_id;
        return createToolResult({
          success: true,
          message: `Full scan started: ${label}`,
          data: result.data,
          info: {
            scan_type: "Full Scan",
            description: "Comprehensive security scan with 10,000+ vulnerability checks",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/group-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to start full scan",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "start_light_scan",
    description: `${NEEDS_APPROVAL}
Start a quick security scan (Light Scan).
Basic checks: DNS, SSL/TLS, misconfiguration, network vulnerabilities.
Pass either 'asset' (domain — resolved to asset_id) OR 'asset_id' directly to skip lookup.`,
    schema: z.object({
      asset: z.string().optional().describe("Domain or IP (e.g. example.com). Server resolves to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips lookup."),
    }),
    handler: async (client, params) => {
      const asset = params.asset as string | undefined;
      const assetId = params.asset_id as number | undefined;
      const result = await startLightScan(client, { asset, assetId });
      if ("ok" in result) return result;
      const label = asset ?? `asset_id ${assetId}`;
      if (result.success && result.data) {
        const scanId = result.data.scan_id;
        return createToolResult({
          success: true,
          message: `Light scan started: ${label}`,
          data: result.data,
          info: {
            scan_type: "Light Scan",
            description: "Quick scan with basic security checks",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/group-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to start light scan",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "start_crawler_scan",
    description: `${NEEDS_APPROVAL}
Discover URLs and links (Crawler Scan).
Does not perform security tests, only maps the site structure.
Pass either domain string in 'asset' (server resolves to asset_id) OR pass 'asset_id' directly to skip lookup.`,
    schema: z.object({
      asset: z.string().optional().describe("Domain to crawl (e.g. example.com). Server will resolve to asset_id."),
      asset_id: z.number().optional().describe("Numeric asset id (from list_assets). Skips the lookup step — use when you already know it."),
    }),
    handler: async (client, params) => {
      const asset = params.asset as string | undefined;
      const assetId = params.asset_id as number | undefined;
      const result = await startCrawlerScan(client, { asset, assetId });
      if ("ok" in result) return result;
      const label = asset ?? `asset_id ${assetId}`;
      if (result.success && result.data) {
        const scanId = result.data.scan_id;
        return createToolResult({
          success: true,
          message: `Crawler scan started: ${label}`,
          data: result.data,
          info: {
            scan_type: "Crawler Scan",
            description: "URL discovery scan that maps site structure",
            note: "This scan does NOT perform security tests",
            scan_result_url: scanId ? `${APP_ORIGIN}/result/crawl-only/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to start crawler scan",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "check_capability",
    description: `Check if S4E can perform a specific security check.
Use this when users ask "Can S4E do this?" or "Can it scan for SQL injection?".
Examples: "sql injection", "xss", "ssl", "dns", "cve-2021-44228", "log4j", "subdomain", "port scan"`,
    schema: z.object({
      query: z.string().describe("Security feature to search for (e.g. 'sql injection', 'xss', 'ssl certificate', 'cve')"),
    }),
    handler: async (client, params) => {
      const query = params.query as string;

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
      const allScans: Array<{ slug: string; name: string; description?: string; cvss_score?: number }> = [];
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
        const scanList = allScans.slice(0, 10).map(s => {
          const score = s.cvss_score ? ` (CVSS: ${s.cvss_score})` : "";
          return `- **${s.name}**${score}\n  Slug: \`${s.slug}\``;
        }).join("\n");

        return createToolResult({
          success: true,
          message: `Yes! S4E can perform ${allScans.length} different checks related to "${query}"`,
          answer: `✅ S4E supports this feature!`,
          found_scans: allScans.slice(0, 10),
          formatted: `# Can S4E Check "${query}"?\n\n✅ **YES!** ${allScans.length} related scan(s) found:\n\n${scanList}`,
          info: {
            how_to_use: `To start one of these scans, use the start_single_scan tool`,
            example: `start_single_scan(asset: "example.com", slug: "${allScans[0].slug}")`,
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
            return createToolResult({
              success: true,
              message: `No direct results for "${query}" but related scans found in "${categoryMatch}" category`,
              answer: `🔍 No direct match, but a related category was found`,
              found_scans: scans.slice(0, 5),
              info: {
                category: categoryMatch,
                suggestion: "Try a more specific term or use list_scans to see all scans",
              },
            });
          }
        }
      }

      return createToolResult({
        success: false,
        message: `No scan found related to "${query}"`,
        answer: `❌ This feature is not currently supported or may exist under a different name`,
        info: {
          suggestions: [
            "Try different keywords (e.g. 'injection' instead of 'sql')",
            "Use the list_scans tool to see all available scans",
            "Browse categories: dns-controls, ssl-controls, web-vulnerabilities",
          ],
          available_categories: categories,
        },
      });
    },
  },
  {
    name: "list_scans",
    description: `List available scan types.
Categories: dns-controls, ssl-controls, misconfiguration, network-vulnerabilities, web-vulnerabilities, information-scans, product-based-web-vulnerabilities, product-based-network-vulnerabilities, exposed-panels, ai-generated`,
    schema: z.object({
      query: z.string().optional().describe("Search text (e.g. 'cve', 'sql', 'xss')"),
      category: z.string().optional().describe("Category filter (e.g. 'dns-controls')"),
      page: z.number().optional().default(1).describe("Page number"),
      per_page: z.number().optional().default(20).describe("Results per page"),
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
        return createToolResult({
          success: true,
          message: `${scans.length} scan type(s) found`,
          formatted: formatScanList(scans),
          data: scans,
          info: {
            total_count: result.data.total_count,
            page,
            categories: [
              "dns-controls", "ssl-controls", "misconfiguration",
              "network-vulnerabilities", "web-vulnerabilities",
              "information-scans", "exposed-panels", "ai-generated"
            ],
            usage: "To start a specific scan, use the start_single_scan tool",
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve scan list",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "start_single_scan",
    description: `${NEEDS_APPROVAL}
Start a single vulnerability check (Single Scan).
Use when the user names one check, such as a TXT lookup or one CVE.
Do not use for a full or light scan. Find the slug with list_scans.
The asset name is resolved first. A similar name is not scanned.
Example: "run txt-record-lookup on vertil.s4e.link".`,
    schema: z.object({
      asset: z.string().max(2048).describe("Domain, IP, or asset id"),
      slug: z.string().max(2048).describe("Scan slug (e.g. txt-record-lookup)"),
      port: z.number().int().min(1).max(65535).optional().describe("Port number (optional)"),
    }),
    handler: async (client, params) => {
      const slug = params.slug as string;
      const port = params.port as number | undefined;
      const resolved = await requireExactAsset(client, String(params.asset ?? ""));
      if (!resolved.ok) return resolved.body;
      const asset = resolved.asset.name;

      const result = await startSingleScan(client, {
        asset,
        slug,
        ...(port ? { port } : {}),
      });

      if (result.success && result.data) {
        const scanId = result.data.scan_id;
        return createToolResult({
          success: true,
          message: `Single scan started: ${slug} -> ${asset}`,
          data: result.data,
          info: {
            scan_type: "Single Scan",
            scan_slug: slug,
            asset,
            scan_result_url: scanId ? `${APP_ORIGIN}/result/single-scan/${scanId}` : undefined,
            all_reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to start single scan",
        error: result.error || result.message,
      });
    },
  },

  // ==================== ASSET TOOLS ====================
  {
    name: "find_assets",
    description: `Find an account asset by id or name before using any other asset tool.
Returns kind=exact, kind=similar, or not_found.
If kind is similar, ask the user which candidate they mean. Do not pick one yourself.
Use this for loose names ("asdf"), typos, and names with www or https.`,
    schema: z.object({
      query: z.string().describe("Asset id, domain, or partial name"),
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
    description: `List assets as compact rows: id, name, type, risk, last_scan.
Use for "what do I have". Use find_assets for a loose name, get_asset_detail for one asset.
Do not use this when the user named one site.`,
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
        return createToolResult({
          success: true,
          message: `${assets.length} asset(s) found`,
          formatted: formatAssetList(assets),
          data: compact,
          info: {
            total_count: result.data.count,
            page,
            per_page,
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve asset list",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_asset_detail",
    description: `Get one asset's detail. Pass a name or id.
Use after find_assets returned kind=exact. If the name is ambiguous, this returns candidates and does not guess.
Example: "show vertil.s4e.link".`,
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

        return createToolResult({
          success: true,
          message: `Asset detail: ${asset}`,
          data: result.data,
          risk_analysis: riskAnalysis,
          info: {
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
            risk_source: riskItem ? "/risk/asset-score" : null,
            actions: [
              "To start a scan: 'start full scan'",
              "To see vulnerabilities: 'list vulnerabilities'",
              "To see risk history: 'get asset risk history'",
            ],
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve asset detail",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_asset_risk_score",
    description: `Risk scores for the account, or for the assets you name.
A filter is optional. Use this for "how risky are we", not for the finding list.
Example: "risk score for vertil.s4e.link".`,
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

      return createToolResult({
        success: false,
        message: "Failed to retrieve asset risk scores",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_asset_risk_history",
    description: "Get historical risk scores for assets. Shows how risk score changed over time.",
    schema: z.object({
      asset: z.string().optional().describe("Single asset name (domain or IP)"),
      assets: z.array(z.string().max(2048)).max(50).optional().describe("Asset names"),
      asset_ids: z.array(z.number()).max(50).optional().describe("Asset IDs to filter"),
      tag: z.string().max(2048).optional().describe("Tag to filter assets"),
      page: z.number().int().min(1).max(100).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(100).optional().default(20).describe("Results per page"),
      order_by: z.enum(["calculated_at", "risk_score", "asset_id"]).optional().default("calculated_at"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
    }),
    handler: async (client, params) => {
      const asset = params.asset as string | undefined;
      const assetList = params.assets as string[] | undefined;
      const asset_ids = params.asset_ids as number[] | undefined;
      const tag = params.tag as string | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const order_by = (params.order_by as "calculated_at" | "risk_score" | "asset_id") || "calculated_at";
      const order_type = (params.order_type as "asc" | "desc") || "desc";

      const requested = [...(asset ? [asset] : []), ...(assetList ?? [])];
      let assetNames: string[] = [];
      if (requested.length > 0) {
        const resolved = await resolveQueries(client, requested);
        if (!resolved.ok) return resolved.body;
        assetNames = resolved.assets.map((item) => item.name);
      }

      if (!asset_ids?.length && assetNames.length === 0 && !tag) {
        return createToolResult({
          success: false,
          message: "At least one filter is required",
          error: "Provide asset, assets, asset_ids, or tag",
        });
      }

      const result = await getAssetScoreHistory(client, {
        ...(asset_ids?.length ? { asset_ids } : {}),
        ...(assetNames.length ? { assets: assetNames } : {}),
        ...(tag ? { tag } : {}),
        page,
        per_page,
        order_by,
        order_type,
      });

      if (result.success && result.data) {
        const history = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${history.length} risk history record(s) found`,
          data: {
            history: history.map((entry) => ({
              ...entry,
              risk_analysis: buildRiskAnalysis(entry),
            })),
            count: result.data.count,
          },
          info: {
            risk_score_note: "High score = Secure (100 is best), Low score = Risky",
            dashboard_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }

      return createToolResult({
        success: false,
        message: "Failed to retrieve asset risk history",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "add_assets",
    description: `${NEEDS_APPROVAL} Add new assets. Multiple domains, IPs or CIDRs can be added. Ownership is checked first.`,
    schema: z.object({
      assets: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("Assets to add"),
      description: z.string().max(300).optional().describe("Asset description"),
    }),
    handler: async (client, params) => {
      const description = params.description as string | undefined;
      const assetList = (params.assets as string[]) ?? [];

      if (assetList.length === 0) {
        return createToolResult({
          success: false,
          message: "At least one asset is required",
          error: "Asset list is empty",
        });
      }

      // 1. Check ownership first
      const ownershipResult = await checkAssetOwnership(client, { assets: assetList });

      if (!ownershipResult.success) {
        return createToolResult({
          success: false,
          message: "Ownership check failed",
          error: ownershipResult.error || ownershipResult.message,
        });
      }

      // 2. Analyze ownership results
      const ownershipData = ownershipResult.data as { results?: Array<{ asset: string; available: boolean; reason?: string }> } | null;
      const results = ownershipData?.results || [];

      const availableAssets: string[] = [];
      const unavailableAssets: Array<{ asset: string; reason: string }> = [];

      for (const assetToCheck of assetList) {
        const ownershipInfo = results.find((r) => r.asset === assetToCheck);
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
          // If no result from ownership API, try adding anyway
          availableAssets.push(assetToCheck);
        }
      }

      // 3. If no available assets, return error
      if (availableAssets.length === 0) {
        return createToolResult({
          success: false,
          message: "No assets could be added - all are already owned by others",
          data: {
            unavailable_assets: unavailableAssets,
          },
          info: {
            note: "These assets are already claimed by other users",
          },
        });
      }

      // 4. Add available assets
      const addResult = await addAssets(client, {
        assets: availableAssets,
        source: "manuel",
        ...(description ? { description } : {}),
      });

      if (addResult.success) {
        return createToolResult({
          success: true,
          message: `${availableAssets.length} asset addition request sent`,
          data: {
            added: addResult.data,
            available_assets: availableAssets,
            unavailable_assets: unavailableAssets.length > 0 ? unavailableAssets : undefined,
          },
          info: {
            assets_added: availableAssets,
            assets_skipped: unavailableAssets.length > 0
              ? `${unavailableAssets.length} asset(s) skipped because they are already owned by others`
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
      return createToolResult({
        success: false,
        message: "Failed to add assets",
        error: addResult.error || addResult.message,
      });
    },
  },
  {
    name: "check_asset_ownership",
    description: `Check whether these names can be added.
Answers owned by you, owned by another account, or available. Pass an array, not a comma-separated string.
Example: "can I add example.com?".`,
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
    description: "Check if assets have valid format/type (domain, IP, CIDR)",
    schema: z.object({
      assets: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("Assets to check"),
    }),
    handler: async (client, params) => {
      const assetList = (params.assets as string[]) ?? [];

      if (assetList.length === 0) {
        return createToolResult({
          success: false,
          message: "At least one asset is required",
          error: "Asset list is empty",
        });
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
      return createToolResult({
        success: false,
        message: "Type check failed",
        error: result.error || result.message,
      });
    },
  },

  // ==================== CRAWLER TOOLS ====================
  {
    name: "get_crawler_settings",
    description: "Get crawler settings. Shows the crawler configuration for a specific asset",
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve crawler settings",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "add_excluded_urls",
    description: `${NEEDS_APPROVAL} Exclude URLs from the crawler. Those patterns will not be scanned.`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("URLs to exclude"),
    }),
    handler: async (client, params) => {
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const asset_id = resolvedId;
      const urlList = (params.urls as string[]) ?? [];

      if (urlList.length === 0) {
        return createToolResult({
          success: false,
          message: "At least one URL is required",
          error: "URL list is empty",
        });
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
      return createToolResult({
        success: false,
        message: "Failed to exclude URLs",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "add_included_urls",
    description: `${NEEDS_APPROVAL} Add URLs the crawler must always visit.`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512).describe("URLs to include"),
    }),
    handler: async (client, params) => {
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const asset_id = resolvedId;
      const urlList = (params.urls as string[]) ?? [];

      if (urlList.length === 0) {
        return createToolResult({
          success: false,
          message: "At least one URL is required",
          error: "URL list is empty",
        });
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
      return createToolResult({
        success: false,
        message: "Failed to add URLs",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "update_crawler_header",
    description: `${NEEDS_APPROVAL} Update crawler headers, such as Authorization.`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      header_name: z.string().max(2048).describe("Header name (e.g. Authorization)"),
      header_value: z.string().max(2048).describe("Header value"),
    }),
    handler: async (client, params) => {
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const asset_id = resolvedId;
      const header_name = params.header_name as string;
      const header_value = params.header_value as string;

      if (!header_name || !header_value) {
        return createToolResult({
          success: false,
          message: "Header name and value are required",
          error: "Missing parameter",
        });
      }

      const headers: Record<string, string> = {
        [header_name]: header_value,
      };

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
      return createToolResult({
        success: false,
        message: "Failed to update header",
        error: result.error || result.message,
      });
    },
  },

  // ==================== REPORT TOOLS ====================
  {
    name: "get_vulnerabilities",
    description: `List findings. Severity is a number array: 1 info, 2 low, 3 medium, 4 high, 5 critical.
Status is a number array: 0 open, 1 fixed, 4 false positive.
Use for "is there SQLi on this asset" after the asset is exact. Do not pass severity as a string.
Example: "critical findings on vertil.s4e.link".`,
    schema: z.object({
      asset: z.string().max(2048).optional().describe("Domain, IP, or asset id"),
      severity: z.array(z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4), z.literal(5)])).max(5).optional(),
      status: z.array(z.union([z.literal(0), z.literal(1), z.literal(4)])).max(3).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const severity = params.severity as Severity[] | undefined;
      const status = params.status as ReportStatus[] | undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      let asset: string | undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        asset = resolved.asset.name;
      }

      const result = await getVulnerabilities(client, {
        page,
        per_page,
        ...(asset ? { asset } : {}),
        ...(severity ? { severity } : {}),
        ...(status ? { report_status: status } : {}),
      });

      if (result.success && result.data) {
        const reports = result.data.report || [];
        return createToolResult({
          success: true,
          message: `${reports.length} vulnerability(ies) found`,
          formatted: formatVulnerabilityList(reports),
          data: reports,
          info: {
            total_count: result.data.total_count,
            page,
            reports_url: `${APP_ORIGIN}/scan-reports`,
            overview_url: `${APP_ORIGIN}/scan-report-overview`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve vulnerability list",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_severity_summary",
    description: `Counts of findings by severity. Optional asset name or id.
Use for "how many criticals", not for the finding rows. Example: "severity summary for vertil".`,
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve severity summary",
        error: result.error || result.message,
      });
    },
  },
  // {
  //   name: "export_report",
  //   description: "Export vulnerability report. Download in PDF, CSV, JSON or HTML format",
  //   schema: z.object({
  //     format: z.enum(["pdf", "csv", "json", "html"]).describe("Export format"),
  //     asset: z.string().optional().describe("Filter by domain or IP"),
  //     severity: z.string().optional().describe("Severity filter (e.g. '4,5')"),
  //   }),
  //   handler: async (client, params) => {
  //     const format = params.format as "pdf" | "csv" | "json" | "html";
  //     const asset = params.asset as string | undefined;
  //     const severity = params.severity as string | undefined;

  //     const result = await exportReport(client, {
  //       output_type: format,
  //       ...(asset ? { asset } : {}),
  //       ...(severity ? { severity: severity.split(",").map((s) => parseInt(s.trim())) as Severity[] } : {}),
  //     });

  //     if (result.success && result.data) {
  //       return createToolResult({
  //         success: true,
  //         message: `Report prepared in ${format.toUpperCase()} format`,
  //         data: result.data,
  //         info: {
  //           format,
  //           reports_url: `${APP_ORIGIN}/scan-reports`,
  //         },
  //       });
  //     }
  //     return createToolResult({
  //       success: false,
  //       message: "Failed to export report",
  //       error: result.error || result.message,
  //     });
  //   },
  // },

  // ==================== DASHBOARD TOOLS ====================
  {
    name: "get_security_summary",
    description: "Get overall security summary. Includes user risk score, per-asset risk scores, vulnerability severity distribution and open ports",
    schema: z.object({}),
    handler: async (client) => {
      const [severityResult, portsResult, assetsResult, riskResult] = await Promise.all([
        getSeveritySummary(client),
        getOpenPorts(client),
        listAssets(client, { per_page: 100 }),
        getUserRiskScore(client, { per_page: 1, order_by: "calculated_at", order_type: "desc" }),
      ]);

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
    description: "Get scan history. List and status of recent scans",
    schema: z.object({
      page: z.number().optional().default(1).describe("Page number"),
      per_page: z.number().optional().default(10).describe("Results per page"),
    }),
    handler: async (client, params) => {
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 10;

      const result = await getScanHistoryGroup(client, { page, per_page });

      if (result.success && result.data) {
        const scans = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${scans.length} scan record(s) found`,
          formatted: formatGroupScanHistory(scans),
          data: scans,
          info: {
            status_legend: Object.fromEntries(
              Object.entries(GROUP_SCAN_STATUS_LABELS)
            ) as Record<string, string>,
            reports_url: `${APP_ORIGIN}/scan-manager/activity`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve scan history",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_open_ports",
    description: "Get open ports. Lists open ports across your assets",
    schema: z.object({}),
    handler: async (client) => {
      const result = await getOpenPorts(client);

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
      return createToolResult({
        success: false,
        message: "Failed to retrieve open port information",
        error: result.error || result.message,
      });
    },
  },

  // ==================== USER PACKAGE TOOLS ====================
  {
    name: "get_package_info",
    description: "Get the user's S4E.io subscription / package info — plan tier, scan quota, expiry date, etc. Use to answer 'have I hit my limit?' or 'when does my plan renew?'",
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve package info",
        error: result.error || result.message,
      });
    },
  },

  // ==================== ASSET MANAGEMENT EXTRAS ====================
  {
    name: "list_asset_tags",
    description: `List tags and how many assets each one has.
The API returns id, name, colour, and asset_count. It does not return asset ids.
Example: "what tags do I have?".`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getTagsWithAssetIds(client);
      if (result.success) {
        const tags = result.data?.tags ?? [];
        return createToolResult({
          success: true,
          message: `${tags.length} tag(s) found`,
          data: { tags, count: result.data?.count ?? tags.length },
          info: {
            asset_manager_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve tag list",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "update_asset_description",
    description: `${NEEDS_APPROVAL}
Update an asset description.
Pass asset_id, or a name. A similar name is not written.`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset ID (number). Optional when asset is provided."),
      asset: z.string().optional().describe("Asset name/domain/IP. Used to resolve asset_id via get_asset_detail when asset_id is not provided."),
      description: z.string()
        .min(ASSET_DESCRIPTION_MIN_LENGTH)
        .max(ASSET_DESCRIPTION_MAX_LENGTH)
        .describe("New asset description"),
    }),
    handler: async (client, params) => {
      const description = params.description as string;
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const assetId = resolvedId;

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

      return createToolResult({
        success: false,
        message: "Failed to update asset description",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "update_asset_scan_categories",
    description: `${NEEDS_APPROVAL}
Toggle scan categories on/off for a single asset (continuous-scan configuration).
status_list is a list of {category_slug, status} entries; status=true enables a category for the asset, false disables.`,
    schema: z.object({
      asset_id: z.number().optional().describe("Asset id"),
      asset: z.string().max(2048).optional().describe("Asset name or id"),
      status_list: z.array(
        z.object({
          category_slug: z.enum(SCAN_CATEGORY_SLUGS),
          status: z.boolean(),
        })
      ).optional().describe("Per-category enable/disable list"),
    }),
    handler: async (client, params) => {
      const resolvedId = await requireAssetId(client, params);
      if (typeof resolvedId !== "number") return resolvedId.body;
      const assetId = resolvedId;
      const statusList = params.status_list as { category_slug: ScanCategory; status: boolean }[] | undefined;

      const detailResult = await getAssetDetail(client, { asset_id: assetId });
      if (!detailResult.success || !detailResult.data?.asset) {
        return createToolResult({
          success: false,
          message: "Failed to update scan categories",
          error: detailResult.error || detailResult.message || "Could not retrieve asset detail",
          info: {
            asset_id: assetId,
          },
        });
      }

      const detailAsset = detailResult.data;
      if (!detailAsset.if_premium) {
        return createToolResult({
          success: false,
          message: "Advanced Security is not enabled for this asset",
          error: "Enable Advanced Security for the asset before updating scan categories.",
          info: {
            asset_id: assetId,
            asset: detailAsset.asset,
            advanced_security_enabled: false,
            asset_manager_url: `${APP_ORIGIN}/asset-manager`,
          },
        });
      }

      if (!statusList || statusList.length === 0) {
        return createToolResult({
          success: false,
          message: "No scan categories provided",
          info: {
            asset_id: assetId,
            asset: detailAsset.asset,
            advanced_security_enabled: true,
            ...buildScanCategoryStatusHelp(),
          },
        });
      }

      const result = await updateAssetScanCategories(client, {
        asset_id: assetId,
        status_list: statusList,
      });
      if (result.success) {
        return createToolResult({
          success: true,
          message: "Scan categories updated",
          data: result.data,
          info: {
            asset_id: assetId,
            asset: detailAsset.asset,
            advanced_security_enabled: true,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to update scan categories",
        error: result.error || result.message,
      });
    },
  },

  // ==================== SCAN INTROSPECTION ====================
  {
    name: "get_scan_activity_logs",
    description: `Activity log for a group scan (full, light, or crawler).
The slug is the UUID from start_full_scan, start_light_scan, or start_crawler_scan.
Do not use this for a single scan. Single scans have no group activity log.
scan_type is full, light, or crawler and only chooses the result link.`,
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve activity logs",
        error: result.error || result.message,
      });
    },
  },

  // ==================== REPORT EXTRAS ====================
  {
    name: "get_report_history",
    description: `Get historical reports for a scan or asset over time.
Useful for "when was the last scan", "did this finding regress", etc.
Either pass scan_slug to scope to a specific scan, or asset_id/asset to scope to one asset.`,
    schema: z.object({
      scan_slug: z.string().optional(),
      asset_id: z.number().optional(),
      asset: z.string().optional(),
      uniq_report_value: z.string().optional(),
      scan_output_slug: z.string().optional(),
      port: z.number().optional(),
      show_changes: z.boolean().optional(),
      page: z.number().optional().default(1),
      per_page: z.number().optional().default(20),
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
        return createToolResult({
          success: true,
          message: `${reports.length} report(s) in history`,
          data: reports,
          info: {
            total_count: result.data.total_count,
            page: result.data.page,
            reports_url: `${APP_ORIGIN}/scan-reports`,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve report history",
        error: result.error || result.message,
      });
    },
  },
  // ==================== ACTION TOOLS ====================
  {
    name: "list_actions",
    description: `Browse the public action automation catalog.
Use assignment_filter ('all' | 'assigned' | 'available') to narrow results.
Returned action_uniq_uuid values are what assign_action, trigger_action and delete_action expect.`,
    schema: z.object({
      search_text: z.string().min(2).max(300).optional().describe("Search text"),
      action_uniq_uuid: z.string().optional().describe("Filter by a specific action's unique identifier"),
      page: z.number().optional().default(1).describe("Page number"),
      per_page: z.number().optional().default(20).describe("Results per page (max 100)"),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
      assignment_filter: z.enum(["all", "assigned", "available"]).optional().default("all"),
    }),
    handler: async (client, params) => {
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve action catalog",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "list_my_actions",
    description: "List the token owner's own action assignments. status: 1=active, 2=disabled, 3=pending approval.",
    schema: z.object({
      page: z.number().optional().default(1).describe("Page number"),
      per_page: z.number().optional().default(20).describe("Results per page (max 100)"),
      search_text: z.string().min(1).max(300).optional().describe("Search text"),
      status: z.array(z.union([z.literal(1), z.literal(2), z.literal(3)])).optional().describe("Filter by assignment status"),
      action_uniq_uuid: z.string().optional().describe("Look up a single assignment"),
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve action assignments",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "assign_action",
    description: `${NEEDS_APPROVAL}
Assign a catalog action to the token owner (find action_uniq_uuid via list_actions).
Cannot assign the same action twice. Created in a pending-approval state (status=3) — must be
approved in the S4E dashboard before it can run via trigger_action or automatically via scan_slugs.`,
    schema: z.object({
      action_uniq_uuid: z.string().min(3).max(64).describe("Unique identifier of the catalog action to assign"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("Optional parameters overriding the action's suggested defaults"),
      interval: z.number().min(0).max(1000000).optional().describe("Optional automatic run interval, in minutes"),
      scan_slugs: z.array(z.string()).max(5).optional().describe("Optional scan slugs that should auto-trigger this action once approved"),
    }),
    handler: async (client, params) => {
      const result = await assignAction(client, params as unknown as Parameters<typeof assignAction>[1]);
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assigned successfully",
          info: {
            action_uniq_uuid: params.action_uniq_uuid,
            note: "Assignment is pending approval (status=3) until approved in the S4E dashboard.",
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to assign action",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "update_action",
    description: `${NEEDS_APPROVAL}
Update an existing action assignment: custom_parameters, interval (minutes) and/or scan_slugs.
Omitted fields keep their stored value; send at least one. The assignment status does not change.
Note: custom_parameters replaces the stored object, so send the full object (read it with list_my_actions first).`,
    schema: z.object({
      action_uniq_uuid: z.string().min(3).max(64).describe("Unique identifier of the assigned action to update"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("New custom parameters (replaces the stored ones)"),
      interval: z.number().int().min(0).max(1000000).optional().describe("Automatic run interval in minutes (e.g. 2880 = 2 days)"),
      scan_slugs: z.array(z.string()).max(5).optional().describe("Scan slugs that auto-trigger this action"),
    }),
    handler: async (client, params) => {
      const result = await updateAction(client, params as unknown as Parameters<typeof updateAction>[1]);
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assignment updated successfully",
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to update action assignment",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "get_action_output",
    description: `Read the result of a single action run by slug (the slug returned by trigger_action).
status: 0=running, 1=success, 2=error, 3=timeout. Poll while status is 0.`,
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve action output",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "list_action_runs",
    description: `List past runs of an assigned action, newest first. total_count is the number of matching runs,
so use status=1 (success) or status=2 (error) to count successful or failed runs. status: 0=running, 1=success, 2=error, 3=timeout.`,
    schema: z.object({
      action_uniq_uuid: z.string().min(3).max(64).describe("Unique identifier of the assigned action"),
      status: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]).optional().describe("Filter by run status"),
      search_text: z.string().min(2).max(300).optional().describe("Search in output content and action name"),
      page: z.number().optional().default(1).describe("Page number"),
      per_page: z.number().optional().default(20).describe("Results per page (max 100)"),
    }),
    handler: async (client, params) => {
      const result = await listActionRuns(client, params as unknown as Parameters<typeof listActionRuns>[1]);
      if (result.success && result.data) {
        const items = result.data.data || [];
        return createToolResult({
          success: true,
          message: `${items.length} run(s) returned`,
          formatted: formatActionRuns(items),
          data: items,
          info: {
            total_count: result.data.count,
            status_legend: ACTION_OUTPUT_STATUS_LABELS,
          },
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to retrieve action runs",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "trigger_action",
    description: `${NEEDS_APPROVAL}
Manually run (test) an already-assigned, active (status=1) action.
Returns immediately with a slug. Pending-approval or disabled assignments cannot be triggered.`,
    schema: z.object({
      action_uniq_uuid: z.string().min(3).max(64).describe("Unique identifier of the assigned action to run"),
      custom_parameters: z.record(z.string(), z.unknown()).optional().describe("Optional parameters overriding the stored ones for this run only"),
    }),
    handler: async (client, params) => {
      const result = await triggerAction(client, params as unknown as Parameters<typeof triggerAction>[1]);
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: result.message || "Action triggered successfully",
          data: result.data,
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to trigger action",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "delete_action",
    description: `${NEEDS_APPROVAL}
Delete (unassign) an action assignment for the token owner.
Soft delete: the assignment is disabled (status=2) rather than removed, so its run history is preserved.`,
    schema: z.object({
      action_uniq_uuid: z.string().min(3).max(64).describe("Unique identifier of the assigned action to delete"),
    }),
    handler: async (client, params) => {
      const result = await deleteAction(client, params as unknown as Parameters<typeof deleteAction>[1]);
      if (result.success) {
        return createToolResult({
          success: true,
          message: result.message || "Action assignment deleted successfully",
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to delete action assignment",
        error: result.error || result.message,
      });
    },
  },
  // ==================== SERVICE MANAGER TOOLS ====================
  {
    name: "list_services",
    description: `List services detected on your assets (Service Manager): each item is an asset + port pair with
its protocol, presence_state (active = still seen, passive = no longer seen), seen/missing counts and
whether scans run on it (if_scan_enabled). total_count is the number of matching services.`,
    schema: z.object({
      ports: z.array(z.number().int()).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).optional().describe("Only these protocol ids"),
      protocol_ids_exclude: z.array(z.number().int()).optional().describe("Exclude these protocol ids"),
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      asset_ids: z.array(z.number().int()).optional().describe("Only these asset ids"),
      assets: z.array(z.string()).optional().describe("Only these asset names (e.g. example.com)"),
      tag_ids: z.array(z.number().int()).optional().describe("Only assets with these tag ids"),
      order_by: z
        .enum(["port", "protocol_id", "seen_count", "missing_count", "first_seen_at", "last_seen_at", "last_updated_at"])
        .optional()
        .describe("Sort field (default last_updated_at)"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(500).optional().default(20).describe("Results per page (max 500)"),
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve services",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "count_services_by_port",
    description: `Number of assets per open port (Top Ports on the Service Manager page). Takes the same filters as list_services.
Use presence_state="active" for ports that are open now.`,
    schema: z.object({
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      ports: z.array(z.number().int()).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).optional().describe("Only these protocol ids"),
      asset_ids: z.array(z.number().int()).optional().describe("Only these asset ids"),
      assets: z.array(z.string()).optional().describe("Only these asset names"),
      order_by: z.enum(["port", "asset_count"]).optional().describe("Sort field (default asset_count)"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(500).optional().default(10).describe("Results per page (max 500)"),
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve port counts",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "count_services_by_protocol",
    description: `Number of services per protocol (Top Services on the Service Manager page). The returned protocol_id
can be used as a protocol_ids filter in list_services. protocol_name null means the protocol is unknown.`,
    schema: z.object({
      presence_state: z.enum(["active", "passive"]).optional().describe("active or passive services"),
      ports: z.array(z.number().int()).optional().describe("Only these ports"),
      ports_exclude: z.array(z.number().int()).optional().describe("Exclude these ports"),
      protocol_ids: z.array(z.number().int()).optional().describe("Only these protocol ids"),
      asset_ids: z.array(z.number().int()).optional().describe("Only these asset ids"),
      assets: z.array(z.string()).optional().describe("Only these asset names"),
      tag_ids: z.array(z.number().int()).min(1).max(50).optional().describe("Only assets with these tag ids"),
      order_by: z.enum(["protocol_name", "count"]).optional().describe("Sort field (default count)"),
      order_type: z.enum(["asc", "desc"]).optional().describe("Sort direction (default desc)"),
      page: z.number().int().min(1).optional().default(1).describe("Page number"),
      per_page: z.number().int().min(1).max(500).optional().default(10).describe("Results per page (max 500)"),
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
      return createToolResult({
        success: false,
        message: "Failed to retrieve protocol counts",
        error: result.error || result.message,
      });
    },
  },
  {
    name: "set_service_scan_enabled",
    description: `${NEEDS_APPROVAL}
Turn security scanning on or off for every service matching the filters (the Scan switch on the Service Manager page).
At least one filter is required. To change a single service send asset_ids=[id] and ports=[port].
Requires an API token with write permission. Confirm with the user before changing many services.`,
    schema: z.object({
      if_scan_enabled: z.boolean().describe("true: scan the services, false: stop scanning them"),
      asset_ids: z.array(z.number().int()).optional().describe("Only these asset ids"),
      ports: z.array(z.number().int()).optional().describe("Only these ports"),
      protocol_ids: z.array(z.number().int()).optional().describe("Only these protocol ids"),
      presence_state: z.enum(["active", "passive"]).optional().describe("Only active or passive services"),
      tag_ids: z.array(z.number().int()).optional().describe("Only assets with these tag ids"),
    }),
    handler: async (client, params) => {
      const p = params as unknown as Parameters<typeof setServiceScanEnabled>[1];
      if (!(p.asset_ids?.length || p.ports?.length || p.protocol_ids?.length || p.presence_state || p.tag_ids?.length)) {
        return createToolResult({
          success: false,
          message: "At least one filter is required: asset_ids, ports, protocol_ids, presence_state or tag_ids",
        });
      }
      const result = await setServiceScanEnabled(client, p);
      if (result.success && result.data) {
        return createToolResult({
          success: true,
          message: `Scanning ${p.if_scan_enabled ? "enabled" : "disabled"} for ${result.data.updated} service(s)`,
          data: result.data,
        });
      }
      return createToolResult({
        success: false,
        message: "Failed to update service scanning",
        error: result.error || result.message,
      });
    },
  },
];

// Find tool by name
export function getToolByName(name: string): ToolDefinition | undefined {
  return TOOL_DEFINITIONS.find((t) => t.name === name);
}

// Get all tool names
export function getToolNames(): string[] {
  return TOOL_DEFINITIONS.map((t) => t.name);
}
