/**
 * Task 31 tools: insights, notifications, crawler extras, verify, branding, tech tags.
 */

import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { createToolResult } from "../core/index.js";
import { assetQuery, requireExactAsset } from "./asset-gate.js";
import { restrictedEmpty, toToolError } from "./errors.js";
import { APPROVAL_LINE, isConfirmed, needsApproval } from "./approval.js";
import { buildPaging } from "./paging.js";
import { listAssets } from "./assets/index.js";
import {
  coerceInsightsRange,
  formatInsightsSummary,
  getInsightsSummary,
  getCategoryTrends,
  getRiskChanges,
  listSslExpiry,
  getInventoryCounts,
} from "./insights/index.js";
import { listNotifications } from "./notification/index.js";
import {
  removeExcludedUrls,
  removeIncludedUrls,
  updateEnrichmentSetting,
  getAuthSession,
} from "./crawler/index.js";
import { startVerification, getScanCategoriesWithCount } from "./scans/verify.js";
import { getBranding, setBranding } from "./user/branding.js";
import { getTechnologyTags } from "./technology/index.js";

type ToolDefinition = {
  name: string;
  description: string;
  schema: z.ZodType;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
};

function mapNotificationStatus(value: unknown): "alert" | "reminder" | undefined {
  if (value === "alert" || value === "reminder") return value;
  if (value === "type" || value === 2 || value === "2") return "alert";
  if (value === 0 || value === "0" || value === "reminder") return "reminder";
  if (typeof value === "string") {
    const lower = value.toLowerCase();
    if (lower.includes("alert")) return "alert";
    if (lower.includes("remind")) return "reminder";
  }
  return undefined;
}

function mapRiskDirection(value: unknown): "up" | "down" | undefined {
  if (value === "up" || value === "worsened" || value === "worse") return "up";
  if (value === "down" || value === "improved" || value === "better") return "down";
  return undefined;
}

export const TASK31_TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "get_insights_summary",
    description: `Use when: Insights score, open issues, coverage, SSL, criticals or fix time for a period.
Do not use when: they want per-asset risk rows; use get_risk_changes.
Example: "show insights summary for the last 30 days"`,
    schema: z.object({
      period: z.union([z.literal(7), z.literal(30), z.literal(90), z.string().max(16)]).optional(),
      from: z.union([z.number().int(), z.string().max(64)]).optional(),
      to: z.union([z.number().int(), z.string().max(64)]).optional(),
      section: z.string().max(64).optional().describe("Ignored; the whole summary is returned"),
      asset: z.string().max(2048).optional(),
    }),
    handler: async (client, params) => {
      const range = coerceInsightsRange(params.period, params.from, params.to);
      const result = await getInsightsSummary(client, range);
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: "Insights summary",
        formatted: formatInsightsSummary(result.data),
        data: result.data,
      });
    },
  },
  {
    name: "get_category_trends",
    description: `Use when: finding counts by scan category over a period.
Do not use when: they want the Insights score card; use get_insights_summary.
Example: "category trends for 30 days"`,
    schema: z.object({
      period: z.union([z.literal(7), z.literal(30), z.literal(90), z.string().max(16)]).optional(),
      from: z.union([z.number().int(), z.string().max(64)]).optional(),
      to: z.union([z.number().int(), z.string().max(64)]).optional(),
      category: z.string().max(2048).optional(),
      section: z.string().max(64).optional(),
      direction: z.string().max(32).optional(),
      format: z.string().max(32).optional(),
    }),
    handler: async (client, params) => {
      const range = coerceInsightsRange(params.period, params.from, params.to);
      const result = await getCategoryTrends(client, range);
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      let rows = result.data.categories || [];
      if (typeof params.category === "string" && params.category.trim()) {
        const q = params.category.trim().toLowerCase();
        rows = rows.filter((row) =>
          [row.category, row.slug, row.name]
            .filter(Boolean)
            .some((value) => String(value).toLowerCase().includes(q))
        );
      }
      return createToolResult({
        success: true,
        message: `${rows.length} category trend(s)`,
        formatted:
          rows
            .map(
              (row) =>
                `- ${row.name || row.category || row.slug || "category"}: ${row.start_count ?? "?"} → ${row.end_count ?? "?"} (delta ${row.change ?? "?"})`
            )
            .join("\n") || "No category trends.",
        data: rows,
        total: rows.length,
      });
    },
  },
  {
    name: "get_risk_changes",
    description: `Use when: which assets changed risk score, or how an asset's risk moved over a period.
Do not use when: they want one asset's current score; use get_asset_risk.
Example: "assets whose risk worsened in 30 days"`,
    schema: z.object({
      period: z.union([z.literal(7), z.literal(30), z.literal(90), z.string().max(16)]).optional(),
      direction: z.string().max(32).optional().describe("up|down or worsened|improved"),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const range = coerceInsightsRange(params.period);
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await getRiskChanges(client, { ...range, page, per_page });
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      let rows = result.data.assets || [];
      const direction = mapRiskDirection(params.direction);
      if (direction === "up") {
        // Worsened: score dropped (high score is safer).
        rows = rows.filter((row) => Number(row.risk_change ?? 0) < 0);
      } else if (direction === "down") {
        rows = rows.filter((row) => Number(row.risk_change ?? 0) > 0);
      }
      const paging = buildPaging({
        total: direction ? rows.length : (result.data.count ?? rows.length),
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} risk change(s)`,
        formatted: `${paging.line}\n${rows
          .map(
            (row) =>
              `- ${row.asset ?? row.asset_id}: ${row.compare_risk_score ?? "?"} → ${row.risk_score ?? "?"} (delta ${row.risk_change ?? "?"})`
          )
          .join("\n") || "No risk changes."}`,
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "list_ssl_expiry",
    description: `Use when: SSL certificates expiring soon or already expired.
Do not use when: they want the Insights SSL count only; use get_insights_summary.
Example: "SSL certificates expiring in 7 days"`,
    schema: z.object({
      within_days: z.coerce.number().int().min(1).max(3650).optional().default(30),
      include_expired: z.boolean().optional(),
      expired: z.boolean().optional().describe("Alias: true keeps expired rows"),
      asset: z.string().max(2048).optional(),
      tag: z.string().min(1).max(2048).optional(),
      status: z.string().max(64).optional(),
      order_by: z.string().max(64).optional(),
      order_type: z.enum(["asc", "desc"]).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(20),
    }),
    handler: async (client, params) => {
      const includeExpired =
        params.include_expired !== undefined
          ? Boolean(params.include_expired)
          : params.expired !== undefined
            ? Boolean(params.expired)
            : true;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listSslExpiry(client, {
        within_days: (params.within_days as number) || 30,
        include_expired: includeExpired,
        page,
        per_page,
      });
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      let rows = result.data.certificates || [];
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        const name = resolved.asset.name.toLowerCase();
        rows = rows.filter((row) => String(row.asset ?? "").toLowerCase() === name);
      }
      if (typeof params.tag === "string" && params.tag.trim()) {
        const listed = await listAssets(client, { tag: params.tag.trim(), page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        const names = new Set((listed.data.asset || []).map((row) => row.asset.toLowerCase()));
        rows = rows.filter((row) => names.has(String(row.asset ?? "").toLowerCase()));
      }
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} SSL certificate(s)`,
        formatted: `${paging.line}\n${rows
          .map((row) => `- ${row.asset ?? "?"}: ${row.days_left ?? "?"} day(s) left`)
          .join("\n") || "No certificates."}`,
        data: rows,
        stats: result.data.stats ?? null,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "get_inventory_counts",
    description: `Use when: live vs passive domain, subdomain and IP inventory counts.
Do not use when: they want the asset list itself; use list_assets.
Example: "how many live domains do I have?"`,
    schema: z.object({
      type: z.string().max(64).optional().describe("Ignored; full inventory is returned"),
      state: z.string().max(64).optional().describe("Ignored; full inventory is returned"),
    }),
    handler: async (client) => {
      const result = await getInventoryCounts(client);
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      const data = result.data;
      const formatted = [
        `Live domains: ${data.live_domain_count ?? 0}`,
        `Passive domains: ${data.passive_domain_count ?? 0}`,
        `Live subdomains: ${data.live_subdomain_count ?? 0}`,
        `Passive subdomains: ${data.passive_subdomain_count ?? 0}`,
        `Live IPs: ${data.live_ip_count ?? 0}`,
        `Passive IPs: ${data.passive_ip_count ?? 0}`,
      ].join("\n");
      return createToolResult({
        success: true,
        message: "Inventory counts",
        formatted,
        data,
      });
    },
  },
  {
    name: "list_notifications",
    description: `Use when: in-app notifications (alerts or reminders).
Do not use when: they want to mark read or delete; those actions are not in the public API.
Example: "list my latest notifications"`,
    schema: z.object({
      type: z.union([z.string().max(64), z.number()]).optional().describe("Maps to status alert|reminder"),
      status: z.enum(["alert", "reminder"]).optional(),
      search_text: z.string().max(2048).optional(),
      search: z.string().max(2048).optional().describe("Alias for search_text"),
      page: z.coerce.number().int().min(1).max(100).optional().default(1),
      per_page: z.coerce.number().int().min(1).max(100).optional().default(20),
      read: z.boolean().optional().describe("Not supported by the API"),
    }),
    handler: async (client, params) => {
      const status =
        (typeof params.status === "string" ? (params.status as "alert" | "reminder") : undefined) ||
        mapNotificationStatus(params.type);
      const search =
        (typeof params.search_text === "string" && params.search_text) ||
        (typeof params.search === "string" && params.search) ||
        undefined;
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 20;
      const result = await listNotifications(client, {
        ...(status ? { status } : {}),
        ...(search ? { search_text: search } : {}),
        page,
        per_page,
      });
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      const rows = result.data.notifications || [];
      const paging = buildPaging({
        total: result.data.count ?? rows.length,
        page,
        perPage: per_page,
        shown: rows.length,
      });
      return createToolResult({
        success: true,
        message: `${rows.length} notification(s)`,
        formatted: `${paging.line}\n${rows
          .map((row) => `- ${row.notification_title || row.title || "notification"}`)
          .join("\n") || "No notifications."}`,
        data: rows,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
        info: {
          note: "mark_read and delete are not available on the public API",
        },
      });
    },
  },
  {
    name: "update_enrichment_setting",
    description: `Use when: the user wants to change crawler enrichment settings for an asset (write, needs approval).
Do not use when: they want include/exclude URL rules; use add/remove URL tools.
Example: "disable crawler enrichment on example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      enabled: z.boolean().optional(),
      enrichment: z.string().max(64).optional().describe("Ignored; API only toggles if_enrichment"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      if (params.enabled === undefined) {
        return { ok: false, code: "invalid_input", message: "enabled is required." };
      }
      const enabled = Boolean(params.enabled);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "update_enrichment_setting",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset_id: resolved.asset.id, enabled },
            effect: `${enabled ? "Enables" : "Disables"} crawler enrichment for ${resolved.asset.name}.`,
          },
          params
        );
      }
      const result = await updateEnrichmentSetting(client, {
        asset_id: resolved.asset.id,
        if_enrichment: enabled,
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Enrichment ${enabled ? "enabled" : "disabled"} for ${resolved.asset.name}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "remove_excluded_urls",
    description: `Use when: the user wants to stop excluding URLs from crawling an asset (write, needs approval).
Do not use when: URLs must stay excluded; use add_excluded_urls to add more.
Example: "stop excluding /logout from example.com crawls"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const urls = (params.urls as string[]) || [];
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "remove_excluded_urls",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { urls },
            effect: `Removes ${urls.length} URL(s) from crawler exclude rules.`,
          },
          params
        );
      }
      const result = await removeExcludedUrls(client, { asset_id: resolved.asset.id, urls });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `${urls.length} URL(s) removed from exclusion list`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "remove_included_urls",
    description: `Use when: the user wants to remove URLs from the crawler include list (write, needs approval).
Do not use when: URLs must stay included; use add_included_urls to add more.
Example: "remove /admin from the crawler include list on example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      urls: z.array(z.string().min(1).max(2048)).min(1).max(512),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const urls = (params.urls as string[]) || [];
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "remove_included_urls",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { urls },
            effect: `Removes ${urls.length} URL(s) from crawler include rules.`,
          },
          params
        );
      }
      const result = await removeIncludedUrls(client, { asset_id: resolved.asset.id, urls });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `${urls.length} URL(s) removed from inclusion list`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "get_auth_session",
    description: `Use when: whether a captured crawler login session exists for an asset.
Do not use when: they want to upload cookies; sessions are captured by the browser extension only.
Example: "does example.com have an auth session?"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
    }),
    handler: async (client, params) => {
      const query = assetQuery(params);
      if (!query) return { ok: false, code: "invalid_input", message: "Provide asset or asset_id." };
      const resolved = await requireExactAsset(client, query);
      if (!resolved.ok) return resolved.body;
      const result = await getAuthSession(client, {
        asset_id: resolved.asset.id,
        asset: resolved.asset.name,
      });
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success) return toToolError(result);
      const meta = result.data?.data ?? null;
      if (!meta) {
        return createToolResult({
          success: true,
          message: `No auth session for ${resolved.asset.name}`,
          data: {
            present: false,
            asset: resolved.asset.name,
            asset_id: resolved.asset.id,
          },
        });
      }
      const now = Date.now();
      const updatedAt = typeof meta.updated_at === "number" ? meta.updated_at : null;
      const expiresAt = typeof meta.expires_at === "number" ? meta.expires_at : null;
      const ageMs = updatedAt != null ? Math.max(0, now - updatedAt) : null;
      const valid = expiresAt == null ? meta.status !== "expired" : expiresAt > now;
      return createToolResult({
        success: true,
        message: valid
          ? `Auth session present for ${resolved.asset.name}`
          : `Auth session expired for ${resolved.asset.name}`,
        data: {
          present: true,
          asset: resolved.asset.name,
          asset_id: resolved.asset.id,
          status: meta.status ?? null,
          mode: meta.mode ?? null,
          source: meta.source ?? null,
          age_ms: ageMs,
          expires_at: expiresAt,
          valid,
        },
      });
    },
  },
  {
    name: "get_scan_categories_with_count",
    description: `Use when: how many scans exist per category (optionally for an asset type).
Do not use when: they want to start a scan; use start_full_scan or start_light_scan.
Example: "scan category counts"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_type: z.string().max(64).optional(),
      category: z.string().max(2048).optional(),
      slug: z.enum(["full-scan", "half-scan"]).optional(),
    }),
    handler: async (client, params) => {
      let assetType =
        typeof params.asset_type === "string" && params.asset_type.trim()
          ? params.asset_type.trim()
          : undefined;
      if (!assetType && typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetType = resolved.asset.type;
      }
      const result = await getScanCategoriesWithCount(client, {
        ...(assetType ? { asset_type: assetType } : {}),
        ...(params.slug ? { slug: params.slug as "full-scan" | "half-scan" } : {}),
      });
      if (!result.success || !result.data) return toToolError(result);
      let rows = Array.isArray(result.data) ? result.data : [];
      if (typeof params.category === "string" && params.category.trim()) {
        const q = params.category.trim().toLowerCase();
        rows = rows.filter((row) =>
          [row.slug, row.name].filter(Boolean).some((value) => String(value).toLowerCase().includes(q))
        );
      }
      const compact = rows.map((row) => ({
        category: row.slug || row.name || null,
        name: row.name ?? null,
        count: row.count ?? 0,
        disabled: row.disabled ?? false,
      }));
      return createToolResult({
        success: true,
        message: `${compact.length} scan categor(y/ies)`,
        formatted:
          compact.map((row) => `- ${row.category}: ${row.count}`).join("\n") || "No categories.",
        data: compact,
        total: compact.length,
      });
    },
  },
  {
    name: "start_verification",
    description: `Use when: the user wants to start ownership verification of an asset (write, needs approval).
Do not use when: the asset is already verified; check get_asset_detail first.
Example: "start ownership verification for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_id: z.number().int().optional(),
      method: z.string().max(64).optional().describe("Not sent to the API; verification method is chosen in-app"),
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
            action: "start_verification",
            target: { id: resolved.asset.id, name: resolved.asset.name },
            params: { asset_id: resolved.asset.id },
            effect: `Starts ownership verification for ${resolved.asset.name}. Place the DNS TXT, file or meta record the API returns.`,
          },
          params
        );
      }
      const result = await startVerification(client, { asset_id: resolved.asset.id });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Verification started for ${resolved.asset.name}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "get_branding",
    description: `Use when: the account report company name or logo URL.
Do not use when: they want to change it; use set_branding.
Example: "what is my report branding?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getBranding(client);
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: "Report branding",
        data: {
          company_name: result.data.company_name ?? null,
          logo_url: result.data.logo_url ?? null,
          updated_at: result.data.updated_at ?? null,
        },
      });
    },
  },
  {
    name: "set_branding",
    description: `Use when: the user wants to set the company name used in reports (write, needs approval).
Do not use when: they want to upload a logo file; only company_name is supported here.
Example: "set report company name to Acme"`,
    schema: z.object({
      company_name: z.string().max(200).nullable().optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      if (params.company_name === undefined) {
        return { ok: false, code: "invalid_input", message: "company_name is required (string or null to clear)." };
      }
      const companyName =
        params.company_name === null ? null : String(params.company_name);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_branding",
            target: { id: "branding", name: "report branding" },
            params: { company_name: companyName },
            effect:
              companyName == null || companyName === ""
                ? "Clears the report company name."
                : `Sets the report company name to "${companyName}".`,
          },
          params
        );
      }
      const result = await setBranding(client, { company_name: companyName });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: "Branding updated",
        data: {
          company_name: result.data.company_name ?? null,
          logo_url: result.data.logo_url ?? null,
          updated_at: result.data.updated_at ?? null,
        },
      });
    },
  },
  {
    name: "list_technology_tags",
    description: `Use when: technology tags with risk or technology counts.
Do not use when: they want assets for one technology; use list_technologies with technology.
Example: "list technology tags"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getTechnologyTags(client, { page: 1, per_page: 100 });
      if (!result.success || result.data == null) return toToolError(result);
      const raw = result.data;
      const rows = Array.isArray(raw)
        ? raw
        : Array.isArray((raw as { data?: unknown[] }).data)
          ? ((raw as { data: unknown[] }).data)
          : [];
      const compact = rows.map((row) => {
        const item = row as Record<string, unknown>;
        return {
          id: item.id ?? item.tag_id ?? null,
          name: item.name ?? item.tag ?? null,
          technology_count: item.technology_count ?? item.count ?? null,
          risk_score: item.risk_score ?? null,
        };
      });
      return createToolResult({
        success: true,
        message: `${compact.length} technology tag(s)`,
        formatted:
          compact.map((row) => `- ${row.name ?? "?"}`).join("\n") || "No technology tags.",
        data: compact,
        total: compact.length,
      });
    },
  },
];
