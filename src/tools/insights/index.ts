/**
 * Insights public API helpers.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export type InsightsRangeDays = 7 | 30 | 90;

export interface InsightsRangeParams {
  range?: InsightsRangeDays;
  start_date?: number;
  end_date?: number;
}

export interface InsightsSummary {
  score?: number | null;
  score_change?: number | null;
  open_issues?: number | null;
  open_issues_change?: number | null;
  scan_coverage_percent?: number | null;
  excluded_asset_count?: number | null;
  ssl_expiring_count?: number | null;
  risk_change?: number | null;
  critical_issues?: number | null;
  critical_issues_change?: number | null;
  average_fix_time_seconds?: number | null;
  range?: { start_date: number; end_date: number; days: number };
}

export interface CategoryTrendRow {
  category?: string;
  slug?: string;
  name?: string;
  start_count?: number;
  end_count?: number;
  change?: number;
  [key: string]: unknown;
}

export interface RiskChangeRow {
  asset_id?: number;
  asset?: string;
  risk_score?: number | null;
  compare_risk_score?: number | null;
  risk_change?: number | null;
  calculated_at?: number | null;
}

export interface SslCertificateRow {
  asset?: string;
  asset_id?: number;
  expire_date?: number | string | null;
  days_left?: number | null;
  [key: string]: unknown;
}

export interface InventoryCounts {
  live_domain_count?: number;
  passive_domain_count?: number;
  live_subdomain_count?: number;
  passive_subdomain_count?: number;
  live_ip_count?: number;
  passive_ip_count?: number;
  [key: string]: unknown;
}

/** Accept 7, 30, 90 or "7d"/"30d"/"90d". */
export function coerceInsightsRange(
  period?: unknown,
  from?: unknown,
  to?: unknown
): InsightsRangeParams {
  const start = coerceEpochMs(from);
  const end = coerceEpochMs(to);
  if (start != null && end != null) return { start_date: start, end_date: end };

  if (period === undefined || period === null || period === "") return { range: 7 };
  const raw = String(period).trim().toLowerCase().replace(/d$/, "");
  const n = Number(raw);
  if (n === 7 || n === 30 || n === 90) return { range: n as InsightsRangeDays };
  return { range: 7 };
}

function coerceEpochMs(value: unknown): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 0 && value < 100_000_000_000 ? value * 1000 : value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return n > 0 && n < 100_000_000_000 ? n * 1000 : n;
    }
    const parsed = Date.parse(trimmed);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return undefined;
}

export async function getInsightsSummary(
  client: S4EClient,
  params: InsightsRangeParams = {}
): Promise<S4EApiResponse<InsightsSummary>> {
  return client.request<InsightsSummary>("/insights/summary", { ...params });
}

export async function getCategoryTrends(
  client: S4EClient,
  params: InsightsRangeParams = {}
): Promise<S4EApiResponse<{ categories: CategoryTrendRow[]; count: number; range?: InsightsSummary["range"] }>> {
  return client.request("/insights/category-trends", { ...params });
}

export async function getRiskChanges(
  client: S4EClient,
  params: InsightsRangeParams & { page?: number; per_page?: number } = {}
): Promise<S4EApiResponse<{ assets: RiskChangeRow[]; count: number; range?: InsightsSummary["range"] }>> {
  return client.request("/insights/risk-changes", { ...params });
}

export async function listSslExpiry(
  client: S4EClient,
  params: {
    within_days?: number;
    include_expired?: boolean;
    page?: number;
    per_page?: number;
  } = {}
): Promise<
  S4EApiResponse<{
    certificates: SslCertificateRow[];
    count: number;
    stats?: { expired_count?: number; expiring_within_count?: number };
  }>
> {
  return client.request("/insights/ssl-expiry", { ...params });
}

export async function getInventoryCounts(
  client: S4EClient
): Promise<S4EApiResponse<InventoryCounts>> {
  return client.request<InventoryCounts>("/insights/inventory-counts", {});
}

export function formatInsightsSummary(summary: InsightsSummary): string {
  const lines = [
    metricLine("Score", summary.score, summary.score_change),
    metricLine("Open issues", summary.open_issues, summary.open_issues_change),
    metricLine("Coverage %", summary.scan_coverage_percent, null),
    metricLine("Excluded assets", summary.excluded_asset_count, null),
    metricLine("SSL expiring", summary.ssl_expiring_count, null),
    metricLine("Risk change", summary.risk_change, null),
    metricLine("Critical issues", summary.critical_issues, summary.critical_issues_change),
    metricLine("Avg fix time (s)", summary.average_fix_time_seconds, null),
  ];
  if (summary.range) {
    lines.push(`Range: ${summary.range.days}d`);
  }
  return lines.join("\n");
}

function metricLine(label: string, value: unknown, delta: unknown): string {
  const v = value == null ? "n/a" : String(value);
  if (delta == null || delta === "") return `${label}: ${v}`;
  const n = Number(delta);
  const sign = Number.isFinite(n) && n > 0 ? `+${n}` : String(delta);
  return `${label}: ${v} (delta ${sign})`;
}
