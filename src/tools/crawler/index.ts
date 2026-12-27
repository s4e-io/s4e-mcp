/**
 * Crawler Tools - Crawler configuration
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";
import {
  GetCrawlerSettingsParams,
  CrawlerSettingsResponse,
  AddExcludedUrlsParams,
  AddIncludedUrlsParams,
  UpdateCrawlerHeaderParams,
  CrawlerUrlResponse,
  CrawlerHeaderResponse,
  ListCrawledUrlsParams,
  ListCrawledUrlsResponse,
  ExtensionSurfaceStats,
  MonthlyUrlStat,
  MonthlyUniqueRequestStat,
} from "./types.js";

export * from "./types.js";
export { CRAWLER_TOPICS } from "./topics.js";

/**
 * Get crawler settings
 */
export async function getCrawlerSettings(
  client: S4EClient,
  params: GetCrawlerSettingsParams
): Promise<S4EApiResponse<CrawlerSettingsResponse>> {
  const { asset_id } = params;

  if (!asset_id) {
    return {
      success: false,
      data: null as unknown as CrawlerSettingsResponse,
      message: "asset_id is required",
      error: "asset_id is required",
    };
  }

  return client.request<CrawlerSettingsResponse>("/crawler/get-settings", {
    asset_id,
  });
}

/**
 * Add URLs to exclude from crawler
 */
export async function addExcludedUrls(
  client: S4EClient,
  params: AddExcludedUrlsParams
): Promise<S4EApiResponse<CrawlerUrlResponse>> {
  const { asset_id, urls } = params;

  if (!asset_id) {
    return {
      success: false,
      data: null as unknown as CrawlerUrlResponse,
      message: "asset_id is required",
      error: "asset_id is required",
    };
  }

  if (!urls || urls.length === 0) {
    return {
      success: false,
      data: null as unknown as CrawlerUrlResponse,
      message: "At least one URL is required",
      error: "At least one URL is required",
    };
  }

  return client.request<CrawlerUrlResponse>("/crawler/add-excluded-urls", {
    asset_id,
    urls,
  });
}

/**
 * Add URLs to include in crawler
 */
export async function addIncludedUrls(
  client: S4EClient,
  params: AddIncludedUrlsParams
): Promise<S4EApiResponse<CrawlerUrlResponse>> {
  const { asset_id, urls } = params;

  if (!asset_id) {
    return {
      success: false,
      data: null as unknown as CrawlerUrlResponse,
      message: "asset_id is required",
      error: "asset_id is required",
    };
  }

  if (!urls || urls.length === 0) {
    return {
      success: false,
      data: null as unknown as CrawlerUrlResponse,
      message: "At least one URL is required",
      error: "At least one URL is required",
    };
  }

  return client.request<CrawlerUrlResponse>("/crawler/add-included-urls", {
    asset_id,
    urls,
  });
}

/**
 * Set custom HTTP headers for crawler
 */
export async function updateCrawlerHeader(
  client: S4EClient,
  params: UpdateCrawlerHeaderParams
): Promise<S4EApiResponse<CrawlerHeaderResponse>> {
  const { asset_id, headers } = params;

  if (!asset_id) {
    return {
      success: false,
      data: null as unknown as CrawlerHeaderResponse,
      message: "asset_id is required",
      error: "asset_id is required",
    };
  }

  if (!headers || Object.keys(headers).length === 0) {
    return {
      success: false,
      data: null as unknown as CrawlerHeaderResponse,
      message: "At least one header is required",
      error: "At least one header is required",
    };
  }

  return client.request<CrawlerHeaderResponse>("/crawler/update-header", {
    asset_id,
    headers,
  });
}

/**
 * List crawled URLs (web surface).
 */
export async function listCrawledUrls(
  client: S4EClient,
  params: ListCrawledUrlsParams = {}
): Promise<S4EApiResponse<ListCrawledUrlsResponse>> {
  return client.request<ListCrawledUrlsResponse>("/crawler/list-alls", {
    ...(params.asset ? { asset: params.asset } : {}),
    ...(params.asset_ids ? { asset_ids: params.asset_ids } : {}),
    ...(params.tag_ids ? { tag_ids: params.tag_ids } : {}),
    ...(params.port ? { port: params.port } : {}),
    ...(params.endpoint ? { endpoint: params.endpoint } : {}),
    ...(params.method ? { method: params.method } : {}),
    ...(params.status_code ? { status_code: params.status_code } : {}),
    ...(params.crawler_slug ? { crawler_slug: params.crawler_slug } : {}),
    ...(params.until_date !== undefined ? { until_date: params.until_date } : {}),
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
    ...(params.order_by ? { order_by: params.order_by } : {}),
    ...(params.order_type ? { order_type: params.order_type } : {}),
  });
}

export async function getExtensionSurfaceStats(
  client: S4EClient,
  params: { asset_id?: number; asset?: string } = {}
): Promise<S4EApiResponse<ExtensionSurfaceStats>> {
  return client.request<ExtensionSurfaceStats>("/crawler/extension-surface-stats", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
  });
}

export async function getMonthlyTotalUrl(
  client: S4EClient,
  params: { asset_id?: number; month?: number; until_date?: number } = {}
): Promise<S4EApiResponse<MonthlyUrlStat[]>> {
  return client.request<MonthlyUrlStat[]>("/dashboard/get-monthly-total-url", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.month !== undefined ? { month: params.month } : {}),
    ...(params.until_date !== undefined ? { until_date: params.until_date } : {}),
  });
}

export async function getMonthlyUniqueRequest(
  client: S4EClient,
  params: { asset_id?: number; month?: number; until_date?: number } = {}
): Promise<S4EApiResponse<MonthlyUniqueRequestStat[]>> {
  return client.request<MonthlyUniqueRequestStat[]>("/dashboard/get-monthly-unique-request", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.month !== undefined ? { month: params.month } : {}),
    ...(params.until_date !== undefined ? { until_date: params.until_date } : {}),
  });
}

export async function removeExcludedUrls(
  client: S4EClient,
  params: AddExcludedUrlsParams
): Promise<S4EApiResponse<CrawlerUrlResponse>> {
  return client.request<CrawlerUrlResponse>("/crawler/remove-excluded-urls", {
    asset_id: params.asset_id,
    urls: params.urls,
  });
}

export async function removeIncludedUrls(
  client: S4EClient,
  params: AddIncludedUrlsParams
): Promise<S4EApiResponse<CrawlerUrlResponse>> {
  return client.request<CrawlerUrlResponse>("/crawler/remove-included-urls", {
    asset_id: params.asset_id,
    urls: params.urls,
  });
}

export async function updateEnrichmentSetting(
  client: S4EClient,
  params: { asset_id: number; if_enrichment: boolean }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/crawler/update-enrichment-setting", {
    asset_id: params.asset_id,
    if_enrichment: params.if_enrichment,
  });
}

export interface AuthSessionMeta {
  asset_id?: number;
  mode?: string | null;
  source?: string | null;
  status?: string | null;
  expires_at?: number | null;
  last_verified_at?: number | null;
  updated_at?: number | null;
}

export async function getAuthSession(
  client: S4EClient,
  params: { asset_id?: number; asset?: string }
): Promise<S4EApiResponse<{ data: AuthSessionMeta | null }>> {
  return client.request("/crawler/auth-session/get", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
  });
}

/**
 * Format crawler settings
 */
export function formatCrawlerSettings(settings: CrawlerSettingsResponse["data"]): string {
  const lines: string[] = ["=== Crawler Settings ===", ""];
  const excludeUrls = parseUrlList(settings.exclude_urls);
  const includeUrls = parseUrlList(settings.include_urls);
  const headers = parseHeaderMap(settings.headers);

  if (excludeUrls.length > 0) {
    lines.push("Excluded URLs:");
    excludeUrls.forEach((url) => {
      lines.push(`  - ${url}`);
    });
    lines.push("");
  }

  if (includeUrls.length > 0) {
    lines.push("Included URLs:");
    includeUrls.forEach((url) => {
      lines.push(`  - ${url}`);
    });
    lines.push("");
  }

  if (Object.keys(headers).length > 0) {
    lines.push("Custom Headers:");
    Object.entries(headers).forEach(([key, value]) => {
      lines.push(`  - ${key}: ${value}`);
    });
    lines.push("");
  }

  if (settings.max_depth != null) {
    lines.push(`Max Depth: ${settings.max_depth}`);
  }

  if (settings.max_pages != null) {
    lines.push(`Max Pages: ${settings.max_pages}`);
  }
  if (settings.headers_updated != null) {
    const headersUpdated = new Date(settings.headers_updated)
      .toISOString()
      .replace("T", " ")
      .replace("Z", "");
    lines.push(`Headers Updated: ${headersUpdated} (according to UTC+0)`);
  }

  return lines.join("\n");
}

function parseUrlList(value: string | null | undefined): string[] {
  if (!value) {
    return [];
  }

  try {
    const parsedValue: unknown = JSON.parse(value);

    if (!Array.isArray(parsedValue)) {
      return [];
    }

    return parsedValue
      .filter((url): url is string => typeof url === "string")
      .map((url) => url.trim())
      .filter((url) => url.length > 0);
  } catch {
    return [];
  }
}

function parseHeaderMap(value: string | null | undefined): Record<string, string> {
  if (!value) {
    return {};
  }

  try {
    const parsedValue: unknown = JSON.parse(value);

    if (!parsedValue || typeof parsedValue !== "object" || Array.isArray(parsedValue)) {
      return {};
    }

    return Object.fromEntries(
      Object.entries(parsedValue).filter(
        (entry): entry is [string, string] => typeof entry[1] === "string"
      )
    );
  } catch {
    return {};
  }
}
