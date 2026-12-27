
// Crawler settings
export interface CrawlerSettings {
  asset_id: number;
  exclude_urls?: string | null;
  include_urls?: string | null;
  headers?: string | null;
  max_depth?: number | null;
  max_pages?: number | null;
  headers_updated?: number| null;
  [key: string]: unknown;
}

// Get crawler settings params
export interface GetCrawlerSettingsParams {
  asset_id: number;
}

// Crawler settings response
export interface CrawlerSettingsResponse {
  data: CrawlerSettings;
}

// Add excluded URLs params
export interface AddExcludedUrlsParams {
  asset_id: number;
  urls: string[];
}

// Add included URLs params
export interface AddIncludedUrlsParams {
  asset_id: number;
  urls: string[];
}

// Update crawler header params
export interface UpdateCrawlerHeaderParams {
  asset_id: number;
  headers: Record<string, string>;
}

// Crawler URL operation response
export interface CrawlerUrlResponse {
  success: boolean;
  message?: string;
  added?: string[];
  failed?: string[];
}

// Crawler header response
export interface CrawlerHeaderResponse {
  success: boolean;
  message?: string;
  headers?: Record<string, string>;
}

export const HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

export interface ListCrawledUrlsParams {
  asset?: string;
  asset_ids?: number[];
  tag_ids?: number[];
  port?: number[];
  endpoint?: string;
  method?: HttpMethod[];
  status_code?: number[];
  crawler_slug?: string;
  until_date?: number;
  page?: number;
  per_page?: number;
  order_by?: "status_code" | "method" | "asset" | "total_url" | "finished_at" | "started_at";
  order_type?: "asc" | "desc";
}

export interface CrawledUrlRow {
  id?: number;
  asset?: string;
  asset_id?: number;
  port?: number;
  endpoint?: string;
  method?: string;
  status_code?: number;
  if_enrichment?: boolean;
  enrichment_result?: unknown;
  finished_at?: number;
  started_at?: number;
  [key: string]: unknown;
}

export interface ListCrawledUrlsResponse {
  data: CrawledUrlRow[];
  count?: number;
  scope?: string;
}

export interface ExtensionSurfaceStats {
  capture_enabled?: boolean;
  scanable_url_count?: number;
  [key: string]: unknown;
}

export interface MonthlyUrlStat {
  total_url?: number;
  month?: string;
  [key: string]: unknown;
}

export interface MonthlyUniqueRequestStat {
  total_uniq_request?: number;
  month?: string;
  [key: string]: unknown;
}
