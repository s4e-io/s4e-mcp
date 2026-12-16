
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

// List crawled URLs params (/crawler/list-alls)
export interface ListCrawledUrlsParams {
  asset?: string;
  endpoint?: string;
  method?: string[];
  status_code?: number[];
  port?: number[];
  page?: number;
  per_page?: number;
  order_by?: "status_code" | "method" | "asset" | "total_url" | "finished_at" | "started_at";
  order_type?: "asc" | "desc";
}

// One crawled URL row
export interface CrawledUrl {
  id: number;
  endpoint?: string;
  method?: string;
  status_code?: number;
  asset?: string;
  asset_id?: number;
  port?: number;
  started_at?: number;
  finished_at?: number;
  [key: string]: unknown;
}

// List crawled URLs response
export interface ListCrawledUrlsResponse {
  data: CrawledUrl[];
  count: number;
}
