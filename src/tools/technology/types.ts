/**
 * Technology and CVE discovery types
 */

export interface TechnologyListParams {
  search?: string;
  vendor?: string;
  product?: string;
  asset_ids?: number[];
  ports?: number[];
  technology_ids?: number[];
  page?: number;
  per_page?: number;
  sort?: string;
  order?: "asc" | "desc";
}

export interface TechnologyRow {
  id?: number;
  asset_id?: number;
  asset?: string;
  vendor?: string;
  product?: string;
  version?: string;
  cve_count?: number;
  score?: number;
  [key: string]: unknown;
}

export interface TechnologyListResponse {
  data: TechnologyRow[];
  count: number;
}

export interface CveRow {
  cve?: string;
  asset?: string;
  asset_id?: number;
  base_score?: number;
  score?: number;
  published_at?: string;
  published_date?: string;
  [key: string]: unknown;
}

export interface CveListResponse {
  data: CveRow[];
  count: number;
}
