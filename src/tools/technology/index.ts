import type { S4EClient } from "../../core/client.js";
import type { S4EApiResponse } from "../../core/types.js";
import type {
  CveListResponse,
  TechnologyListParams,
  TechnologyListResponse,
} from "./types.js";

export async function getTechnologies(
  client: S4EClient,
  params: TechnologyListParams,
): Promise<S4EApiResponse<TechnologyListResponse>> {
  return client.request<TechnologyListResponse>("/technology/get-technologies", { ...params });
}

export async function getTechnologyAssets(
  client: S4EClient,
  params: TechnologyListParams,
): Promise<S4EApiResponse<TechnologyListResponse>> {
  return client.request<TechnologyListResponse>("/technology/get-assets", { ...params });
}

export async function getTechnologyCves(
  client: S4EClient,
  params: TechnologyListParams,
): Promise<S4EApiResponse<CveListResponse>> {
  return client.request<CveListResponse>("/technology/get-cves", { ...params });
}

export async function getTechnologyTags(
  client: S4EClient,
  params: Record<string, unknown> = {}
): Promise<S4EApiResponse<{ data?: unknown[]; count?: number } | unknown[]>> {
  return client.request("/technology/get-tags", { ...params });
}
