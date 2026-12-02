/**
 * Threat intelligence credential listings (leaked credentials).
 * Passwords are never returned to the model; only password_present.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export const THREAT_INTELLIGENCE_SLUGS = ["brand-defense", "proudsec"] as const;
export const THREAT_INTELLIGENCE_STATUS = [0, 1, 2, 3, 4] as const;

export interface ListThreatIntelligenceParams {
  asset?: string;
  asset_ids?: number[];
  status?: number;
  search_text?: string;
  integration_type_slug?: (typeof THREAT_INTELLIGENCE_SLUGS)[number];
  page?: number;
  per_page?: number;
  order_by?: "created_at" | "username" | "password" | "data";
  order_type?: "asc" | "desc";
}

export interface ThreatIntelligenceRow {
  id?: number;
  url?: string | null;
  username?: string | null;
  source?: string | null;
  platform?: string | null;
  breached_date?: string | null;
  status?: number;
  password_present: boolean;
  asset?: string | null;
  asset_id?: number;
}

export interface ListThreatIntelligenceResponse {
  data: Array<Record<string, unknown>>;
  count?: number;
}

export async function listThreatIntelligence(
  client: S4EClient,
  params: ListThreatIntelligenceParams = {}
): Promise<S4EApiResponse<ListThreatIntelligenceResponse>> {
  return client.requestGet<ListThreatIntelligenceResponse>("/threatintelligence/list", {
    ...(params.asset ? { asset: params.asset } : {}),
    ...(params.asset_ids ? { asset_ids: params.asset_ids } : {}),
    ...(params.status !== undefined ? { status: params.status } : {}),
    ...(params.search_text ? { search_text: params.search_text } : {}),
    ...(params.integration_type_slug
      ? { integration_type_slug: params.integration_type_slug }
      : {}),
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
    ...(params.order_by ? { order_by: params.order_by } : {}),
    ...(params.order_type ? { order_type: params.order_type } : {}),
  });
}

export function compactThreatRows(
  rows: Array<Record<string, unknown>>
): ThreatIntelligenceRow[] {
  return rows.map((row) => {
    const sources = Array.isArray(row.sources) ? (row.sources as Array<Record<string, unknown>>) : [];
    const first = sources[0] ?? {};
    const password = row.password;
    return {
      id: typeof row.id === "number" ? row.id : undefined,
      url: (first.source_url as string | null | undefined) ?? (row.data as string | null | undefined) ?? null,
      username: (row.username as string | null | undefined) ?? null,
      source: (first.breach_source as string | null | undefined) ?? null,
      platform: (first.source_platform as string | null | undefined) ?? null,
      breached_date: (first.breached_date as string | null | undefined) ?? null,
      status: typeof row.status === "number" ? row.status : undefined,
      password_present: Boolean(password && String(password).length > 0),
      asset: (row.asset as string | null | undefined) ?? null,
      asset_id: typeof row.asset_id === "number" ? row.asset_id : undefined,
    };
  });
}
