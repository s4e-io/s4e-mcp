import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export async function startVerification(
  client: S4EClient,
  params: { asset_id: number }
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request<Record<string, unknown>>("/scan/start-verify", {
    asset_id: params.asset_id,
  });
}

export async function getScanCategoriesWithCount(
  client: S4EClient,
  params: {
    asset_type?: string;
    if_port_set?: boolean;
    protocol_id?: number;
    slug?: "full-scan" | "half-scan";
  } = {}
): Promise<S4EApiResponse<Array<{ slug?: string; name?: string; count?: number; disabled?: boolean }>>> {
  return client.request("/scan/scan-categories-with-count", { ...params });
}
