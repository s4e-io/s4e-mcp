import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export interface BrandingValue {
  logo_url?: string | null;
  company_name?: string | null;
  updated_at?: number | string | null;
}

export async function getBranding(client: S4EClient): Promise<S4EApiResponse<BrandingValue>> {
  return client.request<BrandingValue>("/user/branding/get", {});
}

export async function setBranding(
  client: S4EClient,
  params: { company_name?: string | null }
): Promise<S4EApiResponse<BrandingValue>> {
  return client.request<BrandingValue>("/user/branding/set", {
    ...(params.company_name !== undefined ? { company_name: params.company_name } : {}),
  });
}
