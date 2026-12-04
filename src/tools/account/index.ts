/**
 * Account-scope API helpers: team, integrations, settings, tokens, support.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export async function getScanRegion(
  client: S4EClient,
  params: { asset_id?: number; asset?: string } = {}
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request("/scan/region/get", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
  });
}

export async function setScanRegion(
  client: S4EClient,
  params: {
    region: string;
    asset_ids?: number[];
    asset?: string;
    tag?: string;
  }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/region/set", {
    region: params.region,
    ...(params.asset_ids ? { asset_ids: params.asset_ids } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
    ...(params.tag ? { tag: params.tag } : {}),
  });
}

export async function listAiGeneratedScans(
  client: S4EClient,
  params: {
    status?: string;
    page?: number;
    per_page?: number;
    custom_scan_slug?: string;
  } = {}
): Promise<S4EApiResponse<{ scans?: unknown[]; count?: number }>> {
  return client.request("/scan/ai-generated/list", {
    ...(params.status ? { status: params.status } : {}),
    ...(params.custom_scan_slug ? { custom_scan_slug: params.custom_scan_slug } : {}),
    ...(params.page !== undefined ? { page: params.page } : {}),
    ...(params.per_page !== undefined ? { per_page: params.per_page } : {}),
  });
}

export async function createAiGeneratedScan(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request<Record<string, unknown>>("/scan/ai-generated/create", params);
}

export async function listAwareness(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request<Record<string, unknown>>("/awareness/list", params);
}

export async function getAwarenessBulletinDetail(
  client: S4EClient,
  params: { slug: string }
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request<Record<string, unknown>>("/awareness/bulletins/detail", params);
}

export async function getCrawlDiff(
  client: S4EClient,
  params: {
    asset_id?: number;
    asset?: string;
    from?: string;
    to?: string;
  }
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request("/crawler/diff", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
    ...(params.from ? { from: params.from } : {}),
    ...(params.to ? { to: params.to } : {}),
  });
}

export async function listTeamMembers(
  client: S4EClient,
  params: Record<string, unknown> = {}
): Promise<S4EApiResponse<{ members?: unknown[]; count?: number }>> {
  return client.request("/team/list", params);
}

export async function inviteTeamMember(
  client: S4EClient,
  params: { email: string; privileges: string[] }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/team/invite", params);
}

export async function updateTeamMember(
  client: S4EClient,
  params: {
    email: string;
    privileges?: string[];
    remove_privileges?: string[];
  }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/team/update", params);
}

export async function removeTeamMember(
  client: S4EClient,
  params: { email: string }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/team/remove", params);
}

export async function listIntegrations(
  client: S4EClient,
  params: { category?: string; integration?: string } = {}
): Promise<S4EApiResponse<{ integrations?: unknown[]; count?: number }>> {
  return client.request("/integration/list", params);
}

export async function configureIntegration(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request("/integration/configure", params);
}

export async function updateUserSettings(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<S4EApiResponse<unknown>> {
  return client.request("/user/settings/update", params);
}

export async function listApiTokens(
  client: S4EClient,
  params: Record<string, unknown> = {}
): Promise<S4EApiResponse<{ tokens?: unknown[]; count?: number }>> {
  return client.request("/token/list", params);
}

export async function createApiToken(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request("/token/create", params);
}

export async function revokeApiToken(
  client: S4EClient,
  params: { name?: string; id?: number }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/token/revoke", params);
}

export async function createSupportTicket(
  client: S4EClient,
  params: { title: string; description: string; finding?: string }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/support/ticket", params);
}
