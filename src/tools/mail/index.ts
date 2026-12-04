/**
 * Finding mail and shareable-link queue helpers.
 *
 * Cloud MCP calls omit secret_onprem_key; the client still attaches the API token.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export interface ShareableLinkResult {
  link?: string;
  url?: string;
  valid_until?: number | string | null;
  expires_at?: number | string | null;
  message?: string;
}

export async function sendFindingEmail(
  client: S4EClient,
  params: { finding_id: string; to: string[] }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/mail-queue/add", {
    params: {
      finding_id: params.finding_id,
      scan_output_slug: params.finding_id,
      to: params.to,
    },
  });
}

export async function createShareableLink(
  client: S4EClient,
  params: { finding_id: string; to?: string[] }
): Promise<S4EApiResponse<ShareableLinkResult>> {
  return client.request<ShareableLinkResult>("/mail-queue/shareable-email/add", {
    params: {
      finding_id: params.finding_id,
      scan_output_slug: params.finding_id,
      ...(params.to && params.to.length ? { to: params.to } : {}),
    },
  });
}
