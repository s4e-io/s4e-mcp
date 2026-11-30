/**
 * Group Scan Tool
 * Start full scan, light scan, and crawler scan
 *
 * All three scan types use the same /scan/start-group-scan body shape that the
 * working browser extension uses:
 *   { slug, assets: [{id, port:null, protocol_id:null}], category_slugs only for full-scan }
 * half-scan and crawl-only must not send category_slugs.
 *
 * The MCP tool surface accepts either an asset domain string (which we resolve
 * to asset_id at runtime) or a direct asset_id (skip lookup).
 */

import { S4EClient } from "../../core/client.js";
import { clientAssetCatalog } from "../../core/resolve-client.js";
import { resolveAsset } from "../../core/resolve.js";
import { S4EApiResponse } from "../../core/types.js";
import {
  GroupScanParams,
  GroupScanResponse,
  ScanSlug,
  FULL_SCAN_CATEGORIES,
} from "./types.js";

export type GroupScanInput =
  | string
  | { asset?: string; assetId?: number };

export function buildGroupScanBody(
  slug: string,
  assetId: number,
  categorySlugs: string[]
): Record<string, unknown> {
  const omitCategories = slug === "half-scan" || slug === "crawl-only";
  return {
    slug,
    ...(omitCategories || categorySlugs.length === 0
      ? {}
      : { category_slugs: categorySlugs }),
    assets: [{ id: assetId, port: null, protocol_id: null }],
  };
}

/**
 * Resolve a domain or id. A similar match is not selected; the caller must ask.
 */
async function resolveAssetId(
  client: S4EClient,
  input: { asset?: string; assetId?: number }
): Promise<{ id: number } | { error: string }> {
  const query = input.assetId !== undefined ? String(input.assetId) : input.asset;
  if (!query) {
    return { error: "Either `asset` (domain) or `assetId` is required." };
  }

  const resolved = await resolveAsset(clientAssetCatalog(client), query);
  if (resolved.kind === "exact") return { id: resolved.asset.id };
  if (resolved.kind === "similar") {
    const names = resolved.candidates
      .map((item) => `${item.name} (${item.id})`)
      .join(", ");
    return {
      error: `ambiguous: ask the user which asset to use. candidates: ${names}`,
    };
  }
  if (resolved.kind === "forbidden") return { error: resolved.message };
  if (resolved.kind === "invalid_input") return { error: resolved.message };
  return { error: `not_found: no asset matches "${query}".` };
}

/**
 * Raw group-scan request (advanced use). Most callers should prefer
 * startFullScan / startLightScan / startCrawlerScan.
 */
export async function startGroupScan(
  client: S4EClient,
  params: GroupScanParams
): Promise<S4EApiResponse<GroupScanResponse>> {
  return client.request<GroupScanResponse>("/scan/start-group-scan", {
    slug: params.slug,
    ...(params.assets && params.assets.length > 0
      ? { assets: params.assets }
      : params.asset
      ? { asset: params.asset }
      : {}),
    ...(params.category_slugs && params.category_slugs.length > 0 && {
      category_slugs: params.category_slugs,
    }),
    ...(params.port && { port: params.port }),
    ...(params.protocol_id && { protocol_id: params.protocol_id }),
  });
}

/**
 * Internal helper: resolve asset id, build extension-compatible body, fire request.
 */
async function startGroupScanByAsset(
  client: S4EClient,
  slug: ScanSlug,
  category_slugs: string[],
  input: GroupScanInput,
  failureLabel: string
): Promise<S4EApiResponse<GroupScanResponse>> {
  const normalized =
    typeof input === "string" ? { asset: input } : input;

  const resolved = await resolveAssetId(client, normalized);
  if ("error" in resolved) {
    return {
      success: false,
      message: `${failureLabel} could not be started`,
      error: resolved.error,
    };
  }

  return client.request<GroupScanResponse>(
    "/scan/start-group-scan",
    buildGroupScanBody(slug, resolved.id, category_slugs)
  );
}

/**
 * Start a full scan — comprehensive security scan (10,000+ checks, OWASP Top 10).
 * Body matches extension `full-scan` flow.
 */
export async function startFullScan(
  client: S4EClient,
  input: GroupScanInput
): Promise<S4EApiResponse<GroupScanResponse>> {
  return startGroupScanByAsset(
    client,
    "full-scan",
    FULL_SCAN_CATEGORIES,
    input,
    "Full scan"
  );
}

/**
 * Start a light scan (slug: "half-scan") — DNS/SSL/misconfiguration quick check.
 * Body matches extension `half-scan` flow.
 */
export async function startLightScan(
  client: S4EClient,
  input: GroupScanInput
): Promise<S4EApiResponse<GroupScanResponse>> {
  return startGroupScanByAsset(client, "half-scan", [], input, "Light scan");
}

/**
 * Start a crawler scan (slug: "crawl-only") — URL/link discovery.
 * Body matches extension `crawl-only` flow.
 */
export async function startCrawlerScan(
  client: S4EClient,
  input: GroupScanInput
): Promise<S4EApiResponse<GroupScanResponse>> {
  return startGroupScanByAsset(client, "crawl-only", [], input, "Crawler scan");
}
