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
import { resolveAsset, type AssetRef } from "../../core/resolve.js";
import { unresolvedBody } from "../asset-gate.js";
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
export type StructuredError = {
  ok: false;
  code: "ambiguous" | "not_found" | "forbidden" | "invalid_input";
  message: string;
  candidates?: AssetRef[];
};

export type GroupScanStartResult = S4EApiResponse<GroupScanResponse> | StructuredError;

async function resolveAssetId(
  client: S4EClient,
  input: { asset?: string; assetId?: number }
): Promise<{ id: number } | { body: StructuredError }> {
  const query = input.assetId !== undefined ? String(input.assetId) : input.asset;
  if (!query) {
    return {
      body: {
        ok: false,
        code: "invalid_input",
        message: "Either `asset` (domain) or `assetId` is required.",
      },
    };
  }

  const resolved = await resolveAsset(clientAssetCatalog(client), query);
  if (resolved.kind === "exact") return { id: resolved.asset.id };
  return { body: unresolvedBody(resolved) as StructuredError };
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
  input: GroupScanInput
): Promise<GroupScanStartResult> {
  const normalized =
    typeof input === "string" ? { asset: input } : input;

  const resolved = await resolveAssetId(client, normalized);
  if ("body" in resolved) return resolved.body;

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
): Promise<GroupScanStartResult> {
  return startGroupScanByAsset(client, "full-scan", FULL_SCAN_CATEGORIES, input);
}

/**
 * Start a light scan (slug: "half-scan") — DNS/SSL/misconfiguration quick check.
 * Body matches extension `half-scan` flow.
 */
export async function startLightScan(
  client: S4EClient,
  input: GroupScanInput
): Promise<GroupScanStartResult> {
  return startGroupScanByAsset(client, "half-scan", [], input);
}

/**
 * Start a crawler scan (slug: "crawl-only") — URL/link discovery.
 * Body matches extension `crawl-only` flow.
 */
export async function startCrawlerScan(
  client: S4EClient,
  input: GroupScanInput
): Promise<GroupScanStartResult> {
  return startGroupScanByAsset(client, "crawl-only", [], input);
}
