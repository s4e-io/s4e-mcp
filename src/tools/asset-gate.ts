/**
 * Turn an asset name or id into one exact asset.
 * A similar match is returned to the caller. It is never chosen here.
 */

import { S4EClient } from "../core/client.js";
import { clientAssetCatalog } from "../core/resolve-client.js";
import {
  findExactMatch,
  matchAssets,
  normalizeAssetQuery,
  type AssetRef,
  type ResolveResult,
} from "../core/resolve.js";

export function assetQuery(params: Record<string, unknown>): string | null {
  if (typeof params.asset_id === "number" && Number.isFinite(params.asset_id)) {
    return String(params.asset_id);
  }
  if (typeof params.asset === "string" && params.asset.trim()) {
    return params.asset.trim();
  }
  return null;
}

export function unresolvedBody(resolved: Exclude<ResolveResult, { kind: "exact" }>): Record<string, unknown> {
  if (resolved.kind === "similar") {
    return {
      ok: false,
      code: "ambiguous",
      message: "More than one asset matches. Ask the user which one. Do not pick.",
      candidates: resolved.candidates,
    };
  }
  if (resolved.kind === "not_found") {
    return { ok: false, code: "not_found", message: "No asset matches that name or id." };
  }
  if (resolved.kind === "forbidden") {
    return { ok: false, code: "forbidden", message: resolved.message };
  }
  return { ok: false, code: "invalid_input", message: resolved.message };
}

export async function resolveQueries(
  client: S4EClient,
  queries: string[]
): Promise<
  | { ok: true; assets: AssetRef[] }
  | { ok: false; body: Record<string, unknown> }
> {
  const catalog = clientAssetCatalog(client);
  const forbiddenBodyFor = (listed: { message?: string }) => ({
    ok: false,
    code: "forbidden",
    message: listed.message || "This token cannot list assets.",
  });
  let fullAssets: AssetRef[] | null = null;
  const assets: AssetRef[] = [];
  for (const query of queries) {
    if (!query.trim()) {
      return {
        ok: false,
        body: { ok: false, code: "invalid_input", message: "Asset query is empty." },
      };
    }
    const searched = await catalog.list(512, normalizeAssetQuery(query));
    if (searched.forbidden) return { ok: false, body: forbiddenBodyFor(searched) };
    if (searched.invalidInput) {
      return {
        ok: false,
        body: { ok: false, code: "invalid_input", message: "The asset query is not valid." },
      };
    }
    const early = findExactMatch(query, searched.assets.slice(0, 512));
    if (early) {
      if (early.kind !== "exact") return { ok: false, body: unresolvedBody(early) };
      assets.push(early.asset);
      continue;
    }
    if (fullAssets === null) {
      const listed = await catalog.list(512);
      if (listed.forbidden) return { ok: false, body: forbiddenBodyFor(listed) };
      if (listed.invalidInput) {
        return {
          ok: false,
          body: { ok: false, code: "invalid_input", message: "The asset query is not valid." },
        };
      }
      fullAssets = listed.assets;
    }
    const resolved = matchAssets(query, fullAssets);
    if (resolved.kind !== "exact") {
      return { ok: false, body: unresolvedBody(resolved) };
    }
    assets.push(resolved.asset);
  }
  return { ok: true, assets };
}

export async function requireExactAsset(
  client: S4EClient,
  query: string
): Promise<
  | { ok: true; asset: AssetRef }
  | { ok: false; body: Record<string, unknown> }
> {
  const resolved = await resolveQueries(client, [query]);
  if (!resolved.ok) return resolved;
  return { ok: true, asset: resolved.assets[0] };
}

export async function requireAssetId(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<number | { body: Record<string, unknown> }> {
  const query = assetQuery(params);
  if (!query) {
    return {
      body: { ok: false, code: "invalid_input", message: "Provide asset or asset_id." },
    };
  }
  const resolved = await requireExactAsset(client, query);
  if (!resolved.ok) return { body: resolved.body };
  return resolved.asset.id;
}
