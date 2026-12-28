/**
 * Live catalog for resolveAsset. Reads api.s4e.io (or the configured API) only.
 */

import { S4EClient } from "./client.js";
import { listAssets, getAssetDetail } from "../tools/assets/index.js";
import type { AssetDetailResponse } from "../tools/assets/types.js";
import { AssetCatalog, AssetRef } from "./resolve.js";

export function isForbidden(message: string | undefined): boolean {
  const text = (message || "").toLowerCase();
  return (
    text.includes("not allowed") ||
    text.includes("forbidden") ||
    text.includes("restricted")
  );
}

function isValidationError(message: string | undefined): boolean {
  return (message || "").toLowerCase().includes("not valid");
}

function detailRef(data: AssetDetailResponse): AssetRef | null {
  if (typeof data.asset === "string") {
    if (!data.id) return null;
    return toRef(data.id, data.asset, data.asset_type);
  }
  return toRef(data.asset.id, data.asset.asset, data.asset.asset_type);
}

function toRef(id: number, name: string | undefined, type: string | undefined): AssetRef | null {
  if (!name) return null;
  return { id, name, ...(type ? { type } : {}) };
}

export function clientAssetCatalog(client: S4EClient): AssetCatalog {
  return {
    async list(limit: number, searchText?: string) {
      const assets: AssetRef[] = [];
      const pageSize = 100;
      for (let page = 1; assets.length < limit && page <= 6; page++) {
        const result = await listAssets(client, {
          page,
          per_page: pageSize,
          ...(searchText ? { search_text: searchText } : {}),
        });
        if (!result.success) {
          if (isForbidden(result.error || result.message)) {
            return { forbidden: true, assets: [] };
          }
          if (isValidationError(result.error || result.message)) {
            return { invalidInput: true, assets: [] };
          }
          break;
        }
        if ((result.data as { scope?: string } | undefined)?.scope === "restricted_empty") {
          return {
            forbidden: true,
            message: result.message || "This token is restricted and its assets are gone.",
            assets: [],
          };
        }
        const rows = result.data?.asset ?? [];
        for (const row of rows) {
          const ref = toRef(row.id, row.asset, row.asset_type);
          if (ref) assets.push(ref);
          if (assets.length >= limit) break;
        }
        if (rows.length < pageSize) break;
      }
      return { assets };
    },

    async getById(id: number) {
      const result = await getAssetDetail(client, { asset_id: id });
      if (!result.success || !result.data) {
        if (isForbidden(result.error || result.message)) return "forbidden";
        if (isValidationError(result.error || result.message)) return "invalid_input";
        return null;
      }
      return detailRef(result.data);
    },
  };
}
