/**
 * Assets Tools - Asset listing and details
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";
import {
  ListAssetsParams,
  AssetListResponse,
  GetAssetDetailParams,
  AssetDetailResponse,
  S4EAsset,
  AddAssetsParams,
  AddAssetsResponse,
  CheckAssetOwnershipParams,
  CheckAssetOwnershipResponse,
  CheckAssetTypeParams,
  CheckAssetTypeResponse,
  AssetTagItem,
  AssetTagListResponse,
  ListAssetTagsParams,
  AssignAssetTagParams,
  UnassignAssetTagParams,
  AssetTagMutationResponse,
  UpdateScanCategoriesParams,
  UpdateScanCategoriesResponse,
  UpdateAssetDescriptionParams,
  ChangePremiumStatusParams,
  ChangePremiumStatusResponse,
  DeleteAssetsParams,
  DeleteAssetsResponse,
  ASSET_DESCRIPTION_MIN_LENGTH,
  ASSET_DESCRIPTION_MAX_LENGTH,
} from "./types.js";

export * from "./types.js";
export { ASSET_TOPICS } from "./topics.js";

export const QUERY_FIELD_HINT =
  "Fields: asset, description, ip, tag, type, source, verified, premium, private, srs, created, premium_changed. Ops: =, !=, ~, !~, startsWith, endsWith, IN, NOT IN, >, >=, <, <=, AND, OR. Date shortcuts: -24h, -7d, -30d, -90d, -1w.";

/**
 * Get asset list
 */
export async function listAssets(
  client: S4EClient,
  params: ListAssetsParams = {}
): Promise<S4EApiResponse<AssetListResponse>> {
  const {
    search_text,
    q,
    if_verified,
    if_premium,
    asset_ids,
    order_by = "created_at",
    order_type = "desc",
    page = 1,
    per_page = 20,
  } = params;

  return client.request<AssetListResponse>("/asset/info/list", {
    ...(search_text && { search_text }),
    ...(q && { q }),
    ...(if_verified !== undefined && { if_verified }),
    ...(if_premium !== undefined && { if_premium }),
    ...(asset_ids && { asset_ids }),
    ...(params.tag_ids && { tag_ids: params.tag_ids }),
    ...(params.tag && { tag: params.tag }),
    order_by,
    order_type,
    page,
    per_page,
  });
}

/**
 * Toggle Advanced Security (premium) on assets by id or tag.
 */
export async function changePremiumStatus(
  client: S4EClient,
  params: ChangePremiumStatusParams
): Promise<S4EApiResponse<ChangePremiumStatusResponse>> {
  return client.request<ChangePremiumStatusResponse>("/asset/settings/change-premium-status", {
    if_premium: params.if_premium,
    ...(params.asset_ids ? { asset_ids: params.asset_ids } : {}),
    ...(params.tag ? { tag: params.tag } : {}),
    ...(params.stop_scans !== undefined ? { stop_scans: params.stop_scans } : {}),
  });
}

/**
 * Delete assets by id or tag. Irreversible on the API side.
 */
export async function deleteAssets(
  client: S4EClient,
  params: DeleteAssetsParams
): Promise<S4EApiResponse<DeleteAssetsResponse>> {
  return client.request<DeleteAssetsResponse>("/asset/handler/delete", {
    ...(params.asset_ids ? { asset_ids: params.asset_ids } : {}),
    ...(params.tag ? { tag: params.tag } : {}),
  });
}

/**
 * Get asset detail
 */
export async function getAssetDetail(
  client: S4EClient,
  params: GetAssetDetailParams
): Promise<S4EApiResponse<AssetDetailResponse>> {
  const { asset_id, asset } = params;

  if (!asset_id && !asset) {
    return {
      success: false,
      data: null as unknown as AssetDetailResponse,
      message: "asset_id or asset parameter is required",
      error: "asset_id or asset parameter is required",
    };
  }

  return client.request<AssetDetailResponse>("/asset/info/detail", {
    ...(asset_id && { asset_id }),
    ...(asset && { asset }),
  });
}

/**
 * Simplified asset list format
 */
export function formatAssetList(assets: S4EAsset[]): string {
  if (!assets || assets.length === 0) {
    return "No assets found.";
  }

  const lines = assets.map((a, i) => {
    const status = a.if_verified ? "✓ Verified" : "○ Unverified";
    const type = a.asset_type?.toUpperCase() || "UNKNOWN";
    return `${i + 1}. [${type}] ${a.asset} - ${status}`;
  });

  return lines.join("\n");
}

/**
 * Add assets (bulk)
 */
export async function addAssets(
  client: S4EClient,
  params: AddAssetsParams
): Promise<S4EApiResponse<AddAssetsResponse>> {
  const { assets, description, source = "manuel" } = params;

  if (!assets || assets.length === 0) {
    return {
      success: false,
      data: null as unknown as AddAssetsResponse,
      message: "At least one asset is required",
      error: "At least one asset is required",
    };
  }

  return client.request<AddAssetsResponse>("/asset/handler/bulk-asset-add", {
    assets,
    ...(description && { description }),
    source,
  });
}

/**
 * Check asset ownership - check if assets are available
 */
export async function checkAssetOwnership(
  client: S4EClient,
  params: CheckAssetOwnershipParams
): Promise<S4EApiResponse<CheckAssetOwnershipResponse>> {
  const { assets } = params;

  if (!assets || assets.length === 0) {
    return {
      success: false,
      data: null as unknown as CheckAssetOwnershipResponse,
      message: "At least one asset is required",
      error: "At least one asset is required",
    };
  }

  return client.request<CheckAssetOwnershipResponse>(
    "/asset/handler/bulk-asset-ownership-check",
    { assets }
  );
}

/**
 * Check asset type - validate asset format/type
 */
export async function checkAssetType(
  client: S4EClient,
  params: CheckAssetTypeParams
): Promise<S4EApiResponse<CheckAssetTypeResponse>> {
  const { assets } = params;

  if (!assets || assets.length === 0) {
    return {
      success: false,
      data: null as unknown as CheckAssetTypeResponse,
      message: "At least one asset is required",
      error: "At least one asset is required",
    };
  }

  return client.request<CheckAssetTypeResponse>(
    "/asset/handler/bulk-asset-type-check",
    { assets }
  );
}

/**
 * List user-defined tags along with the asset_ids attached to each.
 * Useful when the LLM needs to filter assets by a label/tag.
 */
export async function getTagsWithAssetIds(
  client: S4EClient,
  params: ListAssetTagsParams = {}
): Promise<S4EApiResponse<AssetTagListResponse>> {
  const { search, page = 1, per_page = 100 } = params;
  return client.request<AssetTagListResponse>(
    "/asset/tags/list",
    {
      page,
      per_page,
      ...(search && { search }),
      order_by: "name",
      order_type: "asc",
    }
  );
}

export async function assignAssetTag(
  client: S4EClient,
  params: AssignAssetTagParams,
): Promise<S4EApiResponse<AssetTagMutationResponse>> {
  return client.request<AssetTagMutationResponse>("/asset/tags/assign", { ...params });
}

export async function unassignAssetTag(
  client: S4EClient,
  params: UnassignAssetTagParams,
): Promise<S4EApiResponse<AssetTagMutationResponse>> {
  return client.request<AssetTagMutationResponse>("/asset/tags/unassign", { ...params });
}

export async function deleteAssetTag(
  client: S4EClient,
  tag: string
): Promise<S4EApiResponse<unknown>> {
  return client.request("/asset/tags/delete", { tag });
}

export async function renameAssetTag(
  client: S4EClient,
  params: { tag: string; new_name: string }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/asset/tags/rename", {
    tag: params.tag,
    new_name: params.new_name,
  });
}

export async function updateScanFrequency(
  client: S4EClient,
  params: { asset_id?: number; asset?: string; first_scan: boolean }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/asset/settings/update-scan-frequency", {
    first_scan: params.first_scan,
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
  });
}

export async function setSecurityTxtReporting(
  client: S4EClient,
  params: { asset_id?: number; asset?: string; enabled: boolean }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/asset/settings/security-txt", {
    enabled: params.enabled,
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.asset ? { asset: params.asset } : {}),
  });
}

/**
 * Toggle scan categories for a single asset.
 * `status_list` is an array of `{category_slug, status}` records: status=true enables
 * the category for the asset, false disables it. Used for "continuous scan" style
 * configuration in the extension.
 * Works when Advanced Security (if_premium) is off too; changes are stored and only
 * affect Continuous Security once Advanced Security is on. The backend answers with
 * `value.if_premium` and a message telling which case applied.
 */
export async function updateAssetScanCategories(
  client: S4EClient,
  params: UpdateScanCategoriesParams
): Promise<S4EApiResponse<UpdateScanCategoriesResponse>> {
  if (!params.asset_id) {
    return {
      success: false,
      message: "Failed to update scan categories",
      error: "asset_id is required",
    };
  }
  if (!params.status_list || params.status_list.length === 0) {
    return {
      success: false,
      message: "Failed to update scan categories",
      error: "status_list with at least one {category_slug,status} entry is required",
    };
  }

  return client.request<UpdateScanCategoriesResponse>(
    "/asset/settings/update-scan-categories",
    {
      asset_id: params.asset_id,
      status_list: params.status_list,
    }
  );
}

/**
 * Update a single asset's description.
 */
export async function updateAssetDescription(
  client: S4EClient,
  params: UpdateAssetDescriptionParams
): Promise<S4EApiResponse<Record<string, unknown>>> {
  if (params.asset_id === undefined || params.asset_id === null) {
    return {
      success: false,
      message: "Failed to update asset description",
      error: "asset_id is required",
    };
  }
  if (params.description === undefined || params.description === null) {
    return {
      success: false,
      message: "Failed to update asset description",
      error: "description is required",
    };
  }
  if (
    params.description.length < ASSET_DESCRIPTION_MIN_LENGTH ||
    params.description.length > ASSET_DESCRIPTION_MAX_LENGTH
  ) {
    return {
      success: false,
      message: "Failed to update asset description",
      error: `description must be between ${ASSET_DESCRIPTION_MIN_LENGTH} and ${ASSET_DESCRIPTION_MAX_LENGTH} characters`,
    };
  }

  return client.request<Record<string, unknown>>(
    "/asset/settings/update-asset-desc",
    {
      asset_id: params.asset_id,
      description: params.description,
    }
  );
}
