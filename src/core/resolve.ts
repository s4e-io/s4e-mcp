/**
 * Asset resolver. Exact, normalized, or similar. Similar is never auto-selected.
 * Callers that write must stop and return the candidates.
 */

export interface AssetRef {
  id: number;
  name: string;
  type?: string;
}

export type ResolveResult =
  | { kind: "exact"; asset: AssetRef }
  | { kind: "similar"; candidates: AssetRef[] }
  | { kind: "not_found" }
  | { kind: "invalid_input"; message: string }
  | { kind: "forbidden"; message: string };

export interface AssetCatalog {
  list(
    limit: number,
    searchText?: string
  ): Promise<{ forbidden?: boolean; invalidInput?: boolean; message?: string; assets: AssetRef[] }>;
  getById?(id: number): Promise<AssetRef | null | "forbidden" | "invalid_input">;
}

const MAX_CANDIDATES = 5;
const MAX_CATALOG = 512;

export function normalizeAssetQuery(raw: string): string {
  let value = raw.trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  const slash = value.indexOf("/");
  if (slash >= 0) value = value.slice(0, slash);
  value = value.replace(/^www\./, "");
  return value;
}

export function levenshtein(left: string, right: string): number {
  if (left === right) return 0;
  if (left.length === 0) return right.length;
  if (right.length === 0) return left.length;

  const row = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let i = 1; i <= left.length; i++) {
    let previous = i - 1;
    row[0] = i;
    for (let j = 1; j <= right.length; j++) {
      const current = row[j];
      const cost = left[i - 1] === right[j - 1] ? 0 : 1;
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, previous + cost);
      previous = current;
    }
  }
  return row[right.length];
}

function hostLabel(name: string): string {
  const normalized = normalizeAssetQuery(name);
  const dot = normalized.indexOf(".");
  return dot >= 0 ? normalized.slice(0, dot) : normalized;
}

function candidate(asset: AssetRef): AssetRef {
  return { id: asset.id, name: asset.name, ...(asset.type ? { type: asset.type } : {}) };
}

export function findExactMatch(query: string, assets: AssetRef[]): ResolveResult | null {
  const trimmed = query.trim();
  if (!trimmed) return null;

  const exactName = assets.filter((asset) => asset.name === trimmed);
  if (exactName.length === 1) return { kind: "exact", asset: candidate(exactName[0]) };
  if (exactName.length > 1) {
    return { kind: "similar", candidates: exactName.slice(0, MAX_CANDIDATES).map(candidate) };
  }

  const normalizedQuery = normalizeAssetQuery(trimmed);
  const normalizedHits = assets.filter(
    (asset) => normalizeAssetQuery(asset.name) === normalizedQuery
  );
  if (normalizedHits.length === 1) {
    return { kind: "exact", asset: candidate(normalizedHits[0]) };
  }
  if (normalizedHits.length > 1) {
    return {
      kind: "similar",
      candidates: normalizedHits.slice(0, MAX_CANDIDATES).map(candidate),
    };
  }
  return null;
}

export function matchAssets(query: string, assets: AssetRef[]): ResolveResult {
  const trimmed = query.trim();
  if (!trimmed) {
    return { kind: "invalid_input", message: "Asset query is empty." };
  }

  if (/^\d+$/.test(trimmed)) {
    const id = Number(trimmed);
    const hit = assets.find((asset) => asset.id === id);
    return hit ? { kind: "exact", asset: candidate(hit) } : { kind: "not_found" };
  }

  const exact = findExactMatch(trimmed, assets);
  if (exact) return exact;

  const normalizedQuery = normalizeAssetQuery(trimmed);

  const queryHead = hostLabel(trimmed);
  const scored = assets
    .map((asset) => {
      const normalizedName = normalizeAssetQuery(asset.name);
      const distance = levenshtein(normalizedQuery, normalizedName);
      const assetHead = hostLabel(asset.name);
      const tokenHit =
        assetHead.length >= 3 &&
        (assetHead === normalizedQuery || assetHead === queryHead);
      return { asset, distance, tokenHit };
    })
    .filter((row) => row.distance <= 2 || row.tokenHit);

  scored.sort(
    (left, right) =>
      left.distance - right.distance || left.asset.name.localeCompare(right.asset.name)
  );

  const candidates = scored.slice(0, MAX_CANDIDATES).map((row) => candidate(row.asset));
  if (candidates.length === 0) return { kind: "not_found" };
  return { kind: "similar", candidates };
}

export async function resolveAsset(
  catalog: AssetCatalog,
  query: string
): Promise<ResolveResult> {
  const trimmed = query.trim();
  if (!trimmed) {
    return { kind: "invalid_input", message: "Asset query is empty." };
  }

  if (/^\d+$/.test(trimmed) && catalog.getById) {
    const row = await catalog.getById(Number(trimmed));
    if (row === "forbidden") {
      return { kind: "forbidden", message: "This token cannot read that asset." };
    }
    if (row === "invalid_input") {
      return { kind: "invalid_input", message: "The asset query is not valid." };
    }
    if (row) return { kind: "exact", asset: candidate(row) };
    return { kind: "not_found" };
  }

  const searched = await catalog.list(MAX_CATALOG, normalizeAssetQuery(trimmed));
  if (searched.forbidden) {
    return { kind: "forbidden", message: searched.message || "This token cannot list assets." };
  }
  if (searched.invalidInput) {
    return { kind: "invalid_input", message: "The asset query is not valid." };
  }
  const early = findExactMatch(trimmed, searched.assets.slice(0, MAX_CATALOG));
  if (early) return early;

  const listed = await catalog.list(MAX_CATALOG);
  if (listed.forbidden) {
    return { kind: "forbidden", message: listed.message || "This token cannot list assets." };
  }
  if (listed.invalidInput) {
    return { kind: "invalid_input", message: "The asset query is not valid." };
  }
  return matchAssets(trimmed, listed.assets.slice(0, MAX_CATALOG));
}
