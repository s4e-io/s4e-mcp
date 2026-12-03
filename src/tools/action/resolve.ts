/**
 * Resolve an action by uuid, display name, or product slug.
 */

import { S4EClient } from "../../core/client.js";
import { levenshtein } from "../../core/resolve.js";
import type { S4EApiResponse } from "../../core/types.js";
import { toToolError } from "../errors.js";
import type {
  ActionAssignmentItem,
  ActionCatalogItem,
  ActionListMyResponse,
  ActionListResponse,
} from "./types.js";

const MAX_CANDIDATES = 5;

export type ActionResolveHit = {
  action_uniq_uuid: string;
  name: string;
  suggested_custom_parameters?: unknown;
  catalog?: ActionCatalogItem;
  assignment?: ActionAssignmentItem;
};

export type ActionResolveResult =
  | { kind: "exact"; action: ActionResolveHit }
  | { kind: "ambiguous"; candidates: Array<{ action_uniq_uuid: string; name: string }> }
  | { kind: "not_found"; suggestions: Array<{ action_uniq_uuid: string; name: string }> }
  | { kind: "invalid_input"; message: string };

export function slugifyAction(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

type Named = { action_uniq_uuid: string; name: string; suggested_custom_parameters?: unknown };

function asHit(item: Named, extra?: Partial<ActionResolveHit>): ActionResolveHit {
  return {
    action_uniq_uuid: item.action_uniq_uuid,
    name: item.name,
    suggested_custom_parameters: item.suggested_custom_parameters,
    ...extra,
  };
}

export function matchActions(query: string, items: Named[]): ActionResolveResult {
  const trimmed = query.trim();
  if (!trimmed) {
    return { kind: "invalid_input", message: "Action query is empty." };
  }

  const byUuid = items.filter((item) => item.action_uniq_uuid === trimmed);
  if (byUuid.length === 1) return { kind: "exact", action: asHit(byUuid[0]) };
  if (byUuid.length > 1) {
    return {
      kind: "ambiguous",
      candidates: byUuid.slice(0, MAX_CANDIDATES).map((item) => ({
        action_uniq_uuid: item.action_uniq_uuid,
        name: item.name,
      })),
    };
  }

  const lower = trimmed.toLowerCase();
  const byName = items.filter((item) => item.name.toLowerCase() === lower);
  if (byName.length === 1) return { kind: "exact", action: asHit(byName[0]) };
  if (byName.length > 1) {
    return {
      kind: "ambiguous",
      candidates: byName.slice(0, MAX_CANDIDATES).map((item) => ({
        action_uniq_uuid: item.action_uniq_uuid,
        name: item.name,
      })),
    };
  }

  const querySlug = slugifyAction(trimmed);
  if (querySlug) {
    const bySlug = items.filter((item) => {
      const uuidSlug = slugifyAction(item.action_uniq_uuid);
      const nameSlug = slugifyAction(item.name);
      return querySlug === uuidSlug || querySlug === nameSlug;
    });
    if (bySlug.length === 1) return { kind: "exact", action: asHit(bySlug[0]) };
    if (bySlug.length > 1) {
      return {
        kind: "ambiguous",
        candidates: bySlug.slice(0, MAX_CANDIDATES).map((item) => ({
          action_uniq_uuid: item.action_uniq_uuid,
          name: item.name,
        })),
      };
    }
  }

  const bySubstring = items.filter((item) => item.name.toLowerCase().includes(lower));
  if (bySubstring.length === 1) return { kind: "exact", action: asHit(bySubstring[0]) };
  if (bySubstring.length > 1) {
    return {
      kind: "ambiguous",
      candidates: bySubstring.slice(0, MAX_CANDIDATES).map((item) => ({
        action_uniq_uuid: item.action_uniq_uuid,
        name: item.name,
      })),
    };
  }

  const scored = items
    .map((item) => {
      const nameSlug = slugifyAction(item.name);
      const uuidSlug = slugifyAction(item.action_uniq_uuid);
      const distance = Math.min(
        levenshtein(querySlug || lower, nameSlug),
        levenshtein(querySlug || lower, uuidSlug),
        levenshtein(lower, item.name.toLowerCase())
      );
      return { item, distance };
    })
    .sort(
      (a, b) => a.distance - b.distance || a.item.name.localeCompare(b.item.name)
    );

  return {
    kind: "not_found",
    suggestions: scored.slice(0, MAX_CANDIDATES).map((row) => ({
      action_uniq_uuid: row.item.action_uniq_uuid,
      name: row.item.name,
    })),
  };
}

export function unresolvedActionBody(
  resolved: Exclude<ActionResolveResult, { kind: "exact" }>,
  query: string
): Record<string, unknown> {
  if (resolved.kind === "invalid_input") {
    return { ok: false, code: "invalid_input", message: resolved.message };
  }
  if (resolved.kind === "ambiguous") {
    return {
      ok: false,
      code: "ambiguous",
      message: `More than one action matches "${query}". Ask the user which one. Do not pick.`,
      candidates: resolved.candidates,
    };
  }
  return {
    ok: false,
    code: "not_found",
    message: `No action matches "${query}".`,
    candidates: resolved.suggestions,
  };
}

async function loadFullCatalog(
  client: S4EClient
): Promise<
  | { ok: true; items: ActionCatalogItem[] }
  | { ok: false; error: S4EApiResponse<ActionListResponse> }
> {
  const items: ActionCatalogItem[] = [];
  let page = 1;
  const perPage = 100;
  while (page <= 50) {
    const result = await client.request<ActionListResponse>("/action/info/list", {
      page,
      per_page: perPage,
    });
    if (!result.success || !result.data) return { ok: false, error: result };
    const rows = result.data.data || [];
    items.push(...rows);
    const total = result.data.count ?? items.length;
    if (rows.length === 0 || items.length >= total) break;
    page += 1;
  }
  return { ok: true, items };
}

async function loadMyAssignments(
  client: S4EClient
): Promise<
  | { ok: true; items: ActionAssignmentItem[] }
  | { ok: false; error: S4EApiResponse<ActionListMyResponse> }
> {
  const items: ActionAssignmentItem[] = [];
  let page = 1;
  const perPage = 100;
  while (page <= 50) {
    const result = await client.request<ActionListMyResponse>("/action/handler/list-my", {
      page,
      per_page: perPage,
    });
    if (!result.success || !result.data) return { ok: false, error: result };
    const rows = result.data.data || [];
    items.push(...rows);
    const total = result.data.count ?? items.length;
    if (rows.length === 0 || items.length >= total) break;
    page += 1;
  }
  return { ok: true, items };
}

/**
 * Resolve against the public catalog (assign / list_actions filter).
 */
export async function requireExactCatalogAction(
  client: S4EClient,
  query: string
): Promise<
  | { ok: true; action: ActionResolveHit }
  | { ok: false; body: Record<string, unknown> }
> {
  const loaded = await loadFullCatalog(client);
  if (!loaded.ok) {
    return { ok: false, body: toToolError(loaded.error) as unknown as Record<string, unknown> };
  }
  const matched = matchActions(
    query,
    loaded.items.map((item) => ({
      action_uniq_uuid: item.action_uniq_uuid,
      name: item.name,
      suggested_custom_parameters: item.suggested_custom_parameters,
    }))
  );
  if (matched.kind !== "exact") {
    return { ok: false, body: unresolvedActionBody(matched, query) };
  }
  const catalog = loaded.items.find(
    (item) => item.action_uniq_uuid === matched.action.action_uniq_uuid
  );
  return {
    ok: true,
    action: {
      ...matched.action,
      catalog,
      suggested_custom_parameters:
        catalog?.suggested_custom_parameters ?? matched.action.suggested_custom_parameters,
    },
  };
}

/**
 * Resolve against assignments first, then the catalog (update/trigger/delete/runs).
 */
export async function requireExactAssignedOrCatalogAction(
  client: S4EClient,
  query: string
): Promise<
  | { ok: true; action: ActionResolveHit }
  | { ok: false; body: Record<string, unknown> }
> {
  const mine = await loadMyAssignments(client);
  if (!mine.ok) {
    return { ok: false, body: toToolError(mine.error) as unknown as Record<string, unknown> };
  }
  if (mine.items.length > 0) {
    const matchedMine = matchActions(
      query,
      mine.items.map((item) => ({
        action_uniq_uuid: item.action_uniq_uuid,
        name: item.action_name,
        suggested_custom_parameters: item.suggested_custom_parameters,
      }))
    );
    if (matchedMine.kind === "exact") {
      const assignment = mine.items.find(
        (item) => item.action_uniq_uuid === matchedMine.action.action_uniq_uuid
      );
      return {
        ok: true,
        action: {
          ...matchedMine.action,
          name: assignment?.action_name || matchedMine.action.name,
          assignment,
          suggested_custom_parameters:
            assignment?.suggested_custom_parameters ??
            matchedMine.action.suggested_custom_parameters,
        },
      };
    }
    if (matchedMine.kind === "ambiguous") {
      return { ok: false, body: unresolvedActionBody(matchedMine, query) };
    }
  }

  return requireExactCatalogAction(client, query);
}
