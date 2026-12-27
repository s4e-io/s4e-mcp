/**
 * Action Tools - Public action automation catalog and assignments
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";
import {
  ListActionsParams,
  ActionListResponse,
  ActionCatalogItem,
  ListMyActionsParams,
  ActionListMyResponse,
  ActionAssignmentItem,
  AssignActionParams,
  TriggerActionParams,
  TriggerActionResponse,
  DeleteActionParams,
  UpdateActionParams,
  GetActionOutputParams,
  ActionOutputItem,
  ListActionRunsParams,
  ActionRunsResponse,
} from "./types.js";

export * from "./types.js";
export { ACTION_TOPICS } from "./topics.js";
export {
  matchActions,
  slugifyAction,
  requireExactCatalogAction,
  requireExactAssignedOrCatalogAction,
  unresolvedActionBody,
} from "./resolve.js";
export type { ActionResolveHit, ActionResolveResult } from "./resolve.js";

export const ACTION_STATUS_LABELS: Record<number, string> = {
  1: "active",
  2: "disabled",
  3: "pending_approval",
};

export const ACTION_OUTPUT_STATUS_LABELS: Record<number, string> = {
  0: "running",
  1: "success",
  2: "error",
  3: "timeout",
};

export type ActionParamDef = {
  key: string;
  type: string;
  required: boolean;
  description: string;
};

/** Marker type for keyed example mappings (e.g. Asset Custom Tag Adder). */
export const FREE_FORM_PARAM_TYPE = "free-form";

const SECRET_MARK = /\b(password|token|api[_-]?key|secret|webhook)\b/i;
const NON_IDENTIFIER_KEY = /[./\*: ]/;
const PARAM_DEF_KEYS = new Set(["key", "type", "required", "description", "desc", "default"]);
let loggedUnknownSuggestedShape = false;

export function isSecretParam(def: { key: string; description?: string }): boolean {
  return SECRET_MARK.test(def.key) || SECRET_MARK.test(def.description || "");
}

export function isFreeFormParamDefs(defs: ActionParamDef[]): boolean {
  return defs.length === 1 && defs[0]?.type === FREE_FORM_PARAM_TYPE;
}

function coerceParamDef(raw: Record<string, unknown>, fallbackKey?: string): ActionParamDef | null {
  const key =
    (typeof raw.key === "string" && raw.key.trim()) ||
    (typeof fallbackKey === "string" && fallbackKey.trim()) ||
    "";
  if (!key) return null;
  const type = typeof raw.type === "string" && raw.type.trim() ? raw.type.trim() : "string";
  const required = raw.required === true;
  const description =
    typeof raw.description === "string"
      ? raw.description
      : typeof raw.desc === "string"
        ? raw.desc
        : "";
  return { key, type, required, description };
}

function looksLikeParamDef(item: Record<string, unknown>): boolean {
  const keys = Object.keys(item);
  if (keys.length === 0) return false;
  if (!keys.every((key) => PARAM_DEF_KEYS.has(key))) return false;
  return typeof item.type === "string" || typeof item.required === "boolean" || typeof item.key === "string";
}

function inferTypeFromExample(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (typeof value === "number" && Number.isFinite(value)) return "number";
  if (typeof value === "boolean") return "boolean";
  if (value !== null && typeof value === "object") return "object";
  return "string";
}

function isNonIdentifierKey(key: string): boolean {
  return NON_IDENTIFIER_KEY.test(key);
}

function freeFormMarker(entries: [string, unknown][]): ActionParamDef[] {
  const [firstKey, firstValue] = entries[0] ?? ["", ""];
  const exampleValue =
    typeof firstValue === "string" ? firstValue : JSON.stringify(firstValue);
  return [
    {
      key: "*",
      type: FREE_FORM_PARAM_TYPE,
      required: false,
      description: `example: ${firstKey}: ${exampleValue}`,
    },
  ];
}

/**
 * Normalise suggested_custom_parameters from array, keyed object, or JSON string.
 * Unexpected shapes return [] and log once.
 */
export function normalizeSuggestedCustomParameters(raw: unknown): ActionParamDef[] {
  if (raw == null || raw === "") return [];
  let value: unknown = raw;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      if (!loggedUnknownSuggestedShape) {
        loggedUnknownSuggestedShape = true;
        console.debug("suggested_custom_parameters: unparseable JSON string");
      }
      return [];
    }
  }
  if (Array.isArray(value)) {
    const out: ActionParamDef[] = [];
    for (const item of value) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const def = coerceParamDef(item as Record<string, unknown>);
      if (def) out.push(def);
    }
    return out;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return [];
    if (entries.some(([key]) => isNonIdentifierKey(key))) {
      return freeFormMarker(entries);
    }
    const out: ActionParamDef[] = [];
    for (const [key, item] of entries) {
      if (item && typeof item === "object" && !Array.isArray(item) && looksLikeParamDef(item as Record<string, unknown>)) {
        const def = coerceParamDef(item as Record<string, unknown>, key);
        if (def) out.push(def);
        continue;
      }
      out.push({
        key,
        type: inferTypeFromExample(item),
        required: false,
        description: "",
      });
    }
    return out;
  }
  if (!loggedUnknownSuggestedShape) {
    loggedUnknownSuggestedShape = true;
    console.debug("suggested_custom_parameters: unexpected shape", typeof value);
  }
  return [];
}

export function formatParametersBlock(
  rawSuggested: unknown,
  stored?: Record<string, unknown> | null
): string {
  const defs = normalizeSuggestedCustomParameters(rawSuggested);
  const lines: string[] = [];
  if (defs.length === 0) {
    lines.push("  Parameters: none");
  } else if (isFreeFormParamDefs(defs)) {
    lines.push(`  Parameters: free-form mapping (${defs[0].description})`);
  } else {
    lines.push("  Parameters:");
    for (const def of defs) {
      const req = def.required ? "required" : "optional";
      if (isSecretParam(def)) {
        lines.push(`    - ${def.key} (${def.type}, ${req}): set in the app`);
      } else {
        const desc = def.description ? `: ${def.description}` : "";
        lines.push(`    - ${def.key} (${def.type}, ${req})${desc}`);
      }
    }
  }
  if (stored && Object.keys(stored).length > 0) {
    lines.push("  Stored:");
    const secretKeys = new Set(
      isFreeFormParamDefs(defs) ? [] : defs.filter(isSecretParam).map((d) => d.key)
    );
    for (const [key, value] of Object.entries(stored)) {
      const masked =
        secretKeys.has(key) || SECRET_MARK.test(key) ? "***" : JSON.stringify(value);
      lines.push(`    - ${key}: ${masked}`);
    }
  }
  return lines.join("\n");
}

export function maskCustomParametersForPreview(
  params: Record<string, unknown>,
  defs: ActionParamDef[]
): Record<string, unknown> {
  const secretKeys = new Set(defs.filter(isSecretParam).map((d) => d.key));
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(params)) {
    out[key] = secretKeys.has(key) || SECRET_MARK.test(key) ? "***" : value;
  }
  return out;
}

function valueMatchesType(value: unknown, type: string): boolean {
  const t = type.toLowerCase();
  if (t === "string") return typeof value === "string";
  if (t === "number") return typeof value === "number" && Number.isFinite(value);
  if (t === "boolean") return typeof value === "boolean";
  if (t === "array") return Array.isArray(value);
  if (t === "object") {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }
  return true;
}

export function validateActionCustomParameters(opts: {
  customParameters?: Record<string, unknown>;
  defs: ActionParamDef[];
  mode: "assign" | "update" | "trigger";
  stored?: Record<string, unknown>;
  actionUuid: string;
}): { ok: true; customParameters?: Record<string, unknown> } | { ok: false; message: string } {
  const incoming = opts.customParameters ?? {};
  const keys = Object.keys(incoming);
  if (isFreeFormParamDefs(opts.defs)) {
    return { ok: true, customParameters: keys.length ? incoming : undefined };
  }
  const accepted = opts.defs.map((d) => d.key);
  const defByKey = new Map(opts.defs.map((d) => [d.key, d]));

  for (const key of keys) {
    if (!defByKey.has(key)) {
      const list = accepted.length ? accepted.join(", ") : "(none)";
      return {
        ok: false,
        message: `unknown parameter "${key}"; this action accepts: ${list}`,
      };
    }
    const def = defByKey.get(key)!;
    if (isSecretParam(def)) {
      return {
        ok: false,
        message: `parameter "${key}" is set in the app at /actions/library/${opts.actionUuid}, never in chat`,
      };
    }
    if (!valueMatchesType(incoming[key], def.type)) {
      return {
        ok: false,
        message: `parameter "${key}" must be type ${def.type}`,
      };
    }
  }

  if (opts.mode === "assign" || opts.mode === "trigger") {
    const missing: string[] = [];
    const present = new Set(keys);
    if (opts.mode === "trigger") {
      for (const key of Object.keys(opts.stored || {})) present.add(key);
    }
    for (const def of opts.defs) {
      if (def.required && !present.has(def.key)) missing.push(def.key);
    }
    if (missing.length) {
      return {
        ok: false,
        message: `missing required parameter "${missing.join(", ")}"`,
      };
    }
  }

  return { ok: true, customParameters: keys.length ? incoming : undefined };
}

/**
 * Browse the public action catalog.
 */
export async function listActionsCatalog(
  client: S4EClient,
  params: ListActionsParams = {}
): Promise<S4EApiResponse<ActionListResponse>> {
  return client.request<ActionListResponse>("/action/info/list", { ...params });
}

/**
 * List the token owner's own action assignments.
 */
export async function listMyActions(
  client: S4EClient,
  params: ListMyActionsParams = {}
): Promise<S4EApiResponse<ActionListMyResponse>> {
  return client.request<ActionListMyResponse>("/action/handler/list-my", { ...params });
}

/**
 * Assign a catalog action to the token owner (pending-approval).
 */
export async function assignAction(
  client: S4EClient,
  params: AssignActionParams
): Promise<S4EApiResponse<null>> {
  return client.request<null>("/action/handler/assign", { ...params });
}

/**
 * Manually run an already-assigned, active action.
 */
export async function triggerAction(
  client: S4EClient,
  params: TriggerActionParams
): Promise<S4EApiResponse<TriggerActionResponse>> {
  return client.request<TriggerActionResponse>("/action/handler/trigger", { ...params });
}

/**
 * Soft-delete (disable) an action assignment.
 */
export async function deleteAction(
  client: S4EClient,
  params: DeleteActionParams
): Promise<S4EApiResponse<null>> {
  return client.request<null>("/action/handler/delete", { ...params });
}

/**
 * Update an assignment's custom_parameters, interval and/or scan_slugs.
 */
export async function updateAction(
  client: S4EClient,
  params: UpdateActionParams
): Promise<S4EApiResponse<null>> {
  return client.request<null>("/action/handler/update", { ...params });
}

/**
 * Read a single run result by slug (as returned by trigger_action).
 */
export async function getActionOutput(
  client: S4EClient,
  params: GetActionOutputParams
): Promise<S4EApiResponse<ActionOutputItem>> {
  return client.request<ActionOutputItem>("/action/output/get", { ...params });
}

/**
 * List past runs of an assigned action; count is the total number of matching runs.
 */
export async function listActionRuns(
  client: S4EClient,
  params: ListActionRunsParams
): Promise<S4EApiResponse<ActionRunsResponse>> {
  return client.request<ActionRunsResponse>("/action/output/history", { ...params });
}

export function formatActionCatalog(items: ActionCatalogItem[]): string {
  if (items.length === 0) return "No actions found.";
  return items
    .map((a) => {
      const status = a.assignment_status === "already_assigned" ? "already assigned" : "available";
      const params = formatParametersBlock(a.suggested_custom_parameters);
      return `- **${a.name}** (${status})\n  UUID: \`${a.action_uniq_uuid}\`\n  ${a.description}\n${params}`;
    })
    .join("\n\n");
}

export function formatMyActions(items: ActionAssignmentItem[]): string {
  if (items.length === 0) return "No action assignments found.";
  return items
    .map((a) => {
      const status = ACTION_STATUS_LABELS[a.status] ?? String(a.status);
      const params = formatParametersBlock(
        a.suggested_custom_parameters,
        a.custom_parameters && typeof a.custom_parameters === "object"
          ? a.custom_parameters
          : null
      );
      return `- **${a.action_name}** (${status})\n  UUID: \`${a.action_uniq_uuid}\`\n  ${a.action_description}\n${params}`;
    })
    .join("\n\n");
}

export function formatActionRuns(items: ActionOutputItem[]): string {
  if (items.length === 0) return "No action runs found.";
  return items
    .map((r) => {
      const status = ACTION_OUTPUT_STATUS_LABELS[r.status] ?? String(r.status);
      return `- \`${r.slug}\` (${status})`;
    })
    .join("\n");
}
