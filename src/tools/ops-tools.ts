/**
 * Schedule, cancel, slow mode, emergency stop, mail and integration tools.
 */

import { z } from "zod";
import { S4EClient } from "../core/client.js";
import { createToolResult } from "../core/index.js";
import { requireExactAsset, resolveQueries } from "./asset-gate.js";
import { restrictedEmpty, toToolError } from "./errors.js";
import { APPROVAL_LINE, isConfirmed, needsApproval } from "./approval.js";
import { buildPaging } from "./paging.js";
import { listAssets } from "./assets/index.js";
import { getVulnerabilities } from "./reports/index.js";
import {
  getScanHistoryGroup,
  getScanHistorySingle,
} from "./dashboard/index.js";
import {
  listSchedules,
  addSchedule,
  updateSchedule,
  disableSchedule,
  cancelGroupScan,
  getSlowMode,
  setSlowMode,
  getEmergencyStop,
  setEmergencyStop,
  cancelEmergencyStop,
  readableCronExpression,
  coerceUntilDate,
  ScheduleRow,
} from "./scans/ops.js";
import { sendFindingEmail, createShareableLink } from "./mail/index.js";
import { sendIntegrationMessage } from "./integrate/index.js";

type ToolDefinition = {
  name: string;
  description: string;
  schema: z.ZodType;
  handler: (client: S4EClient, params: Record<string, unknown>) => Promise<unknown>;
};

function asEmailList(value: unknown): string[] {
  if (typeof value === "string" && value.trim()) return [value.trim()];
  if (Array.isArray(value)) {
    return value
      .map((item) => String(item).trim())
      .filter(Boolean)
      .slice(0, 10);
  }
  return [];
}

function cronFromParams(params: Record<string, unknown>): string | undefined {
  if (typeof params.cron_expression === "string" && params.cron_expression.trim()) {
    return params.cron_expression.trim();
  }
  if (typeof params.cron === "string" && params.cron.trim()) return params.cron.trim();
  return undefined;
}

function untilFromParams(params: Record<string, unknown>): number | null | undefined {
  if ("until_date" in params) return coerceUntilDate(params.until_date);
  if ("valid_until" in params) return coerceUntilDate(params.valid_until);
  return undefined;
}

const SCHEDULE_ASSET_CAP = 512;

async function listAssetsByTagPaged(
  client: S4EClient,
  tag: string
): Promise<
  | { ok: true; rows: Array<{ id: number; asset: string }>; total: number }
  | { ok: false; body: unknown }
> {
  const perPage = 100;
  const first = await listAssets(client, { tag, page: 1, per_page: perPage });
  if (!first.success || !first.data) return { ok: false, body: toToolError(first) };
  if ((first.data as { scope?: string }).scope === "restricted_empty") {
    return {
      ok: false,
      body: {
        ok: false,
        code: "forbidden",
        message: first.message || "This token is restricted and its assets are gone.",
      },
    };
  }
  const total = first.data.count ?? (first.data.asset || []).length;
  if (total > SCHEDULE_ASSET_CAP) {
    return {
      ok: false,
      body: {
        ok: false,
        code: "invalid_input",
        message: `Tag "${tag}" matches ${total} assets; the limit is ${SCHEDULE_ASSET_CAP}.`,
      },
    };
  }
  const rows = [...(first.data.asset || [])].map((row) => ({ id: row.id, asset: row.asset }));
  let page = 2;
  while (rows.length < total) {
    const next = await listAssets(client, { tag, page, per_page: perPage });
    if (!next.success || !next.data) return { ok: false, body: toToolError(next) };
    const batch = next.data.asset || [];
    if (batch.length === 0) break;
    for (const row of batch) rows.push({ id: row.id, asset: row.asset });
    page += 1;
    if (page > Math.ceil(SCHEDULE_ASSET_CAP / perPage) + 1) break;
  }
  return { ok: true, rows: rows.slice(0, total), total };
}

async function resolveScheduleAssets(
  client: S4EClient,
  params: Record<string, unknown>
): Promise<
  | { ok: true; ifAll: boolean; assetIds: number[]; names: string[]; total: number }
  | { ok: false; body: unknown }
> {
  if (params.if_all_asset === true) {
    return { ok: true, ifAll: true, assetIds: [], names: ["all assets"], total: 0 };
  }
  if (typeof params.tag === "string" && params.tag.trim()) {
    const listed = await listAssetsByTagPaged(client, params.tag.trim());
    if (!listed.ok) return listed;
    return {
      ok: true,
      ifAll: false,
      assetIds: listed.rows.map((row) => row.id),
      names: listed.rows.slice(0, 20).map((row) => row.asset),
      total: listed.total,
    };
  }
  if (Array.isArray(params.tags) && params.tags.length > 0) {
    const names: string[] = [];
    const ids = new Set<number>();
    for (const tag of params.tags as string[]) {
      const listed = await listAssetsByTagPaged(client, String(tag));
      if (!listed.ok) return listed;
      if (ids.size + listed.rows.length > SCHEDULE_ASSET_CAP) {
        return {
          ok: false,
          body: {
            ok: false,
            code: "invalid_input",
            message: `Combined tags match more than ${SCHEDULE_ASSET_CAP} assets.`,
          },
        };
      }
      for (const row of listed.rows) {
        ids.add(row.id);
        if (names.length < 20) names.push(row.asset);
      }
    }
    return { ok: true, ifAll: false, assetIds: [...ids], names, total: ids.size };
  }
  if (Array.isArray(params.assets) && params.assets.length > 0) {
    const resolved = await resolveQueries(client, params.assets as string[]);
    if (!resolved.ok) return { ok: false, body: resolved.body };
    return {
      ok: true,
      ifAll: false,
      assetIds: resolved.assets.map((row) => row.id),
      names: resolved.assets.map((row) => row.name),
      total: resolved.assets.length,
    };
  }
  if (typeof params.asset === "string" && params.asset.trim()) {
    const resolved = await requireExactAsset(client, params.asset);
    if (!resolved.ok) return { ok: false, body: resolved.body };
    return {
      ok: true,
      ifAll: false,
      assetIds: [resolved.asset.id],
      names: [resolved.asset.name],
      total: 1,
    };
  }
  if (Array.isArray(params.asset_ids) && params.asset_ids.length > 0) {
    const assetIds = params.asset_ids as number[];
    const listed = await listAssets(client, { asset_ids: assetIds, page: 1, per_page: 100 });
    const rows = listed.success && listed.data?.asset ? listed.data.asset : [];
    return {
      ok: true,
      ifAll: false,
      assetIds,
      names: rows.length ? rows.map((row) => row.asset) : assetIds.map(String),
      total: listed.data?.count ?? assetIds.length,
    };
  }
  return {
    ok: false,
    body: {
      ok: false,
      code: "invalid_input",
      message: "Provide if_all_asset, asset_ids, assets, asset, tag, or tags.",
    },
  };
}

function compactSchedule(row: ScheduleRow) {
  return {
    id: row.id,
    assets: row.if_all_asset
      ? "all"
      : (row.assets || []).map((asset) => asset.asset || asset.name || String(asset.id)),
    cron_expression: row.cron_expression,
    readable_cron_expression: row.readable_cron_expression ?? null,
    until_date: row.until_date ?? null,
    enabled: row.enabled !== false,
  };
}

async function findScheduleById(
  client: S4EClient,
  id: number
): Promise<{ ok: true; row: ScheduleRow } | { ok: false; body: unknown }> {
  const perPage = 100;
  let page = 1;
  let total = Infinity;
  while ((page - 1) * perPage < total && page <= 20) {
    const listed = await listSchedules(client, { page, per_page: perPage });
    const restricted = restrictedEmpty(listed);
    if (restricted) return { ok: false, body: restricted };
    if (!listed.success || !listed.data) return { ok: false, body: toToolError(listed) };
    const rows = listed.data.scheduled_scans || [];
    total = listed.data.count ?? rows.length;
    const hit = rows.find((row) => row.id === id);
    if (hit) return { ok: true, row: hit };
    if (rows.length === 0) break;
    page += 1;
  }
  return {
    ok: false,
    body: { ok: false, code: "not_found", message: `Schedule ${id} was not found.` },
  };
}

async function findGroupScanBySlug(
  client: S4EClient,
  slug: string
): Promise<
  | { ok: true; row: { slug?: string; asset?: string } }
  | { ok: false; body: unknown; checkedSingle?: boolean }
> {
  const perPage = 100;
  let page = 1;
  let total = Infinity;
  while ((page - 1) * perPage < total && page <= 20) {
    const group = await getScanHistoryGroup(client, { page, per_page: perPage });
    if (!group.success || !group.data) return { ok: false, body: toToolError(group) };
    const rows = group.data.data || [];
    total = group.data.total_count ?? rows.length;
    const hit = rows.find((row) => String(row.slug) === slug);
    if (hit) return { ok: true, row: hit };
    if (rows.length === 0) break;
    page += 1;
  }
  return { ok: false, body: { ok: false, code: "not_found", message: `No group scan matches "${slug}".` } };
}

export const OPS_TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "list_schedules",
    description: `Use when: the user asks which scan skip windows (schedules) are active.
Do not use when: they want to start a scan; schedules pause scanning, they do not trigger it.
Example: "list skip schedules for example.com"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
      asset_ids: z.array(z.number().int()).max(200).optional(),
      tag: z.string().min(1).max(2048).optional(),
      expired: z.boolean().optional().describe("When true, only schedules whose until_date is in the past"),
      valid_until: z.union([z.string().max(64), z.number(), z.null()]).optional(),
      page: z.number().int().min(1).max(100).optional().default(1),
      per_page: z.number().int().min(1).max(100).optional().default(10),
      order_type: z.enum(["asc", "desc"]).optional().default("desc"),
    }),
    handler: async (client, params) => {
      let assetIds = Array.isArray(params.asset_ids) ? (params.asset_ids as number[]) : undefined;
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
      } else if (typeof params.tag === "string" && params.tag.trim()) {
        const listed = await listAssets(client, { tag: params.tag.trim(), page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        if ((listed.data as { scope?: string }).scope === "restricted_empty") {
          return {
            ok: false,
            code: "forbidden",
            message: listed.message || "This token is restricted and its assets are gone.",
          };
        }
        assetIds = (listed.data.asset || []).map((row) => row.id);
      }
      const page = (params.page as number) || 1;
      const per_page = (params.per_page as number) || 10;
      const result = await listSchedules(client, {
        ...(assetIds && assetIds.length ? { asset_ids: assetIds } : {}),
        page,
        per_page,
        order_type: (params.order_type as "asc" | "desc") || "desc",
      });
      if (result.success && result.data && (result.data as { scope?: string }).scope === "restricted_empty") {
        return {
          ok: false,
          code: "forbidden",
          message: result.message || "This token is restricted and its assets are gone.",
        };
      }
      if (!result.success || !result.data) return toToolError(result);
      let rows = result.data.scheduled_scans || [];
      const now = Date.now();
      if (params.expired === true) {
        rows = rows.filter((row) => typeof row.until_date === "number" && row.until_date < now);
      }
      if (typeof params.valid_until === "string" && params.valid_until.trim()) {
        const raw = params.valid_until.trim();
        const match = /^(<=|>=|<|>)?\s*(.+)$/.exec(raw);
        const op = match?.[1] || "<=";
        const bound = coerceUntilDate(match?.[2] ?? raw);
        if (typeof bound === "number") {
          rows = rows.filter((row) => {
            const until = row.until_date;
            if (until == null) return false;
            if (op === "<") return until < bound;
            if (op === ">") return until > bound;
            if (op === ">=") return until >= bound;
            return until <= bound;
          });
        }
      }
      const compact = rows.map(compactSchedule);
      const paging = buildPaging({
        total: result.data.count ?? compact.length,
        page,
        perPage: per_page,
        shown: compact.length,
      });
      return createToolResult({
        success: true,
        message: `${compact.length} schedule(s)`,
        formatted:
          `${paging.line}\n` +
          (compact.length === 0
            ? "No schedules."
            : compact
                .map(
                  (row) =>
                    `- #${row.id} ${Array.isArray(row.assets) ? row.assets.join(", ") : row.assets} | ${row.readable_cron_expression ?? row.cron_expression}`
                )
                .join("\n")),
        data: compact,
        total: paging.total,
        page: paging.page,
        per_page: paging.per_page,
        paging,
      });
    },
  },
  {
    name: "add_schedule",
    description: `Use when: the user wants to add a skip window that pauses scans on assets (write, needs approval).
Do not use when: they want to start a scan now; a schedule is a skip window, not a trigger.
Example: "skip scans on example.com from midnight to 6am until next month"`,
    schema: z
      .object({
        cron_expression: z.string().min(9).max(100).optional(),
        cron: z.string().min(9).max(100).optional().describe("Alias for cron_expression"),
        readable_cron_expression: z.string().min(1).max(255).optional(),
        if_all_asset: z.boolean().optional(),
        asset_ids: z.array(z.number().int()).max(512).optional(),
        assets: z.array(z.string().max(2048)).max(200).optional(),
        asset: z.string().max(2048).optional(),
        tag: z.string().min(1).max(2048).optional(),
        tags: z.array(z.string().min(1).max(2048)).max(20).optional(),
        until_date: z.union([z.number().int(), z.string().max(64), z.null()]).optional(),
        valid_until: z.union([z.number().int(), z.string().max(64), z.null()]).optional(),
        confirm: z.boolean().optional().default(false),
      })
      .superRefine((value, ctx) => {
        if (!value.cron_expression && !value.cron) {
          ctx.addIssue({ code: "custom", message: "cron_expression is required", path: ["cron_expression"] });
        }
      }),
    handler: async (client, params) => {
      const cron = cronFromParams(params);
      if (!cron) return { ok: false, code: "invalid_input", message: "cron_expression is required." };
      const minute = cron.trim().split(/\s+/)[0];
      if (minute !== "0" && minute !== "00") {
        return {
          ok: false,
          code: "invalid_input",
          message: "Schedules apply on the hour: the minute field must be 0, for example '0 22 * * *'.",
        };
      }
      const readable =
        (typeof params.readable_cron_expression === "string" && params.readable_cron_expression.trim()) ||
        readableCronExpression(cron);
      const until = untilFromParams(params);
      const untilDate = until === undefined ? null : until;
      const resolved = await resolveScheduleAssets(client, params);
      if (!resolved.ok) return resolved.body;
      if (!resolved.ifAll && resolved.assetIds.length === 0) {
        return { ok: false, code: "invalid_input", message: "No assets matched the selection." };
      }
      if (!isConfirmed(params)) {
        const namesLine = resolved.ifAll
          ? "all assets"
          : resolved.names.length < resolved.total
            ? `${resolved.names.join(", ")} (and ${resolved.total - resolved.names.length} more)`
            : resolved.names.join(", ");
        return needsApproval(
          {
            action: "add_schedule",
            target: { id: resolved.assetIds[0] ?? "all", name: namesLine },
            params: {
              cron_expression: cron,
              readable_cron_expression: readable,
              if_all_asset: resolved.ifAll,
              ...(resolved.ifAll ? {} : { asset_ids: resolved.assetIds }),
              until_date: untilDate,
            },
            effect: `Adds a skip window (${readable}) for ${namesLine}${
              untilDate == null ? " with no expiry" : ` until ${new Date(untilDate).toISOString()}`
            }. Scans will not run while the window is active.`,
          },
          params
        );
      }
      const result = await addSchedule(client, {
        cron_expression: cron,
        readable_cron_expression: readable,
        if_all_asset: resolved.ifAll,
        asset_ids: resolved.assetIds,
        until_date: untilDate,
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: "Schedule added",
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "update_schedule",
    description: `Use when: the user wants to change an existing skip schedule (write, needs approval).
Do not use when: they only want to turn a schedule off; use disable_schedule.
Example: "change schedule 12 to skip 8am-8pm"`,
    schema: z.object({
      id: z.coerce.number().int().min(1),
      cron_expression: z.string().min(9).max(100).optional(),
      cron: z.string().min(9).max(100).optional(),
      readable_cron_expression: z.string().min(1).max(255).optional(),
      if_all_asset: z.boolean().optional(),
      asset_ids: z.array(z.number().int()).max(512).optional(),
      assets: z.array(z.string().max(2048)).max(200).optional(),
      asset: z.string().max(2048).optional(),
      tag: z.string().min(1).max(2048).optional(),
      tags: z.array(z.string().min(1).max(2048)).max(20).optional(),
      until_date: z.union([z.number().int(), z.string().max(64), z.null()]).optional(),
      valid_until: z.union([z.number().int(), z.string().max(64), z.null()]).optional(),
      enabled: z.boolean().optional().describe("Use disable_schedule to turn a schedule off"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const id = Number(params.id);
      if (params.enabled === false) {
        if (!isConfirmed(params)) {
          return needsApproval(
            {
              action: "disable_schedule",
              target: { id, name: `schedule ${id}` },
              params: { schedule_id: id },
              effect: `Disables skip schedule #${id}.`,
            },
            params
          );
        }
        const disabled = await disableSchedule(client, id);
        if (!disabled.success) return toToolError(disabled);
        return createToolResult({ success: true, message: `Schedule ${id} disabled`, data: disabled.data ?? { ok: true } });
      }
      if (params.enabled === true && !cronFromParams(params) && untilFromParams(params) === undefined) {
        return {
          ok: false,
          code: "invalid_input",
          message: "Re-enabling is not supported; add a new schedule or update cron_expression / until_date.",
        };
      }
      const found = await findScheduleById(client, id);
      if (!found.ok) return found.body;
      const existing = found.row;
      const cron = cronFromParams(params) || existing.cron_expression;
      const minute = cron.trim().split(/\s+/)[0];
      if (minute !== "0" && minute !== "00") {
        return {
          ok: false,
          code: "invalid_input",
          message: "Schedules apply on the hour: the minute field must be 0, for example '0 22 * * *'.",
        };
      }
      const readable =
        (typeof params.readable_cron_expression === "string" && params.readable_cron_expression.trim()) ||
        existing.readable_cron_expression ||
        readableCronExpression(cron);
      const untilRaw = untilFromParams(params);
      const untilDate =
        untilRaw === undefined ? (existing.until_date ?? null) : untilRaw;
      let ifAll = existing.if_all_asset === true;
      let assetIds = (existing.assets || []).map((asset) => asset.id);
      let names = (existing.assets || []).map((asset) => asset.asset || asset.name || String(asset.id));
      let total = assetIds.length;
      const hasSelector =
        params.if_all_asset !== undefined ||
        (Array.isArray(params.asset_ids) && params.asset_ids.length > 0) ||
        (Array.isArray(params.assets) && params.assets.length > 0) ||
        typeof params.asset === "string" ||
        typeof params.tag === "string" ||
        (Array.isArray(params.tags) && params.tags.length > 0);
      if (hasSelector) {
        const resolved = await resolveScheduleAssets(client, params);
        if (!resolved.ok) return resolved.body;
        ifAll = resolved.ifAll;
        assetIds = resolved.assetIds;
        names = resolved.names;
        total = resolved.total;
      }
      if (!isConfirmed(params)) {
        const namesLine = ifAll
          ? "all assets"
          : names.length < total
            ? `${names.join(", ")} (and ${total - names.length} more)`
            : names.join(", ") || `schedule ${id}`;
        return needsApproval(
          {
            action: "update_schedule",
            target: { id, name: namesLine },
            params: {
              id,
              cron_expression: cron,
              readable_cron_expression: readable,
              if_all_asset: ifAll,
              ...(ifAll ? {} : { asset_ids: assetIds }),
              until_date: untilDate,
            },
            effect: `Updates skip schedule #${id} to ${readable}${
              untilDate == null ? " with no expiry" : ` until ${new Date(untilDate).toISOString()}`
            }.`,
          },
          params
        );
      }
      const result = await updateSchedule(client, {
        id,
        cron_expression: cron,
        readable_cron_expression: readable,
        if_all_asset: ifAll,
        asset_ids: assetIds,
        until_date: untilDate,
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Schedule ${id} updated`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "disable_schedule",
    description: `Use when: the user wants to turn a skip schedule off (write, needs approval).
Do not use when: they want to change the cron window; use update_schedule.
Example: "disable skip schedule 12"`,
    schema: z.object({
      schedule_id: z.coerce.number().int().min(1).optional(),
      id: z.coerce.number().int().min(1).optional().describe("Alias for schedule_id"),
      asset: z.string().max(2048).optional(),
      tag: z.string().min(1).max(2048).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      let scheduleId =
        typeof params.schedule_id === "number"
          ? params.schedule_id
          : typeof params.id === "number"
            ? params.id
            : undefined;
      if (scheduleId === undefined) {
        const perPage = 100;
        let page = 1;
        let total = Infinity;
        const matches: ScheduleRow[] = [];
        let assetIdFilter: number | undefined;
        let tagIds: Set<number> | undefined;
        if (typeof params.asset === "string" && params.asset.trim()) {
          const resolved = await requireExactAsset(client, params.asset);
          if (!resolved.ok) return resolved.body;
          assetIdFilter = resolved.asset.id;
        } else if (typeof params.tag === "string" && params.tag.trim()) {
          const tagged = await listAssetsByTagPaged(client, params.tag.trim());
          if (!tagged.ok) return tagged.body;
          tagIds = new Set(tagged.rows.map((row) => row.id));
        }
        while ((page - 1) * perPage < total && page <= 20 && matches.length < 11) {
          const listed = await listSchedules(client, { page, per_page: perPage });
          const listedRestricted = restrictedEmpty(listed);
          if (listedRestricted) return listedRestricted;
          if (!listed.success || !listed.data) return toToolError(listed);
          const rows = listed.data.scheduled_scans || [];
          total = listed.data.count ?? rows.length;
          for (const row of rows) {
            const ok =
              assetIdFilter === undefined && tagIds === undefined
                ? true
                : row.if_all_asset ||
                  (row.assets || []).some((asset) =>
                    assetIdFilter !== undefined
                      ? asset.id === assetIdFilter
                      : tagIds!.has(asset.id)
                  );
            if (ok) matches.push(row);
          }
          if (rows.length === 0) break;
          page += 1;
        }
        if (matches.length === 0) {
          return { ok: false, code: "not_found", message: "No matching schedule to disable." };
        }
        if (matches.length > 1) {
          return {
            ok: false,
            code: "ambiguous",
            message: "More than one schedule matches. Pass schedule_id.",
            candidates: matches.slice(0, 10).map((row) => ({ id: row.id, cron: row.cron_expression })),
          };
        }
        scheduleId = matches[0]!.id;
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "disable_schedule",
            target: { id: scheduleId, name: `schedule ${scheduleId}` },
            params: { schedule_id: scheduleId },
            effect: `Disables skip schedule #${scheduleId}. It will no longer pause scans.`,
          },
          params
        );
      }
      const result = await disableSchedule(client, scheduleId);
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Schedule ${scheduleId} disabled`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "cancel_scan",
    description: `Use when: the user wants to cancel a running group scan (write, needs approval).
Do not use when: the slug is a single check; only group scans (full/light/crawler) can be cancelled.
Example: "cancel the running full scan group-full"`,
    schema: z.object({
      slug: z.string().min(1).max(400).optional(),
      scan_id: z.union([z.string().max(400), z.number()]).optional().describe("Alias for slug"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const slug = String(params.slug ?? params.scan_id ?? "").trim();
      if (!slug) return { ok: false, code: "invalid_input", message: "slug is required." };

      const found = await findGroupScanBySlug(client, slug);
      let hit = found.ok ? found.row : undefined;
      if (!hit) {
        const single = await getScanHistorySingle(client, { page: 1, per_page: 100 });
        const singleRows = single.success && single.data ? single.data.data || [] : [];
        if (singleRows.some((row) => String(row.slug) === slug)) {
          return {
            ok: false,
            code: "not_cancellable",
            message: "Only group scans (full, light, crawler) can be cancelled.",
          };
        }
        return found.ok
          ? { ok: false, code: "not_found", message: `No group scan matches "${slug}".` }
          : found.body;
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "cancel_scan",
            target: { id: slug, name: `${hit.asset ?? "asset"} (${slug})` },
            params: { slug },
            effect: `Cancels the running group scan ${slug} on ${hit.asset ?? "the asset"}. Remaining jobs are skipped.`,
          },
          params
        );
      }
      const result = await cancelGroupScan(client, slug);
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Cancelled ${slug}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "get_slow_mode",
    description: `Use when: the user asks about scan rate limit / slow mode.
Do not use when: they want to change it; use set_slow_mode.
Example: "is slow mode on?"`,
    schema: z.object({}),
    handler: async (client) => {
      const result = await getSlowMode(client);
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: result.data.enabled
          ? `Scan rate limit on: at most ${result.data.workers} automatic scans at a time`
          : "Scan rate limit is off",
        data: result.data,
      });
    },
  },
  {
    name: "set_slow_mode",
    description: `Use when: the user wants to limit how many automatic scans run at once (write, needs approval).
Do not use when: they only want to read the current setting; use get_slow_mode.
Example: "limit automatic scans to 4 at a time"`,
    schema: z.object({
      enabled: z.boolean(),
      workers: z.number().int().min(1).max(32).optional(),
      max_concurrent: z.coerce.number().int().min(1).max(32).optional().describe("Alias for workers"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const enabled = Boolean(params.enabled);
      const workers = Number(params.workers ?? params.max_concurrent ?? 4);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_slow_mode",
            target: { id: "slow-mode", name: "Scan rate limit" },
            params: { enabled, workers },
            effect: enabled
              ? `Scan rate limit: at most ${workers} automatic scans at a time.`
              : "Turns off the scan rate limit.",
          },
          params
        );
      }
      const result = await setSlowMode(client, { enabled, workers });
      if (!result.success || !result.data) return toToolError(result);
      return createToolResult({
        success: true,
        message: enabled
          ? `Scan rate limit set: at most ${result.data.workers} automatic scans at a time`
          : "Scan rate limit turned off",
        data: result.data,
      });
    },
  },
  {
    name: "get_emergency_stop",
    description: `Use when: the user asks whether emergency stop is active for the account or an asset.
Do not use when: they want to activate it; use set_emergency_stop.
Example: "is emergency stop on?"`,
    schema: z.object({
      asset: z.string().max(2048).optional(),
    }),
    handler: async (client, params) => {
      const result = await getEmergencyStop(client);
      const restricted = restrictedEmpty(result);
      if (restricted) return restricted;
      if (!result.success || !result.data) return toToolError(result);
      let assetStops = result.data.asset_stops || [];
      if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        const name = resolved.asset.name.toLowerCase();
        assetStops = assetStops.filter((stop) =>
          (stop.labels || []).some((label) => String(label).toLowerCase() === name)
        );
      }
      return createToolResult({
        success: true,
        message:
          result.data.ttl > 0
            ? `Account-wide emergency stop active (${result.data.ttl}s left)`
            : assetStops.length
              ? `${assetStops.length} asset emergency stop(s) active`
              : "No emergency stop active",
        data: { ttl: result.data.ttl, asset_stops: assetStops },
      });
    },
  },
  {
    name: "set_emergency_stop",
    description: `Use when: the user wants to emergency stop all scans for an asset or the account (write, needs approval).
Do not use when: they only want Advanced Security off; use set_advanced_security.
Example: "emergency stop scans for example.com"`,
    schema: z.object({
      asset_ids: z.array(z.number().int()).max(512).optional(),
      assets: z.array(z.string().max(2048)).max(200).optional(),
      asset: z.string().max(2048).optional(),
      tag: z.string().min(1).max(2048).optional(),
      scope: z.enum(["account"]).optional().describe('Required for account-wide stop: scope "account"'),
      days: z.union([z.number(), z.string().max(16)]).optional().describe("Ignored; asset stops last five days"),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      let assetIds: number[] | undefined;
      let tag: string | undefined;
      let names: string[] = [];
      let total = 0;
      let accountWide = false;
      if (typeof params.tag === "string" && params.tag.trim()) {
        tag = params.tag.trim();
        const listed = await listAssets(client, { tag, page: 1, per_page: 100 });
        if (!listed.success || !listed.data) return toToolError(listed);
        if ((listed.data as { scope?: string }).scope === "restricted_empty") {
          return {
            ok: false,
            code: "forbidden",
            message: listed.message || "This token is restricted and its assets are gone.",
          };
        }
        const rows = listed.data.asset || [];
        names = rows.slice(0, 20).map((row) => row.asset);
        total = listed.data.count ?? rows.length;
        if (total === 0) {
          return {
            ok: false,
            code: "invalid_input",
            message: `Tag "${tag}" matches no assets.`,
          };
        }
      } else if (Array.isArray(params.assets) && params.assets.length > 0) {
        const resolved = await resolveQueries(client, params.assets as string[]);
        if (!resolved.ok) return resolved.body;
        assetIds = resolved.assets.map((row) => row.id);
        names = resolved.assets.map((row) => row.name);
        total = resolved.assets.length;
      } else if (typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        assetIds = [resolved.asset.id];
        names = [resolved.asset.name];
        total = 1;
      } else if (Array.isArray(params.asset_ids) && params.asset_ids.length > 0) {
        assetIds = params.asset_ids as number[];
        const listed = await listAssets(client, { asset_ids: assetIds, page: 1, per_page: 100 });
        names =
          listed.success && listed.data?.asset
            ? listed.data.asset.map((row) => row.asset)
            : assetIds.map(String);
        total = listed.data?.count ?? assetIds.length;
      } else if (params.scope === "account") {
        accountWide = true;
      } else {
        return {
          ok: false,
          code: "invalid_input",
          message: 'Provide asset, assets, asset_ids, tag, or scope: "account".',
        };
      }
      const namesLine = accountWide
        ? "the whole account"
        : names.length === 0
          ? "no matching assets"
          : names.length < total
            ? `${names.join(", ")} (and ${total - names.length} more)`
            : names.join(", ");
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "set_emergency_stop",
            target: { id: tag ?? assetIds?.[0] ?? "account", name: namesLine },
            params: {
              ...(tag ? { tag, total } : assetIds ? { asset_ids: assetIds, total } : { scope: "account" }),
            },
            effect: accountWide
              ? "Stops every scan for this account for 24 hours. Cancel with cancel_emergency_stop (no stop_id)."
              : `Stops scans for ${namesLine} for five days. Cancel with cancel_emergency_stop and the stop_id from get_emergency_stop.`,
          },
          params
        );
      }
      const result = await setEmergencyStop(client, {
        ...(tag ? { tag } : {}),
        ...(assetIds ? { asset_ids: assetIds } : {}),
      });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Emergency stop set for ${namesLine}`,
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "cancel_emergency_stop",
    description: `Use when: the user wants to lift an emergency stop (write, needs approval).
Do not use when: they want to start a new stop; use set_emergency_stop.
Example: "cancel the account emergency stop"`,
    schema: z.object({
      stop_id: z.string().regex(/^[0-9a-f]{32}$/).max(32).optional(),
      asset: z.string().max(2048).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      let stopId = typeof params.stop_id === "string" ? params.stop_id : undefined;
      if (!stopId && typeof params.asset === "string" && params.asset.trim()) {
        const resolved = await requireExactAsset(client, params.asset);
        if (!resolved.ok) return resolved.body;
        const current = await getEmergencyStop(client);
        if (!current.success || !current.data) return toToolError(current);
        const name = resolved.asset.name.toLowerCase();
        const hit = (current.data.asset_stops || []).find((stop) =>
          (stop.labels || []).some((label) => String(label).toLowerCase() === name)
        );
        if (!hit?.stop_id) {
          return {
            ok: false,
            code: "not_found",
            message: `No emergency stop covers ${resolved.asset.name}.`,
          };
        }
        stopId = hit.stop_id;
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "cancel_emergency_stop",
            target: {
              id: stopId ?? "account",
              name: stopId ? `stop ${stopId}` : "account-wide emergency stop",
            },
            params: { ...(stopId ? { stop_id: stopId } : {}) },
            effect: stopId
              ? `Cancels asset emergency stop ${stopId}.`
              : "Cancels the account-wide emergency stop.",
          },
          params
        );
      }
      const result = await cancelEmergencyStop(client, stopId);
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: stopId ? `Cancelled stop ${stopId}` : "Cancelled account-wide emergency stop",
        data: result.data ?? { ok: true },
      });
    },
  },
  {
    name: "send_finding_email",
    description: `Use when: the user wants to e-mail a finding to someone (write, needs approval).
Do not use when: they want a shareable link only; use create_shareable_link.
Example: "email finding sqli-1 to security@example.com"`,
    schema: z.object({
      finding_id: z.string().min(1).max(256).optional(),
      finding: z.string().min(1).max(256).optional().describe("Alias for finding_id"),
      to: z.union([
        z.string().email().max(320),
        z.array(z.string().email().max(320)).min(1).max(10),
      ]),
      asset: z.string().max(2048).optional(),
      severity: z.array(z.number().int().min(1).max(5)).max(5).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const recipients = asEmailList(params.to);
      if (recipients.length === 0) {
        return { ok: false, code: "invalid_input", message: "to must list 1 to 10 e-mail addresses." };
      }
      let findingId =
        (typeof params.finding_id === "string" && params.finding_id.trim()) ||
        (typeof params.finding === "string" && params.finding.trim()) ||
        "";
      if (!findingId) {
        let assetFilter: string | undefined;
        if (typeof params.asset === "string" && params.asset.trim()) {
          const resolved = await requireExactAsset(client, params.asset);
          if (!resolved.ok) return resolved.body;
          assetFilter = resolved.asset.name;
        }
        const listed = await getVulnerabilities(client, {
          ...(assetFilter ? { asset: assetFilter } : {}),
          ...(Array.isArray(params.severity)
            ? { severity: params.severity as Array<1 | 2 | 3 | 4 | 5> }
            : {}),
          page: 1,
          per_page: 5,
        });
        if (!listed.success || !listed.data) return toToolError(listed);
        const rows = listed.data.report || [];
        if (rows.length === 0) {
          return { ok: false, code: "not_found", message: "No finding matched the filters." };
        }
        if (rows.length > 1) {
          return {
            ok: false,
            code: "ambiguous",
            message: "More than one finding matched. Pass finding_id.",
            candidates: rows.slice(0, 5).map((row) => ({
              finding_id: String(row.slug || ""),
              name: row.name ?? null,
              asset: row.asset ?? null,
              severity: row.severity ?? null,
            })),
          };
        }
        findingId = String(rows[0]?.slug || "");
        if (!findingId) {
          return { ok: false, code: "not_found", message: "No finding matched the filters." };
        }
      }
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "send_finding_email",
            target: { id: findingId, name: findingId },
            params: { finding_id: findingId, to: recipients },
            effect: `Sends finding ${findingId} by e-mail only to: ${recipients.join(", ")}.`,
          },
          params
        );
      }
      const result = await sendFindingEmail(client, { finding_id: findingId, to: recipients });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Finding e-mail queued for ${recipients.join(", ")}`,
        data: result.data ?? { ok: true, to: recipients },
      });
    },
  },
  {
    name: "create_shareable_link",
    description: `Use when: the user wants to create a shareable link for a finding (write, needs approval).
Do not use when: they want to e-mail the finding body; use send_finding_email.
Example: "create a shareable link for finding sqli-1"`,
    schema: z.object({
      finding_id: z.string().min(1).max(256).optional(),
      finding: z.string().min(1).max(256).optional().describe("Alias for finding_id"),
      to: z
        .union([z.string().email().max(320), z.array(z.string().email().max(320)).max(10)])
        .optional(),
      expires_in_days: z.coerce.number().int().min(1).max(365).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const findingId =
        (typeof params.finding_id === "string" && params.finding_id.trim()) ||
        (typeof params.finding === "string" && params.finding.trim()) ||
        "";
      if (!findingId) {
        return { ok: false, code: "invalid_input", message: "finding_id is required." };
      }
      const recipients = asEmailList(params.to);
      if (!isConfirmed(params)) {
        return needsApproval(
          {
            action: "create_shareable_link",
            target: { id: findingId, name: findingId },
            params: {
              finding_id: findingId,
              ...(recipients.length ? { to: recipients } : {}),
              ...(typeof params.expires_in_days === "number"
                ? { expires_in_days: params.expires_in_days }
                : {}),
            },
            effect: recipients.length
              ? `Creates a shareable link for ${findingId} and notifies ${recipients.join(", ")}.`
              : `Creates a shareable link for ${findingId}.`,
          },
          params
        );
      }
      const result = await createShareableLink(client, {
        finding_id: findingId,
        ...(recipients.length ? { to: recipients } : {}),
      });
      if (!result.success) return toToolError(result);
      const data = (result.data ?? {}) as {
        link?: string;
        url?: string;
        valid_until?: number | string | null;
        expires_at?: number | string | null;
      };
      const link = data.link || data.url || null;
      const validUntil = data.valid_until ?? data.expires_at ?? null;
      return createToolResult({
        success: true,
        message: link ? `Shareable link created: ${link}` : "Shareable link created",
        data: { link, valid_until: validUntil, finding_id: findingId },
      });
    },
  },
  {
    name: "send_integration_message",
    description: `Use when: the user wants to send a message through an integration (Slack, Teams) (write, needs approval).
Do not use when: they want e-mail; use send_finding_email. send-email integration is out of scope.
Example: "send a Slack message: scan finished"`,
    schema: z.object({
      integration: z.enum(["slack", "discord"]),
      message: z.string().min(1).max(2048).optional(),
      asset: z.string().max(2048).optional(),
      severity: z.array(z.number().int().min(1).max(5)).max(5).optional(),
      confirm: z.boolean().optional().default(false),
    }),
    handler: async (client, params) => {
      const integration = params.integration as "slack" | "discord";
      let message =
        typeof params.message === "string" && params.message.trim() ? params.message.trim() : "";
      if (!message) {
        return {
          ok: false,
          code: "invalid_input",
          message: "message is required (max 2048 characters).",
        };
      }
      if (!isConfirmed(params)) {
        const preview =
          message.length > 200 ? `${message.slice(0, 200)}…` : message;
        return needsApproval(
          {
            action: "send_integration_message",
            target: { id: integration, name: integration },
            params: { integration, message },
            effect: `Posts to the connected ${integration} channel: ${preview}`,
          },
          params
        );
      }
      const result = await sendIntegrationMessage(client, { integration, message });
      if (!result.success) return toToolError(result);
      return createToolResult({
        success: true,
        message: `Message sent to ${integration}`,
        data: result.data ?? { ok: true },
      });
    },
  },
];
