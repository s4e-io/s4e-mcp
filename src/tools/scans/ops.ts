/**
 * Schedule, cancel, slow mode and emergency-stop API helpers.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export interface ScheduleRow {
  id: number;
  cron_expression: string;
  readable_cron_expression?: string;
  if_all_asset?: boolean;
  until_date?: number | null;
  assets?: Array<{ id: number; asset?: string; name?: string }>;
  enabled?: boolean;
  added_at?: number;
}

export interface ScheduleListResponse {
  scheduled_scans: ScheduleRow[];
  count: number;
}

export interface SlowModeValue {
  enabled: boolean;
  workers: number;
}

export interface EmergencyStopAsset {
  stop_id: string;
  type?: string;
  labels?: string[];
  count?: number;
  expires_at?: number;
  ttl?: number;
}

export interface EmergencyStopValue {
  ttl: number;
  asset_stops: EmergencyStopAsset[];
}

export function readableCronExpression(cron: string): string {
  const parts = cron.trim().split(/\s+/);
  if (parts.length < 5) return `Skip window: ${cron}`;
  const [, hour, dom, mon, dow] = parts;
  const bits: string[] = [];
  if (hour !== "*") bits.push(`hours ${hour}`);
  if (dow !== "*") bits.push(`days-of-week ${dow}`);
  if (dom !== "*") bits.push(`days-of-month ${dom}`);
  if (mon !== "*") bits.push(`months ${mon}`);
  if (bits.length === 0) return "Skip window: every hour";
  return `Skip window: ${bits.join(", ")}`;
}

/** Coerce epoch seconds/ms or an ISO/date string into epoch milliseconds. */
export function coerceUntilDate(value: unknown): number | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 0 && value < 100_000_000_000 ? value * 1000 : value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return n > 0 && n < 100_000_000_000 ? n * 1000 : n;
    }
    const parsed = Date.parse(trimmed);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return undefined;
}

export async function listSchedules(
  client: S4EClient,
  params: {
    asset_ids?: number[];
    page?: number;
    per_page?: number;
    order_type?: "asc" | "desc";
  } = {}
): Promise<S4EApiResponse<ScheduleListResponse>> {
  return client.request<ScheduleListResponse>("/scan/schedule/list", {
    ...(params.asset_ids && params.asset_ids.length ? { asset_ids: params.asset_ids } : {}),
    page: params.page ?? 1,
    per_page: params.per_page ?? 10,
    order_type: params.order_type ?? "desc",
  });
}

export async function addSchedule(
  client: S4EClient,
  params: {
    cron_expression: string;
    readable_cron_expression: string;
    if_all_asset: boolean;
    asset_ids?: number[];
    until_date: number | null;
  }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/schedule/add", {
    cron_expression: params.cron_expression,
    readable_cron_expression: params.readable_cron_expression,
    if_all_asset: params.if_all_asset,
    asset_ids: params.if_all_asset ? [] : params.asset_ids ?? [],
    until_date: params.until_date,
  });
}

export async function updateSchedule(
  client: S4EClient,
  params: {
    id: number;
    cron_expression: string;
    readable_cron_expression: string;
    if_all_asset: boolean;
    asset_ids?: number[];
    until_date: number | null;
  }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/schedule/update", {
    id: params.id,
    cron_expression: params.cron_expression,
    readable_cron_expression: params.readable_cron_expression,
    if_all_asset: params.if_all_asset,
    asset_ids: params.if_all_asset ? [] : params.asset_ids ?? [],
    until_date: params.until_date,
  });
}

export async function disableSchedule(
  client: S4EClient,
  scheduleId: number
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/schedule/disable", { schedule_id: scheduleId });
}

export async function cancelGroupScan(
  client: S4EClient,
  groupScanSlug: string
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/cancel-group-scan", { group_scan_slug: groupScanSlug });
}

export async function getSlowMode(client: S4EClient): Promise<S4EApiResponse<SlowModeValue>> {
  return client.request<SlowModeValue>("/scan/slow-mode/get", {});
}

export async function setSlowMode(
  client: S4EClient,
  params: { enabled: boolean; workers: number }
): Promise<S4EApiResponse<SlowModeValue>> {
  return client.request<SlowModeValue>("/scan/slow-mode/set", {
    enabled: params.enabled,
    workers: params.workers,
  });
}

export async function getEmergencyStop(
  client: S4EClient
): Promise<S4EApiResponse<EmergencyStopValue>> {
  return client.request<EmergencyStopValue>("/scan/emergency-stop/get", {});
}

export async function setEmergencyStop(
  client: S4EClient,
  params: { asset_ids?: number[]; tag?: string } = {}
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/emergency-stop/set", {
    ...(params.tag ? { tag: params.tag } : {}),
    ...(params.asset_ids && params.asset_ids.length ? { asset_ids: params.asset_ids } : {}),
  });
}

export async function cancelEmergencyStop(
  client: S4EClient,
  stopId?: string
): Promise<S4EApiResponse<unknown>> {
  return client.request("/scan/emergency-stop/cancel", {
    ...(stopId ? { stop_id: stopId } : {}),
  });
}
