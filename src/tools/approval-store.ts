/**
 * Server-side pending approvals. confirm_with carries only an opaque id.
 */

import { randomUUID } from "node:crypto";

import { tokenLogId } from "../core/tool-log.js";

export const DEFAULT_APPROVAL_TTL_MS = 600_000;
export const MAX_PENDING_PER_TOKEN = 20;
/** Hard ceiling across all tokens; oldest entries dropped when exceeded. */
export const DEFAULT_APPROVAL_GLOBAL_CAP = 5000;

/** Fixed hash used in fixture mode and when no session token is available (unit tests). */
export const FIXTURE_APPROVAL_TOKEN_HASH = tokenLogId("fixture");

export type PendingApproval = {
  tool: string;
  tokenHash: string;
  params: Record<string, unknown>;
  createdAt: number;
};

export type TakePendingError = "expired" | "unknown" | "mismatch";

const store = new Map<string, PendingApproval>();

let nowFn: () => number = () => Date.now();

export function setApprovalNow(fn: () => number): void {
  nowFn = fn;
}

export function resetApprovalNow(): void {
  nowFn = () => Date.now();
}

export function clearApprovalStore(): void {
  store.clear();
}

export function getApprovalTtlMs(): number {
  const raw = process.env.MCP_APPROVAL_TTL_MS?.trim();
  if (!raw) return DEFAULT_APPROVAL_TTL_MS;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_APPROVAL_TTL_MS;
  return parsed;
}

function sweepExpired(now: number, keepId?: string): void {
  const ttl = getApprovalTtlMs();
  for (const [id, entry] of store) {
    if (keepId !== undefined && id === keepId) continue;
    if (now - entry.createdAt > ttl) {
      store.delete(id);
    }
  }
}

function dropOldestForToken(tokenHash: string): void {
  const owned = [...store.entries()]
    .filter(([, entry]) => entry.tokenHash === tokenHash)
    .sort((a, b) => a[1].createdAt - b[1].createdAt);
  while (owned.length >= MAX_PENDING_PER_TOKEN) {
    const oldest = owned.shift();
    if (!oldest) break;
    store.delete(oldest[0]);
  }
}

function dropOldestGlobal(): void {
  while (store.size >= DEFAULT_APPROVAL_GLOBAL_CAP) {
    let oldestId: string | undefined;
    let oldestAt = Number.POSITIVE_INFINITY;
    for (const [id, entry] of store) {
      if (entry.createdAt < oldestAt) {
        oldestAt = entry.createdAt;
        oldestId = id;
      }
    }
    if (!oldestId) break;
    store.delete(oldestId);
  }
}

export function createPending(
  tool: string,
  tokenHash: string,
  params: Record<string, unknown>
): string {
  const now = nowFn();
  sweepExpired(now);
  dropOldestForToken(tokenHash);
  dropOldestGlobal();
  const approvalId = randomUUID();
  store.set(approvalId, {
    tool,
    tokenHash,
    params,
    createdAt: now,
  });
  return approvalId;
}

export function takePending(
  approvalId: string,
  tool: string,
  tokenHash: string
): { params: Record<string, unknown> } | { error: TakePendingError } {
  const now = nowFn();
  sweepExpired(now, approvalId);

  const entry = store.get(approvalId);
  if (!entry) {
    return { error: "unknown" };
  }

  if (now - entry.createdAt > getApprovalTtlMs()) {
    store.delete(approvalId);
    return { error: "expired" };
  }

  // Mismatch: leave the entry in place. Deleting would let a leaked id be
  // invalidated by a different token/tool (DoS). Successful take still
  // consumes (single-use). Same opaque error as unknown/expired at the HTTP layer.
  if (entry.tool !== tool || entry.tokenHash !== tokenHash) {
    return { error: "mismatch" };
  }

  store.delete(approvalId);
  return { params: entry.params };
}

export function pendingCountForToken(tokenHash: string): number {
  return [...store.values()].filter((entry) => entry.tokenHash === tokenHash).length;
}

export function pendingCountGlobal(): number {
  return store.size;
}
