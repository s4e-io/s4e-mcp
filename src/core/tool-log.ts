/**
 * One JSON log line per tool call. Never logs the token, arguments, or bodies.
 */

import { createHash } from "node:crypto";

export function tokenLogId(token: string): string {
  return createHash("sha256").update(token).digest("hex").slice(0, 8);
}

function bodyOf(result: unknown): Record<string, unknown> | null {
  if (result && typeof result === "object" && "content" in result) {
    const text = (result as { content: { text?: string }[] }).content?.[0]?.text;
    if (typeof text !== "string") return null;
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  if (result && typeof result === "object") return result as Record<string, unknown>;
  return null;
}

function outcomeOf(result: unknown): string {
  const body = bodyOf(result);
  if (!body) return "ok";
  if (body.ok === false) return typeof body.code === "string" ? body.code : "upstream";
  if (body.success === false) return "upstream";
  return "ok";
}

function assetIdOf(params: Record<string, unknown>, result: unknown): number | undefined {
  if (typeof params.asset_id === "number" && Number.isFinite(params.asset_id)) {
    return params.asset_id;
  }
  const body = bodyOf(result);
  if (!body) return undefined;
  if (typeof body.asset_id === "number") return body.asset_id;
  const data = body.data;
  if (data && typeof data === "object") {
    const row = data as Record<string, unknown>;
    if (typeof row.id === "number") return row.id;
    if (typeof row.asset_id === "number") return row.asset_id;
  }
  return undefined;
}

export interface ToolCallLogInput {
  tool: string;
  token: string;
  params: Record<string, unknown>;
  result: unknown;
  ms: number;
  now?: Date;
}

export function formatToolCallLog(input: ToolCallLogInput): string {
  const assetId = assetIdOf(input.params, input.result);
  return JSON.stringify({
    ts: (input.now ?? new Date()).toISOString(),
    tool: input.tool,
    token_id: tokenLogId(input.token),
    ...(assetId !== undefined ? { asset_id: assetId } : {}),
    outcome: outcomeOf(input.result),
    ms: input.ms,
  });
}

export function logToolCall(input: ToolCallLogInput): void {
  console.log(formatToolCallLog(input));
}
