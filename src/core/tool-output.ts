import { createToolResult, type ToolResult } from "./types.js";

export const MAX_TOOL_RESULT_BYTES = 8 * 1024;
export const TRIMMED_OUTPUT_NOTE = "Output trimmed; use page or filters for more.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function byteSize(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

function parseResultBody(result: unknown): Record<string, unknown> {
  if (isRecord(result) && Array.isArray(result.content)) {
    const text = (result.content as Array<{ text?: unknown }>)?.[0]?.text;
    if (typeof text === "string") {
      try {
        const parsed = JSON.parse(text) as unknown;
        if (isRecord(parsed)) return parsed;
      } catch {
        if (result.isError === true) {
          return { ok: false, code: "upstream", message: text };
        }
        return { ok: true, text };
      }
    }
  }
  if (isRecord(result)) return result;
  return { ok: true, data: result };
}

function trimLists(value: unknown, path: string[] = []): unknown {
  if (Array.isArray(value)) {
    if (value.length > 10) {
      const items = value
        .slice(0, 10)
        .map((entry) => trimLists(entry, [...path, "*"]));
      if (path.length === 1 && path[0] === "data") return items;
      return {
        items,
        truncated: true,
        total: value.length,
      };
    }
    return value.map((entry) => trimLists(entry, [...path, "*"]));
  }
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      out[key] = trimLists(entry, [...path, key]);
    }
    return out;
  }
  return value;
}

function appendTrimNote(body: Record<string, unknown>): Record<string, unknown> {
  const base =
    typeof body.formatted === "string" && body.formatted.trim().length > 0
      ? body.formatted.trimEnd()
      : typeof body.message === "string" && body.message.trim().length > 0
        ? body.message.trimEnd()
        : "";
  return {
    ...body,
    truncated: true,
    formatted: base ? `${base}\n${TRIMMED_OUTPUT_NOTE}` : TRIMMED_OUTPUT_NOTE,
  };
}

function compactBody(body: Record<string, unknown>): Record<string, unknown> {
  const compact: Record<string, unknown> = {
    truncated: true,
    formatted: TRIMMED_OUTPUT_NOTE,
  };
  for (const key of ["ok", "success", "code", "message", "total", "page", "per_page"]) {
    if (body[key] !== undefined) compact[key] = body[key];
  }
  if (body.data !== undefined) compact.data = trimLists(body.data);
  return compact;
}

export function boundToolResult(result: unknown): {
  toolResult: ToolResult;
  body: Record<string, unknown>;
  trimmed: boolean;
} {
  const body = parseResultBody(result);
  const initialText = JSON.stringify(body, null, 2);
  if (byteSize(initialText) <= MAX_TOOL_RESULT_BYTES) {
    return { toolResult: createToolResult(body), body, trimmed: false };
  }

  const dataTotal = Array.isArray(body.data) ? body.data.length : undefined;
  let trimmedBody = appendTrimNote(trimLists(body) as Record<string, unknown>);
  if (dataTotal !== undefined && dataTotal > 10) {
    trimmedBody = {
      ...trimmedBody,
      truncated: true,
      total: dataTotal,
    };
  }
  let text = JSON.stringify(trimmedBody, null, 2);
  if (byteSize(text) > MAX_TOOL_RESULT_BYTES) {
    trimmedBody = compactBody(trimmedBody);
    text = JSON.stringify(trimmedBody, null, 2);
  }
  if (byteSize(text) > MAX_TOOL_RESULT_BYTES) {
    trimmedBody = {
      truncated: true,
      formatted: TRIMMED_OUTPUT_NOTE,
      message:
        typeof body.message === "string" && body.message.trim().length > 0
          ? body.message
          : "Result is too large; refine with page or filters.",
    };
  }

  return { toolResult: createToolResult(trimmedBody), body: trimmedBody, trimmed: true };
}
