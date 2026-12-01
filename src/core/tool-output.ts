import { createToolResult, type ToolResult } from "./types.js";

export const MAX_TOOL_RESULT_BYTES = 32 * 1024;
export const TRIMMED_OUTPUT_NOTE = "Output trimmed; use page or filters for more.";
const MAX_ROW_STRING_LENGTH = 200;
const STEP_C_MAX_ROWS = 3;
const STEP_A_MAX_ROWS = 10;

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
    if (value.length > STEP_A_MAX_ROWS) {
      const items = value
        .slice(0, STEP_A_MAX_ROWS)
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
  const trimNoteIncluded =
    typeof body.formatted === "string" &&
    body.formatted.includes(TRIMMED_OUTPUT_NOTE);
  if (trimNoteIncluded) {
    return {
      ...body,
      truncated: true,
    };
  }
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

function keepContractFields(
  source: Record<string, unknown>,
  target: Record<string, unknown>
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...target, truncated: true };
  for (const key of ["ok", "success", "code", "message", "total", "page", "per_page"] as const) {
    if (source[key] !== undefined && next[key] === undefined) {
      next[key] = source[key];
    }
  }
  if (source.data !== undefined && next.data === undefined) {
    next.data = source.data;
  }
  return next;
}

function clipString(value: string, limit = MAX_ROW_STRING_LENGTH): string {
  return value.length > limit ? value.slice(0, limit) : value;
}

function scalarOnlyRow(value: unknown): unknown {
  if (typeof value === "string") return clipString(value);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (!isRecord(value)) return {};

  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string") {
      out[key] = clipString(entry);
      continue;
    }
    if (typeof entry === "number" || typeof entry === "boolean") {
      out[key] = entry;
    }
  }
  return out;
}

function reduceRowsToScalars(data: unknown): unknown {
  if (!Array.isArray(data)) return data;
  return data.map((row) => scalarOnlyRow(row));
}

function trimToRows(data: unknown, limit: number): unknown {
  if (!Array.isArray(data)) return data;
  return data.slice(0, limit);
}

function applyStepA(body: Record<string, unknown>): Record<string, unknown> {
  const trimmed = appendTrimNote(trimLists(body) as Record<string, unknown>);
  return keepContractFields(body, trimmed);
}

function applyStepB(body: Record<string, unknown>): Record<string, unknown> {
  const reduced = appendTrimNote({
    ...body,
    data: reduceRowsToScalars(body.data),
  });
  return keepContractFields(body, reduced);
}

function applyStepC(body: Record<string, unknown>): Record<string, unknown> {
  const reduced = appendTrimNote({
    ...body,
    data: trimToRows(body.data, STEP_C_MAX_ROWS),
  });
  return keepContractFields(body, reduced);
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

  let trimmedBody = applyStepA(body);
  let text = JSON.stringify(trimmedBody, null, 2);
  if (byteSize(text) > MAX_TOOL_RESULT_BYTES) {
    trimmedBody = applyStepB(trimmedBody);
    text = JSON.stringify(trimmedBody, null, 2);
  }
  if (byteSize(text) > MAX_TOOL_RESULT_BYTES) {
    trimmedBody = applyStepC(trimmedBody);
  }

  return { toolResult: createToolResult(trimmedBody), body: trimmedBody, trimmed: true };
}
