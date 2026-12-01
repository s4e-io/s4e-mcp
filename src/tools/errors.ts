/**
 * One error contract for every tool: { ok: false, code, message }.
 * The message is the upstream text unchanged. Nothing else is added.
 */

export type ToolErrorCode =
  | "forbidden"
  | "not_verified"
  | "not_found"
  | "invalid_input"
  | "rate_limited"
  | "upstream";

export interface ToolError {
  ok: false;
  code: ToolErrorCode;
  message: string;
}

const RULES: { code: ToolErrorCode; match: (text: string) => boolean }[] = [
  {
    code: "forbidden",
    match: (text) =>
      text.includes("not allowed") ||
      text.includes("forbidden") ||
      text.includes("restricted"),
  },
  {
    code: "not_verified",
    match: (text) =>
      text.includes("verify from asset manager") || text.includes("not verified"),
  },
  {
    code: "not_found",
    match: (text) =>
      text.includes("not found") ||
      text.includes("no asset") ||
      text.includes("does not exist"),
  },
  {
    code: "invalid_input",
    match: (text) =>
      text.includes("not valid") ||
      text.includes("parameter error") ||
      text.includes("should not be provided"),
  },
  {
    code: "rate_limited",
    match: (text) => /\b(too many|rate limit(?:ed)?)\b/i.test(text),
  },
];

export function toToolError(result: {
  error?: string;
  message?: string;
}): ToolError {
  const message = result.error || result.message || "";
  const text = message.toLowerCase();
  for (const rule of RULES) {
    if (rule.match(text)) {
      return { ok: false, code: rule.code, message };
    }
  }
  return { ok: false, code: "upstream", message };
}
