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

const RULES: { code: ToolErrorCode; phrases: string[] }[] = [
  { code: "forbidden", phrases: ["not allowed", "forbidden", "restricted"] },
  { code: "not_verified", phrases: ["verify from asset manager", "not verified"] },
  { code: "not_found", phrases: ["not found", "no asset", "does not exist"] },
  { code: "invalid_input", phrases: ["not valid", "parameter error", "should not be provided"] },
  { code: "rate_limited", phrases: ["too many", "rate"] },
];

export function toToolError(result: {
  error?: string;
  message?: string;
}): ToolError {
  const message = result.error || result.message || "";
  const text = message.toLowerCase();
  for (const rule of RULES) {
    if (rule.phrases.some((phrase) => text.includes(phrase))) {
      return { ok: false, code: rule.code, message };
    }
  }
  return { ok: false, code: "upstream", message };
}
