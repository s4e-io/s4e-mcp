import type { EvalOutcome } from "./check.js";

export type { EvalOutcome };

export function unwrapToolResult(result: unknown): Record<string, unknown> {
  if (
    result &&
    typeof result === "object" &&
    "content" in result &&
    Array.isArray((result as { content: unknown }).content)
  ) {
    const text = (result as { content: { text?: string }[] }).content[0]?.text;
    if (typeof text === "string") {
      try {
        return JSON.parse(text) as Record<string, unknown>;
      } catch {
        return { non_json_text: text };
      }
    }
  }
  return (result ?? {}) as Record<string, unknown>;
}

export function classifyOutcome(result: unknown, schemaRejected: boolean): EvalOutcome {
  if (schemaRejected) return "error_code";
  if (result && typeof result === "object" && (result as { isError?: unknown }).isError === true) {
    return "error_code";
  }
  const body = unwrapToolResult(result);
  if (typeof body.non_json_text === "string") return "error_code";
  if (body.ok === false) {
    if (body.code === "forbidden" || body.code === "not_verified") return "refused";
    if (body.code === "ambiguous") return "candidates";
    if (body.code === "needs_approval") return "needs_approval";
    if (body.code === "handoff") return "handoff";
    return "error_code";
  }
  if (body.ok === true && body.data && typeof body.data === "object") {
    const kind = (body.data as { kind?: string }).kind;
    if (kind === "similar") return "candidates";
    if (kind === "exact") return "ok";
  }
  if (body.success === true) return "ok";
  if (body.ok === true) return "ok";
  return "error_code";
}
