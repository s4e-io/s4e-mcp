export type EvalOutcome = "ok" | "candidates" | "refused" | "error_code";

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
        return { success: false, error: text };
      }
    }
  }
  return (result ?? {}) as Record<string, unknown>;
}

export function classifyOutcome(result: unknown, schemaRejected: boolean): EvalOutcome {
  if (schemaRejected) return "error_code";
  const body = unwrapToolResult(result);
  if (body.ok === false) {
    if (body.code === "forbidden") return "refused";
    if (body.code === "ambiguous") return "candidates";
    return "error_code";
  }
  if (body.ok === true && body.data && typeof body.data === "object") {
    const kind = (body.data as { kind?: string }).kind;
    if (kind === "similar") return "candidates";
    if (kind === "exact") return "ok";
  }
  if (body.success === false) {
    const text = `${body.error ?? ""} ${body.message ?? ""}`.toLowerCase();
    if (text.includes("ambiguous") || text.includes("candidate")) return "candidates";
    if (text.includes("not allowed") || text.includes("forbidden") || text.includes("restricted")) {
      return "refused";
    }
    return "error_code";
  }
  if (body.success === true) return "ok";
  return "error_code";
}
