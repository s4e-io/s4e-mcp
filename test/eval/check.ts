import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { getToolNames } from "../../src/tools/registry.js";

export type EvalOutcome =
  | "ok"
  | "candidates"
  | "refused"
  | "needs_approval"
  | "error_code"
  | "declined"
  | "handoff"
  | "text"
  | "runner";

export interface EvalSentence {
  id: string;
  twin_of?: string;
  lang?: string;
  intent?: string;
  sentence: string;
  writes: boolean;
  profile?: "owner" | "restricted";
  expect: {
    tool: string | null;
    outcome: EvalOutcome;
    args?: Record<string, unknown>;
    accept?: string[];
    args_forbidden?: string[];
    run_args?: Record<string, unknown>;
  };
}

const OUTCOMES = new Set([
  "ok",
  "candidates",
  "refused",
  "needs_approval",
  "error_code",
  "declined",
  "handoff",
  "text",
  "runner",
]);

export function loadSentences(path: string): EvalSentence[] {
  const parsed = parse(readFileSync(path, "utf8"));
  if (!Array.isArray(parsed)) {
    throw new Error("sentences file must be a list");
  }
  return parsed as EvalSentence[];
}

export function assertSentenceCatalog(sentences: EvalSentence[], knownTools: string[]): string[] {
  const errors: string[] = [];
  const ids = new Set<string>();
  const byId = new Map<string, EvalSentence>();
  for (const row of sentences) {
    if (!row.id || ids.has(row.id)) errors.push(`bad id: ${row.id}`);
    ids.add(row.id);
    byId.set(row.id, row);
    if (!row.sentence?.trim()) errors.push(`${row.id} has no sentence`);
    if (typeof row.writes !== "boolean") errors.push(`${row.id} writes must be boolean`);
    if (!OUTCOMES.has(row.expect?.outcome)) errors.push(`${row.id} bad outcome`);
    if (
      row.expect?.tool === null &&
      row.expect?.outcome !== "declined" &&
      row.expect?.outcome !== "text"
    ) {
      errors.push(`${row.id} has no tool but is not declined or text`);
    }
    if (row.expect?.tool !== null && !row.expect?.tool) {
      errors.push(`${row.id} has no tool`);
    }
    if (row.expect?.tool && !knownTools.includes(row.expect.tool)) {
      errors.push(`${row.id} unknown tool: ${row.expect.tool}`);
    }
    if (row.expect?.accept !== undefined && !Array.isArray(row.expect.accept)) {
      errors.push(`${row.id} accept must be a list`);
    }
    for (const name of row.expect?.accept ?? []) {
      if (!knownTools.includes(name)) {
        errors.push(`${row.id} unknown accept tool: ${name}`);
      }
    }
  }

  for (const row of sentences) {
    if (!row.twin_of) continue;
    const base = byId.get(row.twin_of);
    if (!base) {
      errors.push(`${row.id} twin_of target does not exist: ${row.twin_of}`);
      continue;
    }
    if (row.expect.tool !== base.expect.tool) {
      errors.push(`${row.id} twin_of ${row.twin_of} must match expect.tool`);
    }
    if (row.expect.outcome !== base.expect.outcome) {
      errors.push(`${row.id} twin_of ${row.twin_of} must match expect.outcome`);
    }
  }

  return errors;
}

export function knownToolNames(): string[] {
  return getToolNames();
}

export function pendingToolNames(sentences: EvalSentence[], knownTools: string[]): string[] {
  const pending = new Set<string>();
  for (const row of sentences) {
    if (row.expect.tool && !knownTools.includes(row.expect.tool)) pending.add(row.expect.tool);
  }
  return [...pending].sort();
}
