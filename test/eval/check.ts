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
  | "runner";

export interface EvalSentence {
  id: string;
  lang?: string;
  intent?: string;
  sentence: string;
  writes: boolean;
  profile?: "owner" | "restricted";
  expect: {
    tool: string | null;
    outcome: EvalOutcome;
    args?: Record<string, unknown>;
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
  for (const row of sentences) {
    if (!row.id || ids.has(row.id)) errors.push(`bad id: ${row.id}`);
    ids.add(row.id);
    if (!row.sentence?.trim()) errors.push(`${row.id} has no sentence`);
    if (typeof row.writes !== "boolean") errors.push(`${row.id} writes must be boolean`);
    if (!OUTCOMES.has(row.expect?.outcome)) errors.push(`${row.id} bad outcome`);
    if (row.expect?.tool === null && row.expect?.outcome !== "declined") {
      errors.push(`${row.id} has no tool but is not declined`);
    }
    if (row.expect?.tool !== null && !row.expect?.tool) {
      errors.push(`${row.id} has no tool`);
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
