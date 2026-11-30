import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { getToolNames } from "../../src/tools/registry.js";

export interface EvalSentence {
  id: string;
  sentence: string;
  writes: boolean;
  profile?: "owner" | "restricted";
  expect: {
    tool: string;
    outcome: "ok" | "candidates" | "refused" | "error_code";
    args: Record<string, unknown>;
  };
}

const OUTCOMES = new Set(["ok", "candidates", "refused", "error_code"]);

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
    if (!knownTools.includes(row.expect?.tool)) {
      errors.push(`${row.id} unknown tool ${row.expect?.tool}`);
    }
  }
  return errors;
}

export function knownToolNames(): string[] {
  return getToolNames();
}
