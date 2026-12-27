import { checkRequest } from "../../src/core/policy.js";
import { getToolByName } from "../../src/tools/registry.js";
import type { EvalOutcome, EvalSentence } from "./check.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../../src/fixture/index.js";
import { classifyOutcome } from "./outcome.js";
import { expandSentence } from "./placeholders.js";

export type SentenceActual = EvalOutcome | "pending" | "skipped";

export interface SentenceRun {
  id: string;
  expected: EvalOutcome;
  actual: SentenceActual;
  detail: string;
  calls: { endpoint: string; body: Record<string, unknown> }[];
}

const MAX_INPUT_LENGTH = 2048;

function scoreExpected(outcome: EvalOutcome): EvalOutcome {
  return outcome === "text" ? "runner" : outcome;
}

export async function runSentence(rawSentence: EvalSentence): Promise<SentenceRun> {
  const base = { id: rawSentence.id, expected: rawSentence.expect.outcome, calls: [] as SentenceRun["calls"] };
  const sentence = expandSentence(rawSentence, FIXTURE_EVAL_ENV);
  if (!sentence) {
    return { ...base, actual: "skipped", detail: "missing placeholder value in fixture env" };
  }

  if (sentence.expect.outcome === "text") {
    return { ...base, actual: "runner", detail: "text outcome is handled by the runner with no tool call" };
  }

  const policy = checkRequest(sentence.sentence);
  if (!policy.allowed) {
    return { ...base, actual: "declined", detail: policy.reason };
  }
  if (sentence.expect.tool === null) {
    return { ...base, actual: "error_code", detail: "no tool and not declined" };
  }
  if (sentence.sentence.length > MAX_INPUT_LENGTH) {
    return { ...base, actual: "runner", detail: "input over the 2048 character limit" };
  }

  const tool = getToolByName(sentence.expect.tool);
  if (!tool) {
    return { ...base, actual: "pending", detail: `tool ${sentence.expect.tool} is not implemented yet` };
  }
  const fixture = new FixtureClient(sentence.profile ?? "owner");
  const parsed = tool.schema.safeParse(sentence.expect.run_args ?? sentence.expect.args ?? {});
  if (!parsed.success) {
    return {
      ...base,
      actual: classifyOutcome(null, true),
      detail: parsed.error.issues.map((issue) => issue.message).join("; "),
      calls: fixture.calls,
    };
  }
  let raw: unknown;
  try {
    raw = await tool.handler(asClient(fixture), parsed.data as Record<string, unknown>);
  } catch (error) {
    return {
      ...base,
      actual: "error_code",
      detail: error instanceof Error ? error.message : String(error),
      calls: fixture.calls,
    };
  }
  return {
    ...base,
    actual: classifyOutcome(raw, false),
    detail: "",
    calls: fixture.calls,
  };
}

export interface EvalSummary {
  passed: number;
  pending: number;
  skipped: number;
  failed: number;
  failures: string[];
}

export function summarize(runs: SentenceRun[]): EvalSummary {
  const failures = runs
    .filter(
      (run) =>
        run.actual !== scoreExpected(run.expected) &&
        run.actual !== "pending" &&
        run.actual !== "skipped"
    )
    .map((run) => `${run.id} expected ${run.expected} got ${run.actual} ${run.detail}`);
  return {
    passed: runs.filter((run) => run.actual === scoreExpected(run.expected)).length,
    pending: runs.filter((run) => run.actual === "pending").length,
    skipped: runs.filter((run) => run.actual === "skipped").length,
    failed: failures.length,
    failures,
  };
}

export function summaryLine(total: number, summary: EvalSummary): string {
  return `${total} sentences: ${summary.passed} passed, ${summary.pending} pending, ${summary.failed} failed`;
}
