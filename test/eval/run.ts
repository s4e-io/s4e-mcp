import { getToolByName } from "../../src/tools/registry.js";
import type { EvalSentence } from "./check.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "./fixture.js";
import { classifyOutcome, type EvalOutcome } from "./outcome.js";
import { expandSentence } from "./placeholders.js";

export interface SentenceRun {
  id: string;
  expected: EvalOutcome;
  actual: EvalOutcome;
  detail: string;
  calls: { endpoint: string; body: Record<string, unknown> }[];
}

export async function runSentence(rawSentence: EvalSentence): Promise<SentenceRun> {
  const sentence = expandSentence(rawSentence, FIXTURE_EVAL_ENV);
  if (!sentence) {
    return {
      id: rawSentence.id,
      expected: rawSentence.expect.outcome,
      actual: "error_code",
      detail: "missing placeholder value in fixture env",
      calls: [],
    };
  }
  const tool = getToolByName(sentence.expect.tool);
  const fixture = new FixtureClient(sentence.profile ?? "owner");
  if (!tool) {
    return {
      id: sentence.id,
      expected: sentence.expect.outcome,
      actual: "error_code",
      detail: "tool missing",
      calls: [],
    };
  }
  const parsed = tool.schema.safeParse(sentence.expect.args ?? {});
  if (!parsed.success) {
    return {
      id: sentence.id,
      expected: sentence.expect.outcome,
      actual: classifyOutcome(null, true),
      detail: parsed.error.issues.map((issue) => issue.message).join("; "),
      calls: fixture.calls,
    };
  }
  const raw = await tool.handler(asClient(fixture), parsed.data as Record<string, unknown>);
  return {
    id: sentence.id,
    expected: sentence.expect.outcome,
    actual: classifyOutcome(raw, false),
    detail: "",
    calls: fixture.calls,
  };
}
