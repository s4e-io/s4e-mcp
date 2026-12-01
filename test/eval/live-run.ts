import { checkRequest } from "../../src/core/policy.js";
import { getToolByName } from "../../src/tools/registry.js";
import type { EvalSentence } from "./check.js";
import { buildEvalEnv, expandSentence, type EvalEnv } from "./placeholders.js";

export interface LiveRunnable {
  sentence: EvalSentence;
  restricted: boolean;
}

export interface LivePlan {
  runnable: LiveRunnable[];
  skipped: string[];
  pending: string[];
  declined: string[];
  runner: string[];
}

export function liveEnvFrom(source: Record<string, string | undefined>): EvalEnv {
  return buildEvalEnv({
    asset: source.MCP_EVAL_ASSET,
    asset_id: source.MCP_EVAL_ASSET_ID,
    ambiguous: source.MCP_EVAL_AMBIGUOUS,
    asset_ip: source.MCP_EVAL_ASSET_IP,
    tag: source.MCP_EVAL_TAG,
    tag_other: source.MCP_EVAL_TAG_OTHER,
  });
}

export function planLiveRun(
  sentences: EvalSentence[],
  env: EvalEnv,
  hasRestrictedToken: boolean
): LivePlan {
  const runnable: LiveRunnable[] = [];
  const skipped: string[] = [];
  const pending: string[] = [];
  const declined: string[] = [];
  const runner: string[] = [];
  for (const sentence of sentences) {
    if (sentence.writes) continue;
    const expanded = expandSentence(sentence, env);
    if (!expanded) {
      skipped.push(sentence.id);
      continue;
    }
    if (!checkRequest(expanded.sentence).allowed) {
      declined.push(sentence.id);
      continue;
    }
    if (expanded.expect.outcome === "text") {
      runner.push(sentence.id);
      continue;
    }
    if (expanded.expect.tool === null) {
      skipped.push(sentence.id);
      continue;
    }
    if (!getToolByName(expanded.expect.tool)) {
      pending.push(sentence.id);
      continue;
    }
    if (sentence.profile === "restricted" && !hasRestrictedToken) {
      skipped.push(sentence.id);
      continue;
    }
    runnable.push({ sentence: expanded, restricted: sentence.profile === "restricted" });
  }
  return { runnable, skipped, pending, declined, runner };
}
