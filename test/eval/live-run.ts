import type { EvalSentence } from "./check.js";
import { buildEvalEnv, expandSentence, type EvalEnv } from "./placeholders.js";

export interface LiveRunnable {
  sentence: EvalSentence;
  restricted: boolean;
}

export interface LivePlan {
  runnable: LiveRunnable[];
  skipped: string[];
}

export function liveEnvFrom(source: Record<string, string | undefined>): EvalEnv {
  return buildEvalEnv({
    asset: source.MCP_EVAL_ASSET,
    asset_id: source.MCP_EVAL_ASSET_ID,
    ambiguous: source.MCP_EVAL_AMBIGUOUS,
  });
}

export function planLiveRun(
  sentences: EvalSentence[],
  env: EvalEnv,
  hasRestrictedToken: boolean
): LivePlan {
  const runnable: LiveRunnable[] = [];
  const skipped: string[] = [];
  for (const sentence of sentences) {
    if (sentence.writes) continue;
    const expanded = expandSentence(sentence, env);
    if (!expanded) {
      skipped.push(sentence.id);
      continue;
    }
    if (sentence.profile === "restricted" && !hasRestrictedToken) {
      skipped.push(sentence.id);
      continue;
    }
    runnable.push({ sentence: expanded, restricted: sentence.profile === "restricted" });
  }
  return { runnable, skipped };
}
