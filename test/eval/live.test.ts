import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { loadSentences } from "./check.js";
import { liveEnvFrom, planLiveRun } from "./live-run.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));
const sentences = loadSentences(sentencesPath);

const fullEnv = liveEnvFrom({
  MCP_EVAL_ASSET: "alpha.example.test",
  MCP_EVAL_ASSET_ID: "1001",
  MCP_EVAL_AMBIGUOUS: "beta",
});

describe("live eval plan", () => {
  it("never runs a sentence with writes true, even when the environment is set", () => {
    const plan = planLiveRun(sentences, fullEnv, true);
    expect(plan.runnable.length).toBeGreaterThan(0);
    expect(plan.runnable.every(({ sentence }) => !sentence.writes)).toBe(true);
    const writeIds = sentences.filter((row) => row.writes).map((row) => row.id);
    expect(plan.runnable.map(({ sentence }) => sentence.id)).not.toEqual(
      expect.arrayContaining(writeIds)
    );
  });

  it("skips sentences whose placeholder has no value and does not fail on them", () => {
    const env = liveEnvFrom({ MCP_EVAL_ASSET: "alpha.example.test", MCP_EVAL_ASSET_ID: "1001" });
    const plan = planLiveRun(sentences, env, true);
    expect(plan.skipped).toContain("A5");
    expect(plan.runnable.map(({ sentence }) => sentence.id)).not.toContain("A5");
  });

  it("skips a restricted sentence without a restricted token", () => {
    const without = planLiveRun(sentences, fullEnv, false);
    expect(without.skipped).toContain("N1");
    const withToken = planLiveRun(sentences, fullEnv, true);
    expect(withToken.skipped).not.toContain("N1");
    expect(
      withToken.runnable.find(({ sentence }) => sentence.id === "N1")?.restricted
    ).toBe(true);
  });

  it("derives the www, upper, typo, and missing values instead of reading them", () => {
    const env = liveEnvFrom({
      MCP_EVAL_ASSET: "alpha.example.test",
      MCP_EVAL_ASSET_ID: "1001",
      MCP_EVAL_ASSET_WWW: "https://ignored.example/",
    });
    expect(env.asset_www).toBe("https://www.alpha.example.test/");
    expect(env.asset_upper).toBe("ALPHA.EXAMPLE.TEST");
    expect(env.asset_typo).toBe("blpha.example.test");
    expect(env.missing).toBe("no-such-asset.example.invalid");
  });
});
