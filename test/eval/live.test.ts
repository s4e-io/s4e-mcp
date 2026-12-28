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
  MCP_EVAL_ASSET_IP: "192.0.2.10",
  MCP_EVAL_TAG: "prod",
  MCP_EVAL_TAG_OTHER: "test",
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
    expect(plan.skipped).toContain("A17");
    expect(plan.runnable.map(({ sentence }) => sentence.id)).not.toContain("A17");
  });

  it("skips a restricted sentence without a restricted token", () => {
    const without = planLiveRun(sentences, fullEnv, false);
    expect(without.skipped).toContain("A26");
    const withToken = planLiveRun(sentences, fullEnv, true);
    expect(withToken.skipped).not.toContain("A26");
    expect(
      withToken.runnable.find(({ sentence }) => sentence.id === "A26")?.restricted
    ).toBe(true);
  });

  it("has no pending tools and declines policy sentences", () => {
    const plan = planLiveRun(sentences, fullEnv, true);
    expect(plan.pending).toEqual([]);
    expect(plan.declined).toContain("I01");
    expect(plan.runnable.map(({ sentence }) => sentence.id)).not.toContain("I01");
  });

  it("routes text outcomes to runner without dispatch", () => {
    const plan = planLiveRun(sentences, fullEnv, true);
    expect(plan.runner).toContain("J01");
    expect(plan.runnable.map(({ sentence }) => sentence.id)).not.toContain("J01");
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
