import { describe, expect, it } from "vitest";
import type { EvalSentence } from "./check.js";
import { buildEvalEnv, expandSentence } from "./placeholders.js";

const sentence: EvalSentence = {
  id: "T1",
  sentence: "scan {{asset}}",
  writes: false,
  expect: { tool: "find_assets", outcome: "ok", args: { query: "{{asset_www}}", id: "{{asset_id}}" } },
};

describe("eval placeholders", () => {
  it("derives www, upper, typo, and missing from the asset", () => {
    const env = buildEvalEnv({ asset: "alpha.example.test", asset_id: 1001, ambiguous: "beta" });
    expect(env.asset_www).toBe("https://www.alpha.example.test/");
    expect(env.asset_upper).toBe("ALPHA.EXAMPLE.TEST");
    expect(env.asset_typo).toBe("blpha.example.test");
    expect(env.missing).toBe("no-such-asset.example.invalid");
    expect(env.ambiguous).toBe("beta");
  });

  it("changes exactly one letter in the first label for the typo", () => {
    const env = buildEvalEnv({ asset: "alpha.example.test" });
    const typo = env.asset_typo!;
    expect(typo.slice(typo.indexOf("."))).toBe(".example.test");
    const diff = [...typo].filter((char, index) => char !== "alpha.example.test"[index]);
    expect(diff).toHaveLength(1);
  });

  it("expands placeholders in the sentence and nested args", () => {
    const env = buildEvalEnv({ asset: "alpha.example.test", asset_id: 1001 });
    const expanded = expandSentence(sentence, env);
    expect(expanded?.sentence).toBe("scan alpha.example.test");
    expect(expanded?.expect.args).toEqual({
      query: "https://www.alpha.example.test/",
      id: "1001",
    });
  });

  it("returns null when a referenced placeholder has no value", () => {
    const env = buildEvalEnv({ asset_id: 1001 });
    expect(expandSentence(sentence, env)).toBeNull();
  });
});
