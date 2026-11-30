import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { assertSentenceCatalog, knownToolNames, loadSentences } from "./check.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));

describe("eval sentences", () => {
  const sentences = loadSentences(sentencesPath);
  const tools = knownToolNames();

  it("has 30 sentences and every tool name is registered", () => {
    expect(sentences).toHaveLength(30);
    expect(assertSentenceCatalog(sentences, tools)).toEqual([]);
  });

  it("rejects a sentence whose tool is not registered", () => {
    const errors = assertSentenceCatalog(
      [
        {
          id: "Z9",
          sentence: "bu tool yok",
          writes: false,
          expect: { tool: "not_a_real_tool", outcome: "ok", args: {} },
        },
      ],
      tools
    );
    expect(errors.some((line) => line.includes("not_a_real_tool"))).toBe(true);
  });
});
