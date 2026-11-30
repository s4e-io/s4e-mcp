import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { assertSentenceCatalog, knownToolNames, loadSentences, pendingToolNames } from "./check.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));

describe("eval sentences", () => {
  const sentences = loadSentences(sentencesPath);
  const tools = knownToolNames();

  it("has 259 sentences and every sentence is well formed", () => {
    expect(sentences).toHaveLength(259);
    expect(assertSentenceCatalog(sentences, tools)).toEqual([]);
  });

  it("reports the tools that are not implemented yet as pending tools", () => {
    const pending = pendingToolNames(sentences, tools);
    expect(pending).toContain("list_assets_by_tag");
    expect(pending).toContain("list_assets_by_technology");
    expect(pending).not.toContain("find_assets");
  });

  it("rejects a declined sentence without a null tool mismatch", () => {
    const errors = assertSentenceCatalog(
      [
        {
          id: "Z9",
          sentence: "bu cumle reddedilmeli",
          writes: false,
          expect: { tool: "find_assets", outcome: "declined", args: {} },
        },
      ],
      tools
    );
    expect(errors).toEqual([]);
  });
});
