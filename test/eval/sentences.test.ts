import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { assertSentenceCatalog, knownToolNames, loadSentences, pendingToolNames } from "./check.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));

describe("eval sentences", () => {
  const sentences = loadSentences(sentencesPath);
  const tools = knownToolNames();

  it("has 359 sentences and every sentence is well formed", () => {
    expect(sentences).toHaveLength(359);
    expect(assertSentenceCatalog(sentences, tools)).toEqual([]);
  });

  it("has no pending tools in the sentence set", () => {
    const pending = pendingToolNames(sentences, tools);
    expect(pending).toEqual([]);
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

  it("rejects unknown tools in accept entries", () => {
    const errors = assertSentenceCatalog(
      [
        {
          id: "Z10",
          sentence: "example",
          writes: false,
          expect: { tool: "get_help", outcome: "ok", accept: ["no_such_tool"] },
        },
      ],
      tools
    );
    expect(errors).toContain("Z10 unknown accept tool: no_such_tool");
  });

  it("requires twin_of to reference an existing row and match tool/outcome", () => {
    const errors = assertSentenceCatalog(
      [
        {
          id: "Z20",
          sentence: "orijinal",
          writes: false,
          expect: { tool: "find_assets", outcome: "ok" },
        },
        {
          id: "Z20E",
          twin_of: "Z20",
          sentence: "twin wrong",
          writes: false,
          expect: { tool: "get_help", outcome: "ok" },
        },
        {
          id: "Z21E",
          twin_of: "Z21",
          sentence: "missing base",
          writes: false,
          expect: { tool: "find_assets", outcome: "ok" },
        },
      ],
      tools
    );
    expect(errors).toContain("Z20E twin_of Z20 must match expect.tool");
    expect(errors).toContain("Z21E twin_of target does not exist: Z21");
  });
});
