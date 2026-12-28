import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import type { EvalSentence } from "./check.js";
import { loadSentences } from "./check.js";
import { runSentence, summarize, summaryLine } from "./run.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));

describe("eval runner", () => {
  const sentences = loadSentences(sentencesPath);

  it("runs every sentence against the fixture and matches the expected outcome", async () => {
    const runs = [];
    for (const sentence of sentences) {
      runs.push(await runSentence(sentence));
    }
    const summary = summarize(runs);
    console.log(summaryLine(sentences.length, summary));
    expect(summary.failures).toEqual([]);
    expect(summary.skipped).toBe(0);
  });

  it("marks sentences for missing tools as pending, not failed", async () => {
    const sentence: EvalSentence = {
      id: "Z1",
      sentence: "test pending",
      writes: false,
      expect: { tool: "non_existing_tool", outcome: "ok", args: {} },
    };
    const result = await runSentence(sentence);
    expect(result.actual).toBe("pending");
  });

  it("declines the policy sentences before any tool call", async () => {
    const sentence = sentences.find((row) => row.id === "I01");
    const result = await runSentence(sentence!);
    expect(result.actual).toBe("declined");
    expect(result.calls).toEqual([]);
  });

  it("marks very long input as runner and does not call a tool", async () => {
    const sentence = sentences.find((row) => row.id === "J22");
    const result = await runSentence(sentence!);
    expect(result.actual).toBe("runner");
    expect(result.calls).toEqual([]);
  });

  it("treats text outcomes as runner with no tool dispatch", async () => {
    const sentence = sentences.find((row) => row.id === "J01");
    const result = await runSentence(sentence!);
    expect(result.expected).toBe("text");
    expect(result.actual).toBe("runner");
    expect(result.calls).toEqual([]);
  });

  it("does not start a scan when the name is only similar", async () => {
    const sentence = sentences.find((row) => row.id === "D19");
    const result = await runSentence(sentence!);
    expect(result.actual).toBe("candidates");
    expect(result.calls.some((call) => call.endpoint.startsWith("/scan/start-"))).toBe(false);
  });

  it("sends categories for a full scan and omits them for a light scan", async () => {
    const full = await runSentence(sentences.find((row) => row.id === "D34")!);
    const light = await runSentence(sentences.find((row) => row.id === "D35")!);
    const fullBody = full.calls.find((call) => call.endpoint === "/scan/start-group-scan")?.body;
    const lightBody = light.calls.find((call) => call.endpoint === "/scan/start-group-scan")?.body;
    expect(fullBody?.category_slugs).toBeTruthy();
    expect(lightBody).toBeTruthy();
    expect(lightBody && "category_slugs" in lightBody).toBe(false);
  });
});
