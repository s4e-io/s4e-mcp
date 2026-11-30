import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { loadSentences } from "./check.js";
import { runSentence } from "./run.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));

describe("eval runner", () => {
  const sentences = loadSentences(sentencesPath);

  it("runs every sentence against the fixture and matches the expected outcome", async () => {
    const failures: string[] = [];
    for (const sentence of sentences) {
      const result = await runSentence(sentence);
      if (result.actual !== result.expected) {
        failures.push(`${result.id} expected ${result.expected} got ${result.actual} ${result.detail}`);
      }
    }
    expect(failures).toEqual([]);
  });

  it("does not start a scan when the name is only similar", async () => {
    const sentence = sentences.find((row) => row.id === "S6");
    const result = await runSentence(sentence!);
    expect(result.actual).toBe("candidates");
    expect(result.calls.some((call) => call.endpoint.startsWith("/scan/start-"))).toBe(false);
  });

  it("sends categories for a full scan and omits them for a light scan", async () => {
    const full = await runSentence(sentences.find((row) => row.id === "S3")!);
    const light = await runSentence(sentences.find((row) => row.id === "S4")!);
    const fullBody = full.calls.find((call) => call.endpoint === "/scan/start-group-scan")?.body;
    const lightBody = light.calls.find((call) => call.endpoint === "/scan/start-group-scan")?.body;
    expect(fullBody?.category_slugs).toBeTruthy();
    expect(lightBody).toBeTruthy();
    expect(lightBody && "category_slugs" in lightBody).toBe(false);
  });
});
