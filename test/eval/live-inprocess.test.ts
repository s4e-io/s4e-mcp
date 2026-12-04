import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { startHttpServer } from "../../src/http.js";
import { loadSentences } from "./check.js";
import { executeLivePlan, expectedMap } from "./live-exec.js";
import { asClient, FIXTURE_EVAL_ENV, FixtureClient } from "../../src/fixture/index.js";
import { liveEnvFrom, planLiveRun } from "./live-run.js";

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));
const MAIN_TOKEN = "owner-token";
const RESTRICTED_TOKEN = "restricted-token";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

describe("live eval in-process", () => {
  let server: Server | undefined;
  let baseUrl = "";

  beforeAll(async () => {
    server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        clientFactory: (token) =>
          asClient(new FixtureClient(token === RESTRICTED_TOKEN ? "restricted" : "owner")),
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server!.on("listening", resolve));
    const address = server!.address();
    if (!address) throw new Error("server did not bind");
    baseUrl = `http://127.0.0.1:${address.port}/mcp`;
  });

  afterAll(async () => {
    if (!server) return;
    await closeServer(server);
  });

  it("matches every non-write sentence once with no duplicate ids", async () => {
    const sentences = loadSentences(sentencesPath);
    const plan = planLiveRun(
      sentences,
      liveEnvFrom({
        MCP_EVAL_ASSET: FIXTURE_EVAL_ENV.asset,
        MCP_EVAL_ASSET_ID: FIXTURE_EVAL_ENV.asset_id,
        MCP_EVAL_AMBIGUOUS: FIXTURE_EVAL_ENV.ambiguous,
        MCP_EVAL_ASSET_IP: FIXTURE_EVAL_ENV.asset_ip,
        MCP_EVAL_TAG: FIXTURE_EVAL_ENV.tag,
        MCP_EVAL_TAG_OTHER: FIXTURE_EVAL_ENV.tag_other,
      }),
      true
    );

    const result = await executeLivePlan({
      url: baseUrl,
      mainToken: MAIN_TOKEN,
      restrictedToken: RESTRICTED_TOKEN,
      plan,
      expectedById: expectedMap(sentences),
    });

    const nonWriteIds = sentences.filter((row) => !row.writes).map((row) => row.id).sort();
    const rowIds = result.rows.map((row) => row.id).sort();
    expect(rowIds).toEqual(nonWriteIds);
    expect(new Set(rowIds).size).toBe(rowIds.length);

    const comparedRows = result.rows.filter((row) => row.actual !== "pending");
    expect(comparedRows.every((row) => row.actual === row.expected)).toBe(true);
    expect(result.failures).toBe(0);

    const a16 = result.rows.find((row) => row.id === "A16");
    const a17 = result.rows.find((row) => row.id === "A17");
    const a18 = result.rows.find((row) => row.id === "A18");
    const j22 = result.rows.find((row) => row.id === "J22");
    expect(a16?.actual).toBe(a16?.expected);
    expect(a17?.actual).toBe(a17?.expected);
    expect(a18?.actual).toBe(a18?.expected);
    expect(j22?.actual).toBe("runner");
  }, 15000);
});
