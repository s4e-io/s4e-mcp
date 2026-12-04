import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { startHttpServer } from "../src/http.js";
import { getToolNames } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

describe("tool count consistency", () => {
  let server: Server | undefined;
  let baseUrl = "";

  beforeAll(async () => {
    server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        clientFactory: () => asClient(new FixtureClient()),
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server!.on("listening", resolve));
    const address = server!.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}/mcp`;
  });

  afterAll(async () => {
    if (server) await closeServer(server);
  });

  it("matches registry, running tools/list, and README count", async () => {
    const registryCount = getToolNames().length;

    const transport = new StreamableHTTPClientTransport(new URL(baseUrl), {
      requestInit: { headers: { "S4E-API-Token": "count-test-token" } },
    });
    const client = new Client({ name: "count-check", version: "1.0.0" });
    await client.connect(transport);
    const listedCount = (await client.listTools()).tools.length;
    await client.close();

    const readme = readFileSync("README.md", "utf8");
    const readmeCounts = [
      /Registered (\d+) tools/.exec(readme)?.[1],
      /"tools":(\d+)/.exec(readme)?.[1],
      /tools:\s*(\d+)/.exec(readme)?.[1],
      /SINGLE SOURCE \((\d+) tools\)/.exec(readme)?.[1],
    ].filter(Boolean).map((value) => Number(value));

    expect(readmeCounts.length).toBe(4);
    expect(readmeCounts.every((value) => value === registryCount)).toBe(true);
    expect(listedCount).toBe(registryCount);
  });
});
