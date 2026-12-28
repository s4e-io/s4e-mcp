import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createHttpApp, startHttpServer } from "../src/http.js";
import { FIXTURE_EVAL_ENV } from "../src/fixture/index.js";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

const originalEnv = {
  MCP_FIXTURE: process.env.MCP_FIXTURE,
  S4E_API_URL: process.env.S4E_API_URL,
  S4E_ENV: process.env.S4E_ENV,
  ENV: process.env.ENV,
};

afterEach(() => {
  process.env.MCP_FIXTURE = originalEnv.MCP_FIXTURE;
  process.env.S4E_API_URL = originalEnv.S4E_API_URL;
  process.env.S4E_ENV = originalEnv.S4E_ENV;
  process.env.ENV = originalEnv.ENV;
});

describe("fixture server mode", () => {
  it("starts in fixture mode without S4E_API_URL and serves fixture-backed tools", async () => {
    process.env.MCP_FIXTURE = "1";
    process.env.S4E_ENV = "development";
    delete process.env.S4E_API_URL;

    const server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
    }) as unknown as Server;
    await new Promise<void>((resolve) => server.on("listening", resolve));
    const address = server.address() as AddressInfo;
    const baseHttp = `http://127.0.0.1:${address.port}`;
    const baseMcp = `${baseHttp}/mcp`;

    try {
      const healthResponse = await fetch(`${baseHttp}/health`);
      expect(healthResponse.status).toBe(200);
      const health = (await healthResponse.json()) as { mode?: string };
      expect(health.mode).toBe("fixture");

      const transport = new StreamableHTTPClientTransport(new URL(baseMcp), {
        requestInit: { headers: { "S4E-API-Token": "any-non-empty-token" } },
      });
      const client = new Client({ name: "fixture-mode-test", version: "1.0.0" });
      await client.connect(transport);
      const toolResult = await client.callTool({
        name: "find_assets",
        arguments: { query: FIXTURE_EVAL_ENV.asset },
      });
      await client.close();
      const text = toolResult.content.at(0)?.type === "text" ? toolResult.content[0].text : "{}";
      const body = JSON.parse(text) as { ok?: boolean; data?: { kind?: string } };
      expect(body.ok).toBe(true);
      expect(body.data?.kind).toBe("exact");
    } finally {
      await closeServer(server);
    }
  });

  it("rejects fixture mode in production env", () => {
    process.env.MCP_FIXTURE = "1";
    process.env.S4E_ENV = "production";
    expect(() => createHttpApp()).toThrow("MCP_FIXTURE=1 is not allowed");
  });
});
