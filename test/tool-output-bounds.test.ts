import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { startHttpServer } from "../src/http.js";
import { TRIMMED_OUTPUT_NOTE, MAX_TOOL_RESULT_BYTES } from "../src/core/tool-output.js";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

class LargeAssetClient {
  async request<T>(
    endpoint: string,
    _body: Record<string, unknown> = {}
  ): Promise<{ success: boolean; data?: T; message?: string; error?: string }> {
    if (endpoint === "/asset/info/list") {
      const rows = Array.from({ length: 240 }, (_row, index) => ({
        id: index + 1,
        asset: `asset-${index}.example.test`,
        asset_type: "domain",
        if_verified: true,
      }));
      return { success: true, data: { asset: rows, count: rows.length } as T };
    }
    if (endpoint === "/report/list") {
      const rows = Array.from({ length: 40 }, (_row, index) => ({
        id: index + 1,
        slug: `finding-${index + 1}`,
        name: `SQL injection ${index + 1} ${"x".repeat(280)}`,
        severity: 5,
        report_status: 0,
        asset: "asset-1.example.test",
      }));
      return { success: true, data: { report: rows, total_count: rows.length } as T };
    }
    return { success: false, message: `unsupported endpoint ${endpoint}`, error: "unsupported" };
  }

  async requestGet<T>(
    endpoint: string,
    body: Record<string, unknown> = {}
  ): Promise<{ success: boolean; data?: T; message?: string; error?: string }> {
    return this.request(endpoint, body);
  }
}

describe("tool output bounds", () => {
  let server: Server | undefined;
  let baseUrl = "";

  beforeAll(async () => {
    server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        clientFactory: () => new LargeAssetClient(),
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server!.on("listening", resolve));
    const address = server!.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}/mcp`;
  });

  afterAll(async () => {
    if (server) await closeServer(server);
  });

  it("trims oversized tool payloads to 8KB and keeps top-level data arrays", async () => {
    const transport = new StreamableHTTPClientTransport(new URL(baseUrl), {
      requestInit: { headers: { "S4E-API-Token": "bound-test-token" } },
    });
    const client = new Client({ name: "bound-output-test", version: "1.0.0" });
    await client.connect(transport);
    const result = await client.callTool({ name: "list_assets", arguments: {} });
    await client.close();

    const text = result.content.at(0)?.type === "text" ? result.content[0].text : "{}";
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(MAX_TOOL_RESULT_BYTES);
    const body = JSON.parse(text) as {
      truncated?: boolean;
      formatted?: string;
      data?: unknown[];
      total?: number;
    };
    expect(body.truncated).toBe(true);
    expect(body.formatted?.endsWith(TRIMMED_OUTPUT_NOTE)).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect(body.data?.length).toBe(10);
    expect(body.total).toBe(240);
  });

  it("trims a 40-row get_vulnerabilities payload to 10 rows", async () => {
    const transport = new StreamableHTTPClientTransport(new URL(baseUrl), {
      requestInit: { headers: { "S4E-API-Token": "bound-test-token" } },
    });
    const client = new Client({ name: "bound-output-test-vulns", version: "1.0.0" });
    await client.connect(transport);
    const result = await client.callTool({ name: "get_vulnerabilities", arguments: {} });
    await client.close();

    const text = result.content.at(0)?.type === "text" ? result.content[0].text : "{}";
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(MAX_TOOL_RESULT_BYTES);
    const body = JSON.parse(text) as {
      truncated?: boolean;
      formatted?: string;
      data?: unknown[];
      total?: number;
    };
    expect(body.truncated).toBe(true);
    expect(body.formatted?.endsWith(TRIMMED_OUTPUT_NOTE)).toBe(true);
    expect(Array.isArray(body.data)).toBe(true);
    expect(body.data?.length).toBe(10);
    expect(body.total).toBe(40);
  });
});
