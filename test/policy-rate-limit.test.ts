import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { resolvePolicyRateLimit, startHttpServer } from "../src/http.js";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

async function postPolicy(baseUrl: string, token: string): Promise<Response> {
  return fetch(`${baseUrl}/policy`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "S4E-API-Token": token,
    },
    body: JSON.stringify({ sentence: "list my assets" }),
  });
}

describe("resolvePolicyRateLimit", () => {
  const original = process.env.MCP_POLICY_RATE_LIMIT;

  afterEach(() => {
    if (original === undefined) delete process.env.MCP_POLICY_RATE_LIMIT;
    else process.env.MCP_POLICY_RATE_LIMIT = original;
  });

  it("defaults to 60 in api mode and 0 in fixture mode", () => {
    delete process.env.MCP_POLICY_RATE_LIMIT;
    expect(resolvePolicyRateLimit("api")).toBe(60);
    expect(resolvePolicyRateLimit("fixture")).toBe(0);
  });

  it("honours MCP_POLICY_RATE_LIMIT including 0", () => {
    process.env.MCP_POLICY_RATE_LIMIT = "3";
    expect(resolvePolicyRateLimit("api")).toBe(3);
    expect(resolvePolicyRateLimit("fixture")).toBe(3);
    process.env.MCP_POLICY_RATE_LIMIT = "0";
    expect(resolvePolicyRateLimit("api")).toBe(0);
  });
});

describe("POST /policy rate limit", () => {
  let server: Server | undefined;
  let baseUrl = "";
  const originalLimit = process.env.MCP_POLICY_RATE_LIMIT;

  beforeAll(async () => {
    delete process.env.MCP_POLICY_RATE_LIMIT;
    server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        mode: "api",
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server!.on("listening", resolve));
    const address = server!.address() as AddressInfo | null;
    if (!address) throw new Error("server did not bind");
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    if (originalLimit === undefined) delete process.env.MCP_POLICY_RATE_LIMIT;
    else process.env.MCP_POLICY_RATE_LIMIT = originalLimit;
    if (!server) return;
    await closeServer(server);
  });

  it("allows 60 requests per minute per token hash", async () => {
    for (let i = 0; i < 60; i += 1) {
      const response = await postPolicy(baseUrl, "token-a");
      expect(response.status).toBe(200);
    }

    const limited = await postPolicy(baseUrl, "token-a");
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toMatch(/^\d+$/);

    const otherToken = await postPolicy(baseUrl, "token-b");
    expect(otherToken.status).toBe(200);
  });
});

describe("POST /policy rate limit disabled", () => {
  const originalLimit = process.env.MCP_POLICY_RATE_LIMIT;

  afterEach(() => {
    if (originalLimit === undefined) delete process.env.MCP_POLICY_RATE_LIMIT;
    else process.env.MCP_POLICY_RATE_LIMIT = originalLimit;
  });

  it("MCP_POLICY_RATE_LIMIT=0 disables the limit", async () => {
    process.env.MCP_POLICY_RATE_LIMIT = "0";
    const server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        mode: "api",
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server.on("listening", resolve));
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;
    try {
      for (let i = 0; i < 65; i += 1) {
        const response = await postPolicy(baseUrl, "token-unlimited");
        expect(response.status).toBe(200);
      }
    } finally {
      await closeServer(server);
    }
  });

  it("fixture mode defaults to disabled", async () => {
    delete process.env.MCP_POLICY_RATE_LIMIT;
    const server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
        mode: "fixture",
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server.on("listening", resolve));
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;
    try {
      for (let i = 0; i < 65; i += 1) {
        const response = await postPolicy(baseUrl, "token-fixture");
        expect(response.status).toBe(200);
      }
    } finally {
      await closeServer(server);
    }
  });
});
