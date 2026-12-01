import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startHttpServer } from "../src/http.js";

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

describe("POST /policy rate limit", () => {
  let server: Server | undefined;
  let baseUrl = "";

  beforeAll(async () => {
    server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
      deps: {
        apiConfig: { apiUrl: "http://fixture.local/api", env: "test" },
      },
    }) as unknown as Server;
    await new Promise<void>((resolve) => server!.on("listening", resolve));
    const address = server!.address() as AddressInfo | null;
    if (!address) throw new Error("server did not bind");
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    if (!server) return;
    await closeServer(server);
  });

  it("allows 60 requests per minute per token hash", async () => {
    for (let i = 0; i < 60; i += 1) {
      const response = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "S4E-API-Token": "token-a",
        },
        body: JSON.stringify({ sentence: "list my assets" }),
      });
      expect(response.status).toBe(200);
    }

    const limited = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "S4E-API-Token": "token-a",
      },
      body: JSON.stringify({ sentence: "list my assets" }),
    });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toMatch(/^\d+$/);

    const otherToken = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "S4E-API-Token": "token-b",
      },
      body: JSON.stringify({ sentence: "list my assets" }),
    });
    expect(otherToken.status).toBe(200);
  });
});
