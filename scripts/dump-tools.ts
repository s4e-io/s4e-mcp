/**
 * Dump every tool the MCP server advertises (name, description, first description
 * line, JSON schema) exactly as a client sees it via tools/list.
 *
 *   npx tsx scripts/dump-tools.ts [outPath]
 *
 * Starts src/http.ts in fixture mode on a local port, lists tools over
 * Streamable HTTP, writes JSON, stops the server.
 */

import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const PORT = 8793;
const OUT = resolve(process.argv[2] ?? "../data/tools-dump.json");

function firstLine(text: string): string {
  for (const line of text.split("\n")) {
    const stripped = line.trim();
    if (stripped) return stripped;
  }
  return "";
}

async function waitForHealth(url: string, attempts = 60): Promise<void> {
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`server did not become healthy at ${url}`);
}

async function main(): Promise<void> {
  const server = spawn("npx", ["tsx", "src/http.ts"], {
    env: { ...process.env, MCP_FIXTURE: "1", MCP_PORT: String(PORT), MCP_HOST: "127.0.0.1" },
    stdio: ["ignore", "ignore", "inherit"],
  });
  try {
    await waitForHealth(`http://127.0.0.1:${PORT}/health`);
    const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${PORT}/mcp`), {
      requestInit: { headers: { "S4E-API-Token": "fixture-local-token" } },
    });
    const client = new Client({ name: "dump-tools", version: "1.0.0" });
    await client.connect(transport);
    const tools: Array<Record<string, unknown>> = [];
    let cursor: string | undefined;
    do {
      const page = await client.listTools(cursor ? { cursor } : undefined);
      for (const tool of page.tools) {
        const description = tool.description ?? "";
        tools.push({
          name: tool.name,
          description,
          first_line: firstLine(description),
          inputSchema: tool.inputSchema,
        });
      }
      cursor = page.nextCursor;
    } while (cursor);
    await client.close();
    writeFileSync(OUT, JSON.stringify(tools, null, 2) + "\n");
    console.log(`wrote ${tools.length} tools to ${OUT}`);
  } finally {
    server.kill("SIGTERM");
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
