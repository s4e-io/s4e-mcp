/**
 * Live eval. Runs the read-only sentences against a deployed MCP server.
 * Reads MCP_URL and MCP_TOKEN from the environment. Nothing is stored in the repo.
 * Run with: npm run test:eval:live
 */
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { loadSentences } from "./check.js";
import { classifyOutcome } from "./outcome.js";

const url = process.env.MCP_URL?.trim();
const token = process.env.MCP_TOKEN?.trim();

if (!url || !token) {
  console.error("Set MCP_URL and MCP_TOKEN in the environment, then run: npm run test:eval:live");
  process.exit(2);
}

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));
const sentences = loadSentences(sentencesPath).filter((sentence) => !sentence.writes);

const transport = new StreamableHTTPClientTransport(new URL(url), {
  requestInit: { headers: { "S4E-API-Token": token } },
});
const client = new Client({ name: "s4e-mcp-live-eval", version: "1.0.0" });

let failures = 0;
try {
  await client.connect(transport);
  console.log("| id | expected | actual |");
  console.log("| --- | --- | --- |");
  for (const sentence of sentences) {
    let actual: string;
    try {
      const result = await client.callTool({
        name: sentence.expect.tool,
        arguments: sentence.expect.args ?? {},
      });
      actual = classifyOutcome(result, false);
    } catch {
      actual = "error_code";
    }
    if (actual !== sentence.expect.outcome) failures++;
    console.log(`| ${sentence.id} | ${sentence.expect.outcome} | ${actual} |`);
  }
} finally {
  await client.close();
}

if (failures > 0) {
  console.error(`${failures} live eval sentence(s) did not match.`);
  process.exit(1);
}
