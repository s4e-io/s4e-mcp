/**
 * Live eval. Runs the read-only sentences against a deployed MCP server.
 * Reads MCP_URL, MCP_TOKEN, MCP_EVAL_ASSET, and MCP_EVAL_ASSET_ID from the
 * environment. MCP_EVAL_AMBIGUOUS and MCP_TOKEN_RESTRICTED are optional.
 * Nothing is stored in the repo. Run with: npm run test:eval:live
 */
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { loadSentences } from "./check.js";
import { liveEnvFrom, planLiveRun } from "./live-run.js";
import { classifyOutcome } from "./outcome.js";

const REQUIRED = ["MCP_URL", "MCP_TOKEN", "MCP_EVAL_ASSET", "MCP_EVAL_ASSET_ID"] as const;
const missing = REQUIRED.filter((name) => !process.env[name]?.trim());
if (missing.length > 0) {
  console.error(
    `Missing required environment variables: ${missing.join(", ")}. ` +
      "Set MCP_URL, MCP_TOKEN, MCP_EVAL_ASSET, and MCP_EVAL_ASSET_ID, then run: npm run test:eval:live"
  );
  process.exit(2);
}

const url = process.env.MCP_URL!.trim();
const restrictedToken = process.env.MCP_TOKEN_RESTRICTED?.trim() || undefined;

const sentencesPath = fileURLToPath(new URL("./sentences.yaml", import.meta.url));
const plan = planLiveRun(
  loadSentences(sentencesPath),
  liveEnvFrom(process.env),
  Boolean(restrictedToken)
);

async function connect(token: string): Promise<Client> {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { "S4E-API-Token": token } },
  });
  const client = new Client({ name: "s4e-mcp-live-eval", version: "1.0.0" });
  await client.connect(transport);
  return client;
}

const clients = new Map<string, Client>();
let failures = 0;
try {
  console.log("| id | expected | actual |");
  console.log("| --- | --- | --- |");
  for (const skippedId of plan.skipped) {
    console.log(`| ${skippedId} | (see sentences.yaml) | skipped |`);
  }
  for (const { sentence, restricted } of plan.runnable) {
    const key = restricted ? "restricted" : "main";
    if (!clients.has(key)) {
      clients.set(key, await connect(restricted ? restrictedToken! : process.env.MCP_TOKEN!.trim()));
    }
    let actual: string;
    try {
      const result = await clients.get(key)!.callTool({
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
  for (const client of clients.values()) await client.close();
}

console.log(`Skipped: ${plan.skipped.length}`);
if (failures > 0) {
  console.error(`${failures} live eval sentence(s) did not match.`);
  process.exit(1);
}
