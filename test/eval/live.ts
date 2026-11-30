/**
 * Live eval. Runs the read-only sentences against a deployed MCP server.
 * Reads MCP_URL, MCP_TOKEN, MCP_EVAL_ASSET, and MCP_EVAL_ASSET_ID from the
 * environment. MCP_EVAL_AMBIGUOUS and MCP_TOKEN_RESTRICTED are optional.
 * Nothing is stored in the repo. Run with: npm run test:eval:live
 */
import { writeFileSync } from "node:fs";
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
const allSentences = loadSentences(sentencesPath);
const plan = planLiveRun(allSentences, liveEnvFrom(process.env), Boolean(restrictedToken));
const expectedById = new Map(allSentences.map((row) => [row.id, row.expect.outcome]));

async function connect(token: string): Promise<Client> {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { "S4E-API-Token": token } },
  });
  const client = new Client({ name: "s4e-mcp-live-eval", version: "1.0.0" });
  await client.connect(transport);
  return client;
}

const clients = new Map<string, Client>();
const rows: { id: string; expected: string; actual: string }[] = [];
let failures = 0;
let toolCount = 0;
try {
  const main = await connect(process.env.MCP_TOKEN!.trim());
  clients.set("main", main);
  toolCount = (await main.listTools()).tools.length;

  console.log("| id | expected | actual |");
  console.log("| --- | --- | --- |");
  for (const skippedId of plan.skipped) {
    const row = { id: skippedId, expected: expectedById.get(skippedId) ?? "?", actual: "skipped" };
    rows.push(row);
    console.log(`| ${row.id} | ${row.expected} | ${row.actual} |`);
  }
  for (const pendingId of plan.pending) {
    const row = { id: pendingId, expected: expectedById.get(pendingId) ?? "?", actual: "pending" };
    rows.push(row);
    console.log(`| ${row.id} | ${row.expected} | ${row.actual} |`);
  }
  for (const declinedId of plan.declined) {
    const row = { id: declinedId, expected: expectedById.get(declinedId) ?? "?", actual: "declined" };
    rows.push(row);
    console.log(`| ${row.id} | ${row.expected} | ${row.actual} |`);
  }
  for (const { sentence, restricted } of plan.runnable) {
    const key = restricted ? "restricted" : "main";
    if (!clients.has(key)) {
      clients.set(key, await connect(restrictedToken!));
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
    rows.push({ id: sentence.id, expected: sentence.expect.outcome, actual });
    console.log(`| ${sentence.id} | ${sentence.expect.outcome} | ${actual} |`);
  }
} finally {
  for (const client of clients.values()) await client.close();
}

const matched = rows.filter((row) => row.actual === row.expected).length;
const reportPath = fileURLToPath(new URL("./last-live-run.md", import.meta.url));
const report = [
  "# Live eval run",
  "",
  `Date: ${new Date().toISOString()}`,
  `MCP tools: ${toolCount}`,
  `Sentences: ${rows.length}`,
  `Matched: ${matched}`,
  `Mismatched: ${failures}`,
  `Skipped: ${plan.skipped.length}`,
  `Pending: ${plan.pending.length}`,
  "",
  "| id | expected | actual |",
  "| --- | --- | --- |",
  ...rows.map((row) => `| ${row.id} | ${row.expected} | ${row.actual} |`),
  "",
].join("\n");
writeFileSync(reportPath, report);

console.log(`Skipped: ${plan.skipped.length}`);
console.log(`Live eval report written to ${reportPath}`);
if (failures > 0) {
  console.error(`${failures} live eval sentence(s) did not match.`);
  process.exit(1);
}
