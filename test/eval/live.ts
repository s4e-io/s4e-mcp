/**
 * Live eval. Runs the read-only sentences against a deployed MCP server.
 * Reads MCP_URL, MCP_TOKEN, MCP_EVAL_ASSET, and MCP_EVAL_ASSET_ID from the
 * environment. MCP_EVAL_AMBIGUOUS and MCP_TOKEN_RESTRICTED are optional.
 * Nothing is stored in the repo. Run with: npm run test:eval:live
 */
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadSentences } from "./check.js";
import { liveEnvFrom, planLiveRun } from "./live-run.js";
import { executeLivePlan, expectedMap } from "./live-exec.js";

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
const expectedById = expectedMap(allSentences);
const { rows, failures, toolCount } = await executeLivePlan({
  url,
  mainToken: process.env.MCP_TOKEN!.trim(),
  restrictedToken,
  plan,
  expectedById,
});

console.log("| id | expected | actual |");
console.log("| --- | --- | --- |");
for (const row of rows) {
  console.log(`| ${row.id} | ${row.expected} | ${row.actual} |`);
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
  `Runner: ${rows.filter((row) => row.actual === "runner").length}`,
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
