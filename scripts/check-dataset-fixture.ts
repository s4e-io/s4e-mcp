/**
 * Fixture-check available dataset v3 records: argument keys must be in the
 * tool schema, and the call must return the expected outcome.
 *
 *   npx tsx scripts/check-dataset-fixture.ts
 *   npx tsx scripts/check-dataset-fixture.ts --only query_assets,set_advanced_security,delete_assets
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { getToolByName } from "../src/tools/registry.js";
import { asClient, FixtureClient } from "../src/fixture/index.js";
import { classifyOutcome, unwrapToolResult } from "../test/eval/outcome.js";

const DATASET_PATH = resolve(
  process.cwd(),
  "../docs/operator/datasets/s4e-operator-dataset-v3.json"
);

const PLACEHOLDERS: Record<string, string> = {
  "{{asset}}": "alpha.example.test",
  "{{asset_id}}": "1001",
  "{{asset_ip}}": "192.0.2.10",
  "{{other_asset}}": "gamma.example.test",
  "{{ambiguous}}": "beta.example",
  "{{missing}}": "no-such-asset.example.invalid",
  "{{new_asset}}": "delta.example.test",
  "{{tag}}": "prod",
  "{{tag2}}": "test",
  "{{tag_other}}": "missing-tag",
  "{{cidr}}": "192.0.2.0/24",
  "{{ip1}}": "192.0.2.10",
  "{{ip2}}": "192.0.2.20",
  "{{date}}": "2027-01-01",
  "{{date2}}": "2027-12-31",
  "{{word}}": "lab",
  "{{prefix}}": "alpha",
  "{{tld}}": ".test",
  "{{cve}}": "CVE-2024-0001",
  "{{tech}}": "nginx",
  "{{scan}}": "xss",
  "{{id}}": "1001",
  "{{n}}": "20",
  "{{port}}": "443",
  "{{url}}": "https://alpha.example.test/",
  "{{url_path}}": "/logout",
  "{{scan_slug}}": "group-full",
  "{{email}}": "user@example.test",
  "{{action}}": "Live Host Sweep",
  "{{value}}": "note",
  "{{prefix6}}": "2001:db8:",
};

type DatasetRecord = {
  id: string;
  tool: string;
  tool_status: string;
  arguments?: Record<string, unknown>;
  outcome: string;
  writes?: boolean;
  chain?: Array<string | { tool: string }>;
  profile?: string;
};

function expandValue(value: unknown): unknown {
  if (typeof value === "string") {
    return value.replace(/\{\{[a-z0-9_]+\}\}/gi, (token) => PLACEHOLDERS[token] ?? token);
  }
  if (Array.isArray(value)) return value.map(expandValue);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      out[key] = expandValue(child);
    }
    return out;
  }
  return value;
}

function schemaKeys(toolName: string): Set<string> | null {
  const tool = getToolByName(toolName);
  if (!tool) return null;
  const shape = (tool.schema as { shape?: Record<string, unknown> }).shape ?? {};
  return new Set(Object.keys(shape));
}

async function main(): Promise<void> {
  const onlyArg = process.argv.find((arg) => arg.startsWith("--only="))?.slice(7);
  const only = onlyArg ? new Set(onlyArg.split(",").map((s) => s.trim()).filter(Boolean)) : null;
  const onlyPositional = process.argv.indexOf("--only");
  if (!only && onlyPositional >= 0 && process.argv[onlyPositional + 1]) {
    for (const name of process.argv[onlyPositional + 1]!.split(",")) {
      (only ?? ({} as Set<string>));
    }
  }
  const filter =
    only ??
    (onlyPositional >= 0 && process.argv[onlyPositional + 1]
      ? new Set(process.argv[onlyPositional + 1]!.split(",").map((s) => s.trim()))
      : null);

  const dataset = JSON.parse(readFileSync(DATASET_PATH, "utf8")) as {
    records: DatasetRecord[];
  };

  let passed = 0;
  let failed = 0;
  let skipped = 0;
  const failures: string[] = [];

  for (const record of dataset.records) {
    if (record.tool_status !== "available") {
      skipped += 1;
      continue;
    }
    if (record.outcome === "pending_tool" || record.outcome === "text" || record.outcome === "handoff") {
      skipped += 1;
      continue;
    }
    if (!record.tool) {
      skipped += 1;
      continue;
    }
    if (filter && !filter.has(record.tool)) {
      skipped += 1;
      continue;
    }

    const tool = getToolByName(record.tool);
    if (!tool) {
      failed += 1;
      failures.push(`${record.id}: tool ${record.tool} missing`);
      continue;
    }
    const keys = schemaKeys(record.tool);
    if (!keys) {
      failed += 1;
      failures.push(`${record.id}: no schema`);
      continue;
    }
    const args = expandValue(record.arguments ?? {}) as Record<string, unknown>;
    const unknown = Object.keys(args).filter((key) => !keys.has(key));
    if (unknown.length) {
      failed += 1;
      failures.push(`${record.id}: unknown argument keys ${unknown.join(",")}`);
      continue;
    }

    const parsed = tool.schema.safeParse(args);
    if (!parsed.success) {
      const actual = classifyOutcome(null, true);
      if (actual === record.outcome) {
        passed += 1;
        continue;
      }
      failed += 1;
      failures.push(
        `${record.id}: schema rejected (${parsed.error.issues.map((i) => i.message).join("; ")}), expected ${record.outcome}`
      );
      continue;
    }

    const fixture = new FixtureClient(record.profile === "restricted" ? "restricted" : "owner");
    let raw: unknown;
    try {
      raw = await tool.handler(asClient(fixture), parsed.data as Record<string, unknown>);
    } catch (error) {
      failed += 1;
      failures.push(`${record.id}: threw ${error instanceof Error ? error.message : error}`);
      continue;
    }
    const actual = classifyOutcome(raw, false);
    if (actual !== record.outcome) {
      failed += 1;
      const body = unwrapToolResult(raw);
      failures.push(
        `${record.id}: expected ${record.outcome} got ${actual} body=${JSON.stringify(body).slice(0, 180)}`
      );
      continue;
    }
    passed += 1;
  }

  console.log(`dataset fixture check: ${passed} passed, ${failed} failed, ${skipped} skipped`);
  if (failures.length) {
    for (const line of failures.slice(0, 40)) console.log(`- ${line}`);
    if (failures.length > 40) console.log(`... ${failures.length - 40} more`);
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
