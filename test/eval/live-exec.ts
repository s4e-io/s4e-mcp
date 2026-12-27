import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { EvalOutcome, EvalSentence } from "./check.js";
import type { LivePlan } from "./live-run.js";
import { classifyOutcome } from "./outcome.js";

const MAX_INPUT_LENGTH = 2048;

export type LiveActual = EvalOutcome | "pending" | "skipped" | "declined" | "runner";

export interface LiveRow {
  id: string;
  expected: EvalOutcome;
  actual: LiveActual;
}

export interface ExecuteLivePlanOptions {
  url: string;
  mainToken: string;
  restrictedToken?: string;
  plan: LivePlan;
  expectedById: Map<string, EvalOutcome>;
}

export interface ExecuteLivePlanResult {
  rows: LiveRow[];
  failures: number;
  toolCount: number;
}

async function connect(url: string, token: string): Promise<Client> {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { "S4E-API-Token": token } },
  });
  const client = new Client({ name: "s4e-mcp-live-eval", version: "1.0.0" });
  await client.connect(transport);
  return client;
}

function pushUnique(rows: LiveRow[], seen: Set<string>, row: LiveRow): void {
  if (seen.has(row.id)) {
    throw new Error(`duplicate live eval row id: ${row.id}`);
  }
  seen.add(row.id);
  rows.push(row);
}

function expectedFor(expectedById: Map<string, EvalOutcome>, id: string): EvalOutcome {
  const expected = expectedById.get(id);
  if (!expected) throw new Error(`missing expected outcome for sentence id ${id}`);
  return expected === "text" ? "runner" : expected;
}

export async function executeLivePlan(options: ExecuteLivePlanOptions): Promise<ExecuteLivePlanResult> {
  const clients = new Map<string, Client>();
  const rows: LiveRow[] = [];
  const seen = new Set<string>();
  let failures = 0;
  let toolCount = 0;

  try {
    const main = await connect(options.url, options.mainToken);
    clients.set("main", main);
    toolCount = (await main.listTools()).tools.length;

    const addRow = (id: string, actual: LiveActual) => {
      const row = { id, expected: expectedFor(options.expectedById, id), actual };
      if (row.actual !== row.expected) failures++;
      pushUnique(rows, seen, row);
    };

    for (const id of options.plan.skipped) addRow(id, "skipped");
    for (const id of options.plan.pending) addRow(id, "pending");
    for (const id of options.plan.declined) addRow(id, "declined");
    for (const id of options.plan.runner) addRow(id, "runner");

    for (const { sentence, restricted } of options.plan.runnable) {
      if (sentence.sentence.length > MAX_INPUT_LENGTH) {
        addRow(sentence.id, "runner");
        continue;
      }

      const key = restricted ? "restricted" : "main";
      if (!clients.has(key)) {
        if (!options.restrictedToken) {
          throw new Error("restricted sentence planned without a restricted token");
        }
        clients.set(key, await connect(options.url, options.restrictedToken));
      }

      let actual: LiveActual;
      try {
        const result = await clients.get(key)!.callTool({
          name: sentence.expect.tool as string,
          arguments: sentence.expect.run_args ?? sentence.expect.args ?? {},
        });
        actual = classifyOutcome(result, false);
      } catch {
        actual = "error_code";
      }
      addRow(sentence.id, actual);
    }
  } finally {
    for (const client of clients.values()) await client.close();
  }

  return { rows, failures, toolCount };
}

export function expectedMap(sentences: EvalSentence[]): Map<string, EvalOutcome> {
  return new Map(
    sentences.map((row) => [row.id, row.expect.outcome === "text" ? "runner" : row.expect.outcome])
  );
}
