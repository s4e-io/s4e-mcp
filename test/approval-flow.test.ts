import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { startHttpServer } from "../src/http.js";
import { asClient, FixtureClient, FIXTURE_EVAL_ENV } from "../src/fixture/index.js";
import {
  FIXTURE_APPROVAL_TOKEN_HASH,
  clearApprovalStore,
  resetApprovalNow,
  setApprovalNow,
} from "../src/tools/approval-store.js";
import {
  resolveWriteApprovalParams,
  runWithApprovalContext,
} from "../src/tools/approval.js";
import { getToolByName } from "../src/tools/registry.js";
import { unwrapToolResult } from "./eval/outcome.js";

const asset = FIXTURE_EVAL_ENV.asset!;
const SECRET = "approval-flow-secret-token-xyz";

const originalEnv = {
  MCP_FIXTURE: process.env.MCP_FIXTURE,
  S4E_ENV: process.env.S4E_ENV,
  MCP_APPROVAL_TTL_MS: process.env.MCP_APPROVAL_TTL_MS,
};

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

afterEach(() => {
  clearApprovalStore();
  resetApprovalNow();
  process.env.MCP_FIXTURE = originalEnv.MCP_FIXTURE;
  process.env.S4E_ENV = originalEnv.S4E_ENV;
  if (originalEnv.MCP_APPROVAL_TTL_MS === undefined) {
    delete process.env.MCP_APPROVAL_TTL_MS;
  } else {
    process.env.MCP_APPROVAL_TTL_MS = originalEnv.MCP_APPROVAL_TTL_MS;
  }
});

describe("approval-flow", () => {
  it("confirm_with carries only approval_id and never the literal secret", async () => {
    const tool = getToolByName("scan_http_request")!;
    const bodyText = `password=${SECRET}`;
    const preview = unwrapToolResult(
      await runWithApprovalContext(
        { tool: "scan_http_request", tokenHash: FIXTURE_APPROVAL_TOKEN_HASH },
        () =>
          tool.handler(
            asClient(new FixtureClient()),
            tool.schema.parse({
              scan_slug: "xss",
              url: `https://${asset}/login`,
              method: "POST",
              headers: { Authorization: `Bearer ${SECRET}` },
              body: bodyText,
            })
          )
      )
    );

    expect(preview).toMatchObject({
      ok: false,
      code: "needs_approval",
      confirm_with: { approval_id: expect.any(String) },
      expires_in_seconds: 600,
    });
    expect(Object.keys((preview as { confirm_with: object }).confirm_with)).toEqual([
      "approval_id",
    ]);
    const blob = JSON.stringify(preview);
    expect(blob).not.toContain(SECRET);
    expect(blob).not.toContain(bodyText);
  });

  it("resolves approval_id once; second use is approval_expired", async () => {
    const tool = getToolByName("add_assets")!;
    const preview = unwrapToolResult(
      await runWithApprovalContext(
        { tool: "add_assets", tokenHash: FIXTURE_APPROVAL_TOKEN_HASH },
        () =>
          tool.handler(
            asClient(new FixtureClient()),
            tool.schema.parse({ assets: [asset] })
          )
      )
    );
    const approvalId = (preview as { confirm_with: { approval_id: string } }).confirm_with
      .approval_id;

    const first = resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
      approval_id: approvalId,
    });
    expect(first.kind).toBe("pass");
    if (first.kind !== "pass") return;
    expect(first.params.confirm).toBe(true);
    expect(first.params.assets).toEqual([asset]);

    const second = resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
      approval_id: approvalId,
    });
    expect(second).toMatchObject({
      kind: "error",
      code: "approval_expired",
      hint: "repeat the request to get a new preview",
    });
  });

  it("maps TTL expiry, tool mismatch, and token mismatch to approval_expired", async () => {
    process.env.MCP_APPROVAL_TTL_MS = "1000";
    let now = 5_000_000;
    setApprovalNow(() => now);

    const tool = getToolByName("add_assets")!;
    const preview = unwrapToolResult(
      await runWithApprovalContext(
        { tool: "add_assets", tokenHash: FIXTURE_APPROVAL_TOKEN_HASH },
        () =>
          tool.handler(
            asClient(new FixtureClient()),
            tool.schema.parse({ assets: [asset] })
          )
      )
    );
    const approvalId = (preview as { confirm_with: { approval_id: string } }).confirm_with
      .approval_id;

    now += 1001;
    expect(
      resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
        approval_id: approvalId,
      })
    ).toMatchObject({ kind: "error", code: "approval_expired" });

    resetApprovalNow();
    const preview2 = unwrapToolResult(
      await runWithApprovalContext(
        { tool: "add_assets", tokenHash: FIXTURE_APPROVAL_TOKEN_HASH },
        () =>
          tool.handler(
            asClient(new FixtureClient()),
            tool.schema.parse({ assets: [asset] })
          )
      )
    );
    const id2 = (preview2 as { confirm_with: { approval_id: string } }).confirm_with.approval_id;
    expect(
      resolveWriteApprovalParams("delete_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
        approval_id: id2,
      })
    ).toMatchObject({ kind: "error", code: "approval_expired" });

    const preview3 = unwrapToolResult(
      await runWithApprovalContext(
        { tool: "add_assets", tokenHash: FIXTURE_APPROVAL_TOKEN_HASH },
        () =>
          tool.handler(
            asClient(new FixtureClient()),
            tool.schema.parse({ assets: [asset] })
          )
      )
    );
    const id3 = (preview3 as { confirm_with: { approval_id: string } }).confirm_with.approval_id;
    expect(
      resolveWriteApprovalParams("add_assets", "other-hash", { approval_id: id3 })
    ).toMatchObject({ kind: "error", code: "approval_expired" });
  });

  it("rejects approval_id plus extra args as invalid_input", () => {
    expect(
      resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
        approval_id: "00000000-0000-4000-8000-000000000001",
        assets: [asset],
      })
    ).toEqual({
      kind: "error",
      code: "invalid_input",
      message: "send approval_id alone",
    });
  });

  it("keeps legacy confirm: true with full arguments", async () => {
    const tool = getToolByName("add_assets")!;
    const body = unwrapToolResult(
      await tool.handler(
        asClient(new FixtureClient()),
        tool.schema.parse({ assets: [asset], confirm: true })
      )
    );
    expect(body.code).not.toBe("needs_approval");
    expect(body.success).toBe(true);
  });

  it("ignores approval_id on a read tool over HTTP", async () => {
    process.env.MCP_FIXTURE = "1";
    process.env.S4E_ENV = "development";
    delete process.env.S4E_API_URL;

    const server = startHttpServer({
      host: "127.0.0.1",
      port: 0,
    }) as unknown as Server;
    await new Promise<void>((resolve) => server.on("listening", resolve));
    const address = server.address() as AddressInfo;
    const baseMcp = `http://127.0.0.1:${address.port}/mcp`;

    try {
      const transport = new StreamableHTTPClientTransport(new URL(baseMcp), {
        requestInit: { headers: { "S4E-API-Token": "any-non-empty-token" } },
      });
      const client = new Client({ name: "approval-flow-test", version: "1.0.0" });
      await client.connect(transport);
      const toolResult = await client.callTool({
        name: "find_assets",
        arguments: {
          query: asset,
          approval_id: "00000000-0000-4000-8000-000000000099",
        },
      });
      await client.close();
      const text =
        toolResult.content.at(0)?.type === "text" ? toolResult.content[0].text : "{}";
      const body = JSON.parse(text) as { ok?: boolean; code?: string };
      expect(body.ok).toBe(true);
      expect(body.code).toBeUndefined();
    } finally {
      await closeServer(server);
    }
  });
});
