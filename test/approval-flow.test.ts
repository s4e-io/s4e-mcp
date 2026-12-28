import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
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
  WRITE_TOOL_NAMES,
  resolveWriteApprovalParams,
  runWithApprovalContext,
  withApprovalIdShape,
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

async function startFixtureMcpClient(): Promise<{
  client: Client;
  close: () => Promise<void>;
}> {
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

  const transport = new StreamableHTTPClientTransport(new URL(baseMcp), {
    requestInit: { headers: { "S4E-API-Token": "any-non-empty-token" } },
  });
  const client = new Client({ name: "approval-flow-test", version: "1.0.0" });
  await client.connect(transport);

  return {
    client,
    close: async () => {
      await client.close();
      await closeServer(server);
    },
  };
}

async function callToolJson(
  client: Client,
  name: string,
  args: Record<string, unknown>
): Promise<Record<string, unknown>> {
  try {
    const toolResult = await client.callTool({ name, arguments: args });
    const text =
      toolResult.content.at(0)?.type === "text" ? toolResult.content[0].text : "{}";
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      return { ok: false, message: text, isError: toolResult.isError === true };
    }
  } catch (error) {
    return {
      ok: false,
      message: error instanceof Error ? error.message : String(error),
      isError: true,
    };
  }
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
  it("relaxed shape parse of approval_id alone adds no extra defined keys", () => {
    const approvalId = "00000000-0000-4000-8000-0000000000aa";
    expect(WRITE_TOOL_NAMES).toHaveLength(51);
    for (const name of WRITE_TOOL_NAMES) {
      const tool = getToolByName(name);
      expect(tool, name).toBeDefined();
      const parsed = z.object(withApprovalIdShape(tool!.schema.shape)).parse({
        approval_id: approvalId,
      }) as Record<string, unknown>;
      const extra = Object.keys(parsed).filter(
        (key) =>
          key !== "approval_id" &&
          key !== "confirm" &&
          parsed[key] !== undefined
      );
      expect(extra, name).toEqual([]);
      expect(parsed.approval_id).toBe(approvalId);
    }
  });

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
    const { client, close } = await startFixtureMcpClient();
    try {
      const body = await callToolJson(client, "find_assets", {
        query: asset,
        approval_id: "00000000-0000-4000-8000-000000000099",
      });
      expect(body.ok).toBe(true);
      expect(body.code).toBeUndefined();
    } finally {
      await close();
    }
  });

  it("read-tool handler never receives approval_id in params", async () => {
    const tool = getToolByName("find_assets")!;
    const original = tool.handler;
    let seen: Record<string, unknown> | undefined;
    tool.handler = async (client, params) => {
      seen = { ...params };
      return original(client, params);
    };
    const { client, close } = await startFixtureMcpClient();
    try {
      await callToolJson(client, "find_assets", {
        query: asset,
        approval_id: "00000000-0000-4000-8000-000000000099",
      });
      expect(seen).toBeDefined();
      expect(seen).not.toHaveProperty("approval_id");
      expect(seen?.query).toBe(asset);
    } finally {
      tool.handler = original;
      await close();
    }
  });

  it("unknown, expired, and mismatch approval errors are byte-identical", async () => {
    process.env.MCP_APPROVAL_TTL_MS = "1000";
    let now = 8_000_000;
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

    const unknown = resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
      approval_id: "00000000-0000-4000-8000-0000000000ff",
    });
    now += 1001;
    const expired = resolveWriteApprovalParams("add_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
      approval_id: approvalId,
    });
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
    const mismatch = resolveWriteApprovalParams("delete_assets", FIXTURE_APPROVAL_TOKEN_HASH, {
      approval_id: id2,
    });

    expect(JSON.stringify(unknown)).toBe(JSON.stringify(expired));
    expect(JSON.stringify(unknown)).toBe(JSON.stringify(mismatch));
    expect(unknown).toMatchObject({
      kind: "error",
      code: "approval_expired",
      message: "approval_expired",
      hint: "repeat the request to get a new preview",
    });
  });
});

describe("approval-flow HTTP", () => {
  async function previewAndConfirm(
    client: Client,
    toolName: string,
    previewArgs: Record<string, unknown>
  ) {
    const preview = await callToolJson(client, toolName, previewArgs);
    expect(preview).toMatchObject({
      ok: false,
      code: "needs_approval",
      confirm_with: { approval_id: expect.any(String) },
    });
    const approvalId = (preview.confirm_with as { approval_id: string }).approval_id;
    return { preview, approvalId };
  }

  it("add_assets: approval_id alone executes; second use is approval_expired", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const { approvalId } = await previewAndConfirm(client, "add_assets", {
        assets: [asset],
      });

      const confirmed = await callToolJson(client, "add_assets", {
        approval_id: approvalId,
      });
      expect(confirmed.code).not.toBe("needs_approval");
      expect(confirmed.isError).toBeUndefined();
      expect(confirmed.success === true || confirmed.ok === true || confirmed.ok === false).toBe(
        true
      );

      const again = await callToolJson(client, "add_assets", {
        approval_id: approvalId,
      });
      expect(again).toMatchObject({
        ok: false,
        code: "approval_expired",
        hint: "repeat the request to get a new preview",
      });
    } finally {
      await close();
    }
  });

  it("scan_http_request: approval_id alone executes stored call", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const { approvalId } = await previewAndConfirm(client, "scan_http_request", {
        scan_slug: "xss",
        url: `https://${asset}/login`,
        method: "GET",
        headers: { Accept: "text/html" },
      });

      const confirmed = await callToolJson(client, "scan_http_request", {
        approval_id: approvalId,
      });
      expect(confirmed.code).not.toBe("needs_approval");
      expect(confirmed.code).not.toBe("invalid_input");
      expect(confirmed.code).not.toBe("approval_expired");

      const again = await callToolJson(client, "scan_http_request", {
        approval_id: approvalId,
      });
      expect(again).toMatchObject({
        ok: false,
        code: "approval_expired",
      });
    } finally {
      await close();
    }
  });

  it("create_ai_scan: approval_id alone executes stored call", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const { approvalId } = await previewAndConfirm(client, "create_ai_scan", {
        description: "Detect exposed backup.zip files on web roots",
      });

      const confirmed = await callToolJson(client, "create_ai_scan", {
        approval_id: approvalId,
      });
      expect(confirmed.code).not.toBe("needs_approval");
      expect(confirmed.code).not.toBe("invalid_input");
      expect(confirmed.code).not.toBe("approval_expired");

      const again = await callToolJson(client, "create_ai_scan", {
        approval_id: approvalId,
      });
      expect(again).toMatchObject({
        ok: false,
        code: "approval_expired",
      });
    } finally {
      await close();
    }
  });

  it("add_assets: approval_id plus extra args is invalid_input", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const { approvalId } = await previewAndConfirm(client, "add_assets", {
        assets: [asset],
      });
      const body = await callToolJson(client, "add_assets", {
        approval_id: approvalId,
        assets: [asset],
      });
      expect(body).toMatchObject({
        ok: false,
        code: "invalid_input",
        message: "send approval_id alone",
      });
    } finally {
      await close();
    }
  });

  it("legacy missing required field returns invalid_input tool result not -32602", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const body = await callToolJson(client, "add_assets", {});
      expect(body).toMatchObject({ ok: false, code: "invalid_input" });
      expect(String(body.message)).toMatch(/assets/i);
      expect(body.isError).toBeUndefined();
      expect(String(body.message)).not.toMatch(/-32602/);
    } finally {
      await close();
    }
  });

  it("legacy confirm: true with full arguments still executes", async () => {
    const { client, close } = await startFixtureMcpClient();
    try {
      const body = await callToolJson(client, "add_assets", {
        assets: [asset],
        confirm: true,
      });
      expect(body.code).not.toBe("needs_approval");
      expect(body.success).toBe(true);
    } finally {
      await close();
    }
  });
});
