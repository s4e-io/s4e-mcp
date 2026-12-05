#!/usr/bin/env node
/**
 * S4E.io MCP Server - HTTP mode (Streamable HTTP, stateful sessions)
 */

import "dotenv/config";

import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

import { Hono } from "hono";
import { cors } from "hono/cors";
import { logger } from "hono/logger";
import { serve, type HttpBindings } from "@hono/node-server";
import { X_ALREADY_SENT } from "@hono/node-server/utils/response/constants";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";

import { S4EClient, resolveApiConfig, warnOnceIfS4eTlsInsecure } from "./core/index.js";
import { checkRequest } from "./core/policy.js";
import { boundToolResult } from "./core/tool-output.js";
import { logToolCall, tokenLogId } from "./core/tool-log.js";
import { FixtureClient } from "./fixture/index.js";
import {
  FIXTURE_APPROVAL_TOKEN_HASH,
} from "./tools/approval-store.js";
import {
  WRITE_TOOL_NAMES,
  resolveWriteApprovalParams,
  runWithApprovalContext,
  withApprovalIdShape,
} from "./tools/approval.js";
import { TOOL_DEFINITIONS } from "./tools/registry.js";

const WRITE_TOOL_SET = new Set<string>(WRITE_TOOL_NAMES);

const DEFAULT_PORT = 8000;

/**
 * Kubernetes injects Docker-link env vars for every Service.
 * This app is deployed as `mcp`, so kubelet sets MCP_PORT=tcp://<clusterIP>:<port>.
 * Number.parseInt("tcp://...") is NaN → @hono/node-server throws options.port NaN.
 */
function resolveListenPort(raw: string | undefined, fallback: number): number {
  const value = raw?.trim();
  if (!value) return fallback;

  const parsed = Number.parseInt(value, 10);
  if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
    return parsed;
  }

  console.warn(
    `Ignoring invalid MCP_PORT="${value}" (expected 0-65535). Falling back to ${fallback}.`
  );
  return fallback;
}

const DEFAULT_HOST = process.env.MCP_HOST?.trim() || "0.0.0.0";
const DEFAULT_RESOLVED_PORT = resolveListenPort(process.env.MCP_PORT, DEFAULT_PORT);
const POLICY_SENTENCE_MAX = 4096;
const POLICY_RATE_LIMIT_DEFAULT = 60;
const POLICY_RATE_WINDOW_MS = 60_000;

type ServerMode = "api" | "fixture";

/** Requests per minute for POST /policy. `0` disables. Fixture mode defaults to disabled. */
export function resolvePolicyRateLimit(mode: ServerMode): number {
  const raw = process.env.MCP_POLICY_RATE_LIMIT?.trim();
  if (raw !== undefined && raw !== "") {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isInteger(parsed) && parsed >= 0) return parsed;
  }
  return mode === "fixture" ? 0 : POLICY_RATE_LIMIT_DEFAULT;
}

/** Gelen /mcp isteklerini ve transport hatalarını görmek için: MCP_DEBUG=1 */
function isMcpDebugEnabled(): boolean {
  const v = process.env.MCP_DEBUG?.trim().toLowerCase();
  if (!v) return false;
  return !["0", "false", "no", "off"].includes(v);
}

function summarizeMcpJsonBody(body: unknown): string {
  if (body == null) return "body=null";
  if (Array.isArray(body)) {
    const methods = body.map((entry) =>
      entry && typeof entry === "object" && "method" in entry && typeof entry.method === "string"
        ? entry.method
        : "?"
    );
    return `batch len=${body.length} methods=[${methods.join(",")}]`;
  }
  if (typeof body === "object") {
    const o = body as Record<string, unknown>;
    if (typeof o.method === "string") {
      const id = "id" in o ? String(JSON.stringify(o.id)) : "?";
      return `jsonrpc method=${o.method} id=${id}`;
    }
    return `keys=[${Object.keys(o).join(",")}]`;
  }
  return "body=<non-object>";
}

function logMcpIncoming(method: string, sessionIdHeader: string | undefined, hasToken: boolean, bodyHint: string) {
  if (!isMcpDebugEnabled()) return;
  const sid = sessionIdHeader?.trim() || "(no Mcp-Session-Id)";
  console.log(
    `[mcp-debug] <-- ${method} /mcp session=${sid} token_header=${hasToken ? "present" : "missing"} ${bodyHint}`
  );
}

function logMcpAfterHandled(outgoing: {
  statusCode: number;
  headersSent: boolean;
  writableFinished: boolean;
}, label: string) {
  if (!isMcpDebugEnabled()) return;
  console.log(
    `[mcp-debug] --> ${label} statusCode=${outgoing.statusCode} headersSent=${outgoing.headersSent} finished=${outgoing.writableFinished}`
  );
}

export interface S4EClientLike {
  request<T>(
    endpoint: string,
    body?: Record<string, unknown>
  ): Promise<{ success: boolean; data?: T; message?: string; error?: string }>;
  requestGet<T>(
    endpoint: string,
    params?: Record<string, unknown>
  ): Promise<{ success: boolean; data?: T; message?: string; error?: string }>;
  requestBinary?(
    endpoint: string,
    body?: Record<string, unknown>
  ): Promise<
    | { kind: "binary"; contentType: string; bytes: Uint8Array; filename?: string }
    | { kind: "json"; response: { success: boolean; data?: unknown; message?: string; error?: string } }
  >;
}

interface Session {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
}

export interface HttpAppDependencies {
  apiConfig?: ReturnType<typeof resolveApiConfig>;
  clientFactory?: (token: string) => S4EClientLike;
  mode?: ServerMode;
}

interface TokenRateState {
  count: number;
  windowResetAt: number;
}

function consumeTokenRateLimit(
  store: Map<string, TokenRateState>,
  tokenHash: string,
  nowMs: number,
  limit: number
): { allowed: true } | { allowed: false; retryAfterSec: number } {
  if (limit <= 0) return { allowed: true };

  const current = store.get(tokenHash);
  if (!current || nowMs >= current.windowResetAt) {
    store.set(tokenHash, {
      count: 1,
      windowResetAt: nowMs + POLICY_RATE_WINDOW_MS,
    });
    return { allowed: true };
  }

  if (current.count >= limit) {
    return {
      allowed: false,
      retryAfterSec: Math.max(1, Math.ceil((current.windowResetAt - nowMs) / 1000)),
    };
  }

  current.count += 1;
  return { allowed: true };
}

/** MCP transport finishes the response on raw `outgoing`; tells @hono/node-server not to write again. */
function mcpAlreadyHandledResponse(): Response {
  return new Response(null, {
    status: 204,
    headers: { [X_ALREADY_SENT]: "1" },
  });
}

function buildServer(
  token: string,
  apiConfig: ReturnType<typeof resolveApiConfig>,
  deps: HttpAppDependencies,
  mode: ServerMode
): McpServer {
  const server = new McpServer({
    name: "s4e-mcp",
    version: "1.0.0",
  });

  const client =
    deps.clientFactory?.(token) ??
    (mode === "fixture"
      ? (new FixtureClient("owner") as unknown as S4EClientLike)
      : new S4EClient({ apiUrl: apiConfig.apiUrl, token }));

  const tokenHash = mode === "fixture" ? FIXTURE_APPROVAL_TOKEN_HASH : tokenLogId(token);

  for (const tool of TOOL_DEFINITIONS) {
    const baseShape = tool.schema.shape || {};
    const isWrite = WRITE_TOOL_SET.has(tool.name);
    const schemaShape = isWrite ? withApprovalIdShape(baseShape) : baseShape;

    server.tool(
      tool.name,
      tool.description,
      schemaShape,
      async (params: Record<string, unknown>) => {
        const startedAt = Date.now();
        return runWithApprovalContext({ tool: tool.name, tokenHash }, async () => {
          const returnDispatchError = (errorBody: {
            ok: false;
            code: string;
            message: string;
            hint?: string;
          }) => {
            const bounded = boundToolResult(errorBody);
            logToolCall({
              tool: tool.name,
              token,
              params,
              result: bounded.body,
              ms: Date.now() - startedAt,
            });
            return bounded.toolResult;
          };

          let handlerParams = params;
          if (isWrite) {
            const hadApprovalId = typeof params.approval_id === "string";
            const resolved = resolveWriteApprovalParams(tool.name, tokenHash, params);
            if (resolved.kind === "error") {
              return returnDispatchError({
                ok: false,
                code: resolved.code,
                message: resolved.message,
                ...(resolved.hint ? { hint: resolved.hint } : {}),
              });
            }
            if (hadApprovalId) {
              // Stored params were already schema-parsed at preview time.
              handlerParams = resolved.params;
            } else {
              const parsed = tool.schema.safeParse(resolved.params);
              if (!parsed.success) {
                const issue = parsed.error.issues[0];
                const path = issue?.path?.length ? issue.path.join(".") : "";
                const message = issue
                  ? path
                    ? `${path}: ${issue.message}`
                    : issue.message
                  : "invalid_input";
                return returnDispatchError({
                  ok: false,
                  code: "invalid_input",
                  message,
                });
              }
              handlerParams = parsed.data as Record<string, unknown>;
            }
          } else if ("approval_id" in handlerParams) {
            // Read tools ignore approval_id; never forward it to the handler.
            const { approval_id: _ignored, ...rest } = handlerParams;
            handlerParams = rest;
          }

          let result: unknown;
          try {
            result = await tool.handler(client as S4EClient, handlerParams);
          } catch (error) {
            logToolCall({
              tool: tool.name,
              token,
              params: handlerParams,
              result: { ok: false, code: "upstream" },
              ms: Date.now() - startedAt,
            });
            throw error;
          }
          const bounded = boundToolResult(result);
          logToolCall({
            tool: tool.name,
            token,
            params: handlerParams,
            result: bounded.body,
            ms: Date.now() - startedAt,
          });
          return bounded.toolResult;
        });
      }
    );
  }

  return server;
}

function resolveServerMode(deps: HttpAppDependencies): ServerMode {
  if (deps.mode) return deps.mode;
  return process.env.MCP_FIXTURE?.trim() === "1" ? "fixture" : "api";
}

function resolveRuntimeConfig(deps: HttpAppDependencies): {
  apiConfig: ReturnType<typeof resolveApiConfig>;
  mode: ServerMode;
} {
  const mode = resolveServerMode(deps);
  const envName = (process.env.S4E_ENV ?? process.env.ENV ?? "unknown").trim().toLowerCase();
  if (mode === "fixture" && envName === "production") {
    throw new Error("MCP_FIXTURE=1 is not allowed when S4E_ENV is production.");
  }
  if (deps.apiConfig) return { apiConfig: deps.apiConfig, mode };
  if (mode === "fixture") {
    return {
      apiConfig: {
        apiUrl: process.env.S4E_API_URL?.trim() || "http://fixture.local/api",
        env: process.env.S4E_ENV?.trim() || process.env.ENV?.trim() || "fixture",
      },
      mode,
    };
  }
  return {
    apiConfig: resolveApiConfig(process.env.S4E_API_URL, process.env.S4E_ENV ?? process.env.ENV),
    mode,
  };
}

export function createHttpApp(deps: HttpAppDependencies = {}) {
  const { apiConfig, mode } = resolveRuntimeConfig(deps);
  const policyRateLimit = resolvePolicyRateLimit(mode);
  const sessions = new Map<string, Session>();
  const policyRateStore = new Map<string, TokenRateState>();
  const app = new Hono<{ Bindings: HttpBindings }>();

  app.use("*", logger());
  // CORS is intentionally open (origin "*"): authentication is the per-request
  // S4E-API-Token header, not cookies, so cross-origin callers get no ambient
  // credentials. If you expose this server publicly, restrict `origin` to your
  // own clients and run it behind a reverse proxy rather than binding it directly.
  app.use("/mcp", cors({
    origin: "*",
    allowMethods: ["POST", "GET", "DELETE", "OPTIONS"],
    allowHeaders: ["Content-Type", "S4E-API-Token", "Mcp-Session-Id"],
    exposeHeaders: ["Mcp-Session-Id"],
  }));

  app.get("/health", (c) =>
    c.json({
      status: "ok",
      env: apiConfig.env,
      mode,
      apiUrl: apiConfig.apiUrl,
      tools: TOOL_DEFINITIONS.length,
      sessions: sessions.size,
    })
  );

  app.post("/policy", async (c) => {
    const token = c.req.header("S4E-API-Token")?.trim();
    if (!token) {
      return c.json(
        { error: "S4E API token required. Pass via S4E-API-Token header." },
        401
      );
    }
    const limited = consumeTokenRateLimit(
      policyRateStore,
      tokenLogId(token),
      Date.now(),
      policyRateLimit
    );
    if (!limited.allowed) {
      c.header("Retry-After", String(limited.retryAfterSec));
      return c.json(
        { error: "Rate limit exceeded. Try again later." },
        429
      );
    }
    const body = await c.req.json().catch(() => null);
    const sentence = typeof body?.sentence === "string" ? body.sentence : "";
    if (!sentence.trim()) {
      return c.json({ error: "sentence must be a non-empty string" }, 400);
    }
    if (sentence.length > POLICY_SENTENCE_MAX) {
      return c.json(
        { error: `sentence must be at most ${POLICY_SENTENCE_MAX} characters` },
        400
      );
    }
    return c.json(checkRequest(sentence));
  });

  app.post("/mcp", async (c) => {
    const tokenRaw = c.req.header("S4E-API-Token");
    const sessionHdr = c.req.header("Mcp-Session-Id");
    const body = await c.req.json().catch(() => null);

    logMcpIncoming(
      "POST",
      sessionHdr,
      Boolean(tokenRaw?.trim()),
      summarizeMcpJsonBody(body)
    );

    if (!tokenRaw?.trim()) {
      return c.json(
        { error: "S4E API token required. Pass via S4E-API-Token header." },
        401
      );
    }

    const token = tokenRaw;
    const sessionId = sessionHdr;

    let session: Session | undefined = sessionId ? sessions.get(sessionId) : undefined;

    if (!session) {
      if (!body || !isInitializeRequest(body)) {
        if (isMcpDebugEnabled()) {
          console.log(
            "[mcp-debug] POST rejected: need Mcp-Session-Id or JSON-RPC initialize as first message"
          );
        }
        return c.json(
          {
            jsonrpc: "2.0",
            error: { code: -32000, message: "No valid session ID provided" },
            id: null,
          },
          400
        );
      }

      const server = buildServer(token, apiConfig, deps, mode);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid) => {
          sessions.set(sid, { transport, server });
        },
      });

      transport.onclose = () => {
        if (transport.sessionId) {
          sessions.delete(transport.sessionId);
        }
      };

      await server.connect(transport);
      session = { transport, server };
      if (isMcpDebugEnabled()) {
        console.log(`[mcp-debug] new MCP session established id=${transport.sessionId ?? "?"}`);
      }
    }

    try {
      await session.transport.handleRequest(c.env.incoming, c.env.outgoing, body);
    } catch (err) {
      console.error("[mcp] transport.handleRequest failed (POST):", err);
      throw err;
    }
    logMcpAfterHandled(c.env.outgoing, "POST");
    return mcpAlreadyHandledResponse();
  });

  app.get("/mcp", async (c) => {
    const sessionId = c.req.header("Mcp-Session-Id");
    logMcpIncoming(
      "GET",
      sessionId,
      Boolean(c.req.header("S4E-API-Token")?.trim()),
      "(no JSON body)"
    );
    const session = sessionId ? sessions.get(sessionId) : undefined;
    if (!session) {
      if (isMcpDebugEnabled()) {
        console.log("[mcp-debug] GET rejected: unknown or missing Mcp-Session-Id");
      }
      return c.json(
        { jsonrpc: "2.0", error: { code: -32000, message: "Invalid or missing session ID" }, id: null },
        400
      );
    }
    try {
      await session.transport.handleRequest(c.env.incoming, c.env.outgoing);
    } catch (err) {
      console.error("[mcp] transport.handleRequest failed (GET):", err);
      throw err;
    }
    logMcpAfterHandled(c.env.outgoing, "GET");
    return mcpAlreadyHandledResponse();
  });

  app.delete("/mcp", async (c) => {
    const sessionId = c.req.header("Mcp-Session-Id");
    logMcpIncoming(
      "DELETE",
      sessionId,
      Boolean(c.req.header("S4E-API-Token")?.trim()),
      "(no JSON body)"
    );
    const session = sessionId ? sessions.get(sessionId) : undefined;
    if (!session) {
      if (isMcpDebugEnabled()) {
        console.log("[mcp-debug] DELETE rejected: unknown or missing Mcp-Session-Id");
      }
      return c.json(
        { jsonrpc: "2.0", error: { code: -32000, message: "Invalid or missing session ID" }, id: null },
        400
      );
    }
    try {
      await session.transport.handleRequest(c.env.incoming, c.env.outgoing);
    } catch (err) {
      console.error("[mcp] transport.handleRequest failed (DELETE):", err);
      throw err;
    }
    logMcpAfterHandled(c.env.outgoing, "DELETE");
    return mcpAlreadyHandledResponse();
  });

  return { app, sessions, apiConfig, mode };
}

export interface StartHttpServerOptions {
  host?: string;
  port?: number;
  deps?: HttpAppDependencies;
}

export function startHttpServer(options: StartHttpServerOptions = {}) {
  const host = options.host ?? DEFAULT_HOST;
  const port = options.port ?? DEFAULT_RESOLVED_PORT;
  const { app, apiConfig, mode } = createHttpApp(options.deps);

  console.log(`S4E MCP Server starting...`);
  console.log(`  Env:     ${apiConfig.env}`);
  console.log(`  Mode:    ${mode}`);
  console.log(`  API URL: ${apiConfig.apiUrl}`);
  console.log(`  Listen:  http://${host}:${port}`);
  if (isMcpDebugEnabled()) {
    console.log(`  MCP debug: request logging ON (MCP_DEBUG=0|false|off to disable)`);
  }
  warnOnceIfS4eTlsInsecure();

  return serve({ fetch: app.fetch, hostname: host, port }, (info) => {
    console.log(`Registered ${TOOL_DEFINITIONS.length} tools`);
    console.log(`MCP endpoint: http://${info.address}:${info.port}/mcp`);
  });
}

const isMainModule =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url) === process.argv[1];

if (isMainModule) {
  startHttpServer();
}
