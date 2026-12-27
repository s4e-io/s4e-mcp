# S4E.io MCP Server

> 🇹🇷 [Turkish](./README.tr.md)

[MCP (Model Context Protocol)](https://modelcontextprotocol.io) server for the S4E.io cybersecurity platform. Lets Claude Code, Cursor, and other MCP-compatible clients interact with the S4E.io API using natural language.

Runs over HTTP (Streamable transport). Local usage is via Docker.

```
Claude Code / Cursor                     S4E.io
        │                                   ▲
        │  HTTP (Streamable)                │
        │  S4E-API-Token header             │
        ▼                                   │
  s4e-mcp (Hono)  ─────────────►  S4E API
  /mcp  /health                  API mode or fixture mode
```

---

## Tech Stack

| Technology | Description |
|------------|-------------|
| **TypeScript** | ES2022 target, strict mode |
| **Node.js 22** | Runtime |
| **Hono** + `@hono/node-server` | HTTP server framework |
| **@modelcontextprotocol/sdk** | MCP protocol implementation (Streamable HTTP) |
| **Zod v4** | Tool parameter schema validation |
| **dotenv** | Loads `.env` at boot |
| **Docker** | Local run + image build |

---

## 1. Local Setup (Docker)

### Requirements

- Docker Desktop (Mac / Windows) or Docker Engine + Compose v2 (Linux)
- S4E.io API token — [app.s4e.io/api-token](https://app.s4e.io/api-token)

### Steps (Mac / Linux / Windows)

```bash
# 1. Clone the repo
git clone <repo-url> && cd s4e-mcp

# 2. Prepare environment file
cp .env.example .env
# Edit S4E_API_URL and other values as needed

# 3. Start the container
docker compose up --build
```

When the service starts:

```
S4E MCP Server starting...
  Env:     local
  Mode:    api
  API URL: https://api.s4e.io/api
  Listen:  http://0.0.0.0:8000
Registered 127 tools
MCP endpoint: http://0.0.0.0:8000/mcp
```

> **Note:** Inside the container the server listens on port `8000`. Docker Compose exposes port `8787` on the host by default (configurable via `MCP_PORT`).

Quick health check:

```bash
curl http://localhost:8787/health
# → {"status":"ok","env":"local","mode":"api","apiUrl":"...","tools":127}
```

### Platform Notes

**macOS / Windows (Docker Desktop):** To connect to an S4E API running on the host machine, set `S4E_API_URL=http://host.docker.internal:8000/api` in `.env`.

**Linux:** `docker-compose.yml` includes `extra_hosts: - "host.docker.internal:host-gateway"`; Docker 20.10+ resolves this automatically.

### Where Does the Token Come From?

**The server does not store tokens.** Every MCP request must carry the user's own token in the `S4E-API-Token` header. This allows a single server instance to serve multiple users in parallel.

There is no `S4E_API_TOKEN` in the `.env` file.

---

## 2. Production Deploy

Kubernetes / Helm deployment is not managed in this repo; it lives in a separate IaC repository. This repo is for source code and Docker image builds only.

Example image build:

```bash
docker build -t s4e-mcp:1.0.0 .
```

See the IaC repo for deployment details (Helm chart, ingress, environment values).

---

## 3. Connect an MCP Client

Once the server is running (Docker or remote deploy), connect your client using `Streamable HTTP` transport. The server does not store tokens; each client must send its own `S4E-API-Token` in the request header.

> **Where to get a token:** [https://app.s4e.io/api-token](https://app.s4e.io/api-token) — copy your token and replace `<YOUR_TOKEN>` in the configs below. **Do not commit tokens** to a public repo or shared screen.

Local URL for all clients: **`http://localhost:8787/mcp`** (Docker Compose default host port).

### Connect Claude Desktop or Cursor

- Hosted URL pattern: `https://<your-mcp-host>/mcp`
- Required request header on every call: `S4E-API-Token: <YOUR_TOKEN>`

Example config block for clients that support Streamable HTTP directly:

```json
{
  "type": "http",
  "url": "https://<your-mcp-host>/mcp",
  "headers": {
    "S4E-API-Token": "<YOUR_TOKEN>"
  }
}
```

If your client supports only stdio MCP transports, use an `mcp-remote` bridge:

```json
{
  "command": "npx",
  "args": [
    "-y",
    "mcp-remote",
    "https://<your-mcp-host>/mcp",
    "--header",
    "S4E-API-Token: <YOUR_TOKEN>"
  ]
}
```

Local development variant (run MCP on `127.0.0.1` and point it at your API):

```bash
S4E_API_URL=https://<your-s4e-api-host>/api MCP_HOST=127.0.0.1 MCP_PORT=8787 npm run dev
```

Then set the client URL to `http://127.0.0.1:8787/mcp`.

---

### Cursor

`~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project):

Get your token from [app.s4e.io/api-token](https://app.s4e.io/api-token).

```json
{
  "mcpServers": {
    "s4e": {
      "type": "http",
      "url": "http://localhost:8787/mcp",
      "headers": {
        "S4E-API-Token": "<YOUR_TOKEN>"
      }
    }
  }
}
```

Cursor treats the `type` field as optional (it infers transport from `url`), but including it is recommended for consistency.

---

### Claude Desktop

`~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

Get your token from [app.s4e.io/api-token](https://app.s4e.io/api-token).

```json
{
  "mcpServers": {
    "s4e": {
      "type": "http",
      "url": "http://localhost:8787/mcp",
      "headers": {
        "S4E-API-Token": "<YOUR_TOKEN>"
      }
    }
  }
}
```

After saving the config, reload Claude Desktop:
- **Quick reload: `Ctrl+R`** — reloads config and restarts MCP servers.
- **Full restart: `Cmd+Q`** to quit completely, then reopen (closing the window is not enough). Use this if `Ctrl+R` doesn't work or the MCP server still doesn't appear.

---

### Claude Code

**Via CLI (fastest):**

```bash
# Local Docker
claude mcp add --transport http s4e http://localhost:8787/mcp \
  --header "S4E-API-Token: <YOUR_TOKEN>"
```

**Via JSON (`~/.claude.json` or `.mcp.json` in the project):**

Get your token from [app.s4e.io/api-token](https://app.s4e.io/api-token).

```json
{
  "mcpServers": {
    "s4e": {
      "type": "http",
      "url": "http://localhost:8787/mcp",
      "headers": {
        "S4E-API-Token": "<YOUR_TOKEN>"
      }
    }
  }
}
```

`"type": "http"` is **required** in Claude Code — transport is not inferred from `url`.

---

### Test

After adding the client, try simple prompts:
- "Verify my S4E.io token"
- "Show my asset list"
- "Start a full scan for example.com"

If the first request doesn't return `/health` 200 + `tools: 127`, see **Troubleshooting** below.

---

### Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `401 token required` | `S4E-API-Token` header not sent | Check that `headers` is set in your config |
| Tool list not loading | Container not running | `docker compose ps` → should be `running`; is `curl http://127.0.0.1:8787/health` returning 200? |
| "Cannot find module dist/stdio.js" | Old stdio config leftover | Remove old `command: node ... stdio.js` entry from `claude_desktop_config.json`, keep only the HTTP entry |
| Changes not visible in Claude Desktop | Config not reloaded | Try **`Ctrl+R`** first, then **`Cmd+Q`** + reopen |
| Not visible in Cursor | Cache | Restart Cursor or Settings → MCP → s4e → Reload |

---

## 4. Development

### Requirements

- Node.js 22+
- npm

### Setup

```bash
npm install
cp .env.example .env
```

### Dev Server (hot reload)

```bash
npm run dev    # tsx watch src/http.ts
```

Loads `.env` automatically. The server restarts on code changes. Default port is `MCP_PORT` in `.env` (e.g. `8787`).

### Fixture Server Mode

Use fixture mode when you want the real MCP HTTP server without an upstream API.
It accepts any non-empty `S4E-API-Token` and serves responses from `src/fixture/`.

```bash
MCP_FIXTURE=1 npm run dev
```

Safety guard: fixture mode is blocked when `S4E_ENV=production`.

### Build & Production Run

```bash
npm run build      # tsc → dist/
npm start          # node dist/http.js (reads .env)
```

### Type Check

```bash
npm run typecheck  # tsc --noEmit
```

Required in CI. Strict mode is enabled; `any` and implicit `any` are not allowed.

### Docker

```bash
npm run docker:build    # local image build (s4e-mcp:local)
npm run docker:up       # docker compose up --build
npm run docker:down     # docker compose down
```

### Project Structure

```
src/
├── core/                  # API client, config, shared types
│   ├── client.ts          # S4EClient — HTTP client
│   ├── config.ts          # resolveApiConfig (S4E_API_URL required in API mode)
│   ├── types.ts           # API response types, ToolResult helpers
│   └── index.ts           # Barrel export
├── fixture/               # Fixture API client used by tests and MCP_FIXTURE=1
│   └── index.ts
│
├── tools/                 # Domain modules
│   ├── registry.ts        # TOOL_DEFINITIONS — SINGLE SOURCE (127 tools)
│   ├── user/              # Token verify, user info
│   ├── scans/             # Full / light / crawler scan
│   ├── assets/            # Domain, IP, CIDR asset management
│   ├── crawler/           # Crawler settings, URL exclusion
│   ├── reports/           # Vulnerability reporting, export
│   ├── dashboard/         # Security summary, scan history
│   └── help/              # Help system
│
└── http.ts                # Hono + Streamable HTTP MCP transport (SINGLE ENTRY)
```

### Adding a New Tool

All tool definitions live in a single `TOOL_DEFINITIONS` array in `src/tools/registry.ts`. To add a new tool:

1. Write the API function in the domain module (`src/tools/<domain>/`) if needed.
2. Add the tool definition to `registry.ts`:
   ```ts
   {
     name: "my_new_tool",
     description: "Description (visible to the LLM)",
     schema: z.object({
       asset: z.string().describe("Asset name"),
     }),
     handler: async (client, params) => {
       const result = await myApiCall(client, params.asset as string);
       return createToolResult(result);
     },
   }
   ```
3. Run `npm run typecheck`.
4. Restart the server — the new tool is registered automatically.

---

## Environment Variables

| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `S4E_API_URL` | Upstream S4E API URL | **Yes** | — |
| `S4E_ENV` | Environment label (`prod` / `test` / `local`) — logs + `/health` | No | `unknown` |
| `APP_URL` | Web app URL for dashboard links in tool output | No | `https://app.s4e.io` |
| `MCP_HOST` | HTTP server bind address | No | `0.0.0.0` |
| `MCP_PORT` | HTTP server port (`npm run dev` / `node`) | No | `8000` |
| `MCP_DEBUG` | `/mcp` request logging (`1` to enable) | No | off |
| `MCP_FIXTURE` | Start HTTP server in fixture mode (`1`) | No | off |
| `MCP_POLICY_RATE_LIMIT` | `/policy` requests per minute per token (`0` disables; fixture default is off) | No | `60` |

`S4E_API_URL` is required in normal API mode. In fixture mode (`MCP_FIXTURE=1`) it is optional.

> **Docker Compose:** The host port is set by `MCP_PORT` in `.env` (default `8787`). Inside the container the server always listens on port `8000`.

Tokens are **not** stored in env. Every request must include the `S4E-API-Token` header; otherwise `/mcp` returns 401.

---

## Tool contract

Every tool returns one of two shapes. Success keeps the tool's own shape
(`success: true` with `data`, or `{ ok: true, data }` for the resolver tools).
Failure is always a single body with nothing else in it:

```json
{ "ok": false, "code": "ambiguous", "message": "upstream text, unchanged", "candidates": [{ "id": 1001, "name": "alpha.example.test", "type": "domain" }] }
```

`candidates` is present only for `ambiguous`. The codes are:

| Code | Meaning |
|------|---------|
| `ambiguous` | More than one asset matches; ask the user which one |
| `not_found` | No asset, scan, or record matches |
| `forbidden` | The token cannot reach that asset, or its mapped assets are gone (`restricted_empty`) |
| `not_verified` | The asset or feature is not verified or not enabled |
| `invalid_input` | A parameter is missing, malformed, or must not be provided |
| `rate_limited` | Too many requests; slow down |
| `upstream` | Any other failure from the S4E API at https://api.s4e.io |

Tool output is bounded by `MAX_TOOL_RESULT_BYTES` in `src/core/tool-output.ts`
(currently 32768 bytes). Oversized results keep contract fields and keep `data`
with trimmed rows.

## Asset resolution

Tools that name an asset accept a name or a numeric id and resolve it first:

- Exact: the name matches after normalizing case, scheme, `www.`, and a trailing slash.
- Similar: a near miss or a shared prefix returns `ambiguous` with up to 5 candidates.
  A similar match is never chosen automatically, not even a single candidate.
  The caller asks the user and calls again with the chosen name or id.
- Not found: nothing close exists, and the tool returns `not_found`.

`find_assets` exposes the same resolution so a client can check a name before
calling a write tool.

## Asset query language

`query_assets` sends an Asset Manager query string as `q` to `/asset/info/list`.
Fields: `asset`, `description`, `ip`, `tag`, `type`, `source`, `verified`,
`premium`, `private`, `srs`, `created`, `premium_changed`. Operators: `=`, `!=`,
`~`, `!~`, `startsWith`, `endsWith`, `IN`, `NOT IN`, `>`, `>=`, `<`, `<=`, plus
`AND` / `OR` / parentheses. Date shortcuts: `-24h`, `-7d`, `-30d`, `-90d`, `-1w`.
Help topic: `asset:query_language`.

Related write tools (approval required):

- `set_advanced_security` — `/asset/settings/change-premium-status`
- `delete_assets` — `/asset/handler/delete`

## Crawler, threat intelligence, and dashboard reads

- `list_crawled_urls` — `/crawler/list-alls`
- `get_crawler_stats` — monthly URL/unique request totals plus extension surface stats
- `list_threat_intelligence` — `/threatintelligence/list` (passwords never returned; `password_present` only)
- `get_scan_terminal` — `/dashboard/terminal/v2` (includes `cloud_ips` when present)
- `get_monthly_stats` — `/dashboard/get-monthly-total-stats`
- `get_scan_timeline` — `/dashboard/timeline-list` (and active count via `/dashboard/active-timeline`)
- `get_port_changes` — port open/close rows filtered from the same timeline list

## Schedules, cancel, rate limit, emergency stop, mail

Schedules are skip windows (they pause scanning; they do not start scans). Help topic: `scan:schedules`.

- `list_schedules` / `add_schedule` / `update_schedule` / `disable_schedule` — `/scan/schedule/*`
- `cancel_scan` — `/scan/cancel-group-scan` (group scans only; single scans return `not_cancellable`)
- `get_slow_mode` / `set_slow_mode` — `/scan/slow-mode/*` (scan rate limit: at most N automatic scans at a time)
- `get_emergency_stop` / `set_emergency_stop` / `cancel_emergency_stop` — `/scan/emergency-stop/*`
- `send_finding_email` — `/mail-queue/add` (only the addresses in `to`)
- `create_shareable_link` — `/mail-queue/shareable-email/add`
- `send_integration_message` — `/integrate/send` (`slack` or `discord`; `send-email` out of scope)

Every write tool above returns `needs_approval` with `confirm_with: { approval_id }` after
the first call; resend that object alone (or with `confirm`) to execute. Write tools accept
`approval_id` alone; when it is absent the tool's full argument schema applies. The server
stores the original arguments for ten minutes (at most 20 pending per token, 5000 global).
The `approval_id` flow is the recommended form; legacy `confirm: true` with full arguments
still works for compatibility (and skips the store).

## Insights, notifications, crawler extras, branding

- `get_insights_summary`, `get_category_trends`, `get_risk_changes`, `list_ssl_expiry`, `get_inventory_counts`
- `list_notifications` (no mark_read / delete on the public API)
- `update_enrichment_setting`, `remove_included_urls`, `remove_excluded_urls`, `get_auth_session`
- `get_scan_categories_with_count`, `start_verification`
- `get_branding` / `set_branding` (company_name only; logo upload out of scope)
- `list_technology_tags`
- Finding detail: pass `finding` / `finding_id` to `get_vulnerabilities` (calls `/report/single-scan-result`)

## AI analysis

Nine tools wrap the public `/ai-analysis/*` endpoints: `get_ai_analysis_options`, `start_ai_analysis`, `list_ai_analyses`, `get_ai_analysis_status`, `get_ai_analysis_result`, `stop_ai_analysis`, `review_finding_ai`, `plan_static_analysis`, `start_static_analysis`.

- Write tools (`start_ai_analysis`, `stop_ai_analysis`, `review_finding_ai`, `start_static_analysis`) preview first. The card shows the estimated credits and lists `active`, `login` and `consent` as separate rows; they default to false and are never inferred.
- Static analysis never sends a file through the model: the chat client uploads the zip or APK to `/ai-analysis/static/upload` and passes the returned `archive_id` (valid one hour, uploader only, spent by an accepted start).
- The fixture (`MCP_FIXTURE=1`) answers every endpoint; a run moves queued, running, done with each status read, in the shapes s4e-core sends.

## Eval

`npm test` runs the unit tests plus the 359-sentence eval set in fixture mode.
The sentences in `test/eval/sentences.yaml` use placeholders (`{{asset}}`,
`{{asset_id}}`, `{{asset_www}}`, `{{asset_upper}}`, `{{asset_typo}}`,
`{{ambiguous}}`, `{{missing}}`, `{{other_asset}}`, `{{asset_ip}}`, `{{tag}}`,
`{{tag_other}}`, `{{hex}}`, `{{list_600}}`, `{{text_5000}}`) that the fixture
fills from a synthetic catalog, so no real asset name or id is stored in this repo.
Turkish rows can have English twins with `twin_of: <id>`; each twin keeps the same
`expect` contract as its base sentence so language effects can be measured directly.

Live mode runs only the read-only sentences against a deployed server and
never runs a `writes: true` sentence:

```bash
MCP_URL=https://your-mcp-host/mcp MCP_TOKEN=<token> MCP_EVAL_ASSET=<asset-name> MCP_EVAL_ASSET_ID=<asset-id> npm run test:eval:live
```

`MCP_EVAL_ASSET_IP`, `MCP_EVAL_AMBIGUOUS` (a prefix matching two or more
assets), `MCP_EVAL_TAG`, `MCP_EVAL_TAG_OTHER`, and `MCP_TOKEN_RESTRICTED`
(for restricted-token sentences) are optional;
sentences that need a missing value are reported as `skipped`. Each live run
writes `test/eval/last-live-run.md` (gitignored) with the result table, the
matched, mismatched, and skipped counts, the MCP tool count, and the date.

## Secret scanning

CI runs gitleaks on every pull request and on pushes to `development`. The job
downloads the pinned gitleaks release binary, verifies its sha256 against the
release checksums file, and runs `gitleaks detect --source . --no-banner --redact`
over the full git history. It needs no license secret.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/mcp` | MCP Streamable HTTP — endpoint for clients |
| `GET`  | `/health` | Health check — `{ status, env, mode, apiUrl, tools }` |

---

## License

MIT
