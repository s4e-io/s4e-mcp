import { createHash, randomUUID } from "node:crypto";
import type { S4EClient } from "../core/client.js";
import { evaluateAssetQuery, type FixtureAssetRow } from "./asset-query.js";
import { FIXTURE_ACTION_CATALOG } from "./action-catalog.js";

const NOW_SEC = Math.floor(Date.now() / 1000);

const ASSETS: FixtureAssetRow[] = [
  {
    id: 1001,
    asset: "alpha.example.test",
    asset_type: "domain",
    if_verified: true,
    if_premium: true,
    if_local: false,
    if_srs: false,
    description: "primary site",
    created_at: NOW_SEC - 86400 * 40,
    premium_changed_at: NOW_SEC - 86400 * 3,
    source: "manuel",
    ips: ["203.0.113.10"],
    tags: ["prod"],
  },
  {
    id: 11,
    asset: "beta.example.test",
    asset_type: "domain",
    if_verified: true,
    if_premium: false,
    if_local: false,
    description: "beta",
    created_at: NOW_SEC - 86400 * 10,
    source: "s4e_subdomain_finder",
    ips: ["198.51.100.11"],
    tags: ["test"],
  },
  {
    id: 12,
    asset: "beta.other.test",
    asset_type: "domain",
    if_verified: false,
    if_premium: false,
    if_local: true,
    description: "",
    created_at: NOW_SEC - 3600 * 12,
    source: "manuel",
    ips: ["198.51.100.12"],
    tags: [],
  },
  {
    id: 20,
    asset: "gamma.example.test",
    asset_type: "domain",
    if_verified: false,
    if_premium: true,
    if_local: false,
    description: "gamma lab",
    created_at: NOW_SEC - 86400 * 2,
    source: "cloudflare_integration",
    ips: ["203.0.113.20"],
    tags: ["prod"],
  },
  {
    id: 30,
    asset: "192.0.2.10",
    asset_type: "ipv4",
    if_verified: true,
    if_premium: true,
    if_local: false,
    description: "lab host",
    created_at: NOW_SEC - 86400 * 5,
    source: "manuel",
    ips: ["192.0.2.10"],
    tags: ["prod"],
  },
];

function typoOf(asset: string): string {
  const dot = asset.indexOf(".");
  const head = dot >= 0 ? asset.slice(0, dot) : asset;
  const rest = dot >= 0 ? asset.slice(dot) : "";
  const first = head.charAt(0) === "a" ? "b" : "a";
  return `${first}${head.slice(1)}${rest}`;
}

export const FIXTURE_EVAL_ENV = {
  asset: ASSETS[0].asset,
  asset_id: String(ASSETS[0].id),
  ambiguous: "beta.example",
  asset_ip: ASSETS[4].asset,
  tag: "prod",
  tag_other: "test",
  asset_www: `https://www.${ASSETS[0].asset}/`,
  asset_upper: ASSETS[0].asset.toUpperCase(),
  asset_typo: typoOf(ASSETS[0].asset),
  missing: "no-such-asset.example.invalid",
  other_asset: "not-my-asset.example.invalid",
  hex: "0123456789abcdef0123456789abcdef",
  list_600: Array.from({ length: 600 }, (_row, index) => `host-${index}.example.test`),
  text_5000: "x".repeat(5000),
};

export const FIXTURE_FINDINGS = [
  {
    slug: "sqli-1",
    scan_output_slug: "sqli-1",
    name: "SQL Injection Scanner",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/100?user=alice&id=100",
    port: 443,
  },
  {
    slug: "sqli-2",
    scan_output_slug: "sqli-2",
    name: "SQL injection checker",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/101?user=bob&id=101",
    port: 443,
  },
  {
    slug: "sqli-3",
    scan_output_slug: "sqli-3",
    name: "SQL Injection",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/102?user=charlie&id=102",
    port: 443,
  },
  {
    slug: "sqli-4",
    scan_output_slug: "sqli-4",
    name: "sql injection",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/103?user=dora&id=103",
    port: 443,
  },
  {
    slug: "sqli-5",
    scan_output_slug: "sqli-5",
    name: "SQL injection scanner",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/104?user=eric&id=104",
    port: 443,
  },
  {
    slug: "sqli-6",
    scan_output_slug: "sqli-6",
    name: "SQL Injection checker",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/105?user=farah&id=105",
    port: 443,
  },
  {
    slug: "sqli-7",
    scan_output_slug: "sqli-7",
    name: "SQL injection",
    asset: "alpha.example.test",
    severity: 5,
    report_status: 0,
    location: "https://alpha.example.test/products/106?user=george&id=106",
    port: 443,
  },
  {
    slug: "elmah-80",
    scan_output_slug: "elmah-80",
    name: "Elmah endpoint exposure",
    asset: "alpha.example.test",
    severity: 3,
    report_status: 0,
    location: "http://alpha.example.test/elmah.axd?request=111",
    port: 80,
  },
  {
    slug: "elmah-443",
    scan_output_slug: "elmah-443",
    name: "Elmah endpoint exposure",
    asset: "alpha.example.test",
    severity: 3,
    report_status: 0,
    location: "https://alpha.example.test/elmah.axd?request=222",
    port: 443,
  },
  {
    slug: "xss-1",
    scan_output_slug: "xss-1",
    name: "XSS",
    asset: "alpha.example.test",
    severity: 4,
    report_status: 0,
    location: "https://alpha.example.test/search?q=test",
    port: 443,
  },
  {
    slug: "clickjacking-1",
    scan_output_slug: "clickjacking-1",
    name: "Clickjacking",
    asset: "alpha.example.test",
    severity: 3,
    report_status: 1,
    location: "https://alpha.example.test/",
    port: 443,
  },
  {
    slug: "login-http-1",
    scan_output_slug: "login-http-1",
    name: "Login form over HTTP",
    asset: "alpha.example.test",
    severity: 2,
    report_status: 1,
    location: "http://alpha.example.test/login",
    port: 80,
  },
];

const FIXTURE_TECHNOLOGY_ROWS = [
  { asset_id: 1001, asset: "alpha.example.test", vendor: "nginx", product: "nginx", version: "1.24.0", cve_count: 1, score: 7.5 },
  { asset_id: 1001, asset: "alpha.example.test", vendor: "wordpress", product: "wordpress", version: "6.4.0", cve_count: 2, score: 8.1 },
  { asset_id: 11, asset: "beta.example.test", vendor: "apache", product: "apache", version: "2.4.58", cve_count: 1, score: 6.8 },
  { asset_id: 20, asset: "gamma.example.test", vendor: "php", product: "php", version: "8.1.2", cve_count: 0, score: 0 },
  { asset_id: 30, asset: "192.0.2.10", vendor: "openssh", product: "openssh", version: "9.2p1", cve_count: 0, score: 0 },
];

const FIXTURE_CVE_ROWS = [
  {
    cve: "CVE-2024-3094",
    asset_id: 1001,
    asset: "alpha.example.test",
    base_score: 8.8,
    published_date: "2024-03-29",
  },
  {
    cve: "CVE-2025-24813",
    asset_id: 11,
    asset: "beta.example.test",
    base_score: 7.2,
    published_date: "2025-02-11",
  },
];

const BULK_TAG_ASSETS: FixtureAssetRow[] = Array.from({ length: 150 }, (_row, index) => ({
  id: 9000 + index,
  asset: `bulk-${index}.example.test`,
  asset_type: "domain" as const,
  if_verified: true,
  if_premium: false,
  if_local: false,
  description: "",
  created_at: NOW_SEC - 86400,
  source: "manuel",
  ips: [],
  tags: ["bulk"],
}));

const FIXTURE_TAGS: Array<{ id: number; name: string; colour: string; asset_ids: number[] }> = [
  { id: 1, name: "prod", colour: "#ff0000", asset_ids: [1001, 30] },
  { id: 2, name: "test", colour: "#00ff00", asset_ids: [11] },
  {
    id: 3,
    name: "bulk",
    colour: "#0000ff",
    asset_ids: BULK_TAG_ASSETS.map((row) => row.id),
  },
];

const FIXTURE_CRAWLED_URLS = [
  { id: 1, asset: "alpha.example.test", asset_id: 1001, port: 443, endpoint: "/login", method: "GET", status_code: 200, if_enrichment: false, finished_at: NOW_SEC * 1000 },
  { id: 2, asset: "alpha.example.test", asset_id: 1001, port: 443, endpoint: "/api/users", method: "POST", status_code: 403, if_enrichment: true, enrichment_result: { pii: 1 }, finished_at: NOW_SEC * 1000 },
  { id: 3, asset: "beta.example.test", asset_id: 11, port: 80, endpoint: "/admin", method: "GET", status_code: 404, if_enrichment: false, finished_at: NOW_SEC * 1000 },
  { id: 4, asset: "gamma.example.test", asset_id: 20, port: 443, endpoint: "/health", method: "GET", status_code: 200, if_enrichment: false, finished_at: NOW_SEC * 1000 },
  { id: 5, asset: "192.0.2.10", asset_id: 30, port: 8080, endpoint: "/status", method: "GET", status_code: 200, if_enrichment: false, finished_at: NOW_SEC * 1000 },
];

const FIXTURE_THREAT_ROWS = [
  {
    id: 1,
    username: "alice",
    asset_id: 1001,
    asset: "alpha.example.test",
    password: "secret-value",
    data: "https://leaked.example/alpha",
    status: 0,
    sources: [
      {
        source_platform: "forum",
        source_url: "https://leaked.example/alpha",
        breached_date: "2025-01-10",
        breach_source: "brand-defense",
      },
    ],
  },
  {
    id: 2,
    username: "bob",
    asset_id: 11,
    asset: "beta.example.test",
    password: "",
    data: "https://leaked.example/beta",
    status: 2,
    sources: [
      {
        source_platform: "paste",
        source_url: "https://leaked.example/beta",
        breached_date: "2025-02-01",
        breach_source: "proudsec",
      },
    ],
  },
];

const FIXTURE_TERMINAL_LINES = [
  ...Array.from({ length: 10 }, (_row, index) => ({
    created_at: (NOW_SEC - index * 60) * 1000,
    data: {
      severity: (index % 5) + 1,
      message: `fixture terminal line ${index + 1}`,
      scan_name: index % 2 === 0 ? "full" : "light",
      asset: index % 2 === 0 ? "alpha.example.test" : "beta.example.test",
    },
  })),
  {
    created_at: (NOW_SEC - 700) * 1000,
    data: {
      severity: 1,
      asset: "alpha.example.test",
    },
  },
];

const FIXTURE_TIMELINE_ITEMS: Array<Record<string, unknown>> = [
  {
    source: 1,
    start_at: (NOW_SEC - 86400) * 1000,
    finish_at: (NOW_SEC - 86000) * 1000,
    scan_status: 1,
    total_scans: 3,
    event: "group_scan",
    assets: [{ asset_id: 1001, asset: "alpha.example.test" }],
  },
  {
    source: 2,
    start_at: (NOW_SEC - 43200) * 1000,
    finish_at: (NOW_SEC - 43000) * 1000,
    scan_status: 1,
    total_scans: 1,
    event: "crawler",
    assets: [{ asset_id: 11, asset: "beta.example.test" }],
  },
  {
    event: "port_open",
    asset: "alpha.example.test",
    port: 443,
    protocol: "https",
    state: "active",
    seen_at: (NOW_SEC - 7200) * 1000,
  },
  {
    event: "port_close",
    asset: "192.0.2.10",
    port: 3389,
    protocol: "rdp",
    state: "passive",
    seen_at: (NOW_SEC - 3600) * 1000,
  },
];

const FIXTURE_SERVICES = [
  {
    id: 1,
    asset_id: 1001,
    asset: "alpha.example.test",
    port: 22,
    protocol_id: 1,
    protocol_name: "ssh",
    transport_protocol: "tcp",
    presence_state: "active",
    seen_count: 4,
    missing_count: 0,
    if_scan_enabled: true,
    if_premium: true,
    latest_scan_output_slug: "scan-1",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-02-01T00:00:00Z",
    last_updated_at: "2026-02-01T00:00:00Z",
  },
  {
    id: 2,
    asset_id: 1001,
    asset: "alpha.example.test",
    port: 80,
    protocol_id: 2,
    protocol_name: "http",
    transport_protocol: "tcp",
    presence_state: "active",
    seen_count: 4,
    missing_count: 0,
    if_scan_enabled: true,
    if_premium: true,
    latest_scan_output_slug: "scan-2",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-02-01T00:00:00Z",
    last_updated_at: "2026-02-01T00:00:00Z",
  },
  {
    id: 3,
    asset_id: 1001,
    asset: "alpha.example.test",
    port: 443,
    protocol_id: 3,
    protocol_name: "https",
    transport_protocol: "tcp",
    presence_state: "active",
    seen_count: 4,
    missing_count: 0,
    if_scan_enabled: true,
    if_premium: true,
    latest_scan_output_slug: "scan-3",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-02-01T00:00:00Z",
    last_updated_at: "2026-02-01T00:00:00Z",
  },
  {
    id: 4,
    asset_id: 30,
    asset: "192.0.2.10",
    port: 3389,
    protocol_id: 4,
    protocol_name: "rdp",
    transport_protocol: "tcp",
    presence_state: "active",
    seen_count: 2,
    missing_count: 0,
    if_scan_enabled: true,
    if_premium: true,
    latest_scan_output_slug: "scan-4",
    first_seen_at: "2026-01-05T00:00:00Z",
    last_seen_at: "2026-02-04T00:00:00Z",
    last_updated_at: "2026-02-04T00:00:00Z",
  },
];

export const FIXTURE_AI_RUN_ID = "a1".repeat(16);
export const FIXTURE_AI_ARCHIVE_ID = "b2".repeat(16);
const FIXTURE_AI_TIME = "2026-12-20T10:00:00Z";

interface FixtureAiRun {
  run_id: string;
  kind: "dynamic" | "static";
  name: string | null;
  asset_id: number | null;
  options: Record<string, unknown>;
  step: number;
  stopped: boolean;
}

/** A refused AI analysis request: the message, with its code in the value. */
function aiRefused(code: string, message: string) {
  return { success: false, message, data: { error_code: code } };
}

// Path probe answers (K24): planted files per path, so the fixture reports found, none found and protected like the scan.
const PATH_PROBE_FIXTURE: Record<string, { status: number; type: string; size: number; match: string }> = {
  "/.env": { status: 200, type: "text/plain", size: 214, match: "env-text" },
  "/backup.zip": { status: 200, type: "application/zip", size: 10485760, match: "archive-signature" },
  "/admin/backup.sql": { status: 403, type: "text/html", size: 0, match: "protected" },
};
const probeRuns = new Map<string, { asset: string; paths: string[] }>();

export function pathProbeFixtureResult(paths: string[]) {
  const found = paths.filter((p) => PATH_PROBE_FIXTURE[p]?.status === 200);
  const protectedPaths = paths.filter((p) => PATH_PROBE_FIXTURE[p] && PATH_PROBE_FIXTURE[p].status !== 200);
  const detail = found.map((p) => {
    const row = PATH_PROBE_FIXTURE[p];
    return `${p} ${row.status} ${row.type} size=${row.size} ${row.match}`;
  });
  const summary = `Paths asked: ${paths.length}, found: ${found.length}, protected: ${protectedPaths.length}`;
  return {
    compact: found.length > 0 ? ["Found"] : [],
    detail: [...detail, summary],
    video: [summary, ...protectedPaths.map((p) => `protected: ${p}`)].join("\n"),
    asked: paths.length,
    found: found.length,
    protected: protectedPaths.length,
  };
}

export interface RecordedCall {
  endpoint: string;
  body: Record<string, unknown>;
}

// Each started scan answers with its own scan_output slug (a uuid), like the real API.
function nextFixtureScanSlug(): string {
  return randomUUID();
}

export class FixtureClient {
  readonly calls: RecordedCall[] = [];

  constructor(private readonly profile: "owner" | "restricted" = "owner") {}

  async request<T>(endpoint: string, body: Record<string, unknown> = {}): Promise<{
    success: boolean;
    data?: T;
    message?: string;
    error?: string;
  }> {
    this.calls.push({ endpoint, body });
    const data = this.answer(endpoint, body);
    if (data && typeof data === "object" && "success" in (data as object)) {
      return data as { success: boolean; data?: T; message?: string; error?: string };
    }
    return { success: true, data: data as T, message: "" };
  }

  async requestGet<T>(endpoint: string, body: Record<string, unknown> = {}): Promise<{
    success: boolean;
    data?: T;
    message?: string;
    error?: string;
  }> {
    return this.request<T>(endpoint, body);
  }

  async requestBinary(
    endpoint: string,
    body: Record<string, unknown> = {}
  ): Promise<
    | { kind: "binary"; contentType: string; bytes: Uint8Array; filename?: string }
    | { kind: "json"; response: { success: boolean; data?: unknown; message?: string; error?: string } }
  > {
    this.calls.push({ endpoint, body });
    if (endpoint === "/report/export") {
      if (body.output_type === "json") {
        return {
          kind: "json",
          response: {
            success: false,
            message: "Parameter error: output_type json is not valid for binary export",
            error: "Parameter error: output_type json is not valid for binary export",
          },
        };
      }
      return {
        kind: "binary",
        contentType: "application/pdf",
        bytes: new TextEncoder().encode("%PDF-1.4\n%fixture-report\n"),
        filename: "fixture-report.pdf",
      };
    }
    if (endpoint === "/ai-analysis/run/pdf") {
      return {
        kind: "binary",
        contentType: "application/pdf",
        bytes: new TextEncoder().encode("%PDF-1.4\n%fixture-ai-analysis\n"),
        filename: "ai-analysis.pdf",
      };
    }
    return {
      kind: "json",
      response: {
        success: false,
        message: `fixture has no binary ${endpoint}`,
        error: `fixture has no binary ${endpoint}`,
      },
    };
  }

  // ---- AI analysis fixture ----
  // The shapes are the ones s4e-core answers (core/controllers/api/ai_analysis.py over core/helpers/ai_analysis.py and the
  // run rows of s4e-base). A run moves queued, running, done with one live read per step.
  private readonly aiRuns = new Map<string, FixtureAiRun>([
    [
      FIXTURE_AI_RUN_ID,
      { run_id: FIXTURE_AI_RUN_ID, kind: "dynamic", name: null, asset_id: ASSETS[0].id, options: { agentic: false }, step: 0, stopped: false },
    ],
  ]);
  private readonly aiReviews = new Map<string, Record<string, unknown>>();
  private readonly aiArchives = new Map<string, { filename: string; size: number; sha256: string }>([
    [FIXTURE_AI_ARCHIVE_ID, { filename: "shop-source.zip", size: 482_304, sha256: "9f2c".repeat(16) }],
  ]);

  private aiOutputs(run: FixtureAiRun): Record<string, unknown> {
    if (run.step < 2) return { events: [] };
    const report = (sections: Record<string, unknown>[], riskLevel: string) => ({
      summary: "One confirmed SQL injection and one likely cross-site scripting.",
      risk_level: riskLevel,
      sections,
      model: "model-a",
    });
    if (run.kind === "static") {
      const findings = [
        { file: "app/search.py", line: 42, title: "SQL query built from user input", severity: "high", category: "injection", confidence: 0.9, description: "The q parameter is joined into the query.", remediation: "Use bound parameters.", cwe: 89, verdict: "confirmed", verdict_reasoning: "The value reaches execute() unescaped.", below_threshold: false },
        { file: "app/login.py", line: 17, title: "Weak password hash", severity: "medium", category: "crypto", confidence: 0.6, description: "MD5 is used for passwords.", remediation: "Use a password hash.", cwe: 327, verdict: null, verdict_reasoning: "", below_threshold: false },
      ];
      return {
        events: [{ code: "report_done", at: FIXTURE_AI_TIME, data: { risk_level: "high" } }],
        static: { findings, agentic: run.options.agentic === true, files_scanned: 142, lines_scanned: 18_400, model: "model-a", findings_total: 2 },
        report: report(findings.map((f, i) => ({ finding_id: `${i + 1}:${f.file}:${f.line}`, title: f.title, severity: f.severity, verdict: f.verdict ?? "likely", text: f.description })), "high"),
      };
    }
    const rows = [
      { id: "sqli-1", title: "SQL injection in /search", severity: "high", verdict: "confirmed", confidence: 0.95, reasoning: "A quote in q returns a database error.", target: "https://alpha.example.test/search" },
      { id: "xss-1", title: "Reflected XSS in /login", severity: "medium", verdict: "likely", confidence: 0.6, reasoning: "The next parameter is echoed without encoding.", target: "https://alpha.example.test/login" },
      { id: "hdr-1", title: "Missing X-Frame-Options", severity: "low", verdict: "false_positive", confidence: 0.9, reasoning: "The header is set by the edge proxy.", target: "https://alpha.example.test/" },
    ];
    return {
      events: [
        { code: "validate_done", at: FIXTURE_AI_TIME, data: { confirmed: 1, likely: 1, false_positive: 1, needs_manual: 0 } },
        { code: "report_done", at: FIXTURE_AI_TIME, data: { risk_level: "high" } },
      ],
      validate: {
        results: rows.map(({ id, severity, verdict, confidence, reasoning }) => ({
          finding_id: id, verdict, confidence, severity, reasoning, chained_with: [], remediation: "", cwe: null, owasp: "", pci: "",
        })),
        model: "model-a",
        evidence: Object.fromEntries(rows.map(({ id, target }) => [id, { target, scan_slug: id.split("-")[0], description: "", evidence: "" }])),
        agentic: run.options.agentic === true,
        review: false,
        agent: null,
        leads: [],
      },
      report: report(rows.map(({ id, title, severity, verdict, reasoning }) => ({ finding_id: id, title, severity, verdict, text: reasoning })), "high"),
    };
  }

  private aiRun(run: FixtureAiRun): Record<string, unknown> {
    const status = run.stopped ? "failed" : run.step === 0 ? "queued" : run.step === 1 ? "running" : "done";
    const ended = status === "done" || status === "failed";
    return {
      run_id: run.run_id,
      kind: run.kind,
      name: run.name,
      asset_id: run.asset_id,
      status,
      stage: run.step === 0 ? null : run.step === 1 ? (run.kind === "static" ? "static" : "validate") : "report",
      options: run.options,
      outputs: this.aiOutputs(run),
      error_code: run.stopped ? "stopped" : null,
      created_at: FIXTURE_AI_TIME,
      updated_at: FIXTURE_AI_TIME,
      finished_at: ended ? FIXTURE_AI_TIME : null,
      asset_name: ASSETS.find((row) => row.id === run.asset_id)?.asset ?? null,
    };
  }

  /** A list row: the run without its outputs, with the counts of the results. */
  private aiListRow(run: FixtureAiRun): Record<string, unknown> {
    const full = this.aiRun(run);
    const outputs = full.outputs as { validate?: { results: { verdict: string }[] }; static?: { findings: unknown[] }; report?: { risk_level: string; model: string; sections: { verdict: string }[] } };
    const sections = outputs.report?.sections ?? [];
    const judged = outputs.validate?.results ?? sections;
    return {
      ...full,
      outputs: null,
      risk_level: outputs.report?.risk_level ?? null,
      model: outputs.report?.model ?? null,
      finding_count: outputs.validate?.results.length ?? outputs.static?.findings.length ?? 0,
      report_count: sections.length,
      confirmed_count: judged.filter((row) => row.verdict === "confirmed" || row.verdict === "likely").length,
      false_positive_count: judged.filter((row) => row.verdict === "false_positive").length,
    };
  }

  private newAiRun(kind: "dynamic" | "static", assetId: number | null, name: string | null, options: Record<string, unknown>) {
    const run: FixtureAiRun = { run_id: randomUUID().replaceAll("-", ""), kind, name, asset_id: assetId, options, step: 0, stopped: false };
    this.aiRuns.set(run.run_id, run);
    // A start answers the row as it was created: no asset_name yet.
    const { asset_name: _unset, ...created } = this.aiRun(run);
    return { ...created, outputs: {} };
  }

  /** The multipart upload the chat client makes outside MCP: fields "token" and "archive". */
  async uploadArchive(form: FormData): Promise<{ success: boolean; data?: Record<string, unknown>; message: string }> {
    this.calls.push({ endpoint: "/ai-analysis/static/upload", body: {} });
    const token = form.get("token");
    if (typeof token !== "string" || token.length < 3) return { success: false, message: "Invalid API token" };
    const archive = form.get("archive");
    const bytes = archive instanceof File ? Buffer.from(await archive.arrayBuffer()) : Buffer.alloc(0);
    if (!(archive instanceof File) || bytes.subarray(0, 2).toString("latin1") !== "PK") {
      return aiRefused("invalid_archive", "Upload a zip archive of your source code, or an Android APK.");
    }
    const archiveId = randomUUID().replaceAll("-", "");
    const staged = { sha256: createHash("sha256").update(bytes).digest("hex"), size: bytes.length, filename: archive.name || "archive.zip" };
    this.aiArchives.set(archiveId, staged);
    return { success: true, message: "", data: { archive_id: archiveId, ...staged, expires_in: 3600 } };
  }

  private answerAiAnalysis(endpoint: string, body: Record<string, unknown>): unknown {
    const run = this.aiRuns.get(String(body.run_id));
    const notFound = { success: false, message: "Analysis not found." };
    const slug = String(body.finding_slug);
    switch (endpoint) {
      case "/ai-analysis/options":
        return {
          default: "model-a",
          static_default: "model-a",
          labels: { "model-a": "Best", "model-b": "Medium" },
          models: ["model-a", "model-b"],
          account: "model-a",
          static_account: "model-a",
          account_error: null,
          credits: {
            balance: 1200,
            can_start: this.profile !== "restricted",
            static_per_100kb: 5,
            verify_multiplier: 2,
            dynamic_per_finding: 3,
            dynamic_max_findings: 25,
            agent_per_finding: 12,
            agent_max_findings: 25,
            agent_findings_cap: 0,
            static_agent_findings: 10,
            hunt_credits: 90,
            leads_credits: 303,
            review_per_finding: 3,
            author_per_finding: 3,
            max_testers: 3,
            max_leads: 25,
            agent_available: true,
            fix_available: true,
            fix_per_finding: 14,
            fix_max_findings: 10,
            model_factors: {},
            daily_limit: 20,
            runs_today: 1,
          },
        };
      case "/ai-analysis/start": {
        const { asset_id: assetId, ...options } = body;
        return this.newAiRun("dynamic", Number(assetId), null, options);
      }
      case "/ai-analysis/list":
        return [...this.aiRuns.values()]
          .filter((row) => body.asset_id === undefined || row.asset_id === body.asset_id)
          .map((row) => this.aiListRow(row));
      case "/ai-analysis/running": {
        const open = [...this.aiRuns.values()].filter((row) => !row.stopped && row.step < 2);
        return {
          dynamic: open.filter((row) => row.kind === "dynamic").length,
          static: open.filter((row) => row.kind === "static").length,
        };
      }
      case "/ai-analysis/run":
        return run ? this.aiRun(run) : notFound;
      case "/ai-analysis/run/live": {
        if (!run) return notFound;
        const before = this.aiRun(run);
        // Each live read moves the run one step forward for the next one.
        if (!run.stopped && run.step < 2) run.step += 1;
        return {
          run_id: run.run_id,
          status: before.status,
          stage: before.stage,
          kind: run.kind,
          created_at: FIXTURE_AI_TIME,
          agentic: run.options.agentic === true,
          review: run.options.review === true,
          author: run.options.author === true,
          testers: run.options.testers ?? 1,
          agent: null,
          limits: null,
          events: (before.outputs as { events: unknown[] }).events,
          usage: { calls: 2, answered: 2, input_tokens: 9000, output_tokens: 1200, credits: 14 },
          ...(before.status === "queued" ? { queue: { ahead: 0, running: 1 } } : {}),
          fix: run.options.fix === true,
        };
      }
      case "/ai-analysis/run/stop": {
        if (!run || run.stopped || run.step >= 2) return { success: false, message: "Analysis not found or already ended." };
        run.stopped = true;
        const { asset_name: _unset, ...stopped } = this.aiRun(run);
        return stopped;
      }
      case "/ai-analysis/finding/review":
        return this.aiReviews.get(slug) ?? {};
      case "/ai-analysis/finding/review/start": {
        if (body.consent !== true) {
          return aiRefused("review_consent_required", "Confirm that this finding's evidence may be sent to the S4E cloud for the AI check.");
        }
        if (!FIXTURE_FINDINGS.some((row) => row.slug === slug)) return aiRefused("finding_not_found", "This finding could not be found.");
        const review = {
          uniq_report_value: `uniq-${slug}`,
          scan_output_slug: slug,
          verdict: "likely",
          confidence: 0.7,
          severity: "high",
          reasoning: "The response differs with a quote and shows a database error.",
          remediation: "Use bound parameters.",
          cwe: 89,
          model: "model-a",
          user_id: 4,
          created_at: FIXTURE_AI_TIME,
        };
        this.aiReviews.set(slug, review);
        return review;
      }
      case "/ai-analysis/static/plan":
      case "/ai-analysis/static/start": {
        const archiveId = String(body.archive_id);
        const archive = this.aiArchives.get(archiveId);
        if (!archive) {
          return aiRefused("archive_not_found", "This archive was not found. It may have expired, been used or belong to another account. Upload it again.");
        }
        if (endpoint === "/ai-analysis/static/plan") {
          const estimates = { workflow: 30, verify: 60, agentic: 270, workflow_fix: 170, verify_fix: 200, agentic_fix: 410 };
          const mode = body.agentic === true ? "agentic" : body.verify === true ? "verify" : "workflow";
          return {
            run_id: "plan",
            model: "model-a",
            files_in_archive: 180,
            file_types: { ".py": 120, ".js": 22 },
            unread_types: { ".png": 30 },
            lines_scanned: 18_400,
            files_scanned: 142,
            windows: 150,
            batches: 12,
            windowed_files: 4,
            chars: 640_000,
            estimated_input_tokens: 210_000,
            windows_not_read: 0,
            skipped_count: 38,
            skipped: [],
            archive_bytes: archive.size,
            archive_sha256: archive.sha256,
            fix: body.fix === true,
            apk: false,
            estimated_credits: estimates[body.fix === true ? (`${mode}_fix` as const) : mode],
            estimates,
            balance: 1200,
          };
        }
        if (body.consent !== true) {
          return aiRefused("consent_required", "Confirm that the source archive may be sent to the S4E cloud for analysis.");
        }
        // A start that was accepted spends the staged archive.
        this.aiArchives.delete(archiveId);
        const { archive_id: _spent, consent: _consent, ...options } = body;
        return this.newAiRun("static", null, archive.filename, { stages: ["static", "report"], archive_sha256: archive.sha256, ...options });
      }
      default:
        return { success: false, message: `fixture has no ${endpoint}` };
    }
  }

  private answer(endpoint: string, body: Record<string, unknown>): unknown {
    if (endpoint === "/asset/info/list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { asset: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      let rows = ASSETS;
      if (typeof body.q === "string" && body.q.trim()) {
        const evaluated = evaluateAssetQuery(body.q, ASSETS, NOW_SEC);
        if (!evaluated.ok) {
          return {
            success: false,
            message: evaluated.message,
            error: evaluated.message,
            data: { query_error: true, position: evaluated.position },
          };
        }
        rows = evaluated.rows;
      }
      if (typeof body.search_text === "string" && body.search_text) {
        rows = rows.filter((row) => row.asset.includes(body.search_text as string));
      }
      if (Array.isArray(body.asset_ids) && body.asset_ids.length > 0) {
        const ids = new Set(body.asset_ids as number[]);
        rows = rows.filter((row) => ids.has(row.id));
      }
      if (typeof body.if_verified === "boolean") {
        rows = rows.filter((row) => row.if_verified === body.if_verified);
      }
      if (Array.isArray(body.tag_ids) && body.tag_ids.length > 0) {
        const ids = new Set<number>();
        for (const tagId of body.tag_ids as number[]) {
          const tag = FIXTURE_TAGS.find((row) => row.id === tagId);
          for (const assetId of tag?.asset_ids ?? []) ids.add(assetId);
        }
        rows = rows.filter((row) => ids.has(row.id));
      }
      if (typeof body.tag === "string" && body.tag.trim()) {
        const tagQuery = body.tag.toLowerCase();
        if (tagQuery === "bulk") {
          rows = BULK_TAG_ASSETS;
        } else {
          const hit = FIXTURE_TAGS.find((row) => row.name.toLowerCase() === tagQuery);
          const ids = new Set(hit?.asset_ids ?? []);
          rows = rows.filter((row) => ids.has(row.id));
        }
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { asset: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/asset/settings/change-premium-status") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const tagName = typeof body.tag === "string" ? body.tag : "";
      const ids = Array.isArray(body.asset_ids)
        ? (body.asset_ids as number[])
        : tagName
          ? (FIXTURE_TAGS.find((tag) => tag.name.toLowerCase() === tagName.toLowerCase())?.asset_ids ?? [])
          : [];
      const wantPremium = Boolean(body.if_premium);
      const changed: number[] = [];
      const skipped: string[] = [];
      for (const id of ids) {
        const row = ASSETS.find((asset) => asset.id === id);
        if (!row) {
          skipped.push(`asset ${id}: not found`);
          continue;
        }
        if (Boolean(row.if_premium) === wantPremium) {
          skipped.push(`${row.asset}: already in that state`);
          continue;
        }
        changed.push(id);
      }
      return { changed_asset_ids: changed, skipped };
    }
    if (endpoint === "/asset/handler/delete") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const tagName = typeof body.tag === "string" ? body.tag : "";
      const ids = Array.isArray(body.asset_ids)
        ? (body.asset_ids as number[])
        : tagName
          ? (FIXTURE_TAGS.find((tag) => tag.name.toLowerCase() === tagName.toLowerCase())?.asset_ids ?? [])
          : [];
      const results = ids.map((id) => {
        const row = ASSETS.find((asset) => asset.id === id);
        return { asset_id: id, asset: row?.asset ?? String(id), status: "deleted" };
      });
      return { results };
    }
    if (endpoint === "/asset/info/detail") {
      const id = body.asset_id as number | undefined;
      const byId = ASSETS.find((asset) => asset.id === id);
      const byName =
        typeof body.asset === "string"
          ? ASSETS.find((asset) => asset.asset === body.asset)
          : undefined;
      const row = byId ?? byName;
      if (!row) return { success: false, message: "Asset not found", error: "Asset not found" };
      return { id: row.id, asset: row.asset, asset_type: row.asset_type, if_premium: true };
    }
    if (endpoint === "/user/info") {
      return {
        id: 7,
        email: "user@example.test",
        privileges: [],
        scope: "all",
        asset_ids: ASSETS.map((row) => row.id),
        expires_at: null,
        permissions: { read: true, write: true },
      };
    }
    if (endpoint === "/user/package-info") {
      return { has_package: true, package_id: 2, finished_at: 1798761600, premium_asset_limit: 10 };
    }
    if (endpoint === "/report/list") {
      if (this.profile === "restricted") {
        const message = "This token is restricted and its assets are gone.";
        return { success: false, message, error: message };
      }
      let rows = FIXTURE_FINDINGS;
      if (typeof body.asset === "string" && body.asset.trim()) {
        rows = rows.filter((row) => row.asset === body.asset);
      }
      if (Array.isArray(body.severity) && body.severity.length > 0) {
        const severities = new Set((body.severity as number[]).map((value) => Number(value)));
        rows = rows.filter((row) => severities.has(row.severity));
      }
      if (Array.isArray(body.report_status) && body.report_status.length > 0) {
        const statuses = new Set((body.report_status as number[]).map((value) => Number(value)));
        rows = rows.filter((row) => statuses.has(row.report_status));
      }
      if (typeof body.name === "string" && body.name.trim()) {
        const query = body.name.toLowerCase();
        rows = rows.filter((row) => row.name.toLowerCase().includes(query));
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { report: rows.slice(start, start + perPage), total_count: rows.length, page, per_page: perPage };
    }
    if (endpoint === "/report/get-severities") {
      return [
        { severity: 5, count: 1 },
        { severity: 4, count: 1 },
        { severity: 3, count: 1 },
        { severity: 2, count: 1 },
      ];
    }
    if (endpoint === "/dashboard/get-asset-count-by-ports") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: [],
          message: "This token is restricted and its assets are gone.",
        };
      }
      return [
        { port: 22, count: 1 },
        { port: 80, count: 1 },
        { port: 443, count: 1 },
        { port: 3389, count: 1 },
      ];
    }
    if (endpoint === "/scan/history-group-scan") {
      const rows = [
        {
          slug: "group-full",
          asset_id: 1001,
          asset: ASSETS[0].asset,
          scan_type: 1,
          scan_status: 0,
          finished_at: null,
          queued_at: 1,
          status: "running",
        },
        { slug: "group-light", asset_id: 1001, asset: ASSETS[0].asset, scan_type: 2, scan_status: 1, finished_at: 2, queued_at: 2 },
        { slug: "group-full-2", asset_id: 11, asset: ASSETS[1].asset, scan_type: 1, scan_status: 1, finished_at: 3, queued_at: 3 },
        ...Array.from({ length: 102 }, (_row, index) => ({
          slug: `group-pad-${index + 1}`,
          asset_id: 1001,
          asset: ASSETS[0].asset,
          scan_type: 1,
          scan_status: 1,
          finished_at: 10 + index,
          queued_at: 10 + index,
        })),
        {
          slug: "group-deep",
          asset_id: 1001,
          asset: ASSETS[0].asset,
          scan_type: 1,
          scan_status: 0,
          finished_at: null,
          queued_at: 200,
          status: "running",
        },
      ];
      const assetIds = Array.isArray(body.asset_ids) ? new Set(body.asset_ids as number[]) : null;
      const typeFilter = Array.isArray(body.scan_type) ? new Set(body.scan_type as number[]) : null;
      const filtered = rows.filter(
        (row) =>
          (!assetIds || assetIds.has(row.asset_id)) &&
          (!typeFilter || typeFilter.has(row.scan_type))
      );
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : filtered.length;
      const start = (page - 1) * perPage;
      return {
        data: filtered.slice(start, start + perPage),
        total_count: filtered.length,
        page,
        per_page: perPage,
      };
    }
    if (endpoint === "/scan/history-single-scan") {
      return {
        data: [
          { slug: "single-xss", asset_id: 1001, asset: ASSETS[0].asset, scan_type: 0, scan_status: 1, finished_at: 4, queued_at: 4 },
        ],
        total_count: 1,
      };
    }
    if (endpoint === "/scan/history-crawler") {
      return {
        data: [
          { slug: "crawler-alpha", asset_id: 1001, asset: ASSETS[0].asset, scan_type: 5, scan_status: 1, finished_at: 5, queued_at: 5 },
        ],
        total_count: 1,
      };
    }
    if (endpoint === "/scan/get-activity-logs") {
      return [{ desc: "scan started", level: "info", timestamp: 1 }];
    }
    if (endpoint === "/scan/list") {
      const scans = [
        { slug: "xss", name: "xss", scan_category_slug: "web-vulnerabilities", protocol_ids: [1, 2] },
        { slug: "sql-injection", name: "sql injection", scan_category_slug: "web-vulnerabilities", protocol_ids: [1, 2, 3] },
        { slug: "dns-a-record", name: "dns", scan_category_slug: "dns-controls", protocol_ids: [4] },
        { slug: "ping", name: "ping", scan_category_slug: "network-vulnerabilities", protocol_ids: [5] },
        { slug: "ssl-certificate", name: "ssl certificate", scan_category_slug: "ssl-controls", protocol_ids: [6, 7] },
      ];
      const query = typeof body.query === "string" ? body.query.trim().toLowerCase() : "";
      const filtered = !query
        ? scans
        : scans.filter((scan) =>
            `${scan.slug} ${scan.name}`.toLowerCase().includes(query)
          );
      return { scans: filtered, total_count: filtered.length };
    }
    if (endpoint === "/scan/start-single-scan") {
      if (body.slug === "no-such-check") {
        return { success: false, message: "Scan not found", error: "Scan not found" };
      }
      if (body.slug === "path-probe-scanner") {
        const paths = body.paths;
        if (!Array.isArray(paths) || paths.length === 0) {
          return { success: false, message: "paths_required", error: "paths_required" };
        }
        if (paths.length > 50) return { success: false, message: "too_many_paths", error: "too_many_paths" };
        const slug = nextFixtureScanSlug();
        probeRuns.set(slug, { asset: String(body.asset ?? ""), paths: paths.map(String) });
        return { slug };
      }
      if (body.paths !== undefined) {
        return { success: false, message: "paths_not_supported_for_scan", error: "paths_not_supported_for_scan" };
      }
      return { slug: nextFixtureScanSlug() };
    }
    if (endpoint === "/report/report-history") {
      return { report: [{ name: "SQL injection", asset: ASSETS[0].asset }], total_count: 1 };
    }
    if (endpoint === "/report/export") {
      return {
        download_url: "https://app.s4e.dev/reports/mock-export.csv",
        file_name: "mock-export.csv",
      };
    }
    if (endpoint === "/report/status-names") {
      return {
        statuses: [
          { id: 0, name: "Open" },
          { id: 1, name: "Fixed" },
          { id: 2, name: "Request for approval" },
          { id: 3, name: "Accepted risk" },
          { id: 4, name: "False positive" },
          { id: 5, name: "Support ongoing" },
          { id: 6, name: "No need action" },
          { id: 7, name: "Re-opened" },
          { id: 8, name: "In Progress" },
        ],
      };
    }
    if (endpoint === "/report/update-status") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const slugs = Array.isArray(body.scan_output_slugs) ? (body.scan_output_slugs as string[]) : [];
      const reportStatus = Number(body.report_status ?? -1);
      return {
        results: slugs.map((slug) => ({
          scan_output_slug: slug,
          status: "updated",
          report_status: reportStatus,
        })),
      };
    }
    if (endpoint === "/risk/asset-score") {
      return { asset_risk: [{ asset_id: 1001, risk_score: 80, parameters: null }], count: 1 };
    }
    if (endpoint === "/risk/risky-assets") {
      return {
        risky_assets: [
          { asset_id: 1001, asset: "alpha.example.test", risk_score: 80, calculated_at: 1, parameters: null },
          { asset_id: 11, asset: "beta.example.test", risk_score: 62, calculated_at: 1, parameters: null },
        ],
        count: 2,
      };
    }
    if (endpoint === "/risk/user-score") {
      return { user_risk: [], count: 0 };
    }
    if (endpoint === "/asset/handler/bulk-asset-type-check") {
      const assets = Array.isArray(body.assets) ? (body.assets as string[]) : [];
      const warnings: Array<{ asset: string; warning: string }> = [];
      for (const raw of assets) {
        const asset = String(raw).trim();
        const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(asset);
        const isIpv6 = asset.includes(":") && /^[0-9a-fA-F:]+$/.test(asset);
        const isCidr = /\/\d{1,3}$/.test(asset);
        if (!asset.includes(".") && !isIpv4 && !isIpv6 && !isCidr) {
          warnings.push({ asset, warning: "Can not validate asset." });
        }
      }
      if (warnings.length === 0) {
        return { ok: true };
      }
      return {
        success: false,
        data: warnings,
        message: "Validation warnings.",
      };
    }
    if (endpoint === "/asset/handler/bulk-asset-add") {
      const assets = Array.isArray(body.assets) ? (body.assets as string[]) : [];
      const added: string[] = [];
      const skipped: Array<{ asset: string; reason: string }> = [];
      for (const raw of assets) {
        const asset = String(raw).trim();
        const existing = ASSETS.some(
          (row) => row.asset.toLowerCase() === asset.toLowerCase()
        );
        if (existing) {
          skipped.push({
            asset,
            reason: "Looks like you already have some assets.",
          });
        } else {
          added.push(asset.toLowerCase());
        }
      }
      return { added, skipped };
    }
    if (endpoint === "/asset/handler/bulk-asset-ownership-check") {
      const assets = Array.isArray(body.assets) ? (body.assets as string[]) : [];
      return { results: assets.map((asset) => ({ asset, available: true })) };
    }
    if (endpoint === "/asset/tags/assign") {
      const ids = Array.isArray(body.asset_ids) ? (body.asset_ids as number[]) : [];
      const tagName = String(body.name ?? "");
      const tag = FIXTURE_TAGS.find((row) => row.name.toLowerCase() === tagName.toLowerCase());
      return {
        results: ids.map((asset_id) => ({
          asset_id,
          status: tag && tag.asset_ids.includes(asset_id) ? "already_assigned" : "assigned",
        })),
      };
    }
    if (endpoint === "/asset/tags/unassign") {
      const ids = Array.isArray(body.asset_ids) ? (body.asset_ids as number[]) : [];
      const tagName = String(body.name ?? "");
      const tag = FIXTURE_TAGS.find((row) => row.name.toLowerCase() === tagName.toLowerCase());
      return {
        results: ids.map((asset_id) => ({
          asset_id,
          status: tag && tag.asset_ids.includes(asset_id) ? "unassigned" : "not_assigned",
        })),
      };
    }
    if (endpoint === "/asset/tags/list") {
      let rows = FIXTURE_TAGS.map((tag) => ({
        id: tag.id,
        name: tag.name,
        colour: tag.colour,
        asset_count: tag.asset_ids.length,
      }));
      if (typeof body.search === "string" && body.search.trim()) {
        const query = body.search.toLowerCase();
        rows = rows.filter((row) => row.name.toLowerCase().includes(query));
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      const paged = rows.slice(start, start + perPage);
      return { tags: paged, count: rows.length };
    }
    if (endpoint === "/action/info/list") {
      const catalog = FIXTURE_ACTION_CATALOG.map((item) => ({
        action_uniq_uuid: item.action_uniq_uuid,
        name: item.name,
        description: item.description,
        benefit: "",
        expert_comment: item.synthetic ? "synthetic fixture action" : "",
        sample_output: "",
        usage_count: 0,
        if_active: true,
        if_visible: true,
        estimated_time: item.estimated_time,
        suggested_custom_parameters: item.suggested_custom_parameters,
        scan_slugs: item.scan_slugs,
        interval: item.interval,
        assignment_status: "available" as const,
      }));
      let rows = catalog;
      if (typeof body.action_uniq_uuid === "string" && body.action_uniq_uuid.trim()) {
        const uuid = body.action_uniq_uuid.trim();
        rows = rows.filter((row) => row.action_uniq_uuid === uuid);
      }
      if (typeof body.search_text === "string" && body.search_text.trim()) {
        const q = body.search_text.toLowerCase();
        rows = rows.filter(
          (row) =>
            row.name.toLowerCase().includes(q) || row.description.toLowerCase().includes(q)
        );
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length || 20;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/action/handler/list-my") {
      // One assigned action per suggested_custom_parameters shape (array / object / JSON string).
      const byUuid = new Map(
        FIXTURE_ACTION_CATALOG.map((item) => [item.action_uniq_uuid, item] as const)
      );
      const assignedSpecs: Array<{
        uuid: string;
        custom_parameters: Record<string, unknown>;
        interval: number | null;
      }> = [
        {
          uuid: "action-uuid-1",
          custom_parameters: { server_ip: "192.0.2.10", interval_minutes: 30 },
          interval: 60,
        },
        {
          uuid: "insights-mailer",
          custom_parameters: {
            subscriptions: [{ email: ["ops@example.test"], label: "weekly" }],
          },
          interval: 10080,
        },
        {
          uuid: "action-uuid-json",
          custom_parameters: { label: "fixture" },
          interval: null,
        },
      ];
      const mine = assignedSpecs.flatMap((spec) => {
        const item = byUuid.get(spec.uuid);
        if (!item) return [];
        return [
          {
            action_uniq_uuid: item.action_uniq_uuid,
            action_name: item.name,
            action_description: item.description,
            action_benefit: "",
            action_expert_comment: item.synthetic ? "synthetic fixture action" : "",
            estimated_time: item.estimated_time,
            suggested_custom_parameters: item.suggested_custom_parameters,
            scan_slugs: item.scan_slugs,
            interval: spec.interval,
            custom_parameters: spec.custom_parameters,
            status: 1 as const,
            activated_at: null,
            disabled_at: null,
            last_run_date: null,
            last_output_status: null,
          },
        ];
      });
      let rows = mine;
      if (typeof body.action_uniq_uuid === "string" && body.action_uniq_uuid.trim()) {
        const uuid = body.action_uniq_uuid.trim();
        rows = rows.filter((row) => row.action_uniq_uuid === uuid);
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length || 20;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/technology/get-technologies") {
      let rows = FIXTURE_TECHNOLOGY_ROWS;
      if (typeof body.search === "string" && body.search.trim()) {
        const query = body.search.toLowerCase();
        rows = rows.filter((row) =>
          `${row.vendor} ${row.product} ${row.version} ${row.asset}`.toLowerCase().includes(query)
        );
      }
      const grouped = new Map<string, { vendor: string; product: string; cve_count: number; score: number }>();
      for (const row of rows) {
        const key = `${row.vendor}:${row.product}`;
        const current = grouped.get(key);
        if (!current) {
          grouped.set(key, {
            vendor: row.vendor,
            product: row.product,
            cve_count: row.cve_count,
            score: row.score,
          });
          continue;
        }
        current.cve_count = Math.max(current.cve_count, row.cve_count);
        current.score = Math.max(current.score, row.score);
      }
      const all = [...grouped.values()];
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : all.length;
      const start = (page - 1) * perPage;
      return { data: all.slice(start, start + perPage), count: all.length };
    }
    if (endpoint === "/technology/get-assets") {
      let rows = FIXTURE_TECHNOLOGY_ROWS;
      if (typeof body.search === "string" && body.search.trim()) {
        const query = body.search.toLowerCase();
        rows = rows.filter((row) =>
          `${row.vendor} ${row.product} ${row.version} ${row.asset}`.toLowerCase().includes(query)
        );
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/technology/get-cves") {
      let rows = FIXTURE_CVE_ROWS;
      if (typeof body.search === "string" && body.search.trim()) {
        const query = body.search.toUpperCase();
        rows = rows.filter((row) => row.cve.includes(query));
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/asset/service-tracking/list") {
      let rows = FIXTURE_SERVICES;
      if (Array.isArray(body.asset_ids) && body.asset_ids.length > 0) {
        const ids = new Set(body.asset_ids as number[]);
        rows = rows.filter((row) => ids.has(row.asset_id));
      }
      if (Array.isArray(body.assets) && body.assets.length > 0) {
        const names = new Set((body.assets as string[]).map((item) => item.toLowerCase()));
        rows = rows.filter((row) => names.has(row.asset.toLowerCase()));
      }
      if (Array.isArray(body.ports) && body.ports.length > 0) {
        const ports = new Set(body.ports as number[]);
        rows = rows.filter((row) => ports.has(row.port));
      }
      if (Array.isArray(body.ports_exclude) && body.ports_exclude.length > 0) {
        const excluded = new Set(body.ports_exclude as number[]);
        rows = rows.filter((row) => !excluded.has(row.port));
      }
      if (typeof body.presence_state === "string") {
        rows = rows.filter((row) => row.presence_state === body.presence_state);
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/asset/service-tracking/count-by-port") {
      const listed = this.answer("/asset/service-tracking/list", body) as { data: typeof FIXTURE_SERVICES; count: number };
      const counts = new Map<number, { port: number; asset_count: number; protocol_name: string | null }>();
      for (const row of listed.data) {
        const item = counts.get(row.port) ?? { port: row.port, asset_count: 0, protocol_name: row.protocol_name };
        item.asset_count += 1;
        counts.set(row.port, item);
      }
      return { data: [...counts.values()], count: counts.size };
    }
    if (endpoint === "/asset/service-tracking/count-by-protocol-name") {
      const listed = this.answer("/asset/service-tracking/list", body) as { data: typeof FIXTURE_SERVICES; count: number };
      const counts = new Map<string, { protocol_id: number | null; protocol_name: string | null; count: number }>();
      for (const row of listed.data) {
        const key = `${row.protocol_id}:${row.protocol_name}`;
        const item = counts.get(key) ?? {
          protocol_id: row.protocol_id,
          protocol_name: row.protocol_name,
          count: 0,
        };
        item.count += 1;
        counts.set(key, item);
      }
      return { data: [...counts.values()], count: counts.size };
    }
    if (endpoint === "/asset/service-tracking/bulk-set-scan-enabled") {
      return { success: true, data: { success: true, updated: 1 } };
    }
    if (endpoint === "/crawler/get-settings") {
      return { data: { exclude_urls: [], include_urls: [], headers: {} } };
    }
    if (endpoint === "/crawler/list-alls") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { data: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      let rows = FIXTURE_CRAWLED_URLS;
      if (typeof body.asset === "string" && body.asset.trim()) {
        rows = rows.filter((row) => row.asset === body.asset);
      }
      if (Array.isArray(body.asset_ids) && body.asset_ids.length > 0) {
        const ids = new Set(body.asset_ids as number[]);
        rows = rows.filter((row) => ids.has(row.asset_id));
      }
      if (Array.isArray(body.port) && body.port.length > 0) {
        const ports = new Set(body.port as number[]);
        rows = rows.filter((row) => ports.has(row.port));
      }
      if (typeof body.endpoint === "string" && body.endpoint.trim()) {
        const query = body.endpoint.toLowerCase();
        rows = rows.filter((row) => row.endpoint.toLowerCase().includes(query));
      }
      if (Array.isArray(body.method) && body.method.length > 0) {
        const methods = new Set((body.method as string[]).map((value) => value.toUpperCase()));
        rows = rows.filter((row) => methods.has(row.method));
      }
      if (Array.isArray(body.status_code) && body.status_code.length > 0) {
        const codes = new Set(body.status_code as number[]);
        rows = rows.filter((row) => codes.has(row.status_code));
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/crawler/extension-surface-stats") {
      return { capture_enabled: true, scanable_url_count: 4 };
    }
    if (endpoint === "/threatintelligence/list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { data: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      let rows = FIXTURE_THREAT_ROWS;
      if (Array.isArray(body.asset_ids) && body.asset_ids.length > 0) {
        const ids = new Set(body.asset_ids as number[]);
        rows = rows.filter((row) => ids.has(row.asset_id));
      }
      if (typeof body.asset === "string" && body.asset.trim()) {
        rows = rows.filter((row) => row.asset === body.asset);
      }
      if (typeof body.status === "number") {
        rows = rows.filter((row) => row.status === body.status);
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { data: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/dashboard/terminal/v2") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: {
            items: [],
            metadata: { total: 0, page: 1, per_page: 20, total_pages: 0, has_next: false, has_prev: false, cloud_ips: [] },
            scope: "restricted_empty",
          },
          message: "This token is restricted and its assets are gone.",
        };
      }
      let rows = FIXTURE_TERMINAL_LINES;
      if (typeof body.asset === "string" && body.asset.trim()) {
        rows = rows.filter((row) => row.data.asset === body.asset);
      }
      if (Array.isArray(body.severity) && body.severity.length > 0) {
        const severities = new Set(body.severity as number[]);
        rows = rows.filter((row) => severities.has(row.data.severity));
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      const paged = rows.slice(start, start + perPage);
      return {
        items: paged,
        metadata: {
          total: rows.length,
          page,
          per_page: perPage,
          total_pages: Math.ceil(rows.length / Math.max(perPage, 1)),
          has_next: start + perPage < rows.length,
          has_prev: page > 1,
          cloud_ips: ["203.0.113.50", "203.0.113.51"],
        },
      };
    }
    if (
      endpoint === "/dashboard/get-monthly-total-stats" ||
      endpoint === "/dashboard/get-monthly-total-url" ||
      endpoint === "/dashboard/get-monthly-unique-request"
    ) {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      if (endpoint === "/dashboard/get-monthly-total-stats") {
        return [
          {
            month: "2026-12",
            scan_executions: 42,
            finished: 30,
            error: 4,
            inaccessible: 2,
            with_findings: 12,
            total_url: 120,
            total_uniq_request: 80,
          },
        ];
      }
      if (endpoint === "/dashboard/get-monthly-total-url") {
        return [
          { month: "2026-12", total_url: 120 },
          { month: "2026-11", total_url: 100 },
        ];
      }
      return [
        { month: "2026-12", total_uniq_request: 80 },
        { month: "2026-11", total_uniq_request: 70 },
      ];
    }
    if (endpoint === "/dashboard/timeline-list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { items: [], scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return { items: FIXTURE_TIMELINE_ITEMS };
    }
    if (endpoint === "/dashboard/active-timeline") {
      return { total_count: 2 };
    }
    if (endpoint === "/scan/schedule/list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { scheduled_scans: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      let rows = [
        {
          id: 1001,
          cron_expression: "0 0-6 * * *",
          readable_cron_expression: "Skip window: hours 0-6",
          if_all_asset: false,
          until_date: Date.parse("2027-01-01T00:00:00Z"),
          enabled: true,
          assets: [{ id: ASSETS[0].id, asset: ASSETS[0].asset }],
          added_at: Date.parse("2026-01-01T00:00:00Z"),
        },
        ...Array.from({ length: 104 }, (_row, index) => ({
          id: 1002 + index,
          cron_expression: "0 8-20 * * *",
          readable_cron_expression: "Skip window: hours 8-20",
          if_all_asset: false,
          until_date: Date.parse("2027-01-01T00:00:00Z"),
          enabled: true,
          assets: [{ id: ASSETS[1].id, asset: ASSETS[1].asset }],
          added_at: Date.parse("2026-01-01T00:00:00Z") + index,
        })),
      ];
      if (Array.isArray(body.asset_ids) && body.asset_ids.length > 0) {
        const ids = new Set(body.asset_ids as number[]);
        rows = rows.filter(
          (row) => row.if_all_asset || (row.assets || []).some((asset) => ids.has(asset.id))
        );
      }
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { scheduled_scans: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/scan/schedule/add" || endpoint === "/scan/schedule/update") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true };
    }
    if (endpoint === "/scan/schedule/disable") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true };
    }
    if (endpoint === "/scan/cancel-group-scan") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, cancelled: body.group_scan_slug };
    }
    if (endpoint === "/scan/slow-mode/get") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { enabled: false, workers: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return { enabled: false, workers: 4 };
    }
    if (endpoint === "/scan/slow-mode/set") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { enabled: Boolean(body.enabled), workers: Number(body.workers ?? 4) };
    }
    if (endpoint === "/scan/emergency-stop/get") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { ttl: 0, asset_stops: [], scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return {
        ttl: 0,
        asset_stops: [
          {
            stop_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            labels: [ASSETS[0].asset],
            count: 1,
            expires_at: Math.floor(Date.now() / 1000) + 5 * 24 * 3600,
          },
        ],
      };
    }
    if (endpoint === "/scan/emergency-stop/set") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const expiresAt = Math.floor(Date.now() / 1000) + 5 * 24 * 3600;
      if (body.tag || (Array.isArray(body.asset_ids) && body.asset_ids.length)) {
        return {
          stop_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          count: Array.isArray(body.asset_ids) ? body.asset_ids.length : 2,
          expires_at: expiresAt,
        };
      }
      return { ok: true, account_wide: true };
    }
    if (endpoint === "/scan/emergency-stop/cancel") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true };
    }
    if (endpoint === "/mail-queue/add") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true };
    }
    if (endpoint === "/mail-queue/shareable-email/add") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return {
        link: "https://app.s4e.io/s?token=fixture-share",
        url: "https://app.s4e.io/s?token=fixture-share",
        valid_until: Date.parse("2027-01-01T00:00:00Z"),
      };
    }
    if (endpoint === "/integrate/send") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, integration_endpoint: body.integration_endpoint };
    }
    if (endpoint === "/insights/summary") {
      if (this.profile === "restricted") {
        return { success: true, data: { scope: "restricted_empty" }, message: "This token is restricted and its assets are gone." };
      }
      return {
        score: 72,
        score_change: 3,
        open_issues: 12,
        open_issues_change: -2,
        scan_coverage_percent: 80,
        excluded_asset_count: 1,
        ssl_expiring_count: 2,
        risk_change: 3,
        critical_issues: 1,
        critical_issues_change: 0,
        average_fix_time_seconds: 86400,
        range: { start_date: 1, end_date: 2, days: Number(body.range ?? 7) },
      };
    }
    if (endpoint === "/insights/category-trends") {
      if (this.profile === "restricted") {
        return { success: true, data: { categories: [], count: 0, scope: "restricted_empty" }, message: "This token is restricted and its assets are gone." };
      }
      return {
        categories: [
          { slug: "web-vulnerabilities", name: "Web", start_count: 4, end_count: 6, change: 2 },
          { slug: "ssl-controls", name: "SSL", start_count: 1, end_count: 1, change: 0 },
        ],
        count: 2,
      };
    }
    if (endpoint === "/insights/risk-changes") {
      if (this.profile === "restricted") {
        return { success: true, data: { assets: [], count: 0, scope: "restricted_empty" }, message: "This token is restricted and its assets are gone." };
      }
      return {
        assets: [
          { asset_id: 1001, asset: ASSETS[0].asset, risk_score: 70, compare_risk_score: 80, risk_change: -10 },
          { asset_id: 11, asset: ASSETS[1].asset, risk_score: 75, compare_risk_score: 60, risk_change: 15 },
        ],
        count: 2,
      };
    }
    if (endpoint === "/insights/ssl-expiry") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { certificates: [], count: 0, stats: { expired_count: 0, expiring_within_count: 0 }, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      const rows = [
        { asset: ASSETS[0].asset, asset_id: ASSETS[0].id, days_left: 5, expire_date: Date.parse("2026-12-08T00:00:00Z") },
        { asset: ASSETS[1].asset, asset_id: ASSETS[1].id, days_left: -2, expire_date: Date.parse("2026-12-01T00:00:00Z") },
      ];
      const includeExpired = body.include_expired !== false;
      const filtered = includeExpired ? rows : rows.filter((row) => Number(row.days_left) >= 0);
      return {
        certificates: filtered,
        count: filtered.length,
        stats: { expired_count: 1, expiring_within_count: 1 },
      };
    }
    if (endpoint === "/insights/inventory-counts") {
      if (this.profile === "restricted") {
        return { success: true, data: { scope: "restricted_empty" }, message: "This token is restricted and its assets are gone." };
      }
      return {
        live_domain_count: 2,
        passive_domain_count: 1,
        live_subdomain_count: 1,
        passive_subdomain_count: 0,
        live_ip_count: 1,
        passive_ip_count: 0,
      };
    }
    if (endpoint === "/notification/list") {
      if (this.profile === "restricted") {
        return { success: true, data: { notifications: [], count: 0, scope: "restricted_empty" }, message: "This token is restricted and its assets are gone." };
      }
      return {
        notifications: [
          { id: 1, notification_title: "Shareable link visited", type: 2 },
          { id: 2, notification_title: "Weekly report ready", type: 0 },
        ],
        count: 2,
      };
    }
    if (
      endpoint === "/crawler/remove-excluded-urls" ||
      endpoint === "/crawler/remove-included-urls" ||
      endpoint === "/crawler/update-enrichment-setting"
    ) {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true };
    }
    if (endpoint === "/crawler/auth-session/get") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return {
        data: {
          asset_id: typeof body.asset_id === "number" ? body.asset_id : ASSETS[0].id,
          mode: "browser",
          source: "extension",
          status: "valid",
          expires_at: Date.now() + 86400000,
          last_verified_at: Date.now() - 3600000,
          updated_at: Date.now() - 3600000,
        },
      };
    }
    if (endpoint === "/scan/scan-categories-with-count") {
      return [
        { slug: "web-vulnerabilities", name: "Web vulnerabilities", count: 120, disabled: false },
        { slug: "ssl-controls", name: "SSL controls", count: 20, disabled: false },
        { slug: "dns-controls", name: "DNS controls", count: 15, disabled: false },
      ];
    }
    if (endpoint === "/scan/start-verify") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return {
        asset_id: body.asset_id,
        methods: [
          { method: "dns", record: "asset-verify=fixture-token" },
          { method: "file", path: "/.well-known/s4e-verify.txt", body: "fixture-token" },
          { method: "meta", content: '<meta name="s4e-verify" content="fixture-token" />' },
        ],
      };
    }
    if (endpoint === "/report/single-scan-result") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      const slug = String(body.scan_output_slug ?? "");
      const probe = probeRuns.get(slug);
      if (probe) {
        const result = pathProbeFixtureResult(probe.paths);
        return {
          name: "Path Probe Scanner",
          asset: probe.asset,
          severity: result.found > 0 ? 3 : 0,
          slug,
          scan_output_slug: slug,
          scan_status: 1,
          result,
        };
      }
      const hit = FIXTURE_FINDINGS.find((row) => row.slug === slug || row.scan_output_slug === slug);
      if (!hit) {
        return { success: false, message: "Report not found", error: "Report not found" };
      }
      return {
        name: hit.name,
        asset: hit.asset,
        severity: hit.severity,
        slug: hit.slug,
        scan_output_slug: hit.scan_output_slug,
        result: { summary: "fixture finding detail" },
      };
    }
    if (endpoint === "/user/branding/get") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return { company_name: "Fixture Co", logo_url: null, updated_at: Date.parse("2026-01-01T00:00:00Z") };
    }
    if (endpoint === "/user/branding/set") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return {
        company_name: body.company_name ?? null,
        logo_url: null,
        updated_at: Date.now(),
      };
    }
    if (endpoint === "/technology/get-tags") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { data: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return {
        data: [
          { id: 1, name: "prod", technology_count: 3, risk_score: 70 },
          { id: 2, name: "test", technology_count: 1, risk_score: 80 },
        ],
        count: 2,
      };
    }
    if (endpoint === "/report/generate") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, report: body.report, format: body.format, queued: true };
    }
    if (endpoint === "/asset/tags/delete" || endpoint === "/asset/tags/rename") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, tag: body.tag, ...(endpoint.endsWith("rename") ? { new_name: body.new_name } : {}) };
    }
    if (
      endpoint === "/asset/settings/update-scan-frequency" ||
      endpoint === "/asset/settings/security-txt"
    ) {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, ...body };
    }
    if (endpoint === "/report/security-txt/list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { rows: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      const rows = [
        { asset: ASSETS[0].asset, url: "https://alpha.example.test/.well-known/security.txt", status: "found" },
        { asset: ASSETS[1].asset, url: "https://beta.example.test/.well-known/security.txt", status: "missing" },
      ];
      const page = typeof body.page === "number" ? body.page : 1;
      const perPage = typeof body.per_page === "number" ? body.per_page : rows.length;
      const start = (page - 1) * perPage;
      return { rows: rows.slice(start, start + perPage), count: rows.length };
    }
    if (endpoint === "/scan/region/get") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { region: null, source: null, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return {
        asset_id: body.asset_id ?? ASSETS[0].id,
        region: "eu-frankfurt",
        region_name: "EU Frankfurt",
        area: "eu",
        source: body.asset || body.asset_id ? "asset" : "account",
      };
    }
    if (endpoint === "/scan/region/set") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, region: body.region, asset_ids: body.asset_ids ?? [] };
    }
    if (endpoint === "/scan/start-with-request") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const method = typeof body.method === "string" ? body.method : "GET";
      const url =
        typeof body.url === "string"
          ? body.url
          : typeof body.target === "string"
            ? body.target
            : "";
      const host = (() => {
        try {
          const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`;
          return new URL(withScheme).hostname;
        } catch {
          return String(url).split("/")[0] || "";
        }
      })();
      const known = ASSETS.some((row) => row.asset === host);
      if (!known) {
        return { success: false, message: "Asset not found", error: "Asset not found" };
      }
      if ((method === "GET" || method === "HEAD") && typeof body.body === "string" && body.body.length > 0) {
        return {
          success: false,
          message: "invalid_input: body is forbidden for GET and HEAD.",
          error: "invalid_input: body is forbidden for GET and HEAD.",
        };
      }
      return {
        slug: "req-scan-1",
        scan_slug: body.scan_slug || "xss",
        url,
        method,
      };
    }
    if (endpoint === "/scan/ai-generated/create") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      if (body.deploy_mode === "own_infrastructure") {
        return {
          success: false,
          message: "deploy_mode own_infrastructure is not available on this environment",
          error: "deploy_mode own_infrastructure is not available on this environment",
        };
      }
      if (String(body.description || "").includes("FORCE_AI_FAIL")) {
        return {
          success: false,
          message: "AI generation failed, nothing was created",
          error: "AI generation failed, nothing was created",
        };
      }
      return {
        custom_scan_slug: "ai-custom-1",
        title: body.title || String(body.description || "").slice(0, 100),
        status: "pending_approval",
        deploy_mode: body.deploy_mode || "team_review",
        max_score: body.max_score ?? 1,
        scan_interval: body.interval_hours ?? 24,
      };
    }
    if (endpoint === "/scan/ai-generated/list") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const scans = [
        { id: 1, name: "ai-xss", status: "approved", custom_scan_slug: "ai-xss-1" },
        { id: 2, name: "ai-sqli", status: "pending_approval", custom_scan_slug: "ai-custom-1" },
      ];
      let filtered = body.status
        ? scans.filter((row) => row.status === body.status)
        : scans;
      if (typeof body.custom_scan_slug === "string" && body.custom_scan_slug.trim()) {
        filtered = filtered.filter((row) => row.custom_scan_slug === body.custom_scan_slug);
      }
      return { scans: filtered, count: filtered.length };
    }
    if (endpoint.startsWith("/ai-analysis/")) {
      return this.answerAiAnalysis(endpoint, body);
    }
    if (endpoint === "/crawler/diff") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: {
            slug_a: null,
            slug_b: null,
            only_in_a: { count: 0, endpoints: [] },
            only_in_b: { count: 0, endpoints: [] },
            both: { count: 0, endpoints: [] },
            scope: "restricted_empty",
          },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return {
        asset_id: body.asset_id ?? ASSETS[0].id,
        slug_a: body.from || "crawl-a",
        slug_b: body.to || "crawl-b",
        only_in_a: { count: 2, endpoints: ["/old", "/legacy"] },
        only_in_b: { count: 1, endpoints: ["/new"] },
        both: { count: 3, endpoints: ["/", "/login", "/api"] },
      };
    }
    if (endpoint === "/team/list") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const members = [
        {
          email: "admin@example.test",
          name: "Admin",
          privileges: ["Admin"],
          added_at: "2024-01-01T00:00:00Z",
          status: "active",
        },
        {
          email: "member@example.test",
          name: "Member",
          privileges: ["View Report"],
          added_at: "2024-06-01T00:00:00Z",
          status: "invited",
        },
      ];
      return { members, count: members.length };
    }
    if (
      endpoint === "/team/invite" ||
      endpoint === "/team/update" ||
      endpoint === "/team/remove"
    ) {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, email: body.email };
    }
    if (endpoint === "/integration/list") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      let rows = [
        { slug: "email", name: "Email", category: "alert", connected: true, beta: false },
        { slug: "slack", name: "Slack", category: "alert", connected: true, beta: false },
        { slug: "dns-cloudflare", name: "Cloudflare", category: "dns", connected: false, beta: false },
      ];
      if (body.category) rows = rows.filter((row) => row.category === body.category);
      if (body.integration) rows = rows.filter((row) => row.slug === body.integration);
      return { integrations: rows, count: rows.length };
    }
    if (endpoint === "/integration/configure") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      if (body.auto_add !== undefined || body.tag !== undefined) {
        return {
          success: false,
          message: "not_configurable",
          error: "not_configurable",
          data: { ui_path: "/integrations", integration: body.integration },
        };
      }
      return { ok: true, integration: body.integration, enabled: body.enabled };
    }
    if (endpoint === "/user/settings/update") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, applied: body };
    }
    if (endpoint === "/token/list") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      const tokens = [
        {
          id: 1,
          name: "operator",
          masked_token: "****abcd",
          scope: "all",
          asset_count: 0,
          expires_at: Date.parse("2027-01-01T00:00:00Z"),
          status: "active",
        },
        {
          id: 2,
          name: "legacy",
          masked_token: "****zzzz",
          scope: "assets",
          asset_count: 2,
          expires_at: Date.parse("2020-01-01T00:00:00Z"),
          status: "expired",
        },
      ];
      const filtered = body.status ? tokens.filter((row) => row.status === body.status) : tokens;
      return { tokens: filtered, count: filtered.length };
    }
    if (endpoint === "/token/create") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return {
        id: 99,
        name: body.name,
        token: "fixture-token-ONCE",
        scope: body.scope,
        asset_count: Array.isArray(body.assets) ? body.assets.length : 0,
        expires_at: body.expires_at ?? Date.parse("2027-01-01T00:00:00Z"),
        note: "Store this token now. It is not shown again.",
      };
    }
    if (endpoint === "/token/revoke") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      if (body.name === "self" || body.id === 0) {
        return {
          success: false,
          message: "The calling token cannot revoke itself.",
          error: "The calling token cannot revoke itself.",
        };
      }
      return { ok: true, revoked: body.name || body.id };
    }
    if (endpoint === "/support/ticket") {
      if (this.profile === "restricted") {
        return { success: false, message: "Forbidden: restricted token", error: "Forbidden: restricted token" };
      }
      return { ok: true, ticket_id: "T-100", title: body.title };
    }
    if (endpoint.startsWith("/scan/start-") || endpoint.startsWith("/asset/settings/") || endpoint.startsWith("/crawler/")) {
      return { slug: nextFixtureScanSlug() };
    }
    if (
      endpoint.startsWith("/asset/handler/") ||
      endpoint.startsWith("/asset/tags/") ||
      endpoint.startsWith("/action/")
    ) {
      return { ok: true };
    }
    return { success: false, message: `fixture has no ${endpoint}`, error: `fixture has no ${endpoint}` };
  }
}

export function asClient(fixture: FixtureClient): S4EClient {
  return fixture as unknown as S4EClient;
}
