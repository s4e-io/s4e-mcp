import type { S4EClient } from "../../src/core/client.js";
import { buildEvalEnv, type EvalEnv } from "./placeholders.js";

const ASSETS = [
  { id: 1001, asset: "alpha.example.test", asset_type: "domain", if_verified: true },
  { id: 11, asset: "beta.example.test", asset_type: "domain", if_verified: true },
  { id: 12, asset: "beta.other.test", asset_type: "domain", if_verified: false },
  { id: 20, asset: "gamma.example.test", asset_type: "domain", if_verified: false },
  { id: 30, asset: "192.0.2.10", asset_type: "ip", if_verified: true },
];

export const FIXTURE_EVAL_ENV: EvalEnv = buildEvalEnv({
  asset: ASSETS[0].asset,
  asset_id: ASSETS[0].id,
  ambiguous: "beta",
  asset_ip: ASSETS[4].asset,
});

export const FIXTURE_FINDINGS = [
  { name: "SQL injection", asset: "alpha.example.test", severity: 5, report_status: 0 },
  { name: "XSS", asset: "alpha.example.test", severity: 4, report_status: 0 },
  { name: "Clickjacking", asset: "alpha.example.test", severity: 3, report_status: 1 },
  { name: "Login form over HTTP", asset: "alpha.example.test", severity: 2, report_status: 1 },
];

export const FIXTURE_TECHNOLOGIES = [
  { name: "nginx", version: "1.24.0", asset: "alpha.example.test" },
  { name: "WordPress", version: "6.4", asset: "alpha.example.test" },
];

export const FIXTURE_CVES = [
  { cve: "CVE-2024-3094", asset: "alpha.example.test" },
  { cve: "CVE-2025-24813", asset: "alpha.example.test" },
];

export interface RecordedCall {
  endpoint: string;
  body: Record<string, unknown>;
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
      if (typeof body.search_text === "string" && body.search_text) {
        rows = rows.filter((row) => row.asset.includes(body.search_text as string));
      }
      if (typeof body.if_verified === "boolean") {
        rows = rows.filter((row) => row.if_verified === body.if_verified);
      }
      return { asset: rows, count: rows.length };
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
      return { report: FIXTURE_FINDINGS, total_count: FIXTURE_FINDINGS.length };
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
      return [{ port: 443, count: 1 }];
    }
    if (endpoint === "/scan/history-group-scan") {
      return {
        data: [
          { asset: ASSETS[0].asset, scan_type: "full", scan_status: 1, finished_at: 1 },
          { asset: ASSETS[0].asset, scan_type: "light", scan_status: 1, finished_at: 2 },
          { asset: ASSETS[0].asset, scan_type: "crawler", scan_status: 1, finished_at: 3 },
        ],
      };
    }
    if (endpoint === "/scan/get-activity-logs") {
      return [{ desc: "scan started", level: "info", timestamp: 1 }];
    }
    if (endpoint === "/scan/list") {
      return {
        scans: [
          { slug: "xss", name: "XSS check" },
          { slug: "sql-injection", name: "SQL injection check" },
          { slug: "dns", name: "DNS records check" },
          { slug: "ping", name: "Ping check" },
          { slug: "clickjacking", name: "Clickjacking check" },
        ],
        total_count: 5,
      };
    }
    if (endpoint === "/scan/start-single-scan") {
      if (body.slug === "no-such-check") {
        return { success: false, message: "Scan not found", error: "Scan not found" };
      }
      return { scan_id: "eval-scan" };
    }
    if (endpoint === "/report/report-history") {
      return { report: [{ name: "SQL injection", asset: ASSETS[0].asset }], total_count: 1 };
    }
    if (endpoint === "/risk/asset-score") {
      return { asset_risk: [{ asset_id: 1001, risk_score: 80, parameters: null }], count: 1 };
    }
    if (endpoint === "/risk/get-asset-score-history") {
      return { data: [{ asset_id: 1001, risk_score: 80, calculated_at: 1 }], count: 1 };
    }
    if (endpoint === "/risk/user-score") {
      return { user_risk: [], count: 0 };
    }
    if (endpoint === "/asset/handler/bulk-asset-ownership-check") {
      const assets = Array.isArray(body.assets) ? (body.assets as string[]) : [];
      return { results: assets.map((asset) => ({ asset, available: true })) };
    }
    if (endpoint === "/asset/tags/list") {
      return [
        { id: 1, name: "prod", asset_count: 1 },
        { id: 2, name: "test", asset_count: 1 },
      ];
    }
    if (endpoint === "/action/info/list" || endpoint === "/action/handler/list-my") {
      return { data: [], count: 0 };
    }
    if (endpoint.startsWith("/asset/service-tracking/")) {
      return { data: [], count: 0 };
    }
    if (endpoint === "/technology/list") {
      return FIXTURE_TECHNOLOGIES;
    }
    if (endpoint === "/cve/list") {
      return FIXTURE_CVES;
    }
    if (endpoint === "/crawler/get-settings") {
      return { data: { exclude_urls: [], include_urls: [], headers: {} } };
    }
    if (endpoint.startsWith("/scan/start-") || endpoint.startsWith("/asset/settings/") || endpoint.startsWith("/crawler/")) {
      return { scan_id: "eval-scan" };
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
