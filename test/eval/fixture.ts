import type { S4EClient } from "../../src/core/client.js";
import { buildEvalEnv, type EvalEnv } from "./placeholders.js";

const ASSETS = [
  { id: 1001, asset: "alpha.example.test", asset_type: "domain" },
  { id: 11, asset: "beta.example.test", asset_type: "domain" },
  { id: 12, asset: "beta.other.test", asset_type: "domain" },
  { id: 20, asset: "gamma.example.test", asset_type: "domain" },
];

export const FIXTURE_EVAL_ENV: EvalEnv = buildEvalEnv({
  asset: ASSETS[0].asset,
  asset_id: ASSETS[0].id,
  ambiguous: "beta",
});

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

  private answer(endpoint: string, body: Record<string, unknown>): unknown {
    if (endpoint === "/asset/info/list") {
      if (this.profile === "restricted") {
        return {
          success: true,
          data: { asset: [], count: 0, scope: "restricted_empty" },
          message: "This token is restricted and its assets are gone.",
        };
      }
      return { asset: ASSETS, count: ASSETS.length };
    }
    if (endpoint === "/asset/info/detail") {
      const id = body.asset_id as number | undefined;
      const row = ASSETS.find((asset) => asset.id === id);
      if (!row) return { success: false, message: "Asset not found", error: "Asset not found" };
      return { id: row.id, asset: row.asset, asset_type: row.asset_type, if_premium: true };
    }
    if (endpoint === "/report/list") {
      return {
        report: [{ name: "SQL injection", asset: ASSETS[0].asset, severity: 5, report_status: 0 }],
        total_count: 1,
      };
    }
    if (endpoint === "/report/get-severities") {
      return [{ severity: 5, count: 1 }];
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
      return { data: [{ asset: ASSETS[0].asset, scan_type: 1, scan_status: 1, finished_at: 1 }] };
    }
    if (endpoint === "/report/report-history") {
      return { report: [{ name: "SQL injection", asset: ASSETS[0].asset }], total_count: 1 };
    }
    if (endpoint === "/risk/asset-score") {
      return { asset_risk: [{ asset_id: 1001, risk_score: 80, parameters: null }], count: 1 };
    }
    if (endpoint.startsWith("/scan/start-") || endpoint.startsWith("/asset/settings/") || endpoint.startsWith("/crawler/")) {
      return { scan_id: "eval-scan" };
    }
    return { success: false, message: `fixture has no ${endpoint}`, error: `fixture has no ${endpoint}` };
  }
}

export function asClient(fixture: FixtureClient): S4EClient {
  return fixture as unknown as S4EClient;
}
