/**
 * Reports hub generate and security.txt list API helpers.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export const REPORT_FORMATS = ["pdf", "csv", "json", "html", "docx"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export const REPORT_CATALOG: Record<string, { formats: ReportFormat[]; label: string }> = {
  "exec-risk": { formats: ["pdf"], label: "Executive risk" },
  "findings-export": { formats: ["pdf", "docx", "html", "csv", "json"], label: "Findings export" },
  "vuln-single": { formats: ["pdf", "html", "csv", "json"], label: "Single finding" },
  explore: { formats: ["csv"], label: "Explore" },
  "easm-services": { formats: ["csv", "json"], label: "Open services" },
  "missing-ports": { formats: ["csv"], label: "Missing ports" },
  "unverified-assets": { formats: ["csv", "json"], label: "Unverified assets" },
  "asset-inventory": { formats: ["pdf", "html", "csv", "json"], label: "Asset inventory" },
  "threat-intel": { formats: ["csv"], label: "Threat intelligence" },
  "crawler-compare": { formats: ["csv"], label: "Crawler compare" },
  "crawler-latest": { formats: ["csv"], label: "Latest crawl" },
  "crawler-uniq": { formats: ["csv"], label: "Unique crawl requests" },
  "crawler-slug": { formats: ["csv"], label: "Crawl by slug" },
  "crawler-vuln": { formats: ["csv"], label: "Crawl vulnerable URLs" },
  "crawler-history": { formats: ["csv"], label: "Crawl history" },
};

export const REPORT_IDS = Object.keys(REPORT_CATALOG) as string[];

export const REPORT_ALIASES: Record<string, string> = {
  executive_summary: "exec-risk",
  asset_inventory: "asset-inventory",
  open_services: "easm-services",
  missing_ports: "missing-ports",
  unverified_assets: "unverified-assets",
  crawl_last: "crawler-latest",
  crawl_unique_requests: "crawler-uniq",
  crawl_history: "crawler-history",
};

export const REPORT_MAX_SPAN_MS = 366 * 24 * 60 * 60 * 1000;

export function normalizeReportId(
  raw: string
): { ok: true; id: string } | { ok: false; message: string } {
  const key = raw.trim();
  if (key === "crawl_coverage") {
    return {
      ok: false,
      message:
        'report "crawl_coverage" is not a hub report; use crawler-latest, crawler-uniq or crawler-history.',
    };
  }
  const id = REPORT_ALIASES[key] ?? key;
  if (!REPORT_CATALOG[id]) {
    return {
      ok: false,
      message: `Unknown report "${raw}". Allowed: ${REPORT_IDS.join(", ")}.`,
    };
  }
  return { ok: true, id };
}

export function defaultFormat(reportId: string): ReportFormat {
  return REPORT_CATALOG[reportId]!.formats[0]!;
}

export function assertFormatAllowed(
  reportId: string,
  format: string
): { ok: true; format: ReportFormat } | { ok: false; message: string } {
  const allowed = REPORT_CATALOG[reportId]!.formats;
  if (!allowed.includes(format as ReportFormat)) {
    return {
      ok: false,
      message: `Format "${format}" is not allowed for report "${reportId}". Allowed: ${allowed.join(", ")}.`,
    };
  }
  return { ok: true, format: format as ReportFormat };
}

export interface GenerateReportParams {
  report: string;
  format: ReportFormat;
  asset?: string;
  tag?: string;
  severity?: number[];
  status?: number[];
  date_from?: number;
  date_to?: number;
  finding?: string;
  scan_slug?: string;
  scan_slug_a?: string;
  scan_slug_b?: string;
}

export async function generateReport(
  client: S4EClient,
  params: GenerateReportParams
): Promise<S4EApiResponse<Record<string, unknown>>> {
  return client.request("/report/generate", {
    report: params.report,
    format: params.format,
    ...(params.asset ? { asset: params.asset } : {}),
    ...(params.tag ? { tag: params.tag } : {}),
    ...(params.severity?.length ? { severity: params.severity } : {}),
    ...(params.status?.length ? { status: params.status } : {}),
    ...(params.date_from !== undefined ? { date_from: params.date_from } : {}),
    ...(params.date_to !== undefined ? { date_to: params.date_to } : {}),
    ...(params.finding ? { finding: params.finding } : {}),
    ...(params.scan_slug ? { scan_slug: params.scan_slug } : {}),
    ...(params.scan_slug_a ? { scan_slug_a: params.scan_slug_a } : {}),
    ...(params.scan_slug_b ? { scan_slug_b: params.scan_slug_b } : {}),
  });
}

export async function listSecurityTxtReports(
  client: S4EClient,
  params: { page?: number; per_page?: number } = {}
): Promise<S4EApiResponse<{ rows?: unknown[]; data?: unknown[]; count?: number }>> {
  return client.request("/report/security-txt/list", {
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
  });
}
