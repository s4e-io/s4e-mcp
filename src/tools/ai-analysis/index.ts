/**
 * AI analysis API helpers (public API, token in the body like every other call).
 * Dynamic analysis is started on an asset; static analysis works on an archive the chat
 * client uploaded first (archive_id), so no file ever travels through the model.
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

type Obj = Record<string, unknown>;

export function getAiAnalysisOptions(client: S4EClient): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/options", {});
}

export function startAiAnalysis(client: S4EClient, params: Obj): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/start", params);
}

export function listAiAnalyses(
  client: S4EClient,
  params: { asset_id?: number; order_by?: string; order_type?: string } = {}
): Promise<S4EApiResponse<unknown>> {
  return client.request<unknown>("/ai-analysis/list", {
    ...(params.asset_id !== undefined ? { asset_id: params.asset_id } : {}),
    ...(params.order_by ? { order_by: params.order_by } : {}),
    ...(params.order_type ? { order_type: params.order_type } : {}),
  });
}

export function getAiAnalysisRunning(client: S4EClient): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/running", {});
}

export function getAiAnalysisRun(client: S4EClient, runId: string): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/run", { run_id: runId });
}

export function getAiAnalysisLive(client: S4EClient, runId: string): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/run/live", { run_id: runId });
}

export function stopAiAnalysis(client: S4EClient, runId: string): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/run/stop", { run_id: runId });
}

export function getAiAnalysisPdf(client: S4EClient, runId: string) {
  return client.requestBinary("/ai-analysis/run/pdf", { run_id: runId });
}

/** Runs the AI check of one finding. Without `consent` the endpoint only reads the latest check. */
export function reviewFindingAi(
  client: S4EClient,
  params: { slug: string; consent: boolean }
): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/finding/review", params);
}

export function planStaticAnalysis(
  client: S4EClient,
  params: { archive_id: string; verify?: boolean; agentic?: boolean; fix?: boolean }
): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/static/plan", params);
}

export function startStaticAnalysis(
  client: S4EClient,
  params: { archive_id: string; consent: boolean; verify?: boolean; agentic?: boolean; fix?: boolean }
): Promise<S4EApiResponse<Obj>> {
  return client.request<Obj>("/ai-analysis/static/start", params);
}
