import { AsyncLocalStorage } from "node:async_hooks";

import {
  createPending,
  FIXTURE_APPROVAL_TOKEN_HASH,
  getApprovalTtlMs,
} from "./approval-store.js";

export const APPROVAL_LINE =
  "Use when: a write tool has a known target input; preview first, then call with confirm: true.";

export type ApprovalContext = {
  tool: string;
  tokenHash: string;
};

/** Set by the HTTP dispatch around each tool handler; unit tests fall back to the fixture hash. */
export const approvalContext = new AsyncLocalStorage<ApprovalContext>();

export function runWithApprovalContext<T>(ctx: ApprovalContext, fn: () => T): T {
  return approvalContext.run(ctx, fn);
}

export const WRITE_TOOL_NAMES = [
  "start_full_scan",
  "start_light_scan",
  "start_crawler_scan",
  "start_single_scan",
  "scan_http_request",
  "create_ai_scan",
  "add_assets",
  "add_excluded_urls",
  "add_included_urls",
  "update_crawler_header",
  "assign_asset_tag",
  "unassign_asset_tag",
  "update_asset_description",
  "update_asset_scan_categories",
  "assign_action",
  "update_action",
  "trigger_action",
  "delete_action",
  "set_service_scan_enabled",
  "set_finding_status",
  "generate_report",
  "delete_tag",
  "rename_tag",
  "update_scan_frequency",
  "set_security_txt_reporting",
  "set_scan_region",
  "invite_team_member",
  "update_team_member",
  "remove_team_member",
  "configure_integration",
  "update_user_settings",
  "create_api_token",
  "revoke_api_token",
  "create_support_ticket",
  "set_advanced_security",
  "delete_assets",
  "add_schedule",
  "update_schedule",
  "disable_schedule",
  "cancel_scan",
  "set_slow_mode",
  "set_emergency_stop",
  "cancel_emergency_stop",
  "send_finding_email",
  "create_shareable_link",
  "send_integration_message",
  "update_enrichment_setting",
  "remove_included_urls",
  "remove_excluded_urls",
  "start_verification",
  "set_branding",
] as const;

export type WriteToolName = (typeof WRITE_TOOL_NAMES)[number];

export interface ApprovalPreview {
  action: string;
  target: { id: number | string; name: string };
  params: Record<string, unknown>;
  effect: string;
}

export function isConfirmed(params: Record<string, unknown>): boolean {
  return params.confirm === true;
}

export function needsApproval(
  preview: ApprovalPreview,
  params: Record<string, unknown>
): {
  ok: false;
  code: "needs_approval";
  preview: ApprovalPreview;
  confirm_with: { approval_id: string };
  expires_in_seconds: number;
} {
  const ctx = approvalContext.getStore();
  const tool = ctx?.tool ?? preview.action;
  const tokenHash = ctx?.tokenHash ?? FIXTURE_APPROVAL_TOKEN_HASH;
  const approvalId = createPending(tool, tokenHash, params);
  return {
    ok: false,
    code: "needs_approval",
    preview,
    confirm_with: { approval_id: approvalId },
    expires_in_seconds: Math.floor(getApprovalTtlMs() / 1000),
  };
}
