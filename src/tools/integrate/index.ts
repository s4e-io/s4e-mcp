/**
 * Integration send helper (Slack / Discord).
 */

import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export type IntegrationChannel = "slack" | "discord";

const ENDPOINT_BY_CHANNEL: Record<IntegrationChannel, string> = {
  slack: "send-slack-message",
  discord: "send-discord-message",
};

export async function sendIntegrationMessage(
  client: S4EClient,
  params: { integration: IntegrationChannel; message: string }
): Promise<S4EApiResponse<unknown>> {
  return client.request("/integrate/send", {
    integration_endpoint: ENDPOINT_BY_CHANNEL[params.integration],
    param: { message: params.message },
  });
}
