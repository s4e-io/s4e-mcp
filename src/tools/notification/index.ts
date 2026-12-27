import { S4EClient } from "../../core/client.js";
import { S4EApiResponse } from "../../core/types.js";

export interface NotificationRow {
  id?: number;
  type?: number | string;
  notification_title?: string;
  notification_content?: string;
  title?: string;
  content?: string;
  insert_date?: number | string;
  if_read?: boolean;
  [key: string]: unknown;
}

export async function listNotifications(
  client: S4EClient,
  params: {
    status?: "alert" | "reminder";
    search_text?: string;
    page?: number;
    per_page?: number;
  } = {}
): Promise<S4EApiResponse<{ notifications: NotificationRow[]; count: number }>> {
  return client.request("/notification/list", {
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
    ...(params.status ? { status: params.status } : {}),
    ...(params.search_text ? { search_text: params.search_text } : {}),
  });
}
