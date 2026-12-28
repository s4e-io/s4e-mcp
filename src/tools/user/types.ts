/**
 * User related types
 */

export interface S4EUserInfo {
  id: number;
  email: string;
  name?: string;
  surname?: string;
  position?: string;
  industry?: string;
  privileges: string[];
  scope?: "all" | "assets" | "restricted_empty";
  asset_ids?: number[];
  expires_at?: number | null;
  permissions?: { read: boolean; write: boolean };
  two_factor_auth: boolean;
  extension_usage: boolean;
  scheme: string;
  layout: string;
  [key: string]: unknown;
}
