import type { EvalSentence } from "./check.js";

export interface EvalEnv {
  asset?: string;
  asset_id?: string;
  asset_www?: string;
  asset_upper?: string;
  asset_typo?: string;
  ambiguous?: string;
  missing?: string;
}

const PLACEHOLDER = /\{\{([a-z_]+)\}\}/g;

function typoOf(asset: string): string {
  const dot = asset.indexOf(".");
  const head = dot >= 0 ? asset.slice(0, dot) : asset;
  const rest = dot >= 0 ? asset.slice(dot) : "";
  const first = head.charAt(0) === "a" ? "b" : "a";
  return `${first}${head.slice(1)}${rest}`;
}

export function buildEvalEnv(input: {
  asset?: string;
  asset_id?: string | number;
  ambiguous?: string;
}): EvalEnv {
  const asset = input.asset?.trim() || undefined;
  return {
    ...(asset ? { asset } : {}),
    ...(input.asset_id !== undefined && String(input.asset_id).trim()
      ? { asset_id: String(input.asset_id).trim() }
      : {}),
    ...(asset
      ? {
          asset_www: `https://www.${asset}/`,
          asset_upper: asset.toUpperCase(),
          asset_typo: typoOf(asset),
          missing: "no-such-asset.example.invalid",
        }
      : {}),
    ...(input.ambiguous?.trim() ? { ambiguous: input.ambiguous.trim() } : {}),
  };
}

export function referencedPlaceholders(value: unknown, found = new Set<string>()): Set<string> {
  if (typeof value === "string") {
    for (const match of value.matchAll(PLACEHOLDER)) found.add(match[1]);
  } else if (Array.isArray(value)) {
    for (const item of value) referencedPlaceholders(item, found);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) referencedPlaceholders(item, found);
  }
  return found;
}

function expandValue(value: unknown, env: EvalEnv): unknown {
  if (typeof value === "string") {
    return value.replace(PLACEHOLDER, (_match, name: string) => env[name as keyof EvalEnv] ?? "");
  }
  if (Array.isArray(value)) return value.map((item) => expandValue(item, env));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, expandValue(item, env)])
    );
  }
  return value;
}

export function expandSentence(sentence: EvalSentence, env: EvalEnv): EvalSentence | null {
  for (const name of referencedPlaceholders(sentence)) {
    if (!env[name as keyof EvalEnv]) return null;
  }
  return expandValue(sentence, env) as EvalSentence;
}
