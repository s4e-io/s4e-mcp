/**
 * Help Tools
 */

import {
  ALL_TOPICS,
  TOPIC_CATEGORIES,
  TOPIC_DESCRIPTIONS,
} from "./topics.js";
import type { HelpTopic } from "./topics.js";

export {
  ALL_TOPICS,
  TOPIC_CATEGORIES,
  TOPIC_DESCRIPTIONS,
  USER_TOPICS,
  SCAN_TOPICS,
  ASSET_TOPICS,
  REPORT_TOPICS,
  DASHBOARD_TOPICS,
} from "./topics.js";
export type { HelpTopic } from "./topics.js";

/**
 * Returns help content for a specific topic
 */
export function getHelp(topic: HelpTopic | string = "overview"): string {
  const content = ALL_TOPICS[topic as HelpTopic];
  if (content) {
    return content;
  }

  // If topic not found, list available topics
  return `Topic "${topic}" not found.

Available topics:
${Object.entries(TOPIC_DESCRIPTIONS)
  .map(([key, desc]) => `- ${key}: ${desc}`)
  .join("\n")}

Example: "help about user:verify_token"`;
}

const FILLER_WORDS = new Set(["the", "a", "of", "and", "to", "how"]);

function topicWords(name: string): string[] {
  return name.split(/[:_]/).filter((word) => word !== "" && !FILLER_WORDS.has(word));
}

/**
 * Resolves a topic name that is close to a real one: "scan:full" is scan:full_scan and
 * "remediation:sql_injection" is remediation. Returns null when nothing is close, so an unknown
 * topic is still reported as unknown.
 */
export function resolveTopic(requested: string): HelpTopic | null {
  const has = (name: string): name is HelpTopic => Object.hasOwn(ALL_TOPICS, name);
  const name = requested.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (has(name)) return name;

  const [base = "", ...rest] = name.split(":");
  const wanted = topicWords(rest.join(":"));
  if (wanted.length > 0) {
    // The longest overlap wins; on a tie the topic with the fewest extra words.
    let best: { topic: HelpTopic; hits: number; extra: number } | null = null;
    for (const topic of Object.keys(ALL_TOPICS)) {
      if (!has(topic) || !topic.startsWith(`${base}:`)) continue;
      const words = topicWords(topic.slice(base.length + 1));
      // The word of the category itself ("scan" in scan:full_scan) says nothing about the match.
      const hits = wanted.filter((word) => word !== base && words.includes(word)).length;
      if (hits === 0) continue;
      const extra = words.length - hits;
      if (!best || hits > best.hits || (hits === best.hits && extra < best.extra)) best = { topic, hits, extra };
    }
    if (best) return best.topic;
  }
  for (const candidate of [base, `${base}s`, base.replace(/s$/, ""), `${base}:overview`, `${base.replace(/s$/, "")}:overview`]) {
    if (has(candidate)) return candidate;
  }
  return null;
}

/**
 * Lists all topics
 */
export function listTopics(): string {
  const categories = Object.entries(TOPIC_CATEGORIES)
    .map(([category, topics]) => {
      const topicList = topics
        .map((t) => `  - ${t}: ${TOPIC_DESCRIPTIONS[t as HelpTopic]}`)
        .join("\n");
      return `${category.toUpperCase()}:\n${topicList}`;
    })
    .join("\n\n");

  return `Available Help Topics:\n\n${categories}`;
}

/**
 * Suggests a topic based on keyword
 */
export function suggestTopic(keyword: string): HelpTopic | null {
  const lowerKeyword = keyword.toLowerCase();

  const keywordMap: Record<string, HelpTopic> = {
    // Token
    token: "user:verify_token",
    "api token": "user:api_token",
    "api key": "user:api_token",
    verify: "user:verify_token",

    // User
    account: "user:info",
    user: "user:info",
    profile: "user:info",

    // General
    "getting started": "quickstart",
    "quick start": "quickstart",
    issue: "troubleshooting",
    error: "troubleshooting",
    problem: "troubleshooting",
    "what is": "about",
    about: "about",

    // Scans
    scan: "scan:overview",
    "full scan": "scan:full_scan",
    "comprehensive scan": "scan:full_scan",
    "light scan": "scan:light_scan",
    "quick scan": "scan:light_scan",
    crawler: "scan:crawler_scan",
    "link discovery": "scan:crawler_scan",
    schedule: "scan:schedules",
    schedules: "scan:schedules",
    "skip window": "scan:schedules",
    "skip dates": "scan:schedules",

    // Assets
    asset: "asset:overview",
    domain: "asset:overview",
    "asset list": "asset:list_assets",
    "add asset": "asset_guide",
    verification: "asset:verify_asset",

    // Reports
    vulnerability: "report:overview",
    report: "report:overview",
    severity: "report:severity_summary",
    "vulnerability list": "report:get_vulnerabilities",
    export: "report:export_report",
    download: "report:export_report",
    pdf: "report:export_report",
    category: "report:vulnerability_categories",
    owasp: "report:vulnerability_categories",

    // Dashboard
    dashboard: "dashboard:overview",
    summary: "dashboard:security_summary",
    security: "dashboard:security_summary",
    "scan history": "dashboard:scan_history",
    history: "dashboard:scan_history",
    port: "dashboard:open_ports",
    "open port": "dashboard:open_ports",
    statistics: "dashboard:monthly_stats",
    monthly: "dashboard:monthly_stats",
    terminal: "dashboard:terminal",
    log: "dashboard:terminal",
  };

  for (const [key, topic] of Object.entries(keywordMap)) {
    if (lowerKeyword.includes(key)) {
      return topic;
    }
  }

  return null;
}
