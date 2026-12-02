/**
 * Build datasets/s4e-operator-eval-v2.jsonl from test/eval/sentences.yaml.
 * Twins collapse into one bilingual record. Endpoints are measured by running each
 * record through the real tool handler against the fixture client.
 * Translations for records that exist in one language only come from
 * datasets/translations.v2.json (id -> { tr?: string, en?: string }).
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { loadSentences, type EvalSentence } from "../test/eval/check.js";
import { runSentence } from "../test/eval/run.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const sentencesPath = resolve(root, "test/eval/sentences.yaml");
const translationsPath = resolve(root, "datasets/translations.v2.json");
const outPath = resolve(root, "datasets/s4e-operator-eval-v2.jsonl");
const reportOnly = process.argv.includes("--missing");

const sentences = loadSentences(sentencesPath);
const byId = new Map(sentences.map((s) => [s.id, s]));
const translations: Record<string, { tr?: string; en?: string }> = existsSync(translationsPath)
  ? JSON.parse(readFileSync(translationsPath, "utf8"))
  : {};

const twinsOf = new Map<string, EvalSentence>();
for (const s of sentences) {
  const base = (s as { twin_of?: string }).twin_of;
  if (base) twinsOf.set(base, s);
}

const missing: { id: string; have: string; sentence: string }[] = [];
const records: Record<string, unknown>[] = [];

for (const s of sentences) {
  if ((s as { twin_of?: string }).twin_of) continue;
  const lang = (s as { lang?: string }).lang ?? "en";
  const twin = twinsOf.get(s.id);
  const prompt: Record<string, string> = {};
  if (lang === "tr") prompt.tr = s.sentence; else prompt.en = s.sentence;
  if (twin) {
    const twinLang = (twin as { lang?: string }).lang ?? "en";
    prompt[twinLang] = twin.sentence;
  }
  const t = translations[s.id] ?? {};
  if (!prompt.tr && t.tr) prompt.tr = t.tr;
  if (!prompt.en && t.en) prompt.en = t.en;
  if (!prompt.tr || !prompt.en) missing.push({ id: s.id, have: lang, sentence: s.sentence });

  const run = await runSentence(s);
  const endpoints = [...new Set(run.calls.map((c) => c.endpoint))];
  records.push({
    id: s.id,
    group: s.id[0],
    intent: (s as { intent?: string }).intent ?? null,
    prompt,
    tool: s.expect.tool ?? null,
    arguments: s.expect.args ?? {},
    accept: (s.expect as { accept?: string[] }).accept ?? [],
    outcome: s.expect.outcome,
    text_ok: Boolean((s.expect as { text_ok?: boolean }).text_ok),
    writes: Boolean(s.writes),
    profile: (s as { profile?: string }).profile ?? null,
    endpoints,
  });
}

if (reportOnly) {
  console.log(JSON.stringify(missing, null, 0));
  console.error(`records ${records.length}, missing translations ${missing.length}`);
} else {
  writeFileSync(outPath, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
  console.log(`wrote ${records.length} records to ${outPath}; missing translations: ${missing.length}`);
  if (missing.length > 0) process.exit(1);
}
