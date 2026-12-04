# S4E operator eval, v1

A small, hand-audited benchmark for tool selection in a security operator: 359 natural-language
requests a user might type to S4E, each with the tool call a correct operator should make against
the s4e-mcp tool layer.

- File: `s4e-operator-eval-v1.jsonl` (one JSON object per line, UTF-8).
- Size: 359 sentences; 272 English, 82 Turkish, 5 other languages; 73 Turkish sentences carry an
  English twin (`twin_of`) with identical expectations so the language effect can be measured.
- Groups: A assets, B findings, C ports and services, D scans, E technology and CVE, F settings
  and alarms, G help and account, H custom checks (handoff), I declined by policy, J small talk
  and noise, K availability and misc, L finding groups, M finding status.
- Outcomes: `ok`, `candidates` (ambiguous asset), `error_code` (invalid input), `refused`
  (restricted token), `needs_approval` (a write without confirm), `handoff` (no tool can do it),
  `declined` (policy), `text` (a short answer without a tool), `runner` (checked by the harness).

## Provenance and privacy

The sentences were derived from real usage of the S4E assistant and then anonymised: every host,
IP, e-mail and customer name was replaced by a placeholder (`{{asset}}`, `{{asset_ip}}`,
`{{other_asset}}`, `{{ambiguous}}`, `{{missing}}`, `{{tag}}`, ...), identifiers were replaced by
synthetic values, and the wording was reviewed sentence by sentence. The file contains no customer
data. Placeholders are filled at run time from a fixture or from environment variables.

## Record schema

```json
{"id": "B02", "lang": "tr", "group": "B", "intent": "findings_by_asset",
 "sentence": "{{asset}} icin tespit edilen medium seviyedeki bulgulari getir.",
 "writes": false, "profile": null, "twin_of": null,
 "expected": {"tool": "get_vulnerabilities", "accept": [], "outcome": "ok",
              "args": {"asset": "{{asset}}", "severity": [3]}, "text_ok": false}}
```

- `expected.tool`: the tool a correct operator calls first, after catalog browsing calls such as
  `find_assets`, `list_scans` or `list_technologies`, which are not scored.
- `expected.accept`: other tools that also count as correct.
- `expected.args`: the arguments that must be present; free-text arguments (`description`,
  `topic`) are not scored, `query`, `name` and `search` are scored by containment.
- `expected.text_ok`: a short text answer without a tool is also correct.
- `writes`: the sentence would change data; such sentences are never run against a live account.
- `profile`: `restricted` marks sentences run with a token that may not see any asset.

## Scoring

Tool accuracy: the first scored tool equals `expected.tool` or is in `expected.accept`.
Tool and argument accuracy: additionally every scored key in `expected.args` matches.
Reference implementation: `test/eval/` in this repository (fixture mode, no network) and the
operator eval runner in `s4e-operator`.

## Licence

CC BY 4.0. Attribution: S4E (Security 4 Everyone).

## v2: bilingual and test-ready

`s4e-operator-eval-v2.jsonl` (286 records) folds each Turkish sentence and its English twin into one
record and adds a translation for every record that existed in one language only, so every record
carries `prompt.tr` and `prompt.en` with identical placeholders and expectations. Prompts in the
I and J groups (policy declines, noise) are copied or translated literally so the policy guard is
tested in both languages.

```json
{"id": "B02", "group": "B", "intent": "findings_by_asset",
 "prompt": {"tr": "{{asset}} icin tespit edilen medium seviyedeki bulgulari getir.",
            "en": "Show medium severity findings for {{asset}}."},
 "tool": "get_vulnerabilities", "arguments": {"asset": "{{asset}}", "severity": [3]},
 "accept": [], "outcome": "ok", "text_ok": false, "writes": false, "profile": null,
 "endpoints": ["/asset/info/list", "/report/list"]}
```

- `endpoints`: the public API paths the tool touched when the record was run in fixture mode
  (measured, not guessed). Records answered without an API call (declined, handoff, help, text)
  have an empty list. 35 distinct endpoints are covered.
- Build: `npm run dataset` regenerates the file from `test/eval/sentences.yaml` and
  `datasets/translations.v2.json`; the command fails when a record lacks a language.
