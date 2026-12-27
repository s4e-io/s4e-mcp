"""Fail when a training prompt equals or nearly equals an eval sentence.

usage: overlap_check.py <records.json> <sentences.yaml> [more sentences.yaml ...]
Normalisation: lower case, placeholders and hostnames become one token, punctuation dropped.
Near duplicate: SequenceMatcher ratio >= 0.88 or token Jaccard >= 0.8 (after normalisation).
Exit code 1 when anything is found. Prints the worst pairs.
"""
import difflib
import json
import re
import sys

import yaml


def norm(text):
    t = text.lower()
    t = re.sub(r"\{\{[a-z0-9_]+\}\}", " ph ", t)
    t = re.sub(r"https?://", " ", t)
    t = re.sub(r"\b[a-z0-9.-]+\.(test|invalid|example)\b/?", " host ", t)
    t = re.sub(r"[^\w\s]", " ", t, flags=re.UNICODE)
    return " ".join(t.split())


def jaccard(a, b):
    sa, sb = set(a.split()), set(b.split())
    return len(sa & sb) / max(1, len(sa | sb))


def main():
    records = json.load(open(sys.argv[1]))["records"]
    evals = []
    for path in sys.argv[2:]:
        evals += [(r["id"], r["sentence"]) for r in yaml.safe_load(open(path))]
    ev = [(i, s, norm(s)) for i, s in evals]
    exact, near = [], []
    prompts = [(r["id"], p) for r in records for lang in ("tr", "en") for p in r["prompts"][lang]]
    for rid, p in prompts:
        n = norm(p)
        for eid, es, en in ev:
            if n == en:
                exact.append((rid, p, eid, es))
                continue
            if abs(len(n) - len(en)) > max(len(n), len(en)) * 0.4:
                continue
            ratio = difflib.SequenceMatcher(None, n, en).ratio()
            jac = jaccard(n, en)
            if ratio >= 0.88 or jac >= 0.8:
                near.append((round(max(ratio, jac), 2), rid, p, eid, es))
    print(f"train prompts {len(prompts)}, eval sentences {len(ev)}, exact {len(exact)}, near {len(near)}")
    for x in exact:
        print("EXACT", x)
    for x in sorted(near, reverse=True)[:40]:
        print("NEAR", x)
    sys.exit(1 if exact or near else 0)


main()
