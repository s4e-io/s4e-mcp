"""Per-category scoring of an operator eval run (last-run.csv) against the eval yaml.

usage: score_v36.py last-run.csv sentences.yaml [--prefix Z]
Reports per category (first two id characters for Z rows): rows, tool accuracy, tool+args accuracy (where
args are expected), forbidden-argument violations (expect.args_forbidden: keys the model must not set to a
truthy value), and lists the failing ids.
"""
import csv
import json
import sys
from collections import defaultdict

import yaml

csv_path, yaml_path = sys.argv[1:3]
prefix = sys.argv[sys.argv.index("--prefix") + 1] if "--prefix" in sys.argv else ""
spec = {r["id"]: r for r in yaml.safe_load(open(yaml_path))}
cat = defaultdict(lambda: {"n": 0, "tool": 0, "args_n": 0, "args": 0, "forbid_n": 0, "forbid_bad": 0, "fail": []})
for row in csv.DictReader(open(csv_path, encoding="utf-8")):
    rid = row["id"]
    if not rid.startswith(prefix) or rid not in spec:
        continue
    c = cat[rid[:2] if rid.startswith("Z") else rid[:1]]
    c["n"] += 1
    ok = row["match"] == "1"
    c["tool"] += ok
    if row["args_expected"] not in ("", "{}"):
        c["args_n"] += 1
        good = ok and row["args_ok"] == "1"
        c["args"] += good
        if ok and not good:
            c["fail"].append(rid + ":args")
    if not ok:
        c["fail"].append(rid)
    forbid = spec[rid]["expect"].get("args_forbidden") or []
    if forbid:
        c["forbid_n"] += 1
        actual = json.loads(row["args_actual"] or "{}")
        if any(actual.get(k) for k in forbid):
            c["forbid_bad"] += 1
            c["fail"].append(rid + ":forbidden")
tot = defaultdict(int)
for k in sorted(cat):
    c = cat[k]
    print(f"{k}: rows {c['n']:3d} tool {c['tool']:3d}/{c['n']:<3d} args {c['args']:3d}/{c['args_n']:<3d} forbidden {c['forbid_bad']}/{c['forbid_n']}  fail {' '.join(c['fail'][:12])}")
    for key in ("n", "tool", "args_n", "args", "forbid_n", "forbid_bad"):
        tot[key] += c[key]
print(f"TOTAL rows {tot['n']} tool {tot['tool']}/{tot['n']} ({100*tot['tool']/max(1,tot['n']):.1f}%) args {tot['args']}/{tot['args_n']} forbidden {tot['forbid_bad']}/{tot['forbid_n']}")
