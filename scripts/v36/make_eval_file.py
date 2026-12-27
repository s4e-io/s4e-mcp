"""Write one eval yaml for the model runner (operator eval/run.py skips rows with writes: true).

usage: make_eval_file.py OUT.yaml sentences.yaml [more.yaml ...]
Every row gets writes: false, so write tools are scored on tool choice and arguments. Safe only against the
fixture MCP (MCP_FIXTURE=1): write tools there return an approval card and change nothing.
"""
import sys

import yaml

out, *srcs = sys.argv[1:]
rows = []
for s in srcs:
    rows += yaml.safe_load(open(s))
for r in rows:
    r["writes"] = False
yaml.safe_dump(rows, open(out, "w"), allow_unicode=True, sort_keys=False, width=10000)
print(len(rows), "rows ->", out)
