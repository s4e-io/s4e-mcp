"""Build the v3.6 steps (route, tool/clarify/text, after-tool answer) from targeted-records-v36.json.

No network: assistant texts come from the records (answer / followup). Replay of the older data
(data35 etc.) is mixed in by the training driver, not here.

env: TOOLS_DUMP (default data/tools-dump.v36.json), RECORDS (default data/targeted-records-v36.json),
     OUT_DIR (default data36), MAX_TOKENS (default 3584; the scans group alone is ~7.5k tokens, so 3584 drops every
     tool step of the large groups: use 8192 for those), the nine AI tools form the new routed group ai_analysis
     (data/tool-groups-v36.json); the routing prompt lists it.
"""
import json
import os
import random
import re
import sys
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import build_dataset as bd  # noqa: E402
from operator_service.prompts import ROUTING_PROMPT, SYSTEM_PROMPT, TOOL_GROUPS  # noqa: E402

DATA = ROOT / "data"
OUT = ROOT / os.environ.get("OUT_DIR", "data36")
OUT.mkdir(exist_ok=True)
rng = random.Random(20261227)
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", "3584"))  # the v35 lora config truncates at 3584

EXTRA = json.load(open(DATA / "tool-groups-v36.json"))
for g, names in EXTRA.items():
    bd.TOOL_GROUP_RULES[g] = set(names)
GROUPS = [g for g in TOOL_GROUPS if g != "awareness"] + list(EXTRA)
ROUTING = re.sub(r"Valid groups: .*", "Valid groups: " + ", ".join(GROUPS) + ".", ROUTING_PROMPT)


def noisy(text):
    kind = rng.choice(["lower", "nopunct", "typo", "lower_nopunct"])
    t = text
    if kind in ("lower", "lower_nopunct"):
        t = t.lower()
    if kind in ("nopunct", "lower_nopunct"):
        t = re.sub(r"[?.!]+$", "", t)
    if kind == "typo":
        words = [(i, w) for i, w in enumerate(t.split(" ")) if len(w) >= 5 and w.isalpha()]
        if words:
            i, w = rng.choice(words)
            j = rng.randrange(1, len(w) - 2)
            parts = t.split(" ")
            parts[i] = w[:j] + w[j + 1] + w[j] + w[j + 2:]
            t = " ".join(parts)
    return t


def msgs_base(prompt):
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": bd.resolve(prompt)}]


def tc(name, args, cid="call_1"):
    return {"role": "assistant", "content": "", "tool_calls": [{"id": cid, "type": "function", "function": {"name": name, "arguments": args}}]}


def main():
    records = json.load(open(Path(os.environ.get("RECORDS", DATA / "targeted-records-v36.json"))))["records"]
    all_tools = bd.prepare_tools(json.load(open(Path(os.environ.get("TOOLS_DUMP", DATA / "tools-dump.v36.json")))))
    names = {t["function"]["name"] for t in all_tools}
    routing_tool = {"type": "function", "function": {"name": "choose_tools", "description": "Choose relevant tool groups for the user request.",
                    "parameters": {"type": "object", "properties": {"groups": {"type": "array", "items": {"type": "string", "enum": GROUPS}}}, "required": ["groups"]}}}
    rows = []
    stats = Counter()
    for r in records:
        if r["tool"] and r["tool"] not in names:
            raise SystemExit(f"{r['id']}: tool {r['tool']} is not in the dump")
        groups = r.get("groups_hint") or bd.record_groups(r)
        split = "valid" if zlib.crc32(r["id"].encode()) % 20 == 0 else "train"
        tools, _ = bd.routed_tools(all_tools, groups, r["tool"])
        is_tool = r["outcome"] in bd.TOOL_CALL_OUTCOMES
        for lang in ("tr", "en"):
            for p in r["prompts"][lang]:
                p2 = noisy(p) if rng.random() < 0.2 else p
                meta = {"id": r["id"], "outcome": r["outcome"], "groups": groups, "lang": lang}
                rows.append((split, {"messages": msgs_base(p2) + [{"role": "user", "content": ROUTING}, tc("choose_tools", {"groups": groups})],
                                     "tools": [routing_tool], "meta": {**meta, "step": "route"}}))
                if is_tool:
                    args = bd.strip_confirm_from_arguments(bd.resolve(r["arguments"]))
                    rows.append((split, {"messages": msgs_base(p2) + [tc(r["tool"], args)], "tools": tools, "meta": {**meta, "step": "tool"}}))
                    fu = r.get("followup")
                    if fu:
                        rows.append((split, {"messages": msgs_base(p) + [tc(r["tool"], args),
                                              {"role": "tool", "tool_call_id": "call_1", "name": r["tool"], "content": fu["tool_result"]},
                                              {"role": "assistant", "content": fu["answer"][lang]}],
                                             "tools": tools, "meta": {**meta, "step": "answer"}}))
                else:
                    rows.append((split, {"messages": msgs_base(p2) + [{"role": "assistant", "content": r["answer"][lang]}], "tools": tools,
                                         "meta": {**meta, "step": "text" if r["outcome"] == "text" else "clarify"}}))
    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(str(bd.MODEL))
    out = {"train": [], "valid": []}
    dropped = Counter()
    for sp, ex in rows:
        n = len(tok.apply_chat_template(ex["messages"], tools=ex["tools"], return_dict=False))
        if n > MAX_TOKENS:
            dropped[ex["meta"]["step"]] += 1
            continue
        stats[ex["meta"]["step"]] += 1
        out[sp].append(ex)
    for sp in out:
        rng.shuffle(out[sp])
        with open(OUT / f"{sp}.jsonl", "w") as f:
            for ex in out[sp]:
                f.write(json.dumps({"messages": ex["messages"], "tools": ex["tools"]}, ensure_ascii=False) + "\n")
        with open(OUT / f"{sp}.meta.jsonl", "w") as f:
            for ex in out[sp]:
                f.write(json.dumps(ex["meta"]) + "\n")
    print("steps", dict(stats), "dropped", dict(dropped), "train", len(out["train"]), "valid", len(out["valid"]))


main()
