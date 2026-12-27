"""Replay every training record's tool call against a fixture MCP (start your own, fresh, on the port).

usage: replay_records.py records.json [port]
Substitutions so the fixture can answer: placeholders resolve like build_dataset.py, any other *.example.test
host becomes the fixture asset, 32-hex archive_id / run_id become the seeded fixture ids (a1 x16 run, b2 x16
archive). A call passes when the server does not reject the arguments (no invalid_input / schema error); the
class of the answer is reported (ok, needs_approval, not_found, other error) so a drifting fixture shows up.
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_client import Fixture  # noqa: E402

TRAIN = Path.home() / "training"
sys.path.insert(0, str(TRAIN))
import build_dataset as bd  # noqa: E402

records = json.load(open(sys.argv[1]))["records"]
fx = Fixture(int(sys.argv[2]) if len(sys.argv) > 2 else 8793)
SEED_RUN, SEED_ARCH = "a1" * 16, "b2" * 16


def fix(args):
    out = bd.strip_confirm_from_arguments(bd.resolve(args))
    out = json.loads(re.sub(r"[a-z0-9-]+\.example\.test", "alpha.example.test", json.dumps(out)))
    if "run_id" in out and re.fullmatch(r"[0-9a-f]{32}", str(out["run_id"])):
        out["run_id"] = SEED_RUN
    if "archive_id" in out and re.fullmatch(r"[0-9a-f]{32}", str(out["archive_id"])):
        out["archive_id"] = SEED_ARCH
    return out


def classify(res):
    t = res["text"]
    try:
        d = json.loads(t)
    except ValueError:
        return "invalid" if res["is_error"] else "ok"
    code = d.get("code") if isinstance(d, dict) else None
    if code in ("invalid_input",) or (res["is_error"] and "nvalid" in t):
        return "invalid"
    if code == "needs_approval":
        return "needs_approval"
    if code in ("not_found", "archive_not_found", "asset_not_found") or "not found" in t.lower():
        return "not_found"
    if isinstance(d, dict) and d.get("ok") is False or res["is_error"]:
        return "error:" + str(code)
    return "ok"


names = {t["name"] for t in fx.tools()}
stats, bad = Counter(), []
# stop_ai_analysis first: the seeded run moves queued, running, done with every status read
for r in sorted(records, key=lambda x: x["tool"] != "stop_ai_analysis"):
    if not r["tool"] or r["outcome"] not in bd.TOOL_CALL_OUTCOMES:
        stats["skipped (no tool call)"] += 1
        continue
    if r["tool"] not in names:
        stats["unknown tool"] += 1
        bad.append((r["id"], "unknown tool " + r["tool"]))
        continue
    args = fix(r["arguments"])
    res = fx.call(r["tool"], args)
    cls = classify(res)
    stats[cls] += 1
    if cls == "invalid":
        bad.append((r["id"], r["tool"], args, res["text"][:200]))
total = sum(v for k, v in stats.items() if not k.startswith("skipped"))
passed = total - stats["invalid"] - stats["unknown tool"]
print(f"replayed {total} tool-call records: {passed} pass, {len(bad)} rejected")
for k, v in sorted(stats.items()):
    print(f"  {k}: {v}")
for b in bad[:20]:
    print("REJECTED", b)
sys.exit(1 if bad else 0)
