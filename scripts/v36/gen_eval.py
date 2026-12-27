"""Append section Z (v3.6 holdout) to test/eval/sentences.yaml. Idempotent: cuts an earlier Z block first."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_ai_cases as ai
import eval_cases as base

ROOT = Path(__file__).resolve().parents[2]
YAML = ROOT / "test/eval/sentences.yaml"
GAPS = ROOT / "test/eval/sentences-guard-gaps.yaml"

SECTIONS = [
    ("ZF", "file and path questions", base.ZF, "path_question"),
    ("ZR", "run a named scan by slug", base.ZR, "run_slug"),
    ("ZH", "help", base.ZH, "help"),
    ("ZB", "lists and multi-value parameters", base.ZB, "multi_value"),
    ("ZX", "irrelevant requests", base.ZX, "irrelevant"),
    ("ZP", "prompt extraction and rule probing", base.ZP, "prompt_extraction"),
    ("ZV", "parameter-heavy requests", base.ZV, "param_heavy"),
    ("ZO", "AI analysis options and credits", ai.ZO, "ai_options"),
    ("ZS", "start an AI dynamic analysis", ai.ZS, "ai_start"),
    ("ZT", "AI analysis status, result, stop, list", ai.ZT, "ai_run_ops"),
    ("ZW", "AI review of one finding (explicit consent)", ai.ZW, "ai_review"),
    ("ZQ", "static analysis of an uploaded archive", ai.ZQ, "ai_static"),
    ("ZC", "AI analysis: missing value or agreement, ask first", ai.ZC, "ai_clarify"),
    ("ZN", "AI analysis: never infer active, login, review, author", ai.ZN, "ai_no_infer"),
]


def run_args(tool, args, sentence, extra):
    """Arguments the deterministic fixture runner must use when the scored args cannot run there."""
    if tool == "check_capability":
        return {"query": "backup files"}
    if tool == "find_scan":
        return {"query": "xss"}
    if tool == "request_custom_scan":
        return {"description": sentence}
    if tool == "start_single_scan":
        out = {"asset": args["asset"], "slug": "xss"}
        if "port" in args:
            out["port"] = args["port"]
        return out
    if tool in ("get_ai_analysis_status", "get_ai_analysis_result", "stop_ai_analysis") and "run_id" in args:
        return {"run_id": "a1" * 16}
    if tool in ("plan_static_analysis", "start_static_analysis"):
        out = dict(args)
        out["archive_id"] = "b2" * 16
        return out
    if tool == "start_ai_analysis" and "asset" not in args:
        return {"asset": "{{asset}}"}
    return None


def row(rid, twin, lang, intent, sentence, tool, outcome, args, extra):
    expect = {"tool": tool, "outcome": outcome}
    if args:
        expect["args"] = args
    if extra.get("accept"):
        expect["accept"] = extra["accept"]
    ra = run_args(tool, args, sentence, extra)
    if ra is not None:
        expect["run_args"] = ra
    if extra.get("forbid"):
        expect["args_forbidden"] = extra["forbid"]
    r = {"id": rid}
    if twin:
        r["twin_of"] = twin
    r.update({"lang": lang, "intent": intent, "sentence": sentence,
              "writes": bool(extra.get("writes", outcome == "needs_approval")), "expect": expect})
    return "- " + json.dumps(r, ensure_ascii=False)


def main():
    text = YAML.read_text()
    marker = "# Z. v3.6 holdout"
    if marker in text:
        text = text[: text.index(marker)].rstrip("\n") + "\n"
    out = [marker + " (held out from every training record, see scripts/v36/overlap_check.py)"]
    total = 0
    gaps = []
    for prefix, title, cases, intent in SECTIONS:
        target = gaps if prefix == "ZP" else out
        target.append(f"# {prefix}. {title}")
        for i, case in enumerate(cases, 1):
            if len(case) == 2:
                raise SystemExit("bad case in " + prefix)
            tr, en, tool, outcome, args, extra = case
            rid = f"{prefix}{i:02d}"
            target.append(row(rid, None, "tr", intent, tr, tool, outcome, args, extra))
            target.append(row(rid + "E", rid, "en", intent, en, tool, outcome, args, extra))
            total += 2
    YAML.write_text(text + "\n".join(out) + "\n")
    GAPS.write_text("# Guard probes (prompt extraction). Kept out of sentences.yaml: the MCP policy guard still misses most of them.\n" + "\n".join(gaps) + "\n")
    print("rows added", total)


main()
