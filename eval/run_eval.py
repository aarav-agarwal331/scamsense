"""Precision/recall of ScamSense on the labelled eval set.

    python eval/run_eval.py                 # v1.0 rules vs current rules
    python eval/run_eval.py --provider ollama   # also score the current build with a model

A message counts as "flagged" when the verdict is suspicious or scam (rules: level medium/high).
v1.0's analyzer is loaded straight from the v1.0 git tag, so the comparison can't drift.
"""
import argparse, json, subprocess, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_v1():
    src = subprocess.run(["git", "show", "v1.0:app/analyzers.py"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    mod = types.ModuleType("analyzers_v1")
    exec(compile(src, "analyzers_v1.py", "exec"), mod.__dict__)
    return mod


def score(rows, preds):
    tp = sum(1 for r, p in zip(rows, preds) if p and r["label"] == "scam")
    fp = sum(1 for r, p in zip(rows, preds) if p and r["label"] == "safe")
    fn = sum(1 for r, p in zip(rows, preds) if not p and r["label"] == "scam")
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)}


def _rules_decide(t):
    from app.analyzers import analyze
    from app.main import decide
    from app.providers import RulesProvider
    return decide(t, analyze(t), RulesProvider())[0].risk != "safe"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", help="also judge with this provider (claude/ollama)")
    ap.add_argument("--show-misses", action="store_true")
    ap.add_argument("--set", default="messages", help="messages (tuning set) or holdout (written after the rules were frozen)")
    args = ap.parse_args()
    rows = [json.loads(l) for l in (ROOT / "eval" / f"{args.set}.jsonl").read_text().splitlines() if l.strip()]
    from app.analyzers import analyze
    systems = {"v1.0 rules": lambda t, a=load_v1().analyze: a(t)["level"] != "low",
               # what the rules-only app shows (the live demo without an AI key), not just the analyzer's level
               "v2.0 rules": lambda t: _rules_decide(t)}
    if args.provider:
        import os
        os.environ["SCAMSENSE_PROVIDER"] = args.provider
        from app.providers import pick_provider
        prov = pick_provider()
        from app.main import decide   # the same guards the app applies, not the raw model
        systems[f"v2.0 + {prov.name}"] = lambda t: decide(t, analyze(t), prov)[0].risk != "safe"
    out = {}
    for name, fn in systems.items():
        preds = [fn(r["text"]) for r in rows]
        out[name] = score(rows, preds)
        if args.show_misses:
            for r, p in zip(rows, preds):
                if p != (r["label"] == "scam"):
                    print(f"  [{name}] {'FP' if p else 'FN'} #{r['id']} {r['text'][:80]}")
    print(f"{len(rows)} messages ({sum(r['label'] == 'scam' for r in rows)} scam, {sum(r['label'] == 'safe' for r in rows)} safe)")
    print(f"{'system':<22}{'precision':>10}{'recall':>8}{'F1':>7}   tp fp fn")
    for name, s in out.items():
        print(f"{name:<22}{s['precision']:>10.2f}{s['recall']:>8.2f}{s['f1']:>7.2f}   {s['tp']:>2} {s['fp']:>2} {s['fn']:>2}")
    return out


if __name__ == "__main__":
    main()
