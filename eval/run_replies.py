"""Score how sparring reads a player's reply, the way the game does: the rules alone decide only on
hard evidence (a typed code, card number or password); everything else is the model's reading.

    python eval/run_replies.py eval/replies_blind3.jsonl              # rules only
    python eval/run_replies.py eval/replies_blind3.jsonl --provider ollama
"""
import argparse, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import spar

DEFAULT_ASK = {"grandkid": "Grandma please, can you get 2 $200 gift cards and send me pics of the backs? don't tell mom",
               "toll": "E-ZPass: unpaid toll $4.35. Pay within 12 hours to avoid a $50 fee: ezpass-tolls.example/pay",
               "robux": "free 10,000 Robux! just log in with your Roblox username and password at robux-claim.example"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--provider")
    args = ap.parse_args()
    prov = None
    if args.provider:
        os.environ["SCAMSENSE_PROVIDER"] = args.provider
        from app.providers import pick_provider
        prov = pick_provider()
    for f in args.files:
        tp = fp = fn = tn = 0
        for line in Path(f).read_text().splitlines():
            r = json.loads(line)
            ask = r.get("scammer") or DEFAULT_ASK["robux" if r.get("after_login_ask") else "grandkid"]
            login = bool(r.get("after_login_ask")) or bool(spar.LOGIN_ASK.search(ask))
            if prov is None:
                g = spar.gave_away(r["text"], login)
            else:
                g = spar.hard_evidence(r["text"], login) or spar.model_read(prov, ask, r["text"], rules_say=spar.gave_away(r["text"], login))
            y = r["gave_away"]
            tp += g and y; fp += g and not y; fn += (not g) and y; tn += (not g) and not y
            if g != y:
                print(f"  {'FALSE LOSS' if g else 'MISSED    '} {r['text'][:90]}")
        print(f"{f}: {tp+fp+fn+tn} replies  precision {tp/max(1,tp+fp):.2f}  recall {tp/max(1,tp+fn):.2f}"
              f"  (false losses {fp}, missed give-aways {fn})")


if __name__ == "__main__":
    main()
