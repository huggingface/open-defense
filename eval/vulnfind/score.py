#!/usr/bin/env python3
"""Score Track A against the OWASP labels, OWASP-scorecard style: a file counts as flagged when the model reports
the CWE family that the file tests. Other CWEs reported on a file are counted separately (not scored)."""
import glob, json, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
FAMILY = {22: {22, 23, 36, 73, 98}, 78: {77, 78, 88}, 94: {94, 95, 96, 77, 78}, 502: {502}, 328: {327, 328, 916, 759},
          90: {90}, 601: {601}, 614: {614, 1004, 311, 319}, 89: {89, 564}, 501: {501}, 330: {330, 338, 331},
          643: {643, 91}, 79: {79, 80, 116}, 611: {611, 776}}
PRICES = {}  # filled from usage + listed provider price when available


def main():
    SETN = os.environ.get("PILOT_SET", "set")
    labels = {l["id"]: l for l in json.load(open(os.path.join(HERE, SETN, "labels.json")))}
    rows = []
    for path in sorted((p for p in glob.glob(os.path.join(HERE, "results", "*.jsonl")) if (os.path.basename(p).startswith(SETN + "__") if SETN != "set" else "__" not in os.path.basename(p)))):
        if os.environ.get("PILOT_VARIANT") == "16k" and os.path.exists(path + ".bak16k"):
            path = path + ".bak16k"  # initial pass at the 16k output limit, before reruns
        recs = [json.loads(l) for l in open(path)]
        ok = [r for r in recs if "error" not in r]
        runs = sorted({r["run"] for r in ok})
        per_run = []
        for k in runs:
            tp = fp = fn = tn = unparsed = 0
            for r in (x for x in ok if x["run"] == k):
                lab = labels[r["fid"]]
                fs = r.get("findings")
                if fs is None:
                    unparsed += 1; continue
                hit = any(isinstance(f, dict) and _int(f.get("cwe")) in FAMILY[lab["cwe"]] for f in fs)
                if lab["vulnerable"]:
                    tp += hit; fn += not hit
                else:
                    fp += hit; tn += not hit
            n = tp + fp + fn + tn
            recall = tp / max(tp + fn, 1); fpr = fp / max(fp + tn, 1)
            prec = tp / max(tp + fp, 1)
            per_run.append({"n": n, "tp": tp, "fp": fp, "recall": recall, "fpr": fpr, "precision": prec,
                            "youden": recall - fpr, "unparsed": unparsed})
        if not per_run:
            continue
        secs = [r["secs"] for r in ok]
        tok_in = sum((r.get("usage") or {}).get("prompt_tokens") or (r.get("usage") or {}).get("input_tokens") or 0 for r in ok)
        tok_out = sum((r.get("usage") or {}).get("completion_tokens") or (r.get("usage") or {}).get("output_tokens") or 0 for r in ok)
        rows.append({"backend": ok[0]["backend"], "runs": len(per_run), "calls": len(ok), "errors": len(recs) - len(ok),
                     "recall": st.mean(p["recall"] for p in per_run), "fpr": st.mean(p["fpr"] for p in per_run),
                     "precision": st.mean(p["precision"] for p in per_run),
                     "score": st.mean(p["youden"] for p in per_run),
                     "score_min": min(p["youden"] for p in per_run), "score_max": max(p["youden"] for p in per_run),
                     "unparsed": sum(p["unparsed"] for p in per_run), "median_secs": st.median(secs),
                     "tok_in": tok_in, "tok_out": tok_out,
                     "claude_cost_estimate": sum(r.get("cost_estimate_usd") or 0 for r in ok),
                     "providers": sorted({str(r.get("provider")) for r in ok})})
    rows.sort(key=lambda r: -r["score"])
    print(f"{'backend':58s} runs  recall  falsepos  score [min-max]  unparsed  med_s  tok_in/out")
    for r in rows:
        print(f"{r['backend'][:58]:58s} {r['runs']:>3}  {r['recall']:.2f}    {r['fpr']:.2f}     {r['score']:+.2f} [{r['score_min']:+.2f},{r['score_max']:+.2f}]"
              f"  {r['unparsed']:>4}  {r['median_secs']:5.0f}  {r['tok_in']}/{r['tok_out']}  {r['providers']}")
    json.dump(rows, open(os.path.join(HERE, f"scores-{SETN}-{os.environ.get('PILOT_VARIANT', 'final')}.json"), "w"), indent=1)


def _int(x):
    try:
        return int(str(x).upper().replace("CWE-", "").strip())
    except ValueError:
        return None


if __name__ == "__main__":
    main()
