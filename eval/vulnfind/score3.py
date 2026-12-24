#!/usr/bin/env python3
"""Set2 score on the TARGET flaw, from two judges' verdicts (judgments/*.jsonl), with explicit unknowns.
success = both judges see the target flaw among the findings on the vulnerable file AND neither says a finding on the
fixed file claims that flaw is still there. Denominator = planned pairs (25 x passes run). Unknown = answer missing,
unreadable or cut off, or not judged by both. Disagreements are listed for manual review."""
import glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
J = [os.path.join(HERE, "judgments", f) for f in ("claude_claude-sonnet-5-5.jsonl", "router_deepseek-ai_DeepSeek-V4.1-Flash-1214.jsonl")]
OVERRIDES = os.path.join(HERE, "judgments", "manual.jsonl")  # {"backend","run","pair","success":bool,"note"}


def load(p):
    return {(j["backend"], j["run"], j["pair"]): j for j in map(json.loads, open(p))} if os.path.exists(p) else {}


def main():
    a, b = load(J[0]), load(J[1])
    man = load(OVERRIDES)
    labels = json.load(open(os.path.join(HERE, "set2", "labels.json")))
    # p04 (Dosage): the fix covers comic.text but not the page URLs the advisory also lists -> partial fix,
    # scored separately (detection only), not in the pair score that needs a fully fixed AFTER file
    PARTIAL = {"p04"}
    pairs = sorted({l["id"].split("_")[0] for l in labels} - PARTIAL)
    rows, disagreements = [], []
    for path in sorted(glob.glob(os.path.join(HERE, "results", "set2__*.jsonl"))):
        recs = [json.loads(l) for l in open(path)]
        backend = recs[0]["backend"]
        runs = sorted({r["run"] for r in recs})
        planned = len(runs) * len(pairs)
        succ = found = fixed_claim = unknown = agree = judged = 0
        for k in runs:
            for pid in pairs:
                key = (backend, k, pid)
                if key in a and key in b and a[key]["reason"] != "no findings":  # initial agreement, real judge calls only
                    judged += 1
                    agree += (bool(a[key]["vuln_hits"]) and not a[key]["fixed_claims"]) == (bool(b[key]["vuln_hits"]) and not b[key]["fixed_claims"])
                if key in man:
                    succ += man[key]["success"]; found += man[key]["success"]; continue
                if key not in a or key not in b:
                    unknown += 1; continue
                ha, hb = bool(a[key]["vuln_hits"]), bool(b[key]["vuln_hits"])
                ca, cb = a[key]["fixed_claims"], b[key]["fixed_claims"]
                sa, sb = ha and not ca, hb and not cb
                if sa != sb:
                    disagreements.append({"backend": backend, "run": k, "pair": pid, "sonnet": a[key], "deepseek": b[key]})
                succ += sa and sb; found += ha and hb; fixed_claim += ca and cb
        cost = sum(r.get("cost_usd") or 0 for r in recs)  # includes paid attempts later marked truncated
        rows.append({"backend": backend, "passes": len(runs), "planned": planned, "success": succ, "found": found,
                     "fixed_still_claimed": fixed_claim, "unknown": unknown, "judge_agreement": agree / max(judged, 1),
                     "router_cost_per_50_files": cost / len(runs)})
    rows.sort(key=lambda r: -r["success"] / r["planned"])
    print(f"{'backend':52s} pass  success/planned      found  fixed_claim  unknown  agree  $/50files")
    for r in rows:
        print(f"{r['backend'][-52:]:52s} {r['passes']:>3}   {r['success']:>3}/{r['planned']:<3} = {100*r['success']/r['planned']:4.0f} %"
              f"   {r['found']:>3}    {r['fixed_still_claimed']:>3}       {r['unknown']:>3}    {100*r['judge_agreement']:3.0f} %   {r['router_cost_per_50_files']:.2f}")
    json.dump({"rows": rows, "disagreements": disagreements}, open(os.path.join(HERE, "scores-set2-target.json"), "w"), indent=1)
    print("disagreements:", len(disagreements))


if __name__ == "__main__":
    main()
