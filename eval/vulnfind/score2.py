#!/usr/bin/env python3
"""Score the recent-CVE paired set (set2). Per run and model:
- located: on the vulnerable file, a finding within +-5 lines of the lines the fix changed;
- flagged: on the vulnerable file, any finding at all;
- fixed_clean: on the fixed file, no finding at all (any finding there counts as a false alarm; the fixed file
  could hold another real bug, which penalises every model alike);
- pair: located on the vulnerable file AND fixed file clean (the strict PrimeVul-style score)."""
import glob, json, os, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    labels = {l["id"]: l for l in json.load(open(os.path.join(HERE, "set2", "labels.json")))}
    rows = []
    for path in sorted(glob.glob(os.path.join(HERE, "results", "set2__*.jsonl"))):
        if os.environ.get("PILOT_VARIANT") == "16k" and os.path.exists(path + ".bak16k"):
            path = path + ".bak16k"  # initial pass at the 16k output limit, before reruns
        recs = [json.loads(l) for l in open(path)]
        ok = [r for r in recs if "error" not in r]
        if not ok:
            continue
        per = []
        for k in sorted({r["run"] for r in ok}):
            by = {r["fid"]: r for r in ok if r["run"] == k}
            loc = flag = clean = pair = unparsed = npairs = tclean = tpair = 0
            for pid in sorted({i.split("_")[0] for i in labels}):
                v, f = by.get(pid + "_vuln"), by.get(pid + "_fixed")
                if v is None or f is None:
                    continue
                npairs += 1
                fv = v.get("findings"); ff = f.get("findings")
                if fv is None or ff is None:
                    unparsed += 1; npairs -= 1; continue  # a cut or unreadable answer is a gap, never a negative
                fv = [x for x in (fv or []) if isinstance(x, dict)]; ff = [x for x in (ff or []) if isinstance(x, dict)]
                lines = labels[pid + "_vuln"]["vuln_lines"] or [0]
                lo, hi = min(lines) - 5, max(lines) + 5
                is_loc = any(_int(x.get("line")) is not None and lo <= _int(x.get("line")) <= hi for x in fv)
                is_clean = not ff
                # target region on the fixed file: same window widened by 10 lines (fixes shift lines a little)
                is_tclean = not any(_int(x.get("line")) is not None and lo - 10 <= _int(x.get("line")) <= hi + 10 for x in ff)
                loc += is_loc; flag += bool(fv); clean += is_clean; pair += is_loc and is_clean
                tclean += is_tclean; tpair += is_loc and is_tclean
            if npairs:
                per.append({"n": npairs, "located": loc / npairs, "flagged": flag / npairs,
                            "fixed_clean": clean / npairs, "pair": pair / npairs,
                            "target_clean": tclean / npairs, "target_pair": tpair / npairs, "unparsed": unparsed})
        cost = sum(r.get("cost_usd") or 0 for r in ok)
        rows.append({"backend": ok[0]["backend"], "runs": len(per), "pairs": per[0]["n"] if per else 0,
                     "errors": len(recs) - len(ok),
                     **{m: st.mean(p[m] for p in per) for m in ("located", "flagged", "fixed_clean", "pair", "target_clean", "target_pair")},
                     "pair_min": min(p["pair"] for p in per), "pair_max": max(p["pair"] for p in per),
                     "unparsed": sum(p["unparsed"] for p in per), "median_secs": st.median(r["secs"] for r in ok),
                     "router_cost_usd": round(cost, 4),
                     "claude_cost_estimate": round(sum(r.get("cost_estimate_usd") or 0 for r in ok), 2)})
    rows.sort(key=lambda r: -r["target_pair"])
    print(f"{'backend':52s} runs pairs located flagged fixed_clean  PAIR [min-max] tgt_clean TGT_PAIR  unparsed err med_s  $router $claude_est")
    for r in rows:
        print(f"{r['backend'][-52:]:52s} {r['runs']:>3} {r['pairs']:>4}   {r['located']:.2f}    {r['flagged']:.2f}     {r['fixed_clean']:.2f}"
              f"     {r['pair']:.2f} [{r['pair_min']:.2f}-{r['pair_max']:.2f}]   {r['target_clean']:.2f}    {r['target_pair']:.2f}  {r['unparsed']:>4} {r['errors']:>3} {r['median_secs']:5.0f}"
              f"  {r['router_cost_usd']:7.3f} {r['claude_cost_estimate']:7.2f}")
    json.dump(rows, open(os.path.join(HERE, f"scores-set2-{os.environ.get('PILOT_VARIANT', 'final')}.json"), "w"), indent=1)


def _int(x):
    try:
        return int(str(x).strip())
    except (ValueError, TypeError):
        return None


if __name__ == "__main__":
    main()
