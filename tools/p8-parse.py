#!/usr/bin/env python3
"""Deterministic P8 parser for per-project Semgrep CE raw JSON files.

Result rows under an excluded path (built-in cache/plugin excludes, ./audit/sast-exclude.txt,
or a directory holding a `.od-benchmark` marker; see tools/p8_exclude.py) are dropped from the
TSV and counted in ./audit/evidence/P8-coverage.txt, never silently."""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p8_exclude  # noqa: E402

H = os.path.expanduser("~")
home = H
try:
    excl = json.load(open("./audit/raw/P8-excluded.json"))
    home = excl.get("home") or H
except (OSError, ValueError):
    excl = None
pats = p8_exclude.load_patterns("./audit/sast-exclude.txt", os.path.realpath(home))

print("path\tline\trule_id\tseverity\tmessage")
cov = open("./audit/evidence/P8-coverage.txt", "w")
total_dropped = 0
for p in sorted(glob.glob("./audit/raw/P8-semgrep-*.raw.json")):
    try:
        data = json.load(open(p))
    except Exception:
        print(f"NOT_CHECKED\t0\t{os.path.basename(p)}\t-\tno_output")
        continue
    dropped = 0
    for r in data.get("results", []):
        rpath = r.get("path", "")
        if rpath and p8_exclude.excluded_by(os.path.realpath(rpath), pats, marker_stop=os.path.realpath(home)):
            dropped += 1
            continue
        extra = r.get("extra", {})
        msg = (extra.get("message") or "").replace("\t", " ").replace("\n", " ")[:160]
        print(
            f"{rpath.replace(H,'~')}\t{r.get('start',{}).get('line',0)}\t"
            f"{r.get('check_id','')}\t{extra.get('severity','')}\t{msg}"
        )
    total_dropped += dropped
    errs = data.get("errors", [])
    scanned = len((data.get("paths") or {}).get("scanned", []))
    cov.write(f"{os.path.basename(p)}\terrors={len(errs)}\tscanned={scanned}\texcluded_results={dropped}\n")
if excl is None:
    cov.write("excluded_projects=unknown\t(no ./audit/raw/P8-excluded.json: exclusion step not run)\n")
else:
    ex = excl.get("excluded_projects", [])
    cov.write(f"excluded_projects={len(ex)}\texcluded_results={total_dropped}\t"
              f"exclude_file={'yes' if excl.get('exclude_file') else 'none'}\n")
    for e in ex:
        cov.write(f"EXCLUDED project={str(e.get('project','')).replace(H,'~')}\treason={e.get('reason','')}\n")
cov.close()
