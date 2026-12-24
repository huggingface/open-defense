#!/usr/bin/env python3
"""Deterministic P4 parser for per-project OSV-Scanner v2.7.1 raw JSON files.

Outputs upstream advisory severity and source-location hints only. A cache/tmp
path does not prove inactivity; attack-path reachability remains UNKNOWN until
code, effective configuration and caller/input evidence are reviewed.
"""
import glob
import json
import os

H = os.path.expanduser("~")
CACHE_PATH_MARKERS = ("/.cache/", "/.tmp/", "/tmp/", "/.codex/.tmp/")

print("source\tlocation_hint\tpackage\tversion\tvuln_id\tadvisory_severity\tmax_cvss\treachability")
files = sorted(glob.glob("./audit/raw/P4-osv-*.raw.json"))
if not files:
    print("NOT_CHECKED\t-\t-\t-\t-\tno_osv_reports\t-\tUNKNOWN")
for p in files:
    try:
        data = json.load(open(p))
    except Exception:
        print(f"NOT_CHECKED\t-\t{os.path.basename(p)}\t-\t-\tempty_or_error\t-\tUNKNOWN")
        continue
    if data.get("status") == "not_checked":
        print(f"NOT_CHECKED\t-\t{os.path.basename(p)}\t-\t-\t{data.get('reason','')}\t-\tUNKNOWN")
        continue
    for res in data.get("results", []):
        src = res.get("source", {}).get("path", "unknown").replace(H, "~")
        location_hint = "cache_or_tmp" if any(m in src for m in CACHE_PATH_MARKERS) else "other_path"
        for pkg in res.get("packages", []):
            pk = pkg.get("package", {})
            gmax = {}
            for g in pkg.get("groups", []) or []:
                for i in g.get("ids", []):
                    gmax[i] = g.get("max_severity", "")
            for v in pkg.get("vulnerabilities", []):
                sev = (v.get("database_specific") or {}).get("severity") or "UNKNOWN"
                print(
                    f"{src}\t{location_hint}\t{pk.get('name','')}\t{pk.get('version','')}\t"
                    f"{v.get('id','')}\t{sev}\t{gmax.get(v.get('id'),'')}\tUNKNOWN"
                )
