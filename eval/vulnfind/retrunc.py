#!/usr/bin/env python3
"""Mark answers truncated at the 16k output limit (no parseable JSON, completion_tokens >= limit) as errors, so run.py
redoes them with a larger PILOT_MAX_TOKENS. Keeps a backup and counts them for the report."""
import json, sys, shutil
for f in sys.argv[1:]:
    shutil.copy(f, f + ".bak16k")
    out, n = [], 0
    for l in open(f):
        r = json.loads(l)
        if "error" not in r and r.get("findings") is None and (r.get("usage") or {}).get("completion_tokens", 0) >= 15900:
            r["error"] = "truncated_16k"; n += 1
        out.append(json.dumps(r))
    open(f, "w").write("\n".join(out) + "\n")
    print(f[-50:], "truncated:", n)
