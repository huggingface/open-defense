#!/usr/bin/env python3
"""Send parser output (stdin) to the LOCAL model for plain-language rewording ONLY.

Small local models (e.g. 8B) MUST NOT judge severity or
invent remediation advice. This wrapper enforces summary-only output and strips
any unsolicited action/severity fields from the model response.
"""
import json
import os
import re
import sys
import time
import urllib.request

base_url = os.environ.get("LOCAL_MODEL_URL", "http://127.0.0.1:8081").rstrip("/")
task = open(sys.argv[1]).read()
data = sys.stdin.read()
max_tokens = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 1200

body = {
    "messages": [
        {
            "role": "system",
            "content": (
                "You are a plain-language summarizer. You receive parser output only "
                "(no secret values). Reword the facts briefly. NEVER change severity, "
                "NEVER invent advice or actions, and NEVER claim a token is weak or fake "
                "unless the input explicitly says so. Answer with ONE JSON object "
                "containing only {\"summaries\": [{\"id\": \"...\", \"summary\": \"...\"}]}."
            ),
        },
        {"role": "user", "content": task + "\n\nDATA:\n" + data},
    ],
    "temperature": 0,
    "max_tokens": max_tokens,
    "response_format": {"type": "json_object"},
}

t0 = time.time()
req = urllib.request.Request(
    f"{base_url}/v1/chat/completions",
    data=json.dumps(body).encode(),
    headers={"content-type": "application/json"},
)
resp = json.load(urllib.request.urlopen(req, timeout=600))
txt = resp["choices"][0]["message"]["content"]
fenced = txt.strip().startswith("```")
txt2 = re.sub(r"^```(json)?\s*|\s*```$", "", txt.strip())
try:
    raw_obj = json.loads(txt2)
    # Strip anything outside allowed summary-only schema
    items = raw_obj.get("summaries") if isinstance(raw_obj, dict) else None
    if isinstance(items, list):
        obj = {
            "summaries": [
                {"id": str(x.get("id", "")), "summary": str(x.get("summary", ""))[:300]}
                for x in items
                if isinstance(x, dict)
            ]
        }
        ok = True
    else:
        obj = {"_rejected_schema": True}
        ok = False
except Exception:
    obj = {"_unparsed": txt[:4000]}
    ok = False

print(
    json.dumps(
        {
            "elapsed_s": round(time.time() - t0, 1),
            "usage": resp.get("usage"),
            "fenced": fenced,
            "json_ok": ok,
            "answer": obj,
        },
        ensure_ascii=False,
        indent=1,
    )
)
