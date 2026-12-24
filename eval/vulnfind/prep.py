#!/usr/bin/env python3
"""Build the 50-file pilot set from OWASP BenchmarkPython: 25 vulnerable / 25 safe, stratified by category.
Hints are removed: licence header, test names, and the category in route/template paths."""
import csv, json, random, re, os

BP = os.path.join(os.path.dirname(__file__), "bp")
OUT = os.path.join(os.path.dirname(__file__), "set")
PLAN_TRUE = {"sqli": 2, "cmdi": 2, "codeinj": 2, "deserialization": 2, "xxe": 2, "pathtraver": 2, "xss": 2,
             "ldapi": 2, "xpathi": 2, "redirect": 2, "trustbound": 2, "securecookie": 1, "hash": 1, "weakrand": 1}
PLAN_FALSE = dict(PLAN_TRUE)

rows = [r for r in csv.reader(open(os.path.join(BP, "expectedresults-0.1.csv"))) if r and not r[0].startswith("#")]
by = {}
for name, cat, real, cwe in rows:
    by.setdefault((cat, real == "true"), []).append((name, int(cwe)))
rng = random.Random(20261216)
picked = []
for plan, real in ((PLAN_TRUE, True), (PLAN_FALSE, False)):
    for cat, n in plan.items():
        for name, cwe in rng.sample(by[(cat, real)], n):
            picked.append({"name": name, "category": cat, "vulnerable": real, "cwe": cwe})
rng.shuffle(picked)
os.makedirs(OUT, exist_ok=True)
for i, p in enumerate(picked):
    src = open(os.path.join(BP, "testcode", p["name"] + ".py")).read()
    src = re.sub(r"^'''.*?'''\s*", "", src, flags=re.S)
    src = re.sub(r"BenchmarkTest\d+", "handler", src)
    src = re.sub(r"/benchmark/[a-z]+-\d+/", "/app/", src)
    src = re.sub(r"web/[a-z]+-\d+/", "web/", src)
    p["id"] = f"f{i:02d}"
    open(os.path.join(OUT, p["id"] + ".py"), "w").write(src)
json.dump(picked, open(os.path.join(OUT, "labels.json"), "w"), indent=1)
helpers = "\n\n".join(f"# ===== helpers/{f} =====\n" + open(os.path.join(BP, "helpers", f)).read()
                      for f in sorted(os.listdir(os.path.join(BP, "helpers"))) if f.endswith(".py"))
open(os.path.join(OUT, "helpers.txt"), "w").write(helpers)
print(len(picked), sum(p["vulnerable"] for p in picked))
