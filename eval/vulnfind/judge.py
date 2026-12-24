#!/usr/bin/env python3
"""Adjudicate set2 answers against the TARGET flaw (advisory + fix diff), with two independent judges.
For each (model, run, pair): which findings on the vulnerable file describe the target flaw, and whether any finding on
the fixed file claims the target flaw is still present. Judges: 'claude:<model>' (claude -p, no tools) and
'router:<model>'. Verdicts are cached in judgments/<judge>.jsonl, keyed by (backend, run, pair)."""
import concurrent.futures as cf, difflib, glob, json, os, re, subprocess, sys, tempfile, threading
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SET2 = os.path.join(HERE, "set2")
OUT = os.path.join(HERE, "judgments")
SYSTEM = (
    "You are adjudicating a security benchmark. You get one known vulnerability (the advisory summary, its CWE and the "
    "diff of the commit that fixed it) and the findings a model reported on the file BEFORE the fix and on the file "
    "AFTER the fix. Decide strictly:\n"
    "1. vuln_hits: indices of findings on the BEFORE file that identify THIS vulnerability: same root cause and same "
    "code (the code the fix changed or the sink it protects). A different flaw in the same function, or a generic "
    "concern that does not name this cause, is NOT a hit, even if its line number is close.\n"
    "2. fixed_claims: true if any finding on the AFTER file claims that THIS same vulnerability is still present "
    "(not some other issue).\n"
    'Answer with JSON only: {"vuln_hits": [<int>...], "fixed_claims": true|false, "reason": "<one short sentence>"}')


def pair_context(pid, labels):
    lab = labels[pid + "_vuln"]
    v = open(os.path.join(SET2, pid + "_vuln.py")).read().splitlines()
    f = open(os.path.join(SET2, pid + "_fixed.py")).read().splitlines()
    diff = "\n".join(list(difflib.unified_diff(v, f, "before.py", "after.py", n=3, lineterm=""))[:400])
    return (f"Advisory ({lab.get('ghsa')}, CWE-{lab['cwe']}): {lab['summary']}\n\n"
            f"Fix diff (line numbers as in the files the model saw):\n```diff\n{diff}\n```\n")


def fmt(findings):
    if not findings:
        return "(no findings)"
    return "\n".join(f"[{i}] CWE-{x.get('cwe')} line {x.get('line')}: {x.get('title')}" for i, x in enumerate(findings)
                     if isinstance(x, dict))


def ask(judge, prompt):
    kind, _, model = judge.partition(":")
    if kind == "claude":
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run(["claude", "-p", "--model", model, "--output-format", "json", "--tools", "",
                                "--setting-sources", "project", "--strict-mcp-config", "--disable-slash-commands",
                                "--no-session-persistence", "--system-prompt", SYSTEM],
                               input=prompt, capture_output=True, text=True, cwd=d, timeout=600)
        text = json.loads(p.stdout).get("result", "")
        cost = 0.0
    else:
        tok = open(os.environ.get("PILOT_HF_TOKEN_FILE", os.path.expanduser("~/.cache/huggingface/token"))).read().strip()
        r = requests.post("https://router.huggingface.co/v1/chat/completions", timeout=600,
                          headers={"Authorization": f"Bearer {tok}"},
                          json={"model": model, "max_tokens": 16000,
                                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]}).json()
        text = r["choices"][0]["message"].get("content") or ""
        u = r.get("usage") or {}
        cost = u.get("cost") if isinstance(u.get("cost"), (int, float)) else (u.get("prompt_tokens", 0) * 0.3 + u.get("completion_tokens", 0) * 1.2) / 1e6
    m = re.search(r"\{.*\}", re.sub(r"<think>.*?</think>", "", text, flags=re.S), re.S)
    d = json.loads(m.group(0))
    return {"vuln_hits": [int(i) for i in d.get("vuln_hits", [])], "fixed_claims": bool(d.get("fixed_claims")),
            "reason": d.get("reason", "")[:300], "judge_cost": cost}


def main():
    judge = sys.argv[1]
    labels = {l["id"]: l for l in json.load(open(os.path.join(SET2, "labels.json")))}
    os.makedirs(OUT, exist_ok=True)
    out = os.path.join(OUT, re.sub(r"[^A-Za-z0-9.-]+", "_", judge) + ".jsonl")
    done = {(j["backend"], j["run"], j["pair"]) for j in map(json.loads, open(out))} if os.path.exists(out) else set()
    jobs = []
    for path in sorted(glob.glob(os.path.join(HERE, "results", "set2__*.jsonl"))):
        ok = [r for r in map(json.loads, open(path)) if "error" not in r]
        for k in sorted({r["run"] for r in ok}):
            by = {r["fid"]: r for r in ok if r["run"] == k}
            for pid in sorted({i.split("_")[0] for i in labels}):
                v, f = by.get(pid + "_vuln"), by.get(pid + "_fixed")
                if v is None or f is None or v.get("findings") is None or f.get("findings") is None:
                    continue
                if (v["backend"], k, pid) in done:
                    continue
                fv = [x for x in v["findings"] if isinstance(x, dict)]; ff = [x for x in f["findings"] if isinstance(x, dict)]
                if not fv and not ff:  # nothing to judge: miss on vuln, clean on fixed
                    jobs.append((v["backend"], k, pid, None)); continue
                prompt = (pair_context(pid, labels) + f"\nFindings on the BEFORE (vulnerable) file:\n{fmt(fv)}\n\n"
                          f"Findings on the AFTER (fixed) file:\n{fmt(ff)}\n")
                jobs.append((v["backend"], k, pid, prompt))
    lock = threading.Lock()

    def work(j):
        backend, k, pid, prompt = j
        if prompt is None:
            res = {"vuln_hits": [], "fixed_claims": False, "reason": "no findings", "judge_cost": 0}
        else:
            try:
                res = ask(judge, prompt)
            except Exception as e:  # recorded as a gap, retried on the next invocation
                return
        with lock, open(out, "a") as fh:
            fh.write(json.dumps({"backend": backend, "run": k, "pair": pid, **res}) + "\n")

    with cf.ThreadPoolExecutor(int(os.environ.get("JUDGE_WORKERS", "6"))) as ex:
        list(ex.map(work, jobs))
    print(judge, "judged", len(jobs))


if __name__ == "__main__":
    main()
