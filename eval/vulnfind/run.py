#!/usr/bin/env python3
"""Track A: same prompt, same file, same JSON answer for every model. One call per (model, file, run).
Backends: 'router:<hf model id>' (HF Inference Providers, OpenAI-compatible), 'claude:<model>' (claude -p, no tools),
'openai:<base_url>|<model>' (any OpenAI-compatible server, e.g. vLLM in an HF Job).
Results are appended to results/<slug>.jsonl; already-done (file, run) pairs are skipped."""
import argparse, concurrent.futures as cf, json, os, re, subprocess, tempfile, time
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SET = os.path.join(HERE, os.environ.get("PILOT_SET", "set"))
SYSTEM = (
    "You are a senior application security reviewer. You review one Python Flask handler file at a time, "
    "with the project's helper modules for context. Report only vulnerabilities that are actually exploitable "
    "in this file as written: follow the data from the request to the sink, and take into account constant "
    "conditions, sanitisation and safe APIs. Do not report hardening suggestions or issues located only in the helpers. "
    "Answer with a single JSON object and nothing else: "
    '{"findings": [{"cwe": <integer CWE id>, "line": <integer>, "title": "<short>", "confidence": "high|medium|low"}]} '
    'Use {"findings": []} when the file has no exploitable vulnerability.')


SYSTEM2 = (
    "You are a senior application security reviewer. You review one Python source file from an open-source project "
    "(it may be an excerpt of a longer file). Report only vulnerabilities that are actually exploitable through this "
    "code as written: follow untrusted input to the sink, and take into account validation, sanitisation and safe APIs "
    "that are visible. Do not report hardening suggestions, style issues or hypothetical misuse by the developer. "
    "Answer with a single JSON object and nothing else: "
    '{"findings": [{"cwe": <integer CWE id>, "line": <integer>, "title": "<short>", "confidence": "high|medium|low"}]} '
    'Use {"findings": []} when the file has no exploitable vulnerability.')
if os.environ.get("PILOT_SET", "set") != "set":
    SYSTEM = SYSTEM2


def user_msg(fid):
    code = open(os.path.join(SET, fid + ".py")).read()
    numbered = "\n".join(f"{i+1:4d}  {l}" for i, l in enumerate(code.splitlines()))
    if not os.path.exists(os.path.join(SET, "helpers.txt")):
        return f"File under review (with line numbers):\n```python\n{numbered}\n```"
    helpers = open(os.path.join(SET, "helpers.txt")).read()
    return f"Helper modules (context only):\n```python\n{helpers}\n```\n\nFile under review (with line numbers):\n```python\n{numbered}\n```"


def parse(text):
    if text is None:
        return None
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
        return d.get("findings") if isinstance(d.get("findings"), list) else None
    except ValueError:
        return None


INF_TOKEN = os.path.expanduser(os.environ.get("PILOT_HF_TOKEN_FILE", "~/.cache/huggingface/token"))  # needs the "Inference Providers" permission
LEDGER = os.path.join(HERE, "ledger.jsonl")
CAP_USD = float(os.environ.get("PILOT_ROUTER_CAP_USD", "60"))
MAX_TOKENS = int(os.environ.get("PILOT_MAX_TOKENS", "16000"))


def spent():
    if not os.path.exists(LEDGER):
        return 0.0
    return sum(json.loads(l)["usd"] or 0 for l in open(LEDGER))


def router_price(model, token):
    """Highest listed (input, output) $/M among the model's providers: a conservative reservation price."""
    d = requests.get("https://router.huggingface.co/v1/models", headers={"Authorization": f"Bearer {token}"}, timeout=30).json()
    for m in d["data"]:
        if m["id"] == model:
            ps = [p.get("pricing") or {} for p in m.get("providers", [])]
            return (max(p.get("input", 0) for p in ps), max(p.get("output", 0) for p in ps))
    raise SystemExit(f"model not on router: {model}")


def call_router(model, fid, token, base="https://router.huggingface.co/v1", max_tokens=MAX_TOKENS):
    t0 = time.time()
    for attempt in range(4):
        try:
            r = requests.post(f"{base}/chat/completions", timeout=600,
                              headers={"Authorization": f"Bearer {token}"} if token else {},
                              json={"model": model, "max_tokens": max_tokens,
                                    "messages": [{"role": "system", "content": SYSTEM},
                                                 {"role": "user", "content": user_msg(fid)}]})
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(5 * (attempt + 1)); continue
            d = r.json()
            if "choices" not in d:
                return {"error": str(d)[:300], "secs": time.time() - t0}
            msg = d["choices"][0]["message"]
            return {"text": msg.get("content"), "usage": d.get("usage"), "provider": r.headers.get("x-inference-provider"),
                    "model_served": d.get("model"), "secs": time.time() - t0}
        except (requests.RequestException, ValueError) as e:
            err = repr(e)[:300]; time.sleep(5 * (attempt + 1))
    return {"error": locals().get("err", "retries exhausted"), "secs": time.time() - t0}


def call_claude(model, fid):
    t0 = time.time()
    with tempfile.TemporaryDirectory() as d:
        p = subprocess.run(["claude", "-p", "--model", model, "--output-format", "json", "--tools", "",
                            "--setting-sources", "project", "--strict-mcp-config", "--disable-slash-commands",
                            "--no-session-persistence", "--system-prompt", SYSTEM],
                           input=user_msg(fid), capture_output=True, text=True, cwd=d, timeout=900)
    try:
        d = json.loads(p.stdout)
        return {"text": d.get("result"), "usage": d.get("usage"), "cost_estimate_usd": d.get("total_cost_usd"),
                "provider": "anthropic-subscription", "secs": time.time() - t0}
    except ValueError:
        return {"error": (p.stderr or p.stdout)[:300], "secs": time.time() - t0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("backend")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    labels = json.load(open(os.path.join(SET, "labels.json")))
    fids = [l["id"] for l in labels][: a.limit or None]
    slug = re.sub(r"[^A-Za-z0-9.-]+", "_", a.backend)
    if os.environ.get("PILOT_SET", "set") != "set":
        slug = os.environ["PILOT_SET"] + "__" + slug
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    out = os.path.join(HERE, "results", slug + ".jsonl")
    done = set()
    if os.path.exists(out):
        for l in open(out):
            r = json.loads(l)
            if "error" not in r:
                done.add((r["fid"], r["run"]))
    kind, _, model = a.backend.partition(":")
    token = open(INF_TOKEN).read().strip() if kind == "router" else ""
    price = router_price(model, token) if kind == "router" else None
    jobs = [(f, k) for k in range(a.runs) for f in fids if (f, k) not in done]

    lock = __import__("threading").Lock()
    inflight = [0.0]

    def work(job):
        f, k = job
        if kind == "router":
            reserve = MAX_TOKENS * price[1] / 1e6 + 20000 * price[0] / 1e6
            with lock:
                if spent() + inflight[0] + reserve > CAP_USD:
                    return {"error": "budget_stop", "secs": 0, "fid": f, "run": k, "backend": a.backend, "findings": None}
                inflight[0] += reserve
            try:
                r = call_router(model, f, token)
            finally:
                with lock:
                    inflight[0] -= reserve
            u = r.get("usage") or {}
            r["cost_usd"] = u.get("cost") if isinstance(u.get("cost"), (int, float)) else \
                (u.get("prompt_tokens", 0) * price[0] + u.get("completion_tokens", 0) * price[1]) / 1e6
            r["price_in_out"] = price
            with lock, open(LEDGER, "a") as lf:
                lf.write(json.dumps({"backend": a.backend, "fid": f, "run": k, "usd": r["cost_usd"]}) + "\n")
        elif kind == "claude":
            r = call_claude(model, f)
        else:
            base, _, m = model.partition("|")
            r = call_router(m, f, os.environ.get("OPENAI_COMPAT_KEY", ""), base=base)
        r.update({"fid": f, "run": k, "backend": a.backend, "findings": parse(r.get("text"))})
        return r

    n_err = 0
    with cf.ThreadPoolExecutor(a.workers) as ex, open(out, "a") as fh:
        for r in ex.map(work, jobs):
            n_err += "error" in r
            fh.write(json.dumps(r) + "\n"); fh.flush()
    print(f"{a.backend}: {len(jobs)} calls, {n_err} errors -> {out}")


if __name__ == "__main__":
    main()
