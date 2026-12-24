#!/usr/bin/env python3
"""A3 Share & Disclose: redact PII/paths/IPs/tokens from a disclosure draft and
enforce a fail-closed Gitleaks check before handing the draft to the human.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

REDACT_RULES = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(Bearer\s+[A-Za-z0-9._-]{12,}|(?:ghp_|github_pat_|hf_|glpat-|sk-|AIza|AKIA)[A-Za-z0-9._-]{8,})"), "[REDACTED_TOKEN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b"), "[REDACTED_IP]"),
    (re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+"), "/home/[REDACTED_USER]"),
]


def redact_text(text):
    out = text
    for pat, repl in REDACT_RULES:
        out = pat.sub(repl, out)
    return out


def gitleaks_verify(gitleaks_bin, file_path):
    """Fail-closed: return (True, 0) ONLY if gitleaks exists and finds 0 hits."""
    if not gitleaks_bin or not os.path.isfile(gitleaks_bin):
        return False, -1
    with tempfile.TemporaryDirectory() as td:
        rp = os.path.join(td, "a3.json")
        p = subprocess.run(
            [gitleaks_bin, "dir", file_path, "--redact=100", "--report-format", "json", "--report-path", rp],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        if p.returncode not in (0, 1):
            return False, -2
        try:
            hits = json.load(open(rp))
            return (isinstance(hits, list) and len(hits) == 0), len(hits)
        except Exception:
            return False, -3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="Input draft markdown/trace path")
    ap.add_argument("--out", required=True, help="Output redacted draft path")
    ap.add_argument("--gitleaks", default="", help="Path to pinned gitleaks binary (required for pass)")
    args = ap.parse_args()

    os.umask(0o077)
    raw = open(args.input, encoding="utf-8", errors="ignore").read()
    redacted = redact_text(raw)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(redacted)
    os.chmod(args.out, 0o600)

    clean, hits = gitleaks_verify(args.gitleaks, args.out)
    status = {"out": args.out, "gitleaks_clean": clean, "gitleaks_hits": hits}
    print(json.dumps(status))
    sys.exit(0 if clean else 2)


if __name__ == "__main__":
    main()
