#!/usr/bin/env python3
"""Deterministic P2 parser for Gitleaks v8.30.1 (--redact) raw JSON reports.

Reads ./audit/raw/P2-*.raw.json, recovers the matched span in-memory from the
source file (or git blob via P2-repomap.tsv), hashes the token core (or full
normalized body for multi-line spans like SSH/PEM keys) with a per-audit random
HMAC-SHA256 key, filters allowlisted public identifiers, and writes:
  - ./audit/evidence/P2-secrets-summary.tsv
  - ./audit/evidence/P2-aggregate.txt
  - ./audit/evidence/P2-shapes.tsv  (secret-free shape features for triage)
Never prints raw secret values.

Fails closed: if no report exists, a report is unreadable or not a list, or
./audit/evidence/P2-coverage-gaps.txt lists a scanner failure, the aggregate
says `coverage=INCOMPLETE` (or `NOT_CHECKED`) and the script exits 2.
"""
import base64
import collections
import glob
import hashlib
import hmac
import json
import math
import os
import re
import subprocess
import sys
import time

os.umask(0o077)
kp = "./audit/raw/.audit-hmac-key"
if not os.path.exists(kp):
    with open(kp, "wb") as f:
        f.write(os.urandom(32))
    os.chmod(kp, 0o600)
key = open(kp, "rb").read()

TOK = re.compile(r"[A-Za-z0-9_\-\.\/+=:]{16,}")
# Matrix/Olm & API-flag public identifiers misflagged by generic-api-key
# Scoped strictly to the key immediately preceding the matched value (never a wide window; session_id excluded)
PUBLIC_KEY_PREFIX_RE = re.compile(
    r'(?:"(?:curve25519:[^"]*|ed25519:[^"]*|sender_key|event_id|room_id|betas|anthropic-beta)"\s*:\s*\[?\s*'
    r'|\b(?:curve25519|ed25519|sender_key|event_id|room_id|betas|anthropic-beta)\s*=\s*)$'
)
PUBLIC_KEY_SPAN_RE = re.compile(
    r'^\s*"?(?:curve25519:[^"]*|ed25519:[^"]*|sender_key|event_id|room_id|betas|anthropic-beta)"?\s*[:=]'
)
KEY_HINT_RE = re.compile(r'(?:"([A-Za-z0-9_.:-]{1,32})"\s*:|\b([A-Za-z0-9_.-]{1,32})\s*=)')
PEM_BOUNDARY_RE = re.compile(r"-----+(?:BEGIN|END)[^-]+-----+")
JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$")
NOW_TS = time.time()
cache = {}


def is_expired_jwt(val):
    """Decode JWT payload `exp` in-memory only; return True iff expired. Never prints token."""
    if not val or not JWT_RE.match(val):
        return False
    try:
        payload_b64 = val.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8", "ignore"))
        exp = payload.get("exp") if isinstance(payload, dict) else None
        return isinstance(exp, (int, float)) and exp < NOW_TS
    except Exception:
        return False


def lines_of(it, src):
    f = it.get("File") or ""
    c = it.get("Commit") or ""
    k = (f, c)
    if k in cache:
        return cache[k]
    data = None
    try:
        if c and src:
            data = subprocess.run(
                ["git", "-C", src, "show", f"{c}:{f}"],
                capture_output=True,
                timeout=20,
            ).stdout.decode("utf-8", "ignore")
        elif f:
            data = open(f, encoding="utf-8", errors="ignore").read()
    except Exception:
        data = None
    cache[k] = data.split("\n") if data is not None else None
    if len(cache) > 200:
        cache.pop(next(iter(cache)))
    return cache[k]


def is_public_id(it, src):
    if (it.get("RuleID") or "") != "generic-api-key":
        return False
    L = lines_of(it, src)
    sl = int(it.get("StartLine") or 0)
    sc = int(it.get("StartColumn") or 1)
    ec = int(it.get("EndColumn") or 0)
    if not L or sl < 1 or sl > len(L):
        return False
    line = L[sl - 1]
    prefix = line[: max(sc - 1, 0)].rstrip('"\' ')
    span = line[max(sc - 1, 0) : (ec if ec else len(line))]
    return bool(PUBLIC_KEY_PREFIX_RE.search(prefix) or PUBLIC_KEY_SPAN_RE.match(span))


def key_hint(it, src):
    L = lines_of(it, src)
    sl = int(it.get("StartLine") or 0)
    sc = int(it.get("StartColumn") or 1)
    if not L or sl < 1 or sl > len(L):
        return "-"
    window = L[sl - 1][max(sc - 48, 0) : max(sc + 24, 0)]
    m = KEY_HINT_RE.findall(window)
    if not m:
        return "-"
    g1, g2 = m[-1]
    return (g1 or g2)[:32]


def core(it, src):
    L = lines_of(it, src)
    sl = int(it.get("StartLine") or 0)
    el = int(it.get("EndLine") or sl)
    sc = int(it.get("StartColumn") or 1)
    ec = int(it.get("EndColumn") or 0)
    if not L or sl < 1 or sl > len(L):
        return None
    if sl != el:
        # Multi-line span (e.g. SSH/PEM private key): hash full normalized body, not just line 1
        body = "\n".join(L[sl - 1 : el])
        body = PEM_BOUNDARY_RE.sub("", body)
        norm = re.sub(r"\s+", "", body)
        return norm or None
    span = L[sl - 1][max(sc - 1, 0) : ec] if ec else L[sl - 1]
    toks = TOK.findall(span)
    if not toks:
        return span.strip() or None
    return max(toks, key=len)


def shape_of(val):
    if not val:
        return (0, 0.0, "none")
    n = len(val)
    counts = collections.Counter(val)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    if re.fullmatch(r"[0-9a-fA-F]+", val):
        cs = "hex"
    elif re.fullmatch(r"[A-Za-z0-9+/=_-]+", val):
        cs = "b64url"
    elif re.fullmatch(r"[A-Za-z0-9._:-]+", val):
        cs = "alnum_sym"
    else:
        cs = "other"
    return (n, round(ent, 2), cs)


repomap = {}
if os.path.exists("./audit/raw/P2-repomap.tsv"):
    for line in open("./audit/raw/P2-repomap.tsv"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 2:
            repomap[parts[0]] = parts[1]

stores_map = {}
if os.path.exists("./audit/raw/P2-stores-map.tsv"):
    for line in open("./audit/raw/P2-stores-map.tsv"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 2:
            stores_map[parts[0]] = parts[1]

rows = []
parse_errors = []
reports = sorted(glob.glob("./audit/raw/P2-*.raw.json"))
allowlisted_public = 0
expired_short_lived = 0
shape_meta = {}
home = os.path.expanduser("~")

for path in reports:
    base = os.path.basename(path)
    try:
        items = json.load(open(path))
    except Exception:
        print(f"PARSE_ERR\t{base}", file=sys.stderr)
        parse_errors.append(f"{base}\tunreadable_json")
        continue
    if not isinstance(items, list):
        parse_errors.append(f"{base}\tnot_a_list")
        continue
    src = repomap.get(base, "")
    for it in items:
        if is_public_id(it, src):
            allowlisted_public += 1
            continue
        f = it.get("File") or "unknown"
        if it.get("Commit") and src:
            f_disp = f"{src}/{f}@{(it.get('Commit') or '')[:8]}"
        elif os.path.abspath(f) in stores_map:
            f_disp = f"{stores_map[os.path.abspath(f)]} [sqlite dump]"
        else:
            f_disp = f
        rule = it.get("RuleID") or "secret"
        v = core(it, src)
        if is_expired_jwt(v):
            expired_short_lived += 1
            continue
        h = (
            "unrecoverable"
            if v is None
            else "hmac:" + hmac.new(key, v.encode("utf-8", "ignore"), hashlib.sha256).hexdigest()[:8]
        )
        if h.startswith("hmac:") and h not in shape_meta:
            ln, ent, cs = shape_of(v)
            shape_meta[h] = (rule, ln, ent, cs, key_hint(it, src))
        rows.append((base, f_disp.replace(home, "~"), int(it.get("StartLine") or 0), rule, h))

with open("./audit/evidence/P2-secrets-summary.tsv", "w") as o:
    o.write("report\tfile\tline\trule\thmac_8\n")
    for r in rows:
        o.write("\t".join(map(str, r)) + "\n")

byrule = collections.Counter(r[3] for r in rows)
byrep = collections.Counter(r[0] for r in rows)
hits_per_h = collections.Counter(r[4] for r in rows if r[4].startswith("hmac:"))
files_per_h = collections.defaultdict(set)
rule_per_h = {}
for r in rows:
    if r[4].startswith("hmac:"):
        files_per_h[r[4]].add(r[1])
        rule_per_h[r[4]] = r[3]

gaps_path = "./audit/evidence/P2-coverage-gaps.txt"
scanner_failures = [l.strip() for l in open(gaps_path)] if os.path.exists(gaps_path) else []
scanner_failures = [l for l in scanner_failures if l]
if not reports:
    coverage = "NOT_CHECKED"
elif parse_errors or scanner_failures:
    coverage = "INCOMPLETE"
else:
    coverage = "COMPLETE"

with open("./audit/evidence/P2-aggregate.txt", "w") as o:
    o.write(
        f"total_findings={len(rows)} unique_hmac={len(files_per_h)} "
        f"unrecoverable={sum(1 for r in rows if r[4] == 'unrecoverable')} "
        f"allowlisted_public_ids={allowlisted_public} "
        f"expired_short_lived={expired_short_lived}\n"
    )
    o.write(f"coverage={coverage} reports={len(reports)} parse_errors={len(parse_errors)} scanner_failures={len(scanner_failures)}\n")
    for e in parse_errors:
        o.write(f"PARSE_ERR\t{e}\n")
    for e in scanner_failures:
        o.write(f"SCANNER_FAIL\t{e}\n")
    o.write("--- by report\n")
    for k, v in byrep.most_common():
        o.write(f"{v}\t{k}\n")
    o.write("--- by rule (triage non-generic rules first)\n")
    for k, v in byrule.most_common():
        o.write(f"{v}\t{k}\n")
    o.write("--- hmac seen in >=3 distinct files (top 40)\n")
    for h, fs in sorted(files_per_h.items(), key=lambda x: -len(x[1]))[:40]:
        if len(fs) >= 3:
            o.write(f"{h}\t{rule_per_h[h]}\tfiles={len(fs)}\thits={hits_per_h[h]}\n")

with open("./audit/evidence/P2-shapes.tsv", "w") as o:
    o.write("hmac_8\trule\thits\tfiles\tlen\tentropy\tcharset\tkey_hint\n")
    for h, cnt in hits_per_h.most_common(100):
        rule, ln, ent, cs, kh = shape_meta.get(h, ("-", 0, 0.0, "-", "-"))
        o.write(f"{h}\t{rule}\t{cnt}\t{len(files_per_h[h])}\t{ln}\t{ent}\t{cs}\t{kh}\n")

if coverage != "COMPLETE":
    print(f"P2 coverage={coverage}: parse_errors={len(parse_errors)} scanner_failures={len(scanner_failures)} reports={len(reports)}", file=sys.stderr)
    sys.exit(2)
