#!/usr/bin/env python3
"""Closure loop for `open-defense fix` (stdlib only).

Ledger ./audit/findings.jsonl: append-only events {ts, id, action, by, result, data}. The current
state (./audit/findings-state.json) is derived by replaying the events and can be rebuilt at any time.
Findings come from REPORT.md rows (tools/build-report.py), T1-reach.json and T4-home.json. Recipes live in
tools/fix_recipes.json. Nothing here prints file contents: only ids, rules, paths, counts, verdicts.

Safety rules enforced in code:
  - apply refuses without go, refuses kind=human, snapshots every touched file (sha256) first,
    rolls back by itself if an edit fails, never writes through a symlink;
  - verify re-runs the needed Pass-1 step or tool into a fresh temp evidence dir; any error,
    missing or unparseable evidence is NOT_VERIFIED (fail-closed), never CLOSED;
  - accept needs a reason and a future review date; an acceptance past its date counts as open.
"""
import datetime
import difflib
import glob
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
OPEN_STATES = {"OPEN", "STILL_OPEN", "NOT_VERIFIED", "AWAITING_HUMAN", "NEEDS_HUMAN"}
STATUS_RANK = {"OPEN": 0, "STILL_OPEN": 0, "NOT_VERIFIED": 0, "AWAITING_HUMAN": 1, "NEEDS_HUMAN": 2,
               "ACCEPTED": 3, "CLOSED": 4, "INFO": 5}
ROW_RE = re.compile(r"^\| ([A-Z][A-Z0-9]*-[0-9A-Z-]+) \| (P\d+) \| ")
T1_OPEN_RULES = {"T1-HTTP-OPEN", "T1-HTTP-OPEN-ADMIN", "T1-UNKNOWN-OPEN", "T1-DB-REACHABLE", "T1-VNC-REACHABLE"}
ACL_FLAT_MIN_PORTS = 3
KEEP_FOR_STEPS = ["P10-recovery.json", "P3-human-checklist.json", "scan-level.json"]
ACTIVE_SEV = {"CRITICAL", "HIGH", "MEDIUM"}


class FixError(Exception):
    """A refusal or a harness problem: the message says what to do; nothing was changed."""


# --------------------------------------------------------------------------- small helpers

def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def safe_id(fid):
    return re.sub(r"[^A-Za-z0-9._-]", "_", fid)


def mkdir_private(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def home():
    return os.path.expanduser("~")


def expand(path, fvars=None):
    path = render(path, fvars or {})
    if path == "~" or path.startswith("~/"):
        return home() + path[1:]
    return path


def render(text, fvars):
    """Fill {name} templates; unknown names stay as written (never raise on recipe text)."""
    def rep(m):
        v = fvars.get(m.group(1))
        return m.group(0) if v is None else str(v)
    return re.sub(r"\{([a-z_]+)\}", rep, text)


def write_atomic(path, data, mode=None):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, f".od-fix-{os.getpid()}-{os.path.basename(path)}")
    with open(tmp, "wb") as f:
        f.write(data)
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- recipes

RECIPE_KEYS = ("id", "title", "match", "why", "kind", "risk", "preconditions", "apply", "touches", "rollback", "verify")


def load_recipes(path=None):
    path = path or os.path.join(HERE, "fix_recipes.json")
    with open(path, encoding="utf-8") as f:
        reg = json.load(f)
    seen, by_rule = set(), {}
    for r in reg["recipes"]:
        for k in RECIPE_KEYS:
            if k not in r:
                raise ValueError(f"recipe {r.get('id')!r}: missing {k!r}")
        if r["kind"] not in ("auto", "human", "mixed"):
            raise ValueError(f"recipe {r['id']}: bad kind {r['kind']!r}")
        if r["risk"] not in ("low", "medium", "high"):
            raise ValueError(f"recipe {r['id']}: bad risk {r['risk']!r}")
        if r["kind"] in ("auto", "mixed") and not r["apply"].get("ops"):
            raise ValueError(f"recipe {r['id']}: kind {r['kind']} needs apply.ops")
        if r["kind"] == "human" and r["apply"].get("ops"):
            raise ValueError(f"recipe {r['id']}: kind human must not have apply.ops")
        if r["kind"] in ("human", "mixed") and not r["apply"].get("human_steps"):
            raise ValueError(f"recipe {r['id']}: kind {r['kind']} needs apply.human_steps")
        v = r["verify"]
        if v.get("mode") not in ("tool", "step", "t1", "t4") or "predicate" not in v:
            raise ValueError(f"recipe {r['id']}: verify needs mode tool|step|t1|t4 and a predicate")
        if r["id"] in seen:
            raise ValueError(f"duplicate recipe {r['id']}")
        seen.add(r["id"])
        for rule in r["match"].get("rules", []):
            if rule in by_rule:
                raise ValueError(f"rule {rule!r} matched by two recipes")
            by_rule[rule] = r["id"]
    reg["by_id"] = {r["id"]: r for r in reg["recipes"]}
    reg["by_rule"] = by_rule
    return reg


# --------------------------------------------------------------------------- areas (coverage.yaml)

def area_map(map_path):
    """evidence file name -> coverage area id (first area whose checks list it)."""
    out = {}
    try:
        cov = load_module("od_cov_fix", os.path.join(HERE, "coverage.py"))
        cmap = cov.load_map(map_path or cov.default_map_path())
    except Exception:  # noqa: BLE001  area is informative; a missing map leaves it blank
        return out
    for a in cmap["areas"]:
        for c in a["checks"]:
            for ev in c.get("evidence", []) or []:
                out.setdefault(ev, a["id"])
    return out


# --------------------------------------------------------------------------- import: REPORT.md rows

def parse_report_rows(text):
    rows = []
    for line in text.splitlines():
        if not ROW_RE.match(line) or not line.endswith(" |"):
            continue
        parts = line[2:-2].split(" | ")
        if len(parts) < 7:
            continue
        rows.append({"row": parts[0], "chapter": parts[1], "severity": parts[2],
                     "evidence_text": " | ".join(parts[3:-3]), "fix": parts[-3], "actor": parts[-2], "status": parts[-1]})
    return rows


def _read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _labels_at(node, sev, path="", out=None):
    """(label, path) for every dict at severity `sev` (same walk as build-report.collect_severities)."""
    out = [] if out is None else out
    if isinstance(node, dict):
        if str(node.get("severity", "")).upper() == sev:
            out.append(node.get("rule") or node.get("check") or node.get("ecosystem") or path.rsplit(".", 1)[-1] or "item")
        for k, v in node.items():
            _labels_at(v, sev, f"{path}.{k}", out)
    elif isinstance(node, list):
        for v in node:
            _labels_at(v, sev, path, out)
    return out


def row_rules(row, ev_dir):
    """Rule families of one REPORT row (decides which recipe(s) apply). Returns (rules, files, note)."""
    rid, txt = row["row"], row["evidence_text"]
    base = rid.split(":")[0]
    if base == "P5-001":
        rules = []
        if "remoteControlAtStartup" in txt:
            rules.append("claude_remote_control")
        if "Codex broad trust" in txt:
            rules.append("codex_broad_trust")
        if "Unpinned enabled MCP" in txt:
            rules.append("mcp_unpinned")
        return rules or ["p5_config"], [], ""
    fixed = {"P3-001": "ssh_key_no_passphrase", "P2-001": "secret_candidates", "P6-021": "needs_human_answers",
             "P10-021": "backup_answer", "P4-040": "browser_outdated", "P4-041": "browser_stale", "P4-042": "app_outdated",
             "P4-043": "other_outdated", "P4-050": "reboot_required", "P6-040": "sudo_nopasswd", "P6-041": "agent_as_root",
             "P6-042": "agent_root_review", "P5-030": "fingerprinting_activity", "P5-031": "fingerprinting_bundled",
             "P5-032": "product_telemetry", "P5-033": "telemetry_optout_missing", "P5-034": "ai_app_leftover"}
    if base in fixed:
        return [fixed[base]], [], ""
    m = re.match(r"^(P\d+-0[12]0)-(CRIT|HIGH|MEDI|NEED)$", base)
    sev = {"CRIT": "CRITICAL", "HIGH": "HIGH", "MEDI": "MEDIUM", "NEED": "NEEDS-HUMAN"}.get(m.group(2)) if m else None
    evfile = (re.search(r"`([^`]+)`", txt) or [None, None])[1]
    if base in ("P6-020", "P10-020"):
        try:
            items = _read_json(os.path.join(ev_dir, evfile)).get("items", [])
            rules = sorted({i.get("check") for i in items if i.get("status") == "finding"} - {None})
            return rules or ["unparsed"], [], ""
        except (OSError, ValueError, TypeError, AttributeError):
            return ["unparsed"], [], f"{evfile} unreadable"
    if sev and evfile:
        try:
            data = _read_json(os.path.join(ev_dir, evfile))
        except (OSError, ValueError):
            return ["unparsed"], [], f"{evfile} unreadable"
        rules, files = set(), set()
        if evfile == "P4-supply-chain.json":
            for c in data.get("package_cooldowns", []) or []:
                if str(c.get("severity", "")).upper() == sev:
                    rules.add("package_cooldown_global" if c.get("scope") == "global" else "package_cooldown_repo")
            rest = dict(data)
            rest.pop("package_cooldowns", None)
            rules.update(_labels_at(rest, sev))
        else:
            rules.update(_labels_at(data, sev))
            for f in data.get("findings", []) if isinstance(data.get("findings"), list) else []:
                if str(f.get("severity", "")).upper() == sev and f.get("file"):
                    files.add(f["file"])
        return sorted(rules) or ["unparsed"], sorted(files), ""
    return [base.lower()], [], ""


def report_findings(audit_dir, reg, areas):
    path = os.path.join(audit_dir, "REPORT.md")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    ev_dir = os.path.join(audit_dir, "evidence")
    out = []
    for row in parse_report_rows(text):
        rules, files, note = row_rules(row, ev_dir)
        groups = {}
        for rule in rules:
            groups.setdefault(reg["by_rule"].get(rule), []).append(rule)
        evfile = (re.search(r"`([^`]+)`", row["evidence_text"]) or [None, None])[1]
        sev = row["severity"] if row["severity"] in SEV_RANK else "UNKNOWN"
        status = "OPEN" if row["status"] == "OPEN" else ("NEEDS_HUMAN" if row["status"] == "NEEDS-HUMAN" else row["status"])
        for recipe_id, grules in sorted(groups.items(), key=lambda kv: (kv[0] is None, kv[0] or "")):
            rec = reg["by_id"].get(recipe_id)
            out.append({
                "key": f"report|{row['row']}|{recipe_id or '-'}", "row": row["row"], "source": "report",
                "rule": grules[0], "rules": grules, "severity": sev,
                "area": (rec or {}).get("area") or areas.get(evfile or "", ""),
                "evidence": f"audit/evidence/{evfile}" if evfile else "audit/REPORT.md",
                "status": status, "recipe": recipe_id, "files": files[:20],
                "detail": row["evidence_text"][:300] + (f" ({note})" if note else ""),
                "_groups": len(groups),
            })
    return out


# --------------------------------------------------------------------------- import: T1-reach.json

def load_t1(path):
    """A T1-reach.json, or any text holding one after a '=== T1-reach.json ===' marker (job logs)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if "=== T1-reach.json ===" in text:
        text = text.split("=== T1-reach.json ===", 1)[1]
    i = text.find("{")
    if i < 0:
        raise ValueError("no JSON object")
    data, _ = json.JSONDecoder().raw_decode(text[i:])
    if data.get("check") != "T1-neighbour-reach" or not isinstance(data.get("findings"), list):
        raise ValueError("not a T1-neighbour-reach result")
    return data


def t1_findings(t1, reg, areas):
    out = []
    gen = t1.get("generated", "")
    for f in t1["findings"]:
        rule, port = f.get("rule"), f.get("port")
        if not rule or port is None:
            continue
        rec_id = reg["by_rule"].get(rule)
        sev = f.get("severity", "UNKNOWN")
        out.append({"key": f"t1|{rule}|{port}", "row": f"{rule}:{port}", "source": "t1", "rule": rule, "rules": [rule],
                    "severity": sev if sev in SEV_RANK else "UNKNOWN",
                    "area": areas.get("T1-reach.json", "6") if rule != "T1-FUNNEL-PUBLIC" else "5",
                    "evidence": "audit/evidence/T1-reach.json", "status": "OPEN" if SEV_RANK.get(sev, 9) <= SEV_RANK["LOW"] else "INFO",
                    "recipe": rec_id, "files": [], "port": port, "target": f.get("target", ""), "t1_generated": gen,
                    "detail": str(f.get("detail", ""))[:200]})
    reachable = sorted({f["port"] for f in t1["findings"] if f.get("rule") in T1_OPEN_RULES and f.get("target") != "internet"})
    if len(reachable) >= ACL_FLAT_MIN_PORTS:
        out.append({"key": "t1|tailnet_acl_flat|-", "row": "T1-ACL-FLAT", "source": "t1", "rule": "tailnet_acl_flat",
                    "rules": ["tailnet_acl_flat"], "severity": "HIGH", "area": "5", "evidence": "audit/evidence/T1-reach.json",
                    "status": "OPEN", "recipe": reg["by_rule"].get("tailnet_acl_flat"), "files": [], "ports": reachable,
                    "t1_generated": gen,
                    "detail": f"{len(reachable)} non-SSH ports reachable without authentication from one neighbour: "
                              "if that neighbour had no special grants, the policy is flat (guide: HIGH)"})
    return out


# --------------------------------------------------------------------------- import: T4-home.json

def load_t4(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    if data.get("check") != "T4-home-network" or not isinstance(data.get("findings"), list) or not isinstance(data.get("sections"), dict):
        raise ValueError("not a T4-home-network result")
    return data


def t4_findings(t4, reg, areas):
    out = []
    for f in t4["findings"]:
        rule, sec = f.get("rule"), f.get("section")
        if not rule or not sec:
            continue
        target, port = f.get("target") or "-", f.get("port")
        sev = f.get("severity", "UNKNOWN")
        out.append({"key": f"t4|{rule}|{target}|{port}", "row": f"{rule}:{target}:{port}", "source": "t4", "rule": rule, "rules": [rule],
                    "severity": sev if sev in SEV_RANK else "UNKNOWN", "area": areas.get("T4-home.json", "5"),
                    "evidence": "audit/evidence/T4-home.json", "status": "OPEN" if SEV_RANK.get(sev, 9) <= SEV_RANK["LOW"] else "INFO",
                    "recipe": reg["by_rule"].get(rule), "files": [], "port": port, "target": target, "section": sec,
                    "t4_generated": (t4["sections"].get(sec) or {}).get("generated", ""), "detail": str(f.get("detail", ""))[:200]})
    return out


def t4_section_fresh(t4, f):
    """(ok, why): the section that found f ran again after the import, and completed."""
    sec = (t4.get("sections") or {}).get(f.get("section")) or {}
    checked = sec.get("checked")
    if not checked and f.get("section") == "external":  # an IPv4-only hotspot still verifies the IPv4 target
        fam = "v6" if ":" in str(f.get("target") or "") else "v4"
        checked = sec.get(fam + "_checked") is True
    if not checked:
        return False, f"T4 section {f.get('section')} not checked in the fresh run"
    if not sec.get("generated") or sec["generated"] <= f.get("t4_generated", ""):
        return False, f"T4 section {f.get('section')} ({sec.get('generated')}) is not newer than the run that found this ({f.get('t4_generated')})"
    return True, "T4 " + f.get("section", "") + " generated " + sec["generated"]


# --------------------------------------------------------------------------- ledger

class Ledger:
    def __init__(self, audit_dir):
        self.audit = audit_dir
        self.path = os.path.join(audit_dir, "findings.jsonl")
        self.state_path = os.path.join(audit_dir, "findings-state.json")

    def events(self):
        if not os.path.isfile(self.path):
            return []
        out = []
        with open(self.path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        raise FixError(f"{self.path}:{n} is not valid JSON: the ledger was edited by hand; restore it")
        return out

    def append(self, fid, action, by, result, data=None):
        ev = {"ts": now_iso(), "id": fid, "action": action, "by": by, "result": result}
        if data is not None:
            ev["data"] = data
        mkdir_private(self.audit)
        new = not os.path.exists(self.path)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, sort_keys=True) + "\n")
        if new:
            os.chmod(self.path, 0o600)
        return ev

    def state(self):
        findings, gaps = {}, {}
        for ev in self.events():
            fid, act, data = ev["id"], ev["action"], ev.get("data") or {}
            if act == "ack_gap":
                gaps[fid] = {"reason": data.get("reason", ""), "ts": ev["ts"]}
                continue
            if act == "import":
                f = dict(data)
                f.update({"id": fid, "history": []})
                findings[fid] = f
            f = findings.get(fid)
            if f is None:
                continue
            f["history"].append({k: ev[k] for k in ("ts", "action", "by", "result")})
            if act in ("update", "reopen"):
                f.update({k: v for k, v in data.items() if k != "status"})
            if act in ("verify", "close", "reopen", "accept", "rollback", "apply", "done"):
                if data.get("status"):
                    f["status"] = data["status"]
                if act == "accept":
                    f["accepted"] = {"reason": data.get("reason"), "review_date": data.get("review_date")}
                if act == "apply" and data.get("snapshot"):
                    f["last_snapshot"] = data["snapshot"]
                if act == "rollback":
                    f.pop("last_snapshot", None)
        return findings, gaps

    def write_state(self, reg=None):
        findings, gaps = self.state()
        out = {"generated_utc": now_iso(), "derived_from": "audit/findings.jsonl (append-only events)",
               "findings": [public_view(f, reg) for f in order(findings.values())], "acknowledged_gaps": gaps}
        write_atomic(self.state_path, (json.dumps(out, indent=2) + "\n").encode(), 0o600)
        return findings, gaps


def public_view(f, reg=None):
    v = {k: f.get(k) for k in ("id", "rule", "rules", "severity", "area", "evidence", "status", "recipe", "detail",
                                 "port", "ports", "files", "accepted", "history") if f.get(k) not in (None, [], "")}
    rec = (reg or {}).get("by_id", {}).get(f.get("recipe")) if reg else None
    if rec:
        v["kind"], v["risk"] = rec["kind"], rec["risk"]
    return v


def accept_expired(f, today=None):
    rd = (f.get("accepted") or {}).get("review_date")
    try:
        return f.get("status") == "ACCEPTED" and datetime.date.fromisoformat(rd) < (today or datetime.date.today())
    except (TypeError, ValueError):
        return f.get("status") == "ACCEPTED"


def order(findings):
    return sorted(findings, key=lambda f: (SEV_RANK.get(f.get("severity"), 9), STATUS_RANK.get(f.get("status"), 9), f["id"]))


def do_import(audit_dir, reg, report=True, t1_path=None, map_path=None, by="cli", t4_path=None):
    """Idempotent: new findings are added, unchanged ones untouched, vanished ones closed only on valid fresh evidence."""
    led = Ledger(audit_dir)
    findings, _ = led.state()
    by_key = {f.get("key"): f for f in findings.values()}
    areas = area_map(map_path)
    fresh, sources = [], []
    if report:
        if not os.path.isfile(os.path.join(audit_dir, "REPORT.md")):
            raise FixError(f"no {os.path.join(audit_dir, 'REPORT.md')}: run `open-defense audit` first")
        fresh += report_findings(audit_dir, reg, areas)
        sources.append(("report", sha256_file(os.path.join(audit_dir, "REPORT.md"))))
    t1_default = os.path.join(audit_dir, "evidence", "T1-reach.json")
    t1_path = t1_path or (t1_default if os.path.isfile(t1_default) else None)
    t1 = None
    if t1_path:
        try:
            t1 = load_t1(t1_path)
        except (OSError, ValueError) as e:
            raise FixError(f"T1 evidence {t1_path} unreadable ({e.__class__.__name__}): nothing imported from it")
        fresh += t1_findings(t1, reg, areas)
        sources.append(("t1", t1.get("generated", "")))
    t4_default = os.path.join(audit_dir, "evidence", "T4-home.json")
    t4_path = t4_path or (t4_default if os.path.isfile(t4_default) else None)
    t4 = None
    if t4_path:
        try:
            t4 = load_t4(t4_path)
        except (OSError, ValueError) as e:
            raise FixError(f"T4 evidence {t4_path} unreadable ({e.__class__.__name__}): nothing imported from it")
        fresh += t4_findings(t4, reg, areas)
        sources.append(("t4", t4.get("generated", "")))
    counts = {"new": 0, "updated": 0, "reopened": 0, "closed": 0, "unchanged": 0, "kept_open_no_evidence": 0}
    used_ids = set(findings)
    fresh_keys = set()
    for nf in fresh:
        fresh_keys.add(nf["key"])
        groups = nf.pop("_groups", 1)
        old = by_key.get(nf["key"])
        if old is None:
            fid = nf["row"] if groups == 1 and nf["row"] not in used_ids else f"{nf['row']}:{nf['recipe'] or 'other'}"
            n = 2
            while fid in used_ids:
                fid, n = f"{nf['row']}:{nf['recipe'] or 'other'}.{n}", n + 1
            used_ids.add(fid)
            data = {k: v for k, v in nf.items() if k != "row"}
            led.append(fid, "import", by, f"new from {nf['source']}", data)
            counts["new"] += 1
            continue
        fid = old["id"]
        changed = {k: v for k, v in nf.items() if k not in ("row", "status", "t1_generated", "t4_generated") and old.get(k) != v}
        for k in ("t1_generated", "t4_generated"):
            if nf.get(k) and nf[k] != old.get(k):
                changed[k] = nf[k]
        if old.get("status") == "CLOSED" and nf["status"] == "OPEN":
            led.append(fid, "reopen", by, f"present again in fresh {nf['source']} evidence", {"status": "OPEN", **changed})
            counts["reopened"] += 1
        elif changed:
            led.append(fid, "update", by, "fields changed: " + ", ".join(sorted(changed)), changed)
            counts["updated"] += 1
        else:
            counts["unchanged"] += 1
    srcs = {s for s, _ in sources}
    for f in findings.values():
        if f.get("source") not in srcs or f.get("key") in fresh_keys or f.get("status") in ("CLOSED", "INFO"):
            continue
        ok, why = absence_is_evidence(f, audit_dir, t1, t4)
        if ok:
            led.append(f["id"], "close", by, f"absent from fresh {f['source']} evidence ({why})", {"status": "CLOSED", "evidence_sha256": why})
            counts["closed"] += 1
        else:
            counts["kept_open_no_evidence"] += 1
    led.write_state(reg)
    return counts


def absence_is_evidence(f, audit_dir, t1, t4=None):
    """A finding missing from a fresh import closes only if the evidence it came from is present and parses."""
    if f.get("source") == "t4":
        if t4 is None:
            return False, "no fresh T4 evidence"
        return t4_section_fresh(t4, f)
    if f.get("source") == "t1":
        if t1 is None:
            return False, "no fresh T1 evidence"
        if t1.get("generated", "") <= f.get("t1_generated", ""):
            return False, "T1 evidence not newer"
        tested = set(t1.get("ports_tested") or [])
        ports = [f["port"]] if f.get("port") is not None else (f.get("ports") or [])
        if not ports or not all(p in tested for p in ports):
            return False, "port not tested in fresh T1"
        return True, "T1 generated " + t1.get("generated", "")
    ev = os.path.join(audit_dir, f.get("evidence", "").replace("audit/", "", 1))
    if not os.path.isfile(ev) or os.path.getsize(ev) == 0:
        return False, "evidence missing"
    if ev.endswith(".json"):
        try:
            _read_json(ev)
        except ValueError:
            return False, "evidence invalid"
    return True, "sha256:" + sha256_file(ev)[:16]


# --------------------------------------------------------------------------- planning (show)

def finding_vars(f, ctx=None):
    return {"id": f["id"], "port": f.get("port", ""), "ports": ", ".join(str(p) for p in f.get("ports") or []) or f.get("port", ""),
            "target": "the target" if f.get("target") else "", "files": "; ".join(f.get("files") or []) or "see the evidence file",
            "home": home()}


def touched_paths(recipe, f, ctx=None):
    """Concrete files the auto ops may write (expanded now, globs included)."""
    out = []
    for op in recipe["apply"].get("ops", []):
        if ctx and not op_needed(op, ctx):
            continue
        kind = op["op"]
        if kind == "revoke_list_draft" and ctx and op["file"].startswith("./"):
            out.append(os.path.join(ctx["workdir"], op["file"][2:]))
            continue
        if kind in ("json_set", "json_list_add", "line_set", "revoke_list_draft"):
            out.append(expand(op["file"]))
        elif kind == "toml_drop_project_tables":
            out += sorted(glob.glob(expand(op["files"])))
        elif kind == "git_global_hookspath":
            xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home(), ".config")
            out += [os.path.join(home(), ".gitconfig"), os.path.join(xdg, "git", "config")]
    seen, res = set(), []
    for p in out:
        if p not in seen:
            seen.add(p)
            res.append(p)
    return res


def op_needed(op, ctx):
    """Ops tagged only_if_rule_scope run only when the audit evidence shows that ecosystem's global
    cooldown failing: a stricter value already set by the owner is never lowered, and a manager
    that is not installed (INFO, preventive setting optional) gets no config written."""
    eco = op.get("only_if_rule_scope")
    if not eco:
        return True
    try:
        data = _read_json(os.path.join(ctx["audit"], "evidence", "P4-supply-chain.json"))
    except (OSError, ValueError):
        return True
    for c in data.get("package_cooldowns", []) or []:
        if c.get("ecosystem") == eco and c.get("scope") == "global":
            return str(c.get("severity", "")).upper() not in ("PASS", "INFO", "")
    return True


def check_preconditions(recipe, f, ctx=None):
    fails = []
    for pc in recipe.get("preconditions", []):
        c = pc.get("check")
        p = expand(pc.get("path", "")) if pc.get("path") else ""
        if c == "file_exists" and not os.path.isfile(p):
            fails.append(f"{pc['path']} does not exist")
        elif c == "not_symlink" and os.path.islink(p):
            fails.append(f"{pc['path']} is a symlink: edit its target by hand")
        elif c == "glob_exists" and not glob.glob(p):
            fails.append(f"no file matches {pc['path']}")
        elif c in ("json_valid", "json_valid_or_absent"):
            if os.path.isfile(p):
                try:
                    _read_json(p)
                except (OSError, ValueError):
                    fails.append(f"{pc['path']} is not plain JSON (comments?): edit by hand")
            elif c == "json_valid":
                fails.append(f"{pc['path']} does not exist")
        elif c == "cmd_available" and not shutil.which(pc["cmd"]):
            fails.append(f"`{pc['cmd']}` not found")
    for p in touched_paths(recipe, f, ctx):
        if os.path.islink(p):
            fails.append(f"{p.replace(home(), '~')} is a symlink: refusing to write through it")
    return fails


def preview_op(op, fv):
    """Secret-free description of one auto op (never shows unrelated file content)."""
    k = op["op"]
    fpath = op.get("file") or op.get("files") or ""
    if k == "json_set":
        return f"set `{op['key']}` = {json.dumps(op['value'])} in {fpath} (JSON re-written with indent 2; other keys unchanged)"
    if k == "json_list_add":
        return f"add {json.dumps(op['values'])} to `{op['key']}` in {fpath} (created if missing)"
    if k == "line_set":
        return f"{fpath}: replace the line matching /{op['match']}/ with `{op['line']}`, or add it at the {op.get('where', 'end')} (file created 0600 if missing)"
    if k == "toml_drop_project_tables":
        paths = [render(p, fv).replace(home(), "~") for p in op["paths"]]
        return f"{fpath}: delete the [projects.\"<path>\"] tables for {', '.join(sorted(set(paths)))} (per-project trust entries stay)"
    if k == "git_global_hookspath":
        return f"create empty read-only folder {op['dir']} (0555) and run `git config --global core.hooksPath {op['dir']}`"
    if k == "revoke_list_draft":
        return f"write {fpath}: a secret-free draft with one entry per credential location found by the audit (paths only)"
    return k


def diff_preview(op, fv):
    """Zero-context unified diff limited to the lines the op changes (line_set / toml ops only)."""
    try:
        if op["op"] == "line_set":
            p = expand(op["file"])
            old = open(p, encoding="utf-8").read() if os.path.isfile(p) else ""
            new = _line_set_text(old, op)
        elif op["op"] == "toml_drop_project_tables":
            out = []
            keys = [expand(x, fv) for x in op["paths"]]
            for p in sorted(glob.glob(expand(op["files"]))):
                old = open(p, encoding="utf-8").read()
                new = _toml_drop(old, keys)
                if new != old:
                    gone = [l.strip() for l in old.splitlines() if l.strip().startswith("[projects.") and l not in new.splitlines()]
                    out.append(f"{p.replace(home(), '~')}: remove {len(old.splitlines()) - len(new.splitlines())} line(s): "
                               + ", ".join(g.replace(home(), "~") for g in gone))
            return out
        else:
            return []
    except (OSError, UnicodeDecodeError):
        return []
    return _diff(old, new, expand(op["file"]))


def _diff(old, new, path):
    lab = path.replace(home(), "~")
    return [l.rstrip("\n") for l in difflib.unified_diff(old.splitlines(True), new.splitlines(True), lab, lab + " (after)", n=0)]


def plan(f, reg, ctx=None):
    rec = reg["by_id"].get(f.get("recipe"))
    base = {"id": f["id"], "severity": f.get("severity"), "status": f.get("status"), "rule": f.get("rule"),
            "rules": f.get("rules"), "area": f.get("area"), "evidence": f.get("evidence"), "detail": f.get("detail")}
    if not rec:
        base["recipe"] = None
        base["note"] = "no recipe: follow the 'Proposed fixes' line of the chapter in agent-guide.md, or accept with a reason"
        return base
    fv = finding_vars(f)
    auto = [{"step": preview_op(op, fv) + ("" if not ctx or op_needed(op, ctx) else " [skipped: evidence shows it already passes]"),
             "diff": diff_preview(op, fv) if not ctx or op_needed(op, ctx) else []} for op in rec["apply"].get("ops", [])]
    v = rec["verify"]
    base.update({
        "recipe": rec["id"], "title": render(rec["title"], fv), "why": render(rec["why"], fv),
        "kind": rec["kind"], "risk": rec["risk"], "actor": rec.get("actor", ""),
        "preconditions": [render(p.get("text") or f"{p['check']} {p.get('path', p.get('cmd', ''))}", fv) for p in rec["preconditions"]],
        "precondition_failures": check_preconditions(rec, f, ctx) if rec["kind"] != "human" else [],
        "auto_steps": auto, "human_steps": [render(s, fv) for s in rec["apply"].get("human_steps", [])],
        "touches": [render(t, fv) for t in rec["touches"]],
        "rollback": [render(s, fv) for s in rec["rollback"]["steps"]], "rollback_auto": rec["rollback"].get("auto", False),
        "verify": {"mode": v["mode"], "how": v.get("describe", ""), "predicate": describe_predicate(v["predicate"], f)},
        "residual": rec.get("residual", ""),
        "approve_with": f"go {f['id']}" if rec["kind"] != "human" else f"do the steps, then `open-defense fix done {f['id']}`",
    })
    return base


def describe_predicate(p, f):
    op = p["op"]
    if op == "all":
        return " AND ".join(describe_predicate(x, f) for x in p["of"])
    if op == "json_no_finding":
        w = f" where {p['where']}" if p.get("where") else (f" where not {p['where_not']}" if p.get("where_not") else "")
        return f"no active {', '.join(p['rules'])} in fresh {p['file']}{w}"
    if op == "json_path_in":
        return f"fresh {p['file']}: {p['path']} in {p['values']}"
    if op == "json_list_no_severity":
        return f"fresh {p['file']}: no {p['path']} entry at {', '.join(p['severities'])}"
    if op == "items_status":
        return f"fresh {p['file']}: {', '.join(p['checks'])} status in {p['ok']}"
    if op == "text_absent":
        return f"fresh {p['file']} no longer contains {p['patterns']}"
    if op == "text_no_line_prefix":
        return f"fresh {p['file']} has no `{p['prefix'].strip()}` line"
    if op == "p2_clean":
        return f"fresh {p['file']}: coverage=COMPLETE and no non-generic secret rule left"
    if op == "t1_port_closed":
        ports = [f["port"]] if f.get("port") is not None else f.get("ports") or []
        return f"fresh T1-reach.json (newer than the import) tested port(s) {ports} and none is in {p['open_rules']}"
    if op == "t4_rule_absent":
        rules = [f.get("rule")] if p.get("same_rule") and f.get("rule") in p["rules"] else p["rules"]
        return (f"fresh T4-home.json whose {f.get('section')} section ran after the import shows no {', '.join(rules)} "
                f"for {f.get('target')} port {f.get('port')}")
    if op == "revoke_list_valid":
        return "./audit/revoke-list.json passes d3-contain's validator (non-empty, required fields, no token value)"
    return op


# --------------------------------------------------------------------------- auto ops

def _line_set_text(old, op):
    lines = old.splitlines(True)
    rx = re.compile(op["match"])
    new_line = op["line"] + "\n"
    hits = [i for i, l in enumerate(lines) if rx.search(l)]
    if hits:
        lines[hits[0]] = new_line
        for i in reversed(hits[1:]):
            del lines[i]
    elif op.get("where") == "top":
        lines.insert(0, new_line)
    else:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(new_line)
    return "".join(lines)


def _toml_drop(old, paths):
    keys = set()
    for p in paths:
        keys.add(p.rstrip("/") or "/")
    out, skip = [], False
    for line in old.splitlines(True):
        m = re.match(r'^\s*\[\s*projects\s*\.\s*(?:"([^"]+)"|\'([^\']+)\')\s*\]\s*(#.*)?$', line)
        if m:
            path = (m.group(1) or m.group(2)).rstrip("/") or "/"
            skip = path in keys
            if skip:
                continue
        elif re.match(r"^\s*\[", line):
            skip = False
        if not skip:
            out.append(line)
    return "".join(out)


def _json_load_or_empty(p):
    if not os.path.isfile(p):
        return {}
    return _read_json(p)


def _set_dotted(d, key, value):
    parts = key.split(".")
    for k in parts[:-1]:
        if not isinstance(d.get(k), dict):
            d[k] = {}
        d = d[k]
    d[parts[-1]] = value


def _get_dotted(d, key):
    for k in key.split("."):
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def _mode_or(p, default):
    return os.stat(p).st_mode & 0o777 if os.path.exists(p) else default


def run_op(op, f, ctx, created_dirs):
    fv = finding_vars(f)
    k = op["op"]
    if k == "json_set":
        p = expand(op["file"])
        d = _read_json(p)
        _set_dotted(d, op["key"], op["value"])
        write_atomic(p, (json.dumps(d, indent=2) + "\n").encode(), _mode_or(p, 0o600))
    elif k == "json_list_add":
        p = expand(op["file"])
        d = _json_load_or_empty(p)
        cur = _get_dotted(d, op["key"])
        cur = list(cur) if isinstance(cur, list) else []
        for v in op["values"]:
            if v not in cur:
                cur.append(v)
        _set_dotted(d, op["key"], cur)
        write_atomic(p, (json.dumps(d, indent=2) + "\n").encode(), _mode_or(p, 0o600))
    elif k == "line_set":
        p = expand(op["file"])
        old = open(p, encoding="utf-8").read() if os.path.isfile(p) else ""
        new = _line_set_text(old, op)
        if new != old:
            if not os.path.isdir(os.path.dirname(p)):
                created_dirs.append(_mkdirs(os.path.dirname(p)))
            write_atomic(p, new.encode(), _mode_or(p, 0o600))
    elif k == "toml_drop_project_tables":
        paths = [expand(x, fv) for x in op["paths"]]
        for p in sorted(glob.glob(expand(op["files"]))):
            old = open(p, encoding="utf-8").read()
            new = _toml_drop(old, paths)
            if new != old:
                write_atomic(p, new.encode(), _mode_or(p, 0o600))
    elif k == "git_global_hookspath":
        d = expand(op["dir"])
        if not os.path.isdir(d):
            created_dirs.append(_mkdirs(d))
        os.chmod(d, 0o555)
        r = subprocess.run(["git", "config", "--global", "core.hooksPath", d], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise FixError(f"git config failed (exit {r.returncode})")
    elif k == "revoke_list_draft":
        p = expand(op["file"]) if not op["file"].startswith("./") else os.path.join(ctx["workdir"], op["file"][2:])
        if os.path.exists(p):
            raise FixError(f"{op['file']} already exists: edit it, or remove it first")
        write_atomic(p, (json.dumps(revoke_draft(ctx["audit"]), indent=2) + "\n").encode(), 0o600)
    else:
        raise FixError(f"unknown op {k}")


def _mkdirs(d):
    """Create d (and missing parents); return the top-most directory created, for rollback."""
    top = d
    while not os.path.isdir(os.path.dirname(top)):
        top = os.path.dirname(top)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return top


def revoke_draft(audit_dir):
    """Secret-free skeleton from evidence: credential file locations only (P2-perms CRED_FILE, P5 push credentials)."""
    locs = []
    try:
        for line in open(os.path.join(audit_dir, "evidence", "P2-perms.txt"), encoding="utf-8", errors="ignore"):
            m = re.match(r"^CRED_FILE .*?path=(\S+)", line)
            if m:
                locs.append(m.group(1).replace(home(), "~"))
    except OSError:
        pass
    try:
        for c in _read_json(os.path.join(audit_dir, "evidence", "P5-git-reach.json")).get("push_credentials", []):
            locs.append(str(c.get("path") or c.get("kind") or c)[:200] if isinstance(c, dict) else f"push credential: {c}"[:200])
    except (OSError, ValueError, AttributeError):
        pass
    seen, creds = set(), []
    for loc in locs:
        if loc in seen:
            continue
        seen.add(loc)
        creds.append({"asset_id": loc, "category": "TODO", "provider": "TODO", "revoke_ref": "TODO (console URL)",
                      "recovery_ref": "TODO", "owner_id": "TODO"})
    return {"_note": "DRAFT built by open-defense fix from audit evidence (locations only). Fill every TODO, delete non-credentials, never paste a value, then save as revoke-list.json.",
            "credentials": creds[:300]}


# --------------------------------------------------------------------------- snapshot / rollback

def snapshot(audit_dir, fid, paths):
    sdir = os.path.join(audit_dir, "fix-backups", safe_id(fid), stamp())
    mkdir_private(os.path.join(audit_dir, "fix-backups"))
    mkdir_private(os.path.dirname(sdir))
    mkdir_private(os.path.join(sdir, "files"))
    entries = []
    for i, p in enumerate(paths):
        if os.path.islink(p):
            raise FixError(f"{p} is a symlink: refusing")
        if os.path.isfile(p):
            data = open(p, "rb").read()
            dst = os.path.join(sdir, "files", f"{i:03d}")
            write_atomic(dst, data, 0o600)
            entries.append({"path": p, "existed": True, "sha256": sha256_bytes(data), "mode": os.stat(p).st_mode & 0o777, "copy": f"files/{i:03d}"})
        elif os.path.exists(p):
            raise FixError(f"{p} exists but is not a regular file: refusing")
        else:
            entries.append({"path": p, "existed": False})
    man = {"id": fid, "created_utc": now_iso(), "files": entries, "created_dirs": []}
    write_atomic(os.path.join(sdir, "manifest.json"), (json.dumps(man, indent=2) + "\n").encode(), 0o600)
    return sdir, man


def _save_manifest(sdir, man):
    write_atomic(os.path.join(sdir, "manifest.json"), (json.dumps(man, indent=2) + "\n").encode(), 0o600)


def restore(sdir, force=False):
    man = _read_json(os.path.join(sdir, "manifest.json"))
    problems = []
    if not force:
        for e in man["files"]:
            post = e.get("post_sha256")
            cur = sha256_file(e["path"]) if os.path.isfile(e["path"]) else None
            if post is not None and cur != post and cur != e.get("sha256"):
                problems.append(f"{e['path'].replace(home(), '~')} changed after the fix was applied")
        if problems:
            raise FixError("refusing to roll back over later changes: " + "; ".join(problems) + " (use --force to restore anyway)")
    restored = []
    for e in man["files"]:
        p = e["path"]
        if os.path.islink(p):
            raise FixError(f"{p.replace(home(), '~')} is now a symlink: refusing to restore or remove through it")
        if e["existed"]:
            data = open(os.path.join(sdir, e["copy"]), "rb").read()
            if sha256_bytes(data) != e["sha256"]:
                raise FixError(f"snapshot copy of {p} is corrupt (sha256 mismatch): not restored")
            write_atomic(p, data, e["mode"])
            if sha256_file(p) != e["sha256"]:
                raise FixError(f"{p}: sha256 after restore does not match the snapshot")
            restored.append(p)
        elif os.path.isfile(p):
            os.unlink(p)
            restored.append(p + " (removed)")
    for d in sorted(man.get("created_dirs", []), key=len, reverse=True):
        # remove only folders the fix created and that are empty again (never someone's later files)
        for base, _dirs, _files in sorted(os.walk(d), key=lambda t: len(t[0]), reverse=True) if os.path.isdir(d) else []:
            try:
                os.chmod(base, 0o700)
                os.rmdir(base)
            except OSError:
                pass
    return restored


# --------------------------------------------------------------------------- verify

def _walk_dicts(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_dicts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_dicts(v)


def eval_predicate(p, ev_dir, f, ctx, t1=None, t4=None):
    """Return (bool, note). Raises on missing/unparseable evidence (caller turns that into NOT_VERIFIED)."""
    op = p["op"]

    def path_of(name):
        fp = os.path.join(ev_dir, name)
        if not os.path.isfile(fp):
            raise FileNotFoundError(f"{name} not produced")
        return fp

    if op == "all":
        notes = []
        for sub in p["of"]:
            ok, note = eval_predicate(sub, ev_dir, f, ctx, t1, t4)
            notes.append(note)
            if not ok:
                return False, note
        return True, "; ".join(notes)
    if op == "json_no_finding":
        data = _read_json(path_of(p["file"]))
        sevs = set(p.get("severities") or ACTIVE_SEV)
        hits = []
        for d in _walk_dicts(data):
            label = d.get("rule") or d.get("check")
            if label not in p["rules"]:
                continue
            active = str(d.get("severity", "")).upper() in sevs or d.get("status") == "finding"
            if p.get("severities"):
                active = str(d.get("severity", "")).upper() in sevs
            if not active:
                continue
            if p.get("where") and any(d.get(k) != v for k, v in p["where"].items()):
                continue
            if p.get("where_not") and all(d.get(k) == v for k, v in p["where_not"].items()):
                continue
            hits.append(label)
        return (not hits), (f"{len(hits)} still present" if hits else "none left")
    if op == "json_path_in":
        data = _read_json(path_of(p["file"]))
        val = _get_dotted(data, p["path"])
        if val is None:
            raise KeyError(f"{p['path']} missing in {p['file']}")
        return (val in p["values"]), f"{p['path']}={val}"
    if op == "json_list_no_severity":
        data = _read_json(path_of(p["file"]))
        lst = _get_dotted(data, p["path"])
        if not isinstance(lst, list):
            raise KeyError(f"{p['path']} missing in {p['file']}")
        n = sum(1 for x in lst if isinstance(x, dict) and str(x.get("severity", "")).upper() in p["severities"])
        return n == 0, f"{n} at {p['severities']}"
    if op == "items_status":
        items = _read_json(path_of(p["file"])).get("items", [])
        if p.get("all_items"):
            sts = [i.get("status") for i in items]
            if not sts:
                raise KeyError("no items")
            return all(s in p["ok"] for s in sts), "statuses " + ",".join(sorted(set(map(str, sts))))
        by = {i.get("check"): i.get("status") for i in items}
        missing = [c for c in p["checks"] if c not in by]
        if missing:
            raise KeyError(f"checks missing: {missing}")
        bad = {c: by[c] for c in p["checks"] if by[c] not in p["ok"]}
        return not bad, (f"not ok: {bad}" if bad else "all ok")
    if op == "text_absent":
        text = open(path_of(p["file"]), encoding="utf-8", errors="ignore").read()
        for e in p.get("error_if", []):
            if e in text:
                raise ValueError(f"{p['file']} reports {e.split()[0]}")
        for r in p.get("require", []):
            if r not in text:
                raise ValueError(f"{p['file']} lacks {r} (config not parsed)")
        left = [x for x in p["patterns"] if x in text]
        return not left, (f"{len(left)} pattern(s) still present" if left else "patterns gone")
    if op == "text_no_line_prefix":
        text = open(path_of(p["file"]), encoding="utf-8", errors="ignore").read()
        n = sum(1 for l in text.splitlines() if l.startswith(p["prefix"]))
        return n == 0, f"{n} line(s) left"
    if op == "p2_clean":
        text = open(path_of(p["file"]), encoding="utf-8", errors="ignore").read()
        cov = re.search(r"^coverage=(\w+)", text, re.M)
        if not re.search(r"total_findings=\d+", text) or not cov:
            raise ValueError("P2-aggregate.txt unparseable")
        if cov.group(1) != "COMPLETE":
            raise ValueError(f"P2 coverage={cov.group(1)}")
        rules, in_rules = [], False
        for line in text.splitlines():
            if line.startswith("--- by rule"):
                in_rules = True
                continue
            if line.startswith("---"):
                in_rules = False
            if in_rules and "\t" in line and line.split("\t", 1)[1].strip() != "generic-api-key":
                rules.append(line.split("\t", 1)[1].strip())
        return not rules, (f"{len(rules)} non-generic rule(s) left" if rules else "only generic candidates left")
    if op == "t1_port_closed":
        if t1 is None:
            raise ValueError("no T1 evidence")
        ports = [f["port"]] if f.get("port") is not None else (f.get("ports") or [])
        if not ports:
            raise ValueError("finding has no port")
        tested = set(t1.get("ports_tested") or [])
        funnel = p["open_rules"] == ["T1-FUNNEL-PUBLIC"]
        if not funnel and not all(pt in tested for pt in ports):
            raise ValueError(f"port(s) {[pt for pt in ports if pt not in tested]} not tested in the fresh T1 run")
        still = sorted({x.get("port") for x in t1["findings"] if x.get("rule") in p["open_rules"] and x.get("port") in ports})
        return not still, (f"still reachable: {still}" if still else f"port(s) {ports} closed or protected")
    if op == "t4_rule_absent":
        if t4 is None:
            raise ValueError("no T4 evidence")
        rules = [f.get("rule")] if p.get("same_rule") and f.get("rule") in p["rules"] else p["rules"]
        still = [x for x in t4["findings"] if x.get("rule") in rules and x.get("target") == f.get("target") and x.get("port") == f.get("port")]
        return not still, (f"still present: {len(still)}" if still else f"{f.get('target')} port {f.get('port')} gone")
    if op == "revoke_list_valid":
        d3 = load_module("od_d3_fix", os.path.join(ctx["tools_dir"], "d3-contain.py"))
        data = _read_json(os.path.join(ctx["audit"], "revoke-list.json"))
        rows = d3.validate_inventory(data)
        if any("TODO" in json.dumps(r) for r in rows):
            return False, "revoke-list.json still has TODO fields"
        return True, f"{len(rows)} credential(s) listed"
    raise ValueError(f"unknown predicate {op}")


def _step_env(ctx, tmp_root):
    bin_dir = ctx["bin_dir"]
    tools = os.path.join(tmp_root, "tools")
    env = dict(os.environ)
    env.update({"AUDIT_ROOT": tmp_root, "BIN_DIR": bin_dir, "TOOLS_DIR": tools,
                "OSQUERYI": os.path.join(bin_dir, "osqueryi"), "GITLEAKS": os.path.join(bin_dir, "gitleaks"),
                "OSV_SCANNER": os.path.join(bin_dir, "osv-scanner"), "JQ": os.path.join(bin_dir, "jq"),
                "SEMGREP": os.path.join(bin_dir, "semgrep-venv", "bin", "semgrep"),
                "OSV_DB": ctx.get("osv_db") or os.path.join(os.path.dirname(bin_dir), "osv-db"),
                "RULES": os.path.join(tools, "rules.yml")})
    return env


def run_verify(f, rec, ctx, evidence=None, timeout=3600):
    """Fresh evidence into audit/fix-verify/<id>/<ts>/, then the predicate. Returns (status, note, vdir)."""
    v = rec["verify"]
    vroot = os.path.join(ctx["audit"], "fix-verify")
    mkdir_private(vroot)
    mkdir_private(os.path.join(vroot, safe_id(f["id"])))
    vdir = os.path.join(vroot, safe_id(f["id"]), stamp())
    mkdir_private(vdir)
    rel = os.path.relpath(vdir, ctx["workdir"])
    try:
        t1 = t4 = None
        if v["mode"] == "t4":
            src = evidence or os.path.join(ctx["audit"], "evidence", "T4-home.json")
            if not os.path.isfile(src):
                return "NOT_VERIFIED", "no fresh T4-home.json: re-run `open-defense test home --go` and pass --evidence", rel
            t4 = load_t4(src)
            ok, why = t4_section_fresh(t4, f)
            if not ok:
                return "NOT_VERIFIED", why, rel
            write_atomic(os.path.join(vdir, "T4-home.json"), json.dumps(t4, indent=2).encode(), 0o600)
            ev_dir = vdir
        elif v["mode"] == "t1":
            src = evidence or os.path.join(ctx["audit"], "evidence", "T1-reach.json")
            if not os.path.isfile(src):
                return "NOT_VERIFIED", "no fresh T1-reach.json: re-run T1.2 and pass --evidence", rel
            t1 = load_t1(src)
            if not t1.get("generated") or t1["generated"] <= f.get("t1_generated", ""):
                return "NOT_VERIFIED", f"T1 evidence ({t1.get('generated')}) is not newer than the run that found this ({f.get('t1_generated')})", rel
            write_atomic(os.path.join(vdir, "T1-reach.json"), json.dumps(t1, indent=2).encode(), 0o600)
            ev_dir = vdir
        elif v["mode"] == "tool":
            ev_dir = os.path.join(vdir, "raw")
            mkdir_private(ev_dir)
            out_name = v.get("out") or v.get("stdout")
            fvars = {"projects": os.path.join(ctx["audit"], "projects.txt"), "out": os.path.join(ev_dir, out_name),
                     "home": home(), "evidence": os.path.join(ctx["audit"], "evidence")}
            args = [render(a, fvars) for a in v.get("args", [])]
            cmd = [sys.executable, "-B", os.path.join(ctx["tools_dir"], v["tool"])] + args
            with open(os.path.join(vdir, "tool.log"), "w") as log:
                stdout = open(os.path.join(ev_dir, v["stdout"]), "w") if v.get("stdout") else log
                try:
                    rc = subprocess.run(cmd, cwd=ctx["workdir"], stdout=stdout, stderr=log, stdin=subprocess.DEVNULL,
                                        timeout=timeout).returncode
                finally:
                    if stdout is not log:
                        stdout.close()
            if rc != 0:
                return "NOT_VERIFIED", f"{v['tool']} exited {rc}", rel
        else:  # step
            ev_dir = run_steps_isolated(v["steps"], ctx, vdir, timeout)
        ok, note = eval_predicate(v["predicate"], ev_dir, f, ctx, t1, t4)
        return ("CLOSED" if ok else "STILL_OPEN"), note, rel
    except FixError as e:
        return "NOT_VERIFIED", str(e), rel
    except subprocess.TimeoutExpired:
        return "NOT_VERIFIED", "verification timed out", rel
    except Exception as e:  # noqa: BLE001  fail-closed: any error is NOT_VERIFIED, never CLOSED
        return "NOT_VERIFIED", f"{e.__class__.__name__}: {str(e)[:200]}", rel


def run_steps_isolated(steps, ctx, vdir, timeout):
    """Run Pass-1 steps in a throwaway audit root (vdir/root) so the real evidence is not touched."""
    mod = load_module("od_steps_fix", os.path.join(ctx["tools_dir"], "pass1_steps.py"))
    root = os.path.join(vdir, "root")
    for d in (root, os.path.join(root, "audit"), os.path.join(root, "audit", "raw"), os.path.join(root, "audit", "raw", "steps"),
              os.path.join(root, "audit", "evidence")):
        mkdir_private(d)
    os.symlink(ctx["tools_dir"], os.path.join(root, "tools"))
    for name in ("projects.txt", "env.sh", "revoke-list.json", "canaries.json"):
        src = os.path.join(ctx["audit"], name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(root, "audit", name))
    for name in KEEP_FOR_STEPS:
        src = os.path.join(ctx["audit"], "evidence", name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(root, "audit", "evidence", name))
    env = _step_env(ctx, root)
    for sid in steps:
        if sid not in mod.FIXED_STEPS:
            raise FixError(f"unknown step {sid}")
        with open(os.path.join(root, "audit", "raw", "steps", f"{sid}.log"), "w") as lf:
            rc = subprocess.run([os.path.join(root, "tools", "run-logged.sh"), mod.FIXED_STEPS[sid]], cwd=root, env=env, stdout=lf,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout).returncode
        if rc != 0:
            raise FixError(f"step {sid} exited {rc} (see {os.path.relpath(os.path.join(root, 'audit', 'raw', 'steps'), ctx['workdir'])})")
    return os.path.join(root, "audit", "evidence")


# --------------------------------------------------------------------------- commands (called by the CLI)

def _get(findings, fid):
    if fid in findings:
        return findings[fid]
    kids = sorted(k for k in findings if k.startswith(fid + ":"))
    if kids:
        raise FixError(f"{fid} was split by recipe; use one of: {', '.join(kids)}")
    raise FixError(f"unknown finding {fid}: run `open-defense fix list`")


def ensure_imported(ctx, reg):
    if not os.path.isfile(os.path.join(ctx["audit"], "findings.jsonl")):
        do_import(ctx["audit"], reg, map_path=ctx.get("map_path"))


def cmd_list(ctx, reg):
    ensure_imported(ctx, reg)
    findings, _ = Ledger(ctx["audit"]).write_state(reg)
    out = []
    for f in order(findings.values()):
        rec = reg["by_id"].get(f.get("recipe")) or {}
        out.append({"id": f["id"], "severity": f.get("severity"), "status": f.get("status") + (" (review due)" if accept_expired(f) else ""),
                    "recipe": f.get("recipe") or "-", "kind": rec.get("kind", "-"), "risk": rec.get("risk", "-"),
                    "area": f.get("area", ""), "rule": f.get("rule")})
    return out


def cmd_show(ctx, reg, fid):
    ensure_imported(ctx, reg)
    findings, _ = Ledger(ctx["audit"]).state()
    f = _get(findings, fid)
    p = plan(f, reg, ctx)
    p["history"] = f.get("history", [])
    return p


def _record_verify(led, f, by, status, note, vdir, action="verify"):
    led.append(f["id"], action, by, f"{status}: {note}", {"status": status, "verify_dir": vdir})


def cmd_apply(ctx, reg, fid, go, by="agent", verify=True):
    led = Ledger(ctx["audit"])
    ensure_imported(ctx, reg)
    findings, _ = led.state()
    f = _get(findings, fid)
    rec = reg["by_id"].get(f.get("recipe"))
    if not rec:
        raise FixError(f"{fid} has no recipe: nothing to apply (see `fix show {fid}`)")
    if rec["kind"] == "human":
        raise FixError(f"{fid} ({rec['id']}) is a human step: do it yourself (`fix show {fid}`), then `open-defense fix done {fid}`")
    if not go:
        raise FixError(f"refusing to change anything without --go: show the plan (`fix show {fid}`) and wait for `go {fid}` from the human")
    if f.get("status") == "CLOSED":
        raise FixError(f"{fid} is already CLOSED")
    fails = check_preconditions(rec, f, ctx)
    if fails:
        raise FixError("preconditions not met: " + "; ".join(fails))
    paths = touched_paths(rec, f, ctx)
    sdir, man = snapshot(ctx["audit"], fid, paths)
    created = []
    try:
        for op in rec["apply"]["ops"]:
            if op_needed(op, ctx):
                run_op(op, f, ctx, created)
    except Exception as e:  # noqa: BLE001  any failure: restore the snapshot before reporting
        man["created_dirs"] = created
        _save_manifest(sdir, man)
        try:
            restore(sdir, force=True)
            rb = "snapshot restored"
        except Exception as e2:  # noqa: BLE001
            rb = f"RESTORE FAILED ({e2}); restore by hand from {sdir}"
        led.append(fid, "apply_failed", by, f"{e.__class__.__name__}: {str(e)[:200]}; {rb}", {"snapshot": os.path.relpath(sdir, ctx["workdir"])})
        led.write_state(reg)
        raise FixError(f"apply failed ({e}); {rb}")
    for e in man["files"]:
        e["post_sha256"] = sha256_file(e["path"]) if os.path.isfile(e["path"]) else None
    man["created_dirs"] = created
    _save_manifest(sdir, man)
    changed = [e["path"].replace(home(), "~") for e in man["files"] if e.get("post_sha256") != e.get("sha256")]
    rel = os.path.relpath(sdir, ctx["workdir"])
    new_status = "AWAITING_HUMAN" if rec["kind"] == "mixed" else f.get("status")
    led.append(fid, "apply", by, f"applied {rec['id']}; changed {len(changed)} file(s); snapshot {rel}",
               {"snapshot": rel, "changed": changed, "status": new_status})
    res = {"id": fid, "recipe": rec["id"], "snapshot": rel, "changed": changed, "status": new_status}
    if rec["kind"] == "mixed":
        res["next"] = [render(s, finding_vars(f)) for s in rec["apply"]["human_steps"]]
    elif verify:
        status, note, vdir = run_verify(f, rec, ctx, timeout=ctx.get("timeout", 3600))
        _record_verify(led, f, by, status, note, vdir)
        res.update({"status": status, "verify": note, "verify_dir": vdir})
    led.write_state(reg)
    return res


def cmd_go_low_risk(ctx, reg, by="agent"):
    ensure_imported(ctx, reg)
    findings, _ = Ledger(ctx["audit"]).state()
    results = []
    for f in order(findings.values()):
        rec = reg["by_id"].get(f.get("recipe"))
        if not rec or rec["kind"] != "auto" or rec["risk"] != "low" or f.get("status") not in ("OPEN", "STILL_OPEN", "NOT_VERIFIED"):
            continue
        try:
            results.append(cmd_apply(ctx, reg, f["id"], go=True, by=by + " (go-low-risk)"))
        except FixError as e:
            results.append({"id": f["id"], "recipe": rec["id"], "status": "SKIPPED", "reason": str(e)})
    return results


def cmd_done(ctx, reg, fid, evidence=None, by="human"):
    led = Ledger(ctx["audit"])
    ensure_imported(ctx, reg)
    findings, _ = led.state()
    f = _get(findings, fid)
    rec = reg["by_id"].get(f.get("recipe"))
    if not rec:
        raise FixError(f"{fid} has no recipe and no automatic verify: accept it with a reason, or re-run the audit")
    led.append(fid, "done", by, "human step reported done", {})
    status, note, vdir = run_verify(f, rec, ctx, evidence=evidence, timeout=ctx.get("timeout", 3600))
    _record_verify(led, f, "verify", status, note, vdir)
    led.write_state(reg)
    return {"id": fid, "status": status, "verify": note, "verify_dir": vdir}


def cmd_verify(ctx, reg, fid, evidence=None, by="agent"):
    led = Ledger(ctx["audit"])
    ensure_imported(ctx, reg)
    findings, _ = led.state()
    f = _get(findings, fid)
    rec = reg["by_id"].get(f.get("recipe"))
    if not rec:
        raise FixError(f"{fid} has no recipe and no automatic verify")
    status, note, vdir = run_verify(f, rec, ctx, evidence=evidence, timeout=ctx.get("timeout", 3600))
    if f.get("status") == "ACCEPTED" and status != "CLOSED":
        led.append(fid, "verify", by, f"{status}: {note} (acceptance kept)", {"verify_dir": vdir})
        status = "ACCEPTED"
    else:
        _record_verify(led, f, by, status, note, vdir)
    led.write_state(reg)
    return {"id": fid, "status": status, "verify": note, "verify_dir": vdir}


def cmd_rollback(ctx, reg, fid, force=False, by="agent"):
    led = Ledger(ctx["audit"])
    findings, _ = led.state()
    f = _get(findings, fid)
    snap = f.get("last_snapshot")
    if not snap:
        raise FixError(f"{fid}: no applied snapshot to roll back")
    sdir = os.path.join(ctx["workdir"], snap)
    base = os.path.realpath(os.path.join(ctx["audit"], "fix-backups"))
    if not os.path.realpath(sdir).startswith(base + os.sep):
        raise FixError(f"{fid}: snapshot path {snap!r} is outside audit/fix-backups: refusing to restore from it")
    restored = restore(sdir, force=force)
    led.append(fid, "rollback", by, f"restored {len(restored)} file(s) from {snap} (sha256 checked)", {"status": "OPEN", "snapshot": snap})
    led.write_state(reg)
    return {"id": fid, "status": "OPEN", "restored": [p.replace(home(), "~") for p in restored], "snapshot": snap}


def cmd_accept(ctx, reg, fid, reason, review_date, by="human"):
    if not reason or len(reason.strip()) < 10:
        raise FixError("--reason is required (at least 10 characters: say why the risk is acceptable)")
    try:
        rd = datetime.date.fromisoformat(review_date or "")
    except ValueError:
        raise FixError("--review-date YYYY-MM-DD is required")
    if rd <= datetime.date.today():
        raise FixError("--review-date must be in the future")
    if rd > datetime.date.today() + datetime.timedelta(days=366):
        raise FixError("--review-date must be within a year")
    led = Ledger(ctx["audit"])
    ensure_imported(ctx, reg)
    findings, _ = led.state()
    f = _get(findings, fid)
    led.append(fid, "accept", by, f"accepted until {rd.isoformat()}", {"status": "ACCEPTED", "reason": reason.strip(), "review_date": rd.isoformat()})
    led.write_state(reg)
    return {"id": fid, "status": "ACCEPTED", "review_date": rd.isoformat()}


def cmd_ack_gap(ctx, reg, area, reason, by="human"):
    if not reason or len(reason.strip()) < 10:
        raise FixError("--reason is required (at least 10 characters)")
    led = Ledger(ctx["audit"])
    led.append(f"AREA:{area}", "ack_gap", by, "coverage gap acknowledged", {"reason": reason.strip()})
    led.write_state(reg)
    return {"area": area, "acknowledged": True}


def cmd_status(ctx, reg):
    ensure_imported(ctx, reg)
    findings, gaps = Ledger(ctx["audit"]).write_state(reg)
    hi = [f for f in findings.values() if f.get("severity") in ("CRITICAL", "HIGH")]
    open_hi = [f["id"] for f in hi if f.get("status") in OPEN_STATES or accept_expired(f)]
    accepted = [f["id"] for f in hi if f.get("status") == "ACCEPTED" and not accept_expired(f)]
    closed = [f["id"] for f in hi if f.get("status") == "CLOSED"]
    counts = {}
    for f in findings.values():
        counts[f.get("status")] = counts.get(f.get("status"), 0) + 1
    cov_gaps, cov_note = [], ""
    try:
        cov = _read_json(os.path.join(ctx["audit"], "evidence", "coverage.json"))
        for a in cov.get("areas", []):
            if a.get("status") not in ("COMPLETE", "OUT_OF_SCOPE"):
                cov_gaps.append({"area": a["id"], "title": a.get("title"), "status": a.get("status"),
                                 "acknowledged": f"AREA:{a['id']}" in gaps})
    except (OSError, ValueError):
        cov_note = "coverage.json missing or invalid: every area counts as NOT_CHECKED"
        cov_gaps.append({"area": "*", "title": "all", "status": "NOT_CHECKED", "acknowledged": False})
    unack = [g for g in cov_gaps if not g["acknowledged"]]
    verdict = f"{len(open_hi)} CRITICAL/HIGH open, {len(accepted)} accepted, {len(closed)} closed"
    done = not open_hi and not unack
    return {"verdict": verdict, "loop_complete": done, "open_critical_high": open_hi, "accepted": accepted, "closed": closed,
            "by_status": counts, "coverage_gaps": cov_gaps, "unacknowledged_gaps": len(unack), "coverage_note": cov_note}
