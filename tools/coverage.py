#!/usr/bin/env python3
"""Coverage of a Pass-1 audit: which areas of the perimeter were actually checked.

Reads the coverage map (coverage.yaml, JSON-compatible YAML) and ./audit/evidence/,
writes ./audit/evidence/coverage.json and ./audit/evidence/coverage.md.

Fail-closed: a missing, empty-when-required or unparseable evidence file makes the
check NOT_CHECKED, never COMPLETE; a step that exited non-zero caps its checks at
PARTIAL. COMPLETE means "the check looked", never "the area is safe".
Reads only secret-free parser output (./audit/evidence/), never ./audit/raw/. Stdlib only.

Usage:
  python3 -B ./tools/coverage.py --audit-dir ./audit [--map ./coverage.yaml] [--print]
"""
import argparse
import json
import os
import platform as _platform
import re
import sys
import time

STATUSES = ["COMPLETE", "PARTIAL", "NOT_CHECKED", "NEEDS_HUMAN", "OUT_OF_SCOPE"]
EVALUATORS = {"present", "nonempty", "regex", "json", "items", "tsv", "p2", "p9", "docker", "human", "attest", "active", "none"}
HERE = os.path.dirname(os.path.abspath(__file__))


def default_map_path():
    env = os.environ.get("OD_COVERAGE_MAP")
    if env:
        return env
    for cand in (os.path.join(HERE, "..", "coverage.yaml"), os.path.join(HERE, "coverage.yaml")):
        if os.path.isfile(cand):
            return os.path.abspath(cand)
    return os.path.abspath(os.path.join(HERE, "..", "coverage.yaml"))


def load_map(path):
    """JSON-compatible YAML: JSON plus full-line '#' comments. Validates the shape."""
    with open(path, encoding="utf-8") as f:
        text = "\n".join("" if ln.lstrip().startswith("#") else ln for ln in f.read().splitlines())
    cmap = json.loads(text)
    if not isinstance(cmap.get("areas"), list) or not cmap["areas"]:
        raise ValueError("coverage map has no areas")
    seen = set()
    for a in cmap["areas"]:
        for k in ("id", "title", "checks"):
            if k not in a:
                raise ValueError(f"area missing {k!r}")
        for c in a["checks"]:
            if c.get("eval") not in EVALUATORS:
                raise ValueError(f"check {c.get('id')!r}: unknown eval {c.get('eval')!r}")
            if c["id"] in seen:
                raise ValueError(f"duplicate check id {c['id']!r}")
            seen.add(c["id"])
    return cmap


def detect_platform():
    p = os.environ.get("OD_PLATFORM") or _platform.system()
    return {"Linux": "linux", "Darwin": "macos"}.get(p, p.lower())


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return None


def _get(node, dotted):
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _load_steps(ev_dir):
    raw = _read(os.path.join(ev_dir, "steps.json"))
    if raw is None:
        return None
    try:
        steps = json.loads(raw).get("steps")
        return steps if isinstance(steps, dict) else {}
    except (ValueError, AttributeError):
        return {}


def eval_check(chk, ev_dir, audit_dir, steps):
    """Return (status, reason) for one check. Never COMPLETE without valid evidence."""
    kind = chk["eval"]
    reason = chk.get("reason", "")
    files = chk.get("evidence", [])
    if kind == "none":
        return "NOT_CHECKED", reason or "no check exists"
    if kind == "human":
        return "NEEDS_HUMAN", reason or "only the owner can answer"
    if kind == "active":
        for f in files:
            raw = _read(os.path.join(ev_dir, f))
            if raw is None or not raw.strip():
                return "NOT_CHECKED", reason or "ACTIVE test not run (needs explicit go)"
            if f.endswith(".json"):
                try:
                    data = json.loads(raw)
                except ValueError:
                    return "NOT_CHECKED", f"{f}: invalid JSON"
                for path, want in (chk.get("not_checked_if") or {}).items():
                    if not isinstance(data, dict) or _get(data, path) in (want, None):
                        return "NOT_CHECKED", reason or f"{path}={want}"
                for path, want in (chk.get("complete_if") or {}).items():
                    got = _get(data, path) if isinstance(data, dict) else None
                    if got != want:
                        return "PARTIAL", f"{path}={got}" + (f"; {chk['limit']}" if chk.get("limit") else "")
        return "COMPLETE", ""
    if kind == "attest":
        raw = _read(os.path.join(ev_dir, files[0]))
        if raw is None:
            return "NEEDS_HUMAN", reason or f"{files[0]} not filled"
        try:
            rows = json.loads(raw).get(chk.get("list", "items"))
        except (ValueError, AttributeError):
            return "NEEDS_HUMAN", f"{files[0]}: invalid JSON"
        if not isinstance(rows, list) or not rows:
            return "NEEDS_HUMAN", f"{files[0]}: no entries"
        keys = chk.get("keys", [])
        missing = sum(1 for r in rows if not isinstance(r, dict) or any(r.get(k) in (None, "") for k in keys))
        if missing:
            return "NEEDS_HUMAN", f"{missing} of {len(rows)} entr(ies) unanswered in {files[0]}"
        return "COMPLETE", "human-attested, not verified"

    if chk.get("needs_projects"):
        proj = _read(os.path.join(audit_dir, "projects.txt"))
        if proj is None:
            return "NOT_CHECKED", "projects.txt missing (P1 did not run)"
        if not proj.strip():
            return "NOT_CHECKED", "no git repository found (projects.txt empty)"
    texts = {}
    for f in files:
        t = _read(os.path.join(ev_dir, f))
        if t is None:
            return "NOT_CHECKED", f"missing {f}"
        texts[f] = t
    status, why = _eval_evidence(chk, kind, files, texts, ev_dir)

    # Step exit codes (written by the CLI): a failed step caps its checks at PARTIAL.
    if steps is not None and status == "COMPLETE":
        for s in chk.get("steps", []):
            info = steps.get(s)
            if not isinstance(info, dict):
                status, why = "PARTIAL", f"step {s} not recorded as run"
                break
            if info.get("exit") not in chk.get("ok_exits", [0]):
                status, why = "PARTIAL", f"step {s} exited {info.get('exit')}"
                break
    if chk.get("cap") == "PARTIAL" and status == "COMPLETE":
        status, why = "PARTIAL", chk.get("limit", "partial by design")
    return status, why


def _eval_evidence(chk, kind, files, texts, ev_dir):
    first = texts[files[0]] if files else ""
    if kind == "present":
        return "COMPLETE", ""
    if kind == "nonempty":
        empty = [f for f in files if not texts[f].strip()]
        return ("NOT_CHECKED", f"empty {', '.join(empty)}") if empty else ("COMPLETE", "")
    if kind == "regex":
        if chk.get("require") and not re.search(chk["require"], first, re.M):
            return "NOT_CHECKED", f"{files[0]} empty or unexpected content"
        if chk.get("not_checked") and re.search(chk["not_checked"], first, re.M | re.I):
            return "NOT_CHECKED", f"{files[0]}: collector reports not_checked" + (f" ({chk['limit']})" if chk.get("limit") else "")
        if chk.get("partial") and re.search(chk["partial"], first, re.M | re.I):
            return "PARTIAL", chk.get("limit", f"{files[0]}: partly not readable")
        if chk.get("complete_if_regex") and not re.search(chk["complete_if_regex"], first, re.M):
            return "PARTIAL", chk.get("limit", "effective state not verified")
        return "COMPLETE", ""
    if kind in ("json", "items", "docker", "p9"):
        try:
            data = json.loads(first)
        except ValueError:
            return "NOT_CHECKED", f"{files[0]}: invalid JSON"
        if not isinstance(data, dict):
            return "NOT_CHECKED", f"{files[0]}: unexpected JSON shape"
        if kind == "json":
            if chk.get("require_key") and _get(data, chk["require_key"]) is None:
                return "NOT_CHECKED", f"{files[0]}: {chk['require_key']} missing"
            for path, want in (chk.get("not_checked_if") or {}).items():
                if _get(data, path) == want:
                    return "NOT_CHECKED", data.get("reason") or chk.get("reason") or f"{path}={want}"
            for path, want in (chk.get("complete_if") or {}).items():
                got = _get(data, path)
                if got != want:
                    return "PARTIAL", f"{path}={got}"
            for path, prefix in (chk.get("partial_if_prefix") or {}).items():
                got = _get(data, path)
                if not isinstance(got, str) or got.startswith(prefix):
                    return "PARTIAL", f"{path}: {prefix}"
            if chk.get("empty_list"):
                got = _get(data, chk["empty_list"])
                if not isinstance(got, list):
                    return "NOT_CHECKED", f"{chk['empty_list']} missing"
                if got:
                    return "PARTIAL", f"{len(got)} not checked: {', '.join(map(str, got[:4]))}" + (f"; {chk['limit']}" if chk.get("limit") else "")
                if chk.get("limit"):
                    return "PARTIAL", chk["limit"]
            return "COMPLETE", ""
        if kind == "items":
            items = data.get("items")
            if not isinstance(items, list):
                return "NOT_CHECKED", f"{files[0]}: no items"
            want = chk.get("items")
            sel = [i for i in items if isinstance(i, dict) and (not want or i.get("check") in want)]
            if not sel:
                return "NOT_CHECKED", "no matching item in " + files[0]
            if want and {i.get("check") for i in sel} != set(want):
                return "PARTIAL", "items missing: " + ", ".join(sorted(set(want) - {i.get("check") for i in sel}))
            nc = [str(i.get("tool") or i.get("check")) + (f" ({str(i['reason'])[:100]})" if i.get("reason") else "")
                  for i in sel if i.get("status") not in ("ok", "finding")]
            if not nc:
                return "COMPLETE", ""
            if len(nc) == len(sel):
                return "NEEDS_HUMAN", "not verifiable locally: " + ", ".join(nc)
            return "PARTIAL", "not verifiable locally: " + ", ".join(nc)
        if kind == "docker":
            st = data.get("docker_status")
            if st in ("inspected_live", "inspected_from_file"):
                return "COMPLETE", ""
            if st == "not_checked" and _get(data, "docker_access.socket_exists") is False:
                return "COMPLETE", "no Docker daemon socket at the default path"
            if st == "docker_cli_unavailable_or_denied":
                return "PARTIAL", "Docker socket present but containers could not be inspected"
            return "NOT_CHECKED", f"docker_status={st}"
        if kind == "p9":
            try:
                ok = (int(data.get("secret_hits", 0)) >= 2 and int(data.get("sast_scanned", 0)) >= 2
                      and int(data.get("sast_hits", 0)) >= 3)
            except (TypeError, ValueError):
                ok = False
            return ("COMPLETE", "") if ok else ("NOT_CHECKED", "scanner self-test below thresholds: detector not proven to work")
    if kind == "tsv":
        lines = first.splitlines()
        if not lines or "\t" not in lines[0]:
            return "NOT_CHECKED", f"{files[0]}: no header (parser did not run)"
        rows = [l for l in lines[1:] if l.strip()]
        errp = chk.get("error_prefix")
        errors = [l for l in rows if errp and l.startswith(errp + "\t")]
        nc = [l for l in rows if l.startswith("NOT_CHECKED\t")]
        if chk.get("gaps_file"):
            gaps = _read(os.path.join(ev_dir, chk["gaps_file"]))
            if gaps is None:
                return "PARTIAL", f"{chk['gaps_file']} missing"
            if gaps.strip():
                return "PARTIAL", f"{len(gaps.strip().splitlines())} project(s) failed to scan ({chk['gaps_file']})"
        if rows and len(nc) == len(rows):
            return "NOT_CHECKED", f"{len(nc)} NOT_CHECKED row(s) in {files[0]}"
        if nc or errors:
            return "PARTIAL", f"{len(nc) + len(errors)} unreadable or NOT_CHECKED row(s) in {files[0]}"
        return "COMPLETE", ""
    if kind == "p2":
        m = re.search(r"^coverage=(\w+)", first, re.M)
        if not m or not re.search(r"total_findings=\d+", first):
            return "NOT_CHECKED", f"{files[0]}: unparseable"
        cov = m.group(1)
        if cov == "INCOMPLETE":
            gaps = _read(os.path.join(ev_dir, "P2-coverage-gaps.txt")) or ""
            kinds = {}
            for ln in gaps.splitlines():
                if ln.strip():
                    k = re.sub(r"[^A-Za-z0-9_.-]", "", ln.split()[0])[:60]
                    kinds[k] = kinds.get(k, 0) + 1
            detail = ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())) or "see P2-aggregate.txt"
            return "PARTIAL", f"P2 coverage=INCOMPLETE ({detail})"
        if cov != "COMPLETE":
            return "NOT_CHECKED", f"P2 coverage={cov}"
        sk = chk.get("skipped_file")
        if sk:
            val = texts.get(sk, "").strip()
            if not val.isdigit():
                return "PARTIAL", f"{sk} unreadable"
            if int(val) > 0:
                return "PARTIAL", f"{val} transcript file(s) over 20 MB not scanned"
        return "COMPLETE", ""
    return "NOT_CHECKED", f"unknown evaluator {kind}"


def aggregate(statuses):
    if not statuses:
        return "NOT_CHECKED"
    if all(x == "COMPLETE" for x in statuses):
        return "COMPLETE"
    if not any(x in ("COMPLETE", "PARTIAL") for x in statuses):
        # nothing was looked at by a tool: never count the area as checked
        return "NOT_CHECKED" if "NOT_CHECKED" in statuses else "NEEDS_HUMAN"
    return "PARTIAL"


def compute(audit_dir, map_path=None, platform=None):
    map_path = map_path or default_map_path()
    cmap = load_map(map_path)
    plat = platform or detect_platform()
    ev_dir = os.path.join(audit_dir, "evidence")
    steps = _load_steps(ev_dir)
    defaults = cmap.get("default_platforms", ["linux", "macos"])
    areas = []
    for a in cmap["areas"]:
        rows = []
        for c in a["checks"]:
            plats = c.get("platforms", a.get("platforms", defaults))
            if plat not in plats:
                continue
            st, why = eval_check(c, ev_dir, audit_dir, steps)
            rows.append({"id": c["id"], "what": c.get("what", ""), "status": st, "reason": why,
                         "steps": c.get("steps", []), "evidence": c.get("evidence", []), "limit": c.get("limit", "")})
        status = aggregate([r["status"] for r in rows])
        if not rows:
            reason = f"no check for platform {plat}"
        else:
            reason = ""
        areas.append({"id": a["id"], "key": a.get("key", ""), "title": a["title"], "covers": a.get("covers", ""),
                      "platforms": a.get("platforms", defaults), "status": status, "reason": reason,
                      "checks": rows, "limits": a.get("limits", [])})
    counts = {s: sum(1 for a in areas if a["status"] == s) for s in STATUSES}
    res = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": plat,
        "map_version": cmap.get("version"),
        "step_exit_codes": "recorded" if steps is not None else "unknown (no steps.json: evidence not produced by the CLI)",
        "areas": areas,
        "out_of_scope": cmap.get("out_of_scope", []),
        "counts": counts,
    }
    res["verdict"] = verdict(res)
    return res


def verdict(res):
    areas = res["areas"]
    c = res["counts"]
    checked = c["COMPLETE"] + c["PARTIAL"]
    parts = [f"{checked} of {len(areas)} areas checked ({c['COMPLETE']} COMPLETE, {c['PARTIAL']} PARTIAL)"]
    for st in ("NEEDS_HUMAN", "NOT_CHECKED"):
        names = [a["title"] for a in areas if a["status"] == st]
        if names:
            parts.append(f"{len(names)} {st}: {', '.join(names)}")
    return "; ".join(parts) + ". COMPLETE means the check looked, not that the area is safe."


def _cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_table(res):
    lines = [
        "| # | Area | Status | Checked by | Gaps (why not COMPLETE) |",
        "|---|---|---|---|---|",
    ]
    for a in res["areas"]:
        steps = sorted({s for r in a["checks"] for s in r["steps"]}, key=lambda s: (len(s), s))
        kinds = steps or []
        if any(r["status"] == "NEEDS_HUMAN" for r in a["checks"]):
            kinds = kinds + ["owner"]
        gaps = [f"`{r['id']}` {r['status']}: {r['reason']}" for r in a["checks"] if r["status"] != "COMPLETE"]
        if a["reason"]:
            gaps.append(a["reason"])
        lines.append(f"| {a['id']} | {_cell(a['title'])} | **{a['status']}** | {_cell(', '.join(kinds) or '-')} | {_cell('; '.join(gaps) or '-')} |")
    return lines


def render_markdown(res):
    lines = ["# Open Defense coverage", "", f"**Verdict:** {res['verdict']}", "",
             f"Platform: {res['platform']}. Step exit codes: {res['step_exit_codes']}.", ""]
    lines += render_table(res)
    lines += ["", "## What each area does not cover (stated limits)"]
    for a in res["areas"]:
        lim = list(a["limits"]) + [f"{r['id']}: {r['limit']}" for r in a["checks"] if r["limit"]]
        if lim:
            lines.append(f"- **{a['id']}. {a['title']}:** " + "; ".join(lim) + ".")
    lines += ["", "## Out of scope (never checked by Open Defense)"]
    for o in res["out_of_scope"]:
        lines.append(f"- **{o['title']}:** {o['why']}.")
    return "\n".join(lines) + "\n"


def write_private(path, text):
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    if os.path.islink(path):
        raise OSError(f"refusing to write through symlink {path}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--audit-dir", default="./audit")
    ap.add_argument("--map", default="", help="coverage map (default: coverage.yaml next to tools/)")
    ap.add_argument("--platform", default="", help="linux or macos (default: this host)")
    ap.add_argument("--print", action="store_true", help="print the markdown table")
    ap.add_argument("--no-write", action="store_true", help="do not write coverage.json / coverage.md")
    args = ap.parse_args(argv)
    os.umask(0o077)
    try:
        res = compute(args.audit_dir, args.map or None, args.platform or None)
    except (OSError, ValueError) as exc:
        print(f"COVERAGE_FAILED: coverage map unreadable ({exc.__class__.__name__}: {exc})", file=sys.stderr)
        return 3
    if not args.no_write:
        ev = os.path.join(args.audit_dir, "evidence")
        write_private(os.path.join(ev, "coverage.json"), json.dumps(res, indent=2) + "\n")
        write_private(os.path.join(ev, "coverage.md"), render_markdown(res))
    if args.print:
        print(render_markdown(res))
    else:
        print("COVERAGE " + res["verdict"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
