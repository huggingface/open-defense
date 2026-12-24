#!/usr/bin/env python3
"""P8 SAST scan scope: which repositories Semgrep scans, and which result paths are dropped.

Built-in excludes (caches and vendored plugin checkouts, not the owner's code):
  ~/.cache/**, ~/.codex*/.tmp/**, ~/.claude/plugins/marketplaces/**
User excludes: ./audit/sast-exclude.txt, one glob per line ('#' comments allowed).
  - absolute or ~ globs match the path and everything under it (e.g. ~/work/bench/**);
  - relative globs match a trailing part of a path (e.g. vendor or */fixtures/set2).
A directory holding a marker file named `.od-benchmark` (deliberately vulnerable benchmark code)
is excluded too. Nothing is dropped silently: every excluded repository and the number of
excluded result rows are written to ./audit/evidence/P8-coverage.txt by p8-parse.py.

Usage (P8 step): python3 -B ./tools/p8_exclude.py --projects-file ./audit/projects.txt
  writes ./audit/raw/P8-targets.txt (repos to scan, in order) and ./audit/raw/P8-excluded.json.
Stat-only: never reads file content.
"""
import argparse
import json
import os
import re

BUILTIN_EXCLUDES = ("~/.cache/**", "~/.codex*/.tmp/**", "~/.claude/plugins/marketplaces/**")
MARKER = ".od-benchmark"


def glob_to_re(glob):
    """Path glob to regex: '**' crosses '/', '*' and '?' do not, '[...]' kept as a class."""
    i, out = 0, []
    while i < len(glob):
        c = glob[i]
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[" and "]" in glob[i + 1:]:
            j = glob.index("]", i + 1)
            out.append("[" + glob[i + 1:j].replace("\\", "\\\\") + "]")
            i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def load_patterns(exclude_file, home):
    pats = [(p, "builtin") for p in BUILTIN_EXCLUDES]
    if exclude_file and os.path.isfile(exclude_file):
        with open(exclude_file, encoding="utf-8", errors="ignore") as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    pats.append((ln, "user"))
    out = []
    for raw, src in pats:
        p = raw
        if p.startswith("~/") or p == "~":
            p = home + p[1:]
        p = p.rstrip("/")
        if p.endswith("/**"):
            p = p[:-3]
        if not os.path.isabs(p):
            p = "**/" + p  # relative glob: match a trailing part of the path
        out.append((glob_to_re(p), raw, src))
    return out


def _ancestors(path):
    path = os.path.normpath(path)
    yield path
    while True:
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent
        yield path


def excluded_by(path, patterns, check_marker=True, marker_stop=None):
    """Return the pattern (or marker) that excludes path, or None.
    A pattern excludes the matched directory and its whole subtree."""
    for anc in _ancestors(path):
        for pat, raw, _src in patterns:
            if pat.match(anc):
                return raw
        if check_marker and os.path.isfile(os.path.join(anc, MARKER)):
            return f"marker {MARKER} in {anc}"
        if marker_stop and anc == marker_stop:
            check_marker = False
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--projects-file", default="./audit/projects.txt")
    ap.add_argument("--exclude-file", default="./audit/sast-exclude.txt")
    ap.add_argument("--home", default=os.path.expanduser("~"))
    ap.add_argument("--out-targets", default="./audit/raw/P8-targets.txt")
    ap.add_argument("--out-excluded", default="./audit/raw/P8-excluded.json")
    args = ap.parse_args()
    os.umask(0o077)
    home = os.path.realpath(args.home)
    pats = load_patterns(args.exclude_file, home)
    projects = []
    if os.path.isfile(args.projects_file):
        with open(args.projects_file, encoding="utf-8", errors="ignore") as f:
            projects = [ln.strip() for ln in f if ln.strip()]
    targets, excluded = [], []
    for proj in projects:
        if not os.path.isdir(proj):
            continue
        why = excluded_by(os.path.realpath(proj), pats, marker_stop=home)
        if why:
            excluded.append({"project": proj, "reason": why})
        else:
            targets.append(proj)
    with open(args.out_targets, "w") as f:
        f.write("".join(p + "\n" for p in targets))
    with open(args.out_excluded, "w") as f:
        json.dump({"exclude_file": args.exclude_file if os.path.isfile(args.exclude_file) else None,
                   "patterns": [raw for _p, raw, _s in pats], "home": home,
                   "excluded_projects": excluded}, f, indent=2)
    print(f"P8_TARGETS scan={len(targets)} excluded={len(excluded)}")


if __name__ == "__main__":
    main()
