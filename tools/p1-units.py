#!/usr/bin/env python3
"""P1.2 service inventory with allowlisted fields only.

Reads systemd unit files (user + system) and macOS LaunchAgents/LaunchDaemons
directly, never through `grep path:line:` output, so paths containing ':' are
safe. Emits, per unit: WorkingDirectory and the executable path of each
Exec* command. Command arguments and environment are always dropped, because
they can carry tokens.

Output (TSV, stdout): unit_file  line  key  value
"""
import glob
import os
import plistlib
import sys

MAX_ROWS = 400
SYSTEMD_DIRS = [os.path.expanduser("~/.config/systemd/user"), "/etc/systemd/system"]
LAUNCHD_DIRS = [os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"]
EXEC_KEYS = ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload")


def executable_only(value):
    v = value.strip().lstrip("-@!+:")
    return (v.split()[0] if v.split() else "") + " [args dropped]"


def clean(s):
    return s.replace("\t", " ").replace("\n", " ")


def systemd_rows():
    for d in SYSTEMD_DIRS:
        for path in sorted(glob.glob(os.path.join(d, "**", "*.service"), recursive=True)):
            try:
                lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
            except OSError:
                yield (path, 0, "unreadable", "")
                continue
            for n, line in enumerate(lines, 1):
                key, sep, value = line.strip().partition("=")
                if not sep:
                    continue
                key = key.strip()
                if key == "WorkingDirectory":
                    yield (path, n, key, value.strip())
                elif key in EXEC_KEYS:
                    yield (path, n, key, executable_only(value))


def launchd_rows():
    for d in LAUNCHD_DIRS:
        for path in sorted(glob.glob(os.path.join(d, "*.plist"))):
            try:
                with open(path, "rb") as f:
                    pl = plistlib.load(f)
            except Exception:
                yield (path, 0, "unreadable", "")
                continue
            if pl.get("WorkingDirectory"):
                yield (path, 0, "WorkingDirectory", str(pl["WorkingDirectory"]))
            prog = pl.get("Program") or (pl.get("ProgramArguments") or [""])[0]
            if prog:
                yield (path, 0, "Program", str(prog) + " [args dropped]")


def main():
    out = sys.stdout
    out.write("unit_file\tline\tkey\tvalue\n")
    count = 0
    for row in list(systemd_rows()) + list(launchd_rows()):
        if count >= MAX_ROWS:
            out.write(f"TRUNCATED\t0\tmax_rows\t{MAX_ROWS}\n")
            break
        out.write("\t".join(clean(str(x)) for x in row) + "\n")
        count += 1


if __name__ == "__main__":
    main()
