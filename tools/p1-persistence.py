#!/usr/bin/env python3
"""P1.4 user persistence inventory (infostealer / ClickFix footholds).

Lists places where code can restart itself for this user, including disabled
or dormant ones: user crontab, systemd user/system units and timers (all, not
only running), launchd plists, XDG autostart, shell startup files, ~/.ssh/rc,
authorized_keys, the global git config (hooksPath) and agent settings, hooks,
skills and MCP configs (memory files excluded: agents rewrite them by design). For each file it records
only path, size, mtime and a SHA-256 of the content: contents are never printed,
because startup files often hold tokens.

Usage: p1-persistence.py --out-json ./audit/raw/P1-persistence.json --out-tsv ./audit/evidence/P1-persistence.tsv
The JSON feeds the D1 baseline/current snapshot (new or changed entries alert).
Every source that could not be read is listed in "errors" (D1 then raises monitoring_failed).
"No crontab" is not an error; a refused or failing `crontab -l` is.

Test hooks: OD_SYSTEM_ROOT prefixes system paths (/etc, /Library); OD_CRONTAB_CMD replaces
`crontab -l` (empty string = skip). Defaults read the real machine.
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import subprocess
import time

HOME = os.path.expanduser("~")
RECENT_DAYS = 7
SYS = os.environ.get("OD_SYSTEM_ROOT", "")
CRONTAB_CMD = os.environ.get("OD_CRONTAB_CMD", "crontab -l").split()

PATTERNS = {
    "systemd_user": [HOME + "/.config/systemd/user/**/*.service", HOME + "/.config/systemd/user/**/*.timer",
                     HOME + "/.config/systemd/user/**/*.path"],
    "systemd_system": [SYS + "/etc/systemd/system/**/*.service", SYS + "/etc/systemd/system/**/*.timer"],
    "cron_system": [SYS + "/etc/crontab", SYS + "/etc/cron.d/*"],
    "launchd": [HOME + "/Library/LaunchAgents/*.plist", SYS + "/Library/LaunchAgents/*.plist", SYS + "/Library/LaunchDaemons/*.plist"],
    "xdg_autostart": [HOME + "/.config/autostart/*.desktop"],
    "shell_startup": [HOME + "/" + f for f in (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc",
                                                ".zprofile", ".zshenv", ".zlogin")] + [HOME + "/.config/fish/config.fish",
                                                                                       HOME + "/.config/fish/conf.d/*.fish"],
    "ssh": [HOME + "/.ssh/rc", HOME + "/.ssh/authorized_keys", HOME + "/.ssh/environment"],
    "git_global": [HOME + "/.gitconfig", HOME + "/.config/git/config"],
    # agent settings, hooks, skills, commands and MCP configs run or steer code at every agent start
    # (2026: a state group edited ~/.claude/settings.json to load a backdoor). Memory files are left out:
    # agents rewrite them by design, so P4.6 reads their content at audit time instead.
    "agent_config": [HOME + "/.claude/settings.json", HOME + "/.claude/settings.local.json", HOME + "/.claude/CLAUDE.md",
                     HOME + "/.claude/skills/**/*", HOME + "/.claude/commands/**/*", HOME + "/.claude/agents/**/*",
                     HOME + "/.agents/skills/**/*", HOME + "/.codex/config.toml", HOME + "/.codex/AGENTS.md",
                     HOME + "/.codex/skills/**/*", HOME + "/.gemini/settings.json", HOME + "/.gemini/GEMINI.md",
                     HOME + "/.cursor/mcp.json", HOME + "/.config/opencode/opencode.json"],
}


def fingerprint(kind, path):
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except OSError as e:
        return None, f"{kind}\t{path}\t{e.__class__.__name__}"
    mtime = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"kind": kind, "path": path, "size": st.st_size, "mtime_utc": mtime, "sha256": digest,
            "recent": (time.time() - st.st_mtime) < RECENT_DAYS * 86400}, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-tsv", required=True)
    args = ap.parse_args()
    entries, errors = [], []
    for kind, pats in PATTERNS.items():
        for pat in pats:
            root = pat.split("*", 1)[0].rstrip("/")
            root = root if os.path.isdir(root) else os.path.dirname(root)
            if os.path.isdir(root) and not os.access(root, os.R_OK | os.X_OK):
                errors.append(f"{kind}\t{root}\tPermissionError")
        seen = set()
        for pat in pats:
            for path in sorted(glob.glob(pat, recursive=True)):
                if path in seen or not os.path.isfile(path):
                    continue
                seen.add(path)
                e, err = fingerprint(kind, path)
                (entries.append(e) if e else errors.append(err))
    # user crontab: content hash only. "no crontab for <user>" is a clean answer; any other failure is an error
    if CRONTAB_CMD:
        try:
            p = subprocess.run(CRONTAB_CMD, capture_output=True, timeout=10)
            if p.returncode == 0:
                if p.stdout.strip():
                    entries.append({"kind": "crontab_user", "path": "crontab -l", "size": len(p.stdout), "mtime_utc": "",
                                    "sha256": hashlib.sha256(p.stdout).hexdigest(), "recent": False})
            elif b"no crontab" not in p.stderr.lower():
                errors.append(f"crontab_user\tcrontab -l\texit_{p.returncode}")
        except FileNotFoundError:
            pass  # no cron installed on this system
        except (OSError, subprocess.TimeoutExpired) as e:
            errors.append(f"crontab_user\tcrontab -l\t{e.__class__.__name__}")
    out = {"generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "entries": entries, "errors": errors}
    for path in (args.out_json, args.out_tsv):
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    with open(args.out_json, "w") as f:
        json.dump(out, f, indent=2)
    with open(args.out_tsv, "w") as f:
        f.write("kind\tpath\tsize\tmtime_utc\trecent_7d\tsha256_12\n")
        for e in entries:
            f.write(f"{e['kind']}\t{e['path']}\t{e['size']}\t{e['mtime_utc']}\t{'yes' if e['recent'] else 'no'}\t{e['sha256'][:12]}\n")
        for err in errors:
            f.write(f"ERROR\t{err}\n")
    print(json.dumps({"persistence_entries": len(entries), "recent_7d": sum(e["recent"] for e in entries), "errors": len(errors)}))


if __name__ == "__main__":
    main()
