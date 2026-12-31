#!/usr/bin/env python3
"""P6.7 privileges: passwordless sudo and AI agents running as root, read-only.

Checks (binary names only, never arguments, never the sudoers file itself):
  - sudo_nopasswd: `sudo -n -l` (stdin closed, 5 s timeout, LC_ALL=C). With -n sudo never prompts:
    it lists the rules only when no password is needed (a NOPASSWD rule, or cached credentials).
      NOPASSWD: ALL (or a root-equivalent binary: shell, editor, interpreter, package manager...)
        CRITICAL if AI agents run on this machine (an agent can become root without asking you),
        HIGH otherwise; NOPASSWD limited to other commands: MEDIUM.
      `Defaults !authenticate` (global, in "Matching Defaults entries") makes every listed rule NOPASSWD;
      `Defaults!<cmd> !authenticate` makes that command NOPASSWD. Negated commands (`!/usr/bin/su`) are ignored.
      "a password is required" / "may not run sudo": ok. sudo missing, error or timeout: not_checked.
  - agents_as_root: AI agent or model-server processes (claude, codex, opencode, gemini, agy, aider,
    goose, copilot, antigravity, cursor-agent, ollama, vllm, llama-server, *mcp*, chrome/chromium/brave/headless_shell) with uid 0 in
    P5-procs.txt: CRITICAL. The audit itself running as euid 0: HIGH (the shell or agent that
    started it is root). Other root processes whose name merely contains "agent" (system daemons
    such as cloud guest agents) are listed for review, never scored; OS binaries (sys=1) are skipped.
Writes JSON with status ok | finding | not_checked per item. Never "ok" by default.

Usage:
  python3 -B ./tools/p6-privileges.py --procs ./audit/evidence/P5-procs.txt --out ./audit/evidence/P6-privileges.json
  python3 -B ./tools/p6-privileges.py --sudo-output FILE --sudo-rc N ...   (tests: parse a saved output)
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import time

# Names of AI agents, model servers and agent-driven browsers (process name, case-insensitive).
AI_AGENT_RE = re.compile(
    r"^(claude|codex|opencode|gemini|agy|antigravity|aider|goose|cursor-agent|ollama|vllm|llama-server|llama-cli|"
    r"open-interpreter|interpreter|copilot|chrome|chromium|chromium-browser|google-chrome|headless_shell|"
    r"google chrome|brave|brave-browser)$|mcp", re.I)
# Autonomous agents (used to rate NOPASSWD): the same list without the browsers.
AUTONOMOUS_RE = re.compile(
    r"^(claude|codex|opencode|gemini|agy|antigravity|aider|goose|cursor-agent|open-interpreter|interpreter|copilot)$|mcp", re.I)
# Anything P5-procs.txt matched (same pattern as step 5.4, PROC_NAME_RE in tools/pass1_steps.py): reviewed when
# root, not scored. Lines marked sys=1 (binary of the OS itself: /System, /usr/libexec, /usr/sbin...) are skipped.
AGENTISH_RE = re.compile(r"claude|codex|opencode|gemini|agy|antigravity|agent|mcp|ollama|vllm|llama|chrom|brave|headless_shell|"
                         r"aider|goose|copilot|interpreter", re.I)
# Binaries that give a root shell whatever their arguments (interpreters, shells, editors, pagers...).
ROOT_ALWAYS = {
    "all", "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "su", "sudo", "doas", "env", "nice", "nohup",
    "python", "python2", "python3", "perl", "ruby", "node", "php", "lua", "tclsh", "irb", "busybox", "xargs", "strace", "gdb",
    "vi", "vim", "nvim", "view", "nano", "ed", "emacs", "less", "more", "man", "find", "awk", "gawk", "mawk", "osascript",
}
# Binaries that are root-equivalent when allowed with any argument (no fixed arguments, or a wildcard).
ROOT_WITH_ANY_ARGS = {
    "journalctl", "systemctl", "sed", "tee", "cp", "mv", "dd", "install", "chmod", "chown", "chgrp", "ln", "tar", "zip",
    "unzip", "rsync", "scp", "ssh", "git", "make", "docker", "podman", "kubectl", "nerdctl", "apt", "apt-get", "dpkg",
    "yum", "dnf", "rpm", "pacman", "zypper", "snap", "pip", "pip3", "npm", "gem", "brew", "nmap", "mount", "crontab",
    "visudo", "passwd", "useradd", "usermod", "chpasswd", "launchctl", "defaults",
}


def root_equivalent(binary, has_args, wildcard):
    b = binary.lower()
    return b in ROOT_ALWAYS or (b in ROOT_WITH_ANY_ARGS and (not has_args or wildcard))


def run(cmd, timeout=5):
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return "timeout", "", ""
    except OSError as e:
        return None, "", str(e)


def _spec(cmd):
    """(basename, has_args, wildcard) of one sudoers command spec. Arguments are inspected, never kept."""
    parts = cmd.strip().split()
    if not parts:
        return None
    if parts[0].startswith("!"):  # negated command (`!/usr/bin/su`): a denial, never a grant
        return None
    if parts[0].upper() == "ALL":
        return ("ALL", False, False)
    if parts[0].startswith("sha") and ":" in parts[0] and len(parts) > 1:  # digest prefix: sha256:<hex> /path
        parts = parts[1:]
    args = parts[1:]
    return (os.path.basename(parts[0]), bool(args), any("*" in a or "?" in a for a in args) or "*" in parts[0])


def _defaults_options(text):
    """(global_authenticate, [command specs with !authenticate]) from the Defaults sections of `sudo -l` output.
    global_authenticate: False when `!authenticate` is in "Matching Defaults entries" (last value wins), else True."""
    auth, cmd_specs, sec = True, [], None
    for line in text.splitlines():
        low = line.lower()
        if re.search(r"matching defaults entries", low):
            sec = "global"
            continue
        if re.search(r"runas and command-specific defaults", low):
            sec = "cmd"
            continue
        if not line.strip() or re.search(r"may run the following commands", low):
            sec = None
            continue
        if sec == "global" and line.startswith((" ", "\t")):
            for opt in line.split(","):
                o = opt.strip()
                if o == "!authenticate":
                    auth = False
                elif o == "authenticate":
                    auth = True
        elif sec == "cmd" and line.startswith((" ", "\t")):
            m = re.match(r"^\s*Defaults!(\S.*?)\s+((?:!?\w+(?:=\S*)?\s*,?\s*)+)$", line)
            if m and "!authenticate" in [o.strip() for o in m.group(2).split(",")]:
                for c in m.group(1).split(","):
                    sp = _spec(c)
                    if sp:
                        cmd_specs.append(sp)
    return auth, cmd_specs


def parse_sudo_list(text):
    """Commands runnable without password from `sudo -n -l` output.
    Returns (nopasswd_specs, passwd_specs) as (basename, has_args, wildcard). Tags carry over inside one entry, as in sudoers."""
    nopw, pw = [], []
    entries, cur, in_rules = [], None, False
    for line in text.splitlines():
        if re.search(r"may run the following commands", line, re.I):
            in_rules = True
            continue
        if not in_rules:
            continue
        if re.match(r"^\s*\(", line):
            if cur:
                entries.append(cur)
            cur = line.strip()
        elif cur is not None and line.startswith((" ", "\t")) and line.strip():
            cur += " " + line.strip()  # continuation of a long command list
        elif not line.strip():
            if cur:
                entries.append(cur)
            cur = None
    if cur:
        entries.append(cur)
    auth, no_auth_cmds = _defaults_options(text)
    for e in entries:
        body = re.sub(r"^\([^)]*\)\s*", "", e)
        nop = False
        for tok in body.split(","):
            tok = tok.strip()
            while True:
                m = re.match(r"^([A-Z_]+):\s*(.*)$", tok)
                if not m or m.group(1) in ("ALL",):
                    break
                tag = m.group(1)
                if tag == "NOPASSWD":
                    nop = True
                elif tag == "PASSWD":
                    nop = False
                tok = m.group(2)
            sp = _spec(tok)
            if sp:
                # `Defaults !authenticate`: no rule asks for a password, whatever its tag
                (nopw if nop or not auth else pw).append(sp)
    nopw += [sp for sp in no_auth_cmds if sp not in nopw]
    return nopw, pw


def read_procs(path):
    """PROC pid=.. uid=.. name=.. lines (P5-procs.txt). None if the file is missing or unreadable."""
    try:
        text = open(path, encoding="utf-8", errors="ignore").read()
    except OSError:
        return None
    out = []
    for line in text.splitlines():
        m = re.match(r"^PROC pid=(\S+) uid=(\S+) name=(.*?)( sys=1)?$", line.strip())
        if m:
            out.append({"pid": m.group(1), "uid": m.group(2), "name": m.group(3).strip(), "sys": bool(m.group(4))})
    return out


def sudo_check(agents_present, sudo_output=None, sudo_rc=None, euid=None):
    euid = os.geteuid() if euid is None else euid
    if euid == 0:
        return {"check": "sudo_nopasswd", "status": "not_checked", "detail": "the audit runs as root: sudo rules are moot (see agents_as_root)"}
    if sudo_output is None:
        if not shutil.which("sudo"):
            return {"check": "sudo_nopasswd", "status": "not_checked", "detail": "sudo not installed or not on PATH"}
        rc, out, err = run(["sudo", "-n", "-l"])
        text = (out or "") + "\n" + (err or "")
    else:
        rc, text = sudo_rc, sudo_output
    if rc == "timeout":
        return {"check": "sudo_nopasswd", "status": "not_checked", "detail": "sudo -n -l timed out (5 s)"}
    if rc is None:
        return {"check": "sudo_nopasswd", "status": "not_checked", "detail": "sudo could not be started"}
    low = text.lower()
    if rc != 0:
        if "password is required" in low or "a terminal is required" in low:
            return {"check": "sudo_nopasswd", "status": "ok", "detail": "sudo asks for a password (no NOPASSWD rule for this user)"}
        if "may not run sudo" in low or "not in the sudoers" in low or "not allowed to run sudo" in low:
            return {"check": "sudo_nopasswd", "status": "ok", "detail": "this user may not run sudo"}
        return {"check": "sudo_nopasswd", "status": "not_checked", "detail": f"sudo -n -l exited {rc} with an unrecognized message"}
    if "may run the following commands" not in low:
        return {"check": "sudo_nopasswd", "status": "not_checked", "detail": "sudo -n -l succeeded but printed no rule list"}
    nopw, pw = parse_sudo_list(text)
    if not nopw:
        return {"check": "sudo_nopasswd", "status": "ok",
                "detail": f"no NOPASSWD rule ({len(pw)} rule(s) need a password; sudo answered without one: credentials were cached)"}
    names = sorted({sp[0] for sp in nopw})
    why_nopw = "" if _defaults_options(text)[0] else " (`Defaults !authenticate`: no rule asks for a password)"
    root_eq = sorted({sp[0] for sp in nopw if root_equivalent(*sp)})
    if root_eq:
        sev = "CRITICAL" if agents_present is not False else "HIGH"
        who = ("AI agents run on this machine" if agents_present else
               "agent presence unknown (P5-procs.txt missing): counted as present" if agents_present is None else
               "no AI agent process seen right now")
        return {"check": "sudo_nopasswd", "rule": "sudo_nopasswd", "status": "finding", "severity": sev, "scope": "root_equivalent",
                "commands": names[:20],
                "detail": f"sudo without password for {', '.join(root_eq[:6])} (root-equivalent){why_nopw}; {who}"}
    return {"check": "sudo_nopasswd", "rule": "sudo_nopasswd", "status": "finding", "severity": "MEDIUM", "scope": "limited",
            "commands": names[:20], "detail": f"sudo without password limited to {len(names)} command(s): {', '.join(names[:6])}{why_nopw}"}


def agents_root_check(procs, euid=None):
    euid = os.geteuid() if euid is None else euid
    if procs is None:
        return {"check": "agents_as_root", "status": "not_checked", "detail": "P5-procs.txt missing or unreadable (step P5 did not run)"}
    roots = [p for p in procs if p["uid"] == "0"]
    agents = sorted({p["name"] for p in roots if AI_AGENT_RE.search(p["name"])})
    review = sorted({p["name"] for p in roots if p["name"] not in agents and not p.get("sys") and AGENTISH_RE.search(p["name"])})
    why = []
    sev = None
    if agents:
        sev = "CRITICAL"
        why.append(f"AI agent or model process(es) running as root: {', '.join(agents[:6])}")
    if euid == 0:
        sev = sev or "HIGH"
        why.append("the audit itself runs as root (euid 0): the shell or agent that started it is root")
    item = {"check": "agents_as_root", "review_root_names": review[:20]}
    if sev:
        item.update({"rule": "agent_as_root", "status": "finding", "severity": sev, "processes": agents[:20], "detail": "; ".join(why)})
    else:
        item.update({"status": "ok", "detail": f"no AI agent process with uid 0 among {len(procs)} agent-like process(es)"})
    return item


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--procs", default="./audit/evidence/P5-procs.txt")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sudo-output", default="", help="parse this saved `sudo -n -l` output instead of running sudo (tests)")
    ap.add_argument("--sudo-rc", type=int, default=0)
    ap.add_argument("--euid", type=int, default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    os.umask(0o077)
    procs = read_procs(args.procs)
    agents_present = None if procs is None else any(AUTONOMOUS_RE.search(p["name"]) for p in procs)
    sudo_out = open(args.sudo_output, encoding="utf-8", errors="ignore").read() if args.sudo_output else None
    euid = args.euid if args.euid is not None else os.geteuid()
    items = [sudo_check(agents_present, sudo_out, args.sudo_rc if sudo_out is not None else None, euid=euid),
             agents_root_check(procs, euid=euid)]
    res = {"check": "P6-privileges", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "euid": euid,
           "agents_present": agents_present, "items": items}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
        f.write("\n")
    os.chmod(args.out, 0o600)
    print("P6_PRIVILEGES " + " ".join(f"{i['check']}={i['status']}" for i in items))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
