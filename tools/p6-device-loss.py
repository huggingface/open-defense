#!/usr/bin/env python3
"""P6.6 stolen or lost device: what an unlocked laptop gives away, read-only.

Checks (no values printed, settings only):
  - ssh-agent: keys loaded right now, and whether ~/.ssh/config caps agent lifetime
    (AddKeysToAgent <time>, or an agent started with -t via SSH_AGENT_LIFETIME / unit file);
  - screen lock delay (macOS askForPasswordDelay, GNOME idle-delay + lock-enabled);
  - ./audit/revoke-list.json present, and whether the human confirmed an encrypted copy
    off this machine and recovery codes off the phone (./audit/evidence/P10-recovery.json).
Writes JSON with status ok | finding | not_checked per item. Never "ok" by default.
"""
import argparse
import json
import os
import re
import shutil
import subprocess

HOME = os.path.expanduser("~")


def run(cmd, env=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None, "", ""


def launchd_agent_socket():
    """macOS: an SSH login has no SSH_AUTH_SOCK, but the launchd ssh-agent socket still serves the
    GUI session. Ask launchd (getenv, then the GUI domain's agent job). Returns a path or ""."""
    if os.environ.get("SSH_AUTH_SOCK") or not shutil.which("launchctl"):
        return ""
    rc, out, _ = run(["launchctl", "getenv", "SSH_AUTH_SOCK"])
    if rc == 0 and out.strip():
        return out.strip().splitlines()[0]
    rc, out, _ = run(["launchctl", "print", f"gui/{os.getuid()}/com.openssh.ssh-agent"])
    m = re.search(r"SSH_AUTH_SOCK\s*=>\s*(\S+)", out or "")
    return m.group(1) if rc == 0 and m else ""


def ssh_agent():
    """Observed state only. A failed query is not_checked; a configured lifetime does not prove
    that keys already loaded will expire, so that case asks the human."""
    if not shutil.which("ssh-add"):
        return [{"check": "ssh_agent_keys", "status": "not_checked", "detail": "ssh-add unavailable"}]
    sock = launchd_agent_socket()
    rc, out, err = run(["ssh-add", "-l"], env=dict(os.environ, SSH_AUTH_SOCK=sock) if sock else None)
    if rc == 0:
        loaded = len([l for l in out.splitlines() if l.strip()])
    elif rc == 1 and "no identities" in (out + err).lower():
        loaded = 0
    else:
        # Not being able to query the agent proves nothing (no agent here, refused socket, other session):
        # only an explicit "no identities" answer establishes that no key is loaded.
        return [{"check": "ssh_agent_keys", "status": "not_checked", "detail": f"ssh-add -l failed (exit {rc})"}]
    lifetimes = []
    cfg = os.path.join(HOME, ".ssh", "config")
    if os.path.isfile(cfg):
        for line in open(cfg, encoding="utf-8", errors="ignore"):
            m = re.match(r"\s*AddKeysToAgent\s+(\S+)", line, re.I)
            if m:
                lifetimes.append(m.group(1).lower())
    timed = [x for x in lifetimes if re.fullmatch(r"\d+[smhdw]?", x)]
    observed = f"keys_loaded={loaded} AddKeysToAgent={','.join(lifetimes) or 'unset'}" + (" (agent socket from launchd)" if sock else "")
    if loaded == 0:
        return [{"check": "ssh_agent_keys", "status": "ok", "detail": observed}]
    if not timed:
        return [{"check": "ssh_agent_keys", "status": "finding", "detail": observed + " (loaded keys with no configured lifetime)"}]
    return [{"check": "ssh_agent_keys", "status": "not_checked",
             "detail": observed + " (config caps newly added keys; keys already loaded may not expire: confirm, or run ssh-add -D then re-add)"}]


def screen_lock():
    """Effective lock = idle time before lock + grace delay, and a password actually required."""
    if shutil.which("sysadminctl") or shutil.which("defaults"):
        rc, out, err = run(["sysadminctl", "-screenLock", "status"]) if shutil.which("sysadminctl") else (None, "", "")
        text = (out + " " + err).lower()
        m_grace = re.search(r"delay is (\d+) seconds", text)
        rc2, idle, _ = run(["defaults", "-currentHost", "read", "com.apple.screensaver", "idleTime"])
        if "off" in text:
            return {"check": "screen_lock", "status": "finding", "detail": "macOS: password after sleep/screensaver is off"}
        if m_grace and rc2 == 0 and idle.isdigit():
            total = int(idle) + int(m_grace.group(1))
            ok = 0 < int(idle) and total <= 300
            return {"check": "screen_lock", "status": "ok" if ok else "finding",
                    "detail": f"macOS idle_s={idle} grace_s={m_grace.group(1)} effective_s={total}"}
        return {"check": "screen_lock", "status": "not_checked",
                "detail": "macOS lock settings not fully readable: confirm in System Settings > Lock Screen (require password within 5 minutes)"}
    if shutil.which("gsettings"):
        rc1, idle, _ = run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"])
        rc2, lock, _ = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"])
        rc3, ldelay, _ = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay"])
        mi, ml = re.search(r"(\d+)\s*$", idle or ""), re.search(r"(\d+)\s*$", ldelay or "")  # gsettings prints "uint32 300"
        if rc1 == rc2 == rc3 == 0 and mi and ml:
            total = int(mi.group(1)) + int(ml.group(1))
            ok = lock == "true" and int(mi.group(1)) > 0 and total <= 300
            return {"check": "screen_lock", "status": "ok" if ok else "finding",
                    "detail": f"gnome idle_s={mi.group(1)} lock_delay_s={ml.group(1)} lock_enabled={lock} effective_s={total}"}
        return {"check": "screen_lock", "status": "not_checked", "detail": "GNOME lock settings not fully readable"}
    return {"check": "screen_lock", "status": "not_checked", "detail": "no desktop session found (server) or unsupported desktop: confirm manually"}


def recovery():
    items = []
    rl = os.path.isfile("./audit/revoke-list.json")
    items.append({"check": "revoke_list_present", "status": "ok" if rl else "finding",
                  "detail": "./audit/revoke-list.json" if rl else "missing: build it in P10"})
    path = "./audit/evidence/P10-recovery.json"
    try:
        human = json.load(open(path))
    except (OSError, ValueError):
        human = {}
    for key, label in (("revoke_list_encrypted_copy_off_device", "encrypted copy of revoke-list.json off this machine"),
                       ("recovery_codes_off_phone", "2FA recovery codes stored away from the phone"),
                       ("second_factor_backup", "second security key or passkey on another device")):
        val = human.get(key)
        items.append({"check": key, "status": "ok" if val is True else ("finding" if val is False else "not_checked"),
                      "detail": label + ("" if isinstance(val, bool) else " (NEEDS-HUMAN: answer in " + path + ")")})
    return items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    items = ssh_agent() + [screen_lock()] + recovery()
    with open(args.out, "w") as f:
        json.dump({"items": items}, f, indent=2)
    print(json.dumps({s: sum(1 for i in items if i["status"] == s) for s in ("ok", "finding", "not_checked")}))


if __name__ == "__main__":
    main()
