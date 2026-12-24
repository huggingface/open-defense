#!/usr/bin/env python3
"""P10.3 Could an agent running as this user delete your backups? Read-only.

2026 case: a coding agent found an over-broad cloud token in an unrelated file and deleted a
production volume and the backups stored next to it, in 9 seconds. A backup only helps if the
credential that can delete it is out of reach of the agents.

For each backup tool it finds (restic, borg, kopia, rclone, duplicity, Time Machine, Backblaze on macOS), the tool records
which config or credential files this user can read (path only, never contents) and the few settings
that decide deletability (rclone remote type), then reads the human's answer
in ./audit/evidence/P10-recovery.json, one per tool ("backup_delete_protected": {"restic": true}: append-only
server, object lock, or an offline copy). A single global true is ignored: it would also clear a tool added later.
Statuses: finding (readable credential and no protection confirmed), ok (protection confirmed by the
human, or no credential readable here), not_checked (nothing found or unanswered). Never "ok" by default.
Backblaze (macOS: /Library/Backblaze.bzpkg or /Applications/Backblaze.app) is listed as not_checked
until backup_delete_protected.backblaze is answered: its client keeps restore access in the user session.
Usage: p10-backup-reach.py --out ./audit/evidence/P10-backup-reach.json
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess

HOME = os.path.expanduser("~")
SYS = os.environ.get("OD_SYSTEM_ROOT", "")
TOOLS = {
    "restic": [HOME + "/.config/restic/**/*", HOME + "/.restic*", SYS + "/etc/restic/**/*"],
    "borg": [HOME + "/.config/borg/keys/*", HOME + "/.config/borg/security/**/*", SYS + "/etc/borgmatic/**/*",
             HOME + "/.config/borgmatic/**/*"],
    "kopia": [HOME + "/.config/kopia/*.config", HOME + "/Library/Application Support/kopia/*.config"],
    "rclone": [HOME + "/.config/rclone/rclone.conf", SYS + "/etc/rclone/rclone.conf"],
    "duplicity": [HOME + "/.duply/**/*", HOME + "/.config/duplicity/**/*"],
}
# environment files and units that commonly carry backup credentials: flagged only if they name a backup tool
ENV_GLOBS = [HOME + "/.config/systemd/user/*.service", HOME + "/.config/systemd/user/*.env", HOME + "/*.env",
             HOME + "/.config/**/*.env", SYS + "/etc/systemd/system/*.service", SYS + "/etc/default/*"]
ENV_RE = re.compile(rb"RESTIC_(PASSWORD|PASSWORD_FILE|PASSWORD_COMMAND|REPOSITORY)|BORG_(PASSPHRASE|PASSCOMMAND|REPO)|KOPIA_PASSWORD|"
                    rb"RCLONE_CONFIG|PASSPHRASE=|\b(restic|borg|borgmatic|kopia|rclone|duplicity|duply)\b")


BACKBLAZE_PATHS = [SYS + "/Library/Backblaze.bzpkg", SYS + "/Applications/Backblaze.app"]


def run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def time_machine_state():
    """tmutil destinationinfo + latestbackup, read-only. Never records destination names, URLs or paths:
    only the destination count and the date stamp of the latest backup."""
    rc, info = run(["tmutil", "destinationinfo"])
    dests = len(re.findall(r"^\s*ID\s*:", info, re.M))
    rc2, latest = run(["tmutil", "latestbackup"])
    stamp = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", latest)
    latest_ok = rc2 == 0 and bool(stamp) and latest.strip().startswith("/")
    return {"destinations": dests, "destinationinfo_exit": rc, "latest_backup": stamp.group(1) if latest_ok else None,
            "latest_backup_error": not latest_ok}


def readable(path):
    return os.path.isfile(path) and os.access(path, os.R_OK)


def find_tools():
    found = {}
    for tool, pats in TOOLS.items():
        files = sorted({p for pat in pats for p in glob.glob(pat, recursive=True) if readable(p)})
        if files:
            found[tool] = {"credential_files_readable": [p.replace(HOME, "~") for p in files[:10]],
                           "count": len(files)}
    for pat in ENV_GLOBS:
        for p in glob.glob(pat, recursive=True):
            if not readable(p):
                continue
            try:
                with open(p, "rb") as f:
                    m = ENV_RE.search(f.read(200_000))
            except OSError:
                continue
            if m:
                tool = next((t for t in TOOLS if t.encode() in m.group(0).lower()), "unknown")
                entry = found.setdefault(tool, {"credential_files_readable": [], "count": 0})
                entry.setdefault("units_or_env_naming_it", []).append(p.replace(HOME, "~"))
    return found


def rclone_types():
    types = []
    for p in (HOME + "/.config/rclone/rclone.conf", SYS + "/etc/rclone/rclone.conf"):
        if readable(p):
            for line in open(p, encoding="utf-8", errors="ignore"):
                m = re.match(r"\s*type\s*=\s*(\S+)", line)
                if m:
                    types.append(m.group(1))
    return sorted(set(types))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.umask(0o077)
    found = find_tools()
    tm = shutil.which("tmutil") is not None
    backblaze = [p for p in BACKBLAZE_PATHS if os.path.exists(p)]
    try:
        human = json.load(open("./audit/evidence/P10-recovery.json"))
    except (OSError, ValueError):
        human = {}
    answers = human.get("backup_delete_protected")
    # one answer per tool ({"restic": true}); a single global true would also clear a tool added later
    per_tool = answers if isinstance(answers, dict) else {}
    items = []
    if not found and not tm and not backblaze:
        items.append({"check": "backup_delete_reach", "status": "not_checked",
                      "detail": "no backup tool configuration found for this user (see P10 backup inventory)"})
    for tool, info in found.items():
        protected = per_tool.get(tool)
        reach = bool(info["credential_files_readable"] or info.get("units_or_env_naming_it"))
        if protected is True:
            status = "ok"
        elif reach or protected is False:
            status = "finding"
        else:
            status = "not_checked"
        items.append({"check": "backup_delete_reach", "tool": tool, "status": status, **info,
                      "detail": ("credentials readable by this user, so by its agents; " if reach else "") +
                                ("human confirmed append-only, object lock or offline copy" if protected is True else
                                 "NEEDS-HUMAN: is the repository append-only, object-locked, or copied offline? "
                                 "answer backup_delete_protected.<tool> in ./audit/evidence/P10-recovery.json")})
    tm_state = time_machine_state() if tm else None
    if tm and (tm_state["destinations"] == 0 or tm_state["latest_backup_error"]):
        # The tmutil binary ships with every Mac: without a reachable destination it is not a backup.
        alone = not found and not backblaze
        why = "no destination configured" if tm_state["destinations"] == 0 else "latest backup not readable (destination unreachable or never completed)"
        item = {"check": "backup_destination", "tool": "time_machine", "status": "finding" if alone else "not_checked",
                "destinations": tm_state["destinations"],
                "detail": f"no reachable Time Machine destination ({why})" +
                          ("; no other backup tool found" if alone else "; NEEDS-HUMAN: confirm the other backup tool covers this machine")}
        if alone:
            item["severity"] = "MEDIUM"
        items.append(item)
    elif tm:
        items.append({"check": "backup_destination", "tool": "time_machine", "status": "ok",
                      "destinations": tm_state["destinations"], "detail": f"latest Time Machine backup {tm_state['latest_backup']}"})
        items.append({"check": "backup_delete_reach", "tool": "time_machine",
                      "status": "ok" if per_tool.get("time_machine") is True else "not_checked",
                      "detail": "Time Machine destination configured: a disk mounted while the agent runs is deletable by it; confirm a rotated offline copy"})
    if backblaze:
        items.append({"check": "backup_delete_reach", "tool": "backblaze",
                      "status": "ok" if per_tool.get("backblaze") is True else "not_checked",
                      "installed": [p[len(SYS):] if SYS else p for p in backblaze],
                      "detail": "Backblaze installed: confirm the backup cannot be deleted from this machine's session "
                                "(account 2FA, version history long enough to outlive an incident, or a second offline copy); "
                                "answer backup_delete_protected.backblaze in ./audit/evidence/P10-recovery.json"})
    extra = {"rclone_remote_types": rclone_types()}
    with open(args.out, "w") as f:
        json.dump({"items": items, **extra}, f, indent=2)
    os.chmod(args.out, 0o600)
    print(json.dumps({s: sum(1 for i in items if i["status"] == s) for s in ("ok", "finding", "not_checked")}))


if __name__ == "__main__":
    main()
