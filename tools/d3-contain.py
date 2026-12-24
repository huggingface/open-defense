#!/usr/bin/env python3
"""D3 Contain & D4 Notify: validate secret-free revoke-list.json, build prioritized
containment runbook (PROPOSAL ONLY, never executes changes), and draft D4 checklist.
"""
import argparse
import datetime
import json
import os
import re
import sys

SECRET_PREFIX_RE = re.compile(r"\b(ghp_|github_pat_|hf_[A-Za-z0-9]{10}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16}|eyJ[A-Za-z0-9_-]{10,}\.)")
PRIORITY_ORDER = {
    "primary_email": 1,
    "password_manager": 2,
    "code_hosting": 3,
    "cloud": 4,
    "ai_provider": 5,
    "messaging": 6,
    "local_ssh": 7,
    "other": 8,
}
REQUIRED_FIELDS = ("asset_id", "category", "provider", "revoke_ref", "recovery_ref", "owner_id")


def validate_inventory(data):
    creds = data.get("credentials")
    if not isinstance(creds, list) or not creds:
        raise ValueError("revoke-list.json must contain a non-empty 'credentials' list")
    # Reject any accidental secret value anywhere in the JSON
    raw = json.dumps(data)
    if SECRET_PREFIX_RE.search(raw):
        raise ValueError("BLOCKED: revoke-list.json appears to contain a raw secret value; only opaque IDs and URLs allowed")
    cleaned = []
    for c in creds:
        for k in REQUIRED_FIELDS:
            if not c.get(k):
                raise ValueError(f"Missing required field '{k}' in credential entry")
        cat = c["category"] if c["category"] in PRIORITY_ORDER else "other"
        cleaned.append({k: str(c[k]) for k in REQUIRED_FIELDS} | {"priority": PRIORITY_ORDER[cat]})
    cleaned.sort(key=lambda x: (x["priority"], x["provider"], x["asset_id"]))
    return cleaned


def cmd_plan(args):
    os.umask(0o077)
    data = json.load(open(args.inventory))
    ordered = validate_inventory(data)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# D3 Containment & Revocation Runbook (PROPOSAL ONLY)",
        "",
        f"- **Generated (UTC):** {ts}",
        "- **Order:** capture, isolate, stop agents and persistence, THEN revoke. Capture volatile evidence (`D3.2`) first, in seconds. Then cut the network before any revocation: 2026 malware (keyv npm worm) watched its stolen token and reacted when it was revoked. Preserve your SSH/console recovery route before touching firewall rules. Perform revocations from a **clean device**.",
        "",
        "## 1. Proposed Host & Agent Containment Commands (Require Explicit `go <ID>`, in this order)",
        "- `go D3-capture`: snapshot `ps`, `ss`/`lsof`, `who` into `./audit/incident-<ts>/`.",
        "- `go D3-isolate`: cut outbound network except the recovery route (`tailscale down` or an egress drop rule ONLY if an out-of-band console/SSH recovery route is verified).",
        "- `go D3-stop-agent`: stop every agent process/unit on the host (`systemctl --user stop <unit>`), not only the suspected one.",
        "- `go D3-persistence`: list startup entries, agent settings, hooks and skills that are new or changed since the D1 baseline (`p1-persistence.py` vs `./audit/d1-baseline.json`); the human disables the unknown ones before revoking.",
        "",
        "## 2. Prioritized Credential Revocation Order (Execute From Clean Device, after section 1)",
        "| Order | Category | Asset ID | Provider | Revocation Reference | Recovery Route | Owner |",
        "|---:|---|---|---|---|---|---|",
    ]
    for i, c in enumerate(ordered, 1):
        lines.append(
            f"| {i} | `{c['category']}` | `{c['asset_id']}` | {c['provider']} | {c['revoke_ref']} | {c['recovery_ref']} | {c['owner_id']} |"
        )
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(args.out, 0o600)
    print(f"D3_PLAN_WRITTEN count={len(ordered)} out={args.out}")


def cmd_notify(args):
    os.umask(0o077)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# D4 Notification Checklist (Incident Type: `{args.incident_type}`)",
        "",
        f"- **Generated (UTC):** {ts}",
        "- **Rule:** Human sends all notifications manually (`👤`). Never let an agent send emails or messages autonomously during an incident.",
        "",
        "## Who to Notify",
        "- [ ] **Affected platforms / providers** (report compromised account/token, request audit logs if available).",
        "- [ ] **Employer / organization security team** (mandatory if any work repo, key, or data was reachable from the compromised host/account).",
        "- [ ] **Personal contacts** (if email or messaging such as Beeper/WhatsApp/iMessage was accessed, warn contacts against phishing from your identity).",
        "- [ ] **Banks / financial institutions** (if banking credentials, SMS 2FA device, or primary recovery email were exposed).",
        "",
        "## What to Include (and Omit)",
        "- Include: UTC time window of suspected exposure, affected account/asset alias, containment actions already taken.",
        "- Omit: raw secrets, full host logs, or unverified attribution.",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(args.out, 0o600)
    print(f"D4_CHECKLIST_WRITTEN out={args.out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("plan")
    p1.add_argument("--inventory", required=True)
    p1.add_argument("--out", required=True)
    p2 = sub.add_parser("notify-draft")
    p2.add_argument("--incident-type", default="general", choices=["general", "host", "email", "code", "token"])
    p2.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.cmd == "plan":
        cmd_plan(args)
    else:
        cmd_notify(args)


if __name__ == "__main__":
    main()
