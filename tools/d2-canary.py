#!/usr/bin/env python3
"""D2 Deceive: personal synthetic honeyfile canary manager (init & check).

- Uses strictly synthetic, non-functional decoy strings (never real or accidentally
  valid cloud credentials).
- Labels detection scope honestly (`change_detection_only` for stat/hash checks;
  read detection requires platform auditing or self-hosted Thinkst canarytokens).
- `check` reads metadata/hash only and returns exit code 2 on tamper/deletion.
"""
import argparse
import datetime
import hashlib
import json
import os
import secrets
import sys


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_init(args):
    os.umask(0o077)
    target_dir = os.path.abspath(args.dir)
    os.makedirs(target_dir, mode=0o700, exist_ok=True)
    tag = secrets.token_hex(6)

    # Clearly invalid synthetic markers (cannot authenticate anywhere)
    decoys = [
        (
            os.path.join(target_dir, ".env.backup"),
            f"# Synthetic decoy honeyfile (non-functional)\nDECOY_API_KEY=CANARY_INVALID_DO_NOT_USE_{tag}_ENV\n",
        ),
        (
            os.path.join(target_dir, "agent-credentials-decoy.json"),
            json.dumps({"_notice": "synthetic_canary_invalid", "decoy_id": f"CANARY_INVALID_{tag}_MCP"}, indent=2) + "\n",
        ),
    ]

    if not args.force:
        existing = [p for p, _ in decoys if os.path.exists(p)]
        if os.path.exists(args.registry):
            existing.append(args.registry)
        if existing:
            sys.stderr.write(f"BLOCKED: refusing to overwrite existing file(s) without --force: {', '.join(existing)}\n")
            sys.exit(1)

    entries = []
    for path, content in decoys:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(path, 0o600)
        st = os.stat(path)
        entries.append(
            {
                "id": os.path.basename(path),
                "path": path,
                "sha256": sha256_file(path),
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "detection_mode": "change_detection_only",
                "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )

    reg = {
        "schema": "open-defense-canaries-v1",
        "detection_scope_note": (
            "Local stat/hash checks detect modification or deletion only (change_detection_only). "
            "Real read detection requires auditd/EndpointSecurity or self-hosted Thinkst canarytokens."
        ),
        "canaries": entries,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.registry)), mode=0o700, exist_ok=True)
    with open(args.registry, "w") as f:
        json.dump(reg, f, indent=2)
    os.chmod(args.registry, 0o600)
    print(f"CANARIES_INITIALIZED count={len(entries)} registry={args.registry}")


def cmd_check(args):
    reg = json.load(open(args.registry))
    alerts = []
    checked = 0
    for c in reg.get("canaries", []):
        checked += 1
        p = c["path"]
        if not os.path.exists(p):
            alerts.append({"id": c["id"], "path": p, "event": "deleted", "severity": "CRITICAL"})
            continue
        st = os.stat(p)
        cur_hash = sha256_file(p)
        if st.st_size != c["size"] or cur_hash != c["sha256"] or st.st_mtime_ns != c["mtime_ns"]:
            alerts.append(
                {
                    "id": c["id"],
                    "path": p,
                    "event": "modified",
                    "severity": "CRITICAL",
                    "size_changed": st.st_size != c["size"],
                    "hash_changed": cur_hash != c["sha256"],
                }
            )
    result = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checked": checked,
        "detection_mode": "change_detection_only",
        "alert_count": len(alerts),
        "alerts": alerts,
    }
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
        with open(args.out, "w") as f:
            json.dump(result, f, indent=2)
        os.chmod(args.out, 0o600)
    print(json.dumps({"checked": checked, "alert_count": len(alerts), "detection_mode": "change_detection_only"}))
    sys.exit(2 if alerts else 0)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init")
    p_init.add_argument("--dir", required=True, help="Sandbox or target directory for decoy honeyfiles")
    p_init.add_argument("--registry", required=True, help="Output canaries.json registry path")
    p_init.add_argument("--force", action="store_true", help="Allow overwriting existing decoy or registry files")
    p_chk = sub.add_parser("check")
    p_chk.add_argument("--registry", required=True)
    p_chk.add_argument("--out", default="")
    args = ap.parse_args()
    if args.cmd == "init":
        cmd_init(args)
    else:
        cmd_check(args)


if __name__ == "__main__":
    main()
