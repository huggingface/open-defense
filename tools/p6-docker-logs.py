#!/usr/bin/env python3
"""P6 Docker Security Posture & Off-Host Auth Log Forwarding Check (Read-Only):
1. Checks docker group membership (root-equivalent) and /var/run/docker.sock access.
2. Parses `docker inspect` JSON (from --inspect-json or live read-only docker CLI) for:
   - Ports published on 0.0.0.0 or :: (explicitly flagged: bypasses UFW/nftables!).
   - --privileged containers (CRITICAL).
   - Containers mounting /var/run/docker.sock (CRITICAL).
   - Containers running as root (User empty, '0', or 'root').
3. Checks whether off-host auth-log forwarding (rsyslog, systemd-journal-upload, fluent-bit, vector)
   is configured so a compromised host cannot erase all authentication history locally.
"""
import argparse
import datetime
import grp
import json
import os
import re
import shutil
import subprocess
import sys

REMOTE_LOG_RE = re.compile(r"(@@?[\w.-]+:\d+|action\([^)]*type=\"omfwd\"|URL\s*=\s*https?://|remote_syslog|type\s*=\s*\"?http\"?)", re.I)


def check_docker_access(sock_path="/var/run/docker.sock"):
    in_docker_group = False
    try:
        user_gids = set(os.getgroups())
        dgrp = grp.getgrnam("docker")
        in_docker_group = dgrp.gr_gid in user_gids
    except KeyError:
        pass
    sock_exists = os.path.exists(sock_path)
    sock_writable = sock_exists and os.access(sock_path, os.W_OK)
    return {
        "in_docker_group": in_docker_group,
        "socket_exists": sock_exists,
        "socket_writable_by_current_user": sock_writable,
        "severity": "HIGH" if (in_docker_group or sock_writable) else "PASS",
    }


def analyze_containers(containers):
    findings = []
    for c in containers:
        if not isinstance(c, dict):
            continue
        name = str(c.get("Name") or c.get("Id") or "unknown").lstrip("/")
        hc = c.get("HostConfig") or {}
        cfg = c.get("Config") or {}
        net = c.get("NetworkSettings") or {}

        if hc.get("Privileged"):
            findings.append({"container": name, "rule": "docker_privileged", "severity": "CRITICAL", "detail": "Container runs with --privileged"})

        user = str(cfg.get("User") or "").strip()
        if user in ("", "0", "root", "0:0"):
            findings.append({"container": name, "rule": "docker_root_user", "severity": "MEDIUM", "detail": f"Container runs as root (User='{user or 'default/root'}')"})

        for m in (c.get("Mounts") or []):
            src = str((m or {}).get("Source") or "")
            if "docker.sock" in src:
                findings.append({"container": name, "rule": "docker_sock_mounted", "severity": "CRITICAL", "detail": f"Host Docker socket mounted inside container ({src})"})

        ports = net.get("Ports") or hc.get("PortBindings") or {}
        if isinstance(ports, dict):
            for cport, bindings in sorted(ports.items()):
                for b in (bindings or []):
                    hip = str((b or {}).get("HostIp") or "")
                    hport = str((b or {}).get("HostPort") or "")
                    if hip in ("", "0.0.0.0", "::"):
                        findings.append(
                            {
                                "container": name,
                                "rule": "docker_public_port_bypasses_firewall",
                                "severity": "HIGH",
                                "detail": f"Published {hip or '0.0.0.0'}:{hport}->{cport} (Docker NAT bypasses UFW/nftables input rules; bind 127.0.0.1 or tailnet IP)",
                            }
                        )
    return findings


def check_offhost_logs(config_dirs):
    matched = []
    for d in config_dirs:
        if os.path.isfile(d):
            paths = [d]
        elif os.path.isdir(d):
            paths = [os.path.join(d, fn) for fn in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d, fn))]
        else:
            continue
        for p in paths:
            try:
                with open(p, encoding="utf-8", errors="ignore") as f:
                    txt = f.read(65536)
                # Strip comments before matching
                active = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
                if REMOTE_LOG_RE.search(active):
                    matched.append(p)
            except OSError:
                continue
    return {
        "configured": len(matched) > 0,
        "matched_configs": matched,
        "status": "CONFIGURED" if matched else "NOT_CONFIGURED",
        "recommendation": "none" if matched else "Forward auth logs off-host (e.g. rsyslog TLS omfwd, systemd-journal-upload, or Vector to a separate owned log sink).",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inspect-json", default="", help="Pre-collected `docker inspect` JSON array (for offline/synthetic testing)")
    ap.add_argument("--live-docker", action="store_true", help="Run read-only `docker ps -q` + `docker inspect` if docker CLI is present")
    ap.add_argument("--docker-sock", default="/var/run/docker.sock")
    ap.add_argument(
        "--log-config-paths",
        nargs="*",
        default=["/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/systemd/journal-upload.conf", "/etc/fluent-bit", "/etc/vector"],
    )
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    os.umask(0o077)
    access = check_docker_access(args.docker_sock)
    containers = []
    docker_status = "not_checked"
    if args.inspect_json and os.path.isfile(args.inspect_json):
        with open(args.inspect_json) as f:
            containers = json.load(f)
        docker_status = "inspected_from_file"
    elif args.live_docker and shutil.which("docker"):
        try:
            ids = subprocess.check_output(["docker", "ps", "-q"], text=True, stderr=subprocess.DEVNULL, timeout=10).split()
            if ids:
                raw = subprocess.check_output(["docker", "inspect"] + ids, text=True, stderr=subprocess.DEVNULL, timeout=15)
                containers = json.loads(raw)
            docker_status = "inspected_live"
        except Exception:
            docker_status = "docker_cli_unavailable_or_denied"

    findings = analyze_containers(containers)
    offhost = check_offhost_logs(args.log_config_paths)

    report = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "docker_status": docker_status,
        "docker_access": access,
        "containers_inspected": len(containers),
        "finding_count": len(findings),
        "findings": findings,
        "offhost_logs": offhost,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(
        json.dumps(
            {
                "docker_status": docker_status,
                "containers": len(containers),
                "findings": len(findings),
                "offhost_logs": offhost["status"],
            }
        )
    )


if __name__ == "__main__":
    main()
