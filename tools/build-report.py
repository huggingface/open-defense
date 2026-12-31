#!/usr/bin/env python3
"""Deterministic Pass-1 REPORT.md builder & verifier from ./audit/evidence/*.

Hardened against 6 synthetic edge cases found in independent review:
1. Explicit evidence manifest: missing files are reported individually; empty evidence/
   produces `INCOMPLETE (missing evidence)` and never claims "no canary found".
2. SSH effective config stays `UNKNOWN` unless verified `sshd -T` output is present
   (never infers effective state from static grep over Include/drop-ins/Match blocks).
3. Conservative severity: local listeners without auth proof are `NEEDS-HUMAN` (not
   automatic HIGH/Top 5); scanner secret matches are labeled candidates (liveness unverified).
"""
import argparse
import importlib.util
import json
import os
import re
import socket
import time


def coverage_section(audit_dir, map_path=None):
    """Coverage table for the top of REPORT.md (tools/coverage.py). Fail-closed: if the map or
    the module cannot be loaded, the report says coverage is NOT_CHECKED instead of omitting it."""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location("od_coverage", os.path.join(here, "coverage.py"))
        cov = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cov)
        res = cov.compute(audit_dir, map_path)
    except Exception as exc:  # noqa: BLE001  any failure must show up in the report, never hide coverage
        return None, [
            "## Coverage (what was actually checked)",
            f"**Coverage verdict: NOT_CHECKED.** The coverage map could not be evaluated ({exc.__class__.__name__}); "
            "treat every area as not checked.",
        ]
    lines = ["## Coverage (what was actually checked)", f"**Coverage verdict:** {res['verdict']}", ""]
    lines += cov.render_table(res)
    lines += ["", "*Per-area limits and the out-of-scope list: `./audit/evidence/coverage.md` and the end of this report.*"]
    return res, lines

EXPECTED_EVIDENCE = [
    "P1-host.txt",
    "P2-aggregate.txt",
    "P2-perms.txt",
    "P3-cli-auth.txt",
    "P4-updates.txt",
    "P4-vulns-summary.tsv",
    "P5-ports.txt",
    "P5-configs.txt",
    "P6-firewall.txt",
    "P6-ssh.txt",
    "P7-tailscale.txt",
    "P8-sast-summary.tsv",
    "P9-synth-summary.json",
    "P10-backups.txt",
    "D1-ssh-summary.txt",
    "D2-canaries.txt",
    # v1.2 checks
    "P1-persistence.tsv",
    "P4-supply-chain.json",
    "P5-mcp-egress.json",
    "P6-docker-logs.json",
    "P6-device-loss.json",
    "P8-cicd.json",
    "P4-agent-configs.json",
    "P5-git-reach.json",
    "P10-backup-reach.json",
    # local checks: app/browser updates, reboot, sudo and agents as root
    "P4-apps-updates.json",
    "P6-privileges.json",
    # AI app telemetry: device-fingerprinting / anti-fraud SDKs and product telemetry (static + HTTP cache URL keys)
    "P5-app-telemetry.json",
]

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "NEEDS-HUMAN"]
# id, chapter, evidence file, fix, actor
V12_JSON = [
    ("P4-010", "P4", "P4-supply-chain.json", "Enable >=7-day package cooldowns (npm/pnpm/uv); remove unused IDE extensions; review executable .pth files and repo hooks", "👤 + 🛡️"),
    ("P5-010", "P5", "P5-mcp-egress.json", "Isolate auto/bypass agents from credential/browser UID + restrict egress (container/separate user + allowlist); verify third-party model endpoints and flagged MCP/hooks", "🛡️ + 👤"),
    ("P6-010", "P6", "P6-docker-logs.json", "Remove --privileged and docker.sock mounts; bind published ports to 127.0.0.1; forward auth logs off-host", "🛡️"),
    ("P8-010", "P8", "P8-cicd.json", "Pin actions and security scanners to 40-char SHAs, split untrusted-input AI bots from write/publish secrets, add least-privilege permissions, move to Trusted Publishing", "🛡️"),
    ("P4-020", "P4", "P4-agent-configs.json", "Remove repo-level agent hooks and folder-open tasks you did not write; delete skills or memory entries with hidden characters, pipe-to-shell, exfil hosts or push instructions; review agent config changes like code", "👤 + 🛡️"),
    ("P5-020", "P5", "P5-git-reach.json", "Deny git push/remote in agent permissions (or keep push credentials out of the agent's user); set a global core.hooksPath to a folder the agent cannot write", "👤 + 🛡️"),
]


def collect_severities(node, path="", out=None):
    """Walk a v1.2 evidence JSON and collect (severity, label) for every dict carrying a severity."""
    out = [] if out is None else out
    if isinstance(node, dict):
        sev = str(node.get("severity", "")).upper()
        if sev in SEV_ORDER:
            label = node.get("rule") or node.get("check") or node.get("ecosystem") or path.rsplit(".", 1)[-1] or "item"
            out.append((sev, str(label)))
        for k, v in node.items():
            collect_severities(v, f"{path}.{k}", out)
    elif isinstance(node, list):
        for v in node:
            collect_severities(v, path, out)
    return out


def parse_v12(ev_dir):
    """Rows for the v1.2 checks. Unreadable JSON is reported as invalid evidence, never as clean."""
    rows, invalid = [], []
    for fid, ch, fname, fix, actor in V12_JSON:
        raw = read_text(os.path.join(ev_dir, fname))
        if raw is None:
            continue
        try:
            sevs = collect_severities(json.loads(raw))
        except ValueError:
            invalid.append(f"{fname} (invalid JSON)")
            continue
        for sev in SEV_ORDER:
            labels = [l for s_, l in sevs if s_ == sev]
            if labels:
                top = ", ".join(sorted(set(labels))[:6])
                status = "NEEDS-HUMAN" if sev == "NEEDS-HUMAN" else "OPEN"
                rows.append((f"{fid}-{sev[:4]}", ch, sev if sev != "NEEDS-HUMAN" else "INFO",
                             f"`{fname}`: {len(labels)} item(s): {top}", fix, actor, status))
    raw = read_text(os.path.join(ev_dir, "P6-device-loss.json"))
    if raw is not None:
        try:
            items = json.loads(raw).get("items", [])
            find = [i["check"] for i in items if i.get("status") == "finding"]
            nc = [i["check"] for i in items if i.get("status") == "not_checked"]
            if find:
                rows.append(("P6-020", "P6", "HIGH", f"`P6-device-loss.json`: {', '.join(find)}",
                             "Cap ssh-agent key lifetime, lock screen within 5 min, copy revoke list encrypted off-device, recovery codes off the phone", "👤 + 🛡️", "OPEN"))
            if nc:
                rows.append(("P6-021", "P6", "INFO", f"`P6-device-loss.json`: not verifiable locally: {', '.join(nc)}",
                             "Answer in ./audit/evidence/P10-recovery.json or confirm in system settings", "👤", "NEEDS-HUMAN"))
        except (ValueError, AttributeError, KeyError, TypeError):
            invalid.append("P6-device-loss.json (invalid JSON)")
    raw = read_text(os.path.join(ev_dir, "P4-agent-configs.json"))
    if raw is not None:
        try:
            ac = json.loads(raw)
            if ac.get("coverage") != "COMPLETE":
                invalid.append(f"P4-agent-configs.json (coverage {ac.get('coverage')}: {len(ac.get('gaps', []))} gap(s))")
        except (ValueError, AttributeError):
            pass  # already reported as invalid JSON above
    raw = read_text(os.path.join(ev_dir, "P10-backup-reach.json"))
    if raw is not None:
        try:
            items = json.loads(raw).get("items", [])
            dest = [i for i in items if i.get("check") == "backup_destination" and i.get("status") in ("finding", "not_checked")]
            items = [i for i in items if i.get("check") != "backup_destination"]
            for i in dest:
                if i.get("status") == "finding":
                    rows.append(("P10-030", "P10", str(i.get("severity", "MEDIUM")).upper(),
                                 f"`P10-backup-reach.json`: {i.get('tool', 'backup')}: {i.get('detail', 'no reachable destination')}",
                                 "Set up a backup that actually runs (Time Machine to a disk or NAS you rotate, or restic/Backblaze), then test a restore", "👤", "OPEN"))
                else:
                    rows.append(("P10-031", "P10", "INFO", f"`P10-backup-reach.json`: {i.get('tool', 'backup')}: {i.get('detail', '')}",
                                 "Confirm which backup covers this machine and when it last completed", "👤", "NEEDS-HUMAN"))
            find = [i.get("tool", "?") for i in items if i.get("status") == "finding"]
            nc = [i.get("tool", "backup") for i in items if i.get("status") == "not_checked"]
            if find:
                rows.append(("P10-020", "P10", "HIGH", f"`P10-backup-reach.json`: backup credentials readable by the agents' user: {', '.join(find)}",
                             "Make the repository append-only or object-locked, keep the delete credential off this machine, or keep a rotated offline copy", "👤 + 🛡️", "OPEN"))
            if nc:
                rows.append(("P10-021", "P10", "INFO", f"`P10-backup-reach.json`: deletability not verifiable locally: {', '.join(nc)}",
                             "Answer backup_delete_protected in ./audit/evidence/P10-recovery.json", "👤", "NEEDS-HUMAN"))
        except (ValueError, AttributeError, KeyError, TypeError):
            invalid.append("P10-backup-reach.json (invalid JSON)")
    raw = read_text(os.path.join(ev_dir, "P1-persistence.tsv"))
    if raw is not None:
        lines = [l for l in raw.splitlines()[1:] if l.strip()]
        errors = [l for l in lines if l.startswith("ERROR\t")]
        entries = [l for l in lines if not l.startswith("ERROR\t")]
        recent = [l for l in entries if l.split("\t")[4:5] == ["yes"]]
        if entries:
            rows.append(("P1-010", "P1", "INFO", f"`P1-persistence.tsv`: {len(entries)} startup/persistence entr(ies), {len(recent)} changed in the last 7 days",
                         "Owner reviews every entry not recognized (recent first); unknown entries are HIGH", "👤", "NEEDS-HUMAN"))
        if errors:
            invalid.append(f"P1-persistence.tsv ({len(errors)} source(s) unreadable)")
    return rows, invalid


# check -> (id, chapter, table, fix, actor) for P4-apps-updates.json and P6-privileges.json items with status "finding"
LOCAL_ITEM_ROWS = {
    ("P4-apps-updates.json", "browser_outdated"): ("P4-040", "P4", "cleanup",
        "Update the browser now and relaunch it (from its About or Check for Updates menu; Homebrew: `brew upgrade --cask <name>`; apt: `sudo apt install --only-upgrade <pkg>`)", "👤"),
    ("P4-apps-updates.json", "browser_stale"): ("P4-041", "P4", "cleanup",
        "Update the browser from its own About or Check for Updates menu (named per browser in the evidence line), then relaunch it; confirm it updates by itself", "👤"),
    ("P4-apps-updates.json", "app_outdated"): ("P4-042", "P4", "cleanup",
        "Update the listed apps (`brew upgrade <name>` / `brew upgrade --cask <name>`, or `sudo apt upgrade`), then relaunch them", "👤"),
    ("P4-apps-updates.json", "other_outdated"): ("P4-043", "P4", "cleanup",
        "Routine: `brew upgrade` or `sudo apt upgrade` when convenient", "👤"),
    ("P4-apps-updates.json", "reboot_required"): ("P4-050", "P4", "cleanup",
        "Reboot to load the installed updates (Linux: kernel or packages flagged by reboot-required; save work first; on a server, pick a quiet time and keep a console)", "👤"),
    ("P6-privileges.json", "sudo_nopasswd"): ("P6-040", "P6", "durable",
        "Remove NOPASSWD from your sudoers rules (`sudo visudo -f <file>`, keep a root shell open while testing); keep it only for one fixed command an automation needs", "👤"),
    ("P6-privileges.json", "agent_as_root"): ("P6-041", "P6", "durable",
        "Stop the agent and restart it as your normal user (or a dedicated agent user); never run coding agents or model servers as root", "👤 + 🛡️"),
    ("P5-app-telemetry.json", "fingerprinting_activity"): ("P5-030", "P5", "durable",
        "Decide whether you accept it; to block it, block the listed hosts by DNS or an outbound firewall, or use the web app in a dedicated browser profile with a tracker blocker (blocking an anti-fraud service may break sign-in)", "👤"),
    ("P5-app-telemetry.json", "fingerprinting_bundled"): ("P5-031", "P5", "info",
        "No action needed; to see whether the app contacts these hosts, run it behind the logging egress proxy (tools/egress-proxy.py)", "👤"),
    ("P5-app-telemetry.json", "product_telemetry"): ("P5-032", "P5", "info",
        "Optional: turn telemetry off in each app (settings named in the evidence line; recipe ai-telemetry-optout)", "👤 + 🛡️"),
    ("P5-app-telemetry.json", "telemetry_optout_missing"): ("P5-033", "P5", "info",
        "Optional: set the listed opt-outs (an app opt-out may not stop an anti-fraud SDK)", "👤 + 🛡️"),
    ("P5-app-telemetry.json", "ai_app_leftover"): ("P5-034", "P5", "cleanup",
        "Check the folder, then delete it if you no longer use the app (it can hold chat history and sign-in data)", "👤"),
}


def parse_local_items(ev_dir):
    """Rows for P4-apps-updates.json and P6-privileges.json. Unreadable JSON is invalid evidence, never clean."""
    rows, gaps, invalid = [], [], []
    for fname, label in (("P4-apps-updates.json", "P4 app/browser updates and reboot"), ("P6-privileges.json", "P6 sudo and agents as root"),
                         ("P5-app-telemetry.json", "P5 AI app telemetry")):
        raw = read_text(os.path.join(ev_dir, fname))
        if raw is None:
            continue
        try:
            items = json.loads(raw).get("items")
            if not isinstance(items, list):
                raise ValueError("no items")
        except (ValueError, AttributeError):
            invalid.append(f"{fname} (invalid JSON)")
            continue
        nc = []
        for i in items:
            if not isinstance(i, dict):
                continue
            if i.get("status") == "not_checked":
                nc.append(f"{i.get('check')} ({i.get('detail', '')})")
                continue
            if i.get("status") == "finding":
                key = (fname, i.get("rule") or i.get("check"))
                if key not in LOCAL_ITEM_ROWS:
                    continue
                fid, ch, table, fix, actor = LOCAL_ITEM_ROWS[key]
                sev = str(i.get("severity", "MEDIUM")).upper()
                sev = sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO") else "MEDIUM"
                status = "NEEDS-HUMAN" if sev == "INFO" else "OPEN"
                rows.append((fid, ch, sev, f"`{fname}`: {i.get('detail', '')}", fix, actor, status, table))
            review = i.get("review_root_names") or []
            if review:
                rows.append(("P6-042", "P6", "INFO", f"`{fname}`: root processes with agent-like names (review, not scored): {', '.join(review[:6])}",
                             "Confirm each is a system service you expect (cloud guest agent, OS daemon); stop anything you did not install", "👤", "NEEDS-HUMAN", "info"))
        if nc:
            gaps.append(f"- **{label}:** `NOT-CHECKED` for " + "; ".join(nc) + ".")
    gaps += telemetry_gaps(ev_dir)
    return rows, gaps, invalid


def telemetry_gaps(ev_dir):
    """Standing limit of the AI app telemetry check, plus what it could not read (counts and app names only)."""
    raw = read_text(os.path.join(ev_dir, "P5-app-telemetry.json"))
    if raw is None:
        return []
    try:
        d = json.loads(raw)
        cov = str(d.get("coverage", "NOT_CHECKED"))
        cut = len(d.get("truncated") or []) + len(d.get("gaps") or [])
        refused = len(d.get("refused_symlinks") or [])
    except (ValueError, AttributeError, TypeError):
        return []
    out = ["- **P5 AI app telemetry:** static inspection of known bundles and HTTP cache URL keys only. A local scan cannot prove "
           "what was sent or kept, and cannot see obfuscated, encrypted or unknown trackers; to see which hosts an app contacts, "
           "run it behind the logging egress proxy (`tools/egress-proxy.py`)."]
    if cov != "COMPLETE":
        out.append(f"- **P5 AI app telemetry coverage:** `{cov}` ({cut} archive(s), folder(s) or cache(s) cut or unreadable, "
                   f"{refused} symlink(s) pointing outside their app refused; see `P5-app-telemetry.json`).")
    return out


def read_text(path):
    return open(path, encoding="utf-8", errors="ignore").read() if os.path.isfile(path) else None


def parse_p2(ev_dir):
    agg = read_text(os.path.join(ev_dir, "P2-aggregate.txt"))
    if agg is None:
        return {"missing": True}
    m = re.search(
        r"total_findings=(\d+)\s+unique_hmac=(\d+)\s+unrecoverable=(\d+)\s+"
        r"allowlisted_public_ids=(\d+)(?:\s+expired_short_lived=(\d+))?",
        agg,
    )
    meta = {
        "missing": False,
        "valid": bool(m),
        "total_hits": int(m.group(1)) if m else 0,
        "unique_hmac": int(m.group(2)) if m else 0,
        "allowlisted": int(m.group(4)) if m else 0,
        "expired_jwt": int(m.group(5)) if (m and m.group(5)) else 0,
        "coverage": (re.search(r"^coverage=(\w+)", agg, re.M).group(1) if re.search(r"^coverage=(\w+)", agg, re.M) else "UNKNOWN"),
        "non_generic_rules": [],
        "perm_fails": [],
        "cred_files": [],
    }
    in_rules = False
    for line in agg.splitlines():
        if line.startswith("--- by rule"):
            in_rules = True
            continue
        if line.startswith("---"):
            in_rules = False
        if in_rules and "\t" in line:
            cnt, rule = line.split("\t", 1)
            if rule.strip() != "generic-api-key":
                meta["non_generic_rules"].append((rule.strip(), int(cnt.strip())))
    perms = read_text(os.path.join(ev_dir, "P2-perms.txt")) or ""
    meta["perm_fails"] = [l for l in perms.splitlines() if l.startswith("PERM_FAIL ")]
    meta["cred_files"] = [l for l in perms.splitlines() if l.startswith("CRED_FILE ")]
    return meta


def parse_p3(ev_dir):
    txt = read_text(os.path.join(ev_dir, "P3-cli-auth.txt"))
    if txt is None:
        return None
    return [l.split(" ", 1)[1].strip() for l in txt.splitlines() if l.startswith("SSH_NO_PASSPHRASE ")]


def parse_p4(ev_dir):
    tsv = read_text(os.path.join(ev_dir, "P4-vulns-summary.tsv"))
    if tsv is None:
        return None
    rows = [l.split("\t") for l in tsv.splitlines()[1:] if l.strip()]
    not_checked = [r for r in rows if r and r[0] == "NOT_CHECKED"]
    vulns = [r for r in rows if r and r[0] != "NOT_CHECKED"]
    return {"vuln_rows": len(vulns), "not_checked_rows": len(not_checked)}


def parse_p5(ev_dir):
    ptxt = read_text(os.path.join(ev_dir, "P5-ports.txt"))
    ctxt = read_text(os.path.join(ev_dir, "P5-configs.txt"))
    ports = [l.strip() for l in (ptxt or "").splitlines() if l.strip()]
    flags = []
    if ctxt:
        if "CLAUDE_remoteControlAtStartup True" in ctxt:
            flags.append("Claude remoteControlAtStartup=True")
        if '"~": "trusted"' in ctxt or '"/tmp": "trusted"' in ctxt:
            flags.append("Codex broad trust_level (~ or /tmp)")
        if "unpinned=True" in ctxt:
            flags.append("Unpinned enabled MCP server(s)")
    return {"ports": ports, "flags": flags, "missing": ptxt is None and ctxt is None}


def parse_p6_ssh_effective(ev_dir):
    """Only report effective SSH state when `sshd -T` output is present; otherwise UNKNOWN."""
    txt = read_text(os.path.join(ev_dir, "P6-ssh.txt"))
    if txt is None:
        return "NOT-CHECKED (P6-ssh.txt missing)"
    # `sshd -T` emits lowercase directives without file:line prefixes
    m_pw = re.search(r"^passwordauthentication\s+(yes|no)\s*$", txt, re.M)
    m_root = re.search(r"^permitrootlogin\s+(\S+)\s*$", txt, re.M)
    if m_pw and m_root:
        return f"VERIFIED via sshd -T: passwordauthentication={m_pw.group(1)}, permitrootlogin={m_root.group(1)}"
    return "UNKNOWN (static grep only; effective first-match/Match state requires root `sshd -T`)"


def parse_p6_fw(ev_dir):
    txt = read_text(os.path.join(ev_dir, "P6-firewall.txt"))
    if txt is None:
        return {"missing": True}
    m_state = re.search(r"\(State = (\d)\)", txt)
    m_stealth = re.search(r"stealth mode is (on|off)", txt, re.I)
    m_blockall = re.search(r"block all state set to (enabled|disabled)", txt, re.I)
    m_signed = re.search(r"Automatically allow built-in signed software (ENABLED|DISABLED)", txt, re.I)
    return {
        "missing": False,
        "nft_live_not_checked": "nft: not_checked" in txt,
        "has_policy_drop_in_conf": "policy drop" in txt,
        "nftables_active": "\nactive\n" in f"\n{txt}\n",
        # macOS application firewall (socketfilterfw): 0 = off, 1 = on, 2 = block all incoming
        "macos_fw_state": int(m_state.group(1)) if m_state else None,
        "macos_stealth": m_stealth.group(1).lower() if m_stealth else None,
        "macos_block_all": m_blockall.group(1).lower() if m_blockall else None,
        "macos_allow_signed": m_signed.group(1).lower() if m_signed else None,
    }


# Remote-access listeners: port -> (label, severity). Loopback-only listeners are not remote access.
# port -> (label, severity, finding id)
REMOTE_PORTS = {22: ("SSH (Remote Login)", "INFO", "P7-011"), 3283: ("Apple Remote Management (ARD)", "MEDIUM", "P7-012"),
                3389: ("RDP", "MEDIUM", "P7-013"), 5900: ("Screen Sharing / VNC", "MEDIUM", "P7-010")}


def remote_port_label(port):
    if port in REMOTE_PORTS:
        return REMOTE_PORTS[port]
    if 5901 <= port <= 5999:
        return ("VNC (extra displays 5901-5999)", "MEDIUM", "P7-014")
    return None


def _split_addr(addr):
    """'0.0.0.0:22', '[::]:22', '::1:22' (osquery) or '*.22', '127.0.0.1.5900', 'fe80::1%lo0.22' (netstat)."""
    m = re.match(r"^(.*)[.:](\d+)$", addr.strip())
    if not m:
        return None, None
    return m.group(1).strip("[]"), int(m.group(2))


def _loopback(host):
    h = host.lower()
    return h.startswith("127.") or h in ("::1", "localhost") or h.startswith("::ffff:127.") or (h.startswith("fe80") and h.endswith("%lo0"))


def classify_remote_access(p1_text):
    """Deterministic classifier over P1-host.txt (osquery LISTEN lines + macOS NETSTAT_LISTEN/NETSTAT_UDP lines).
    Returns {label: {"severity", "id", "ports", "protos"}} for non-loopback remote-access listeners."""
    out = {}
    for line in (p1_text or "").splitlines():
        m = re.match(r"^(LISTEN|NETSTAT_LISTEN|NETSTAT_UDP)\b.*?\bproto=(\S+).*?\baddr=(\S+)", line)
        if not m:
            continue
        host, port = _split_addr(m.group(3))
        if port is None or _loopback(host):
            continue
        lab = remote_port_label(port)
        if not lab:
            continue
        e = out.setdefault(lab[0], {"severity": lab[1], "id": lab[2], "ports": set(), "protos": set()})
        e["ports"].add(port)
        e["protos"].add({"6": "tcp", "17": "udp"}.get(m.group(2), re.sub(r"[46]+$", "", m.group(2))))
    return out


def parse_p4_updates(ev_dir):
    """OS update state. macOS: SU_PREF lines (defaults read, missing key = system default) and
    `softwareupdate --list --no-scan` (cached list, no network scan). Linux apt output is left as is."""
    txt = read_text(os.path.join(ev_dir, "P4-updates.txt"))
    if txt is None:
        return None
    prefs = dict(re.findall(r"^SU_PREF (\w+)=(\S*)", txt, re.M))
    pending = []
    for m in re.finditer(r"^\* Label: (.+)$(?:\n\s+Title: ([^,\n]+))?", txt, re.M):
        pending.append((m.group(2) or m.group(1)).strip())
    return {"macos": bool(prefs) or "Software Update Tool" in txt, "prefs": prefs, "pending": pending,
            "no_updates": "No new software available" in txt}


def parse_p8_p9(ev_dir):
    p8_txt = read_text(os.path.join(ev_dir, "P8-sast-summary.tsv"))
    p8_rows = (
        None
        if p8_txt is None
        else len([l for l in p8_txt.splitlines()[1:] if l.strip() and not l.startswith("NOT_CHECKED")])
    )
    p9_txt = read_text(os.path.join(ev_dir, "P9-synth-summary.json"))
    p9 = None
    if p9_txt is not None:
        try:
            p9 = json.loads(p9_txt)
        except Exception:
            p9 = {"error": "invalid_json"}
    return {"p8_rows": p8_rows, "p9": p9}


def parse_d1_d2(ev_dir):
    d1 = read_text(os.path.join(ev_dir, "D1-ssh-summary.txt"))
    d2 = read_text(os.path.join(ev_dir, "D2-canaries.txt"))
    timers = (
        None
        if d2 is None
        else [l.strip() for l in d2.splitlines() if re.search(r"canary|tripwire", l, re.I)]
    )
    m = re.search(r"not_checked\s*\(([^)\n]+)\)", d1 or "")
    return {
        "d1_missing": d1 is None,
        "d1_not_checked": d1 is not None and "not_checked" in d1,
        "d1_reason": m.group(1).strip() if m else "",
        "d2_missing": d2 is None,
        "d2_timers": timers,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit-dir", required=True, help="Path to ./audit directory")
    ap.add_argument("--model", default="deterministic-builder")
    ap.add_argument("--host", default=socket.gethostname())
    ap.add_argument("--out", default="", help="Output path (default: <audit-dir>/REPORT-verified.md)")
    ap.add_argument("--coverage-map", default="", help="coverage.yaml (default: next to tools/)")
    args = ap.parse_args()

    ev = os.path.join(args.audit_dir, "evidence")
    missing_files = [f for f in EXPECTED_EVIDENCE if not os.path.isfile(os.path.join(ev, f))]
    empty_files = [
        f for f in EXPECTED_EVIDENCE
        if os.path.isfile(os.path.join(ev, f)) and os.path.getsize(os.path.join(ev, f)) == 0
    ]

    p2 = parse_p2(ev)
    p3_keys = parse_p3(ev)
    p4 = parse_p4(ev)
    p5 = parse_p5(ev)
    p6_ssh = parse_p6_ssh_effective(ev)
    p6_fw = parse_p6_fw(ev)
    p89 = parse_p8_p9(ev)
    d12 = parse_d1_d2(ev)
    remote = classify_remote_access(read_text(os.path.join(ev, "P1-host.txt")))
    p4u = parse_p4_updates(ev)

    v12_rows, v12_invalid = parse_v12(ev)
    local_rows, local_gaps, local_invalid = parse_local_items(ev)
    invalid_files = list(empty_files) + v12_invalid + [f for f in local_invalid if f.split(" ")[0] not in empty_files]
    if not p2.get("missing") and not p2.get("valid") and "P2-aggregate.txt" not in invalid_files:
        invalid_files.append("P2-aggregate.txt (unparseable header)")
    if not p2.get("missing") and p2.get("coverage", "COMPLETE") != "COMPLETE" and "P2-aggregate.txt" not in invalid_files:
        invalid_files.append(f"P2-aggregate.txt (coverage={p2.get('coverage')})")
    if isinstance(p89["p9"], dict) and p89["p9"].get("error") == "invalid_json" and "P9-synth-summary.json" not in invalid_files:
        invalid_files.append("P9-synth-summary.json (invalid JSON)")

    status_label = (
        "INCOMPLETE (missing or invalid evidence)"
        if (missing_files or invalid_files)
        else "COMPLETE WITH GAPS (read-only; zero changes applied)"
    )

    now_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    durable, cleanup, unreachable_or_unknown, top5 = [], [], [], []

    # P5: separate confirmed config findings (HIGH) from unverified port observations (NEEDS-HUMAN)
    if p5["flags"]:
        ev_str = f"`P5-configs.txt` ({', '.join(p5['flags'])})"
        durable.append(("P5-001", "P5", "HIGH", ev_str, "Tighten Codex trust roots / disable unused Claude remoteControl / pin enabled MCPs", "🛡️ + 👤", "OPEN"))
        top5.append(("P5-001", "First 15-min step: disable unused Claude remoteControl / narrow Codex trust", "10 min", "🛡️ + 👤"))
    if p5["ports"]:
        ev_str = f"`P5-ports.txt`: {len(p5['ports'])} local agent/CDP listener(s) observed (auth NOT verified in LOCAL Pass 1)"
        durable.append(("P5-002", "P5", "INFO", ev_str, "Verify authentication in P9-1 before classifying as unauthenticated", "🛡️", "NEEDS-HUMAN"))

    if p3_keys:
        ev_str = f"`P3-cli-auth.txt`: {len(p3_keys)} passphrase-less private SSH key(s)"
        durable.append(("P3-001", "P3", "HIGH", ev_str, "Add passphrases or scope target authorized_keys (keep tunnel keys working)", "👤", "OPEN"))
        top5.append(("P3-001", f"Review & scope {len(p3_keys)} passphrase-less SSH key(s)", "15 min", "👤"))

    if not p2.get("missing") and p2.get("non_generic_rules"):
        top_rules = ", ".join(f"{r}({c})" for r, c in p2["non_generic_rules"][:5])
        ev_str = f"`P2-aggregate.txt`: unique_hmac={p2['unique_hmac']} (total_hits={p2['total_hits']}, non-generic candidates: {top_rules}; liveness unverified)"
        cleanup.append(("P2-001", "P2", "HIGH", ev_str, "Verify liveness with owner, revoke/rotate confirmed live tokens, prune transcripts", "👤 + 🛡️", "OPEN"))
        top5.insert(0, ("P2-001", f"Review & revoke confirmed live non-generic token candidates ({top_rules})", "10 min", "👤"))

    if not p2.get("missing") and p2.get("cred_files"):
        durable.append(("P2-002", "P2", "MEDIUM", f"`P2-perms.txt`: {len(p2['cred_files'])} plaintext credential file(s) under shared UID", "Move long-lived tokens to separate-UID broker; keep mode 600", "🛡️ + 👤", "OPEN"))

    if p4 and p4["vuln_rows"]:
        unreachable_or_unknown.append(("P4-001", "P4", "UNKNOWN", f"`P4-vulns-summary.tsv`: {p4['vuln_rows']} advisory row(s), reachability=UNKNOWN", "Verify deployed version, called function, and exposure before prioritizing", "🛡️", "NEEDS-HUMAN"))

    if p89["p8_rows"]:
        durable.append(("P8-001", "P8", "MEDIUM", f"`P8-sast-summary.tsv`: {p89['p8_rows']} starter-rule SAST hit(s) (distinct from P9 fixtures)", "Review hits in active repos and patch confirmed issues", "🛡️", "OPEN"))

    # Remote-access listeners (P1-host.txt: osquery + macOS netstat): remote desktops MEDIUM, SSH INFO
    for label, e in sorted(remote.items()):
        ports = ",".join(str(p) for p in sorted(e["ports"]))
        protos = "/".join(sorted(e["protos"]))
        if e["severity"] == "MEDIUM":
            durable.append((e["id"], "P7", "MEDIUM", f"`P1-host.txt`: {label} listening on non-loopback port(s) {ports} ({protos}): one password is the only barrier",
                            "Turn it off if unused (System Settings > General > Sharing); otherwise restrict it with the firewall or a Tailscale ACL to your own devices", "👤 + 🛡️", "OPEN"))
        else:
            unreachable_or_unknown.append((e["id"], "P7", "INFO", f"`P1-host.txt`: {label} listening on non-loopback port(s) {ports} ({protos})",
                                           "Keys only (no passwords), limit who may log in; reachability from the tailnet/LAN is measured by T1", "👤", "NEEDS-HUMAN"))

    # macOS application firewall (socketfilterfw)
    st = p6_fw.get("macos_fw_state")
    if st == 0:
        extra = ", ".join(f"{k}={p6_fw.get('macos_' + k)}" for k in ("stealth", "block_all", "allow_signed") if p6_fw.get("macos_" + k))
        durable.append(("P6-030", "P6", "MEDIUM", "`P6-firewall.txt`: macOS application firewall disabled (State = 0): inbound connections to every listening app are unfiltered" + (f" ({extra})" if extra else ""),
                        "Turn the firewall on (System Settings > Network > Firewall), enable stealth mode, and allow only the apps you use", "👤", "OPEN"))

    # OS updates (macOS softwareupdate)
    if p4u and p4u["macos"]:
        auto = p4u["prefs"].get("AutomaticallyInstallMacOSUpdates")
        why = []
        if p4u["pending"]:
            why.append(f"{len(p4u['pending'])} pending update(s): {', '.join(p4u['pending'][:5])}")
        if auto == "0":
            why.append("automatic install of macOS updates is off")
        if why:
            durable.append(("P4-030", "P4", "MEDIUM", "`P4-updates.txt`: " + "; ".join(why),
                            "Install pending updates (System Settings > General > Software Update) and turn on automatic install of macOS and security updates", "👤", "OPEN"))

    for row in v12_rows:
        (durable if row[2] in ("CRITICAL", "HIGH", "MEDIUM") else unreachable_or_unknown).append(row)
        if row[2] == "CRITICAL":
            top5.insert(0, (row[0], f"First 15-min step on {row[3].split(':')[0]}: {row[4].split(';')[0]}", "15 min", row[5]))

    for *row, table in local_rows:
        row = tuple(row)
        if table == "durable" and row[2] != "INFO":
            durable.append(row)
        elif table == "cleanup" and row[2] != "INFO":
            cleanup.append(row)
        else:
            unreachable_or_unknown.append(row)
        if row[2] == "CRITICAL":
            top5.insert(0, (row[0], f"First 15-min step: {row[4].split(';')[0]}", "15 min", row[5]))
        elif row[0] == "P4-040":
            top5.append((row[0], "Update and relaunch the outdated browser(s)", "5 min", row[5]))

    gaps = []
    if missing_files:
        gaps.append(f"- **Missing evidence files ({len(missing_files)}/{len(EXPECTED_EVIDENCE)}):** `{', '.join(missing_files)}`.")
    if invalid_files:
        gaps.append(f"- **Invalid/empty evidence files ({len(invalid_files)}):** `{', '.join(invalid_files)}`.")
    if not p6_fw.get("missing") and p6_fw.get("nft_live_not_checked"):
        svc_state = "service active" if p6_fw.get("nftables_active") else "service inactive/unknown"
        fw_note = f" (`/etc/nftables.conf` shows `policy drop`, {svc_state}; live ruleset requires root)" if p6_fw.get("has_policy_drop_in_conf") else f" ({svc_state})"
        gaps.append(f"- **P6 Firewall (`nft`):** `NOT-CHECKED` (needs root){fw_note}.")
    gaps.append(f"- **P6 SSH effective config:** {p6_ssh}.")
    if p4u and p4u["macos"]:
        unset = [k for k, v in p4u["prefs"].items() if v == "unset_default"]
        if unset:
            gaps.append(f"- **P4 macOS update prefs:** not set (system default applies, not verified): `{', '.join(unset)}`.")
        if not p4u["pending"] and not p4u["no_updates"]:
            gaps.append("- **P4 macOS pending updates:** `NOT-CHECKED` (`softwareupdate --list --no-scan` gave no cached list; run Software Update once).")
    gaps += local_gaps
    if d12["d1_missing"]:
        gaps.append("- **D1 SSH Logs:** `NOT-CHECKED` (evidence file missing).")
    elif d12["d1_not_checked"]:
        gaps.append(f"- **D1 SSH Logs:** `NOT-CHECKED` ({d12['d1_reason'] or 'see D1-ssh-summary.txt'}).")
    d2_raw = read_text(os.path.join(ev, "D2-canaries.txt")) or ""
    if d12["d2_missing"] or not d2_raw.strip() or re.search(r"\bnot[_-]checked\b", d2_raw, re.I):
        gaps.append("- **D2 Canaries:** `NOT-CHECKED` (evidence missing, empty, or not checked).")
    elif d12["d2_timers"]:
        gaps.append(f"- **D2 Canaries:** timer present (`{len(d12['d2_timers'])}` match(es)), alert delivery not live-tested (`NEEDS-HUMAN`).")
    else:
        gaps.append("- **D2 Canaries:** no canary registry or timer observed in `D2-canaries.txt`.")
    if p89["p9"] is None:
        gaps.append("- **P9 Static self-test:** `NOT-CHECKED` (evidence file missing).")
    else:
        gaps.append(f"- **P9 Static self-test:** `{json.dumps(p89['p9'])}` (tests Gitleaks/Semgrep on synthetic fixtures only, not runtime sandbox).")
    gaps.append("- **P3 Web Consoles & P7 External Exposure:** `NEEDS-HUMAN` / `NOT-CHECKED` (LOOKUP and ACTIVE not approved in Pass 1; home network, router UPnP and external ports: `open-defense test home`, T4).")

    lines = [
        "# Open Defense at Home: Verified Pass-1 Audit Report",
        "",
        f"- **Date (UTC):** {now_utc}",
        f"- **Host(s) Audited:** {args.host}",
        f"- **Report Builder:** `tools/build-report.py` (deterministic) | **Pilot Model:** {args.model}",
        f"- **Pass 1 Status:** {status_label}",
        "",
    ]
    cov_res, cov_lines = coverage_section(args.audit_dir, args.coverage_map or None)
    lines += cov_lines + [
        "",
        "## Top 5 Most Urgent Fixes (Each < 15 Minutes, or First 15-Minute Step)",
        "| Priority | ID | Action (Plain Words) | Est. Time | Actor | Command to Approve |",
        "|---|---|---|---|---|---|",
    ]
    for idx, (fid, act, tm, actor) in enumerate(top5[:5], 1):
        lines.append(f"| {idx} | {fid} | {act} | {tm} | {actor} | `go {fid}` |")

    lines += [
        "",
        "## Findings: 1. Durable Controls (Architectural & Ongoing)",
        "| ID | Chapter | Severity | Evidence (No Secret Values) | Proposed Fix | Actor | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in durable:
        lines.append("| " + " | ".join(row) + " |")

    lines += [
        "",
        "## Findings: 2. One-Off Cleanup",
        "| ID | Chapter | Severity | Evidence (No Secret Values) | Proposed Fix | Actor | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in cleanup:
        lines.append("| " + " | ".join(row) + " |")

    lines += [
        "",
        "## Findings: 3. Dependency Advisories: Reachability Unknown (Needs Review)",
        "*(Distinct from proven-unreachable CVEs: verify deployed version, called function, and exposure before prioritizing.)*",
        "| ID | Chapter | Severity | Evidence & Reachability Status | Proposed Fix | Actor | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in unreachable_or_unknown:
        lines.append("| " + " | ".join(row) + " |")

    lines += [
        "",
        "## Findings: 4. Present but Proven Unreachable (Routine Updates, Not Urgent)",
        "| ID | Chapter | Severity | Evidence & Proof Unreachable | Proposed Fix | Actor | Status |",
        "|---|---|---|---|---|---|---|",
        "| - | - | - | *(Populated only after explicit reachability proof)* | - | - | - |",
    ]

    if cov_res is not None:
        for a in cov_res["areas"]:
            lim = list(a["limits"]) + [f"{r['id']}: {r['limit']}" for r in a["checks"] if r["limit"]]
            if lim:
                gaps.append(f"- **Area {a['id']} {a['title']} ({a['status']}), limits:** " + "; ".join(lim) + ".")
        gaps.append("- **Out of scope:** " + "; ".join(o["title"] for o in cov_res["out_of_scope"]) + ".")
    lines += ["", "## Unverified / Coverage Gaps (`NOT-CHECKED` / `NEEDS-HUMAN`)"] + gaps

    out_path = args.out or os.path.join(args.audit_dir, "REPORT-verified.md")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(out_path, 0o600)
    print(f"WROTE {out_path} status={status_label!r} missing={len(missing_files)} durable={len(durable)} cleanup={len(cleanup)}")


if __name__ == "__main__":
    main()
