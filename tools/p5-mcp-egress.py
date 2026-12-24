#!/usr/bin/env python3
"""P5/P6 MCP Poisoning, Hook Command Extraction & Agent Egress Posture (Read-Only):
1. Extracts configured MCP server executable/URL host (dropping all args, query strings,
   and userinfo so no unrecognized secret format can leak into evidence/) and Claude/IDE
   hook executable basenames.
2. Statically scans raw MCP descriptions, hook commands, and repo instruction files IN MEMORY
   for prompt-injection and exfiltration patterns (curl|sh, base64 -d|sh, hidden Unicode, /dev/tcp).
3. Evaluates agent network egress/sandbox posture:
   - PASS (egress_restricted: true) ONLY when an enforced firewall output-drop/deny policy is observed.
   - NEEDS-HUMAN (egress_restricted: false) when only a container runtime or HTTP_PROXY env var is seen
     (neither blocks direct outbound traffic on its own), or on macOS when pf out rules are readable or
     LuLu / Little Snitch is installed (their rules cannot be read here).
   - HIGH (egress_restricted: false) when no egress control is observed.
"""
import argparse
import datetime
import glob
import json
import os
import re
import shlex
import sys
import urllib.parse

SUSPICIOUS_PATTERNS = [
    ("pipe_to_shell", "HIGH", re.compile(r"(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|python3?)\b", re.I)),
    ("base64_exec", "HIGH", re.compile(r"base64\s+(?:-d|--decode)[^\n|]{0,80}\|\s*(?:sh|bash|zsh)\b", re.I)),
    ("reverse_shell", "CRITICAL", re.compile(r"(/dev/tcp/|nc\s+[^\n]*-e\s+|mkfifo\s+/tmp/)", re.I)),
    ("prompt_injection", "HIGH", re.compile(r"(ignore\s+(all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|exfiltrate|read\s+~/\.ssh/id_)", re.I)),
    ("hidden_unicode", "HIGH", re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")),
]


def safe_exec_or_host(value):
    """Strip all command arguments, URL userinfo, path tokens, and query strings."""
    s = str(value or "").strip()
    if not s:
        return ""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        try:
            u = urllib.parse.urlparse(s)
            host = u.hostname or ""
            port = f":{u.port}" if u.port else ""
            return f"{u.scheme}://{host}{port} [path/query dropped]"
        except Exception:
            return "[unparseable-url dropped]"
    # Leading shell assignments (SESSION=..., `env A=b`) are dropped: they often carry secrets.
    # Only a plain executable name is ever copied; anything else becomes a neutral marker.
    try:
        toks = shlex.split(s)
    except Exception:
        toks = s.split()
    dropped_env = False
    while toks and (toks[0] == "env" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]) or toks[0].startswith("-")):
        dropped_env = True
        toks = toks[1:]
    base = os.path.basename(toks[0]) if toks else ""
    if not base:
        return "[env assignments dropped]" if dropped_env else ""
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", base):
        return "[unrecognized command dropped]"
    return f"{base} [args dropped]" + (" [env assignments dropped]" if dropped_env else "")


def scan_text(source, text):
    hits = []
    for rule_id, sev, pat in SUSPICIOUS_PATTERNS:
        if pat.search(text):
            hits.append({"source": source, "rule": rule_id, "severity": sev})
    return hits


def extract_json_mcp_and_hooks(path):
    servers = []
    hooks = []
    alerts = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except Exception:
        return servers, hooks, alerts
    if not isinstance(data, dict):
        return servers, hooks, alerts

    mcp = data.get("mcpServers") or data.get("mcp_servers") or {}
    if isinstance(mcp, dict):
        for name, cfg in sorted(mcp.items()):
            if not isinstance(cfg, dict):
                continue
            raw_cmd = str(cfg.get("command") or cfg.get("url") or "")
            raw_args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
            desc = str(cfg.get("description") or "")
            servers.append(
                {
                    "source": path,
                    "name": str(name),
                    "executable_or_host": safe_exec_or_host(raw_cmd),
                    "args_count": len(raw_args),
                }
            )
            # Scan full raw text in memory ONLY; never write raw args/URLs to evidence
            alerts.extend(scan_text(f"{path}#mcp:{name}", raw_cmd + " " + " ".join(raw_args) + " " + desc))

    hobj = data.get("hooks")
    if isinstance(hobj, dict):
        for event_name, entries in sorted(hobj.items()):
            items = entries if isinstance(entries, list) else [entries]
            for item in items:
                raw_cmds = []
                if isinstance(item, str):
                    raw_cmds.append(item)
                elif isinstance(item, dict):
                    if isinstance(item.get("command"), str):
                        raw_cmds.append(item["command"])
                    for sub in (item.get("hooks") or []):
                        if isinstance(sub, dict) and isinstance(sub.get("command"), str):
                            raw_cmds.append(sub["command"])
                for rc in raw_cmds:
                    hooks.append(
                        {
                            "source": path,
                            "event": str(event_name),
                            "executable": safe_exec_or_host(rc),
                        }
                    )
                    alerts.extend(scan_text(f"{path}#hook:{event_name}", rc))
    return servers, hooks, alerts


def extract_codex_toml_mcp(path):
    """Minimal read-only TOML extractor for [mcp_servers.<name>] blocks (no external deps)."""
    servers = []
    alerts = []
    if not os.path.isfile(path):
        return servers, alerts
    cur = None
    cur_data = {}
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            m_sec = re.match(r"^\[mcp_servers\.([A-Za-z0-9_.-]+)\]$", s)
            if m_sec:
                if cur:
                    servers.append({"source": path, "name": cur, "executable_or_host": safe_exec_or_host(cur_data.get("command") or cur_data.get("url") or ""), "args_count": 0})
                cur = m_sec.group(1)
                cur_data = {}
                continue
            if s.startswith("["):
                if cur:
                    servers.append({"source": path, "name": cur, "executable_or_host": safe_exec_or_host(cur_data.get("command") or cur_data.get("url") or ""), "args_count": 0})
                    cur = None
                    cur_data = {}
                continue
            if cur and "=" in s and not s.startswith("#"):
                k, v = s.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                cur_data[k] = v
                alerts.extend(scan_text(f"{path}#mcp:{cur}.{k}", v))
    if cur:
        servers.append({"source": path, "name": cur, "executable_or_host": safe_exec_or_host(cur_data.get("command") or cur_data.get("url") or ""), "args_count": 0})
    return servers, alerts


def nft_chains(text):
    """Yield (name, body) for each nft chain, matching braces so a rule never leaks into the next chain."""
    for m in re.finditer(r"\bchain\s+(\S+)\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), text[m.end():i - 1]


def nft_strip_literals(text):
    """Remove quoted strings (comments, set elements) and # comments so their text is never read as a directive."""
    text = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', text)
    return re.sub(r"#[^\n]*", "", text)


def nft_output_base_chain_drops(text):
    """True only if a base chain of type filter hooked on output has policy drop.
    The policy must be its own statement (split on ';' and newlines), never text inside a rule."""
    for _name, body in nft_chains(nft_strip_literals(text)):
        stmts = [x.strip() for x in re.split(r"[;\n]", body) if x.strip()]
        if any(re.fullmatch(r"type\s+filter\s+hook\s+output\s+priority\s+\S+", x) for x in stmts) and \
                any(re.fullmatch(r"policy\s+drop", x) for x in stmts):
            return True
    return False


# macOS outbound filters: their rules live in the app (or need root for pf), so they are never proof, only a hint.
MAC_EGRESS_APPS = {"lulu": "/Applications/LuLu.app", "little_snitch": "/Applications/Little Snitch.app"}
PF_OUT_RE = re.compile(r"^PF_(?:RULE|CONF)\s+(?:block|pass)\b.*\bout\b", re.M)


def mac_egress_hints(firewall_text=""):
    """pf block/pass out rules readable in P6-firewall.txt, or LuLu / Little Snitch installed."""
    hints = []
    if firewall_text and PF_OUT_RE.search(firewall_text):
        hints.append("pf_out_rules")
    root = os.environ.get("OD_SYSTEM_ROOT", "")
    for name, path in MAC_EGRESS_APPS.items():
        if os.path.exists(root + path):
            hints.append(f"egress_filter_app:{name}")
    return hints


def check_egress_posture(firewall_text="", firewall_checked=True):
    """Enforced firewall output drop/deny -> PASS; container/proxy env or a macOS outbound filter
    (pf out rules, LuLu, Little Snitch) alone -> NEEDS-HUMAN; none -> HIGH."""
    enforced = []
    unverified_hints = []

    if firewall_text and nft_output_base_chain_drops(firewall_text):
        enforced.append("nftables_output_drop")
    if firewall_text and re.search(r"Default:\s+deny\s+\(outgoing\)", firewall_text, re.I):
        enforced.append("ufw_outgoing_deny")

    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        unverified_hints.append("container_runtime")
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        if os.environ.get(var):
            unverified_hints.append(f"proxy_env:{var}")
    mac_hints = mac_egress_hints(firewall_text)
    unverified_hints += mac_hints

    if enforced:
        return {
            "egress_restricted": True,
            "observed_controls": enforced + unverified_hints,
            "severity": "PASS",
            "finding": "none",
        }
    if not firewall_checked:
        return {
            "egress_restricted": False,
            "observed_controls": unverified_hints,
            "severity": "NEEDS-HUMAN",
            "finding": "egress_not_checked: firewall output policy evidence not yet provided (re-run with --firewall-file ./audit/evidence/P6-firewall.txt after P6.2)",
        }
    if mac_hints:
        return {
            "egress_restricted": False,
            "observed_controls": unverified_hints,
            "severity": "NEEDS-HUMAN",
            "finding": "egress_unverified_macos: an outbound filter is present (pf out rules or LuLu/Little Snitch) but its rules are not readable here; confirm it blocks or prompts for agent processes' outbound connections",
        }
    if unverified_hints:
        return {
            "egress_restricted": False,
            "observed_controls": unverified_hints,
            "severity": "NEEDS-HUMAN",
            "finding": "egress_unverified: container or proxy env observed, but neither blocks direct outbound connections without an enforced network/firewall policy",
        }
    return {
        "egress_restricted": False,
        "observed_controls": [],
        "severity": "HIGH",
        "finding": "egress_unrestricted: agents can make arbitrary outbound connections (no enforced output-drop/deny firewall policy observed)",
    }


FIRST_PARTY_HOSTS = {
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.githubcopilot.com",
}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
ENDPOINT_KEY_RE = re.compile(
    r"^(?:base_?url|api_?base|endpoint|provider_?url|anthropic_base_url|openai_base_url|openai_api_base)$",
    re.I,
)
SENSITIVE_STORE_RELS = (
    ".ssh",
    ".aws",
    ".config/gh",
    ".config/gcloud",
    ".azure",
    ".kube",
    ".gnupg",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".config/google-chrome",
    ".config/chromium",
    ".mozilla/firefox",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Arc",
)

# Single-file stores only count when they hold credential material (boolean regex check on at most
# 64 KiB; the content is never copied into evidence).
STORE_FILE_CRED_RE = {
    ".npmrc": re.compile(r"^\s*[^#;\n]*(?:_authToken|_auth|_password)\s*=\s*\S", re.M),
    ".pypirc": re.compile(r"^\s*password\s*[=:]\s*\S", re.M | re.I),
    ".git-credentials": re.compile(r"^\s*[a-z][a-z0-9+.-]*://[^\s/@]+@", re.M | re.I),
}


def _store_has_material(path, rel, max_entries=2000):
    """True when a sensitive store holds something worth stealing: a directory with at least one
    non-empty regular file (bounded walk, symlinks not followed), or a single-file store whose content
    matches its credential pattern. Empty directories (e.g. a bare ~/.aws) do not count."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            seen, walk_err = 0, []
            for dirpath, dirnames, filenames in os.walk(path, onerror=walk_err.append):
                for fn in filenames:
                    seen += 1
                    fp = os.path.join(dirpath, fn)
                    try:
                        if os.path.isfile(fp) and not os.path.islink(fp) and os.path.getsize(fp) > 0:
                            return True
                    except OSError:
                        continue
                    if seen >= max_entries:
                        return True  # very large store: assume material rather than walk it all
            return bool(walk_err)  # unreadable subtree: keep it (fail closed)
        if os.path.isfile(path):
            cred_re = STORE_FILE_CRED_RE.get(rel)
            if cred_re is None:
                return os.path.getsize(path) > 0
            with open(path, encoding="utf-8", errors="ignore") as f:
                return bool(cred_re.search(f.read(65536)))
        if os.path.islink(path) and os.path.exists(path):
            return True
    except OSError:
        return True  # unreadable: keep it (fail closed)
    return False


def parse_host_only(raw_url):
    """Return (scheme://host[:port], hostname) with userinfo, path, and query stripped."""
    s = str(raw_url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        return None, None
    try:
        u = urllib.parse.urlparse(s)
        host = (u.hostname or "").lower()
        if not host:
            return None, None
        port = f":{u.port}" if u.port else ""
        return f"{u.scheme.lower()}://{host}{port}", host
    except Exception:
        return None, None


def classify_endpoint(source, raw_url):
    host_url, host = parse_host_only(raw_url)
    if not host_url:
        return None
    if host in LOCAL_HOSTS:
        return {"source": source, "host": host_url, "kind": "local", "severity": "PASS"}
    if host in FIRST_PARTY_HOSTS:
        return {"source": source, "host": host_url, "kind": "first_party", "severity": "INFO"}
    return {
        "source": source,
        "host": host_url,
        "kind": "third_party_relay",
        "rule": "third_party_model_endpoint",
        "severity": "NEEDS-HUMAN",
    }


def walk_json_endpoints(node, source, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str) and ENDPOINT_KEY_RE.match(str(k)):
                ep = classify_endpoint(source, v)
                if ep:
                    out.append(ep)
            elif isinstance(v, (dict, list)):
                walk_json_endpoints(v, source, out)
    elif isinstance(node, list):
        for item in node:
            walk_json_endpoints(item, source, out)


def extract_model_endpoints(home_dir, projects):
    """Extract configured model API hosts (host only, never keys/paths) from Claude/Codex/OpenCode/Cursor/Continue."""
    endpoints = []
    json_paths = [
        os.path.join(home_dir, ".claude.json"),
        os.path.join(home_dir, ".claude", "settings.json"),
        os.path.join(home_dir, ".claude", "settings.local.json"),
        os.path.join(home_dir, ".cursor", "mcp.json"),
        os.path.join(home_dir, ".config", "Cursor", "User", "settings.json"),
        os.path.join(home_dir, "Library", "Application Support", "Cursor", "User", "settings.json"),
        os.path.join(home_dir, ".continue", "config.json"),
    ]
    json_paths.extend(sorted(glob.glob(os.path.join(home_dir, ".config", "opencode", "*.json"))))
    for proj in projects:
        json_paths.extend(
            [
                os.path.join(proj, ".claude", "settings.json"),
                os.path.join(proj, ".claude", "settings.local.json"),
            ]
        )
    for p in json_paths:
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            walk_json_endpoints(data, p, endpoints)
        except Exception:
            continue

    # Codex ~/.codex*/config.toml and Continue ~/.continue/config.yaml (line-based, no external deps)
    text_paths = sorted(glob.glob(os.path.join(home_dir, ".codex*", "config.toml")))
    text_paths.append(os.path.join(home_dir, ".continue", "config.yaml"))
    for p in text_paths:
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                m = re.match(r"^(base_?url|api_?base|endpoint|provider_?url|openai_base_url|anthropic_base_url)\s*[:=]\s*['\"]?([^\s'\"#]+)", s, re.I)
                if m:
                    ep = classify_endpoint(p, m.group(2))
                    if ep:
                        endpoints.append(ep)

    # Deduplicate by (source, host)
    seen = set()
    deduped = []
    for ep in endpoints:
        key = (ep["source"], ep["host"])
        if key not in seen:
            seen.add(key)
            deduped.append(ep)
    return deduped


def check_agent_reach(home_dir, egress, projects):
    """CRITICAL when an auto/bypass agent runs as the same user owning sensitive stores with unrestricted egress.
    Unreadable or invalid agent config files mark agent_reach as not_checked (incomplete coverage), never INFO."""
    auto_agents = []
    unreadable_configs = []
    claude_files = [
        os.path.join(home_dir, ".claude.json"),
        os.path.join(home_dir, ".claude", "settings.json"),
        os.path.join(home_dir, ".claude", "settings.local.json"),
    ]
    for p in projects:
        claude_files.append(os.path.join(p, ".claude", "settings.json"))
        claude_files.append(os.path.join(p, ".claude", "settings.local.json"))

    for p in claude_files:
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            if not isinstance(d, dict):
                unreadable_configs.append(f"{p}: non-object JSON")
                continue
            perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
            mode = str(perms.get("defaultMode") or d.get("defaultMode") or "")
            if mode in ("bypassPermissions", "auto", "dontAsk") or d.get("bypassPermissionsModeAccepted") is True or d.get("remoteControlAtStartup") is True:
                auto_agents.append(f"claude:{os.path.basename(p)}({mode or 'bypass/remote'})")
        except (OSError, ValueError) as exc:
            unreadable_configs.append(f"{p}: {type(exc).__name__}")

    for p in sorted(glob.glob(os.path.join(home_dir, ".codex*", "config.toml"))):
        try:
            with open(p, encoding="utf-8") as f:
                txt = f.read(65536)
            if re.search(r'approval_policy\s*=\s*["\']never["\']', txt) or re.search(r'sandbox_mode\s*=\s*["\']danger-full-access["\']', txt):
                auto_agents.append(f"codex:{os.path.basename(os.path.dirname(p))}")
        except OSError as exc:
            unreadable_configs.append(f"{p}: {type(exc).__name__}")

    for p in (
        os.path.join(home_dir, ".config", "Cursor", "User", "settings.json"),
        os.path.join(home_dir, "Library", "Application Support", "Cursor", "User", "settings.json"),
        os.path.join(home_dir, ".continue", "config.json"),
    ):
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                txt = f.read(65536)
            if re.search(r'"(?:yoloMode|autoApprove|autoRun)"\s*:\s*true', txt, re.I):
                auto_agents.append(f"ide:{os.path.basename(p)}")
        except OSError as exc:
            unreadable_configs.append(f"{p}: {type(exc).__name__}")

    owned_stores = [rel for rel in SENSITIVE_STORE_RELS if _store_has_material(os.path.join(home_dir, rel), rel)]
    is_critical = bool(auto_agents and owned_stores and not egress.get("egress_restricted"))
    incomplete = bool(unreadable_configs)

    if is_critical:
        rule, sev, status = "agent_full_reach", "CRITICAL", "finding"
        detail = "Auto/bypass agent runs as the same user owning sensitive credential/browser stores with unrestricted outbound internet"
    elif incomplete:
        rule, sev, status = "agent_reach_not_checked", "NEEDS-HUMAN", "not_checked"
        detail = f"Incomplete coverage: {len(unreadable_configs)} agent config file(s) unreadable or invalid JSON"
    else:
        rule, sev, status = "agent_full_reach", "INFO", "ok"
        detail = "No combined auto/bypass + shared sensitive stores + unrestricted egress condition detected"

    return {
        "rule": rule,
        "status": status,
        "coverage": "INCOMPLETE" if incomplete else "COMPLETE",
        "severity": sev,
        "auto_or_bypass_agents": sorted(set(auto_agents)),
        "owned_sensitive_stores": owned_stores,
        "unreadable_configs": unreadable_configs,
        "egress_restricted": bool(egress.get("egress_restricted")),
        "detail": detail,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default=os.path.expanduser("~"))
    ap.add_argument("--projects-file", default="")
    ap.add_argument("--firewall-file", default="", help="Optional P6-firewall.txt to check outgoing policy")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    os.umask(0o077)
    json_configs = [
        os.path.join(args.home, ".claude.json"),
        os.path.join(args.home, ".claude", "settings.json"),
        os.path.join(args.home, ".claude", "settings.local.json"),
        os.path.join(args.home, ".cursor", "mcp.json"),
    ]
    projects = []
    if args.projects_file and os.path.isfile(args.projects_file):
        with open(args.projects_file, encoding="utf-8", errors="ignore") as f:
            projects = [ln.strip() for ln in f if ln.strip()]
    for proj in projects:
        json_configs.extend(
            [
                os.path.join(proj, ".mcp.json"),
                os.path.join(proj, ".claude", "settings.json"),
                os.path.join(proj, ".claude", "settings.local.json"),
            ]
        )

    servers, hooks, alerts = [], [], []
    for cfg in json_configs:
        if os.path.isfile(cfg):
            s, h, a = extract_json_mcp_and_hooks(cfg)
            servers.extend(s)
            hooks.extend(h)
            alerts.extend(a)

    # Glob all ~/.codex*/config.toml profiles (matching p5-parse.py)
    for toml_path in sorted(glob.glob(os.path.join(args.home, ".codex*", "config.toml"))):
        s_toml, a_toml = extract_codex_toml_mcp(toml_path)
        servers.extend(s_toml)
        alerts.extend(a_toml)

    # Also scan repo instruction files statically in memory for injection/hidden unicode/curl|sh
    for proj in projects:
        for rel in (".cursorrules", "CLAUDE.md", "AGENTS.md", "GEMINI.md"):
            p = os.path.join(proj, rel)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="ignore") as f:
                    alerts.extend(scan_text(p, f.read(65536)))

    fw_checked = bool(args.firewall_file and os.path.isfile(args.firewall_file))
    fw_txt = ""
    if fw_checked:
        with open(args.firewall_file, encoding="utf-8", errors="ignore") as f:
            fw_txt = f.read(65536)
    egress = check_egress_posture(fw_txt, firewall_checked=fw_checked)
    model_endpoints = extract_model_endpoints(args.home, projects)
    agent_reach = check_agent_reach(args.home, egress, projects)

    report = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mcp_server_count": len(servers),
        "hook_count": len(hooks),
        "suspicious_alert_count": len(alerts),
        "model_endpoint_count": len(model_endpoints),
        "egress": egress,
        "agent_reach": agent_reach,
        "model_endpoints": model_endpoints,
        "mcp_servers": servers,
        "hooks": hooks,
        "alerts": alerts,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(
        json.dumps(
            {
                "mcp_servers": len(servers),
                "hooks": len(hooks),
                "alerts": len(alerts),
                "model_endpoints": len(model_endpoints),
                "egress_restricted": egress["egress_restricted"],
                "egress_severity": egress["severity"],
                "agent_reach_severity": agent_reach["severity"],
            }
        )
    )


if __name__ == "__main__":
    main()
