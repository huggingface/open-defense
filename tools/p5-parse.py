#!/usr/bin/env python3
"""Deterministic P5 allowlist parser for AI agent MCP & permission configs.

Ignores uninstalled marketplace catalogs, only inspects
enabled plugins), globs ~/.codex*/config.toml, never prints raw
permission rules verbatim to prevent token leaks.
"""
import glob
import json
import os

try:
    import tomllib
except ImportError:
    tomllib = None

H = os.path.expanduser("~")


def rep(src, name, cfg):
    cmd = os.path.basename(str(cfg.get("command", "")))
    args = [str(a) for a in (cfg.get("args") or [])]
    url = str(cfg.get("url", "")).split("?")[0]
    if "@" in url.split("//")[-1].split("/")[0]:
        url = "[userinfo-redacted]"
    typ = cfg.get("type", "")
    unp = any(a in ("-y", "--yes") for a in args) or (
        cmd in ("npx", "uvx", "bunx")
        and not any("@" in a[1:] for a in args if not a.startswith("-"))
    )
    env_keys = sorted((cfg.get("env") or {}).keys())
    hdr_keys = sorted((cfg.get("headers") or {}).keys())
    print(
        f"MCP src={src} name={name} type={typ} cmd={cmd} url_host={url[:60]} "
        f"unpinned={unp} env_keys={env_keys} header_keys={hdr_keys}"
    )


def summarize_perms(perm):
    """Return counts and modes only, never raw rule strings."""
    if isinstance(perm, str):
        return {"mode": perm}
    if not isinstance(perm, dict):
        return None
    out = {}
    for k, v in perm.items():
        if isinstance(v, list):
            out[f"{k}_count"] = len(v)
        elif isinstance(v, (str, bool, int)):
            out[k] = v
        elif isinstance(v, dict):
            out[f"{k}_keys"] = len(v)
    return out


# Read Claude enabledPlugins first so we ignore uninstalled marketplace catalogs
enabled_plugins = set()
claude_settings = os.path.join(H, ".claude", "settings.json")
if os.path.isfile(claude_settings):
    try:
        s = json.load(open(claude_settings))
        ep = s.get("enabledPlugins") or {}
        if isinstance(ep, dict):
            enabled_plugins = {k.split("@")[0] for k, v in ep.items() if v}
        elif isinstance(ep, list):
            enabled_plugins = {str(k).split("@")[0] for k in ep}
        print("CLAUDE_PERMISSIONS_SUMMARY", json.dumps(summarize_perms(s.get("permissions")), sort_keys=True))
        print("CLAUDE_HOOKS_EVENTS", sorted((s.get("hooks") or {}).keys()))
        print("CLAUDE_ENV_KEYS", sorted((s.get("env") or {}).keys()))
        print("CLAUDE_ENABLED_PLUGINS", sorted(enabled_plugins))
        for flag in ("remoteControlAtStartup", "skipDangerousModePermissionPrompt", "autoUpdates"):
            if flag in s:
                print(f"CLAUDE_{flag}", s[flag])
    except Exception as e:
        print("PARSE_ERR ~/.claude/settings.json", type(e).__name__)

# Claude Code (~/.claude.json global + per-project)
claude_json = os.path.join(H, ".claude.json")
if os.path.isfile(claude_json):
    try:
        d = json.load(open(claude_json))
        for n, c in (d.get("mcpServers") or {}).items():
            if isinstance(c, dict):
                rep("~/.claude.json[global]", n, c)
        for p, pc in (d.get("projects") or {}).items():
            for n, c in ((pc or {}).get("mcpServers") or {}).items():
                if isinstance(c, dict):
                    rep(f"~/.claude.json[project:{p.replace(H, '~')}]", n, c)
    except Exception as e:
        print("PARSE_ERR ~/.claude.json", type(e).__name__)

# Enabled Claude plugin cache .mcp.json ONLY (skip marketplaces/) + project .mcp.json
mcp_paths = []
for p in glob.glob(os.path.join(H, ".claude", "plugins", "cache", "**", ".mcp.json"), recursive=True):
    if enabled_plugins and any(ep in p for ep in enabled_plugins):
        mcp_paths.append(p)
for pat in (
    os.path.join(H, "*", ".mcp.json"),
    os.path.join(H, "*", "*", ".mcp.json"),
    os.path.join(H, "src", "*", ".mcp.json"),
    os.path.join(H, "srv", "*", ".mcp.json"),
):
    mcp_paths.extend(glob.glob(pat))

for p in sorted(set(mcp_paths)):
    try:
        d = json.load(open(p))
        s = d.get("mcpServers", d)
        if isinstance(s, dict):
            for n, c in s.items():
                if isinstance(c, dict):
                    rep(p.replace(H, "~"), n, c)
    except Exception as e:
        print("PARSE_ERR", p.replace(H, "~"), type(e).__name__)

# Claude Desktop & Gemini CLI
for p in [
    os.path.join(H, ".gemini", "settings.json"),
    os.path.join(H, ".config", "Claude", "claude_desktop_config.json"),
    os.path.join(H, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
]:
    if os.path.isfile(p):
        try:
            d = json.load(open(p))
            for n, c in (d.get("mcpServers") or {}).items():
                if isinstance(c, dict):
                    rep(p.replace(H, "~"), n, c)
        except Exception as e:
            print("PARSE_ERR", p.replace(H, "~"), type(e).__name__)

# opencode
for p in [
    os.path.join(H, ".config", "opencode", "opencode.json"),
    os.path.join(H, ".config", "opencode", "config.json"),
]:
    if os.path.isfile(p):
        try:
            d = json.load(open(p))
            for n, c in (d.get("mcp") or {}).items():
                if isinstance(c, dict):
                    c2 = dict(c)
                    if isinstance(c2.get("command"), list) and c2["command"]:
                        c2["args"] = c2["command"][1:]
                        c2["command"] = c2["command"][0]
                    c2["env"] = c2.get("environment") or c2.get("env")
                    rep(p.replace(H, "~"), n, c2)
            print("OPENCODE_PERMISSION_SUMMARY", json.dumps(summarize_perms(d.get("permission")), sort_keys=True))
        except Exception as e:
            print("PARSE_ERR", p.replace(H, "~"), type(e).__name__)

# Codex: glob ~/.codex*/config.toml to catch alternate homes
if tomllib:
    for codex_toml in sorted(glob.glob(os.path.join(H, ".codex*", "config.toml"))):
        rel = codex_toml.replace(H, "~")
        try:
            c = tomllib.load(open(codex_toml, "rb"))
            allow_top = (
                "approval_policy", "approvals_reviewer", "sandbox_mode",
                "check_for_update_on_startup", "network_access",
            )
            print(f"CODEX_TOP_ALLOW[{rel}]", json.dumps({k: c[k] for k in allow_top if k in c}, sort_keys=True, default=str))
            for prof, pc in (c.get("profiles") or {}).items():
                if isinstance(pc, dict):
                    print(f"CODEX_PROFILE[{rel}]", prof, {k: pc.get(k) for k in ("approval_policy", "sandbox_mode", "model") if k in pc})
            trusts = {k.replace(H, "~"): v.get("trust_level") for k, v in (c.get("projects") or {}).items() if isinstance(v, dict) and "trust_level" in v}
            if trusts:
                print(f"CODEX_PROJECT_TRUST[{rel}]", json.dumps(trusts, sort_keys=True))
            for n, s in (c.get("mcp_servers") or {}).items():
                if isinstance(s, dict):
                    rep(rel, n, s)
        except Exception as e:
            print("PARSE_ERR", rel, type(e).__name__)
