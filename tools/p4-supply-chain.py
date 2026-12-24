#!/usr/bin/env python3
"""P4/P5 Supply Chain Inventory (Read-Only, Zero Execution):
1. IDE extensions (VS Code, VS Code Insiders, Cursor, VSCodium/OpenVSX): id, version, publisher, editor.
2. Non-stdlib Python .pth files in site-packages and project venvs (flags executable 'import ' lines;
   known-benign files such as setuptools/virtualenv/editable/coverage/nspkg ones are INFO when
   both their name and their imports match).
3. Cloned repository auto-loaded instruction files and non-sample .git/hooks (metadata + sha256 only).
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

IDE_DIRS = [
    ("vscode", ".vscode/extensions"),
    ("vscode-insiders", ".vscode-insiders/extensions"),
    ("vscode-server", ".vscode-server/extensions"),
    ("cursor", ".cursor/extensions"),
    ("vscodium", ".vscode-oss/extensions"),
]

REPO_INSTRUCTION_FILES = (
    ".cursorrules",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
)

PTH_EXEC_RE = re.compile(r"^\s*import\s+", re.M)

# Known-benign executable .pth files: (file-name regex, allowed imported modules, attribution).
# Attribution needs BOTH the name and the content: every module imported on an executable line
# must be in the allowed set, and no line may use a dangerous builtin or network/process module.
# A name match with any other content stays HIGH (a dropper can reuse a benign file name).
KNOWN_BENIGN_PTH = (
    (re.compile(r"^distutils-precedence\.pth$"), re.compile(r"^(os|_distutils_hack)$"), "setuptools (distutils shim)"),
    (re.compile(r"^_virtualenv\.pth$"), re.compile(r"^_virtualenv$"), "virtualenv"),
    (re.compile(r"^__editable__.+\.pth$"), re.compile(r"^__editable___[A-Za-z0-9_]+_finder$"), "setuptools editable install"),
    (re.compile(r"^(a1_)?coverage\.pth$"), re.compile(r"^(os|coverage)$"), "coverage.py subprocess measurement"),
    (re.compile(r"^.+-nspkg\.pth$"), re.compile(r"^(sys|types|os|importlib(\.util|\.machinery)?)$"), "setuptools namespace package"),
)
PTH_DENY_RE = re.compile(r"\b(exec|eval|compile|open|getattr|setattr|globals|locals)\s*\(|base64|codecs|marshal|zlib|"
                         r"socket|subprocess|urllib|http|requests|ctypes|pickle|os\.system|os\.popen|\\x[0-9a-fA-F]{2}")
PTH_IMPORT_RE = re.compile(r"(?:^|;)\s*import\s+([A-Za-z0-9_., ]+)|__import__\(\s*['\"]([A-Za-z0-9_.]+)['\"]")


def attribute_pth(name, txt):
    """Return the attribution of a known-benign executable .pth, or None (stays HIGH)."""
    for name_re, mod_re, who in KNOWN_BENIGN_PTH:
        if not name_re.match(name):
            continue
        exec_lines = [ln for ln in txt.splitlines() if PTH_EXEC_RE.match(ln)]
        if not exec_lines or any(PTH_DENY_RE.search(ln) for ln in exec_lines):
            return None
        mods = []
        for ln in exec_lines:
            for m in PTH_IMPORT_RE.finditer(ln):
                if m.group(1):
                    mods += [x.strip().split(" as ")[0].strip() for x in m.group(1).split(",")]
                else:
                    mods.append(m.group(2))
        mods = [x for x in mods if x]
        if mods and all(mod_re.match(x) for x in mods):
            return who
        return None
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_ide_extensions(home_dir):
    results = []
    for editor, rel in IDE_DIRS:
        base = os.path.join(home_dir, rel)
        if not os.path.isdir(base):
            continue
        for entry in sorted(os.listdir(base)):
            full = os.path.join(base, entry)
            if not os.path.isdir(full) or entry.startswith("."):
                continue
            pkg_json = os.path.join(full, "package.json")
            ext_id = entry
            version = "unknown"
            publisher = "unknown"
            if os.path.isfile(pkg_json):
                try:
                    with open(pkg_json, encoding="utf-8", errors="ignore") as f:
                        data = json.load(f)
                    publisher = str(data.get("publisher") or "unknown")
                    name = str(data.get("name") or entry)
                    ext_id = f"{publisher}.{name}" if publisher != "unknown" else name
                    version = str(data.get("version") or "unknown")
                except Exception:
                    pass
            results.append(
                {
                    "editor": editor,
                    "id": ext_id,
                    "publisher": publisher,
                    "version": version,
                    "dir": entry,
                }
            )
    return results


def scan_pth_files(search_roots):
    """Find non-stdlib .pth files under given roots (venvs, user site-packages)."""
    findings = []
    seen = set()
    for root in search_roots:
        if not root or not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            # Prune deep irrelevant directories
            dirnames[:] = [
                d for d in dirnames
                if d not in (".git", "node_modules", "__pycache__", ".cache")
            ]
            if "site-packages" not in dirpath and "dist-packages" not in dirpath:
                continue
            for fn in sorted(filenames):
                if not fn.endswith(".pth"):
                    continue
                full = os.path.realpath(os.path.join(dirpath, fn))
                if full in seen:
                    continue
                seen.add(full)
                # Ignore standard system stdlib directories outside user/venv paths
                if full.startswith("/usr/lib/python") and "dist-packages" not in full and "site-packages" not in full:
                    continue
                try:
                    st = os.stat(full)
                    with open(full, encoding="utf-8", errors="ignore") as f:
                        txt = f.read(65536)
                    has_exec = bool(PTH_EXEC_RE.search(txt))
                    who = attribute_pth(os.path.basename(full), txt) if has_exec else None
                    item = {
                        "path": full,
                        "size": st.st_size,
                        "sha256": sha256_file(full)[:16],
                        "executable_import_line": has_exec,
                        "severity": "HIGH" if (has_exec and not who) else "INFO",
                    }
                    if who:
                        item["attribution"] = who
                    findings.append(item)
                except OSError:
                    continue
    return findings


def scan_repo_autoloads(projects):
    """Inventory instruction files, .cursor/rules/*, and non-sample .git/hooks (metadata only)."""
    items = []
    for proj in projects:
        proj = proj.strip()
        if not proj or not os.path.isdir(proj):
            continue
        for rel in REPO_INSTRUCTION_FILES:
            p = os.path.join(proj, rel)
            if os.path.isfile(p):
                st = os.stat(p)
                items.append(
                    {
                        "repo": proj,
                        "kind": "instruction_or_settings",
                        "rel_path": rel,
                        "size": st.st_size,
                        "sha256": sha256_file(p)[:16],
                    }
                )
        cursor_rules_dir = os.path.join(proj, ".cursor", "rules")
        if os.path.isdir(cursor_rules_dir):
            for fn in sorted(os.listdir(cursor_rules_dir)):
                p = os.path.join(cursor_rules_dir, fn)
                if os.path.isfile(p):
                    st = os.stat(p)
                    items.append(
                        {
                            "repo": proj,
                            "kind": "cursor_rule",
                            "rel_path": os.path.join(".cursor", "rules", fn),
                            "size": st.st_size,
                            "sha256": sha256_file(p)[:16],
                        }
                    )
        hooks_dir = os.path.join(proj, ".git", "hooks")
        if os.path.isdir(hooks_dir):
            for fn in sorted(os.listdir(hooks_dir)):
                if fn.endswith(".sample"):
                    continue
                p = os.path.join(hooks_dir, fn)
                if os.path.isfile(p):
                    st = os.stat(p)
                    if st.st_size > 0:
                        items.append(
                            {
                                "repo": proj,
                                "kind": "git_hook",
                                "rel_path": os.path.join(".git", "hooks", fn),
                                "size": st.st_size,
                                "executable": bool(st.st_mode & 0o111),
                                "sha256": sha256_file(p)[:16],
                                "severity": "MEDIUM",
                            }
                        )
    return items


def _parse_days(raw_val, default_unit="days"):
    """Parse cooldown duration into days (returns float or None)."""
    s = str(raw_val or "").strip().strip("'\"")
    if not s:
        return None
    m_iso = re.match(r"^P(\d+)D$", s, re.I)
    if m_iso:
        return float(m_iso.group(1))
    m_num = re.match(r"^(\d+(?:\.\d+)?)\s*(m|min|mins|minutes|h|hr|hours|d|day|days|w|week|weeks)?$", s, re.I)
    if not m_num:
        return None
    val = float(m_num.group(1))
    unit = (m_num.group(2) or default_unit).lower()
    if unit.startswith("m"):
        return val / 1440.0
    if unit.startswith("h"):
        return val / 24.0
    if unit.startswith("w"):
        return val * 7.0
    return val


def _user_config_paths(home_dir, eco):
    """User-level config files for one package manager, most specific first.
    Environment overrides ($UV_CONFIG_FILE, $XDG_CONFIG_HOME, $NPM_CONFIG_USERCONFIG) apply only
    when --home is the real home of the running user (synthetic homes stay hermetic)."""
    real_home = os.path.realpath(home_dir) == os.path.realpath(os.path.expanduser("~"))
    env = os.environ if real_home else {}
    xdg = env.get("XDG_CONFIG_HOME") or os.path.join(home_dir, ".config")
    if eco == "uv":
        paths = [env.get("UV_CONFIG_FILE", ""), os.path.join(xdg, "uv", "uv.toml"), os.path.join(home_dir, ".config", "uv", "uv.toml")]
    elif eco == "npm":
        paths = [env.get("NPM_CONFIG_USERCONFIG", "") or env.get("npm_config_userconfig", ""), os.path.join(home_dir, ".npmrc")]
    else:  # pnpm reads its own rc, then the user .npmrc
        paths = [os.path.join(xdg, "pnpm", "rc"), os.path.join(home_dir, ".config", "pnpm", "rc"),
                 os.path.join(home_dir, "Library", "Preferences", "pnpm", "rc"), os.path.join(home_dir, ".npmrc")]
    out = []
    for p in paths:
        if p and p not in out:
            out.append(p)
    return out


# Home-local install locations checked in addition to $PATH (binary names only, never executed).
_HOME_BIN_DIRS = (".local/bin", ".cargo/bin", ".npm-global/bin", ".local/share/pnpm", ".volta/bin", ".bun/bin", "bin")


def _manager_installed(home_dir, eco, config_paths):
    """True when the package manager is on PATH, in a home-local bin dir, or has a user config file.
    Never runs the binary."""
    import shutil
    if shutil.which(eco):
        return True, "on PATH"
    for rel in _HOME_BIN_DIRS:
        if os.path.isfile(os.path.join(home_dir, rel, eco)):
            return True, f"~/{rel}/{eco}"
    if eco == "npm":
        import glob
        if glob.glob(os.path.join(home_dir, ".nvm", "versions", "node", "*", "bin", "npm")):
            return True, "~/.nvm"
    for p in config_paths:
        if os.path.isfile(p):
            return True, "user config present"
    return False, ""


def check_package_cooldowns(home_dir, projects):
    """Verify >= 7-day release-age cooldowns per scope (global user config + per-repo overrides).
    A single repo config never marks the global machine scope as PASS.
    Calibration: a package manager that is not installed (no binary, no user config) is INFO,
    not HIGH; a repo that does not set the key itself inherits the user-level value, as the
    package managers merge user and project settings per key (project wins only when it sets it)."""
    results = []

    def _read(p):
        try:
            with open(p, encoding="utf-8", errors="ignore") as f:
                return f.read(262144)
        except OSError:
            return ""

    def find_npm(paths):
        for p in paths:
            if os.path.isfile(p):
                m = re.search(r"^\s*min-release-age\s*=\s*([^\s#]+)", _read(p), re.M)
                if m:
                    return m.group(1), p, _parse_days(m.group(1), default_unit="days")
        return None, None, None

    def find_pnpm(paths):
        for p in paths:
            if os.path.isfile(p):
                m = re.search(r"^\s*(?:minimumReleaseAge|minimum-release-age)\s*[:=]\s*['\"]?([^\s'\"#]+)", _read(p), re.M)
                if m:
                    return m.group(1), p, _parse_days(m.group(1), default_unit="minutes")
        return None, None, None

    def _uv_days(val):
        d = _parse_days(val, default_unit="days")
        if d is not None:
            return d
        if re.match(r"^\d{4}-\d{2}-\d{2}", val):
            try:
                return float((datetime.date.today() - datetime.date.fromisoformat(val[:10])).days)
            except ValueError:
                return None
        return None

    def find_uv(paths):
        for p in paths:
            if os.path.isfile(p):
                m = re.search(r'^\s*exclude-newer\s*=\s*["\']([^"\']+)["\']', _read(p), re.M)
                if m:
                    v = m.group(1).strip()
                    return v, p, _uv_days(v)
        return None, None, None

    FIND = {"npm": find_npm, "pnpm": find_pnpm, "uv": find_uv}
    KEY = {"npm": "min-release-age", "pnpm": "minimumReleaseAge", "uv": "exclude-newer"}
    HOWTO = {"npm": "set >= 7 days", "pnpm": "set >= 10080 minutes = 7 days", "uv": "set >= '7 days'"}

    def row(eco, scope, raw, src, days, installed, inherited=False):
        ok = days is not None and days >= 7.0
        key = KEY[eco]
        if ok:
            sev = "PASS"
            detail = f"[{scope}] {key}={raw}" + (f" (inherited from user config {src})" if inherited else "")
        elif not installed:
            sev = "INFO"
            detail = (f"[{scope}] {eco} not installed; preventive setting optional" +
                      (f" ({key}={raw} is below 7 days)" if raw is not None else f" ({HOWTO[eco]} if you install it)"))
        else:
            sev = "HIGH"
            if raw is None:
                detail = f"[{scope}] {key} not configured ({HOWTO[eco]})"
            else:
                detail = f"[{scope}] {key}={raw} is below 7 days" + (f" (inherited from user config {src})" if inherited else "")
        r = {
            "ecosystem": eco,
            "scope": scope,
            "rule": f"package_cooldown_{eco}",
            "status": sev,
            "severity": sev,
            "source": src or "not_configured",
            "installed": installed,
            "detail": detail,
        }
        if eco == "uv":
            r["value"] = raw
        else:
            r["days"] = round(days, 2) if days is not None else None
        if inherited:
            r["inherited_from_user_config"] = True
        return r

    user = {}
    for eco in ("npm", "pnpm", "uv"):
        paths = _user_config_paths(home_dir, eco)
        installed, how = _manager_installed(home_dir, eco, paths)
        raw, src, days = FIND[eco](paths)
        user[eco] = (raw, src, days, installed)
        # Global (user-level) scope is ALWAYS evaluated independently
        results.append(row(eco, "global", raw, src, days, installed))

    def repo_row(eco, proj, files):
        raw, src, days = FIND[eco](files)
        g_raw, g_src, g_days, installed = user[eco]
        if raw is None and g_raw is not None:
            # The repo does not set the key: the user-level value applies (per-key merge).
            return row(eco, proj, g_raw, g_src, g_days, installed, inherited=True)
        return row(eco, proj, raw, src, days, installed)

    # Per-repo scopes: evaluate any repo that defines its own package-manager config
    for proj in projects:
        if not proj or not os.path.isdir(proj):
            continue
        npm_f = os.path.join(proj, ".npmrc")
        if os.path.isfile(npm_f):
            results.append(repo_row("npm", proj, [npm_f]))
        pnpm_fs = [os.path.join(proj, fn) for fn in ("pnpm-workspace.yaml", ".npmrc") if os.path.isfile(os.path.join(proj, fn))]
        if pnpm_fs:
            results.append(repo_row("pnpm", proj, pnpm_fs))
        uv_fs = [os.path.join(proj, fn) for fn in ("uv.toml", "pyproject.toml") if os.path.isfile(os.path.join(proj, fn))]
        if uv_fs:
            results.append(repo_row("uv", proj, uv_fs))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default=os.path.expanduser("~"), help="Home directory to inspect for IDE extensions & user site-packages")
    ap.add_argument("--projects-file", default="", help="Path to ./audit/projects.txt")
    ap.add_argument("--extra-pth-roots", nargs="*", default=[], help="Additional roots to scan for .pth files")
    ap.add_argument("--out", required=True, help="Output JSON path")
    args = ap.parse_args()

    os.umask(0o077)
    projects = []
    if args.projects_file and os.path.isfile(args.projects_file):
        with open(args.projects_file, encoding="utf-8", errors="ignore") as f:
            projects = [ln.strip() for ln in f if ln.strip()]

    ide_exts = scan_ide_extensions(args.home)
    pth_roots = [
        os.path.join(args.home, ".local", "lib"),
        os.path.join(args.home, ".local", "share", "uv"),
        os.path.join(args.home, ".venv"),
        os.path.join(args.home, "venv"),
        "/usr/local/lib",
    ] + list(args.extra_pth_roots) + projects
    pth_files = scan_pth_files(pth_roots)
    repo_items = scan_repo_autoloads(projects)
    cooldowns = check_package_cooldowns(args.home, projects)

    report = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ide_extension_count": len(ide_exts),
        "pth_count": len(pth_files),
        "pth_executable_count": sum(1 for p in pth_files if p["executable_import_line"]),
        "pth_unattributed_executable_count": sum(1 for p in pth_files if p["severity"] == "HIGH"),
        "repo_autoload_count": len(repo_items),
        "git_hook_count": sum(1 for r in repo_items if r["kind"] == "git_hook"),
        "cooldown_missing_count": sum(1 for c in cooldowns if c["severity"] == "HIGH"),
        "cooldown_optional_count": sum(1 for c in cooldowns if c["severity"] == "INFO"),
        "package_cooldowns": cooldowns,
        "ide_extensions": ide_exts,
        "pth_files": pth_files,
        "repo_autoloads": repo_items,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(
        json.dumps(
            {
                "ide_extensions": report["ide_extension_count"],
                "pth_files": report["pth_count"],
                "pth_executable": report["pth_executable_count"],
                "repo_autoloads": report["repo_autoload_count"],
                "git_hooks": report["git_hook_count"],
            }
        )
    )


if __name__ == "__main__":
    main()
