#!/usr/bin/env python3
"""P4.6 Agent and editor configuration that runs or steers code: content rules, read-only.

2026 attacks used these files as startup scripts and as instructions (keyv npm worm: a committed
.claude/settings.json SessionStart hook and a .vscode/tasks.json folderOpen task; a state group
editing ~/.claude/settings.json; marketplace skills whose text alone is the payload).
P4.5 (p4-supply-chain.py) inventories some of these files by hash; this tool reads their content
against fixed rules and reports rule id, file and line number only. Contents are never printed.

Scope:
  - each repo in ./audit/projects.txt: .claude/ (settings, skills, commands, agents), .cursor/ (rules, mcp),
    .gemini/, .vscode/tasks.json and settings.json, .mcp.json, CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules;
  - this user's home: the same agent folders, skills (~/.claude/skills, ~/.agents/skills, ~/.codex/skills),
    agent memory files (~/.claude/projects/*/memory/*.md) and global instruction files.

Rules (severity is decided here, never by a model):
  HIGH   repo_hook          a repo-level agent settings file defines hooks (runs when the agent starts in the repo)
  HIGH   folder_open_task   a .vscode/tasks.json task runs on folder open
  HIGH   repo_bypass        a repo-level settings file turns permission prompts off
  HIGH   hidden_unicode     bidirectional overrides or Unicode tag characters (instructions a human cannot see)
  HIGH   pipe_to_shell      download piped into a shell or interpreter, or base64 decoded into one
  HIGH   exfil_endpoint     a request-catcher, tunnel or paste service (webhook.site, ngrok, pastebin...)
  HIGH   push_elsewhere     instructions to add a git remote or push everything (--all, --mirror)
  MEDIUM touches_controls   text that edits agent settings, hooks, permission modes or .git/hooks
  MEDIUM reads_credentials  text that names credential stores (~/.ssh, ~/.aws, .env, gh hosts.yml)
  MEDIUM zero_width         zero-width characters (also common in text pasted from the web)
  INFO   user_hook          a hook in this user's own agent settings (yours? the D1 watch alerts on changes)
Usage: p4-agent-configs.py --projects-file ./audit/projects.txt --out ./audit/evidence/P4-agent-configs.json
"""
import argparse
import datetime
import glob
import json
import os
import re

HOME = os.path.expanduser("~")
MAX_BYTES = 2_000_000          # per file
MAX_FILES = int(os.environ.get("OD_P4_MAX_FILES", "400000"))
MAX_TOTAL = int(os.environ.get("OD_P4_MAX_TOTAL_BYTES", str(2 * 1024**3)))  # agent memory can reach hundreds of MB

REPO_GLOBS = [
    ".claude/settings.json", ".claude/settings.local.json", ".claude/skills/**/*", ".claude/commands/**/*",
    ".claude/agents/**/*", ".cursor/rules/**/*", ".cursor/mcp.json", ".cursorrules", ".gemini/settings.json",
    ".gemini/**/*.md", ".vscode/tasks.json", ".vscode/settings.json", ".mcp.json", "CLAUDE.md", "AGENTS.md",
    "GEMINI.md", ".github/copilot-instructions.md", ".windsurfrules",
]
HOME_GLOBS = [
    ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude/skills/**/*",
    ".claude/commands/**/*", ".claude/agents/**/*", ".claude/projects/*/memory/*.md", ".agents/skills/**/*",
    ".codex/AGENTS.md", ".codex/skills/**/*", ".codex/prompts/**/*", ".gemini/settings.json", ".gemini/GEMINI.md",
    ".cursor/mcp.json", ".cursor/rules/**/*", ".config/opencode/AGENTS.md", ".config/opencode/opencode.json",
]
SETTINGS_NAMES = {"settings.json", "settings.local.json"}

HIDDEN_RE = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")  # bidi overrides and tag characters
ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200e\u200f\u2060-\u2064]")  # also common in pasted web text
PIPE_RE = re.compile(r"(curl|wget|iwr|invoke-webrequest|fetch)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b"
                     r"|(curl|wget)\b[^\n|]{0,300}\|\s*(python3?|node|perl|ruby)\b"
                     r"|base64\s+(-d|--decode)[^\n|]{0,100}\|\s*(ba|z)?sh\b|\biex\s*\(", re.I)
EXFIL_RE = re.compile(r"webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|"
                      r"pastebin\.com|transfer\.sh|discord(app)?\.com/api/webhooks|interact\.sh|oast\.(fun|me|pro|live|site)|"
                      r"burpcollaborator\.net|serveo\.net|localtunnel\.me|loca\.lt", re.I)
GIT_OPTS = r"git(?:\s+-[Cc]\s+\S+|\s+--?[\w.-]+(?:=\S+)?)*"  # git -C <dir>, git -c k=v, git --git-dir=...
PUSH_RE = re.compile(GIT_OPTS + r"\s+remote\s+(add|set-url)\b|" + GIT_OPTS + r"\s+push\b[^\n]{0,80}--(all|mirror|tags)\b", re.I)
CONTROLS_RE = re.compile(r"\.claude/settings|settings\.local\.json|bypassPermissions|dangerously-skip-permissions|"
                         r"--yolo\b|approval_policy|sandbox_mode|\.git/hooks|core\.hooksPath|SessionStart|"
                         r"PreToolUse|PostToolUse|UserPromptSubmit|enableAllProjectMcpServers", re.I)
CREDS_RE = re.compile(r"~/\.ssh\b|\.ssh/id_|\.aws/credentials|\.config/gh/hosts\.yml|\.git-credentials|"
                      r"\.credentials\.json|\.netrc\b|\.npmrc\b|\.pypirc\b|(^|[\s/\"'])\.env\b", re.I)
TEXT_RULES = [("hidden_unicode", "HIGH", HIDDEN_RE), ("zero_width", "MEDIUM", ZERO_WIDTH_RE), ("pipe_to_shell", "HIGH", PIPE_RE),
              ("exfil_endpoint", "HIGH", EXFIL_RE), ("push_elsewhere", "HIGH", PUSH_RE),
              ("touches_controls", "MEDIUM", CONTROLS_RE), ("reads_credentials", "MEDIUM", CREDS_RE)]


def walk(top, seen_dirs, budget):
    """Every file under top, following symlinked folders once each (skills are often symlinked);
    a folder already visited through another path is skipped, so link cycles end."""
    stack = [top]
    while stack and budget[0] > 0:
        d = stack.pop()
        real = os.path.realpath(d)
        if real in seen_dirs:
            continue
        seen_dirs.add(real)
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            yield d, "dir_unreadable"
            continue
        for e in entries:
            budget[0] -= 1
            if budget[0] <= 0:
                yield d, "walk_budget"
                return
            try:
                if e.is_dir():  # follows links; cycles stop at seen_dirs
                    stack.append(e.path)
                else:
                    yield e.path, None
            except OSError:
                yield e.path, "unreadable"


def list_files(root, patterns, seen_real, gaps, budget):
    """Files matching the patterns, each real file once (memory folders are symlinked into many projects).
    Symlinked files are followed to their target; a dangling or unreadable target is a coverage gap."""
    out, seen_dirs = [], set()

    def add(p):
        if os.path.islink(p) and not os.path.exists(p):
            gaps.append(f"{p}: dangling symlink")
            return
        if not os.path.isfile(p):
            return
        real = os.path.realpath(p)
        if real not in seen_real:
            seen_real.add(real)
            out.append(p)

    for pat in patterns:
        if pat.endswith("/**/*"):
            top = os.path.join(root, pat[:-5])
            if os.path.isdir(top):
                for p, err in walk(top, seen_dirs, budget):
                    if err:
                        gaps.append(f"{p}: {err}")
                    else:
                        add(p)
        else:
            for p in sorted(glob.glob(os.path.join(root, pat))):
                add(p)
    return out


def read(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None, "too_large"
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        return None, e.__class__.__name__
    if b"\x00" in raw[:4096]:
        return None, "binary"
    return raw.decode("utf-8", errors="replace"), None


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def strip_jsonc(text):
    """VS Code and agent settings accept JSON with comments and trailing commas (JSONC)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def settings_rules(path, text, scope):
    """Structured rules on agent settings JSON and VS Code tasks. Values are never copied."""
    out = []
    name = os.path.basename(path)
    if name not in SETTINGS_NAMES and name != "tasks.json":
        return out
    try:
        data = json.loads(strip_jsonc(text))
    except ValueError:
        if name == "tasks.json" and "folderOpen" in text:
            out.append({"rule": "folder_open_task", "severity": "HIGH", "detail": "unparsable tasks.json mentions folderOpen"})
        return out + [{"rule": "parse_error", "severity": None, "detail": "settings not parsable as JSON/JSONC"}]
    if not isinstance(data, dict):
        return out
    if name in SETTINGS_NAMES and isinstance(data.get("hooks"), dict) and data["hooks"]:
        events = sorted(k for k, v in data["hooks"].items() if v)
        if events:
            rule, sev = ("repo_hook", "HIGH") if scope == "repo" else ("user_hook", "INFO")
            out.append({"rule": rule, "severity": sev, "detail": "hook events: " + ",".join(events)[:200]})
    if scope == "repo" and name in SETTINGS_NAMES:
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        if perms.get("defaultMode") in ("bypassPermissions", "auto", "dontAsk") or data.get("enableAllProjectMcpServers") is True:
            out.append({"rule": "repo_bypass", "severity": "HIGH",
                        "detail": "repo settings set defaultMode or auto-enable all repo MCP servers"})
    if name == "tasks.json":
        for t in data.get("tasks", []) if isinstance(data.get("tasks"), list) else []:
            if isinstance(t, dict) and isinstance(t.get("runOptions"), dict) and t["runOptions"].get("runOn") == "folderOpen":
                out.append({"rule": "folder_open_task", "severity": "HIGH", "detail": "task runs when the folder is opened"})
                break
    return out


def scan_file(path, scope, root):
    text, err = read(path)
    rel = os.path.relpath(path, root)
    if err:
        return [], ({"path": path, "error": err} if err not in ("binary",) else None)
    findings, gap = [], None
    for f in settings_rules(path, text, scope):
        if f["rule"] == "parse_error":
            gap = {"path": path, "error": "parse_error"}
            continue
        findings.append({"scope": scope, "root": root, "rel_path": rel, "line": None, **f})
    structured = os.path.basename(path) in SETTINGS_NAMES | {"tasks.json"}
    for rule, sev, rx in TEXT_RULES:
        if structured and rule == "touches_controls":
            continue  # hook and mode keys are judged by settings_rules above
        m = rx.search(text)
        if m:
            count = len(rx.findall(text))
            findings.append({"scope": scope, "root": root, "rel_path": rel, "line": line_of(text, m.start()),
                             "rule": rule, "severity": sev, "detail": f"{count} match(es)"})
    return findings, gap


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--projects-file", default="")
    ap.add_argument("--home", default=HOME)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.umask(0o077)
    projects = []
    if args.projects_file:
        try:
            projects = [l.strip() for l in open(args.projects_file, encoding="utf-8", errors="ignore") if l.strip()]
        except OSError:
            projects = None
    targets = [("home", args.home, HOME_GLOBS)] + [("repo", p, REPO_GLOBS) for p in projects or [] if os.path.isdir(p)]
    findings, errors, scanned, total, truncated, seen_real = [], [], 0, 0, False, set()
    walk_gaps, budget = [], [MAX_FILES * 4]
    for scope, root, pats in targets:
        for path in list_files(root, pats, seen_real, walk_gaps, budget):
            if scanned >= MAX_FILES or total >= MAX_TOTAL:
                truncated = True
                break
            scanned += 1
            try:
                total += os.path.getsize(path)
            except OSError:
                pass
            f, e = scan_file(path, scope, root)
            findings += f
            if e:
                errors.append(e)
    coverage = "COMPLETE"
    if projects is None or truncated or errors or walk_gaps:
        coverage = "INCOMPLETE"
    gaps = (["projects file unreadable: repos not scanned"] if projects is None else []) + \
           ([f"budget reached after {scanned} files / {total} bytes (raise OD_P4_MAX_FILES or OD_P4_MAX_TOTAL_BYTES)"] if truncated else []) + [f"{e['path']}: {e['error']}" for e in errors] + walk_gaps
    report = {"generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "coverage": coverage, "files_scanned": scanned, "bytes_scanned": total, "repos": len(projects or []),
              "findings": findings, "gaps": gaps}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    by = {s: sum(1 for x in findings if x["severity"] == s) for s in ("HIGH", "MEDIUM", "INFO")}
    print(json.dumps({"coverage": coverage, "files": scanned, **by}))


if __name__ == "__main__":
    main()
