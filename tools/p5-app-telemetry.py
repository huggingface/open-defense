#!/usr/bin/env python3
"""P5.7 AI app telemetry: known device-fingerprinting / anti-fraud SDKs and product telemetry in installed AI
desktop apps, IDE extensions and AI CLIs. Read-only, zero network, no root, stdlib only.

What it reads (bounded paths only, symlinks escaping a target are refused and listed):
  - App bundles: macOS /Applications and ~/Applications (Claude, ChatGPT, Cursor, Windsurf, Antigravity,
    LM Studio, Jan, Ollama, Raycast, Zed, Visual Studio Code, Perplexity); Linux /opt, /usr/share, /usr/lib,
    ~/.local/opt and Flatpak app folders. Electron `app.asar` archives are read in Python (Pickle header +
    JSON index); their .js/.mjs/.cjs/.html/.json files are streamed in chunks and matched against the
    marker catalog (tools/telemetry-markers.json). Matches are reported as `app.asar::<internal path>`.
  - AI extensions in ~/.vscode/extensions, ~/.vscode-server/extensions, ~/.cursor/extensions,
    ~/.windsurf/extensions, ~/.antigravity/extensions.
  - AI CLIs found on PATH (shutil.which + realpath), limited to the package folder (or the binary itself).
  - Electron HTTP caches of these apps (Chromium Simple Cache, `<user data>/Cache/Cache_Data/*_0`): ONLY the
    URL key that follows the fixed 24-byte header (magic, version, key_length, key_hash checked with
    SuperFastHash). Bodies and response headers are never read. Output keeps host + path class only
    (never a full URL, never a query string).
  - Opt-out settings: DO_NOT_TRACK, DISABLE_TELEMETRY, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC,
    DISABLE_ERROR_REPORTING (environment and the "env" block of ~/.claude/settings.json), VS Code-family
    "telemetry.telemetryLevel". Values are reduced to set / not set.

Severity (strict, local evidence never goes above MEDIUM):
  - device-fingerprinting marker found only as text in the bundle: INFO "bundled (static match; network
    activity not proven)";
  - device-fingerprinting marker plus a concrete activation signal (a known file such as umber-finch.bin,
    or cache URL entries, i.e. requests that were sent): MEDIUM;
  - product telemetry (Statsig, Segment, PostHog, Amplitude, Mixpanel, Sentry): one aggregated INFO;
  - user-data folder of an app that is not installed: INFO leftover.
A local scan cannot prove what was sent or kept: run the app behind the logging egress proxy for that.
Caps: --max-archive-mb (default 200) per archive or folder, --budget seconds (default 30) overall: anything cut
is listed in `truncated` and the coverage is PARTIAL.

Usage:
  python3 -B ./tools/p5-app-telemetry.py --out ./audit/evidence/P5-app-telemetry.json
"""
import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TEXT_EXT = (".js", ".mjs", ".cjs", ".html", ".htm", ".json")
CHUNK = 1 << 20
MAX_LOOSE_FILE = 50 << 20
MAX_CLI_BINARY = 1 << 30  # single-file CLIs (Bun/Rust/Go builds) can exceed the archive cap; they may embed JS, so read them whole
MAX_WALK_ENTRIES = 200000
MAX_CACHE_ENTRIES = 100000
MAX_KEY = 65536
MAX_ASAR_HEADER = 64 << 20
SIMPLE_MAGIC = 0xFCFB6D1BA7725C30
SIMPLE_VERSION = 5
SIMPLE_HEADER = 24  # sizeof(SimpleFileHeader): uint64 magic, uint32 version, key_length, key_hash (+4 padding)
MAX_WHERE = 5

# name, macOS bundles, Linux folders (relative to the system root, or ~/ for the home), Linux binaries, Flatpak id
# keywords, user-data folder names (macOS ~/Library/Application Support/<n>, Linux ~/.config/<n>).
APPS = [
    ("Claude Desktop", ["Claude.app"], ["/opt/Claude", "/usr/lib/claude-desktop", "/usr/share/claude-desktop", "~/.local/opt/Claude"],
     ["claude-desktop"], ["claude"], ["Claude"]),
    ("ChatGPT", ["ChatGPT.app"], [], [], ["chatgpt"], ["ChatGPT"]),
    ("Cursor", ["Cursor.app"], ["/opt/Cursor", "/opt/cursor", "/usr/share/cursor", "~/.local/opt/cursor"], ["cursor"], ["cursor"], ["Cursor"]),
    ("Windsurf", ["Windsurf.app"], ["/opt/Windsurf", "/usr/share/windsurf", "~/.local/opt/windsurf"], ["windsurf"], ["windsurf"], ["Windsurf"]),
    ("Antigravity", ["Antigravity.app"], ["/opt/Antigravity", "/usr/share/antigravity", "~/.local/opt/antigravity"], ["antigravity"],
     ["antigravity"], ["Antigravity"]),
    ("LM Studio", ["LM Studio.app"], ["/opt/LM Studio", "/opt/lm-studio", "~/.local/opt/lm-studio"], ["lm-studio"], ["lmstudio"], ["LM Studio"]),
    ("Jan", ["Jan.app"], ["/opt/Jan", "/usr/lib/jan", "~/.local/opt/jan"], ["jan"], ["jan.jan"], ["Jan"]),
    ("Ollama", ["Ollama.app"], [], ["ollama"], [], ["Ollama"]),
    ("Raycast", ["Raycast.app"], [], [], [], []),
    ("Zed", ["Zed.app"], ["~/.local/zed.app", "/opt/zed"], ["zed"], ["dev.zed.zed"], []),
    ("Visual Studio Code", ["Visual Studio Code.app"], ["/usr/share/code", "/opt/visual-studio-code", "/snap/code/current/usr/share/code"],
     ["code"], ["com.visualstudio.code"], ["Code"]),
    ("Perplexity", ["Perplexity.app"], [], [], ["perplexity"], ["Perplexity"]),
]
# VS Code-family settings.json locations (user-data folder name -> app name) for telemetry.telemetryLevel.
VSCODE_FAMILY = {"Code": "Visual Studio Code", "Cursor": "Cursor", "Windsurf": "Windsurf", "Antigravity": "Antigravity"}
EXT_DIRS = ["~/.vscode/extensions", "~/.vscode-server/extensions", "~/.cursor/extensions", "~/.windsurf/extensions",
            "~/.antigravity/extensions"]
AI_EXT_PREFIXES = ("anthropic.", "openai.", "github.copilot", "continue.continue", "saoudrizwan.claude-dev", "rooveterinaryinc.",
                   "codeium.", "sourcegraph.", "google.geminicodeassist", "amazonwebservices.amazon-q", "kilocode.", "tabnine.",
                   "supermaven.", "cline.", "windsurf.")
AI_CLIS = ["claude", "codex", "gemini", "opencode", "aider", "goose", "cursor-agent", "copilot", "qwen", "amp", "crush", "ollama"]
OPTOUT_ENV = ["DO_NOT_TRACK", "DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_ERROR_REPORTING"]
# Paths a CLI's package folder must never be widened to.
BROAD_DIRS = {"/", "/usr", "/usr/local", "/usr/lib", "/usr/bin", "/usr/local/bin", "/usr/local/lib", "/opt", "/opt/homebrew",
              "/opt/homebrew/bin", "/opt/homebrew/lib", "/usr/lib/node_modules", "/usr/local/lib/node_modules"}


# --------------------------------------------------------------------------- helpers

def detect_platform():
    p = os.environ.get("OD_PLATFORM") or platform.system()
    return {"Linux": "linux", "Darwin": "macos"}.get(p, p.lower())


def utc_date(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


class Ctx:
    def __init__(self, home, root, plat, budget, max_archive, path_env):
        self.home, self.root, self.plat = home, root, plat
        self.deadline = time.monotonic() + budget
        self.max_archive = max_archive
        self.path_env = path_env
        self.truncated, self.refused, self.gaps = [], [], []
        self.candidates = {}

    def out_of_time(self):
        return time.monotonic() > self.deadline

    def disp(self, p):
        if self.root and (p == self.root or p.startswith(self.root + os.sep)):
            p = p[len(self.root):] or "/"
        h = self.home.rstrip(os.sep)
        if p == h or p.startswith(h + os.sep):
            return "~" + p[len(h):]
        return p

    def sys_path(self, p):
        if p.startswith("~/"):
            return os.path.join(self.home, p[2:])
        return os.path.join(self.root, p.lstrip("/")) if self.root else p


def inside(path, root):
    rp, rr = os.path.realpath(path), os.path.realpath(root)
    return rp == rr or rp.startswith(rr.rstrip(os.sep) + os.sep)


def superfasthash(data):
    """Chromium base::PersistentHash (Paul Hsieh's SuperFastHash), used for the Simple Cache key_hash."""
    m = 0xFFFFFFFF
    n = len(data)
    if n == 0:
        return 0
    h, rem, i = n, n & 3, 0

    def g(j):
        return data[j] | (data[j + 1] << 8)

    def sc(b):
        return b - 256 if b > 127 else b
    for _ in range(n >> 2):
        h = (h + g(i)) & m
        tmp = ((g(i + 2) << 11) ^ h) & m
        h = ((h << 16) ^ tmp) & m
        i += 4
        h = (h + (h >> 11)) & m
    if rem == 3:
        h = (h + g(i)) & m
        h ^= (h << 16) & m
        h ^= (sc(data[i + 2]) << 18) & m
        h = (h + (h >> 11)) & m
    elif rem == 2:
        h = (h + g(i)) & m
        h ^= (h << 11) & m
        h = (h + (h >> 17)) & m
    elif rem == 1:
        h = (h + sc(data[i])) & m
        h ^= (h << 10) & m
        h = (h + (h >> 1)) & m
    h ^= (h << 3) & m
    h = (h + (h >> 5)) & m
    h ^= (h << 4) & m
    h = (h + (h >> 17)) & m
    h ^= (h << 25) & m
    h = (h + (h >> 6)) & m
    return h


def simple_entry_name(key):
    """File name stem of a Simple Cache entry: first 8 bytes of SHA-1(key), as a little-endian uint64 in hex."""
    return hashlib.sha1(key).digest()[:8][::-1].hex()


# --------------------------------------------------------------------------- catalog

def load_catalog(path):
    with open(path, encoding="utf-8") as f:
        cat = json.load(f)
    if not isinstance(cat.get("markers"), list) or not cat["markers"]:
        raise ValueError("no markers")
    seen = set()
    for mk in cat["markers"]:
        for k in ("id", "family", "kind", "tier", "patterns", "source", "verified_date"):
            if not mk.get(k):
                raise ValueError(f"marker {mk.get('id')!r}: missing {k}")
        if mk["kind"] not in ("bundle_string", "file_name", "cache_url", "app_version_range"):
            raise ValueError(f"marker {mk['id']}: bad kind {mk['kind']}")
        if mk["tier"] not in ("device_fingerprinting", "product_telemetry"):
            raise ValueError(f"marker {mk['id']}: bad tier {mk['tier']}")
        if not str(mk["source"]).startswith("https://"):
            raise ValueError(f"marker {mk['id']}: source must be an https URL")
        if mk["id"] in seen:
            raise ValueError(f"duplicate marker {mk['id']}")
        seen.add(mk["id"])
    return cat


class Matcher:
    """Byte-string search for bundle_string markers (+ unverified candidates, recorded apart)."""

    def __init__(self, cat):
        self.pats = []  # (bytes, marker_id or None, candidate_id or None, case_insensitive)
        for mk in cat["markers"]:
            if mk["kind"] == "bundle_string":
                ci = bool(mk.get("case_insensitive"))
                for p in mk["patterns"]:
                    self.pats.append((p.lower().encode() if ci else p.encode(), mk["id"], None, ci))
        for c in cat.get("unverified_candidates", []) or []:
            for p in c.get("patterns", []):
                self.pats.append((p.encode(), None, c["id"], False))
        self.any_ci = any(ci for *_, ci in self.pats)
        self.overlap = max((len(p) for p, *_ in self.pats), default=1) - 1
        self.names = {}
        for mk in cat["markers"]:
            if mk["kind"] == "file_name":
                for p in mk["patterns"]:
                    self.names[p] = mk["id"]

    def stream(self, read, limit):
        """Search a stream; returns (set of (marker_id, cand_id, pattern), bytes read, truncated)."""
        found, tail, total = set(), b"", 0
        while True:
            want = min(CHUNK, limit - total)
            if want <= 0:
                return found, total, bool(read(1))  # cut only if data remains past the limit
            buf = read(want)
            if not buf:
                return found, total, False
            total += len(buf)
            data = tail + buf
            low = data.lower() if self.any_ci else None
            for p, mid, cid, ci in self.pats:
                if (mid, cid, p) not in found and (low if ci else data).find(p) >= 0:
                    found.add((mid, cid, p))
            tail = data[-self.overlap:] if self.overlap else b""


# --------------------------------------------------------------------------- asar

class AsarError(Exception):
    pass


def asar_index(f, fsize):
    """(data_offset, files) of an Electron asar archive. files: [(internal path, entry dict)]."""
    head = f.read(16)
    if len(head) < 16:
        raise AsarError("file shorter than the asar header")
    size_payload, header_size, header_payload, json_len = struct.unpack("<IIII", head)
    if size_payload != 4 or header_size < 8 or header_size > MAX_ASAR_HEADER or 8 + header_size > fsize:
        raise AsarError("not an asar Pickle header")
    if header_payload != header_size - 4 or json_len + 8 > header_size:
        raise AsarError("inconsistent asar header sizes")
    try:
        index = json.loads(f.read(json_len).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AsarError("asar JSON index unreadable")
    if not isinstance(index, dict) or not isinstance(index.get("files"), dict):
        raise AsarError("asar index has no files")
    out = []

    def walk(node, prefix):
        for name, e in node.items():
            if len(out) >= MAX_WALK_ENTRIES or not isinstance(e, dict):
                continue
            p = f"{prefix}{name}"
            if isinstance(e.get("files"), dict):
                walk(e["files"], p + "/")
            elif "link" in e:
                continue
            else:
                out.append((p, e))
    walk(index["files"], "")
    return 8 + header_size, out


# --------------------------------------------------------------------------- scanning one target

class Target:
    def __init__(self, name, kind, path, root_dir):
        self.name, self.kind, self.path, self.root_dir = name, kind, path, root_dir
        self.version = None
        self.archives, self.files, self.bytes = 0, 0, 0
        self.hits = {}  # marker_id -> {"where": [...], "count": n}
        self.status = "ok"

    def hit(self, mid, where):
        h = self.hits.setdefault(mid, {"where": [], "count": 0})
        h["count"] += 1
        if len(h["where"]) < MAX_WHERE and where not in h["where"]:
            h["where"].append(where)


def record(ctx, tgt, found, where):
    for mid, cid, pat in found:
        if mid:
            tgt.hit(mid, where)
        else:
            c = ctx.candidates.setdefault(cid, {"count": 0, "where": [], "patterns": []})
            if pat.decode() not in c["patterns"]:
                c["patterns"].append(pat.decode())
            w = f"{tgt.name}: {where}"
            if w in c["where"] or c.get("_last") == w:
                continue
            c["count"] += 1  # files with at least one candidate pattern
            c["_last"] = w
            if len(c["where"]) < MAX_WHERE:
                c["where"].append(w)


def scan_asar(ctx, m, tgt, path):
    rel = os.path.relpath(path, tgt.root_dir)
    try:
        fsize = os.path.getsize(path)
        with open(path, "rb") as f:
            data_off, files = asar_index(f, fsize)
            tgt.archives += 1
            budget = ctx.max_archive
            for ipath, e in files:
                base = ipath.rsplit("/", 1)[-1]
                if base in m.names:
                    tgt.hit(m.names[base], f"{rel}::{ipath}")
                if not ipath.lower().endswith(TEXT_EXT):
                    continue
                if base == "package.json" and "/" not in ipath and not e.get("unpacked"):
                    try:
                        f.seek(data_off + int(e.get("offset", "0")))
                        pj = json.loads(f.read(min(int(e.get("size", 0)), 1 << 20)).decode("utf-8", "ignore"))
                        tgt.version = tgt.version or (str(pj.get("version")) if isinstance(pj, dict) and pj.get("version") else None)
                    except (ValueError, TypeError, OSError):
                        pass
                if ctx.out_of_time():
                    ctx.truncated.append(f"{tgt.name}: {ctx.disp(path)} (time budget)")
                    tgt.status = "partial"
                    return
                if budget <= 0:
                    ctx.truncated.append(f"{tgt.name}: {ctx.disp(path)} (over {ctx.max_archive >> 20} MB)")
                    tgt.status = "partial"
                    return
                if e.get("unpacked"):
                    up = os.path.join(path + ".unpacked", *ipath.split("/"))
                    if not inside(up, path + ".unpacked"):
                        ctx.refused.append(ctx.disp(up))
                        continue
                    if not os.path.isfile(up):
                        continue
                    with open(up, "rb") as uf:
                        found, n, cut = m.stream(uf.read, min(budget, MAX_LOOSE_FILE))
                    where = f"{rel}.unpacked/{ipath}"
                else:
                    try:
                        size, off = int(e.get("size", 0)), int(e.get("offset", "0"))
                    except (TypeError, ValueError):
                        ctx.gaps.append(f"{tgt.name}: {rel}::{ipath} has no valid offset")
                        tgt.status = "partial"
                        continue
                    if size < 0 or off < 0 or data_off + off + size > fsize:
                        ctx.gaps.append(f"{tgt.name}: {rel}::{ipath} points outside the archive")
                        tgt.status = "partial"
                        continue
                    f.seek(data_off + off)
                    left = [size]

                    def rd(k, f=f, left=left):
                        k = min(k, left[0])
                        if k <= 0:
                            return b""
                        b = f.read(k)
                        left[0] -= len(b)
                        return b
                    found, n, cut = m.stream(rd, min(budget, size))
                    cut = size > budget
                    where = f"{rel}::{ipath}"
                budget -= n
                tgt.files += 1
                tgt.bytes += n
                record(ctx, tgt, found, where)
                if cut:
                    ctx.truncated.append(f"{tgt.name}: {ctx.disp(path)} (over {ctx.max_archive >> 20} MB)")
                    tgt.status = "partial"
                    return
    except AsarError as exc:
        ctx.gaps.append(f"{tgt.name}: {ctx.disp(path)}: not_checked ({exc})")
        tgt.status = "partial"
    except OSError as exc:
        ctx.gaps.append(f"{tgt.name}: {ctx.disp(path)}: unreadable ({exc.__class__.__name__})")
        tgt.status = "partial"


def scan_file(ctx, m, tgt, path, rel, limit):
    try:
        with open(path, "rb") as f:
            found, n, cut = m.stream(f.read, limit)
    except OSError:
        ctx.gaps.append(f"{tgt.name}: {rel} unreadable")
        tgt.status = "partial"
        return 0, False
    tgt.files += 1
    tgt.bytes += n
    record(ctx, tgt, found, rel)
    return n, cut


def scan_dir(ctx, m, tgt, root, content=True):
    """Walk one target folder: file-name markers everywhere, content of asar archives and loose text files.
    Symlinks are never followed; one that points outside the target is refused and listed."""
    budget, entries = ctx.max_archive, 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                dirnames.remove(d)
                if not inside(full, root):
                    ctx.refused.append(ctx.disp(full))
        for name in filenames:
            entries += 1
            if entries > MAX_WALK_ENTRIES:
                ctx.truncated.append(f"{tgt.name}: {ctx.disp(root)} (more than {MAX_WALK_ENTRIES} entries)")
                tgt.status = "partial"
                return
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, tgt.root_dir)
            if os.path.islink(full):
                if not inside(full, root):
                    ctx.refused.append(ctx.disp(full))
                continue
            if name in m.names:
                tgt.hit(m.names[name], rel)
            if not content:
                continue
            if ctx.out_of_time():
                ctx.truncated.append(f"{tgt.name}: {ctx.disp(root)} (time budget)")
                tgt.status = "partial"
                return
            if name.endswith(".asar") and os.path.isfile(full):
                scan_asar(ctx, m, tgt, full)
                continue
            if ".asar.unpacked" in dirpath:
                continue  # read through the archive index
            if not name.lower().endswith(TEXT_EXT):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > MAX_LOOSE_FILE:
                ctx.truncated.append(f"{tgt.name}: {rel} (file over {MAX_LOOSE_FILE >> 20} MB)")
                tgt.status = "partial"
                continue
            if budget <= 0:
                ctx.truncated.append(f"{tgt.name}: {ctx.disp(root)} (over {ctx.max_archive >> 20} MB of files)")
                tgt.status = "partial"
                return
            n, _ = scan_file(ctx, m, tgt, full, rel, min(size, budget))
            budget -= n
            if name == "package.json" and dirpath in (tgt.root_dir, os.path.join(tgt.root_dir, "resources", "app")):
                try:
                    pj = json.load(open(full, encoding="utf-8"))
                    tgt.version = tgt.version or (str(pj["version"]) if isinstance(pj, dict) and pj.get("version") else None)
                except (OSError, ValueError, KeyError):
                    pass


# --------------------------------------------------------------------------- discovery

def mac_version(app):
    try:
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
            return str(plistlib.load(f).get("CFBundleShortVersionString") or "") or None
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None


def find_apps(ctx):
    """[(app name, install path)] of installed apps."""
    found = []
    for name, macs, linux_dirs, bins, flat_ids, _ud in APPS:
        if ctx.plat == "macos":
            for d in (ctx.sys_path("/Applications"), os.path.join(ctx.home, "Applications")):
                for b in macs:
                    p = os.path.join(d, b)
                    if os.path.isdir(p):
                        found.append((name, p))
        else:
            for d in linux_dirs:
                p = ctx.sys_path(d)
                if os.path.isdir(p):
                    found.append((name, p))
            for fl in (ctx.sys_path("/var/lib/flatpak/app"), os.path.join(ctx.home, ".local/share/flatpak/app")):
                try:
                    ids = os.listdir(fl)
                except OSError:
                    continue
                for i in ids:
                    if any(k in i.lower() for k in flat_ids):
                        p = os.path.join(fl, i, "current", "active", "files")
                        if os.path.isdir(p):
                            found.append((name, p))
    return found


def app_on_path(ctx, bins):
    return any(shutil.which(b, path=ctx.path_env) for b in bins)


def find_extensions(ctx):
    out = []
    for d in EXT_DIRS:
        p = ctx.sys_path(d)
        try:
            names = sorted(os.listdir(p))
        except OSError:
            continue
        for n in names:
            full = os.path.join(p, n)
            if os.path.isdir(full) and not os.path.islink(full) and n.lower().startswith(AI_EXT_PREFIXES):
                m = re.match(r"^(.*?)-(\d[\w.\-+]*)$", n)
                out.append((m.group(1) if m else n, m.group(2) if m else None, full))
    return out


def cli_package_dir(real):
    d = os.path.dirname(real)
    for _ in range(4):
        if d in BROAD_DIRS or not d or d == os.path.dirname(d):
            return None
        if os.path.isfile(os.path.join(d, "package.json")):
            return d
        d = os.path.dirname(d)
    return None


def find_clis(ctx):
    out, seen = [], set()
    for c in AI_CLIS:
        w = shutil.which(c, path=ctx.path_env)
        if not w:
            continue
        real = os.path.realpath(w)
        if real in seen or not os.path.isfile(real):
            continue
        seen.add(real)
        pkg = cli_package_dir(real)
        h = os.path.realpath(ctx.home)
        if pkg and os.path.realpath(pkg) in (h, os.path.dirname(h)):
            pkg = None
        out.append((c, real, pkg))
    return out


# --------------------------------------------------------------------------- HTTP cache (URL keys only)

def user_data_dirs(ctx, names):
    base = (os.path.join(ctx.home, "Library", "Application Support") if ctx.plat == "macos"
            else os.path.join(ctx.home, ".config"))
    return [os.path.join(base, n) for n in names if os.path.isdir(os.path.join(base, n)) and not os.path.islink(os.path.join(base, n))]


def cache_dirs(ud):
    out = []
    for c in (os.path.join(ud, "Cache", "Cache_Data"), os.path.join(ud, "Cache")):
        if os.path.isdir(c) and not os.path.islink(c):
            out.append(c)
            break
    parts = os.path.join(ud, "Partitions")
    try:
        for p in sorted(os.listdir(parts))[:50]:
            c = os.path.join(parts, p, "Cache", "Cache_Data")
            if os.path.isdir(c) and not os.path.islink(c):
                out.append(c)
    except OSError:
        pass
    return out


def read_simple_key(path):
    """URL key of one Simple Cache entry file, or (None, reason). Reads 24 + key_length bytes, never more."""
    try:
        with open(path, "rb") as f:
            head = f.read(SIMPLE_HEADER)
            if len(head) < SIMPLE_HEADER:
                return None, "short"
            magic, version, key_len, key_hash = struct.unpack("<QIII", head[:20])
            if magic != SIMPLE_MAGIC:
                return None, "magic"
            if version != SIMPLE_VERSION:
                return None, "version"
            if key_len == 0 or key_len > MAX_KEY:
                return None, "key_length"
            key = f.read(key_len)
    except OSError:
        return None, "unreadable"
    if len(key) != key_len:
        return None, "short"
    if superfasthash(key) != key_hash:
        return None, "key_hash"
    return key, None


URL_RE = re.compile(rb"https?://[^\s/?#]+[^\s?#]*")


def url_of_key(key):
    """(host, path) of the last URL in a cache key ('1/0/_dk_<site> <site> <url>' or '1/0/<url>'). Query dropped."""
    urls = URL_RE.findall(key)
    if not urls:
        return None, None
    u = urls[-1].decode("latin-1")
    rest = u.split("://", 1)[1]
    host, _, path = rest.partition("/")
    host = host.rsplit("@", 1)[-1].split(":")[0].lower()
    return host, "/" + path


def cache_patterns(cat):
    pats = []
    for mk in cat["markers"]:
        if mk["kind"] != "cache_url":
            continue
        for p in mk["patterns"]:
            host, _, path = p.partition("/")
            pats.append((host.lower(), "/" + path, mk["id"]))
    return pats


def match_cache(pats, host, path):
    for h, pfx, mid in pats:
        if (host == h or host.endswith("." + h)) and path.startswith(pfx):
            return mid, h, pfx
    return None, None, None


def scan_cache(ctx, pats, cdir):
    """{(marker_id, host, path_class): {"entries", "latest"}}, stats. Host is the catalog host (never a longer one)."""
    res, st = {}, {"entries": 0, "parsed": 0, "skipped": {}}
    try:
        names = os.listdir(cdir)
    except OSError:
        return None, {"error": "unreadable"}
    if "data_0" in names and "index" in names:
        return None, {"error": "blockfile cache format (not parsed)"}
    for n in names:
        if not n.endswith("_0") or not re.match(r"^[0-9a-f]{16}_0$", n):
            continue
        st["entries"] += 1
        if st["entries"] > MAX_CACHE_ENTRIES or ctx.out_of_time():
            ctx.truncated.append(f"{ctx.disp(cdir)} (cache: {'time budget' if ctx.out_of_time() else f'more than {MAX_CACHE_ENTRIES} entries'})")
            st["truncated"] = True
            break
        p = os.path.join(cdir, n)
        if os.path.islink(p):
            continue
        key, why = read_simple_key(p)
        if key is None:
            st["skipped"][why] = st["skipped"].get(why, 0) + 1
            continue
        st["parsed"] += 1
        host, path = url_of_key(key)
        del key
        if not host:
            continue
        mid, h, pfx = match_cache(pats, host, path)
        if not mid:
            continue
        try:
            mt = os.path.getmtime(p)
        except OSError:
            mt = 0
        e = res.setdefault((mid, h, pfx), {"entries": 0, "latest": 0})
        e["entries"] += 1
        e["latest"] = max(e["latest"], mt)
    return res, st


# --------------------------------------------------------------------------- opt-outs

def truthy(v):
    return str(v).strip().lower() not in ("", "0", "false", "no", "off")


def read_optouts(ctx, environ):
    env = {k: truthy(environ[k]) for k in OPTOUT_ENV if k in environ}
    cc = {}
    p = os.path.join(ctx.home, ".claude", "settings.json")
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        block = data.get("env") if isinstance(data, dict) else None
        if isinstance(block, dict):
            cc = {k: truthy(block[k]) for k in OPTOUT_ENV if k in block}
    except (OSError, ValueError):
        pass
    vs = {}
    base = (os.path.join(ctx.home, "Library", "Application Support") if ctx.plat == "macos" else os.path.join(ctx.home, ".config"))
    for ud, app in VSCODE_FAMILY.items():
        sp = os.path.join(base, ud, "User", "settings.json")
        try:
            with open(sp, encoding="utf-8", errors="ignore") as fh:
                txt = fh.read(2 << 20)
        except OSError:
            continue
        m = re.findall(r'"telemetry\.telemetryLevel"\s*:\s*"(\w+)"', txt)
        vs[app] = m[-1] if m else "unset"
    return {"environment": env, "claude_code_settings_env": cc, "vscode_telemetry_level": vs}


# --------------------------------------------------------------------------- items

def build_items(cat, targets, cache_hits, leftovers, optouts, coverage):
    mk = {m["id"]: m for m in cat["markers"]}
    fam = cat.get("families", {})
    label = lambda f: (fam.get(f) or {}).get("label", f)
    note = "A local scan cannot prove what was sent or kept: to see which hosts an app contacts, run it behind the logging egress proxy (tools/egress-proxy.py)."
    apps = {}  # app -> {"static": {family: [(pattern info)]}, "files": {family: [...]}, "cache": {family: [...]}, "telemetry": set}
    for t in targets:
        a = apps.setdefault(t.name, {"static": {}, "files": {}, "cache": {}, "telemetry": set(), "version": t.version})
        a["version"] = a["version"] or t.version
        for mid, h in t.hits.items():
            m = mk[mid]
            if m["tier"] == "product_telemetry":
                a["telemetry"].add(m["vendor"])
            elif m["kind"] == "file_name":
                a["files"].setdefault(m["family"], []).extend(h["where"])
            else:
                a["static"].setdefault(m["family"], []).extend(h["where"])
        for m in cat["markers"]:
            if m["kind"] == "app_version_range" and t.version:
                for spec in m["patterns"]:
                    if isinstance(spec, dict) and spec.get("app") == t.name and t.version in spec.get("versions", []):
                        a["static"].setdefault(m["family"], []).append(f"version {t.version} (named by {m['source']})")
    for app, rows in cache_hits.items():
        a = apps.setdefault(app, {"static": {}, "files": {}, "cache": {}, "telemetry": set(), "version": None})
        for r in rows:
            m = mk[r["marker"]]
            if m["tier"] == "product_telemetry":
                a["telemetry"].add(f"{r['host']} (HTTP cache)")
            else:
                a["cache"].setdefault(m["family"], []).append(r)
    act, act_apps, stat, stat_apps, tel = [], [], [], [], []
    for app in sorted(apps):
        a = apps[app]
        fams = set(a["files"]) | set(a["cache"])
        parts = []
        for f in sorted(fams):
            if f in a["cache"]:
                rows = a["cache"][f]
                n = sum(r["entries"] for r in rows)
                latest = max(r["latest"] for r in rows)
                where = ", ".join(f"{r['host']}{r['path_class']} ({r['entries']})" for r in rows[:4])
                parts.append(f"requests to {label(f)} found in {app}'s HTTP cache: {n} {'entry' if n == 1 else 'entries'}, latest {latest} ({where})")
            if f in a["files"]:
                parts.append(f"{label(f)}: file {', '.join(sorted(set(a['files'][f]))[:3])} present in {app}")
        if parts:
            act.append("; ".join(parts))
            act_apps.append(app)
        rest = sorted(set(a["static"]) - fams)
        if rest:
            stat.append(f"{app}: " + "; ".join(f"{label(f)} in {', '.join(sorted(set(a['static'][f]))[:3])}" for f in rest))
            stat_apps.append(app)
        if a["telemetry"]:
            tel.append(f"{app}: {', '.join(sorted(a['telemetry']))}")
    items = []
    nc = coverage == "NOT_CHECKED"
    if act:
        items.append({"check": "fingerprinting_activity", "rule": "fingerprinting_activity", "status": "finding", "severity": "MEDIUM",
                      "apps": act_apps, "detail": " | ".join(act[:4]) + ". " + note})
    else:
        items.append({"check": "fingerprinting_activity", "status": "not_checked" if nc else "ok",
                      "detail": "no device-fingerprinting file or cached request found" if not nc else "marker catalog unreadable"})
    if stat:
        items.append({"check": "fingerprinting_bundled", "rule": "fingerprinting_bundled", "status": "finding", "severity": "INFO",
                      "apps": stat_apps, "detail": "bundled (static match; network activity not proven): " + " | ".join(stat[:4])})
    else:
        items.append({"check": "fingerprinting_bundled", "status": "not_checked" if nc else "ok", "detail": "no bundled device-fingerprinting marker"})
    if tel:
        items.append({"check": "product_telemetry", "rule": "product_telemetry", "status": "finding", "severity": "INFO",
                      "apps": [t.split(":")[0] for t in tel], "detail": "product telemetry SDKs (usage analytics, feature flags, crash reports): " + " | ".join(tel[:6])})
    else:
        items.append({"check": "product_telemetry", "status": "not_checked" if nc else "ok", "detail": "no product telemetry SDK marker"})
    if leftovers:
        items.append({"check": "leftovers", "rule": "ai_app_leftover", "status": "finding", "severity": "INFO", "apps": [l["app"] for l in leftovers],
                      "paths": [l["path"] for l in leftovers],
                      "detail": "; ".join(f"leftover data from {l['app']} ({l['path']}, app not found at the usual install locations)" for l in leftovers[:6])})
    else:
        items.append({"check": "leftovers", "status": "ok", "detail": "no user-data folder of an uninstalled AI app"})
    # opt-outs: only for apps where product telemetry was seen and a machine-readable opt-out exists
    missing = []
    seen_tel = {t.split(":")[0] for t in tel}
    cc_on = any(optouts["claude_code_settings_env"].get(k) or optouts["environment"].get(k)
                for k in ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY"))
    if "claude" in seen_tel and not cc_on:
        missing.append("Claude Code: CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC not set (environment or ~/.claude/settings.json env)")
    for app in sorted(seen_tel):
        lvl = optouts["vscode_telemetry_level"].get(app)
        if app in VSCODE_FAMILY.values() and lvl != "off":
            missing.append(f"{app}: telemetry.telemetryLevel is {lvl or 'unset'} (not off)")
    set_list = [k for k, v in optouts["environment"].items() if v] + [f"~/.claude/settings.json env {k}" for k, v in optouts["claude_code_settings_env"].items() if v] \
        + [f"{a} telemetry.telemetryLevel=off" for a, v in optouts["vscode_telemetry_level"].items() if v == "off"]
    caveat = "an app opt-out may not stop an anti-fraud SDK"
    if missing:
        items.append({"check": "telemetry_optouts", "rule": "telemetry_optout_missing", "status": "finding", "severity": "INFO", "set": set_list,
                      "missing": missing, "detail": "opt-out not set: " + "; ".join(missing) + (f"; set: {', '.join(set_list)}" if set_list else "") + f" ({caveat})"})
    else:
        items.append({"check": "telemetry_optouts", "status": "ok", "set": set_list,
                      "detail": (f"opt-outs set: {', '.join(set_list)}" if set_list else "no known opt-out applies to the apps found") + f" ({caveat})"})
    return items


# --------------------------------------------------------------------------- main

def collect(ctx, cat, environ):
    m = Matcher(cat)
    pats = cache_patterns(cat)
    targets = []
    installed = find_apps(ctx)
    installed_names = {n for n, _ in installed}
    # 1. HTTP caches and leftovers first (cheap, strongest evidence)
    cache_hits, caches_read, leftovers = {}, [], []
    for name, _macs, _ld, bins, _fl, uds in APPS:
        for ud in user_data_dirs(ctx, uds):
            try:
                nonempty = bool(os.listdir(ud))
            except OSError:
                nonempty = False
            if nonempty and name not in installed_names and not app_on_path(ctx, bins):
                leftovers.append({"app": name, "path": ctx.disp(ud)})
            ft = Target(name, "user_data", ctx.disp(ud), ud)
            if not ctx.out_of_time():
                scan_dir(ctx, m, ft, ud, content=False)  # file names only (umber-finch.bin), never contents
            if ft.hits:
                targets.append(ft)
            for cd in cache_dirs(ud):
                res, st = scan_cache(ctx, pats, cd)
                caches_read.append({"app": name, "path": ctx.disp(cd), **{k: v for k, v in st.items()}})
                if res is None:
                    ctx.gaps.append(f"{name}: {ctx.disp(cd)}: not_checked ({st.get('error')})")
                    continue
                if st.get("skipped", {}).get("key_hash") or st.get("skipped", {}).get("version"):
                    sk = st["skipped"]
                    ctx.gaps.append(f"{name}: {ctx.disp(cd)}: {sk.get('version', 0) + sk.get('key_hash', 0)} cache entr(ies) with an unknown header (not read)")
                for (mid, h, pfx), e in sorted(res.items()):
                    cache_hits.setdefault(name, []).append({"marker": mid, "host": h, "path_class": pfx, "entries": e["entries"],
                                                            "latest": utc_date(e["latest"]) if e["latest"] else "unknown", "cache": ctx.disp(cd)})
    # 2. bundles, extensions, CLIs
    for name, path in installed:
        real = os.path.realpath(path)
        t = Target(name, "app", ctx.disp(path), real)
        if ctx.plat == "macos":
            t.version = mac_version(real)
        targets.append(t)
    for ext, ver, path in find_extensions(ctx):
        t = Target(ext, "extension", ctx.disp(path), os.path.realpath(path))
        t.version = ver
        targets.append(t)
    for cli, real, pkg in find_clis(ctx):
        t = Target(cli, "cli", ctx.disp(pkg or real), pkg or os.path.dirname(real))
        t._file = None if pkg else real
        targets.append(t)
    for t in targets:
        if t.kind == "user_data":
            continue
        if ctx.out_of_time():
            ctx.truncated.append(f"{t.name}: {t.path} (time budget: not scanned)")
            t.status = "not_scanned"
            continue
        if t.kind == "cli" and getattr(t, "_file", None):
            f = t._file
            size = os.path.getsize(f)
            cap = max(ctx.max_archive, MAX_CLI_BINARY)
            _, cut = scan_file(ctx, m, t, f, os.path.basename(f), cap)
            if os.path.basename(f) in m.names:
                t.hit(m.names[os.path.basename(f)], os.path.basename(f))
            if cut or size > cap:
                ctx.truncated.append(f"{t.name}: {t.path} (over {cap >> 20} MB)")
                t.status = "partial"
        else:
            scan_dir(ctx, m, t, t.root_dir)
    return targets, cache_hits, caches_read, leftovers


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--catalog", default=os.path.join(HERE, "telemetry-markers.json"))
    ap.add_argument("--platform", default="", help="linux or macos (default: this host)")
    ap.add_argument("--budget", type=float, default=30.0, help="overall time budget in seconds")
    ap.add_argument("--max-archive-mb", type=int, default=200)
    ap.add_argument("--home", default="", help=argparse.SUPPRESS)
    ap.add_argument("--root", default=os.environ.get("OD_SYSTEM_ROOT", ""), help=argparse.SUPPRESS)
    ap.add_argument("--cli-path", default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    os.umask(0o077)
    plat = args.platform or detect_platform()
    home = os.path.abspath(args.home or os.path.expanduser("~"))
    ctx = Ctx(home, os.path.abspath(args.root) if args.root else "", plat, args.budget, args.max_archive_mb << 20,
              args.cli_path if args.cli_path is not None else os.environ.get("PATH", ""))
    res = {"check": "P5-app-telemetry", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "platform": plat,
           "network": "none (local files only; HTTP cache: URL keys only, never bodies or headers)",
           "limits": "static inspection of known bundles and cache URL keys; cannot prove what was sent or kept, "
                     "and cannot detect obfuscated, encrypted or unknown trackers"}
    try:
        cat = load_catalog(args.catalog)
    except (OSError, ValueError) as exc:
        res.update({"coverage": "NOT_CHECKED", "reason": f"marker catalog unreadable ({exc.__class__.__name__})", "items": [
            {"check": c, "status": "not_checked", "detail": "marker catalog unreadable"}
            for c in ("fingerprinting_activity", "fingerprinting_bundled", "product_telemetry")]})
        cat = None
    if cat is not None:
        targets, cache_hits, caches_read, leftovers = collect(ctx, cat, os.environ)
        optouts = read_optouts(ctx, os.environ)
        coverage = "PARTIAL" if (ctx.truncated or ctx.refused or ctx.gaps) else "COMPLETE"
        res.update({
            "catalog_version": cat.get("version"), "catalog_updated": cat.get("updated"), "coverage": coverage,
            "targets": [{"name": t.name, "kind": t.kind, "path": t.path, "version": t.version, "status": t.status,
                         "archives": t.archives, "files_scanned": t.files, "bytes_scanned": t.bytes,
                         "markers": {mid: h for mid, h in sorted(t.hits.items())}} for t in targets],
            "http_caches": caches_read, "cache_hits": cache_hits, "leftovers": leftovers, "optouts": optouts,
            "unverified_candidates_seen": [
                {"id": cid, "label": "unverified candidate, not a finding", "files": v["count"], "count": v["count"],
                 "patterns_seen": v["patterns"], "where": v["where"]}
                for cid, v in sorted(ctx.candidates.items())],
            "truncated": ctx.truncated[:50], "refused_symlinks": ctx.refused[:50], "gaps": ctx.gaps[:50],
            "items": build_items(cat, targets, cache_hits, leftovers, optouts, coverage)})
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
        f.write("\n")
    os.chmod(args.out, 0o600)
    print("P5_APP_TELEMETRY coverage=" + res["coverage"] + " " + " ".join(f"{i['check']}={i['status']}" for i in res["items"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
