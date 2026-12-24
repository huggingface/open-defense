#!/usr/bin/env python3
"""P2.5 agent and IDE local stores: SQLite databases (incl. WAL) and local settings files.

Gitleaks does not read SQLite pages, so secrets pasted into Cursor/VS Code chats or
agent tools stay invisible in `state.vscdb` and similar databases. This script:
  1. finds agent/IDE SQLite stores under $HOME (size-capped),
  2. copies each database with its -wal/-shm files into ./audit/raw/P2-stores/ (the
     original is only read), opens the copy so the WAL is applied, and dumps every
     text/blob cell to a text file next to it, then deletes the copy,
  3. lists local settings files (settings.local.json, .mcp.json, agent configs),
and writes ./audit/raw/P2-stores-map.tsv (dump -> original path) and
./audit/raw/P2-stores-targets.txt (files for Gitleaks). Dumps stay in raw/ (0600) and
never enter model context; tools/p2-parse.py reports them by original path.
Never prints cell values.
"""
import glob
import os
import shutil
import sqlite3
import sys

HOME = os.path.expanduser("~")
RAW = "./audit/raw"
OUT = os.path.join(RAW, "P2-stores")
MAX_DB_BYTES = 200 * 1024 * 1024
MAX_CELL = 1_000_000
MAX_DUMP_TOTAL = 2 * 1024 * 1024 * 1024  # stop dumping past 2 GB of text, recorded as a gap

DB_GLOBS = [
    # VS Code family (Linux / macOS)
    ".config/{app}/User/globalStorage/*.vscdb", ".config/{app}/User/workspaceStorage/*/*.vscdb",
    "Library/Application Support/{app}/User/globalStorage/*.vscdb",
    "Library/Application Support/{app}/User/workspaceStorage/*/*.vscdb",
    # agent CLIs
    ".codex*/**/*.sqlite", ".codex*/**/*.db", ".claude/**/*.db", ".local/share/opencode/**/*.db",
    ".cursor/**/*.db", ".gemini/**/*.db", ".continue/**/*.db", ".continue/**/*.sqlite",
]
APPS = ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"]
SETTINGS_GLOBS = [
    ".claude/settings.json", ".claude/settings.local.json", ".claude.json", ".mcp.json",
    ".codex*/config.toml", ".cursor/mcp.json", ".gemini/settings.json", ".config/opencode/*.json",
    "*/.claude/settings.local.json", "*/*/.claude/settings.local.json", "*/*/*/.claude/settings.local.json",
    "*/.mcp.json", "*/*/.mcp.json", "*/*/*/.mcp.json", "*/.cursor/mcp.json", "*/*/.cursor/mcp.json",
]


def find(patterns):
    seen = []
    for pat in patterns:
        for app in (APPS if "{app}" in pat else [None]):
            p = pat.format(app=app) if app else pat
            for f in glob.glob(os.path.join(HOME, p), recursive=True):
                if os.path.isfile(f) and f not in seen:
                    seen.append(f)
    return sorted(seen)


def dump_db(src, idx, gaps, budget):
    work = os.path.join(OUT, f"db-{idx}")
    os.makedirs(work, mode=0o700, exist_ok=True)
    copy = os.path.join(work, "copy.db")
    try:
        shutil.copyfile(src, copy)
        for ext in ("-wal", "-shm"):
            if os.path.exists(src + ext):
                shutil.copyfile(src + ext, copy + ext)
        con = sqlite3.connect(copy)
        con.text_factory = lambda b: b.decode("utf-8", "ignore")
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        dump = os.path.join(OUT, f"db-{idx}.txt")
        truncated = [0]
        with open(dump, "w", encoding="utf-8") as out:
            for t in tables:
                try:
                    for row in con.execute(f'SELECT * FROM "{t}"'):
                        for cell in row:
                            if isinstance(cell, bytes):
                                cell = cell.decode("utf-8", "ignore")
                            if isinstance(cell, str) and cell:
                                if len(cell) > MAX_CELL:
                                    truncated[0] += 1
                                if budget[0] <= 0:
                                    raise MemoryError("dump budget exhausted")
                                chunk = cell[:MAX_CELL].replace("\r", " ") + "\n"
                                budget[0] -= len(chunk)
                                out.write(chunk)
                except sqlite3.Error:
                    gaps.append(f"sqlite_table_unreadable db={src} table={t}")
        con.close()
        if truncated[0]:
            gaps.append(f"sqlite_cells_truncated db={src} cells={truncated[0]} max_chars={MAX_CELL}")
        return dump
    except MemoryError:
        gaps.append(f"sqlite_dump_budget_exhausted db={src} (later databases not dumped)")
        return dump if os.path.exists(dump) else None
    except (OSError, sqlite3.Error) as e:
        gaps.append(f"sqlite_unreadable db={src} error={e.__class__.__name__}")
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    os.umask(0o077)
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT, mode=0o700)
    gaps = []
    rows = []
    budget = [MAX_DUMP_TOTAL]
    for i, db in enumerate(find(DB_GLOBS), 1):
        wal = db + "-wal"
        size = os.path.getsize(db) + (os.path.getsize(wal) if os.path.exists(wal) else 0)
        if size > MAX_DB_BYTES:
            gaps.append(f"sqlite_skipped_over_200mb db={db} (database + WAL)")
            continue
        if budget[0] <= 0:
            gaps.append(f"sqlite_not_dumped_budget db={db}")
            continue
        d = dump_db(db, i, gaps, budget)
        if d:
            rows.append((d, db))
    settings = find(SETTINGS_GLOBS)
    with open(os.path.join(RAW, "P2-stores-map.tsv"), "w") as f:
        for d, db in rows:
            f.write(f"{os.path.abspath(d)}\t{db}\n")
    with open(os.path.join(RAW, "P2-stores-targets.txt"), "w") as f:
        for s in settings:
            f.write(s + "\n")
    with open("./audit/evidence/P2-stores.txt", "w") as f:
        f.write(f"sqlite_dumped={len(rows)} settings_files={len(settings)} gaps={len(gaps)}\n")
        for _, db in rows:
            f.write(f"SQLITE {db}\n")
        for s in settings:
            f.write(f"SETTINGS {s}\n")
    if gaps:
        with open("./audit/evidence/P2-coverage-gaps.txt", "a") as f:
            f.write("\n".join(gaps) + "\n")
    print(f"P2_STORES sqlite_dumped={len(rows)} settings_files={len(settings)} gaps={len(gaps)}", file=sys.stderr)


if __name__ == "__main__":
    main()
