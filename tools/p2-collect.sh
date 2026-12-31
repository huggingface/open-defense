#!/bin/bash
# P2.1-P2.4 collection, shared by agent-guide.md and tools/open-auditor.py.
# Fail-closed: stale reports are purged first; a scanner exit != 0 or a missing
# report after a scan is written to ./audit/evidence/P2-coverage-gaps.txt, which
# tools/p2-parse.py turns into coverage=INCOMPLETE. Never prints secret values.
# Requires: $GITLEAKS (pinned), optional $SCOPE_DIRS. Run from the audit root.
umask 077
set -u
RAW=./audit/raw
EV=./audit/evidence
GAPS="$EV/P2-coverage-gaps.txt"
mkdir -p "$RAW" "$EV"
rm -rf "$RAW"/P2-*.raw.json "$RAW/P2-repomap.tsv" "$RAW/P2-scan-dirs.txt" "$RAW/P2-stores" "$RAW/P2-stores-map.tsv" "$RAW/P2-stores-targets.txt"
: > "$GAPS"

stat_mode() { stat -c "%a" "$1" 2>/dev/null || stat -f "%Lp" "$1"; }

# gl <gitleaks-subcommand> <target> <report-name> [extra args...]
gl() {
  local sub="$1" target="$2" report="$RAW/$3"; shift 3
  if ! "${GITLEAKS:-gitleaks}" "$sub" "$target" --redact --exit-code 0 --no-banner "$@" \
      --report-format json --report-path "$report" >/dev/null 2>&1; then
    echo "gitleaks_${sub}_failed report=$(basename "$report") target=$target" >> "$GAPS"
  elif [ ! -s "$report" ]; then
    echo "gitleaks_${sub}_no_report report=$(basename "$report") target=$target" >> "$GAPS"
  fi
}

if [ ! -x "${GITLEAKS:-}" ] && ! command -v "${GITLEAKS:-gitleaks}" >/dev/null 2>&1; then
  echo "gitleaks_missing" >> "$GAPS"
fi
# The collection pipelines below need these; a missing one would silently empty a scan list.
for t in find grep sed awk sort stat dirname; do
  command -v "$t" >/dev/null 2>&1 || echo "tool_missing name=$t" >> "$GAPS"
done

# 2.1 Permissions on known private secret files
(find "$HOME/.ssh" "$HOME/.aws" "$HOME/.config/gh" -maxdepth 2 -type f ! -name "*.pub" ! -name "known_hosts*" ! -name "config" 2>/dev/null
 [ -f "$HOME/.cache/huggingface/token" ] && echo "$HOME/.cache/huggingface/token") | sort -u | while read -r f; do
  p=$(stat_mode "$f"); case "$p" in 600|400) ;; *) echo "PERM_FAIL perm=$p path=$f";; esac
done > "$EV/P2-perms.txt"

# 2.2 Plaintext credential files (paths and modes only)
find "$HOME" -maxdepth 5 \( -name ".env" -o -name ".env.*" -o -name "*.env" -o -name "*.token" -o -name "auth.json" -o -name "hosts.yml" -o -name "*.pem" -o -name "*.key" \) ! -name "*.example" ! -name "go.env" -type f 2>/dev/null | while read -r f; do
  echo "CRED_FILE perm=$(stat_mode "$f") path=$f"
done >> "$EV/P2-perms.txt"

# 2.3 Directories: $SCOPE_DIRS + parents of credential files (browser profiles, caches, .git skipped)
(for d in ${SCOPE_DIRS:-}; do [ -e "$d" ] && echo "$d"; done
 grep "^CRED_FILE " "$EV/P2-perms.txt" | sed "s/.*path=//" | while read -r f; do dirname "$f"; done) \
 | grep -Ev "(google-chrome|chromium|BraveSoftware|Mozilla|/\.git/)" | awk -v c="$HOME/.cache/" 'index($0, c) != 1' | sort -u > "$RAW/P2-scan-dirs.txt"
if [ ! -s "$RAW/P2-scan-dirs.txt" ]; then
  for d in ${SCOPE_DIRS:-}; do [ -e "$d" ] && { echo "scan_dir_list_empty (pipeline failed?)" >> "$GAPS"; break; }; done
fi
i=0; while read -r d; do [ -e "$d" ] || continue; i=$((i+1)); gl dir "$d" "P2-dir-${i}.raw.json" --max-target-megabytes 20; done < "$RAW/P2-scan-dirs.txt"

# 2.3b Git history of each project
: > "$RAW/P2-repomap.tsv"
if [ -f ./audit/projects.txt ]; then
  i=0; while read -r repo; do [ -d "$repo" ] || continue; i=$((i+1)); out="P2-git-${i}.raw.json"
    printf "%s\t%s\n" "$out" "$repo" >> "$RAW/P2-repomap.tsv"; gl git "$repo" "$out" --max-target-megabytes 20
  done < ./audit/projects.txt
else
  echo "projects_txt_missing (run P1 first)" >> "$GAPS"
fi

# 2.4 Shell histories and AI agent transcripts
for h in "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.local/share/fish/fish_history"; do
  [ -f "$h" ] && gl dir "$h" "P2-hist-$(basename "$h").raw.json"
done
for t in "$HOME/.claude/projects" "$HOME/.codex/sessions" "$HOME/.local/share/opencode" "$HOME/.cursor" "$HOME/.continue"; do
  [ -d "$t" ] && gl dir "$t" "P2-transcripts-$(basename "$t").raw.json" --max-target-megabytes 20
done
# 2.5 Agent/IDE local stores: SQLite databases (WAL applied on a copy) and local settings files
python3 -B "$(dirname "$0")/p2-agent-stores.py" || echo "agent_stores_collector_failed" >> "$GAPS"
if [ -d "$RAW/P2-stores" ] && ls "$RAW/P2-stores"/*.txt >/dev/null 2>&1; then
  gl dir "$RAW/P2-stores" "P2-stores-sqlite.raw.json"
fi
i=0; [ -f "$RAW/P2-stores-targets.txt" ] && while read -r s; do i=$((i+1)); gl dir "$s" "P2-settings-${i}.raw.json"; done < "$RAW/P2-stores-targets.txt"

find "$HOME/.claude/projects" "$HOME/.codex/sessions" "$HOME/.local/share/opencode" -type f -size +20M 2>/dev/null | wc -l | tr -d " " > "$EV/P2-skipped-over-20mb.txt"

echo "P2_COLLECT_DONE gaps=$(wc -l < "$GAPS" | tr -d " ")"
