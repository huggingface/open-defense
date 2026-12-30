#!/bin/bash
# Wrapper for Open Defense at Home Pass 1 & Pass 2 commands.
# Sets umask 077, sources ./audit/env.sh if present, exports pinned tool paths,
# and logs every run to ./audit/commands.log.
# Usage: ./tools/run-logged.sh '<command string>'
umask 077
AUDIT_ROOT="${AUDIT_ROOT:-$PWD}"
BIN_DIR="${BIN_DIR:-$AUDIT_ROOT/bin}"
TOOLS_DIR="${TOOLS_DIR:-$AUDIT_ROOT/tools}"

export AUDIT_ROOT BIN_DIR TOOLS_DIR
export OSQUERYI="${OSQUERYI:-$BIN_DIR/osqueryi}"
export GITLEAKS="${GITLEAKS:-$BIN_DIR/gitleaks}"
export OSV_SCANNER="${OSV_SCANNER:-$BIN_DIR/osv-scanner}"
export JQ="${JQ:-$BIN_DIR/jq}"
export SEMGREP="${SEMGREP:-$BIN_DIR/semgrep-venv/bin/semgrep}"
export OSV_DB="${OSV_DB:-$AUDIT_ROOT/osv-db}"
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$OSV_DB"
export RULES="${RULES:-$TOOLS_DIR/rules.yml}"
export LOCAL_MODEL_URL="${LOCAL_MODEL_URL:-http://127.0.0.1:8081}"

[ -f "$AUDIT_ROOT/audit/env.sh" ] && . "$AUDIT_ROOT/audit/env.sh"

mkdir -p "$AUDIT_ROOT/audit" && chmod 700 "$AUDIT_ROOT/audit"
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
nice -n 10 bash -c "$1"
rc=$?
printf '%s | exit=%s | %s\n' "$ts" "$rc" "$(printf '%s' "$1" | tr '\n' ' ')" >> "$AUDIT_ROOT/audit/commands.log"
exit $rc
