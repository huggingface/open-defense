#!/usr/bin/env bash
# Open Defense at Home (D1): end-to-end hourly watch runner (collect -> diff -> notify).
# Intended to be called every hour by a systemd user timer (Linux) or launchd (macOS).
# Fail-closed: previous collections are purged first; a source that cannot be collected
# (no osqueryi, unreadable tailscale/persistence, stale snapshot) raises monitoring_failed.
# First run after the audit: ./tools/d1-run.sh --init-baseline
# Configure NOTIFY_URL (e.g. self-hosted ntfy endpoint) or NOTIFY_CMD (e.g. local mail)
# in ./audit/env.sh, then verify delivery once with:
#   ./tools/d1-run.sh --test-alert
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

[ -f ./audit/env.sh ] && source ./audit/env.sh
OSQUERYI="${OSQUERYI:-$ROOT_DIR/bin/osqueryi}"

NOTIFY_ARGS=()
[ -n "${NOTIFY_URL:-}" ] && NOTIFY_ARGS+=(--notify-url "$NOTIFY_URL")
[ -n "${NOTIFY_CMD:-}" ] && NOTIFY_ARGS+=(--notify-cmd "$NOTIFY_CMD")

if [ "${1:-}" = "--test-alert" ]; then
  if [ "${#NOTIFY_ARGS[@]}" -eq 0 ]; then
    echo "ERROR: set NOTIFY_URL or NOTIFY_CMD in ./audit/env.sh before running --test-alert" >&2
    exit 2
  fi
  python3 -B ./tools/d1-watch.py --test-alert "${NOTIFY_ARGS[@]}" --out ./audit/evidence/D1-test-alert.json
  exit $?
fi

mkdir -p ./audit/raw ./audit/evidence
chmod 700 ./audit ./audit/raw ./audit/evidence

# 0. Purge previous collections so a failed collector can never reuse an old file
rm -f ./audit/raw/D1-ssh.log ./audit/raw/D1-listeners.json ./audit/raw/D1-tailscale.json \
      ./audit/raw/D1-persistence.json ./audit/evidence/D1-macos-summary.txt \
      ./audit/evidence/D2-canary-check.json ./audit/d1-current.json ./audit/d1-events.json

# 1. Collect recent auth logs (Linux journalctl -o short-iso or macOS log show --style iso)
if command -v journalctl >/dev/null 2>&1; then
  journalctl -o short-iso -u ssh -u sshd --since "75 minutes ago" --no-pager > ./audit/raw/D1-ssh.log 2>&1 || true
fi
if command -v log >/dev/null 2>&1; then
  log show --style iso --last 75m --predicate 'eventMessage CONTAINS "sshd" OR process == "sudo"' 2>/dev/null | tail -n 100 > ./audit/evidence/D1-macos-summary.txt || true
fi

# 2. Check D2 canaries if configured (exit 2 on tamper is expected and captured in JSON)
if [ -f ./audit/canaries.json ]; then
  python3 -B ./tools/d2-canary.py check --registry ./audit/canaries.json --out ./audit/evidence/D2-canary-check.json || true
fi

# 3. Build fresh snapshot (listeners + tailnet peers)
if [ -x "$OSQUERYI" ]; then
  "$OSQUERYI" --json "SELECT pid, address, port, protocol FROM listening_ports;" > ./audit/raw/D1-listeners.json \
    || rm -f ./audit/raw/D1-listeners.json
else
  echo "WARN: osqueryi not found at $OSQUERYI; ports not collected (monitoring_failed)" >&2
fi
TS=$(command -v tailscale 2>/dev/null || { [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && echo /Applications/Tailscale.app/Contents/MacOS/Tailscale; } || true)
if [ -n "$TS" ]; then
  "$TS" status --json > ./audit/raw/D1-tailscale.json 2>/dev/null || true
fi
python3 -B ./tools/p1-persistence.py --out-json ./audit/raw/D1-persistence.json --out-tsv ./audit/raw/D1-persistence.tsv \
  || rm -f ./audit/raw/D1-persistence.json
python3 -B ./tools/d1-watch.py --make-snapshot \
  --ports-json ./audit/raw/D1-listeners.json \
  --tailscale-json ./audit/raw/D1-tailscale.json \
  --persistence-json ./audit/raw/D1-persistence.json \
  --out ./audit/d1-current.json

if [ "${1:-}" = "--init-baseline" ]; then
  cp ./audit/d1-current.json ./audit/d1-baseline.json && chmod 600 ./audit/d1-baseline.json
  echo "Baseline written to ./audit/d1-baseline.json (review it: only do this on a machine you trust now)."
  exit 0
fi

# 4. Collect auth + canary events into d1-events.json
python3 -B ./tools/d1-watch.py --collect-events \
  --ssh-log ./audit/raw/D1-ssh.log \
  --macos-log ./audit/evidence/D1-macos-summary.txt \
  --canary-json ./audit/evidence/D2-canary-check.json \
  --out ./audit/d1-events.json

# 5. Diff against P1 baseline and notify if wake_human=true (exit 2=alert, 0=clean, 3=notify failed)
if [ ! -f ./audit/d1-baseline.json ]; then
  echo "ERROR: ./audit/d1-baseline.json missing; initialize baseline from P1 first." >&2
  exit 1
fi
python3 -B ./tools/d1-watch.py \
  --baseline ./audit/d1-baseline.json \
  --current ./audit/d1-current.json \
  --events ./audit/d1-events.json \
  "${NOTIFY_ARGS[@]}" \
  --out ./audit/evidence/D1-watch.json
