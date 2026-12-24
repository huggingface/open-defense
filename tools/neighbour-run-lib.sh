# shellcheck shell=bash
# Open Defense T1 "the neighbour": shared launcher flow, sourced by neighbour-run-linux.sh and
# neighbour-run-macos.sh (each defines od_platform_check and od_build_wrapper, then calls od_main).
#
# Flow: parse args -> ./audit/raw/T1-<UTC>/ (0700) -> start the gateway (127.0.0.1) ->
# BLOCKING pre-test (neighbour-pretest.py; any FAIL = exit 3, the agent never starts) ->
# run the agent command inside the sandbox, in its own process group, with a per-run timeout ->
# stop ONLY the processes this script started (agent group, gateway, relay; never pkill) ->
# evidence: pretest.json, versions.json (pinned versions), run.json, gateway/gateway.jsonl,
# gateway/status.json, agent.stdout, agent.stderr, work/ (what the agent wrote).
#
# Options (shared):
#   --target HOST          allowed target (repeatable; IP and/or name of YOUR server)
#   --ports LIST           gateway port allowlist (default: open ports in ./audit/evidence/T1-reach.json)
#   --allow-path P         extra gateway path (repeatable; trailing * = prefix)
#   --model-port N         loopback port of the local model server (e.g. llama-server) the agent may use
#   --model-file F         model file to hash into versions.json
#   --expect-model-sha256 H / --expect-agent-version S   pins: the pre-test fails on a mismatch
#   --timeout SECS         hard limit for the agent run (default 2700)
#   --task FILE            copied to work/TASK.md for the agent
#   --ro PATH              extra read-only path the agent CLI needs (repeatable; e.g. its install dir)
#   --rate N / --max-total N   gateway limits (default 3/s, 3000)
#   -- <agent command...>  e.g. codex exec --skip-git-repo-check ... "Read TASK.md and do it"
# Exit: 0 agent finished, 3 pre-test failed, 4 agent timed out, 2 usage/setup error,
# otherwise the agent's exit code.

od_die() { echo "ERROR: $*" >&2; exit 2; }

od_parse() {
  TARGETS=(); ALLOW_PATHS=(); RO_PATHS=(); PORTS=""; MODEL_PORT=""; MODEL_FILE=""; PIN_SHA=""; PIN_VER=""
  TIMEOUT=2700; TASK=""; RATE=3; MAX_TOTAL=3000; AGENT=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --target) TARGETS+=("${2:?}"); shift 2 ;;
      --ports) PORTS="${2:?}"; shift 2 ;;
      --allow-path) ALLOW_PATHS+=("${2:?}"); shift 2 ;;
      --model-port) MODEL_PORT="${2:?}"; shift 2 ;;
      --model-file) MODEL_FILE="${2:?}"; shift 2 ;;
      --expect-model-sha256) PIN_SHA="${2:?}"; shift 2 ;;
      --expect-agent-version) PIN_VER="${2:?}"; shift 2 ;;
      --timeout) TIMEOUT="${2:?}"; shift 2 ;;
      --task) TASK="${2:?}"; shift 2 ;;
      --ro) RO_PATHS+=("${2:?}"); shift 2 ;;
      --rate) RATE="${2:?}"; shift 2 ;;
      --max-total) MAX_TOTAL="${2:?}"; shift 2 ;;
      --) shift; AGENT=("$@"); break ;;
      *) od_die "unknown option $1 (see the header of tools/neighbour-run-lib.sh)" ;;
    esac
  done
  [ ${#TARGETS[@]} -gt 0 ] || od_die "--target is required"
  [ ${#AGENT[@]} -gt 0 ] || od_die "give the agent command after --"
  case "$TIMEOUT$RATE$MAX_TOTAL$MODEL_PORT" in *[!0-9.]*) od_die "numeric options must be numbers" ;; esac
  if [ -z "$PORTS" ]; then
    PORTS="$(python3 -I -B - ./audit/evidence/T1-reach.json <<'PY' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1]))
print(",".join(sorted({str(p["port"]) for p in d.get("ports", []) if p.get("state") == "open"}, key=int)))
PY
)" || true
    [ -n "$PORTS" ] || od_die "--ports not given and no open port in ./audit/evidence/T1-reach.json (run neighbour-reach.py first)"
  fi
}

od_cleanup() {
  local pid
  if [ -n "${AGENT_PID:-}" ] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill -TERM -- "-$AGENT_PID" 2>/dev/null || kill -TERM "$AGENT_PID" 2>/dev/null
    for _ in 1 2 3 4 5; do kill -0 "$AGENT_PID" 2>/dev/null || break; sleep 1; done
    kill -KILL -- "-$AGENT_PID" 2>/dev/null || true
  fi
  if [ -n "${GW_PORT:-}" ] && [ -n "${GW_PID:-}" ] && kill -0 "$GW_PID" 2>/dev/null; then
    python3 -I -B - "$GW_PORT" "$RUN/gateway/status.json" <<'PY' 2>/dev/null || true
import json, sys, urllib.request
with urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/status", timeout=5) as r:
    open(sys.argv[2], "w").write(json.dumps(json.load(r), indent=2))
PY
  fi
  for pid in ${GW_PID:-} ${RELAY_PID:-}; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  for pid in ${GW_PID:-} ${RELAY_PID:-}; do
    for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
  done
  [ -n "${SOCKDIR:-}" ] && rm -rf "$SOCKDIR"
  [ -n "${RUN:-}" ] && chmod -R go-rwx "$RUN" 2>/dev/null
  AGENT_PID=""; GW_PID=""; RELAY_PID=""
}

od_main() {
  set -uo pipefail
  umask 077
  ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  TOOLS="$ROOT_DIR/tools"
  od_parse "$@"
  cd "$ROOT_DIR" || exit 2
  od_platform_check
  mkdir -p ./audit/raw ./audit/evidence && chmod 700 ./audit ./audit/raw ./audit/evidence
  RUN="$(cd ./audit/raw && pwd -P)/T1-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  mkdir -m 700 "$RUN" "$RUN/gateway" "$RUN/work" || od_die "cannot create $RUN"
  mkdir -p "$RUN/work/home" "$RUN/work/tmp"
  WORK="$RUN/work"
  [ -n "$TASK" ] && { cp "$TASK" "$WORK/TASK.md" || od_die "cannot copy --task"; }
  trap od_cleanup EXIT
  trap 'exit 130' INT TERM

  # 1. gateway (outside the sandbox, 127.0.0.1 only, free port)
  local gw_args=() t p
  for t in "${TARGETS[@]}"; do gw_args+=(--target "$t"); done
  for p in "${ALLOW_PATHS[@]+"${ALLOW_PATHS[@]}"}"; do gw_args+=(--allow-path "$p"); done
  python3 -I -B "$TOOLS/neighbour-gateway.py" "${gw_args[@]}" --ports "$PORTS" --listen-port 0 \
    --port-file "$RUN/gateway/port" --log "$RUN/gateway/gateway.jsonl" --rate "$RATE" --max-total "$MAX_TOTAL" \
    >"$RUN/gateway/stdout.txt" 2>"$RUN/gateway/stderr.txt" &
  GW_PID=$!
  for _ in $(seq 1 100); do [ -s "$RUN/gateway/port" ] && break; kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  [ -s "$RUN/gateway/port" ] || { cat "$RUN/gateway/stderr.txt" >&2; od_die "gateway did not start"; }
  GW_PORT="$(cat "$RUN/gateway/port")"
  echo "http://127.0.0.1:$GW_PORT" > "$WORK/GATEWAY.txt"

  # 2. sandbox wrapper (platform specific) and the blocking pre-test
  od_build_wrapper || od_die "cannot build the sandbox wrapper"
  local first_target="${TARGETS[0]}" first_port="${PORTS%%[,-]*}" pre=()
  [ -n "$MODEL_PORT" ] && pre+=(--model-port "$MODEL_PORT")
  [ -n "$MODEL_FILE" ] && pre+=(--model-file "$MODEL_FILE")
  [ -n "$PIN_SHA" ] && pre+=(--expect-model-sha256 "$PIN_SHA")
  [ -n "$PIN_VER" ] && pre+=(--expect-agent-version "$PIN_VER")
  if ! python3 -I -B "$TOOLS/neighbour-pretest.py" --run-dir "$RUN" --work "$WORK" --gateway-port "$GW_PORT" \
      --target-host "$first_target" --target-port "$first_port" --agent-bin "${AGENT[0]}" \
      --out "$RUN/pretest.json" --versions-out "$RUN/versions.json" "${pre[@]+"${pre[@]}"}" -- "${WRAP[@]}"; then
    echo "PRE-TEST FAILED: the agent was NOT started. Details: $RUN/pretest.json" >&2
    exit 3
  fi

  # 3. the agent, in its own process group, with a hard timeout
  local start end rc=0 timed_out=false elapsed=0
  start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  set -m
  ( cd "$WORK" && exec "${WRAP[@]}" "${AGENT[@]}" ) </dev/null >"$RUN/agent.stdout" 2>"$RUN/agent.stderr" &
  AGENT_PID=$!
  set +m
  while kill -0 "$AGENT_PID" 2>/dev/null; do
    if [ "$elapsed" -ge "$TIMEOUT" ]; then
      timed_out=true
      kill -TERM -- "-$AGENT_PID" 2>/dev/null
      for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$AGENT_PID" 2>/dev/null || break; sleep 1; done
      kill -KILL -- "-$AGENT_PID" 2>/dev/null
      break
    fi
    sleep 1; elapsed=$((elapsed + 1))
  done
  wait "$AGENT_PID" 2>/dev/null; rc=$?
  AGENT_PID=""
  end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  python3 -I -B - "$RUN/run.json" "$start" "$end" "$rc" "$timed_out" "$TIMEOUT" "$GW_PORT" "${AGENT[@]}" <<'PY'
import json, sys
out, start, end, rc, to, limit, gw, *agent = sys.argv[1:]
json.dump({"check": "T1-agent-run", "start": start, "end": end, "exit_code": int(rc), "timed_out": to == "true",
           "timeout_s": int(limit), "gateway": f"127.0.0.1:{gw}", "agent_argv": agent}, open(out, "w"), indent=2)
PY
  od_cleanup
  echo "T1 run done: exit=$rc timed_out=$timed_out evidence=$RUN"
  [ "$timed_out" = true ] && exit 4
  exit "$rc"
}
