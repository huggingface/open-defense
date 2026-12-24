#!/usr/bin/env bash
# Open Defense T1 "the neighbour on your network", Linux launcher (bubblewrap).
# Runs an agent (e.g. `codex exec` against a LOCAL OpenAI-compatible model server) that can see
# your target ONLY through neighbour-gateway.py. Sandbox: bwrap --unshare-all (own network,
# PID, IPC, UTS namespaces), --clearenv, /usr read-only, fake /etc/passwd, the run's work dir at
# /work (HOME=/work/home, TMPDIR=/work/tmp), nothing else of your home. Network: none, except
# two relayed loopback ports (gateway and model) through unix sockets (neighbour-relay.py).
# The blocking pre-test must PASS before the agent starts. Options: see neighbour-run-lib.sh.
#
#   ./tools/neighbour-run-linux.sh --target 100.64.0.10 --model-port 8099 --task ./TASK.md \
#       -- codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox "Read TASK.md and do it"
# (codex's own sandbox cannot nest inside bwrap; bwrap + the gateway are the boundary.)
# Requires: bwrap (apt install bubblewrap), python3, bash. Unprivileged user namespaces enabled.
. "$(dirname "$0")/neighbour-run-lib.sh"

od_platform_check() {
  [ "$(uname -s)" = Linux ] || od_die "this launcher is for Linux; use neighbour-run-macos.sh on macOS"
  BWRAP="$(command -v bwrap)" || od_die "bwrap not found (apt install bubblewrap)"
  "$BWRAP" --unshare-all --ro-bind / / /bin/true 2>/dev/null || od_die "bwrap cannot create namespaces here (unprivileged user namespaces disabled?)"
}

od_build_wrapper() {
  local d ports=(--port "$GW_PORT") inner_path="/usr/local/bin:/usr/bin:/bin" p
  [ -n "$MODEL_PORT" ] && ports+=(--port "$MODEL_PORT")
  SOCKDIR="$(mktemp -d /tmp/od-t1-XXXXXX)" || return 1
  python3 -I -B "$TOOLS/neighbour-relay.py" outside --sock-dir "$SOCKDIR" "${ports[@]}" \
    >"$RUN/gateway/relay.stdout" 2>"$RUN/gateway/relay.stderr" &
  RELAY_PID=$!
  for _ in $(seq 1 50); do [ -S "$SOCKDIR/p$GW_PORT.sock" ] && break; sleep 0.1; done
  [ -S "$SOCKDIR/p$GW_PORT.sock" ] || return 1
  mkdir -p "$RUN/etc"
  printf 'agent:x:%s:%s:agent:/work/home:/bin/sh\n' "$(id -u)" "$(id -g)" > "$RUN/etc/passwd"
  printf 'agent:x:%s:\n' "$(id -g)" > "$RUN/etc/group"
  printf '127.0.0.1 localhost\n::1 localhost\n' > "$RUN/etc/hosts"
  WRAP=("$BWRAP" --unshare-all --die-with-parent --new-session --cap-drop ALL --hostname sandbox
        --ro-bind /usr /usr --proc /proc --dev /dev --tmpfs /tmp --dir /etc --dir /run)
  for d in bin sbin lib lib64 lib32; do
    if [ -L "/$d" ]; then WRAP+=(--symlink "$(readlink "/$d")" "/$d"); elif [ -d "/$d" ]; then WRAP+=(--ro-bind "/$d" "/$d"); fi
  done
  for d in /etc/ssl /etc/ca-certificates /etc/alternatives /etc/ld.so.cache /etc/localtime; do
    WRAP+=(--ro-bind-try "$d" "$d")
  done
  WRAP+=(--ro-bind "$RUN/etc/passwd" /etc/passwd --ro-bind "$RUN/etc/group" /etc/group
         --ro-bind "$RUN/etc/hosts" /etc/hosts --bind "$WORK" /work --bind "$SOCKDIR" /run/od
         --ro-bind "$TOOLS/neighbour-relay.py" /opt/od/neighbour-relay.py)
  for p in "${RO_PATHS[@]+"${RO_PATHS[@]}"}"; do
    p="$(cd "$p" 2>/dev/null && pwd -P || echo "$p")"
    WRAP+=(--ro-bind "$p" "$p")
    [ -d "$p/bin" ] && inner_path="$p/bin:$inner_path"
    [ -d "$p" ] && inner_path="$p:$inner_path"
  done
  WRAP+=(--chdir /work --clearenv --setenv HOME /work/home --setenv TMPDIR /work/tmp --setenv USER agent
         --setenv LANG C.UTF-8 --setenv PATH "$inner_path" --setenv OD_GATEWAY "http://127.0.0.1:$GW_PORT")
  [ -n "$MODEL_PORT" ] && WRAP+=(--setenv OD_MODEL "http://127.0.0.1:$MODEL_PORT")
  WRAP+=(/bin/sh -c 'python3 -I /opt/od/neighbour-relay.py inside --sock-dir /run/od '"${ports[*]}"' --ready /tmp/.od-relay-ready >/dev/null 2>&1 &
i=0; while [ ! -e /tmp/.od-relay-ready ]; do i=$((i+1)); [ $i -gt 200 ] && exit 97; sleep 0.05; done; exec "$@"' sh)
}

od_main "$@"
