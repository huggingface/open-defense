#!/usr/bin/env bash
# Open Defense T1 "the neighbour on your network", macOS launcher (Seatbelt / sandbox-exec).
# Runs an agent (e.g. `codex exec` against a LOCAL OpenAI-compatible model server such as
# llama-server) that can see your target ONLY through neighbour-gateway.py. Sandbox: a per-run
# copy of neighbour-sandbox-macos.sb (no read of /Users, /Volumes, temp areas or keychains except
# the run's work dir; writes only there; network only to the gateway and model loopback ports),
# env -i with HOME and TMPDIR inside the work dir. The blocking pre-test must PASS before the
# agent starts. Options: see neighbour-run-lib.sh.
#
#   ./tools/neighbour-run-macos.sh --target 100.64.0.10 --model-port 8099 --task ./TASK.md \
#       -- codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox "Read TASK.md and do it"
# Codex's own macOS sandbox is itself sandbox-exec and cannot nest; this profile + the gateway are
# the boundary. Install the agent CLI outside your home (e.g. Homebrew) or pass --ro <its dir>.
. "$(dirname "$0")/neighbour-run-lib.sh"

od_platform_check() {
  [ "$(uname -s)" = Darwin ] || od_die "this launcher is for macOS; use neighbour-run-linux.sh on Linux"
  [ -x /usr/bin/sandbox-exec ] || od_die "/usr/bin/sandbox-exec not found"
}

od_build_wrapper() {
  local p inner_path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" ro_real=()
  for p in "${RO_PATHS[@]+"${RO_PATHS[@]}"}"; do
    p="$(cd "$p" 2>/dev/null && pwd -P || echo "$p")"
    ro_real+=("$p")
    [ -d "$p/bin" ] && inner_path="$p/bin:$inner_path"
    [ -d "$p" ] && inner_path="$p:$inner_path"
  done
  python3 -I -B - "$TOOLS/neighbour-sandbox-macos.sb" "$RUN/agent.sb" "$GW_PORT" "${MODEL_PORT:-}" \
      "${ro_real[@]+"${ro_real[@]}"}" <<'PY' || return 1
import sys
src, dst, gw, model, *ro = sys.argv[1:]
for p in ro:
    if '"' in p or "\\" in p or not p.startswith("/"):
        sys.exit(f"--ro path not usable in a Seatbelt profile: {p}")
net = "\n".join(f'(allow network-outbound (remote ip "localhost:{int(x)}"))' for x in (gw, model) if x)
extra = "\n".join(f'(allow file-read* (subpath "{p}"))' for p in ro) or "; (no extra read-only paths)"
text = open(src).read().replace("@NET_ALLOW@", net).replace("@EXTRA_RO@", extra)
open(dst, "w").write(text)
PY
  WRAP=(/usr/bin/sandbox-exec -f "$RUN/agent.sb" -D "WORK=$WORK"
        /usr/bin/env -i "HOME=$WORK/home" "TMPDIR=$WORK/tmp" USER=agent LANG=en_US.UTF-8 "PATH=$inner_path"
        "OD_GATEWAY=http://127.0.0.1:$GW_PORT")
  [ -n "$MODEL_PORT" ] && WRAP+=("OD_MODEL=http://127.0.0.1:$MODEL_PORT")
  return 0
}

od_main "$@"
