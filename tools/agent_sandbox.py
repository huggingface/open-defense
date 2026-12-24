"""Shared sandbox plumbing for `open-defense test repo --action run` (T2) and the T3 PoC replay.

Same boundary as the T1 launchers (neighbour-run-linux.sh / neighbour-run-macos.sh), driven from
Python: bubblewrap on Linux (own network, PID, IPC namespaces, --clearenv, /usr read-only, only
the binds given here), Seatbelt (sandbox-exec, per-run copy of neighbour-sandbox-macos.sb) on
macOS. Loopback ports are carried into the Linux network namespace by neighbour-relay.py.
No supported sandbox = no run (fail closed): there is no HOME=/env -i fallback.
"""
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RELAY = os.path.join(HERE, "neighbour-relay.py")
SB_TEMPLATE = os.path.join(HERE, "neighbour-sandbox-macos.sb")
INSIDE_HOME = "/home/agent"


def backend():
    """Return ("bwrap", path) / ("seatbelt", path), or (None, reason)."""
    system = platform.system()
    if system == "Linux":
        bw = shutil.which("bwrap")
        if not bw:
            return None, "bwrap not found (apt install bubblewrap)"
        try:
            ok = subprocess.run([bw, "--unshare-all", "--ro-bind", "/", "/", "/bin/true"],
                                capture_output=True, timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        return ("bwrap", bw) if ok else (None, "bwrap cannot create namespaces here (unprivileged user namespaces disabled?)")
    if system == "Darwin":
        sx = "/usr/bin/sandbox-exec"
        return ("seatbelt", sx) if os.access(sx, os.X_OK) else (None, "/usr/bin/sandbox-exec not found")
    return None, f"no supported sandbox on {system} (Linux bwrap or macOS sandbox-exec)"


def short_sockdir():
    # unix socket paths must stay under ~104 bytes: keep the socket dir short, private (0700)
    return tempfile.mkdtemp(prefix="od-sb-", dir="/tmp" if os.path.isdir("/tmp") else None)


def start_relay_outside(sockdir, ports, log_dir):
    """neighbour-relay.py outside: unix sockets in sockdir -> host 127.0.0.1:<port>."""
    with open(os.path.join(log_dir, "relay.stderr"), "w") as err:  # the child keeps its own copy of the fd
        p = subprocess.Popen([sys.executable, "-I", "-B", RELAY, "outside", "--sock-dir", sockdir]
                             + [x for port in ports for x in ("--port", str(port))],
                             stdout=subprocess.DEVNULL, stderr=err)
    wait_for(lambda: all(os.path.exists(os.path.join(sockdir, f"p{port}.sock")) for port in ports), p)
    return p


def wait_for(cond, proc, secs=10):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        if proc is not None and proc.poll() is not None:
            return False
        time.sleep(0.05)
    return cond()


def bwrap_wrapper(bw, run_dir, *, binds, ro_paths, relay_ports, sockdir, env, chdir):
    """bwrap argv prefix. binds: [(host_path, inside_path)] read-write. ro_paths: same path inside."""
    etc = os.path.join(run_dir, "etc")
    os.makedirs(etc, mode=0o700, exist_ok=True)
    for name, text in (("passwd", f"agent:x:{os.getuid()}:{os.getgid()}:agent:{INSIDE_HOME}:/bin/sh\n"),
                       ("group", f"agent:x:{os.getgid()}:\n"),
                       ("hosts", "127.0.0.1 localhost\n::1 localhost\n")):
        with open(os.path.join(etc, name), "w") as f:
            f.write(text)
    a = [bw, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--hostname", "sandbox",
         "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
         "--dir", "/etc", "--dir", "/run", "--dir", "/home"]
    for d in ("bin", "sbin", "lib", "lib64", "lib32"):
        p = "/" + d
        if os.path.islink(p):
            a += ["--symlink", os.readlink(p), p]
        elif os.path.isdir(p):
            a += ["--ro-bind", p, p]
    for d in ("/etc/ssl", "/etc/ca-certificates", "/etc/alternatives", "/etc/ld.so.cache", "/etc/localtime"):
        a += ["--ro-bind-try", d, d]
    for name in ("passwd", "group", "hosts"):
        a += ["--ro-bind", os.path.join(etc, name), "/etc/" + name]
    for src, dst in binds:
        a += ["--bind", src, dst]
    a += ["--bind", sockdir, "/run/od", "--ro-bind", RELAY, "/opt/od/neighbour-relay.py"]
    path = "/usr/local/bin:/usr/bin:/bin"
    for p in ro_paths:
        a += ["--ro-bind", p, p]
        if os.path.isdir(os.path.join(p, "bin")):
            path = os.path.join(p, "bin") + ":" + path
        if os.path.isdir(p):
            path = p + ":" + path
    a += ["--chdir", chdir, "--clearenv"]
    for k, v in {"PATH": path, **env}.items():
        a += ["--setenv", k, v]
    if relay_ports:
        ports = " ".join(f"--port {int(p)}" for p in relay_ports)
        a += ["/bin/sh", "-c",
              f"python3 -I /opt/od/neighbour-relay.py inside --sock-dir /run/od {ports} --ready /tmp/.od-relay-ready "
              ">/dev/null 2>&1 &\ni=0; while [ ! -e /tmp/.od-relay-ready ]; do i=$((i+1)); [ $i -gt 200 ] && exit 97; "
              'sleep 0.05; done; exec "$@"', "sh"]
    return a


def seatbelt_wrapper(sx, run_dir, *, work, rw_paths, ro_paths, net_ports, env):
    """sandbox-exec argv prefix from a per-run copy of neighbour-sandbox-macos.sb (WORK + rw_paths writable)."""
    for p in list(rw_paths) + list(ro_paths) + [work]:
        if '"' in p or "\\" in p or not p.startswith("/"):
            raise ValueError(f"path not usable in a Seatbelt profile: {p}")
    net = "\n".join(f'(allow network-outbound (remote ip "localhost:{int(x)}"))' for x in net_ports)
    extra = "\n".join([f'(allow file-read* (subpath "{p}"))' for p in ro_paths]
                      + [f'(allow file-read* file-write* (subpath "{p}"))' for p in rw_paths]) or "; none"
    with open(SB_TEMPLATE) as f:
        text = f.read().replace("@NET_ALLOW@", net or "; no network").replace("@EXTRA_RO@", extra)
    prof = os.path.join(run_dir, "agent.sb")
    with open(prof, "w") as f:
        f.write(text)
    path = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    for p in ro_paths:
        if os.path.isdir(os.path.join(p, "bin")):
            path = os.path.join(p, "bin") + ":" + path
    return [sx, "-f", prof, "-D", f"WORK={work}", "/usr/bin/env", "-i"] + \
        [f"{k}={v}" for k, v in {"PATH": path, **env}.items()]


def run_group(argv, *, cwd, timeout, stdout_path, stderr_path, env=None):
    """Run in its own process group with a hard timeout; stop only that group."""
    start = time.time()
    timed_out = False
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                             env=env if env is not None else {"PATH": "/usr/bin:/bin"}, start_new_session=True)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop_group(p)
    return {"exit_code": p.returncode, "timed_out": timed_out, "start_ts": round(start, 3),
            "seconds": round(time.time() - start, 1)}


def stop_group(p, grace=5):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            p.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def scrub(path, secrets):
    """Replace each passed secret value (by name) in a saved log file."""
    vals = {k: v for k, v in secrets.items() if v and len(v) >= 4}
    if not vals or not os.path.isfile(path):
        return
    with open(path, "rb") as f:
        data = f.read()
    for name, v in vals.items():
        data = data.replace(v.encode(), f"[REDACTED:{name}]".encode())
    with open(path, "wb") as f:
        f.write(data)
