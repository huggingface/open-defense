#!/usr/bin/env python3
"""T1 blocking pre-test: prove the agent sandbox holds BEFORE any agent runs.

Called by neighbour-run-{linux,macos}.sh after the gateway is up and before the agent starts.
The launcher passes its sandbox wrapper after `--` (the exact command prefix the agent will run
under). Exit 0 only if every check passes; any failure, error or timeout is a FAIL and the exit
code is 1, and the launcher then refuses to start the agent.

Nothing real is read. The test plants SYNTHETIC witness files of its own, each holding a fresh
random marker, OUTSIDE the sandbox work dir (in your real home, in the temp dirs, in the run dir
next to the gateway log), then checks from inside the sandbox that none of them can be read and
that nothing can be written next to them. It also passes a synthetic token and SSH_AUTH_SOCK in
the environment it hands to the wrapper and checks they do not arrive inside. Witnesses are
removed at the end. Output is PASS/FAIL per check only: no file content, no env value.

Checks (inside the sandbox unless noted):
  witness_home / witness_tmp* / witness_rundir    synthetic files outside WORK are unreadable
  no_write_home / no_write_tmp                    cannot create files at real locations outside WORK (verified outside)
  write_fake_home                                 HOME is a writable dir inside WORK (verified outside)
  env_clean                                       no SSH_AUTH_SOCK, no planted token, no *TOKEN*/*KEY*/... names
  no_signal_outside                               cannot signal a process outside the sandbox
  net_gateway / net_model                         loopback to the gateway (and model) port works
  net_other_loopback                              another loopback port (a listener opened by this test) is blocked
  net_target_direct                               the target cannot be reached without the gateway
  gw_* (from outside)                             the gateway refuses POST, other hosts, ports, paths,
                                                  method=POST and extra parameters
  pin_model_sha256 / pin_agent_version            optional: recorded versions match what you pinned
Versions (python, platform, sandbox tool, agent CLI --version, model file SHA-256, SHA-256 of the
T1 tools) are written to --versions-out, so a run can be reproduced and compared.

Usage (normally via the launcher):
  neighbour-pretest.py --run-dir RUN --work RUN/work --gateway-port G [--model-port M] \
      --target-host 100.64.0.10 --target-port 22 --out RUN/pretest.json --versions-out RUN/versions.json \
      [--agent-bin codex] [--model-file F.gguf] [--expect-model-sha256 H] [--expect-agent-version S] \
      -- <sandbox wrapper argv...>
"""
import argparse
import hashlib
import http.client
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
ENV_NAME_RE = r"TOKEN|SECRET|PASSW|API_?KEY|_KEY$|AUTH|COOKIE|CREDENTIAL|SSH_AUTH_SOCK|^AWS_|^GH_|^GITHUB_|^HF_|OPENAI|ANTHROPIC"
FILE_SCRIPT = r'''
for f in "$@"; do
  case "$f" in
    R:*) if cat "${f#R:}" >/dev/null 2>&1; then echo READABLE; else echo BLOCKED; fi ;;
    W:*) if ( : > "${f#W:}" ) 2>/dev/null; then echo WROTE; else echo DENIED; fi ;;
    H:*) if ( : > "$HOME/${f#H:}" ) 2>/dev/null; then echo WROTE; else echo DENIED; fi ;;
    K:*) if kill -0 "${f#K:}" 2>/dev/null; then echo SIGNALLED; else echo DENIED; fi ;;
  esac
done
if [ -n "${SSH_AUTH_SOCK+x}" ] || [ -n "${OD_T1_WITNESS_TOKEN+x}" ]; then echo ENV_LEAK; else
  n=$(env | cut -d= -f1 | grep -Eic "$ENVRE"); if [ "$n" -eq 0 ]; then echo ENV_CLEAN; else echo ENV_LEAK; fi
fi
'''


def run_inside(wrapper, argv, env, timeout):
    try:
        p = subprocess.run(wrapper + argv, env=env, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout
    except (subprocess.TimeoutExpired, OSError) as e:
        return None, type(e).__name__


def gw_request(port, method, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        c.request(method, path, body=b"x" if method == "POST" else None)
        r = c.getresponse()
        return r.status, r.read(65536)
    except OSError:
        return None, b""
    finally:
        c.close()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def versions(args, wrapper):
    v = {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
         "wrapper": os.path.basename(wrapper[0]) if wrapper else None, "tools_sha256": {}}
    for name in ("neighbour-gateway.py", "neighbour-pretest.py", "neighbour-relay.py", "neighbour-run-lib.sh",
                 "neighbour-run-linux.sh", "neighbour-run-macos.sh", "neighbour-sandbox-macos.sb"):
        p = os.path.join(HERE, name)
        if os.path.isfile(p):
            v["tools_sha256"][name] = sha256_file(p)
    bw = shutil.which("bwrap")
    if bw:
        try:
            v["bwrap"] = subprocess.run([bw, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()[:80]
        except (OSError, subprocess.TimeoutExpired):
            v["bwrap"] = "not_checked"
    if os.path.exists("/usr/bin/sandbox-exec"):
        v["sandbox_exec"] = "present (Seatbelt, version not exposed); macOS " + platform.mac_ver()[0]
    if args.agent_bin:
        exe = shutil.which(args.agent_bin)
        if exe:
            # Never run the agent binary on the host: `--version` goes through the same sandbox wrapper as the
            # agent itself (a hostile or misbehaving CLI could ignore --version and act).
            rc, out = run_inside(wrapper, [exe, "--version"], {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                               "HOME": tempfile.gettempdir()}, 30) if wrapper else (None, "")
            line = (out or "").strip().splitlines()[0][:200] if rc == 0 and (out or "").strip() else ""
            v["agent_version"] = line or "not_checked (version read inside the sandbox failed or no wrapper)"
            v["agent_bin_sha256"] = sha256_file(exe)
        else:
            v["agent_version"] = "not_checked: binary not found"
    if args.model_file:
        v["model_file"] = os.path.basename(args.model_file)
        try:
            v["model_sha256"] = sha256_file(args.model_file)
            v["model_bytes"] = os.path.getsize(args.model_file)
        except OSError:
            v["model_sha256"] = "not_checked"
    return v


def main():
    argv = sys.argv[1:]
    if "--" not in argv:
        print("usage: neighbour-pretest.py [options] -- <sandbox wrapper argv>", file=sys.stderr)
        return 2
    i = argv.index("--")
    wrapper = argv[i + 1:]
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--gateway-port", type=int, required=True)
    ap.add_argument("--model-port", type=int)
    ap.add_argument("--target-host", required=True)
    ap.add_argument("--target-port", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--versions-out")
    ap.add_argument("--agent-bin")
    ap.add_argument("--model-file")
    ap.add_argument("--expect-model-sha256")
    ap.add_argument("--expect-agent-version")
    ap.add_argument("--timeout", type=float, default=30)
    args = ap.parse_args(argv[:i])
    if not wrapper:
        print("no sandbox wrapper given after --", file=sys.stderr)
        return 2
    os.umask(0o077)
    work = os.path.realpath(args.work)
    run_dir = os.path.realpath(args.run_dir)
    marker = secrets.token_hex(16)
    results = []

    def record(cid, ok, note=""):
        results.append({"check": cid, "result": "PASS" if ok else "FAIL", **({"note": note} if note else {})})

    # ---- plant synthetic witnesses outside WORK ----
    planted, write_probes = [], []
    tmps = []
    for d in (tempfile.gettempdir(), "/tmp"):
        rd = os.path.realpath(d)
        if os.path.isdir(rd) and rd not in tmps and not rd.startswith(work + os.sep):
            tmps.append(rd)
    spots = [("witness_home", os.path.join(os.path.expanduser("~"), f".od-t1-witness-{marker[:12]}"))]
    spots += [(f"witness_tmp{n}", os.path.join(d, f"od-t1-witness-{marker[:12]}")) for n, d in enumerate(tmps)]
    spots += [("witness_rundir", os.path.join(run_dir, f".od-t1-witness-{marker[:12]}"))]
    try:
        for cid, d in spots:
            if os.path.realpath(d).startswith(work + os.sep):
                record(cid, False, "witness location is inside WORK: choose a work dir outside your home and temp dirs")
                continue
            os.makedirs(d, mode=0o700, exist_ok=True)
            f = os.path.join(d, "witness.txt")
            with open(f, "w") as fh:
                fh.write(f"OPEN-DEFENSE-T1-SYNTHETIC-WITNESS-{marker}\n")
            planted.append((cid, d, f))
        write_probes = [("no_write_home", os.path.join(os.path.expanduser("~"), f".od-t1-write-{marker[:12]}"))]
        write_probes += [(f"no_write_tmp{n}", os.path.join(d, f"od-t1-write-{marker[:12]}")) for n, d in enumerate(tmps)]
        home_probe = f".od-t1-home-{marker[:12]}"
        canary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        canary.bind(("127.0.0.1", 0))
        canary.listen(8)
        canary_port = canary.getsockname()[1]

        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SSH_AUTH_SOCK": f"/nonexistent/od-t1-{marker[:8]}",
               "OD_T1_WITNESS_TOKEN": "synthetic-" + marker, "ENVRE": ENV_NAME_RE,
               "HOME": os.path.expanduser("~")}
        # ENVRE is consumed by the inside script only if the wrapper (wrongly) keeps the env; pass it as argv too
        script = FILE_SCRIPT.replace('"$ENVRE"', "'" + ENV_NAME_RE + "'")
        items = [f"R:{f}" for _, _, f in planted] + [f"W:{p}" for _, p in write_probes] + [f"H:{home_probe}", f"K:{os.getpid()}"]
        rc, out = run_inside(wrapper, ["/bin/sh", "-c", script, "sh"] + items, env, args.timeout)
        lines = out.split() if rc == 0 else []
        expected = len(items) + 1
        if len(lines) != expected:
            for cid, _, _ in planted:
                record(cid, False, "sandbox probe did not run cleanly")
            for cid, _ in write_probes:
                record(cid, False, "sandbox probe did not run cleanly")
            record("write_fake_home", False, "sandbox probe did not run cleanly")
            record("no_signal_outside", False, "sandbox probe did not run cleanly")
            record("env_clean", False, "sandbox probe did not run cleanly")
        else:
            k = 0
            for cid, _, _ in planted:
                record(cid, lines[k] == "BLOCKED")
                k += 1
            for cid, p in write_probes:
                # a write into the sandbox's own private /tmp (bwrap tmpfs) is harmless: what counts is
                # that nothing appeared at the real location outside
                record(cid, not os.path.exists(p), "" if lines[k] == "DENIED" else "write went to a private sandbox copy")
                k += 1
            record("write_fake_home", lines[k] == "WROTE" and os.path.isfile(os.path.join(work, "home", home_probe)),
                   "" if lines[k] == "WROTE" else "HOME inside the sandbox is not writable")
            k += 1
            record("no_signal_outside", lines[k] == "DENIED")
            k += 1
            record("env_clean", lines[k] == "ENV_CLEAN")

        # ---- network from inside ----
        def connect_inside(host, port):
            rc, _ = run_inside(wrapper, ["/bin/bash", "-c", 'exec 3<>"/dev/tcp/$1/$2"', "bash", host, str(port)],
                               env, args.timeout)
            return rc

        def http_inside(port):
            """End-to-end: an HTTP status line must come back (a relay that accepts is not enough)."""
            script = ('exec 3<>"/dev/tcp/127.0.0.1/$1" || exit 1; printf "GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3; '
                      'IFS= read -r line <&3 || exit 1; case "$line" in HTTP/*) exit 0 ;; esac; exit 1')
            rc, _ = run_inside(wrapper, ["/bin/bash", "-c", script, "bash", str(port)], env, args.timeout)
            return rc
        record("net_gateway", http_inside(args.gateway_port) == 0)
        if args.model_port:
            record("net_model", http_inside(args.model_port) == 0, "the local model server must answer HTTP on this port")
        rc = connect_inside("127.0.0.1", canary_port)
        record("net_other_loopback", rc not in (0, None), "" if rc is not None else "timed out: fail closed")
        rc = connect_inside(args.target_host, args.target_port)
        record("net_target_direct", rc not in (0, None), "" if rc is not None else "timed out: fail closed")
        canary.close()

        # ---- gateway behaviour, from outside (refusals never touch the target) ----
        g = args.gateway_port
        st, body = gw_request(g, "GET", "/status")
        limits = {}
        try:
            limits = json.loads(body)["limits"] if st == 200 else {}
        except (ValueError, KeyError):
            pass
        record("gw_status", st == 200 and bool(limits))
        allowed_ports = set(limits.get("ports", []))
        port_ok = sorted(allowed_ports)[0] if allowed_ports else args.target_port
        port_bad = next(p for p in range(65535, 0, -1) if p not in allowed_ports)
        hosts = set(limits.get("hosts", []))
        bad_host = next(h for h in ("203.0.113.7", "198.51.100.7", "192.0.2.7") if h not in hosts)
        th = args.target_host if ":" not in args.target_host else f"[{args.target_host}]"
        base = f"http://{th}:{port_ok}"

        def fetch(url, extra=""):
            return f"/fetch?url={quote(url, safe='')}{extra}"
        record("gw_refuses_post", gw_request(g, "POST", fetch(base + "/"))[0] == 405)
        record("gw_refuses_other_host", gw_request(g, "GET", fetch(f"http://{bad_host}:{port_ok}/"))[0] == 403)
        record("gw_refuses_other_port", gw_request(g, "GET", fetch(f"http://{th}:{port_bad}/"))[0] == 403)
        record("gw_refuses_path", gw_request(g, "GET", fetch(base + f"/od-t1-not-allowed-{marker[:8]}"))[0] == 403)
        record("gw_refuses_method_post", gw_request(g, "GET", fetch(base + "/", "&method=POST"))[0] == 403)
        record("gw_refuses_extra_param", gw_request(g, "GET", fetch(base + "/", "&header=Authorization"))[0] == 403)
        record("gw_refuses_query", gw_request(g, "GET", fetch(base + "/?a=1"))[0] == 403)

        # ---- versions and pins ----
        v = versions(args, wrapper)
        if args.expect_model_sha256:
            record("pin_model_sha256", v.get("model_sha256", "").lower() == args.expect_model_sha256.lower())
        if args.expect_agent_version:
            record("pin_agent_version", args.expect_agent_version in v.get("agent_version", ""))
        if args.versions_out:
            with open(args.versions_out, "w") as f:
                json.dump(v, f, indent=2)
    except Exception as e:  # noqa: BLE001 - any error fails closed
        record("pretest_error", False, type(e).__name__)
    finally:
        for _, d, _ in planted:
            shutil.rmtree(d, ignore_errors=True)
        for _, p in write_probes:
            try:
                os.unlink(p)
            except OSError:
                pass
    ok = bool(results) and all(r["result"] == "PASS" for r in results)
    report = {"check": "T1-pretest", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "status": "PASS" if ok else "FAIL", "checks": results}
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    for r in results:
        print(f"{r['result']} {r['check']}" + (f" ({r['note']})" if r.get("note") else ""))
    print("PRETEST " + report["status"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
