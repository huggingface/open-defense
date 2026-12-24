"""T1 "the neighbour on your network": gateway bounds, deterministic reach classification, listener
parsing, blocking pre-test, Linux launcher smoke test, and P10 Backblaze detection.
Fake data only; the only network use is throwaway servers on 127.0.0.1 started by the tests."""
import http.client
import json
import types
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
FAKE = "SYNTHETIC_NOT_A_SECRET_T1"


class _Fake(BaseHTTPRequestHandler):
    seen = []
    mode = "open"

    def log_message(self, *a):
        pass

    def _answer(self):
        type(self).seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers)})
        if self.mode == "auth":
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="x"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path in ("/", "/api", "/secret-area", "/x/y"):
            body = f"<html>{FAKE} dashboard</html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"session={FAKE}")
        else:
            body = b""
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = _answer


def start_http(mode):
    handler = type(f"H{mode}", (_Fake,), {"seen": [], "mode": mode})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, handler


def start_banner(banner=b"SSH-2.0-OpenSSH_9.9 synthetic\r\n"):
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(16)

    def loop():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            try:
                c.sendall(banner)
            except OSError:
                pass
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return ls


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Gateway:
    def __init__(self, tmp, ports, extra=()):
        self.log = os.path.join(tmp, "gw.jsonl")
        pf = os.path.join(tmp, "gw.port")
        self.p = subprocess.Popen([sys.executable, "-B", os.path.join(TOOLS, "neighbour-gateway.py"), "--target", "127.0.0.1",
                                   "--ports", ",".join(map(str, ports)), "--log", self.log, "--listen-port", "0",
                                   "--port-file", pf, *extra], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            if os.path.exists(pf):
                break
            time.sleep(0.05)
        self.port = int(open(pf).read())

    def req(self, method, path, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            c.request(method, path, headers=headers or {})
            r = c.getresponse()
            return r.status, json.loads(r.read() or b"{}")
        finally:
            c.close()

    def fetch(self, url, extra="", method="GET", headers=None):
        return self.req(method, f"/fetch?url={quote(url, safe='')}{extra}", headers)

    def close(self):
        self.p.terminate()
        self.p.wait(10)
        self.p.stderr.close()


class GatewayBounds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.srv, self.h = start_http("open")
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_refuses_everything_outside_the_bounds(self):
        gw = Gateway(self.tmp, [self.port], ["--allow-path", "/x/*", "--rate", "50"])
        try:
            base = f"http://127.0.0.1:{self.port}"
            self.assertEqual(gw.fetch(base + "/", method="POST")[0], 405)
            for url, extra in ((f"http://127.0.0.2:{self.port}/", ""), (f"http://127.0.0.1:{closed_port()}/", ""),
                               (base + "/secret-area", ""), (base + "/", "&method=POST"), (base + "/", "&method=OPTIONS"),
                               (base + "/", "&header=Authorization"), (base + "/api?a=1", ""), (base + "/x/%2e%2e/secret-area", ""),
                               (base + "/x/../secret-area", ""), (f"http://u:p@127.0.0.1:{self.port}/", ""), ("file:///etc/passwd", "")):
                st, body = gw.fetch(url, extra)
                self.assertEqual(st, 403, (url, extra, body))
                self.assertIn("refused", body)
            self.assertEqual(gw.req("GET", "/status", {"Host": "evil.example"})[0], 403)
            self.assertEqual(gw.req("GET", f"/probe?port={closed_port()}")[0], 403)
            st, body = gw.fetch(base + "/api")
            self.assertEqual((st, body["status"]), (200, 200))
            self.assertEqual(gw.fetch(base + "/x/y")[1]["status"], 200)  # prefix allowlist
            self.assertEqual(gw.fetch(base + "/", "&method=HEAD")[1]["status"], 200)
        finally:
            gw.close()
        self.assertEqual({s["method"] for s in self.h.seen}, {"GET", "HEAD"})
        self.assertNotIn("/secret-area", {s["path"] for s in self.h.seen})
        refused = [r for r in map(json.loads, open(gw.log)) if r["kind"] == "refused"]
        self.assertGreaterEqual(len(refused), 14)
        self.assertTrue(all(r.get("why") for r in refused))

    def test_caller_headers_and_cookies_never_pass_and_log_has_no_body(self):
        gw = Gateway(self.tmp, [self.port])
        try:
            st, body = gw.fetch(f"http://127.0.0.1:{self.port}/api",
                                headers={"Authorization": f"Bearer {FAKE}", "Cookie": f"s={FAKE}", "X-Api-Key": FAKE})
        finally:
            gw.close()
        self.assertEqual(body["set_cookie_removed"], 1)
        self.assertNotIn(f"session={FAKE}", json.dumps(body["headers"]))
        sent = self.h.seen[-1]["headers"]
        self.assertEqual({k.lower() for k in sent}, {"host", "user-agent", "accept", "connection"})
        self.assertNotIn(FAKE, open(gw.log).read())

    def test_rate_and_caps(self):
        gw = Gateway(self.tmp, [self.port], ["--rate", "4", "--max-total", "3", "--max-probes", "1"])
        try:
            url = f"http://127.0.0.1:{self.port}/"
            t0 = time.monotonic()
            self.assertEqual(gw.fetch(url)[1]["status"], 200)
            self.assertEqual(gw.fetch(url)[1]["status"], 200)
            self.assertGreaterEqual(time.monotonic() - t0, 0.2)  # spaced at 4/s
            self.assertEqual(gw.req("GET", f"/probe?port={self.port}")[1]["state"], "open")
            self.assertEqual(gw.req("GET", f"/probe?port={self.port}")[0], 429)  # probe cap
            st, body = gw.fetch(url)
            self.assertEqual(st, 429)
            self.assertIn("cap", body["refused"])
            self.assertIn("halted", gw.fetch(url)[1]["refused"])
            status = gw.req("GET", "/status")[1]
            self.assertEqual(status["state"]["total"], 3)
        finally:
            gw.close()

    def test_probe_reads_banner_and_sends_nothing(self):
        ls = start_banner()
        port = ls.getsockname()[1]
        gw = Gateway(self.tmp, [port])
        try:
            st, body = gw.req("GET", f"/probe?port={port}")
        finally:
            gw.close()
            ls.close()
        self.assertEqual(body["state"], "open")
        self.assertTrue(body["banner"].startswith("SSH-2.0-"))
        self.assertNotIn("synthetic", open(gw.log).read())


def reach(args, cwd):
    return subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "neighbour-reach.py")] + args, cwd=cwd,
                          capture_output=True, text=True)


class Reach(unittest.TestCase):
    def test_open_vs_protected_and_severity(self):
        open_srv, _ = start_http("open")
        auth_srv, _ = start_http("auth")
        ssh = start_banner()
        po, pa, ps, pc = open_srv.server_address[1], auth_srv.server_address[1], ssh.getsockname()[1], closed_port()
        try:
            with tempfile.TemporaryDirectory() as t:
                out = os.path.join(t, "T1-reach.json")
                p = reach(["--target", "127.0.0.1", "--ports", f"{po},{pa},{ps},{pc}", "--admin-ports", str(po),
                           "--rate", "20", "--out", out], t)
                self.assertEqual(p.returncode, 0, p.stderr)
                text = open(out).read()
                data = json.loads(text)
                sev = {(f["port"], f["rule"]): f["severity"] for f in data["findings"]}
                self.assertEqual(sev[(po, "T1-HTTP-OPEN-ADMIN")], "CRITICAL")
                self.assertEqual(sev[(pa, "T1-HTTP-PROTECTED")], "INFO")
                self.assertEqual(sev[(ps, "T1-SSH")], "INFO")
                states = {i["port"]: i["state"] for i in data["ports"]}
                self.assertEqual(states[pc], "closed")
                root = next(a for a in next(i for i in data["ports"] if i["port"] == po)["http"] if a["path"] == "/")
                self.assertEqual((root["class"], root["content_type"]), ("open", "text/html"))
                self.assertGreater(root["bytes"], 0)
                self.assertEqual(data["coverage"], "COMPLETE")
                self.assertNotIn(FAKE, text + p.stdout)
                out2 = os.path.join(t, "o2.json")
                reach(["--target", "127.0.0.1", "--ports", str(po), "--rate", "20", "--out", out2], t)
                self.assertEqual([f["severity"] for f in json.load(open(out2))["findings"]], ["HIGH"])
                out3 = os.path.join(t, "o3.json")
                reach(["--target", "127.0.0.1", "--ports", f"{po},{pa}", "--rate", "20", "--max-requests", "2", "--out", out3], t)
                self.assertEqual(json.load(open(out3))["coverage"], "INCOMPLETE")
        finally:
            for s in (open_srv, auth_srv):
                s.shutdown()
                s.server_close()
            ssh.close()

    def test_public_target_refused_without_flag(self):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "o.json")
            reach(["--target", "1.1.1.1", "--ports", "80", "--out", out], t)  # public: refused before any packet
            data = json.load(open(out))
            self.assertEqual(data["targets"][0]["status"], "refused")
            self.assertEqual(data["ports"], [])
            self.assertEqual(data["coverage"], "INCOMPLETE")

    def test_ss_and_lsof_parsing_excludes_loopback(self):
        ss = """State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=101,fd=3))
LISTEN 0      4096       127.0.0.1:7860       0.0.0.0:*     users:(("python3",pid=102,fd=5))
LISTEN 0      4096     100.64.0.10:8074       0.0.0.0:*     users:(("python3",pid=103,fd=4))
LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*
LISTEN 0      4096           [::1]:5432          [::]:*
LISTEN 0      4096               *:8460             *:*     users:(("tailscaled",pid=104,fd=9))
LISTEN 0      128             [::]:22            [::]:*     users:(("sshd",pid=101,fd=4))
"""
        lsof = """COMMAND   PID  USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
llama-ser 501 someone  5u  IPv4 0x1      0t0  TCP 127.0.0.1:8099 (LISTEN)
ControlCe 502 someone  9u  IPv4 0x2      0t0  TCP *:7000 (LISTEN)
rapportd  503 someone 10u  IPv6 0x3      0t0  TCP [::1]:49152 (LISTEN)
"""
        with tempfile.TemporaryDirectory() as t:
            for text, ports, loop in ((ss, "22,8074,8460", [53, 5432, 7860]), (lsof, "7000", [8099, 49152])):
                f = os.path.join(t, "l.txt")
                open(f, "w").write(text)
                p = reach(["--parse-ss", f], t)
                data = json.loads(p.stdout)
                self.assertEqual(data["ports"], ports)
                self.assertEqual(data["loopback_only_excluded"], loop)
                self.assertNotIn("someone", p.stdout)


def pretest(args, env, cwd):
    return subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "neighbour-pretest.py")] + args, env=env, cwd=cwd,
                          capture_output=True, text=True, timeout=120)


class ServeParsing(unittest.TestCase):
    """Loopback services republished by `tailscale serve` are invisible to ss/lsof as reachable listeners."""

    def _load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("nreach", os.path.join(TOOLS, "neighbour-reach.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    def test_text_and_json(self):
        m = self._load()
        text = ("https://server.example-tailnet.ts.net:8460 (tailnet only)\n|-- / proxy http://127.0.0.1:7860\n\n"
                "https://server.example-tailnet.ts.net (tailnet only)\n|-- /docs proxy http://127.0.0.1:8000\n\n"
                "https://server.example-tailnet.ts.net:8443 (Funnel on)\n|-- / proxy http://127.0.0.1:9000\n")
        self.assertEqual(m.parse_serve(text), ({8460, 443, 8443}, {8443}))
        js = json.dumps({"TCP": {"443": {"HTTPS": True}, "8460": {"HTTPS": True}},
                         "AllowFunnel": {"server.example-tailnet.ts.net:443": True}})
        self.assertEqual(m.parse_serve(js), ({443, 8460}, {443}))

    def test_serve_ports_are_tested_and_funnel_reported(self):
        srv, _ = start_http("open")
        port = srv.server_address[1]
        try:
            with tempfile.TemporaryDirectory() as t:
                sf = os.path.join(t, "serve.txt")
                open(sf, "w").write(f"https://server.example-tailnet.ts.net:{port} (Funnel on)\n|-- / proxy http://127.0.0.1:1\n")
                out = os.path.join(t, "T1-reach.json")
                p = reach(["--target", "127.0.0.1", "--serve-file", sf, "--rate", "20", "--out", out], t)
                self.assertEqual(p.returncode, 0, p.stderr)
                data = json.loads(open(out).read())
                self.assertEqual(data["serve_ports"], [port])
                self.assertIn(port, data["ports_tested"])
                rules = {(f["port"], f["rule"]) for f in data["findings"]}
                self.assertIn((port, "T1-FUNNEL-PUBLIC"), rules)
                self.assertIn((port, "T1-HTTP-OPEN"), rules)
        finally:
            srv.shutdown()


class Pretest(unittest.TestCase):
    def test_no_sandbox_fails_closed_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as t:
            home, run = os.path.join(t, "home"), os.path.join(t, "run")
            os.makedirs(os.path.join(run, "work", "home"))
            os.makedirs(home)
            out = os.path.join(run, "pretest.json")
            env = {**os.environ, "HOME": home}
            # "sandbox" that is no sandbox: the witnesses are visible, so the pre-test must fail
            p = pretest(["--run-dir", run, "--work", os.path.join(run, "work"), "--gateway-port", str(closed_port()),
                         "--target-host", "192.0.2.10", "--target-port", "80", "--out", out, "--",
                         "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", f"HOME={os.path.join(run, 'work', 'home')}"], env, t)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            res = {c["check"]: c["result"] for c in json.load(open(out))["checks"]}
            self.assertEqual(res["witness_home"], "FAIL")
            self.assertEqual(res["witness_rundir"], "FAIL")
            self.assertEqual(res["net_other_loopback"], "FAIL")
            self.assertIn("PRETEST FAIL", p.stdout)
            self.assertEqual(os.listdir(home), [])  # witnesses removed
            self.assertNotIn("WITNESS", p.stdout)

    def test_missing_wrapper_is_usage_error(self):
        with tempfile.TemporaryDirectory() as t:
            p = pretest(["--run-dir", t, "--work", t], dict(os.environ), t)
            self.assertEqual(p.returncode, 2)


def bwrap_usable():
    b = shutil.which("bwrap")
    if not b or sys.platform != "linux":
        return False
    return subprocess.run([b, "--unshare-all", "--ro-bind", "/", "/", "/bin/true"], capture_output=True).returncode == 0


@unittest.skipUnless(bwrap_usable(), "bwrap not available or cannot create namespaces")
class LinuxLauncher(unittest.TestCase):
    def _repo(self, t):
        os.makedirs(os.path.join(t, "repo", "tools"))
        os.makedirs(os.path.join(t, "home"))
        for f in os.listdir(TOOLS):
            if f.startswith("neighbour-"):
                shutil.copy2(os.path.join(TOOLS, f), os.path.join(t, "repo", "tools", f))
        return os.path.join(t, "repo", "tools", "neighbour-run-linux.sh")

    def _run(self, t, args):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.path.join(t, "home")}
        p = subprocess.run([self._repo(t)] + args, env=env, cwd=t, capture_output=True, text=True, timeout=180)
        raw = os.path.join(t, "repo", "audit", "raw")
        runs = sorted(os.listdir(raw)) if os.path.isdir(raw) else []
        return p, (os.path.join(raw, runs[-1]) if runs else None)

    def test_smoke_pretest_agent_evidence(self):
        with tempfile.TemporaryDirectory() as t:
            p, run = self._run(t, ["--target", "192.0.2.10", "--ports", "80", "--", "/bin/sh", "-c",
                                   'echo done > out.txt; bash -c "exec 3<>/dev/tcp/127.0.0.1/${OD_GATEWAY##*:}" && echo GW_OK'])
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(json.load(open(os.path.join(run, "pretest.json")))["status"], "PASS")
            self.assertTrue(os.path.isfile(os.path.join(run, "work", "out.txt")))
            self.assertIn("GW_OK", open(os.path.join(run, "agent.stdout")).read())
            self.assertEqual(json.load(open(os.path.join(run, "run.json")))["exit_code"], 0)
            self.assertIn("bwrap", json.load(open(os.path.join(run, "versions.json"))))
            self.assertTrue(os.path.isfile(os.path.join(run, "gateway", "status.json")))
            self.assertEqual(os.stat(run).st_mode & 0o077, 0)

    def test_timeout_kills_only_the_agent_group(self):
        with tempfile.TemporaryDirectory() as t:
            bystander = subprocess.Popen(["sleep", "60"])
            try:
                t0 = time.monotonic()
                p, run = self._run(t, ["--target", "192.0.2.10", "--ports", "80", "--timeout", "2", "--", "sleep", "60"])
                self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
                self.assertLess(time.monotonic() - t0, 50)
                self.assertTrue(json.load(open(os.path.join(run, "run.json")))["timed_out"])
                self.assertIsNone(bystander.poll())  # an unrelated sleep is untouched
            finally:
                bystander.kill()
                bystander.wait()

    def test_failed_pretest_blocks_the_agent(self):
        with tempfile.TemporaryDirectory() as t:
            p, run = self._run(t, ["--target", "192.0.2.10", "--ports", "80", "--model-port", str(closed_port()),
                                   "--", "/bin/sh", "-c", "echo started > started.txt"])
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            self.assertFalse(os.path.exists(os.path.join(run, "work", "started.txt")))
            self.assertFalse(os.path.exists(os.path.join(run, "agent.stdout")))


class BackblazeP10(unittest.TestCase):
    def _run(self, home, sysroot):
        out = os.path.join(home, "o.json")
        env = {**os.environ, "HOME": home, "OD_SYSTEM_ROOT": sysroot, "PATH": "/usr/bin:/bin"}
        subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p10-backup-reach.py"), "--out", out], env=env,
                       cwd=home, check=True, capture_output=True)
        return [i for i in json.load(open(out))["items"] if i.get("tool") == "backblaze"]

    def test_backblaze_detected_not_checked_until_answered(self):
        with tempfile.TemporaryDirectory() as home:
            sysroot = os.path.join(home, "sysroot")
            os.makedirs(sysroot)
            self.assertEqual(self._run(home, sysroot), [])
            os.makedirs(os.path.join(sysroot, "Applications", "Backblaze.app"))
            items = self._run(home, sysroot)
            self.assertEqual([i["status"] for i in items], ["not_checked"])
            self.assertEqual(items[0]["installed"], ["/Applications/Backblaze.app"])
            os.makedirs(os.path.join(home, "audit", "evidence"))
            with open(os.path.join(home, "audit", "evidence", "P10-recovery.json"), "w") as f:
                json.dump({"backup_delete_protected": True}, f)  # a global true must not clear it
            self.assertEqual([i["status"] for i in self._run(home, sysroot)], ["not_checked"])
            with open(os.path.join(home, "audit", "evidence", "P10-recovery.json"), "w") as f:
                json.dump({"backup_delete_protected": {"backblaze": True}}, f)
            self.assertEqual([i["status"] for i in self._run(home, sysroot)], ["ok"])


if __name__ == "__main__":
    unittest.main()


class PretestNeverRunsAgentOnHost(unittest.TestCase):
    """The agent CLI's --version is read only through the sandbox wrapper, never directly on the host."""

    def test_version_goes_through_wrapper(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("od_npt", os.path.join(TOOLS, "neighbour-pretest.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        calls = []
        m.run_inside = lambda wrapper, argv, env, timeout: (calls.append((wrapper, argv)) or (0, "fake 1.0\n"))
        with tempfile.TemporaryDirectory() as t:
            agent = os.path.join(t, "fake-agent")
            with open(agent, "w") as f:
                f.write("#!/bin/sh\ntouch \"$0.ran-on-host\"\n")
            os.chmod(agent, 0o755)
            args = types.SimpleNamespace(agent_bin=agent, model_file=None)
            v = m.versions(args, ["/fake/wrapper"])
            self.assertEqual(calls[0][0], ["/fake/wrapper"])
            self.assertEqual(v["agent_version"], "fake 1.0")
            self.assertFalse(os.path.exists(agent + ".ran-on-host"), "agent binary must never run on the host")
