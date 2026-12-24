#!/usr/bin/env python3
"""Calibration tests (false positives seen on a real read-only Linux run). Each test proves the
old false positive is gone AND the matching true positive still fires.

1. P4 cooldowns: manager not installed -> INFO; repo without its own key inherits the user config.
2. P4 .pth: known-benign executable .pth (name AND imports match) -> INFO; anything else stays HIGH.
3. P5 agent reach: empty store dirs and credential-free files are not sensitive stores.
4. P8 SAST: cache/plugin/marker/user-glob excludes, counted in P8-coverage.txt; js-child-process-exec
   rule no longer fires on execFile/spawn with an argument array (semgrep test skipped if absent).
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
PY = sys.executable


def _write(path, text="", mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def _fakebin(td, names):
    d = os.path.join(td, "fakebin")
    os.makedirs(d, exist_ok=True)
    for n in names:
        _write(os.path.join(d, n), "#!/bin/sh\nexit 0\n", 0o755)
    return d


def _p4(home, out, path, projects=None, extra_env=None):
    cmd = [PY, "-B", os.path.join(TOOLS, "p4-supply-chain.py"), "--home", home, "--out", out]
    if projects is not None:
        pf = out + ".projects.txt"
        _write(pf, "".join(p + "\n" for p in projects))
        cmd += ["--projects-file", pf]
    env = dict(os.environ, PATH=path, HOME=home)
    for k in ("UV_CONFIG_FILE", "XDG_CONFIG_HOME", "NPM_CONFIG_USERCONFIG", "npm_config_userconfig"):
        env.pop(k, None)
    env.update(extra_env or {})
    subprocess.run(cmd, check=True, capture_output=True, env=env)
    with open(out) as f:
        return json.load(f)


def _cool(rep, eco, scope):
    return next(c for c in rep["package_cooldowns"] if c["ecosystem"] == eco and c["scope"] == scope)


class TestP4CooldownCalibration(unittest.TestCase):
    def test_not_installed_is_info_installed_is_high(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            os.makedirs(home)
            empty = os.path.join(td, "emptybin")
            os.makedirs(empty)
            # Old FP: no npm/pnpm/uv anywhere -> 3 HIGH. Now: INFO "not installed; preventive setting optional".
            rep = _p4(home, os.path.join(td, "a.json"), empty)
            for eco in ("npm", "pnpm", "uv"):
                c = _cool(rep, eco, "global")
                self.assertEqual(c["severity"], "INFO", eco)
                self.assertIn("not installed; preventive setting optional", c["detail"])
            self.assertEqual(rep["cooldown_missing_count"], 0)
            self.assertEqual(rep["cooldown_optional_count"], 3)
            # True positive: installed (binary on PATH) and not configured -> HIGH.
            rep2 = _p4(home, os.path.join(td, "b.json"), _fakebin(td, ["npm", "pnpm", "uv"]))
            for eco in ("npm", "pnpm", "uv"):
                self.assertEqual(_cool(rep2, eco, "global")["severity"], "HIGH", eco)
            self.assertEqual(rep2["cooldown_missing_count"], 3)
            # Installed in a home-local bin dir (not on PATH) also counts as installed.
            _write(os.path.join(home, ".local", "bin", "uv"), "#!/bin/sh\n", 0o755)
            rep3 = _p4(home, os.path.join(td, "c.json"), empty)
            self.assertEqual(_cool(rep3, "uv", "global")["severity"], "HIGH")
            # A user config file without the binary also counts as installed (weak config -> HIGH).
            _write(os.path.join(home, ".npmrc"), "min-release-age=1\n")
            rep4 = _p4(home, os.path.join(td, "d.json"), empty)
            self.assertEqual(_cool(rep4, "npm", "global")["severity"], "HIGH")

    def test_fixloop_does_not_write_config_for_uninstalled_manager(self):
        spec = importlib.util.spec_from_file_location("od_fixloop_cal", os.path.join(TOOLS, "fixloop.py"))
        fl = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fl)
        with tempfile.TemporaryDirectory() as td:
            ev = os.path.join(td, "evidence")
            os.makedirs(ev)
            _write(os.path.join(ev, "P4-supply-chain.json"), json.dumps({"package_cooldowns": [
                {"ecosystem": "pnpm", "scope": "global", "severity": "INFO"},
                {"ecosystem": "npm", "scope": "global", "severity": "HIGH"}]}))
            self.assertFalse(fl.op_needed({"only_if_rule_scope": "pnpm"}, {"audit": td}))
            self.assertTrue(fl.op_needed({"only_if_rule_scope": "npm"}, {"audit": td}))

    def test_repo_inherits_user_level_uv_npm_pnpm(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            path = _fakebin(td, ["npm", "pnpm", "uv"])
            _write(os.path.join(home, ".config", "uv", "uv.toml"), 'exclude-newer = "7 days"\n')
            _write(os.path.join(home, ".npmrc"), "min-release-age=7\nminimum-release-age=10080\n")
            repo_ok = os.path.join(td, "repo-inherit")
            _write(os.path.join(repo_ok, "pyproject.toml"), '[project]\nname = "x"\n')
            _write(os.path.join(repo_ok, ".npmrc"), "registry=https://registry.npmjs.org/\n")
            _write(os.path.join(repo_ok, "pnpm-workspace.yaml"), "packages:\n  - 'pkgs/*'\n")
            repo_weak = os.path.join(td, "repo-weak")
            _write(os.path.join(repo_weak, "pyproject.toml"), '[tool.uv]\nexclude-newer = "1 day"\n')
            _write(os.path.join(repo_weak, ".npmrc"), "min-release-age=2\n")
            _write(os.path.join(repo_weak, "pnpm-workspace.yaml"), "minimumReleaseAge: 60\n")
            rep = _p4(home, os.path.join(td, "r.json"), path, projects=[repo_ok, repo_weak])
            # Old FP: repo without its own key -> HIGH. Now inherits the user config -> PASS.
            for eco in ("uv", "npm", "pnpm"):
                c = _cool(rep, eco, repo_ok)
                self.assertEqual(c["severity"], "PASS", eco)
                self.assertTrue(c.get("inherited_from_user_config"), eco)
            # True positive: repo overrides with a weaker value -> HIGH (project wins per key).
            for eco in ("uv", "npm", "pnpm"):
                self.assertEqual(_cool(rep, eco, repo_weak)["severity"], "HIGH", eco)
            # No user config at all: repo without key still HIGH.
            home2 = os.path.join(td, "home2")
            os.makedirs(home2)
            rep2 = _p4(home2, os.path.join(td, "r2.json"), path, projects=[repo_ok])
            self.assertEqual(_cool(rep2, "uv", repo_ok)["severity"], "HIGH")
            # $UV_CONFIG_FILE / $XDG_CONFIG_HOME are honoured for the real (=$HOME) home.
            alt = os.path.join(td, "alt-uv.toml")
            _write(alt, 'exclude-newer = "P10D"\n')
            rep3 = _p4(home2, os.path.join(td, "r3.json"), path, projects=[repo_ok], extra_env={"UV_CONFIG_FILE": alt})
            self.assertEqual(_cool(rep3, "uv", "global")["severity"], "PASS")
            self.assertEqual(_cool(rep3, "uv", repo_ok)["severity"], "PASS")
            xdg = os.path.join(td, "xdg")
            _write(os.path.join(xdg, "uv", "uv.toml"), 'exclude-newer = "14 days"\n')
            rep4 = _p4(home2, os.path.join(td, "r4.json"), path, extra_env={"XDG_CONFIG_HOME": xdg})
            self.assertEqual(_cool(rep4, "uv", "global")["severity"], "PASS")


class TestP4PthCalibration(unittest.TestCase):
    def test_known_benign_pth_info_unknown_high(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            sp = os.path.join(home, ".venv", "lib", "python3.12", "site-packages")
            benign = {
                "distutils-precedence.pth": "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n",
                "_virtualenv.pth": "import _virtualenv\n",
                "__editable__.mypkg-0.1.pth": "import __editable___mypkg_0_1_finder; __editable___mypkg_0_1_finder.install()\n",
                "coverage.pth": "import coverage; coverage.process_startup()\n",
                "zope.interface-5.0-py3.12-nspkg.pth": "import sys, types, os;has_mfs = sys.version_info > (3, 5);p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('zope',));importlib = has_mfs and __import__('importlib.util');has_mfs and __import__('importlib.machinery');m = has_mfs and sys.modules.setdefault('zope', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('zope', [os.path.dirname(p)])));m = m or sys.modules.setdefault('zope', types.ModuleType('zope'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)\n",
            }
            hostile = {
                "unknown-hook.pth": "import os\n",  # unknown name: stays HIGH
                "evil-nspkg.pth": "import sys, subprocess; subprocess.Popen(['id'])\n",  # benign name pattern, hostile imports
            }
            for n, t in {**benign, **hostile}.items():
                _write(os.path.join(sp, n), t)
            # The benign name with hostile content, in a second venv
            sp2 = os.path.join(home, "venv", "lib", "python3.12", "site-packages")
            _write(os.path.join(sp2, "_virtualenv.pth"), "import _virtualenv; exec(__import__('base64').b64decode('cHJpbnQoMSk='))\n")
            empty = os.path.join(td, "e")
            os.makedirs(empty)
            rep = _p4(home, os.path.join(td, "p.json"), empty)
            by = {(os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(p["path"]))))), os.path.basename(p["path"])): p
                  for p in rep["pth_files"]}
            for n in benign:
                p = by[(".venv", n)]
                self.assertTrue(p["executable_import_line"], n)
                self.assertEqual(p["severity"], "INFO", n)
                self.assertTrue(p.get("attribution"), n)
            for n in hostile:
                self.assertEqual(by[(".venv", n)]["severity"], "HIGH", n)
                self.assertNotIn("attribution", by[(".venv", n)])
            self.assertEqual(by[("venv", "_virtualenv.pth")]["severity"], "HIGH")
            self.assertEqual(rep["pth_unattributed_executable_count"], 3)
            self.assertEqual(rep["pth_executable_count"], 8)


class TestP5StoreCalibration(unittest.TestCase):
    def _run(self, td, home):
        fw = os.path.join(td, "fw.txt")
        _write(fw, "chain input { type filter hook input priority 0; policy drop; }\n")
        out = os.path.join(td, "p5-%d.json" % len(os.listdir(td)))
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy")}
        subprocess.run([PY, "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home, "--firewall-file", fw, "--out", out],
                       check=True, capture_output=True, env=env)
        with open(out) as f:
            raw = f.read()
        return json.loads(raw)["agent_reach"], raw

    def test_empty_dirs_and_tokenless_files_are_not_stores(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            _write(os.path.join(home, ".claude", "settings.json"), json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
            os.makedirs(os.path.join(home, ".aws"))
            os.makedirs(os.path.join(home, ".kube", "cache"))  # nested but empty
            _write(os.path.join(home, ".npmrc"), "registry=https://registry.npmjs.org/\nmin-release-age=7\n")
            _write(os.path.join(home, ".pypirc"), "[distutils]\nindex-servers = pypi\n")
            # Old FP: bypass agent + open egress + empty ~/.aws / token-free ~/.npmrc -> CRITICAL.
            ar, _ = self._run(td, home)
            self.assertEqual(ar["owned_sensitive_stores"], [])
            self.assertEqual(ar["severity"], "INFO")
            # True positive: credentials inside the directory store.
            _write(os.path.join(home, ".aws", "credentials"), "[default]\naws_access_key_id = SYNTHETIC\n")
            ar, _ = self._run(td, home)
            self.assertEqual(ar["severity"], "CRITICAL")
            self.assertEqual(ar["owned_sensitive_stores"], [".aws"])
            # True positive: an npm auth token line; the token value never reaches evidence.
            tok = "SYNTHETIC_NPM_TOKEN_CAL_4242"
            _write(os.path.join(home, ".npmrc"), f"//registry.npmjs.org/:_authToken={tok}\n")
            ar, raw = self._run(td, home)
            self.assertIn(".npmrc", ar["owned_sensitive_stores"])
            self.assertNotIn(tok, raw)


def _semgrep():
    s = os.environ.get("SEMGREP") or shutil.which("semgrep")
    return s if s and os.path.isfile(s) else None


class TestP8Calibration(unittest.TestCase):
    def _workdir(self, td):
        wd = os.path.join(td, "wd")
        os.makedirs(os.path.join(wd, "audit", "raw"))
        os.makedirs(os.path.join(wd, "audit", "evidence"))
        os.symlink(TOOLS, os.path.join(wd, "tools"))
        return wd

    def test_p8_step_excludes_and_counts(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.realpath(os.path.join(td, "home"))
            repos = {
                "keep": os.path.join(home, "src", "app"),
                "cache": os.path.join(home, ".cache", "uv", "git-v0", "checkouts", "x"),
                "codex": os.path.join(home, ".codex-work", ".tmp", "plugins"),
                "mkt": os.path.join(home, ".claude", "plugins", "marketplaces", "official"),
                "marker": os.path.join(home, "eval", "bench"),
                "user": os.path.join(home, "work", "vuln-fixtures"),
            }
            for r in repos.values():
                _write(os.path.join(r, "main.py"), "import os\nos.system('id')\n")
            _write(os.path.join(repos["marker"], ".od-benchmark"))
            # A deliberately vulnerable subfolder INSIDE a kept repo, marked as benchmark.
            _write(os.path.join(repos["keep"], "tests", "bench", ".od-benchmark"))
            _write(os.path.join(repos["keep"], "tests", "bench", "vuln.py"), "import os\nos.system('id')\n")
            wd = self._workdir(td)
            _write(os.path.join(wd, "audit", "projects.txt"), "".join(r + "\n" for r in repos.values()))
            _write(os.path.join(wd, "audit", "sast-exclude.txt"), "# synthetic\n~/work/vuln-*/**\n")
            # Fake Semgrep: one result per .py file of the scanned project (records what was scanned).
            fake = os.path.join(td, "fake-semgrep")
            _write(fake, "#!/usr/bin/env python3\n"
                         "import json, os, sys\n"
                         "a = sys.argv; out = a[a.index('--output') + 1]; proj = a[-1]\n"
                         "res = []\n"
                         "for dp, dn, fn in os.walk(proj):\n"
                         "    for f in fn:\n"
                         "        if f.endswith('.py'):\n"
                         "            res.append({'path': os.path.join(dp, f), 'check_id': 'tools.py-os-system', 'start': {'line': 2}, 'extra': {'severity': 'WARNING', 'message': 'm'}})\n"
                         "json.dump({'results': res, 'errors': [], 'paths': {'scanned': [r['path'] for r in res]}}, open(out, 'w'))\n", 0o755)
            spec = importlib.util.spec_from_file_location("od_pass1_cal", os.path.join(TOOLS, "pass1_steps.py"))
            steps = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(steps)
            env = dict(os.environ, HOME=home, SEMGREP=fake, RULES=os.path.join(TOOLS, "rules.yml"))
            p = subprocess.run(["/bin/bash", "-c", steps.FIXED_STEPS["P8"]], cwd=wd, env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            ev = os.path.join(wd, "audit", "evidence")
            with open(os.path.join(wd, "audit", "raw", "P8-targets.txt")) as f:
                self.assertEqual([ln.strip() for ln in f if ln.strip()], [repos["keep"]])
            with open(os.path.join(ev, "P8-sast-summary.tsv")) as f:
                rows = [ln.split("\t") for ln in f.read().splitlines()[1:]]
            self.assertEqual([r[0] for r in rows], ["~/src/app/main.py"])  # true positive kept
            with open(os.path.join(ev, "P8-coverage.txt")) as f:
                cov = f.read()
            self.assertIn("excluded_results=1", cov)  # the marked benchmark subfolder, counted
            self.assertIn("excluded_projects=5", cov)
            for reason in ("~/.cache/**", "~/.codex*/.tmp/**", "~/.claude/plugins/marketplaces/**", "~/work/vuln-*/**", ".od-benchmark"):
                self.assertIn(reason, cov)
            with open(os.path.join(ev, "P8-coverage-gaps.txt")) as f:
                self.assertEqual(f.read(), "")

    def test_rules_sha256_matches(self):
        with open(os.path.join(TOOLS, "rules.yml"), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        with open(os.path.join(TOOLS, "rules.yml.sha256")) as f:
            self.assertEqual(f.read(), f"{digest}  rules.yml\n")

    @unittest.skipUnless(_semgrep(), "semgrep not available (set SEMGREP=/path/to/semgrep)")
    def test_js_child_process_rule(self):
        js = (
            "const cp = require('child_process');\n"
            "const { exec, execSync, execFile, execFileSync, spawn } = require('child_process');\n"
            "function a(x) { execFile('git', ['log', x]); }\n"                    # 3 FP
            "function b(x) { spawn('git', ['log', x]); }\n"                       # 4 FP
            "function c(x) { execFileSync('git', ['log', x], {cwd: '/'}); }\n"    # 5 FP
            "function d(x) { cp.execFile('git', ['log', x]); }\n"                 # 6 FP
            "async function e(x) { await exec('git', ['log', x]); }\n"            # 7 FP (promisified execFile)
            "function f() { execSync('git status'); }\n"                          # 8 FP (constant command)
            "function g(x) { exec(`ls ${x}`); }\n"                                # 9 TP template string
            "function h(x) { execSync('ls ' + x); }\n"                            # 10 TP concatenation
            "function i(x) { cp.exec(x); }\n"                                     # 11 TP dynamic
            "function j(x) { spawn('ls', [x], {shell: true}); }\n"                # 12 TP shell: true
        )
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            _write(os.path.join(src, "a.js"), js)
            out = os.path.join(td, "o.json")
            subprocess.run([_semgrep(), "scan", "--config", os.path.join(TOOLS, "rules.yml"), "--metrics", "off",
                            "--disable-version-check", "--json", "--output", out, src], capture_output=True)
            with open(out) as f:
                d = json.load(f)
            self.assertEqual(d.get("errors"), [])
            lines = sorted(r["start"]["line"] for r in d["results"] if r["check_id"].endswith("js-child-process-exec"))
            self.assertEqual(lines, [9, 10, 11, 12])


if __name__ == "__main__":
    unittest.main()
