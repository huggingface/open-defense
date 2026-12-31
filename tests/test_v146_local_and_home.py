"""v1.4.6 checks: passwordless sudo and agents as root (P6.7), app/browser updates and pending reboot (P4.7),
and the home-network test T4 (`open-defense test home`).

Synthetic fixtures only: fake sudo/dpkg/apt/brew/snap outputs, fake nmap XML, fake upnpc output, fake
nuclei JSONL, a fake KEV/NVD feed. No real network scan: nmap, nuclei and upnpc are never executed (a fake
runner answers), and no request leaves the machine (a fake fetch answers).
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
MAP = os.path.join(ROOT, "coverage.yaml")
sys.path.insert(0, ROOT)

from open_defense import cli  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


priv = load("od_p6_priv_ut", os.path.join(TOOLS, "p6-privileges.py"))
apps = load("od_p4_apps_ut", os.path.join(TOOLS, "p4-apps-updates.py"))
hs = load("od_home_scan_ut", os.path.join(TOOLS, "home_scan.py"))
cov = load("od_cov_v146_ut", os.path.join(TOOLS, "coverage.py"))
steps = load("od_steps_v146_ut", os.path.join(TOOLS, "pass1_steps.py"))
fl = load("od_fixloop_v146_ut", os.path.join(TOOLS, "fixloop.py"))
BUILDER = os.path.join(TOOLS, "build-report.py")

SECRET = "SYNTHETIC_NOT_A_SECRET_7f3a"
# Public-looking addresses so the "global address" guards accept them; nothing is ever sent to them (fake runner/fetch).
HOME_V4, HOTSPOT_V4 = "5.6.7.8", "9.10.11.12"


def fake_bin(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
    return p


SUDO_ALL = """Matching Defaults entries for alice on box:
    env_reset

User alice may run the following commands on box:
    (ALL : ALL) NOPASSWD: ALL
"""
SUDO_LIMITED = """User alice may run the following commands on box:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/bin/systemctl restart myapp --token %s, /usr/bin/apt-get
        update
    (root) NOPASSWD: /opt/x/run.sh, PASSWD: /usr/bin/vim
""" % SECRET


class P6Privileges(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-p6p-")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def run_tool(self, sudo_text=None, rc=0, procs="PROC pid=10 uid=1000 name=claude\n", euid=1000, path_env=None):
        pf = os.path.join(self.td, "P5-procs.txt")
        if procs is None:
            pf = os.path.join(self.td, "missing.txt")
        else:
            open(pf, "w").write(procs)
        out = os.path.join(self.td, "P6-privileges.json")
        args = [sys.executable, "-B", os.path.join(TOOLS, "p6-privileges.py"), "--procs", pf, "--out", out, "--euid", str(euid)]
        if sudo_text is not None:
            sf = os.path.join(self.td, "sudo.txt")
            open(sf, "w").write(sudo_text)
            args += ["--sudo-output", sf, "--sudo-rc", str(rc)]
        env = dict(os.environ, PATH=path_env) if path_env is not None else None
        subprocess.run(args, check=True, capture_output=True, env=env)
        data = json.load(open(out))
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        return {i["check"]: i for i in data["items"]}, open(out).read()

    def test_nopasswd_all_with_agents_is_critical(self):
        items, _ = self.run_tool(SUDO_ALL)
        self.assertEqual(items["sudo_nopasswd"]["status"], "finding")
        self.assertEqual(items["sudo_nopasswd"]["severity"], "CRITICAL")

    def test_nopasswd_all_without_agents_is_high_and_unknown_agents_count_as_present(self):
        items, _ = self.run_tool(SUDO_ALL, procs="PROC pid=3 uid=1000 name=chrome\n")
        self.assertEqual(items["sudo_nopasswd"]["severity"], "HIGH")
        items, _ = self.run_tool(SUDO_ALL, procs=None)
        self.assertEqual(items["sudo_nopasswd"]["severity"], "CRITICAL")
        self.assertEqual(items["agents_as_root"]["status"], "not_checked")

    def test_limited_nopasswd_is_medium_and_keeps_binary_names_only(self):
        items, raw = self.run_tool(SUDO_LIMITED)
        s = items["sudo_nopasswd"]
        self.assertEqual(s["severity"], "MEDIUM")
        self.assertEqual(s["commands"], ["apt-get", "run.sh", "systemctl"])
        self.assertNotIn(SECRET, raw)
        self.assertNotIn("restart", raw)
        self.assertNotIn("vim", s["commands"])  # PASSWD: resets the tag

    def test_wildcard_or_shell_is_root_equivalent(self):
        items, _ = self.run_tool("User a may run the following commands on b:\n    (root) NOPASSWD: /usr/bin/apt-get *\n")
        self.assertEqual(items["sudo_nopasswd"]["scope"], "root_equivalent")
        items, _ = self.run_tool("User a may run the following commands on b:\n    (root) NOPASSWD: /usr/bin/vim /etc/hosts\n")
        self.assertEqual(items["sudo_nopasswd"]["scope"], "root_equivalent")

    def test_password_required_is_ok_and_unknown_errors_are_not_checked(self):
        items, _ = self.run_tool("sudo: a password is required\n", rc=1)
        self.assertEqual(items["sudo_nopasswd"]["status"], "ok")
        items, _ = self.run_tool("Sorry, user alice may not run sudo on box.\n", rc=1)
        self.assertEqual(items["sudo_nopasswd"]["status"], "ok")
        items, _ = self.run_tool("sudo: unable to resolve host\n", rc=1)
        self.assertEqual(items["sudo_nopasswd"]["status"], "not_checked")
        items, _ = self.run_tool("", rc=0)
        self.assertEqual(items["sudo_nopasswd"]["status"], "not_checked")

    def test_missing_sudo_and_timeout_are_not_checked(self):
        empty = os.path.join(self.td, "empty-bin")
        os.makedirs(empty)
        items, _ = self.run_tool(None, path_env=empty)
        self.assertEqual(items["sudo_nopasswd"]["status"], "not_checked")
        with mock.patch.object(priv.shutil, "which", return_value="/usr/bin/sudo"), \
                mock.patch.object(priv, "run", return_value=("timeout", "", "")):
            self.assertEqual(priv.sudo_check(True, euid=1000)["status"], "not_checked")

    def test_real_sudo_is_called_non_interactively(self):
        calls = []
        with mock.patch.object(priv.shutil, "which", return_value="/usr/bin/sudo"), \
                mock.patch.object(priv, "run", side_effect=lambda c, timeout=5: calls.append(c) or (1, "", "sudo: a password is required")):
            self.assertEqual(priv.sudo_check(False, euid=1000)["status"], "ok")
        self.assertEqual(calls, [["sudo", "-n", "-l"]])

    def test_agents_as_root(self):
        items, _ = self.run_tool("sudo: a password is required\n", rc=1,
                                 procs="PROC pid=1 uid=0 name=claude\nPROC pid=2 uid=0 name=UserEventAgent\nPROC pid=3 uid=501 name=codex\n")
        a = items["agents_as_root"]
        self.assertEqual((a["status"], a["severity"]), ("finding", "CRITICAL"))
        self.assertEqual(a["processes"], ["claude"])
        self.assertEqual(a["review_root_names"], ["UserEventAgent"])
        items, _ = self.run_tool("sudo: a password is required\n", rc=1, procs="PROC pid=2 uid=0 name=amazon-ssm-agent\n")
        self.assertEqual(items["agents_as_root"]["status"], "ok")
        self.assertEqual(items["agents_as_root"]["review_root_names"], ["amazon-ssm-agent"])

    def test_audit_as_root(self):
        items, _ = self.run_tool(SUDO_ALL, procs="", euid=0)
        self.assertEqual(items["sudo_nopasswd"]["status"], "not_checked")
        self.assertEqual(items["agents_as_root"]["severity"], "HIGH")


APT_LIST = """Listing...
firefox-esr/stable-security 128.6.0esr-1~deb12u1 amd64 [upgradable from: 128.5.0esr-1~deb12u1]
openssh-client/stable 1:9.2p1-2+deb12u4 amd64 [upgradable from: 1:9.2p1-2+deb12u3]
libfoo1/stable-security 2.0-1 amd64 [upgradable from: 1.9-1]
vim/stable 2:9.0-2 amd64 [upgradable from: 2:9.0-1]
"""
DPKG = "firefox-esr\t128.5.0esr-1~deb12u1\tii \nopenssh-client\t1:9.2p1-2+deb12u3\tii \nvim\t2:9.0-1\tii \n"
BREW_JSON = {"formulae": [{"name": "curl", "installed_versions": ["8.5.0"], "current_version": "8.6.0"},
                          {"name": "jq", "installed_versions": ["1.7"], "current_version": "1.7.1"},
                          {"name": "tree", "installed_versions": ["2.0"], "current_version": "2.1"}],
             "casks": [{"name": "firefox", "installed_versions": ["121.0"], "current_version": "122.0"},
                       {"name": "slack", "installed_versions": ["4.1"], "current_version": "4.2"}]}
SU_RESTART = """Software Update Tool

Software Update found the following new or updated software:
* Label: macOS Tahoe 26.7.4-25G429
\tTitle: macOS Tahoe 26.7.4, Version: 26.7.4, Size: 2939243KiB, Recommended: YES, Action: restart,
* Label: Safari-19.1
\tTitle: Safari, Version: 19.1, Size: 123KiB, Recommended: YES,
"""


class P4AppsUpdates(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-p4a-")
        self.bin = os.path.join(self.td, "bin")
        self.root = os.path.join(self.td, "root")
        os.makedirs(self.bin)
        os.makedirs(os.path.join(self.root, "var/lib/apt/lists"))
        self.lists = os.path.join(self.root, "var/lib/apt/lists/deb.debian.org_dists_bookworm_InRelease")
        open(self.lists, "w").close()
        self.path = mock.patch.dict(os.environ, {"PATH": self.bin})
        self.path.start()

    def tearDown(self):
        self.path.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def apt(self, listing=APT_LIST, dpkg=DPKG):
        open(os.path.join(self.bin, "dpkg.out"), "w").write(dpkg)
        open(os.path.join(self.bin, "apt.out"), "w").write(listing)
        fake_bin(self.bin, "dpkg-query", f'/bin/cat "{self.bin}/dpkg.out"')
        fake_bin(self.bin, "apt", f'/bin/cat "{self.bin}/apt.out"')

    def items(self, plat="linux", updates=None):
        with mock.patch.object(apps, "find_brew", return_value=None):
            its, _ = apps.collect(plat, self.root, updates)
        return {i["check"]: i for i in its}

    def test_linux_browser_high_network_medium_others_info(self):
        self.apt()
        it = self.items()
        self.assertEqual((it["browser_updates"]["status"], it["browser_updates"]["severity"]), ("finding", "HIGH"))
        self.assertEqual(it["browser_updates"]["outdated"][0]["name"], "firefox-esr")
        a = it["app_updates"]
        self.assertEqual(a["severity"], "MEDIUM")
        self.assertEqual(sorted(x["name"] for x in a["outdated"]), ["libfoo1", "openssh-client"])
        self.assertEqual((it["other_updates"]["severity"], it["other_updates"]["count"]), ("INFO", 1))
        self.assertEqual(it["snap_flatpak"]["status"], "ok")

    def test_stale_apt_lists_are_not_checked_unless_already_outdated(self):
        self.apt(listing="Listing...\n")
        old = time.time() - 30 * 86400
        os.utime(self.lists, (old, old))
        it = self.items()
        self.assertEqual(it["browser_updates"]["status"], "not_checked")
        self.assertEqual(it["app_updates"]["status"], "not_checked")
        self.apt()
        it = self.items()
        self.assertEqual(it["browser_updates"]["status"], "finding")
        self.assertIn("30", it["browser_updates"]["detail"])

    def test_no_dpkg_and_failing_apt_are_not_checked(self):
        it = self.items()
        for c in ("browser_updates", "app_updates", "other_updates"):
            self.assertEqual(it[c]["status"], "not_checked", c)
        self.apt()
        fake_bin(self.bin, "apt", "exit 100")
        self.assertEqual(self.items()["browser_updates"]["status"], "not_checked")

    def test_snap_flatpak_inventory_only(self):
        self.apt()
        fake_bin(self.bin, "snap", 'case "$1" in list) printf "Name Version Rev\\nfirefox 133 1\\ncore22 1 2\\n";; *) /usr/bin/touch "%s/snap-network-called";; esac' % self.bin)
        it = self.items()
        self.assertEqual(it["snap_flatpak"]["status"], "not_checked")
        self.assertEqual(it["snap_flatpak"]["inventory"]["snap"], ["firefox", "core22"])
        self.assertFalse(os.path.exists(os.path.join(self.bin, "snap-network-called")))

    def test_reboot_flag_file_and_kernel_compare(self):
        self.apt()
        flag = os.path.join(self.root, "var/run/reboot-required")
        os.makedirs(os.path.dirname(flag))
        open(flag, "w").write("*** System restart required ***\n")
        open(flag + ".pkgs", "w").write("linux-image-6.1.0-30\nlibc6\nlibc6\n")
        r = self.items()["reboot_required"]
        self.assertEqual((r["status"], r["severity"], r["package_count"]), ("finding", "MEDIUM", 2))
        old = time.time() - 20 * 86400
        os.utime(flag, (old, old))
        self.assertEqual(self.items()["reboot_required"]["severity"], "HIGH")
        os.unlink(flag)
        mods = os.path.join(self.root, "lib/modules")
        for k in ("6.1.0-28-amd64", "6.1.0-30-amd64"):
            os.makedirs(os.path.join(mods, k))
        with mock.patch.dict(os.environ, {"OD_UNAME_R": "6.1.0-28-amd64"}):
            r = self.items()["reboot_required"]
        self.assertEqual((r["status"], r["severity"]), ("finding", "MEDIUM"))
        with mock.patch.dict(os.environ, {"OD_UNAME_R": "6.1.0-30-amd64"}):
            self.assertEqual(self.items()["reboot_required"]["status"], "ok")
        with mock.patch.dict(os.environ, {"OD_UNAME_R": "5.15.0-custom"}):
            self.assertEqual(self.items()["reboot_required"]["status"], "not_checked")

    def test_macos_brew_classification_and_restart(self):
        info = {"network_guard": "sandbox-exec", "brew_api_age_days": 1.0}
        with mock.patch.object(apps, "brew_outdated", return_value=(BREW_JSON, info)):
            its, cache = apps.collect("macos", self.root, SU_RESTART)
        it = {i["check"]: i for i in its}
        self.assertEqual((it["browser_updates"]["severity"], it["browser_updates"]["outdated"][0]["name"]), ("HIGH", "firefox"))
        self.assertEqual(sorted(x["name"] for x in it["app_updates"]["outdated"]), ["curl", "slack"])
        self.assertEqual(it["other_updates"]["count"], 2)
        # macOS: available restart updates are named, never a pending reboot (P4-030 covers them)
        self.assertEqual(it["reboot_required"]["status"], "not_checked")
        self.assertEqual(it["reboot_required"]["available_restart_updates"], ["macOS Tahoe 26.7.4"])

    def test_macos_without_brew_and_stale_browser_bundle(self):
        plist = os.path.join(self.root, "Applications", "Google Chrome.app", "Contents", "Info.plist")
        os.makedirs(os.path.dirname(plist))
        import plistlib
        with open(plist, "wb") as f:
            plistlib.dump({"CFBundleShortVersionString": "131.0.1"}, f)
        old = time.time() - 60 * 86400
        os.utime(plist, (old, old))
        with mock.patch.object(apps, "brew_outdated", return_value=(None, {"reason": "Homebrew not installed"})):
            its, _ = apps.collect("macos", self.root, None)
        it = {i["check"]: i for i in its}
        self.assertEqual((it["browser_updates"]["rule"], it["browser_updates"]["severity"]), ("browser_stale", "MEDIUM"))
        self.assertIn("chrome://settings/help", it["browser_updates"]["detail"])
        self.assertEqual(it["app_updates"]["status"], "not_checked")
        self.assertEqual(it["reboot_required"]["status"], "not_checked")
        os.utime(plist, None)
        with mock.patch.object(apps, "brew_outdated", return_value=(None, {"reason": "x"})):
            its, _ = apps.collect("macos", self.root, "Software Update Tool\n\nNo new software available.\n")
        it = {i["check"]: i for i in its}
        self.assertEqual(it["browser_updates"]["status"], "ok")
        self.assertEqual(it["reboot_required"]["status"], "not_checked")

    def test_brew_runs_only_with_local_api_cache_no_auto_update_and_no_network_sandbox(self):
        cache = os.path.join(self.td, "brewcache")
        log = os.path.join(self.td, "brew.log")
        fake_bin(self.bin, "brew", f'echo "$HOMEBREW_NO_AUTO_UPDATE $*" >> "{log}"; case "$1" in --cache) echo "{cache}";; '
                                   f'outdated) echo \'{json.dumps(BREW_JSON)}\';; esac')
        fake_bin(self.bin, "sandbox-exec", f'echo "SANDBOX $2" >> "{log}"; shift 2; exec "$@"')
        data, info = apps.brew_outdated("macos")
        self.assertIsNone(data)
        self.assertIn("API cache missing", info["reason"])
        self.assertNotIn("outdated", open(log).read())
        os.makedirs(os.path.join(cache, "api"))
        open(os.path.join(cache, "api", "formula.jws.json"), "w").write("{}")
        data, info = apps.brew_outdated("macos")
        self.assertEqual(data["casks"][0]["name"], "firefox")
        text = open(log).read()
        self.assertIn("SANDBOX (version 1)(allow default)(deny network*)", text)
        self.assertIn("1 outdated --json=v2", text)
        self.assertIn("sandbox-exec", info["network_guard"])

    def test_cli_tool_writes_private_json(self):
        self.apt()
        out = os.path.join(self.td, "P4-apps-updates.json")
        subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p4-apps-updates.py"), "--platform", "linux", "--root", self.root,
                        "--updates-file", os.path.join(self.td, "none.txt"), "--out", out], check=True, capture_output=True,
                       env=dict(os.environ, PATH=self.bin))
        data = json.load(open(out))
        self.assertEqual([i["check"] for i in data["items"]],
                         ["browser_updates", "app_updates", "other_updates", "snap_flatpak", "reboot_required"])
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)


class Pass1Wiring(unittest.TestCase):
    def test_steps_run_new_tools_in_order_with_no_network_command(self):
        p4, p6 = steps.FIXED_STEPS["P4"], steps.FIXED_STEPS["P6"]
        self.assertIn("p4-apps-updates.py --updates-file ./audit/evidence/P4-updates.txt --out ./audit/evidence/P4-apps-updates.json", p4)
        self.assertLess(p4.index("P4-updates.txt"), p4.index("p4-apps-updates.py"))
        self.assertIn("p6-privileges.py --procs ./audit/evidence/P5-procs.txt --out ./audit/evidence/P6-privileges.json", p6)
        self.assertLess(steps.STEP_ORDER.index("P5"), steps.STEP_ORDER.index("P6"))
        for tool in ("p4-apps-updates.py", "p6-privileges.py"):
            src = open(os.path.join(TOOLS, tool)).read()
            self.assertNotIn("urllib", src)
            self.assertNotIn("socket", src)
            for cmd in ('"refresh"', '"remote-ls"', '"update"]', '"--scan"'):
                self.assertNotIn(cmd, src, f"{tool} must not call a networked subcommand ({cmd})")
        guide = open(os.path.join(ROOT, "agent-guide.md")).read()
        self.assertTrue("p4-apps-updates.py" in guide and "p6-privileges.py" in guide, "agent-guide.md lists the new [LOCAL] commands")

    def test_coverage_new_checks_fail_closed(self):
        td = tempfile.mkdtemp(prefix="od-cov146-")
        try:
            ev = os.path.join(td, "audit", "evidence")
            os.makedirs(ev)
            res = cov.compute(os.path.join(td, "audit"), MAP, "linux")
            by = {c["id"]: c for a in res["areas"] for c in a["checks"]}
            for cid in ("2.root_and_sudo", "3.app_updates", "3.reboot_pending", "5.upnp_mappings", "5.external_scan", "13.t4"):
                self.assertEqual(by[cid]["status"], "NOT_CHECKED", cid)
            items = [{"check": c, "status": "ok"} for c in ("browser_updates", "app_updates", "other_updates", "reboot_required")]
            json.dump({"items": items + [{"check": "snap_flatpak", "status": "not_checked"}]}, open(os.path.join(ev, "P4-apps-updates.json"), "w"))
            json.dump({"items": [{"check": "sudo_nopasswd", "status": "finding"}, {"check": "agents_as_root", "status": "ok"}]},
                      open(os.path.join(ev, "P6-privileges.json"), "w"))
            json.dump({"check": "T4-home-network", "coverage": "INCOMPLETE", "upnp": {"checked": True}, "external": {"checked": False},
                       "sections": {}, "findings": []}, open(os.path.join(ev, "T4-home.json"), "w"))
            res = cov.compute(os.path.join(td, "audit"), MAP, "linux")
            by = {c["id"]: c for a in res["areas"] for c in a["checks"]}
            self.assertEqual(by["2.root_and_sudo"]["status"], "COMPLETE")
            self.assertEqual(by["3.app_updates"]["status"], "PARTIAL")
            self.assertEqual(by["3.reboot_pending"]["status"], "COMPLETE")
            self.assertEqual(by["5.upnp_mappings"]["status"], "COMPLETE")
            self.assertEqual(by["5.external_scan"]["status"], "NOT_CHECKED")
            self.assertEqual(by["13.t4"]["status"], "PARTIAL")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_build_report_rows_and_gaps(self):
        td = tempfile.mkdtemp(prefix="od-br146-")
        try:
            ev = os.path.join(td, "evidence")
            os.makedirs(ev)
            json.dump({"items": [
                {"check": "browser_updates", "rule": "browser_outdated", "status": "finding", "severity": "HIGH", "detail": "1 outdated browser(s): firefox"},
                {"check": "other_updates", "rule": "other_outdated", "status": "finding", "severity": "INFO", "detail": "3 other package(s)"},
                {"check": "snap_flatpak", "status": "not_checked", "detail": "2 snap app(s) installed"},
                {"check": "reboot_required", "rule": "reboot_required", "status": "finding", "severity": "HIGH", "detail": "/var/run/reboot-required present for 20 day(s)"},
            ]}, open(os.path.join(ev, "P4-apps-updates.json"), "w"))
            json.dump({"items": [
                {"check": "sudo_nopasswd", "rule": "sudo_nopasswd", "status": "finding", "severity": "CRITICAL", "detail": "sudo without password for ALL"},
                {"check": "agents_as_root", "status": "ok", "review_root_names": ["UserEventAgent"], "detail": "none"},
            ]}, open(os.path.join(ev, "P6-privileges.json"), "w"))
            subprocess.run([sys.executable, "-B", BUILDER, "--audit-dir", td, "--out", os.path.join(td, "REPORT.md")], check=True, capture_output=True)
            rep = open(os.path.join(td, "REPORT.md")).read()
            self.assertRegex(rep, r"\| 1 \| P6-040 \|")
            self.assertIn("| P6-040 | P6 | CRITICAL | `P6-privileges.json`: sudo without password for ALL |", rep)
            self.assertIn("| P4-040 | P4 | HIGH |", rep)
            self.assertIn("| P4-050 | P4 | HIGH |", rep)
            self.assertRegex(rep, r"\| P4-043 \| P4 \| INFO \| .* \| NEEDS-HUMAN \|")
            self.assertRegex(rep, r"\| P6-042 \| P6 \| INFO \| .*UserEventAgent")
            self.assertIn("**P4 app/browser updates and reboot:** `NOT-CHECKED` for snap_flatpak", rep)
            open(os.path.join(ev, "P6-privileges.json"), "w").write("{bad")
            subprocess.run([sys.executable, "-B", BUILDER, "--audit-dir", td, "--out", os.path.join(td, "REPORT.md")], check=True, capture_output=True)
            rep = open(os.path.join(td, "REPORT.md")).read()
            self.assertIn("P6-privileges.json (invalid JSON)", rep)
            self.assertNotIn("P6-040", rep)
            # rows import into the fix loop with their recipes
            reg = fl.load_recipes()
            self.assertEqual(reg["by_rule"]["sudo_nopasswd"], "sudo-nopasswd")
            self.assertEqual(reg["by_rule"]["reboot_required"], "reboot-required")
            self.assertEqual(reg["by_rule"]["T4-UPNP-EXPOSED"], "upnp-disable")
            row = {"row": "P4-050", "evidence_text": "`P4-apps-updates.json`: x"}
            self.assertEqual(fl.row_rules(row, ev)[0], ["reboot_required"])
        finally:
            shutil.rmtree(td, ignore_errors=True)


# --------------------------------------------------------------------------- T4

NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="MikroTik router config httpd"><cpe>cpe:/o:mikrotik:routeros</cpe></service></port>
<port protocol="tcp" portid="8291"><state state="open"/><service name="unknown" servicefp="SF-Port8291-TCP:V=7.95%r(GetRequest,1F,&quot;HTTP/1.0 200 OK\\r\\nSet-Cookie: SESSION=COOKIEVAL&quot;)"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port>
</ports>
<hostscript><script id="smb" output="SYNTHETICBODY"/></hostscript>
</host>
<host><status state="up"/><address addr="192.168.1.50" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="5000"><state state="open"/><service name="http" product="Synology DiskStation Manager httpd"><cpe>cpe:/a:synology:diskstation_manager:7.1</cpe></service><script id="http-title" output="SYNTHETICTITLE"/></port>
</ports></host>
</nmaprun>
"""
EXT_XML = """<?xml version="1.0"?><nmaprun><host><address addr="203.0.113.7" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
<port protocol="tcp" portid="80"><state state="filtered"/></port>
</ports></host></nmaprun>"""
UPNPC = """upnpc : miniupnpc library test client, version 2.2.4.
List of UPNP devices found on the network :
 desc: http://192.168.1.1:5000/rootDesc.xml
Found valid IGD : http://192.168.1.1:5000/ctl/IPConn
Local LAN ip address : 192.168.1.20
ExternalIPAddress = 203.0.113.7
 i protocol exPort->inAddr:inPort description remoteHost leaseTime
 0 TCP 32400->192.168.1.50:32400 'Plex Media Server' '' 0
 1 TCP    22->192.168.1.60:22    'ssh<script>' '' 3600
GetGenericPortMappingEntry() returned 713 (SpecifiedArrayIndexInvalid)
"""
KEV = {"catalogVersion": "2026.12.30", "vulnerabilities": [
    {"cveID": "CVE-2018-14847", "vendorProject": "MikroTik", "product": "RouterOS"},
    {"cveID": "CVE-2021-0001", "vendorProject": "Synology", "product": "DiskStation Manager (DSM)"},
    {"cveID": "CVE-2020-9999", "vendorProject": "Acme", "product": "Widget"}]}
NVD = {"vulnerabilities": [{"cve": {"id": "CVE-2021-0001", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
                           {"cve": {"id": "CVE-2022-0002", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}]}}}]}
NUCLEI_PASSIVE = json.dumps({"template-id": "synology-dsm-panel", "host": "http://192.168.1.50:5000",
                             "matched-at": "http://user:pw@192.168.1.50:5000/webman/index.cgi?token=" + SECRET,
                             "info": {"severity": "info", "tags": ["panel", "synology"]},
                             "request": "GET / HTTP/1.1\r\nCookie: COOKIEVAL", "response": "HTTP/1.1 200 OK\r\n\r\nSYNTHETICBODY"}) + "\n" + \
    json.dumps({"template-id": "git-config-exposure", "host": "http://192.168.1.1:80", "matched-at": "http://192.168.1.1:80/.git/config",
                "info": {"severity": "medium", "tags": ["exposure", "config"]}}) + "\nnot json\n"
NUCLEI_CREDS = json.dumps({"template-id": "synology-default-login", "host": "http://192.168.1.50:5000",
                           "matched-at": "http://192.168.1.50:5000/webapi/auth.cgi", "info": {"severity": "high", "tags": ["default-login"]},
                           "meta": {"username": "admin", "password": "PASSWORD-" + SECRET}}) + "\n"


class FakeNet:
    """Fake runner + fetch: records every call; nothing is executed and nothing leaves the machine."""

    def __init__(self, egress=None, upnp=UPNPC):
        self.calls, self.urls = [], []
        self.egress = egress or {"v4": HOTSPOT_V4}
        self.upnp = upnp

    def which(self, name):
        return f"/fake/{name}"

    def runner(self, cmd, timeout):
        self.calls.append(list(cmd))
        prog = os.path.basename(cmd[0])
        if "--version" in cmd or "-version" in cmd:
            return 0, {"nmap": "Nmap version 7.95 ( https://nmap.org )"}.get(prog, ""), "Nuclei Engine Version: v3.3.7"
        if prog == "upnpc":
            if cmd[1:] != ["-l"]:
                raise AssertionError(f"upnpc must only run as `upnpc -l`, got {cmd}")
            return 0, self.upnp, ""
        if prog == "nmap":
            return 0, (EXT_XML if "-Pn" in cmd else NMAP_XML), ""
        if prog == "nuclei":
            tags = cmd[cmd.index("-tags") + 1]
            return 0, (NUCLEI_CREDS if tags == "default-login" else NUCLEI_PASSIVE), ""
        if prog in ("ip", "ifconfig", "ndp"):
            return 0, "inet6 2a0f:aaaa:1:2::50/64 scope global\n2a0f:aaaa:1:2::60 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\nfe80::1 dev wlan0\n", ""
        raise AssertionError(f"unexpected command {cmd}")

    def fetch(self, url, timeout=20):
        self.urls.append(url)
        if url == hs.KEV_URL:
            return json.dumps(KEV).encode()
        if url.startswith(hs.NVD_URL):
            return json.dumps(NVD).encode()
        if url == hs.EGRESS_URLS["v4"] and self.egress.get("v4"):
            return self.egress["v4"].encode()
        if url == hs.EGRESS_URLS["v6"] and self.egress.get("v6"):
            return self.egress["v6"].encode()
        raise OSError("offline")


class T4Guards(unittest.TestCase):
    def test_cidr_guard(self):
        for ok in ("192.168.1.0/24", "10.0.0.0/22", "172.16.4.0/23", "192.168.1.7/24"):
            self.assertTrue(hs.validate_cidr(ok))
        for bad in ("10.0.0.0/21", "8.8.8.0/24", "100.64.0.0/24", "169.254.0.0/24", "2001:db8::/64", "garbage", "0.0.0.0/0"):
            with self.assertRaises(hs.HomeError, msg=bad):
                hs.validate_cidr(bad)

    def test_commands_are_fixed_and_read_only(self):
        self.assertEqual(hs.nmap_lan_cmd("nmap", "192.168.1.0/24")[:13],
                         ["nmap", "-sT", "-sV", "--version-intensity", "5", "--top-ports", "200", "--max-rate", "50", "-T3", "-n", "-oX", "-"])
        c = hs.nuclei_cmd("nuclei", "t.txt")
        self.assertEqual(c[c.index("-exclude-tags") + 1], "dos,fuzz,intrusive,sqli,rce,xss,ssrf,lfi,file-upload,bruteforce,default-login,"
                                                         "cve,oast,xxe,ssti,cmdi,auth-bypass,takeover")
        self.assertNotIn("-o", c)
        cc = hs.creds_cmd("nuclei", "p.txt")
        self.assertEqual((cc[cc.index("-rl") + 1], cc[cc.index("-c") + 1]), ("2", "1"))
        self.assertEqual(hs.nmap_ext_cmd("nmap", "2001:db8::1")[1], "-6")
        self.assertIn("--max-rate", hs.nmap_ext_cmd("nmap", "203.0.113.7"))

    def test_parsers(self):
        hosts, clean = hs.parse_nmap_xml(NMAP_XML)
        self.assertEqual([(h["ip"], [p["port"] for p in h["ports"]]) for h in hosts], [("192.168.1.1", [80, 8291]), ("192.168.1.50", [5000])])
        for leak in ("COOKIEVAL", "SYNTHETICBODY", "SYNTHETICTITLE", "servicefp"):
            self.assertNotIn(leak, clean)
        u = hs.parse_upnpc(UPNPC)
        self.assertEqual(u["external_ip"], "203.0.113.7")
        self.assertEqual([m["external_port"] for m in u["mappings"]], [32400, 22])
        self.assertNotIn("<", u["mappings"][1]["description"])
        self.assertEqual(hs.parse_upnpc("upnpc : ...\nNo IGD UPnP Device found on the network !\n")["igd"], False)
        self.assertIsNone(hs.parse_upnpc("upnpc: unknown option\n"))
        res = hs.parse_nuclei_jsonl(NUCLEI_PASSIVE + NUCLEI_CREDS)
        blob = json.dumps(res)
        for leak in (SECRET, "COOKIEVAL", "SYNTHETICBODY", "user:pw", "admin"):
            self.assertNotIn(leak, blob)
        self.assertEqual(res[0]["matched_at"], "http://192.168.1.50:5000/webman/index.cgi")

    def test_cli_dry_run_sends_nothing_and_refuses_unsafe_targets(self):
        td = tempfile.mkdtemp(prefix="od-t4cli-")
        empty = os.path.join(td, "bin")
        os.makedirs(empty)
        try:
            with mock.patch.dict(os.environ, {"PATH": empty}):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(["test", "home", "--workdir", td, "--cidr", "192.168.1.0/24", "--json"])
                out = json.loads(buf.getvalue())
                self.assertEqual((rc, out["status"], out["cidr"]), (0, "DRY_RUN", "192.168.1.0/24"))
                self.assertTrue(any("nmap not found" in w for w in out["warnings"]))
                self.assertFalse(os.path.exists(os.path.join(td, "audit", "evidence", "T4-home.json")))
                for args, msg in ((["--cidr", "8.8.8.0/24"], "RFC1918"), (["--cidr", "10.0.0.0/16"], "/22"),
                                  (["--check-default-creds"], "--with-nuclei"), (["--record-public-ip", "--external"], "separate"),
                                  (["--external"], "no recorded home IP")):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                        rc = cli.main(["test", "home", "--workdir", td] + args)
                    self.assertEqual(rc, 2, args)
                    self.assertIn(msg, err.getvalue())
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli.main(["test", "home", "--workdir", td, "--cidr", "192.168.1.0/24", "--with-nuclei", "--check-default-creds", "--json"])
                self.assertIn(hs.LOCKOUT_WARNING, json.loads(buf.getvalue())["warnings"])
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli.main(["test", "home", "--workdir", td, "--record-public-ip", "--json"])
                self.assertEqual(json.loads(buf.getvalue())["status"], "DRY_RUN")
                self.assertFalse(os.path.exists(os.path.join(td, "audit", "T4-home-ip.json")))
        finally:
            shutil.rmtree(td, ignore_errors=True)


class T4Runs(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-t4-")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def lan(self, net, **kw):
        plan = hs.plan_lan(self.td, cidr="192.168.1.0/24", runner=net.runner, which=net.which, **kw)
        sections, findings = hs.run_lan(self.td, plan, runner=net.runner, fetch=net.fetch, sleep=lambda s: net.calls.append(["sleep", s]), **kw)
        out = hs.paths(self.td)["out"]
        os.makedirs(os.path.dirname(out), exist_ok=True)
        return hs.save_evidence(out, hs.load_evidence(out), sections, findings)

    def test_lan_run_findings_and_nothing_secret_stored(self):
        net = FakeNet()
        data = self.lan(net, with_nvd=True, with_nuclei=True, check_default_creds=True)
        rules = sorted({(f["rule"], f["severity"]) for f in data["findings"]})
        self.assertIn(("T4-LAN-KEV-CANDIDATE", "HIGH"), rules)
        self.assertIn(("T4-LAN-NVD-CVE", "HIGH"), rules)
        self.assertIn(("T4-UPNP-EXPOSED-SENSITIVE", "CRITICAL"), rules)
        self.assertIn(("T4-UPNP-EXPOSED", "HIGH"), rules)
        self.assertIn(("T4-DEFAULT-CRED-CONFIRMED", "CRITICAL"), rules)
        self.assertIn(("T4-ADMIN-PANEL-FOUND", "LOW"), rules)
        self.assertIn(("T4-WEB-EXPOSURE", "MEDIUM"), rules)
        kev = [f for f in data["findings"] if f["rule"] == "T4-LAN-KEV-CANDIDATE"]
        self.assertEqual(sorted(f["target"] for f in kev), ["192.168.1.1", "192.168.1.50"])
        self.assertNotIn("CVE-2020-9999", json.dumps(kev))
        self.assertEqual((data["coverage"], data["not_checked"]), ("INCOMPLETE", ["external"]))
        # only the KEV feed and one NVD query left the (fake) machine, NVD paced
        self.assertEqual(net.urls[0], hs.KEV_URL)
        self.assertEqual(len([u for u in net.urls if u.startswith(hs.NVD_URL)]), 1)
        self.assertIn("cpe:2.3:a:synology:diskstation_manager:7.1", net.urls[1])
        self.assertEqual([c for c in net.calls if c[0] == "sleep"], [])  # one CPE: no pause needed
        # default-login ran only on the panels found, after the passive run
        creds = [c for c in net.calls if c[0].endswith("nuclei") and "default-login" in c]
        self.assertEqual(len(creds), 1)
        panels = open(os.path.join(hs.paths(self.td)["raw"], "panels.txt")).read()
        self.assertEqual(panels.strip(), "http://192.168.1.50:5000")
        # nothing secret anywhere under the workdir
        for base, _dirs, files in os.walk(self.td):
            for fn in files:
                text = open(os.path.join(base, fn), errors="ignore").read()
                for leak in (SECRET, "COOKIEVAL", "SYNTHETICBODY", "SYNTHETICTITLE", '"admin"'):
                    if fn == "cisa-kev.json":
                        continue
                    self.assertNotIn(leak, text, f"{fn} holds {leak}")
        self.assertEqual(stat.S_IMODE(os.stat(hs.paths(self.td)["raw"]).st_mode), 0o700)
        self.assertEqual(data["sections"]["upnp"]["tool"]["version"], "2.2.4")
        self.assertIn(["/fake/nuclei", "-version", "-duc"], net.calls)
        self.assertEqual(stat.S_IMODE(os.stat(hs.paths(self.td)["out"]).st_mode), 0o600)

    def test_missing_tools_and_offline_are_not_checked(self):
        net = FakeNet()
        plan = hs.plan_lan(self.td, cidr="192.168.1.0/24", runner=net.runner, which=lambda n: None)
        sections, findings = hs.run_lan(self.td, plan, runner=net.runner, fetch=lambda u, t=0: (_ for _ in ()).throw(OSError("offline")))
        for k in ("lan", "kev", "upnp"):
            self.assertFalse(sections[k]["checked"], k)
            self.assertEqual(sections[k]["status"], "not_checked", k)
        self.assertEqual(findings, [])
        self.assertFalse(any(os.path.basename(c[0]) in ("nmap", "upnpc", "nuclei") for c in net.calls))
        net2 = FakeNet(upnp="garbage output\n")
        sec = hs.run_upnp({"upnpc": {"path": "/fake/upnpc"}}, net2.runner, [])
        self.assertEqual(sec["status"], "not_checked")
        sec = hs.run_upnp({"upnpc": {"path": "/fake/upnpc"}}, FakeNet(upnp="No IGD UPnP Device found on the network !\n").runner, [])
        self.assertEqual((sec["status"], sec["igd"]), ("ok", False))

    def test_record_then_external_guards(self):
        net = FakeNet(egress={"v4": HOME_V4, "v6": "2a0f:aaaa:1:2::abcd"}, upnp=UPNPC.replace("203.0.113.7", HOME_V4))
        with mock.patch.object(hs.shutil, "which", side_effect=lambda n: "/fake/" + n if n in ("ip",) else None):
            self.assertEqual(hs.record_public_ip(self.td, go=False, runner=net.runner, fetch=net.fetch, which=net.which)["status"], "DRY_RUN")
            self.assertEqual(net.urls, [])
            r = hs.record_public_ip(self.td, go=True, runner=net.runner, fetch=net.fetch, which=net.which)
        self.assertEqual((r["v4"], r["wan_check"]), (HOME_V4, "match"))
        rec = json.load(open(hs.paths(self.td)["ip"]))
        self.assertIn("2a0f:aaaa:1:2::60", rec["v6"])
        self.assertNotIn("fe80::1", rec["v6"])
        # still at home: refused
        plan = hs.plan_external(self.td, runner=net.runner, which=net.which)
        with self.assertRaises(hs.HomeError) as e:
            hs.run_external(self.td, plan, runner=net.runner, fetch=net.fetch)
        self.assertIn("hotspot", str(e.exception))
        # IPv6 inside the home /64 is also "at home"
        with self.assertRaises(hs.HomeError):
            hs.assert_off_home(rec, {"v4": HOTSPOT_V4, "v6": "2a0f:aaaa:1:2::9999"})
        with self.assertRaises(hs.HomeError):
            hs.assert_off_home(rec, {})
        # from the hotspot (dual-stack, another /64): scanned, only the recorded targets
        net.egress = {"v4": HOTSPOT_V4, "v6": "2a0f:bbbb:9:9::1"}
        nmap_before = len([c for c in net.calls if c[0].endswith("nmap")])
        sections, findings = hs.run_external(self.td, plan, runner=net.runner, fetch=net.fetch)
        scans = [c for c in net.calls if c[0].endswith("nmap")][nmap_before:]
        self.assertEqual(sorted(c[-1] for c in scans), sorted([HOME_V4] + rec["v6"]))
        self.assertTrue(sections["external"]["checked"])
        ext = {(f["port"], f["severity"]) for f in findings if f["target"] == HOME_V4}
        self.assertEqual(ext, {(22, "CRITICAL"), (443, "HIGH")})
        # too old a record: refused
        rec["recorded_epoch"] = int(time.time()) - 3 * 86400
        open(hs.paths(self.td)["ip"], "w").write(json.dumps(rec))
        with self.assertRaises(hs.HomeError):
            hs.plan_external(self.td, runner=net.runner, which=net.which)
        # a hand-edited private target: refused
        rec.update({"recorded_epoch": int(time.time()), "v4": "192.168.1.1"})
        open(hs.paths(self.td)["ip"], "w").write(json.dumps(rec))
        with self.assertRaises(hs.HomeError):
            hs.plan_external(self.td, runner=net.runner, which=net.which)

    def test_cgnat_and_mismatch_are_not_recorded(self):
        for wan, check in (("100.64.3.4", "cgnat"), ("5.6.7.99", "mismatch")):
            net = FakeNet(egress={"v4": HOME_V4}, upnp=UPNPC.replace("203.0.113.7", wan))
            with mock.patch.object(hs.shutil, "which", return_value=None):
                with self.assertRaises(hs.HomeError) as e:
                    hs.record_public_ip(self.td, go=True, runner=net.runner, fetch=net.fetch, which=net.which)
            self.assertIn("not recorded", str(e.exception), check)
            self.assertFalse(os.path.exists(hs.paths(self.td)["ip"]))

    def test_sections_merge_and_fix_loop_closes_on_fresh_evidence(self):
        net = FakeNet()
        self.lan(net)
        ev = os.path.join(self.td, "audit", "evidence", "T4-home.json")
        reg = fl.load_recipes()
        audit = os.path.join(self.td, "audit")
        counts = fl.do_import(audit, reg, report=False, t4_path=ev)
        self.assertGreater(counts["new"], 0)
        findings, _ = fl.Ledger(audit).state()
        fid = next(k for k, f in findings.items() if f["rule"] == "T4-UPNP-EXPOSED")
        self.assertEqual(findings[fid]["recipe"], "upnp-disable")
        ctx = {"workdir": self.td, "audit": audit, "tools_dir": TOOLS, "bin_dir": "", "timeout": 30}
        self.assertEqual(fl.cmd_done(ctx, reg, fid)["status"], "NOT_VERIFIED")  # same run: not newer
        time.sleep(1.1)
        net2 = FakeNet(upnp=UPNPC.replace(" 0 TCP 32400->192.168.1.50:32400 'Plex Media Server' '' 0\n", ""))
        fresh = []
        sec = {"upnp": hs.run_upnp({"upnpc": {"path": "/fake/upnpc"}}, net2.runner, fresh)}
        data = hs.save_evidence(ev, hs.load_evidence(ev), sec, fresh)
        self.assertTrue(data["sections"]["lan"]["checked"])  # LAN section kept from the first run
        self.assertTrue(any(f["rule"] == "T4-LAN-KEV-CANDIDATE" for f in data["findings"]))
        self.assertEqual(fl.cmd_done(ctx, reg, fid)["status"], "CLOSED")
        fid22 = next(k for k, f in findings.items() if f["rule"] == "T4-UPNP-EXPOSED-SENSITIVE")
        self.assertEqual(fl.cmd_verify(ctx, reg, fid22)["status"], "STILL_OPEN")


if __name__ == "__main__":
    unittest.main()
