"""Regression tests for the review of the local checks (P4.7, P6.7) and `open-defense test home` (T4).

Synthetic fixtures only. nmap, nuclei, upnpc, brew, snap and sudo are never executed for real (fake runners or
fake binaries on a private PATH), and nothing leaves the machine (fake fetch).
"""
import importlib.util
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
MAP = os.path.join(ROOT, "coverage.yaml")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


priv = load("od_p6_priv_rf", os.path.join(TOOLS, "p6-privileges.py"))
apps = load("od_p4_apps_rf", os.path.join(TOOLS, "p4-apps-updates.py"))
hs = load("od_home_scan_rf", os.path.join(TOOLS, "home_scan.py"))
steps = load("od_steps_rf", os.path.join(TOOLS, "pass1_steps.py"))
fl = load("od_fixloop_rf", os.path.join(TOOLS, "fixloop.py"))
cov = load("od_cov_rf", os.path.join(TOOLS, "coverage.py"))

HOME_V4, HOTSPOT_V4 = "5.6.7.8", "9.10.11.12"
HOME_V6, HOTSPOT_V6 = "2a0f:aaaa:1:2::abcd", "2a0f:bbbb:9:9::1"


def fake_bin(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
    return p


EXT_XML = """<?xml version="1.0"?><nmaprun><host><address addr="5.6.7.8" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
</ports></host></nmaprun>"""


class ExtNet:
    """Fake runner/fetch for the external scan. nmap -6 can be made to fail (IPv4-only hotspot)."""

    def __init__(self, egress, v6_fails=False):
        self.egress, self.v6_fails, self.calls = egress, v6_fails, []

    def runner(self, cmd, timeout):
        self.calls.append(list(cmd))
        if "-6" in cmd and self.v6_fails:
            return 1, "", "network unreachable"
        if "-6" in cmd:
            return 0, '<?xml version="1.0"?><nmaprun></nmaprun>', ""
        return 0, EXT_XML, ""

    def fetch(self, url, timeout=20):
        fam = "v4" if url == hs.EGRESS_URLS["v4"] else "v6"
        if self.egress.get(fam):
            return self.egress[fam].encode()
        raise OSError("offline")


class ExternalFamilies(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-rf-ext-")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def record(self, v4=HOME_V4, v6=(HOME_V6,)):
        p = hs.paths(self.td)
        os.makedirs(p["audit"], exist_ok=True)
        rec = {"recorded": hs.utc_now(), "recorded_epoch": int(time.time()), "v4": v4, "v6": list(v6), "wan_check": "match", "notes": []}
        open(p["ip"], "w").write(json.dumps(rec))
        return rec

    def plan(self):
        return {"tools": {"nmap": {"path": "/fake/nmap", "version": "7.95"}}, "upnp_ports": []}

    def test_off_home_compares_the_same_family(self):
        # blocker 1: a recorded family is only verified by the same family of the current network
        with self.assertRaises(hs.HomeError):
            hs.assert_off_home({"v4": None, "v6": [HOME_V6]}, {"v4": HOTSPOT_V4})
        with self.assertRaises(hs.HomeError):
            hs.assert_off_home({"v4": HOME_V4, "v6": []}, {"v6": HOTSPOT_V6})
        with self.assertRaises(hs.HomeError):  # still at home on IPv4, whatever IPv6 says
            hs.assert_off_home({"v4": HOME_V4, "v6": [HOME_V6]}, {"v4": HOME_V4, "v6": HOTSPOT_V6})
        with self.assertRaises(hs.HomeError):
            hs.assert_off_home({"v4": HOME_V4, "v6": [HOME_V6]}, {"v4": HOTSPOT_V4, "v6": "2a0f:aaaa:1:2::77"})
        self.assertEqual(hs.assert_off_home({"v4": HOME_V4, "v6": [HOME_V6]}, {"v4": HOTSPOT_V4}), {"v4"})
        self.assertEqual(hs.assert_off_home({"v4": HOME_V4, "v6": [HOME_V6]}, {"v4": HOTSPOT_V4, "v6": HOTSPOT_V6}), {"v4", "v6"})

    def test_v6_only_record_with_v4_only_egress_never_scans(self):
        self.record(v4=None)
        net = ExtNet({"v4": HOTSPOT_V4})
        with self.assertRaises(hs.HomeError):
            hs.run_external(self.td, self.plan(), runner=net.runner, fetch=net.fetch)
        self.assertEqual(net.calls, [])

    def test_ipv4_finding_survives_unverifiable_or_failed_ipv6(self):
        # blocker 2: v4-only hotspot, recorded v6 not scanned; the CRITICAL v4 port stays a finding
        self.record()
        net = ExtNet({"v4": HOTSPOT_V4})
        secs, findings = hs.run_external(self.td, self.plan(), runner=net.runner, fetch=net.fetch)
        sec = secs["external"]
        self.assertEqual((sec["status"], sec["checked"], sec["v4_checked"], sec["v6_checked"]), ("finding", False, True, False))
        self.assertFalse(any("-6" in c for c in net.calls))
        self.assertEqual([(f["port"], f["severity"]) for f in findings], [(22, "CRITICAL")])
        self.assertIn("IPv6 not scanned", sec["reason"])
        # dual-stack hotspot but nmap -6 fails: still a finding, v6 not checked
        net = ExtNet({"v4": HOTSPOT_V4, "v6": HOTSPOT_V6}, v6_fails=True)
        secs, findings = hs.run_external(self.td, self.plan(), runner=net.runner, fetch=net.fetch)
        self.assertEqual((secs["external"]["status"], secs["external"]["v6_checked"]), ("finding", False))
        # everything scanned and closed: ok and checked
        net = ExtNet({"v4": HOTSPOT_V4, "v6": HOTSPOT_V6})
        net.runner = lambda cmd, t: (0, '<?xml version="1.0"?><nmaprun></nmaprun>', "")
        secs, findings = hs.run_external(self.td, self.plan(), runner=net.runner, fetch=net.fetch)
        self.assertEqual((secs["external"]["status"], secs["external"]["checked"], findings), ("ok", True, []))

    def test_fix_loop_freshness_per_family(self):
        t4 = {"sections": {"external": {"checked": False, "v4_checked": True, "v6_checked": False, "generated": "2027-01-02T00:00:00Z"}}}
        f4 = {"section": "external", "target": HOME_V4, "t4_generated": "2027-01-01T00:00:00Z"}
        f6 = dict(f4, target=HOME_V6)
        self.assertTrue(fl.t4_section_fresh(t4, f4)[0])
        self.assertFalse(fl.t4_section_fresh(t4, f6)[0])
        lan = {"sections": {"lan": {"checked": False, "v4_checked": True, "generated": "2027-01-02T00:00:00Z"}}}
        self.assertFalse(fl.t4_section_fresh(lan, dict(f4, section="lan"))[0])

    def test_external_ports_include_home_ports_and_upnp_mappings(self):
        # important 2
        cmd = hs.nmap_ext_cmd("nmap", HOME_V4, [40000])
        self.assertNotIn("--top-ports", cmd)
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "20")
        ports = {int(x) for x in cmd[cmd.index("-p") + 1][2:].split(",")}
        for pt in (22, 80, 443, 32400, 8123, 5001, 8291, 11434, 9222, 2375, 2376, 6379, 7547, 40000):
            self.assertIn(pt, ports)
        self.assertTrue(set(hs.TOP100_TCP) <= ports)
        self.assertEqual(len(hs.TOP100_TCP), 100)
        self.record()
        out = hs.paths(self.td)["out"]
        os.makedirs(os.path.dirname(out), exist_ok=True)
        json.dump({"check": "T4-home-network", "sections": {}, "findings": [
            {"rule": "T4-UPNP-EXPOSED", "section": "upnp", "port": 40001, "proto": "TCP", "severity": "HIGH"},
            {"rule": "T4-UPNP-EXPOSED", "section": "upnp", "port": 40002, "proto": "UDP", "severity": "HIGH"}]}, open(out, "w"))
        plan = hs.plan_external(self.td, runner=lambda c, t: (0, "Nmap version 7.95", ""), which=lambda n: "/fake/" + n)
        self.assertEqual(plan["upnp_ports"], [40001])
        self.assertIn("40001", plan["commands"][0][plan["commands"][0].index("-p") + 1].split(":")[1].split(","))


class NucleiAndMatching(unittest.TestCase):
    def test_nuclei_no_interactsh_and_wider_excludes(self):
        # important 1
        for c in (hs.nuclei_cmd("nuclei", "t"), hs.creds_cmd("nuclei", "p")):
            self.assertIn("-ni", c)
        ex = set(hs.NUCLEI_EXCLUDE.split(","))
        self.assertTrue({"cve", "oast", "xxe", "ssti", "cmdi", "auth-bypass", "takeover", "default-login"} <= ex)
        cex = set(hs.CREDS_EXCLUDE.split(","))
        self.assertTrue({"oast", "xxe", "ssti", "cmdi", "auth-bypass", "takeover"} <= cex)
        self.assertNotIn("default-login", cex)
        self.assertNotIn("cve", cex)  # default-login templates filed as a CVE (hardcoded login) stay in

    def test_kev_short_cpe_product_does_not_substring_match(self):
        # important 4
        kev = [{"cveID": "CVE-1", "vendorProject": "Acme", "product": "Widget OS"}]
        host = lambda cpe: [{"ip": "192.168.1.9", "ports": [{"port": 80, "cpe": [cpe], "product": "", "extrainfo": ""}]}]
        self.assertEqual(hs.kev_match(host("cpe:/a:acme:os"), kev), [])
        self.assertEqual(len(hs.kev_match(host("cpe:/a:acme:widget_os"), kev)), 1)
        self.assertEqual(len(hs.kev_match(host("cpe:/a:acme:widget"), kev)), 1)

    def test_nvd_unknown_cpe_skips_to_next(self):
        hosts = [{"ip": "192.168.1.9", "ports": [{"port": 80, "cpe": ["cpe:/a:aaa:guess:1.0", "cpe:/a:bbb:real:2.0"]}]}]
        urls = []

        def fetch(url, timeout=0):
            urls.append(url)
            if "aaa" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-9", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]}).encode()

        f, sec = hs.nvd_lookup(hosts, set(), fetch, sleep=lambda s: None)
        self.assertEqual(len(urls), 2)
        self.assertEqual((sec["checked"], sec["status"], len(f)), (True, "finding", 1))
        self.assertEqual(sec["unknown_to_nvd"], ["cpe:2.3:a:aaa:guess:1.0:*:*:*:*:*:*:*"])

        def limited(url, timeout=0):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)

        f, sec = hs.nvd_lookup(hosts, set(), limited, sleep=lambda s: None)
        self.assertEqual(sec["status"], "not_checked")


class T4FixLoop(unittest.TestCase):
    def ev(self, pred, rule, t4):
        return fl.eval_predicate(pred, "", {"rule": rule, "target": "192.168.1.50", "port": 5000}, {"tools_dir": TOOLS}, None, t4)

    def test_default_creds_and_nvd_close_while_kev_candidate_stays(self):
        # blocker 5: the version-blind KEV candidate no longer blocks other findings on the same target:port
        reg = fl.load_recipes()
        self.assertEqual(reg["by_rule"]["T4-DEFAULT-CRED-CONFIRMED"], "default-creds-change")
        self.assertEqual(reg["by_rule"]["T4-LAN-KEV-CANDIDATE"], "device-firmware-update")
        self.assertEqual(reg["by_rule"]["T4-LAN-NVD-CVE"], "device-firmware-update")
        fresh = {"findings": [{"rule": "T4-LAN-KEV-CANDIDATE", "target": "192.168.1.50", "port": 5000}]}
        for rid, rule in (("default-creds-change", "T4-DEFAULT-CRED-CONFIRMED"), ("device-firmware-update", "T4-LAN-NVD-CVE")):
            self.assertTrue(self.ev(reg["by_id"][rid]["verify"]["predicate"], rule, fresh)[0], rid)
        self.assertFalse(self.ev(reg["by_id"]["device-firmware-update"]["verify"]["predicate"], "T4-LAN-KEV-CANDIDATE", fresh)[0])
        # UPnP keeps the family-wide check: a mapping moved from SENSITIVE to plain EXPOSED on the same port is still open
        up = {"findings": [{"rule": "T4-UPNP-EXPOSED", "target": "192.168.1.50", "port": 5000}]}
        self.assertFalse(self.ev(reg["by_id"]["upnp-disable"]["verify"]["predicate"], "T4-UPNP-EXPOSED-SENSITIVE", up)[0])
        self.assertIn("fix accept", " ".join(reg["by_id"]["device-firmware-update"]["apply"]["human_steps"]))

    def test_fix_done_closes_default_creds_end_to_end(self):
        td = tempfile.mkdtemp(prefix="od-rf-fl-")
        try:
            out = hs.paths(td)["out"]
            os.makedirs(os.path.dirname(out))
            kev = {"rule": "T4-LAN-KEV-CANDIDATE", "severity": "HIGH", "section": "lan", "target": "192.168.1.50", "port": 5000, "detail": "k"}
            cred = {"rule": "T4-DEFAULT-CRED-CONFIRMED", "severity": "CRITICAL", "section": "default_creds", "target": "192.168.1.50",
                    "port": 5000, "detail": "c"}
            secs = lambda: {"lan": {"checked": True, "status": "finding"}, "default_creds": {"checked": True, "status": "finding"}}
            hs.save_evidence(out, hs.load_evidence(out), secs(), [kev, cred])
            reg = fl.load_recipes()
            audit = os.path.join(td, "audit")
            fl.do_import(audit, reg, report=False, t4_path=out)
            findings, _ = fl.Ledger(audit).state()
            fid = next(k for k, f in findings.items() if f["rule"] == "T4-DEFAULT-CRED-CONFIRMED")
            kid = next(k for k, f in findings.items() if f["rule"] == "T4-LAN-KEV-CANDIDATE")
            time.sleep(1.1)
            s2 = secs()
            s2["default_creds"]["status"] = "ok"
            hs.save_evidence(out, hs.load_evidence(out), s2, [kev])
            ctx = {"workdir": td, "audit": audit, "tools_dir": TOOLS, "bin_dir": "", "timeout": 30}
            self.assertEqual(fl.cmd_done(ctx, reg, fid)["status"], "CLOSED")
            self.assertEqual(fl.cmd_verify(ctx, reg, kid)["status"], "STILL_OPEN")
        finally:
            shutil.rmtree(td, ignore_errors=True)


class SudoParsing(unittest.TestCase):
    NOAUTH = """Matching Defaults entries for alice on box:
    env_reset, mail_badpass, secure_path=/usr/sbin\\:/usr/bin, !authenticate

User alice may run the following commands on box:
    (ALL : ALL) ALL
"""
    CMD_NOAUTH = """Matching Defaults entries for alice on box:
    env_reset

Runas and Command-specific defaults for alice:
    Defaults!/usr/bin/journalctl !authenticate

User alice may run the following commands on box:
    (ALL : ALL) ALL
"""

    def test_defaults_not_authenticate_makes_every_rule_nopasswd(self):
        # blocker 4
        r = priv.sudo_check(True, self.NOAUTH, 0, euid=1000)
        self.assertEqual((r["status"], r["severity"], r["scope"]), ("finding", "CRITICAL", "root_equivalent"))
        self.assertIn("!authenticate", r["detail"])
        r = priv.sudo_check(True, self.NOAUTH.replace(", !authenticate", ""), 0, euid=1000)
        self.assertEqual(r["status"], "ok")
        r = priv.sudo_check(False, self.NOAUTH.replace("!authenticate", "!authenticate, authenticate"), 0, euid=1000)
        self.assertEqual(r["status"], "ok")  # last value wins, as in sudoers

    def test_command_specific_not_authenticate(self):
        r = priv.sudo_check(True, self.CMD_NOAUTH, 0, euid=1000)
        self.assertEqual((r["status"], r["commands"]), ("finding", ["journalctl"]))
        self.assertEqual(r["severity"], "CRITICAL")  # journalctl with any argument is root-equivalent (pager)

    def test_negated_command_is_not_a_grant(self):
        # important 7
        self.assertIsNone(priv._spec("!/usr/bin/su"))
        text = "User alice may run the following commands on box:\n    (root) NOPASSWD: /usr/bin/apt-get update, !/usr/bin/su\n"
        r = priv.sudo_check(True, text, 0, euid=1000)
        self.assertEqual((r["severity"], r["commands"]), ("MEDIUM", ["apt-get"]))


class ProcsAlignment(unittest.TestCase):
    NAMES = ["aider", "goose", "llama-server", "copilot", "antigravity", "brave", "brave-browser", "headless_shell", "chromium",
             "Google Chrome", "claude", "codex", "ollama", "vllm", "my-mcp-server", "open-interpreter", "agy", "gemini"]

    def test_step_regex_captures_every_scored_agent_name(self):
        # important 3: P5-procs.txt (step 5.4) must capture what p6-privileges.py scores
        step_re = re.compile(steps.PROC_NAME_RE, re.I)
        for n in self.NAMES:
            if priv.AI_AGENT_RE.search(n):
                self.assertTrue(step_re.search(n), n)
        self.assertEqual(priv.AGENTISH_RE.pattern, steps.PROC_NAME_RE)
        self.assertIn(steps.PROC_NAME_RE, steps.FIXED_STEPS["P5"])
        self.assertIn("path FROM processes", steps.FIXED_STEPS["P1"])
        guide = open(os.path.join(ROOT, "agent-guide.md")).read()
        self.assertIn(steps.PROC_NAME_RE, guide)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_step_jq_marks_os_binaries_and_p6_skips_them(self):
        # D: Apple system services (UserEventAgent...) are not listed for review
        td = tempfile.mkdtemp(prefix="od-rf-jq-")
        try:
            os.makedirs(os.path.join(td, "audit", "raw"))
            os.makedirs(os.path.join(td, "audit", "evidence"))
            json.dump([{"pid": "1", "name": "UserEventAgent", "uid": "0", "path": "/usr/libexec/UserEventAgent"},
                       {"pid": "2", "name": "AMPDeviceDiscoveryAgent", "uid": "0", "path": "/System/Library/PrivateFrameworks/x"},
                       {"pid": "3", "name": "amazon-ssm-agent", "uid": "0", "path": "/snap/amazon-ssm-agent/x"},
                       {"pid": "4", "name": "llama-server", "uid": "0", "path": "/opt/llama/llama-server"},
                       {"pid": "5", "name": "goose", "uid": "1000"},
                       {"pid": "6", "name": "bash", "uid": "0", "path": "/bin/bash"}],
                      open(os.path.join(td, "audit", "raw", "P1-processes.json"), "w"))
            cmd = next(c for c in steps.FIXED_STEPS["P5"].split(" && ") if "P5-procs.txt" in c)
            subprocess.run(["sh", "-c", cmd], cwd=td, check=True, env=dict(os.environ, JQ=shutil.which("jq")))
            text = open(os.path.join(td, "audit", "evidence", "P5-procs.txt")).read()
            self.assertIn("name=UserEventAgent sys=1", text)
            self.assertIn("name=goose\n", text)
            self.assertNotIn("bash", text)
            self.assertNotIn("/usr/libexec", text)  # the path itself is never written
            procs = priv.read_procs(os.path.join(td, "audit", "evidence", "P5-procs.txt"))
            item = priv.agents_root_check(procs, euid=1000)
            self.assertEqual((item["severity"], item["processes"]), ("CRITICAL", ["llama-server"]))
            self.assertEqual(item["review_root_names"], ["amazon-ssm-agent"])
        finally:
            shutil.rmtree(td, ignore_errors=True)


BREW_JSON = {"formulae": [{"name": "python@3.14", "installed_versions": ["3.14.0"], "current_version": "3.14.2"},
                          {"name": "jq", "installed_versions": ["1.7"], "current_version": "1.8"}],
             "casks": [{"name": "google-chrome", "installed_versions": ["130.0"], "current_version": "131.0"}]}


class BrewAndBrowsers(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-rf-brew-")
        self.bin = os.path.join(self.td, "bin")
        self.root = os.path.join(self.td, "root")
        self.cache = os.path.join(self.td, "brewcache")
        self.log = os.path.join(self.td, "brew.log")
        os.makedirs(self.bin)
        os.makedirs(os.path.join(self.cache, "api"))
        fake_bin(self.bin, "brew", f'echo "$*" >> "{self.log}"; case "$1" in --cache) echo "{self.cache}";; '
                                   f'outdated) echo \'{json.dumps(BREW_JSON)}\';; esac')
        self.path = mock.patch.dict(os.environ, {"PATH": self.bin})
        self.path.start()

    def tearDown(self):
        self.path.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def outdated_args(self):
        return [l for l in open(self.log).read().splitlines() if l.startswith("outdated")][-1]

    def test_greedy_auto_updates_and_cache_layouts(self):
        # blocker 3 (a, c) and the Homebrew 7 layout
        api = os.path.join(self.cache, "api")
        open(os.path.join(api, "formula.jws.json"), "w").write("{}")
        data, info = apps.brew_outdated("linux")
        self.assertEqual(self.outdated_args(), "outdated --json=v2 --greedy-auto-updates --formula")
        self.assertEqual(info["kinds_checked"], ["formula"])
        os.unlink(os.path.join(api, "formula.jws.json"))
        open(os.path.join(api, "cask.jws.json"), "w").write("{}")
        apps.brew_outdated("linux")
        self.assertEqual(self.outdated_args(), "outdated --json=v2 --greedy-auto-updates --cask")
        open(os.path.join(api, "formula.jws.json"), "w").write("{}")
        apps.brew_outdated("linux")
        self.assertEqual(self.outdated_args(), "outdated --json=v2 --greedy-auto-updates")
        for f in ("formula.jws.json", "cask.jws.json"):
            os.unlink(os.path.join(api, f))
        os.makedirs(os.path.join(api, "internal"))
        internal = os.path.join(api, "internal", "packages.arm64_tahoe.jws.json")
        open(internal, "w").write("{}")
        old = time.time() - 3 * 86400
        os.utime(internal, (old, old))
        data, info = apps.brew_outdated("linux")
        self.assertEqual(self.outdated_args(), "outdated --json=v2 --greedy-auto-updates")
        self.assertEqual(info["kinds_checked"], ["cask", "formula"])
        self.assertAlmostEqual(info["brew_api_age_days"], 3.0, delta=0.2)
        self.assertNotIn("--greedy ", self.outdated_args() + " ")  # never plain --greedy (version :latest noise)

    def test_versioned_formulae_count_as_network_packages(self):
        for n in ("python@3.14", "openssl@3", "libnghttp2", "c-ares", "gh", "mosh", "libngtcp2"):
            self.assertTrue(apps.network_package(n), n)
        self.assertFalse(apps.network_package("jq"))
        b, a, other, _ = apps.brew_items(BREW_JSON, {"brew_api_age_days": 1.0})
        self.assertEqual([x["name"] for x in a], ["python@3.14"])
        self.assertEqual(other, 1)

    def test_macos_casks_missing_is_not_ok(self):
        info = {"network_guard": "x", "brew_api_age_days": 1.0, "kinds_checked": ["formula"]}
        with mock.patch.object(apps, "brew_outdated", return_value=({"formulae": [], "casks": []}, info)):
            its, _ = apps.collect("macos", self.root, None)
        it = {i["check"]: i for i in its}
        self.assertEqual(it["app_updates"]["status"], "not_checked")
        self.assertIn("cask", it["app_updates"]["reason"])

    def plist(self, app, days, ver="1.0"):
        p = os.path.join(self.root, "Applications", app, "Contents", "Info.plist")
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            plistlib.dump({"CFBundleShortVersionString": ver}, f)
        t = time.time() - days * 86400
        os.utime(p, (t, t))

    def test_macos_stale_browser_shown_next_to_outdated_cask_and_current_ones_kept(self):
        # important 5 and B
        self.plist("Google Chrome.app", 2, "131.0")
        self.plist("Arc.app", 60, "1.2")
        self.plist("Firefox.app", 1, "133.0")
        info = {"network_guard": "x", "brew_api_age_days": 1.0, "kinds_checked": ["cask", "formula"]}
        data = {"formulae": [], "casks": [{"name": "firefox", "installed_versions": ["132"], "current_version": "133"}]}
        with mock.patch.object(apps, "brew_outdated", return_value=(data, info)):
            its, _ = apps.collect("macos", self.root, None)
        b = {i["check"]: i for i in its}["browser_updates"]
        self.assertEqual((b["rule"], b["severity"]), ("browser_outdated", "HIGH"))
        self.assertIn("Arc", b["detail"])
        self.assertIn("Arc > Check for Updates", b["detail"])
        self.assertEqual(sorted(x["name"] for x in b["installed"]), ["Arc", "Firefox", "Google Chrome"])
        with mock.patch.object(apps, "brew_outdated", return_value=({"formulae": [], "casks": []}, info)):
            its, _ = apps.collect("macos", self.root, None)
        b = {i["check"]: i for i in its}["browser_updates"]
        self.assertEqual(b["rule"], "browser_stale")
        self.assertNotIn("chrome://settings/help", b["detail"])  # only Arc is stale: no Chrome URL
        self.assertIn("Google Chrome", [x["name"] for x in b["installed"]])

    def test_snap_managed_browsers_are_not_checked(self):
        # important 6
        os.makedirs(os.path.join(self.root, "var/lib/apt/lists"))
        open(os.path.join(self.root, "var/lib/apt/lists/x_InRelease"), "w").close()
        open(os.path.join(self.bin, "dpkg.out"), "w").write("firefox\t1:1snap1-0ubuntu5\tii \nopenssh-client\t1:9.6\tii \n")
        fake_bin(self.bin, "dpkg-query", f'/bin/cat "{self.bin}/dpkg.out"')
        fake_bin(self.bin, "apt", 'echo "Listing..."')
        fake_bin(self.bin, "snap", 'printf "Name Version Rev\\nchromium 131 1\\ncore22 1 2\\n"')
        with mock.patch.object(apps, "find_brew", return_value=None):
            its, _ = apps.collect("linux", self.root, None)
        b = {i["check"]: i for i in its}["browser_updates"]
        self.assertEqual(b["status"], "not_checked")
        self.assertEqual(b["snap_managed"], ["chromium", "firefox"])
        self.assertIn("snap refresh --list", b["detail"])

    def test_macos_reboot_never_raised_from_available_updates(self):
        # C: available restart updates (and major upgrades) are not a pending reboot
        su = ("Software Update Tool\n\nSoftware Update found the following new or updated software:\n"
              "* Label: macOS Tahoe 26.7.5-25H1\n\tTitle: macOS Tahoe 26.7.5, Version: 26.7.5, Size: 1KiB, Recommended: YES, Action: restart,\n"
              "* Label: macOS 27.3.1-26D1\n\tTitle: macOS 27.3.1, Version: 27.3.1, Size: 1KiB, Recommended: YES, Action: restart,\n")
        r = apps.reboot_check("macos", self.root, su)
        self.assertEqual(r["status"], "not_checked")
        self.assertNotIn("rule", r)
        self.assertEqual(r["available_restart_updates"], ["macOS Tahoe 26.7.5", "macOS 27.3.1"])
        self.assertEqual(apps.reboot_check("macos", self.root, "No new software available.\n")["status"], "not_checked")


class ReportWording(unittest.TestCase):
    def test_no_version_labels_and_real_reason_in_coverage(self):
        # E and the coverage wording
        src = open(os.path.join(TOOLS, "build-report.py")).read()
        self.assertNotIn("v1.4.6", src)
        self.assertNotIn("chrome://settings/help, about:preferences", src)
        td = tempfile.mkdtemp(prefix="od-rf-cov-")
        try:
            ev = os.path.join(td, "audit", "evidence")
            os.makedirs(ev)
            items = [{"check": "browser_updates", "status": "ok"}, {"check": "snap_flatpak", "status": "ok"},
                     {"check": "app_updates", "status": "not_checked", "reason": "Homebrew not checked: Homebrew API cache missing"},
                     {"check": "reboot_required", "status": "ok"}]
            json.dump({"items": items}, open(os.path.join(ev, "P4-apps-updates.json"), "w"))
            res = cov.compute(os.path.join(td, "audit"), MAP, "macos")
            by = {c["id"]: c for a in res["areas"] for c in a["checks"]}
            self.assertIn("Homebrew API cache missing", json.dumps(by["3.app_updates"]))
        finally:
            shutil.rmtree(td, ignore_errors=True)


class BrewVersionOrder(unittest.TestCase):
    def test_stale_cache_offering_an_older_version_is_not_outdated(self):
        data = {"formulae": [{"name": "openssl@3", "installed_versions": ["3.6.3"], "current_version": "3.5.10"},
                             {"name": "git", "installed_versions": ["2.50.1"], "current_version": "2.52.0"}],
                "casks": [{"name": "codex", "installed_versions": ["0.144.5"], "current_version": "0.177.4"},
                          {"name": "ghostty", "installed_versions": "1.2.0", "current_version": "1.2.0"}]}
        b, a, other, _ = apps.brew_items(data, {"brew_api_age_days": 3})
        names = [r["name"] for r in a]
        self.assertIn("git", names)
        self.assertIn("codex", names)
        self.assertNotIn("openssl@3", names)
        self.assertNotIn("ghostty", names)
        self.assertEqual(other, 0)


if __name__ == "__main__":
    unittest.main()
