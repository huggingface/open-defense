"""macOS detection fixes found by the first real macOS run (v1.4.0).

Synthetic fixtures only: fake netstat / socketfilterfw / softwareupdate / tmutil / launchctl / ssh-add
binaries on a private PATH, fake evidence files. No network, no real user files. Linux behaviour of the
shared commands is checked too (the Darwin-only blocks print nothing on Linux).
"""
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
MAP = os.path.join(ROOT, "coverage.yaml")
SYS_PATH = "/usr/bin:/bin"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


steps = load("od_steps_mac", os.path.join(TOOLS, "pass1_steps.py"))
br = load("od_build_report_mac", os.path.join(TOOLS, "build-report.py"))
cov = load("od_coverage_mac", os.path.join(TOOLS, "coverage.py"))
egress = load("od_p5_egress_mac", os.path.join(TOOLS, "p5-mcp-egress.py"))
GUIDE = open(os.path.join(ROOT, "agent-guide.md"), encoding="utf-8").read()

NETSTAT_TCP = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options
tcp4       0    172  10.0.0.5.22            10.0.0.9.33612         ESTABLISHED        10110         4354  131072  131396     sshd-session:71   00182 0000000c
tcp4       0      0  *.22                   *.*                    LISTEN                 0            0  131072  131072        launchd:1      00000 00000006
tcp6       0      0  *.22                   *.*                    LISTEN                 0            0  131072  131072        launchd:1      00000 00000006
tcp4       0      0  *.5900                 *.*                    LISTEN                 0            0  131072  131072        launchd:1      00000 00000006
tcp4       0      0  *.3283                 *.*                    LISTEN                 0            0  131072  131072        launchd:1      00000 00000006
tcp4       0      0  127.0.0.1.5901         *.*                    LISTEN                 0            0  131072  131072   Some App:1287      00100 00000106
tcp4       0      0  127.0.0.1.52588        *.*                    LISTEN                 0            0  131072  131072   Beeper Desktop:12  00100 00000106
"""
NETSTAT_UDP = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes
udp4       0      0  *.3283                 *.*                                           0           24 4194304    9216 launchd:1
udp4       0      0  10.0.0.5.62770         10.0.0.1.53                                   0           24 4194304    9216 mDNSResponder:9
"""

SU_LIST = """Software Update Tool

Scan finished with error: Error Domain=SUMacControllerError Code=7507 "Access request was denied"
Software Update found the following new or updated software:
* Label: macOS Tahoe 26.7.4-25G429
\tTitle: macOS Tahoe 26.7.4, Version: 26.7.4, Size: 2939243KiB, Recommended: YES, Action: restart,
* Label: macOS 27.3-26C62
\tTitle: macOS 27.3, Version: 27.3, Size: 11514786KiB, Recommended: YES, Action: restart,
"""


def fake_bin(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
    return p


def write_heredoc_bin(d, name, text, rc=0):
    data = os.path.join(d, name + ".out")
    with open(data, "w") as f:
        f.write(text)
    return fake_bin(d, name, f'cat "{data}"; exit {rc}')


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-mac-")
        self.bin = os.path.join(self.td, "fakebin")
        os.makedirs(self.bin)
        self.audit = os.path.join(self.td, "audit")
        self.ev = os.path.join(self.audit, "evidence")
        os.makedirs(self.ev)
        os.makedirs(os.path.join(self.audit, "raw"))

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def sh(self, cmd, env_extra=None):
        env = {"PATH": self.bin + ":" + SYS_PATH, "HOME": self.td}
        env.update(env_extra or {})
        return subprocess.run(["/bin/bash", "-c", cmd], cwd=self.td, env=env, capture_output=True, text=True)

    def put(self, name, text):
        with open(os.path.join(self.ev, name), "w") as f:
            f.write(text)

    def report(self):
        out = os.path.join(self.td, "REPORT.md")
        p = subprocess.run(["python3", "-B", os.path.join(TOOLS, "build-report.py"), "--audit-dir", self.audit,
                            "--out", out, "--coverage-map", MAP, "--host", "synthetic"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return open(out, encoding="utf-8").read()

    def cov_check(self, cid, platform):
        res = cov.compute(self.audit, MAP, platform)
        for a in res["areas"]:
            for c in a["checks"]:
                if c["id"] == cid:
                    return c
        return None


class Bug1TailscaleLookup(Base):
    def test_path_first_then_app_bundle(self):
        self.assertIn("command -v tailscale", steps.TS_LOOKUP)
        self.assertIn("/Applications/Tailscale.app/Contents/MacOS/Tailscale", steps.TS_LOOKUP)
        self.assertLess(steps.TS_LOOKUP.index("command -v tailscale"), steps.TS_LOOKUP.index("/Applications/"))
        self.assertIn(steps.TS_LOOKUP, steps.FIXED_STEPS["P7"])

    def test_p7_uses_tailscale_found_on_path(self):
        fake_bin(self.bin, "tailscale", 'echo "100.64.0.10 laptop alice@ macOS -"')
        p = self.sh(steps.FIXED_STEPS["P7"].replace("ifconfig", "true"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("laptop", open(os.path.join(self.ev, "P7-tailscale.txt")).read())

    def test_p7_not_installed(self):
        if os.path.exists("/Applications/Tailscale.app"):
            self.skipTest("real Tailscale app on this host")
        p = self.sh(steps.FIXED_STEPS["P7"], {"PATH": self.bin})  # bin only: a host tailscale must not be found
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(open(os.path.join(self.ev, "P7-tailscale.txt")).read().strip(), "tailscale: not installed")

    def test_agent_guide_p7_and_t1_use_lookup(self):
        for evidence in ("P7-tailscale.txt", "T1-serve.txt", "T1-tailscale.txt", "P7-tailscale.json"):
            lines = [l for l in GUIDE.splitlines() if evidence in l and l.startswith("./tools/run-logged.sh")]
            self.assertTrue(lines, evidence)
            for l in lines:
                self.assertIn("/Applications/Tailscale.app/Contents/MacOS/Tailscale", l, evidence)
        self.assertNotIn("./tools/run-logged.sh '(tailscale serve status", GUIDE)


class Bug2RemoteAccessListeners(Base):
    def run_netstat_block(self, uname):
        fake_bin(self.bin, "uname", f"echo {uname}")
        nt = os.path.join(self.bin, "netstat.tcp")
        nu = os.path.join(self.bin, "netstat.udp")
        open(nt, "w").write(NETSTAT_TCP)
        open(nu, "w").write(NETSTAT_UDP)
        fake_bin(self.bin, "netstat", f'case "$*" in *udp*) cat "{nu}";; *) cat "{nt}";; esac')
        p = self.sh("(" + steps.NETSTAT_DARWIN + ")")
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_netstat_listen_lines_on_darwin(self):
        out = self.run_netstat_block("Darwin")
        self.assertIn("NETSTAT_LISTEN proto=tcp4 addr=*.22", out)
        self.assertIn("NETSTAT_LISTEN proto=tcp4 addr=*.5900", out)
        self.assertIn("NETSTAT_LISTEN proto=tcp4 addr=*.3283", out)
        self.assertIn("NETSTAT_UDP proto=udp4 addr=*.3283", out)
        self.assertNotIn("ESTABLISHED", out)
        self.assertNotIn("10.0.0.5.62770", out)  # connected UDP socket, not a listener
        self.assertNotIn("Beeper", out)  # process names are not copied

    def test_netstat_block_silent_on_linux(self):
        self.assertEqual(self.run_netstat_block("Linux").strip(), "")
        self.assertIn(steps.NETSTAT_DARWIN, steps.FIXED_STEPS["P1"])

    def test_classifier(self):
        text = ("OS: macOS 26.7 (darwin/arm64)\nLISTEN pid=-1 proto=6 addr=0.0.0.0:3389\n"
                + self.run_netstat_block("Darwin"))
        res = br.classify_remote_access(text)
        by_id = {e["id"]: e for e in res.values()}
        self.assertEqual(by_id["P7-011"]["severity"], "INFO")          # SSH
        self.assertEqual(by_id["P7-010"]["severity"], "MEDIUM")        # Screen Sharing 5900
        self.assertEqual(by_id["P7-012"]["ports"], {3283})             # Remote Management tcp+udp
        self.assertEqual(by_id["P7-012"]["protos"], {"tcp", "udp"})
        self.assertEqual(by_id["P7-013"]["severity"], "MEDIUM")        # RDP from osquery
        self.assertNotIn("P7-014", by_id)                              # 5901 only on loopback

    def test_classifier_vnc_range_and_loopback(self):
        res = br.classify_remote_access("NETSTAT_LISTEN proto=tcp4 addr=*.5901\nLISTEN pid=1 proto=6 addr=127.0.0.1:5900\n"
                                        "LISTEN pid=1 proto=6 addr=::1:22\nNETSTAT_LISTEN proto=tcp6 addr=::1.3389\n")
        self.assertEqual({e["id"] for e in res.values()}, {"P7-014"})

    def test_report_rows_and_coverage(self):
        self.put("P1-host.txt", "OS: macOS 26.7 (darwin/arm64)\n" + self.run_netstat_block("Darwin"))
        rep = self.report()
        self.assertRegex(rep, r"\| P7-010 \| P7 \| MEDIUM \| `P1-host.txt`: Screen Sharing")
        self.assertRegex(rep, r"\| P7-012 \| P7 \| MEDIUM \|")
        self.assertRegex(rep, r"\| P7-011 \| P7 \| INFO \|")
        self.assertEqual(self.cov_check("7.vnc_rdp_macos", "macos")["status"], "COMPLETE")
        self.assertIsNone(self.cov_check("7.vnc_rdp", "macos"))
        self.put("P1-host.txt", "OS: macOS 26.7 (darwin/arm64)\n")
        self.assertEqual(self.cov_check("7.vnc_rdp_macos", "macos")["status"], "PARTIAL")
        self.put("P1-host.txt", "OS: Debian 13 (linux/x86_64)\nLISTEN pid=-1 proto=6 addr=0.0.0.0:22\n")
        self.assertEqual(self.cov_check("7.vnc_rdp", "linux")["status"], "COMPLETE")
        self.assertNotEqual(self.cov_check("7.vnc_rdp", "linux")["reason"], "no check exists")


class Bug3Firewall(Base):
    OFF = ("Firewall is disabled. (State = 0)\nFirewall stealth mode is off\nFirewall has block all state set to disabled.\n"
           "Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software ENABLED.\n")

    def test_state_0_is_medium(self):
        self.put("P6-firewall.txt", self.OFF)
        fw = br.parse_p6_fw(self.ev)
        self.assertEqual((fw["macos_fw_state"], fw["macos_stealth"], fw["macos_block_all"]), (0, "off", "disabled"))
        rep = self.report()
        self.assertRegex(rep, r"\| P6-030 \| P6 \| MEDIUM \| `P6-firewall.txt`: macOS application firewall disabled")
        self.assertEqual(self.cov_check("5.firewall_macos", "macos")["status"], "COMPLETE")

    def test_state_1_and_2_checked_no_finding(self):
        for st in ("Firewall is enabled. (State = 1)\n", "Firewall is blocking all non-essential incoming connections. (State = 2)\n"):
            self.put("P6-firewall.txt", st)
            self.assertNotIn("P6-030", self.report())
            self.assertEqual(self.cov_check("5.firewall_macos", "macos")["status"], "COMPLETE")

    def test_macos_coverage_without_state_and_linux_unchanged(self):
        self.put("P6-firewall.txt", "something else\n")
        self.assertEqual(self.cov_check("5.firewall_macos", "macos")["status"], "NOT_CHECKED")
        self.assertIsNone(self.cov_check("5.firewall", "macos"))
        self.assertIsNone(self.cov_check("5.firewall_macos", "linux"))
        self.put("P6-firewall.txt", "nft: not_checked (needs root)\n")
        c = self.cov_check("5.firewall", "linux")
        self.assertEqual(c["status"], "PARTIAL")
        self.assertIn("nft", c["limit"])
        self.assertIn("pf", self.cov_check("5.firewall_macos", "macos")["limit"])

    def test_p6_collects_extra_socketfilterfw_flags(self):
        p6 = steps.FIXED_STEPS["P6"]
        for flag in ("--getglobalstate", "--getstealthmode", "--getblockall", "--getallowsigned"):
            self.assertIn(flag, p6)
            self.assertIn(flag, GUIDE)

    def test_egress_mac_hints_need_human_not_high(self):
        os.environ.pop("OD_SYSTEM_ROOT", None)
        base = egress.check_egress_posture(self.OFF, firewall_checked=True)
        if base["observed_controls"]:
            self.skipTest("container/proxy hints in the test environment")
        self.assertEqual(base["severity"], "HIGH")
        pf = egress.check_egress_posture(self.OFF + "PF_CONF block drop out quick proto tcp to any port 25\n", True)
        self.assertEqual(pf["severity"], "NEEDS-HUMAN")
        self.assertIn("pf_out_rules", pf["observed_controls"])
        self.assertFalse(pf["egress_restricted"])
        self.assertEqual(egress.check_egress_posture(self.OFF + "PF_CONF block in all\n", True)["severity"], "HIGH")
        for app in ("LuLu.app", "Little Snitch.app"):
            root = os.path.join(self.td, "root-" + app[:4])
            os.makedirs(os.path.join(root, "Applications", app))
            os.environ["OD_SYSTEM_ROOT"] = root
            try:
                r = egress.check_egress_posture(self.OFF, True)
            finally:
                os.environ.pop("OD_SYSTEM_ROOT", None)
            self.assertEqual(r["severity"], "NEEDS-HUMAN", app)
            self.assertTrue(any(c.startswith("egress_filter_app:") for c in r["observed_controls"]))


class Bug4SoftwareUpdates(Base):
    def p4_update_block(self):
        cmd = steps.FIXED_STEPS["P4"]
        return cmd[:cmd.index("> ./audit/evidence/P4-updates.txt;") + len("> ./audit/evidence/P4-updates.txt;")]

    def test_collector_reads_three_keys_and_cached_list(self):
        block = self.p4_update_block()
        self.assertIn("--no-scan", block)
        self.assertNotRegex(block, r"defaults read /Library/Preferences/com\.apple\.SoftwareUpdate 2>")
        fake_bin(self.bin, "softwareupdate", f'cat "{os.path.join(self.bin, "su.out")}"')
        open(os.path.join(self.bin, "su.out"), "w").write(SU_LIST)
        fake_bin(self.bin, "defaults", 'case "$3" in AutomaticallyInstallMacOSUpdates) echo 0;; AutomaticDownload) echo 1;; *) exit 1;; esac')
        p = self.sh(block)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = open(os.path.join(self.ev, "P4-updates.txt")).read()
        self.assertIn("SU_PREF AutomaticallyInstallMacOSUpdates=0", out)
        self.assertIn("SU_PREF AutomaticDownload=1", out)
        self.assertIn("SU_PREF CriticalUpdateInstall=unset_default", out)
        self.assertIn("* Label: macOS 27.3-26C62", out)

    def test_collector_silent_without_softwareupdate(self):
        p = self.sh(self.p4_update_block())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("SU_PREF", open(os.path.join(self.ev, "P4-updates.txt")).read())

    def test_parser_pending_and_auto_off(self):
        self.put("P4-updates.txt", "SU_PREF AutomaticallyInstallMacOSUpdates=0\nSU_PREF AutomaticDownload=1\n"
                 "SU_PREF CriticalUpdateInstall=unset_default\n" + SU_LIST)
        u = br.parse_p4_updates(self.ev)
        self.assertEqual(u["pending"], ["macOS Tahoe 26.7.4", "macOS 27.3"])
        rep = self.report()
        self.assertRegex(rep, r"\| P4-030 \| P4 \| MEDIUM \| `P4-updates.txt`: 2 pending update\(s\): macOS Tahoe 26.7.4, macOS 27.3; automatic install of macOS updates is off")
        self.assertIn("CriticalUpdateInstall", rep)  # unset key recorded as a gap

    def test_parser_auto_off_only_and_clean(self):
        self.put("P4-updates.txt", "SU_PREF AutomaticallyInstallMacOSUpdates=0\nSoftware Update Tool\n\nNo new software available.\n")
        self.assertRegex(self.report(), r"P4-030 \| P4 \| MEDIUM \| `P4-updates.txt`: automatic install of macOS updates is off")
        self.put("P4-updates.txt", "SU_PREF AutomaticallyInstallMacOSUpdates=1\nSoftware Update Tool\n\nNo new software available.\n")
        self.assertNotIn("P4-030", self.report())
        self.put("P4-updates.txt", "active\n")  # Linux apt output: untouched
        self.assertNotIn("P4-030", self.report())


class Bug5LinuxWording(Base):
    def test_nftables_conf_only_on_linux(self):
        p6 = steps.FIXED_STEPS["P6"]
        fw = p6[p6.index("{ command -v ufw"):p6.index("> ./audit/evidence/P6-firewall.txt;")]
        fake_bin(self.bin, "uname", "echo Darwin")
        p = self.sh(fw)
        self.assertNotIn("nftables.conf", p.stdout)
        fake_bin(self.bin, "uname", "echo Linux")
        p = self.sh(fw)
        if not os.access("/etc/nftables.conf", os.R_OK):
            self.assertIn("/etc/nftables.conf: not_readable", p.stdout)

    def test_d1_line_prints_evidence_reason(self):
        self.put("D1-ssh-summary.txt", "ssh_logs: not_checked (no journalctl, e.g. macOS: read the unified log by hand)\n")
        rep = self.report()
        self.assertIn("no journalctl", rep)
        self.assertNotIn("needs `adm`/`systemd-journal` or root", rep)
        self.put("D1-ssh-summary.txt", "ssh_logs: not_checked (needs adm/systemd-journal or root)\n")
        self.assertIn("**D1 SSH Logs:** `NOT-CHECKED` (needs adm/systemd-journal or root)", self.report())


class Bug6SshAgentFallback(Base):
    def fakes(self, getenv_out=""):
        fake_bin(self.bin, "launchctl", 'case "$1" in getenv) printf "%s" "' + getenv_out + '";; '
                 'print) printf "\\t\\tSSH_AUTH_SOCK => /fake/launchd/Listeners\\n";; esac')
        fake_bin(self.bin, "ssh-add", 'if [ "$SSH_AUTH_SOCK" = /fake/launchd/Listeners ] || [ "$SSH_AUTH_SOCK" = /fake/getenv/sock ]; '
                 'then echo "The agent has no identities."; exit 1; fi; echo "Could not open a connection to your authentication agent." >&2; exit 2')

    def run_device_loss(self):
        out = os.path.join(self.td, "dl.json")
        env = {"PATH": self.bin + ":" + SYS_PATH, "HOME": self.td}
        p = subprocess.run(["python3", "-B", os.path.join(TOOLS, "p6-device-loss.py"), "--out", out], cwd=self.td,
                           env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return next(i for i in json.load(open(out))["items"] if i["check"] == "ssh_agent_keys")

    def test_device_loss_uses_launchctl_print(self):
        self.fakes()
        item = self.run_device_loss()
        self.assertEqual(item["status"], "ok", item)
        self.assertIn("agent socket from launchd", item["detail"])

    def test_device_loss_uses_launchctl_getenv(self):
        self.fakes("/fake/getenv/sock")
        self.assertEqual(self.run_device_loss()["status"], "ok")

    def test_device_loss_without_launchctl_unchanged(self):
        self.fakes()
        os.unlink(os.path.join(self.bin, "launchctl"))
        self.assertEqual(self.run_device_loss()["status"], "not_checked")

    def test_p3_step_fallback(self):
        self.fakes()
        fake_bin(self.bin, "ssh-keygen", "exit 1")
        p = self.sh(steps.FIXED_STEPS["P3"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("The agent has no identities.", open(os.path.join(self.ev, "P3-cli-auth.txt")).read())
        self.assertIn("launchctl getenv SSH_AUTH_SOCK", GUIDE)


class Bug7TimeMachine(Base):
    def run_p10(self, info, latest, latest_rc=0, extra_home=None):
        write_heredoc_bin(self.bin, "tmutil.info", info)
        write_heredoc_bin(self.bin, "tmutil.latest", latest, latest_rc)
        fake_bin(self.bin, "tmutil", f'case "$1" in destinationinfo) exec "{self.bin}/tmutil.info";; '
                 f'latestbackup) exec "{self.bin}/tmutil.latest";; esac')
        home = os.path.join(self.td, "home")
        os.makedirs(home, exist_ok=True)
        if extra_home:
            extra_home(home)
        out = os.path.join(self.td, "p10.json")
        env = {"PATH": self.bin + ":" + SYS_PATH, "HOME": home, "OD_SYSTEM_ROOT": os.path.join(self.td, "sysroot")}
        p = subprocess.run(["python3", "-B", os.path.join(TOOLS, "p10-backup-reach.py"), "--out", out], cwd=self.td,
                           env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.load(open(out))["items"]

    def test_no_destination_alone_is_medium(self):
        items = self.run_p10("tmutil: No destinations configured.\n",
                             "Failed to mount backup destination, error: Error Domain=com.apple.backupd.ErrorDomain Code=17\n")
        tm = [i for i in items if i.get("tool") == "time_machine"]
        self.assertEqual(len(tm), 1)
        self.assertEqual((tm[0]["check"], tm[0]["status"], tm[0]["severity"]), ("backup_destination", "finding", "MEDIUM"))
        self.assertIn("no reachable Time Machine destination", tm[0]["detail"])
        with open(os.path.join(self.ev, "P10-backup-reach.json"), "w") as f:
            json.dump({"items": items}, f)
        rep = self.report()
        self.assertRegex(rep, r"\| P10-030 \| P10 \| MEDIUM \| `P10-backup-reach.json`: time_machine: no reachable Time Machine destination")
        self.assertNotIn("P10-020", rep)

    def test_unreachable_destination_with_other_tool_needs_human(self):
        def restic(home):
            os.makedirs(os.path.join(home, ".config", "restic"))
            open(os.path.join(home, ".config", "restic", "env"), "w").write("RESTIC_REPOSITORY=x\n")
        info = "====================================================\nName          : Backup\nKind          : Network\nID            : 0000-1111\n"
        items = self.run_p10(info, "Failed to mount backup destination\n", extra_home=restic)
        tm = [i for i in items if i.get("tool") == "time_machine"]
        self.assertEqual([(i["check"], i["status"]) for i in tm], [("backup_destination", "not_checked")])
        self.assertNotIn("severity", tm[0])
        self.assertNotIn("Backup", json.dumps(tm))  # destination name never recorded

    def test_reachable_destination(self):
        info = "====================================================\nName          : Backup\nKind          : Local\nID            : 0000-1111\n"
        items = self.run_p10(info, "/Volumes/.timemachine/X/2026-12-17-101500.backup/2026-12-17-101500.backup\n")
        tm = {i["check"]: i for i in items if i.get("tool") == "time_machine"}
        self.assertEqual(tm["backup_destination"]["status"], "ok")
        self.assertIn("2026-12-17-101500", tm["backup_destination"]["detail"])
        self.assertNotIn("Volumes", json.dumps(tm))
        self.assertEqual(tm["backup_delete_reach"]["status"], "not_checked")


class Bug8GitleaksFlags(unittest.TestCase):
    def test_no_banner_no_color(self):
        for sid in ("P5", "P6", "P9"):
            calls = re.findall(r'"\$GITLEAKS"[^&|;]*', steps.FIXED_STEPS[sid])
            self.assertTrue(calls, sid)
            for c in calls:
                self.assertIn("--no-banner --no-color", c, sid)
        guide_calls = [l for l in GUIDE.splitlines() if l.startswith("./tools/run-logged.sh") and '"$GITLEAKS" ' in l and " dir " in l]
        self.assertGreaterEqual(len(guide_calls), 4)
        for l in guide_calls:
            self.assertIn('"$GITLEAKS" --no-banner --no-color dir', l)


class Bug9SetupPython(unittest.TestCase):
    def run_setup(self, od_python):
        with tempfile.TemporaryDirectory() as td:
            env = {"PATH": SYS_PATH, "HOME": td, "OD_PYTHON": od_python}
            p = subprocess.run(["bash", os.path.join(TOOLS, "setup.sh")], cwd=td, env=env, capture_output=True, text=True,
                               timeout=30)
            self.assertFalse(os.path.exists(os.path.join(td, "bin")), "no install step may run before the check")
            return p

    def test_unsupported_version_fails_clearly(self):
        with tempfile.TemporaryDirectory() as fb:
            py = fake_bin(fb, "python3.9", 'case "$1" in -V) echo "Python 3.9.18";; *) exit 1;; esac')
            p = self.run_setup(py)
        self.assertEqual(p.returncode, 1)
        self.assertIn("needs Python 3.10 to 3.14", p.stderr)
        self.assertIn("Python 3.9.18", p.stderr)
        self.assertIn("OD_PYTHON", p.stderr)

    def test_missing_interpreter_fails_clearly(self):
        p = self.run_setup("/nonexistent/python3.12")
        self.assertEqual(p.returncode, 1)
        self.assertIn("not found", p.stderr)

    def test_venv_uses_od_python(self):
        src = open(os.path.join(TOOLS, "setup.sh")).read()
        self.assertIn('"$OD_PYTHON" -m venv ./bin/semgrep-venv', src)
        self.assertNotIn("\npython3 -m venv", src)


if __name__ == "__main__":
    unittest.main()
