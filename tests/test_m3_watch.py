"""Synthetic tests for `open-defense watch` (M3b: install, status, run, remove).

Zero real systemd/launchd mutations, zero network, zero real credentials.
"""
import contextlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(REPO, "tools")
MAP = os.path.join(REPO, "coverage.yaml")
sys.path.insert(0, REPO)

from open_defense import cli  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wc = _load("od_watch_ctl_ut", os.path.join(TOOLS, "watch_ctl.py"))
cov = _load("od_coverage_watch_ut", os.path.join(TOOLS, "coverage.py"))


class _FakeScheduler:
    def __init__(self, active=True, enable_ok=True):
        self.active = active
        self.enable_ok = enable_ok
        self.calls = []

    def __call__(self, argv, timeout=30):
        self.calls.append(list(argv))
        if argv[0] == "systemctl":
            if "is-active" in argv:
                return (0, "active", "") if self.active else (3, "inactive", "")
            if "enable" in argv:
                if not self.enable_ok:
                    return (1, "", "mock enable failed")
                timer = Path(wc.default_unit_dir("systemd")) / wc.SYSTEMD_TIMER
                if timer.exists():
                    wants = timer.parent / "timers.target.wants"
                    wants.mkdir(exist_ok=True)
                    (wants / timer.name).symlink_to(timer)
                self.active = "--now" in argv
                return (0, "", "")
            if "start" in argv:
                self.active = True
                return (0, "", "")
            if "disable" in argv:
                self.active = False
                return (0, "", "")
            return (0, "", "")
        if argv[0] == "launchctl":
            if "list" in argv:
                return (0, "0\t0\t" + wc.LAUNCHD_LABEL, "") if self.active else (1, "", "not loaded")
            if "bootstrap" in argv or "load" in argv:
                if not self.enable_ok:
                    return (1, "", "mock load failed")
                self.active = True
                return (0, "", "")
            if "bootout" in argv or "unload" in argv:
                self.active = False
                return (0, "", "")
        return (0, "", "")


def _check_12_watch(audit_dir):
    res = cov.compute(audit_dir, MAP)
    for a in res["areas"]:
        for c in a["checks"]:
            if c["id"] == "12.watch":
                return c
    raise AssertionError("12.watch not found")


class _WatchTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-watch-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.unit_dir = os.path.join(self.tmp, "units")
        os.makedirs(self.unit_dir)
        self.ctx = {"workdir": self.tmp, "tools_dir": TOOLS, "bin_dir": ""}

        # Run the real persistence collector against a synthetic home and system.
        env = mock.patch.dict(os.environ, HOME=self.tmp, OD_SYSTEM_ROOT=self.tmp, OD_CRONTAB_CMD="", PATH=self.tmp)
        env.start()
        self.addCleanup(env.stop)
        osquery = Path(self.tmp, "osqueryi")
        osquery.write_text("""#!/bin/sh\necho '["127.0.0.1:22"]'\n""")
        osquery.chmod(0o700)


class TestWatchSystemdAndCoverage(_WatchTestCase):
    def test_watch_detects_edits_to_its_own_service(self):
        sched = _FakeScheduler(active=False)
        wc.cmd_install(self.ctx, backend_override="systemd", go=True, runner=sched)
        self.assertTrue(sched.active)
        self.assertEqual(wc.cmd_run(self.ctx, runner=sched)["status"], "CLEAN")

        service = Path(wc.default_unit_dir("systemd")) / wc.SYSTEMD_SERVICE
        service.write_text("# changed\n")
        run = wc.cmd_run(self.ctx, runner=sched)
        alerts = json.loads(Path(run["evidence"]).read_text())["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["persistence_changed"])
        self.assertEqual(alerts[0]["items"], [f"changed: {service}"])

    def test_dry_run_writes_nothing(self):
        sched = _FakeScheduler(active=False)
        out = wc.cmd_install(self.ctx, unit_dir=self.unit_dir, backend_override="systemd", go=False, runner=sched)
        self.assertEqual(out["status"], "DRY_RUN")
        self.assertEqual(sched.calls, [])
        self.assertEqual(os.listdir(self.unit_dir), [])

    def test_install_status_run_remove_systemd_and_coverage_wiring(self):
        sched = _FakeScheduler(active=False)
        sink = os.path.join(self.tmp, "alert-sink.json")
        notify_cmd = f'{sys.executable} -c "import sys, pathlib; pathlib.Path({sink!r}).write_text(sys.stdin.read())"'

        # Before install: NOT_CHECKED
        os.makedirs(os.path.join(self.tmp, "audit", "evidence"), exist_ok=True)
        st0 = wc.cmd_status(self.ctx, runner=sched, write_evidence=True)
        self.assertFalse(st0["installed"])
        self.assertEqual(st0["coverage"], "NOT_CHECKED")
        self.assertEqual(_check_12_watch(os.path.join(self.tmp, "audit"))["status"], "NOT_CHECKED")

        # Install with --go and notify_cmd: test alert delivered -> COMPLETE
        inst = wc.cmd_install(
            self.ctx,
            notify_cmd=notify_cmd,
            unit_dir=self.unit_dir,
            backend_override="systemd",
            go=True,
            runner=sched,
        )
        self.assertEqual(inst["status"], "INSTALLED")
        self.assertTrue(inst["scheduler_active"])
        self.assertTrue(inst["test_alert_delivered"])
        self.assertEqual(inst["coverage"], "COMPLETE")
        self.assertTrue(os.path.isfile(os.path.join(self.unit_dir, wc.SYSTEMD_SERVICE)))
        self.assertTrue(os.path.isfile(os.path.join(self.unit_dir, wc.SYSTEMD_TIMER)))
        self.assertTrue(os.path.isfile(sink))
        self.assertEqual(_check_12_watch(os.path.join(self.tmp, "audit"))["status"], "COMPLETE")

        # Tamper a canary and trigger `watch run` -> ALERT (exit 2)
        creg = os.path.join(self.tmp, "audit", "watch", "canaries.json")
        with open(creg, encoding="utf-8") as f:
            reg = json.load(f)
        with open(reg["canaries"][0]["path"], "a", encoding="utf-8") as f:
            f.write("# tampered\n")
        run_out = wc.cmd_run(self.ctx, runner=sched)
        self.assertEqual(run_out["status"], "ALERT")
        self.assertEqual(run_out["exit_code"], 2)
        alerts = json.loads(Path(run_out["evidence"]).read_text())["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["canary_triggered"])

        # If scheduler goes inactive -> PARTIAL
        sched.active = False
        st_inactive = wc.cmd_status(self.ctx, runner=sched, write_evidence=True)
        self.assertEqual(st_inactive["coverage"], "PARTIAL")
        self.assertEqual(_check_12_watch(os.path.join(self.tmp, "audit"))["status"], "PARTIAL")

        # Remove dry-run keeps files, remove --go cleans them and flips back to NOT_CHECKED
        dry_rm = wc.cmd_remove(self.ctx, go=False, runner=sched)
        self.assertEqual(dry_rm["status"], "DRY_RUN")
        self.assertTrue(os.path.isfile(os.path.join(self.unit_dir, wc.SYSTEMD_TIMER)))
        rm = wc.cmd_remove(self.ctx, go=True, runner=sched)
        self.assertEqual(rm["status"], "REMOVED")
        self.assertFalse(os.path.exists(os.path.join(self.unit_dir, wc.SYSTEMD_TIMER)))
        self.assertEqual(_check_12_watch(os.path.join(self.tmp, "audit"))["status"], "NOT_CHECKED")

    def test_partial_when_no_notify_channel_and_url_redacted(self):
        sched = _FakeScheduler(active=False)
        inst = wc.cmd_install(
            self.ctx,
            notify_url="https://ntfy.example.invalid/super-secret-topic-xyz",
            test_alert=False,
            unit_dir=self.unit_dir,
            backend_override="systemd",
            go=True,
            runner=sched,
        )
        self.assertEqual(inst["coverage"], "PARTIAL")
        with open(inst["evidence"], encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("super-secret-topic-xyz", raw)
        self.assertNotIn("super-secret-topic-xyz", json.dumps(inst))

    def test_notify_secrets_never_passed_in_d1_argv(self):
        sched = _FakeScheduler(active=False)
        captured_cmds = []
        real_run_cmd = wc._run_cmd

        def spy_run_cmd(argv, timeout=30):
            captured_cmds.append(list(argv))
            return real_run_cmd(argv, timeout=timeout)

        sink = os.path.join(self.tmp, "argv-sink.json")
        secret_token = "SECRET-WEBHOOK-TOKEN-9999"
        notify_cmd = f'{sys.executable} -c "import sys, pathlib; pathlib.Path({sink!r}).write_text(sys.stdin.read()) # {secret_token}"'
        orig = wc._run_cmd
        wc._run_cmd = spy_run_cmd
        try:
            inst = wc.cmd_install(
                self.ctx,
                notify_cmd=notify_cmd,
                unit_dir=self.unit_dir,
                backend_override="systemd",
                go=True,
                runner=sched,
            )
            self.assertTrue(inst["test_alert_delivered"])
            wc.cmd_run(self.ctx, runner=sched)
        finally:
            wc._run_cmd = orig

        d1_calls = [c for c in captured_cmds if any("d1-watch.py" in a for a in c)]
        self.assertTrue(d1_calls)
        for call in d1_calls:
            joined = " ".join(call)
            self.assertNotIn(secret_token, joined)
            self.assertNotIn("--notify-url", call)
            self.assertNotIn("--notify-cmd", call)
            if "--test-alert" in call or "--baseline" in call:
                self.assertIn("--notify-config", call)


class TestWatchLaunchdAndSafety(_WatchTestCase):
    def test_launchd_plist_is_valid_xml_and_removable(self):
        sched = _FakeScheduler(active=False)
        inst = wc.cmd_install(
            self.ctx,
            backend_override="launchd",
            test_alert=False,
            go=True,
            runner=sched,
        )
        self.assertEqual(wc.cmd_run(self.ctx, runner=sched)["status"], "CLEAN")
        plist_path = os.path.join(wc.default_unit_dir("launchd"), wc.LAUNCHD_PLIST)
        self.assertTrue(os.path.isfile(plist_path))
        with open(plist_path, "rb") as f:
            pl = plistlib.load(f)
        self.assertEqual(pl["Label"], wc.LAUNCHD_LABEL)
        self.assertEqual(pl["StartInterval"], 3600)
        self.assertIn("run", pl["ProgramArguments"])

        rm = wc.cmd_remove(self.ctx, go=True, runner=sched)
        self.assertEqual(rm["status"], "REMOVED")
        self.assertFalse(os.path.exists(plist_path))

    def test_refuses_short_interval_and_symlinks(self):
        with self.assertRaises(wc.WatchError):
            wc.cmd_install(self.ctx, interval=60, unit_dir=self.unit_dir, backend_override="systemd", go=False)

        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        link_units = os.path.join(self.tmp, "link-units")
        os.symlink(outside, link_units)
        with self.assertRaises(wc.WatchError):
            wc.cmd_install(self.ctx, unit_dir=link_units, backend_override="systemd", go=False)

    def test_cli_watch_dry_run_and_status(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["watch", "install", "--workdir", self.tmp, "--unit-dir", self.unit_dir, "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "DRY_RUN")

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = cli.main(["watch", "status", "--workdir", self.tmp, "--json"])
        self.assertEqual(rc2, 0)
        self.assertFalse(json.loads(buf2.getvalue())["installed"])


if __name__ == "__main__":
    unittest.main()
