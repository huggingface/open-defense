"""D1 must never turn a collection it could not make into a clean result (Codex C3 counter-review)."""
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WATCH = os.path.join(ROOT, "tools", "d1-watch.py")


def now(offset_s=0):
    t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=offset_s)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def write(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def evaluate(td, baseline, current, events=True):
    b, c, e, o = (os.path.join(td, x) for x in ("b.json", "c.json", "e.json", "o.json"))
    write(b, baseline)
    write(c, current)
    args = [sys.executable, "-B", WATCH, "--baseline", b, "--current", c, "--out", o]
    if events:
        write(e, {"events": [], "caveats": []})
        args += ["--events", e]
    p = subprocess.run(args, capture_output=True, text=True)
    return p.returncode, json.load(open(o))


OK = {"ports": "ok", "tailscale": "ok", "persistence": "ok"}
BASE = {"listeners": ["127.0.0.1:22"], "tailnet_peers": ["peer-a"], "persistence": {"/home/x/.bashrc": "aa"}}


class D1FailClosed(unittest.TestCase):
    def rules(self, report):
        return {a["rule"] for a in report["alerts"]}

    def test_clean_run_is_clean(self):
        with tempfile.TemporaryDirectory() as td:
            rc, r = evaluate(td, BASE, {**BASE, "collection": OK, "generated_utc": now()})
            self.assertEqual(rc, 0, r)

    def test_ports_not_collected_alerts(self):
        with tempfile.TemporaryDirectory() as td:
            cur = {**BASE, "listeners": [], "collection": {**OK, "ports": "missing"}, "generated_utc": now()}
            rc, r = evaluate(td, BASE, cur)
            self.assertEqual(rc, 2)
            self.assertIn("monitoring_failed", self.rules(r))

    def test_stale_snapshot_alerts(self):
        with tempfile.TemporaryDirectory() as td:
            rc, r = evaluate(td, BASE, {**BASE, "collection": OK, "generated_utc": now(3 * 3600)})
            self.assertEqual(rc, 2)
            self.assertIn("monitoring_failed", self.rules(r))

    def test_legacy_snapshot_without_status_alerts(self):
        with tempfile.TemporaryDirectory() as td:
            rc, r = evaluate(td, BASE, {**BASE, "generated_utc": now()})
            self.assertIn("monitoring_failed", self.rules(r))

    def test_missing_events_alerts(self):
        with tempfile.TemporaryDirectory() as td:
            rc, r = evaluate(td, BASE, {**BASE, "collection": OK, "generated_utc": now()}, events=False)
            self.assertEqual(rc, 2)
            self.assertIn("monitoring_failed", self.rules(r))

    def test_new_persistence_alerts(self):
        with tempfile.TemporaryDirectory() as td:
            cur = {**BASE, "persistence": {"/home/x/.bashrc": "bb", "/home/x/.config/autostart/evil.desktop": "cc"},
                   "collection": OK, "generated_utc": now()}
            rc, r = evaluate(td, BASE, cur)
            self.assertEqual(rc, 2)
            items = [a for a in r["alerts"] if a["rule"] == "persistence_changed"][0]["items"]
            self.assertIn("changed: /home/x/.bashrc", items)
            self.assertIn("new: /home/x/.config/autostart/evil.desktop", items)

    def test_full_runner_without_osqueryi_and_with_stale_files(self):
        """Runner end to end: no osqueryi, an old ports file left behind -> monitoring_failed, exit 2."""
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as home:
            shutil.copytree(os.path.join(ROOT, "tools"), os.path.join(work, "tools"))
            os.makedirs(os.path.join(work, "audit", "raw"))
            write(os.path.join(work, "audit", "raw", "D1-listeners.json"), [{"address": "127.0.0.1", "port": 22}])
            write(os.path.join(work, "audit", "d1-baseline.json"), {"listeners": ["127.0.0.1:22"], "tailnet_peers": [], "persistence": {}})
            env = {**os.environ, "HOME": home, "OSQUERYI": os.path.join(work, "bin", "no-osqueryi"),
                   "PATH": "/usr/bin:/bin", "OD_SYSTEM_ROOT": os.path.join(home, "sysroot"), "OD_CRONTAB_CMD": ""}
            p = subprocess.run(["bash", os.path.join(work, "tools", "d1-run.sh")], cwd=work, env=env,
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 2, p.stderr)
            report = json.load(open(os.path.join(work, "audit", "evidence", "D1-watch.json")))
            fail = [a for a in report["alerts"] if a["rule"] == "monitoring_failed"]
            self.assertTrue(fail and any("listening ports not collected" in i for i in fail[0]["items"]), report)
            self.assertFalse(os.path.exists(os.path.join(work, "audit", "raw", "D1-listeners.json")))


if __name__ == "__main__":
    unittest.main()
