"""C1/C2 regressions: P1 unit parser drops arguments even when paths contain ':'; P2 collector
records partial scanner failures and stale reports never survive into a clean result."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
FAKE_SECRET = "SYNTHETIC_NOT_A_SECRET_0123456789"

# Fake gitleaks: writes "[]" reports, but fails on any target whose path contains "broken"
FAKE_GITLEAKS = """#!/bin/bash
sub="$1"; target="$2"; report=""
while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && report="$2"; shift; done
case "$target" in *broken*) exit 3;; esac
echo "[]" > "$report"
"""


class P1Units(unittest.TestCase):
    def test_colon_in_path_and_args_dropped(self):
        with tempfile.TemporaryDirectory() as home:
            d = os.path.join(home, ".config", "systemd", "user")
            os.makedirs(d)
            with open(os.path.join(d, "worker:blue.service"), "w") as f:
                f.write("[Service]\nWorkingDirectory=/srv/a:b\nExecStart=-/usr/bin/python3 run.py --token %s\n"
                        "Environment=API_KEY=%s\n" % (FAKE_SECRET, FAKE_SECRET))
            out = subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p1-units.py")],
                                 env={**os.environ, "HOME": home}, capture_output=True, text=True, check=True).stdout
            self.assertNotIn(FAKE_SECRET, out)
            self.assertIn("worker:blue.service\t3\tExecStart\t/usr/bin/python3 [args dropped]", out)
            self.assertIn("WorkingDirectory\t/srv/a:b", out)


class P2CollectPartialFailure(unittest.TestCase):
    def run_collect(self, home, work, gitleaks):
        env = {**os.environ, "HOME": home, "GITLEAKS": gitleaks, "SCOPE_DIRS": " ".join(
            os.path.join(home, x) for x in ("ok-dir", "broken-dir"))}
        subprocess.run([os.path.join(TOOLS, "p2-collect.sh")], cwd=work, env=env, capture_output=True, text=True, check=True)
        p = subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p2-parse.py")], cwd=work, env=env,
                           capture_output=True, text=True)
        return p.returncode, open(os.path.join(work, "audit", "evidence", "P2-aggregate.txt")).read()

    def test_one_failed_scan_among_valid_ones_is_incomplete(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as work:
            for x in ("ok-dir", "broken-dir"):
                os.makedirs(os.path.join(home, x))
            gl = os.path.join(work, "fake-gitleaks")
            with open(gl, "w") as f:
                f.write(FAKE_GITLEAKS)
            os.chmod(gl, stat.S_IRWXU)
            os.makedirs(os.path.join(work, "audit", "raw"))
            # stale report from an earlier run must not survive
            with open(os.path.join(work, "audit", "raw", "P2-dir-9.raw.json"), "w") as f:
                json.dump([], f)
            open(os.path.join(work, "audit", "projects.txt"), "w").close()
            rc, agg = self.run_collect(home, work, gl)
            self.assertEqual(rc, 2)
            self.assertIn("coverage=INCOMPLETE", agg)
            self.assertIn("gitleaks_dir_failed", agg)
            self.assertFalse(os.path.exists(os.path.join(work, "audit", "raw", "P2-dir-9.raw.json")))


if __name__ == "__main__":
    unittest.main()
