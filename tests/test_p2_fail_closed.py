"""P2 parser must fail closed: no report, unreadable report, or scanner failure -> exit 2, never a clean result."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

PARSER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "p2-parse.py")


def run(setup):
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "audit", "raw"))
        os.makedirs(os.path.join(td, "audit", "evidence"))
        setup(td)
        p = subprocess.run([sys.executable, "-B", PARSER], cwd=td, capture_output=True, text=True, timeout=30)
        agg = open(os.path.join(td, "audit", "evidence", "P2-aggregate.txt")).read()
        return p.returncode, agg


def write(td, rel, text):
    with open(os.path.join(td, rel), "w") as f:
        f.write(text)


class P2FailClosed(unittest.TestCase):
    def test_no_reports_is_not_checked(self):
        rc, agg = run(lambda td: None)
        self.assertEqual(rc, 2)
        self.assertIn("coverage=NOT_CHECKED", agg)

    def test_invalid_json_is_incomplete(self):
        rc, agg = run(lambda td: write(td, "audit/raw/P2-dir-1.raw.json", "{not json"))
        self.assertEqual(rc, 2)
        self.assertIn("coverage=INCOMPLETE", agg)
        self.assertIn("PARSE_ERR\tP2-dir-1.raw.json", agg)

    def test_scanner_failure_is_incomplete(self):
        def setup(td):
            write(td, "audit/raw/P2-dir-1.raw.json", "[]")
            write(td, "audit/evidence/P2-coverage-gaps.txt", "gitleaks_dir_failed target=/synthetic\n")
        rc, agg = run(setup)
        self.assertEqual(rc, 2)
        self.assertIn("coverage=INCOMPLETE", agg)

    def test_clean_reports_are_complete(self):
        rc, agg = run(lambda td: write(td, "audit/raw/P2-dir-1.raw.json", json.dumps([])))
        self.assertEqual(rc, 0)
        self.assertIn("coverage=COMPLETE", agg)


if __name__ == "__main__":
    unittest.main()
