"""Neon #1: v1.2 evidence files reach REPORT.md; invalid ones make the report INCOMPLETE, never clean."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILDER = os.path.join(ROOT, "tools", "build-report.py")


def build(files):
    with tempfile.TemporaryDirectory() as audit:
        ev = os.path.join(audit, "evidence")
        os.makedirs(ev)
        for name, content in files.items():
            with open(os.path.join(ev, name), "w") as f:
                f.write(content if isinstance(content, str) else json.dumps(content))
        out = os.path.join(audit, "REPORT.md")
        subprocess.run([sys.executable, "-B", BUILDER, "--audit-dir", audit, "--out", out], check=True, capture_output=True)
        return open(out).read()


V12 = {
    "P4-supply-chain.json": {"pth_files": [{"path": "/synthetic/x.pth", "severity": "HIGH"}]},
    "P5-mcp-egress.json": {"egress": {"severity": "HIGH", "rule": "egress_unrestricted"}},
    "P6-docker-logs.json": {"findings": [{"container": "c1", "rule": "docker_privileged", "severity": "CRITICAL"}]},
    "P8-cicd.json": {"findings": [{"file": "ci.yml", "rule": "pull_request_target", "severity": "CRITICAL"}]},
    "P6-device-loss.json": {"items": [{"check": "ssh_agent_keys", "status": "finding", "detail": ""},
                                      {"check": "recovery_codes_off_phone", "status": "not_checked", "detail": ""}]},
    "P1-persistence.tsv": "kind\tpath\tsize\tmtime_utc\trecent_7d\tsha256_12\nshell_startup\t/synthetic/.zshrc\t10\t2026-12-15T00:00:00Z\tyes\tabc\n",
}


class BuildReportV12(unittest.TestCase):
    def test_new_findings_reach_report(self):
        rep = build(V12)
        for needle in ("egress_unrestricted", "docker_privileged", "pull_request_target", "P4-010",
                       "ssh_agent_keys", "recovery_codes_off_phone", "P1-persistence.tsv"):
            self.assertIn(needle, rep)
        top = rep.split("## Findings")[0]
        self.assertIn("P6-010-CRIT", top)

    def test_invalid_v12_json_makes_report_incomplete(self):
        rep = build({**V12, "P6-docker-logs.json": "{not json"})
        self.assertIn("INCOMPLETE", rep)
        self.assertIn("P6-docker-logs.json (invalid JSON)", rep)

    def test_persistence_errors_are_a_gap(self):
        rep = build({**V12, "P1-persistence.tsv": V12["P1-persistence.tsv"] + "ERROR\tcrontab_user\tcrontab -l\texit_1\n"})
        self.assertIn("P1-persistence.tsv (1 source(s) unreadable)", rep)


if __name__ == "__main__":
    unittest.main()
