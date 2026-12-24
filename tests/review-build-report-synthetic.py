#!/usr/bin/env python3
"""Diagnostic reproducer: synthetic input only; prints observed defects, not a passing security certification."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "tools/build-report.py"
m = runpy.run_path(str(BUILDER))
f = m["parse_p6_ssh_effective"]
ssh_cases = {
    "yes_before_include": "/etc/ssh/sshd_config:5:PasswordAuthentication yes\n/etc/ssh/sshd_config:12:Include /etc/ssh/sshd_config.d/*.conf\n/etc/ssh/sshd_config.d/50-disable.conf:1:PasswordAuthentication no\n",
    "yes_in_earlier_dropin": "/etc/ssh/sshd_config:12:Include /etc/ssh/sshd_config.d/*.conf\n/etc/ssh/sshd_config.d/10-enable.conf:1:PasswordAuthentication yes\n/etc/ssh/sshd_config.d/50-disable.conf:1:PasswordAuthentication no\n",
    "conditional_no": "/etc/ssh/sshd_config:12:Include /etc/ssh/sshd_config.d/*.conf\n/etc/ssh/sshd_config.d/50-disable.conf:1:Match User other-user\n/etc/ssh/sshd_config.d/50-disable.conf:2:PasswordAuthentication no\n/etc/ssh/sshd_config:124:PasswordAuthentication yes\n",
}
for name, text in ssh_cases.items():
    f.__globals__["read_text"] = lambda path, text=text: text
    print(json.dumps({"case": name, "classification": f("synthetic")}))

with tempfile.TemporaryDirectory(prefix="cyber-report-review-") as temp_dir:
    audit = Path(temp_dir)
    evidence = audit / "evidence"
    evidence.mkdir()
    cases = [
        ("missing_evidence", {}),
        ("listener_only", {"P5-ports.txt": "127.0.0.1:7860 LISTEN\n"}),
        ("scanner_category_only", {"P2-aggregate.txt": "total_findings=1 unique_hmac=1 unrecoverable=0 allowlisted_public_ids=0\n--- by rule\n1\tgithub-pat\n"}),
    ]
    for name, files in cases:
        for path in evidence.iterdir():
            path.unlink()
        for filename, contents in files.items():
            (evidence / filename).write_text(contents)
        result = subprocess.run(
            [sys.executable, str(BUILDER), "--audit-dir", str(audit),
             "--host", "fixture-host", "--model", "fixture-model"],
            capture_output=True, text=True, check=True,
        )
        report = (audit / "REPORT-verified.md").read_text()
        print(json.dumps({
            "case": name,
            "exit": result.returncode,
            "complete_with_gaps": "Pass 1 Status:** COMPLETE WITH GAPS" in report,
            "claims_no_canary": "no canary registry or timer found" in report,
            "p5_high": "| P5-001 | P5 | HIGH |" in report,
            "p2_critical": "| P2-001 | P2 | CRITICAL |" in report,
        }))

# Follow-up checks: filenames alone do not prove successful collection.
m = runpy.run_path(str(BUILDER))
with tempfile.TemporaryDirectory(prefix="cyber-manifest-review-") as temp_dir:
    audit = Path(temp_dir)
    evidence = audit / "evidence"
    evidence.mkdir()
    followups = [
        ("all_16_empty", {}),
        ("invalid_evidence", {
            "P2-aggregate.txt": "scanner failed\n",
            "P9-synth-summary.json": "{bad-json",
            "D2-canaries.txt": "NOT_CHECKED: collector failed\n",
        }),
        ("firewall_inactive", {
            "P6-firewall.txt": "nft: not_checked\npolicy drop\ninactive\n",
        }),
    ]
    for name, changes in followups:
        for filename in m["EXPECTED_EVIDENCE"]:
            (evidence / filename).write_text("")
        for filename, contents in changes.items():
            (evidence / filename).write_text(contents)
        subprocess.run([
            sys.executable, str(BUILDER), "--audit-dir", str(audit),
            "--host", "fixture-host", "--model", "fixture-model",
        ], capture_output=True, text=True, check=True)
        report = (audit / "REPORT-verified.md").read_text()
        print(json.dumps({
            "case": name,
            "status": [line for line in report.splitlines() if "Pass 1 Status" in line],
            "d2": [line for line in report.splitlines() if "**D2 Canaries" in line],
            "firewall": [line for line in report.splitlines() if "**P6 Firewall" in line],
        }))
