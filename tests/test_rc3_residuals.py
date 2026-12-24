"""Codex counter-review of v1.2.0-rc2: three residual cases, reproduced on synthetic data."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
spec = importlib.util.spec_from_file_location("p5_mcp_egress", os.path.join(TOOLS, "p5-mcp-egress.py"))
P5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P5)


class EgressChains(unittest.TestCase):
    def test_input_drop_does_not_count_for_output(self):
        nft = ("table inet filter {\n chain output { type filter hook output priority 0; policy accept; }\n"
               " chain input { type filter hook input priority 0; policy drop; }\n}\n")
        self.assertFalse(P5.nft_output_base_chain_drops(nft))

    def test_output_base_chain_drop_counts(self):
        nft = ("table inet filter {\n chain input { type filter hook input priority 0; policy drop; }\n"
               " chain output {\n  type filter hook output priority filter; policy drop;\n  ct state established accept\n }\n}\n")
        self.assertTrue(P5.nft_output_base_chain_drops(nft))

    def test_policy_text_inside_comment_does_not_count(self):
        nft = ('table inet filter {\n chain output {\n  type filter hook output priority 0; policy accept;\n'
               '  counter comment "policy drop;";\n }\n}\n')
        self.assertFalse(P5.nft_output_base_chain_drops(nft))

    def test_policy_text_in_hash_comment_or_rule_does_not_count(self):
        nft = ('table inet filter {\n chain output {\n  type filter hook output priority 0; policy accept; # policy drop;\n'
               '  meta mark 1 log prefix "x" counter\n }\n}\n')
        self.assertFalse(P5.nft_output_base_chain_drops(nft))

    def test_regular_chain_named_output_does_not_count(self):
        nft = "table inet filter {\n chain output { policy drop; }\n}\n"
        self.assertFalse(P5.nft_output_base_chain_drops(nft))


class HookSanitizer(unittest.TestCase):
    MARK = "SYNTHETIC_OPAQUE_SESSION_VALUE"

    def test_leading_assignment_is_dropped(self):
        out = P5.safe_exec_or_host(f"SESSION={self.MARK} curl https://example.invalid")
        self.assertNotIn(self.MARK, out)
        self.assertTrue(out.startswith("curl [args dropped]"), out)

    def test_env_prefix_and_odd_names(self):
        self.assertNotIn(self.MARK, P5.safe_exec_or_host(f"env -i TOKEN={self.MARK} node hook.js"))
        self.assertEqual(P5.safe_exec_or_host(f"$({self.MARK})"), "[unrecognized command dropped]")
        self.assertEqual(P5.safe_exec_or_host(f"A={self.MARK}"), "[env assignments dropped]")


class SshAgentRefused(unittest.TestCase):
    def test_permission_denied_is_not_checked(self):
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as home:
            bindir = os.path.join(work, "bin")
            os.makedirs(bindir)
            with open(os.path.join(bindir, "ssh-add"), "w") as f:
                f.write("#!/bin/sh\necho 'Error connecting to agent: Permission denied' >&2\nexit 2\n")
            os.chmod(os.path.join(bindir, "ssh-add"), 0o700)
            os.makedirs(os.path.join(work, "audit", "evidence"))
            out = os.path.join(work, "audit", "evidence", "d.json")
            subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p6-device-loss.py"), "--out", out], cwd=work,
                           env={**os.environ, "HOME": home, "PATH": bindir}, check=True, capture_output=True)
            items = {i["check"]: i for i in json.load(open(out))["items"]}
            self.assertEqual(items["ssh_agent_keys"]["status"], "not_checked")


if __name__ == "__main__":
    unittest.main()
