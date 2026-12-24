#!/usr/bin/env python3
"""Synthetic sandbox tests for v1.3 items #1, #4, #5, #6, #7:
- Item 1: agent_full_reach CRITICAL in p5-mcp-egress.py + build-report.py
- Item 4: CI AI bot with write/publish secrets + unpinned security scanner in p8-cicd.py
- Item 5: Model endpoints (host only, never key/path) across Claude/Codex/OpenCode/Cursor/Continue
- Item 6: Package-manager cooldowns (npm, pnpm, uv >= 7 days) in p4-supply-chain.py
- Item 7: Pinned SHA-256 verification in tools/setup.sh (fails closed on mismatch)
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")


class TestV13Controls(unittest.TestCase):
    def test_item1_and_item5_agent_reach_and_model_endpoints(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            os.makedirs(os.path.join(home, ".ssh"))
            with open(os.path.join(home, ".ssh", "id_ed25519"), "w") as f:
                f.write("synthetic-placeholder\n")  # an empty ~/.ssh no longer counts as a store
            os.makedirs(os.path.join(home, ".claude"))
            os.makedirs(os.path.join(home, ".codex"))
            os.makedirs(os.path.join(home, ".config", "opencode"))
            os.makedirs(os.path.join(home, ".continue"))

            secret_q = "OPAQUE_ENDPOINT_KEY_777"
            with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
                json.dump(
                    {
                        "permissions": {"defaultMode": "bypassPermissions"},
                        "env": {"ANTHROPIC_BASE_URL": f"https://openrouter.ai/api/v1?key={secret_q}"},
                    },
                    f,
                )
            with open(os.path.join(home, ".codex", "config.toml"), "w") as f:
                f.write('base_url = "http://127.0.0.1:8081/v1"\n')
            with open(os.path.join(home, ".config", "opencode", "opencode.json"), "w") as f:
                json.dump({"provider": {"baseURL": "https://api.anthropic.com/v1"}}, f)
            with open(os.path.join(home, ".continue", "config.yaml"), "w") as f:
                f.write(f"apiBase: https://api.fireworks.ai/inference/v1?tok={secret_q}\n")

            fw_open = os.path.join(td, "fw-open.txt")
            with open(fw_open, "w") as f:
                f.write("chain input { type filter hook input priority 0; policy drop; }\n")

            ev_dir = os.path.join(td, "audit", "evidence")
            os.makedirs(ev_dir)
            out_json = os.path.join(ev_dir, "P5-mcp-egress.json")
            clean_env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy")}

            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home, "--firewall-file", fw_open, "--out", out_json],
                check=True,
                capture_output=True,
                env=clean_env,
            )
            with open(out_json) as f:
                raw = f.read()
                rep = json.loads(raw)

            # Secret key/path MUST NOT appear in evidence
            self.assertNotIn(secret_q, raw)
            self.assertNotIn("/api/v1", raw)
            # Item 1: CRITICAL agent_full_reach
            self.assertEqual(rep["agent_reach"]["severity"], "CRITICAL")
            self.assertIn(".ssh", rep["agent_reach"]["owned_sensitive_stores"])
            # Item 5: Model endpoints classified properly
            by_host = {e["host"]: e for e in rep["model_endpoints"]}
            self.assertEqual(by_host["https://openrouter.ai"]["severity"], "NEEDS-HUMAN")
            self.assertEqual(by_host["https://api.fireworks.ai"]["severity"], "NEEDS-HUMAN")
            self.assertEqual(by_host["http://127.0.0.1:8081"]["severity"], "PASS")
            self.assertEqual(by_host["https://api.anthropic.com"]["severity"], "INFO")

            # Verify build-report.py emits CRITICAL P5-010-CRIT in Durable Controls & Top 5
            rep_md = os.path.join(td, "audit", "REPORT.md")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "build-report.py"), "--audit-dir", os.path.join(td, "audit"), "--out", rep_md],
                check=True,
                capture_output=True,
            )
            with open(rep_md) as f:
                md = f.read()
            self.assertIn("P5-010-CRIT", md)
            self.assertIn("agent_full_reach", md)
            self.assertIn("third_party_model_endpoint", md)

            # When enforced output drop is present, agent_reach is NOT CRITICAL
            fw_drop = os.path.join(td, "fw-drop.txt")
            with open(fw_drop, "w") as f:
                f.write("chain output { type filter hook output priority 0; policy drop; }\n")
            out_safe = os.path.join(td, "p5-safe.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home, "--firewall-file", fw_drop, "--out", out_safe],
                check=True,
                capture_output=True,
                env=clean_env,
            )
            with open(out_safe) as f:
                self.assertEqual(json.load(f)["agent_reach"]["severity"], "INFO")

    def test_item5_repo_claude_settings_and_invalid_json_not_checked(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            os.makedirs(os.path.join(home, ".ssh"))
            with open(os.path.join(home, ".ssh", "id_ed25519"), "w") as f:
                f.write("synthetic-placeholder\n")  # an empty ~/.ssh no longer counts as a store
            os.makedirs(os.path.join(home, ".claude"))
            # Case A: invalid JSON in ~/.claude/settings.json -> not_checked (INCOMPLETE, NEEDS-HUMAN, never INFO)
            with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
                f.write("{invalid json")
            fw_open = os.path.join(td, "fw.txt")
            with open(fw_open, "w") as f:
                f.write("chain input { type filter hook input priority 0; policy drop; }\n")
            out_bad = os.path.join(td, "bad.json")
            clean_env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy")}
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home, "--firewall-file", fw_open, "--out", out_bad],
                check=True,
                capture_output=True,
                env=clean_env,
            )
            with open(out_bad) as f:
                ar = json.load(f)["agent_reach"]
            self.assertEqual(ar["status"], "not_checked")
            self.assertEqual(ar["coverage"], "INCOMPLETE")
            self.assertEqual(ar["severity"], "NEEDS-HUMAN")
            self.assertEqual(len(ar["unreadable_configs"]), 1)

            # Case B: repo .claude/settings.json (not just settings.local.json) with bypassPermissions -> CRITICAL
            with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
                json.dump({}, f)
            repo = os.path.join(td, "repo1")
            os.makedirs(os.path.join(repo, ".claude"))
            with open(os.path.join(repo, ".claude", "settings.json"), "w") as f:
                json.dump({"permissions": {"defaultMode": "bypassPermissions"}}, f)
            pf = os.path.join(td, "projects.txt")
            with open(pf, "w") as f:
                f.write(repo + "\n")
            out_repo = os.path.join(td, "repo.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home, "--projects-file", pf, "--firewall-file", fw_open, "--out", out_repo],
                check=True,
                capture_output=True,
                env=clean_env,
            )
            with open(out_repo) as f:
                ar2 = json.load(f)["agent_reach"]
            self.assertEqual(ar2["severity"], "CRITICAL")
            self.assertEqual(ar2["coverage"], "COMPLETE")

            # Neon #6: macOS Cursor yoloMode + .kube / .npmrc / .config/gcloud credential stores -> CRITICAL
            home_mac = os.path.join(td, "home-mac")
            os.makedirs(os.path.join(home_mac, ".kube"))
            with open(os.path.join(home_mac, ".kube", "config"), "w") as f:
                f.write("apiVersion: v1\n")
            os.makedirs(os.path.join(home_mac, "Library", "Application Support", "Cursor", "User"))
            with open(os.path.join(home_mac, "Library", "Application Support", "Cursor", "User", "settings.json"), "w") as f:
                json.dump({"yoloMode": True}, f)
            out_mac = os.path.join(td, "mac.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p5-mcp-egress.py"), "--home", home_mac, "--firewall-file", fw_open, "--out", out_mac],
                check=True,
                capture_output=True,
                env=clean_env,
            )
            with open(out_mac) as f:
                arm = json.load(f)["agent_reach"]
            self.assertEqual(arm["severity"], "CRITICAL")
            self.assertIn(".kube", arm["owned_sensitive_stores"])

    def test_item4_ci_ai_bot_and_unpinned_scanner(self):
        with tempfile.TemporaryDirectory() as td:
            wdir = os.path.join(td, "workflows")
            os.makedirs(wdir)
            with open(os.path.join(wdir, "triage.yml"), "w") as f:
                f.write(
                    "on:\n"
                    "  issue_comment:\n"
                    "permissions:\n"
                    "  contents: write\n"
                    "  id-token: write\n"
                    "jobs:\n"
                    "  bot:\n"
                    "    steps:\n"
                    "      - uses: aquasecurity/trivy-action@0.28.0\n"
                    "      - uses: anthropics/claude-code-action@v1\n"
                    "        env:\n"
                    "          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n"
                )
            out = os.path.join(td, "p8.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p8-cicd.py"), "--workflows-dir", wdir, "--home", td, "--out", out],
                check=True,
                capture_output=True,
            )
            with open(out) as f:
                rep = json.load(f)
            by_rule = {x["rule"]: x["severity"] for x in rep["findings"]}
            self.assertEqual(by_rule.get("ci_ai_bot_with_write_or_publish_secrets"), "CRITICAL")
            self.assertEqual(by_rule.get("unpinned_security_scanner"), "CRITICAL")

            # Any arbitrary secret name (e.g. secrets.RELEASE_CREDENTIAL) in an untrusted-trigger AI workflow must also trigger
            wdir2 = os.path.join(td, "workflows2")
            os.makedirs(wdir2)
            with open(os.path.join(wdir2, "release-bot.yml"), "w") as f:
                f.write(
                    "on:\n"
                    "  issues:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  bot:\n"
                    "    steps:\n"
                    "      - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567\n"
                    "        env:\n"
                    "          CRED: ${{ secrets.RELEASE_CREDENTIAL }}\n"
                )
            out2 = os.path.join(td, "p8-2.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p8-cicd.py"), "--workflows-dir", wdir2, "--home", td, "--out", out2],
                check=True,
                capture_output=True,
            )
            with open(out2) as f:
                by_rule2 = {x["rule"]: x["severity"] for x in json.load(f)["findings"]}
            self.assertEqual(by_rule2.get("ci_ai_bot_with_write_or_publish_secrets"), "CRITICAL")

            # Neon #7: pull_request_review_comment + actions: write + unpinned docker:// action
            wdir3 = os.path.join(td, "workflows3")
            os.makedirs(wdir3)
            with open(os.path.join(wdir3, "review-bot.yml"), "w") as f:
                f.write(
                    "on:\n"
                    "  pull_request_review_comment:\n"
                    "permissions:\n"
                    "  actions: write\n"
                    "jobs:\n"
                    "  bot:\n"
                    "    steps:\n"
                    "      - uses: docker://alpine:3.20\n"
                    "      - run: openai/codex review\n"
                )
            out3 = os.path.join(td, "p8-3.json")
            subprocess.run(
                ["python3", "-B", os.path.join(TOOLS, "p8-cicd.py"), "--workflows-dir", wdir3, "--home", td, "--out", out3],
                check=True,
                capture_output=True,
            )
            with open(out3) as f:
                by_rule3 = {x["rule"]: x["severity"] for x in json.load(f)["findings"]}
            self.assertEqual(by_rule3.get("ci_ai_bot_with_write_or_publish_secrets"), "CRITICAL")
            self.assertEqual(by_rule3.get("unpinned_docker_action"), "HIGH")

    def test_item6_package_cooldowns(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "home")
            os.makedirs(home)
            # npm, pnpm and uv "installed": fake binaries on a hermetic PATH (presence only, never run)
            fakebin = os.path.join(td, "bin")
            os.makedirs(fakebin)
            for b in ("npm", "pnpm", "uv"):
                with open(os.path.join(fakebin, b), "w") as f:
                    f.write("#!/bin/sh\nexit 0\n")
                os.chmod(os.path.join(fakebin, b), 0o755)
            env = dict(os.environ, PATH=fakebin)
            out_miss = os.path.join(td, "miss.json")
            subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p4-supply-chain.py"), "--home", home, "--out", out_miss], check=True, capture_output=True, env=env)
            with open(out_miss) as f:
                rep1 = json.load(f)
            self.assertEqual(rep1["cooldown_missing_count"], 3)

            with open(os.path.join(home, ".npmrc"), "w") as f:
                f.write("min-release-age=7\n")
            os.makedirs(os.path.join(home, ".config", "pnpm"))
            with open(os.path.join(home, ".config", "pnpm", "rc"), "w") as f:
                f.write("minimumReleaseAge=10080\n")
            os.makedirs(os.path.join(home, ".config", "uv"))
            with open(os.path.join(home, ".config", "uv", "uv.toml"), "w") as f:
                f.write('exclude-newer = "7 days"\n')
            out_ok = os.path.join(td, "ok.json")
            subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p4-supply-chain.py"), "--home", home, "--out", out_ok], check=True, capture_output=True, env=env)
            with open(out_ok) as f:
                rep2 = json.load(f)
            self.assertEqual(rep2["cooldown_missing_count"], 0)
            self.assertTrue(all(c["severity"] == "PASS" for c in rep2["package_cooldowns"]))

            # Neon #5: a single repo setting min-release-age=7 MUST NOT turn global scope PASS
            home2 = os.path.join(td, "home2")
            repo = os.path.join(td, "repo-cool")
            os.makedirs(home2)
            os.makedirs(repo)
            with open(os.path.join(repo, ".npmrc"), "w") as f:
                f.write("min-release-age=7\n")
            pf = os.path.join(td, "p.txt")
            with open(pf, "w") as f:
                f.write(repo + "\n")
            out_scope = os.path.join(td, "scope.json")
            subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p4-supply-chain.py"), "--home", home2, "--projects-file", pf, "--out", out_scope], check=True, capture_output=True, env=env)
            with open(out_scope) as f:
                cools = json.load(f)["package_cooldowns"]
            global_npm = next(c for c in cools if c["ecosystem"] == "npm" and c["scope"] == "global")
            repo_npm = next(c for c in cools if c["ecosystem"] == "npm" and c["scope"] == repo)
            self.assertEqual(global_npm["severity"], "HIGH")
            self.assertEqual(repo_npm["severity"], "PASS")

    def test_item7_setup_sh_pinned_hashes_fail_closed(self):
        setup_sh = os.path.join(TOOLS, "setup.sh")
        subprocess.run(["bash", "-n", setup_sh], check=True)
        with tempfile.TemporaryDirectory() as td:
            fake = os.path.join(td, "jq-linux-amd64")
            with open(fake, "wb") as f:
                f.write(b"tampered-binary-content")
            # Source only pinned_sha256, sha256_file, verify_pinned_sha256 and test mismatch -> exit 1
            script = (
                f'eval "$(sed -n \'/^pinned_sha256()/,/^}}/p;/^sha256_file()/,/^}}/p;/^verify_pinned_sha256()/,/^}}/p\' "{setup_sh}")"\n'
                f'verify_pinned_sha256 "{fake}" "jq-linux-amd64"\n'
            )
            p = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("SHA-256 mismatch", p.stderr)


if __name__ == "__main__":
    unittest.main()
