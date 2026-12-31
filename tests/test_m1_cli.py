"""M1: coverage map, coverage.py (fail-closed), coverage at the top of REPORT.md, open-defense CLI.

Synthetic evidence only: no network, no tools, no real user files.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, ROOT)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cov = load("od_coverage_test", os.path.join(TOOLS, "coverage.py"))
steps_mod = load("od_steps_test", os.path.join(TOOLS, "pass1_steps.py"))
from open_defense import cli  # noqa: E402

MAP = os.path.join(ROOT, "coverage.yaml")

GOOD = {
    "P1-host.txt": "OS: Debian 13 (linux/x86_64)\nLISTEN pid=-1 proto=6 addr=127.0.0.1:22\n",
    "P1-services.txt": "ssh.service loaded active running\n",
    "P1-unit-dirs.txt": "",
    "P1-persistence.tsv": "kind\tpath\tsize\tmtime\trecent_7d\tsha256\ncron\t/x\t1\t0\tno\tab\n",
    "P2-aggregate.txt": "total_findings=0 unique_hmac=0 unrecoverable=0 allowlisted_public_ids=0 expired_short_lived=0\ncoverage=COMPLETE reports=3 parse_errors=0 scanner_failures=0\n",
    "P2-perms.txt": "",
    "P2-git-remotes.txt": "",
    "P2-skipped-over-20mb.txt": "0\n",
    "P3-cli-auth.txt": "The agent has no identities.\n",
    "P4-updates.txt": "active\n",
    "P4-vulns-summary.tsv": "source\tlocation_hint\tpackage\tversion\tvuln_id\tadvisory_severity\tmax_cvss\treachability\n",
    "P4-supply-chain.json": json.dumps({"ide_extension_count": 0}),
    "P4-agent-configs.json": json.dumps({"coverage": "COMPLETE", "findings": [], "gaps": []}),
    "P5-ports.txt": "",
    "P5-configs.txt": "",
    "P5-procs.txt": "",
    "P5-mcp-egress.json": json.dumps({"agent_reach": {"coverage": "COMPLETE"}, "egress": {"finding": "none"}}),
    "P5-git-reach.json": json.dumps({"not_checked": [], "findings": []}),
    "P6-disk.txt": "NAME TYPE FSTYPE MOUNTPOINT\nsda disk\n",
    "P6-firewall.txt": "Status: active\n",
    "P6-ssh.txt": "passwordauthentication no\npermitrootlogin no\n",
    "P6-docker-logs.json": json.dumps({"docker_status": "not_checked", "docker_access": {"socket_exists": False},
                                       "offhost_logs": {"status": "CONFIGURED"}}),
    "P6-device-loss.json": json.dumps({"items": [{"check": c, "status": "ok"} for c in (
        "ssh_agent_keys", "screen_lock", "revoke_list_present", "revoke_list_encrypted_copy_off_device",
        "recovery_codes_off_phone", "second_factor_backup")]}),
    "P7-tailscale.txt": "tailscale: not installed\n",
    "P7-interfaces.txt": "lo UNKNOWN 127.0.0.1/8\n",
    "P8-cicd.json": json.dumps({"workflows_scanned": 0}),
    "P8-sast-summary.tsv": "path\tline\trule_id\tseverity\tmessage\n",
    "P8-coverage-gaps.txt": "",
    "P9-synth-summary.json": json.dumps({"secret_hits": 2, "sast_hits": 3, "sast_scanned": 2}),
    "P10-backups.txt": "",
    "P10-backup-reach.json": json.dumps({"items": [{"check": "backup_delete_reach", "tool": "restic", "status": "ok"}]}),
    "D1-ssh-summary.txt": "",
    "D1-watch-status.json": json.dumps({"installed": True, "coverage": "COMPLETE"}),
    "D2-canaries.txt": "registry: ./audit/canaries.json\n",
}


class Fixture:
    def __init__(self, evidence=None, projects="/synthetic/repo\n", steps=None):
        self.td = tempfile.mkdtemp(prefix="od-m1-")
        self.audit = os.path.join(self.td, "audit")
        self.ev = os.path.join(self.audit, "evidence")
        os.makedirs(self.ev)
        if projects is not None:
            with open(os.path.join(self.audit, "projects.txt"), "w") as f:
                f.write(projects)
        for k, v in (GOOD if evidence is None else evidence).items():
            with open(os.path.join(self.ev, k), "w") as f:
                f.write(v)
        if steps is not None:
            with open(os.path.join(self.ev, "steps.json"), "w") as f:
                json.dump({"steps": steps}, f)

    def put(self, name, text):
        with open(os.path.join(self.ev, name), "w") as f:
            f.write(text)

    def drop(self, name):
        os.unlink(os.path.join(self.ev, name))

    def result(self, platform="linux"):
        return cov.compute(self.audit, MAP, platform)

    def close(self):
        shutil.rmtree(self.td, ignore_errors=True)


def check(res, cid):
    for a in res["areas"]:
        for c in a["checks"]:
            if c["id"] == cid:
                return c
    raise KeyError(cid)


def area(res, key):
    return next(a for a in res["areas"] if a["key"] == key)


class CoverageMapTest(unittest.TestCase):
    def test_map_loads_with_required_areas(self):
        cmap = cov.load_map(MAP)
        keys = [a["key"] for a in cmap["areas"]]
        self.assertEqual(len(keys), 13)
        for k in ("secrets", "agents", "supply_chain", "persistence", "network_exposure", "neighbour", "remote_access",
                  "device_loss", "backups", "accounts", "cloud_ai_tokens", "incident_readiness", "active_tests"):
            self.assertIn(k, keys)
        oos = {o["id"] for o in cmap["out_of_scope"]}
        self.assertTrue({"firmware_kernel", "physical", "phones", "saas_settings", "social_engineering", "windows"} <= oos)

    def test_every_evidence_file_is_produced_by_a_real_step_or_tool(self):
        """No invented checks: each non-ACTIVE, non-human evidence file is written by a shipped command."""
        corpus = "\n".join(steps_mod.FIXED_STEPS.values())
        for fn in os.listdir(TOOLS):
            if fn.endswith((".py", ".sh")):
                corpus += open(os.path.join(TOOLS, fn), encoding="utf-8", errors="ignore").read()
        for a in cov.load_map(MAP)["areas"]:
            for c in a["checks"]:
                if c["eval"] in ("active", "none", "human", "attest"):
                    continue
                for f in c.get("evidence", []):
                    self.assertTrue(f in corpus, f"{c['id']}: {f} is not produced by any step or tool")
                for s in c.get("steps", []):
                    self.assertIn(s, steps_mod.STEP_ORDER)

    def test_comment_lines_allowed_and_bad_eval_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write('# c\n{"areas": [{"id": "1", "title": "x", "checks": [{"id": "a", "eval": "magic"}]}]}\n')
        try:
            with self.assertRaises(ValueError):
                cov.load_map(f.name)
        finally:
            os.unlink(f.name)


class CoverageComputeTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()

    def tearDown(self):
        self.fx.close()

    def test_good_evidence_marks_tool_areas_complete(self):
        res = self.fx.result()
        self.assertEqual(area(res, "persistence")["status"], "PARTIAL")  # root-owned persistence is never checked
        self.assertEqual(check(res, "4.user_persistence")["status"], "COMPLETE")
        self.assertEqual(check(res, "1.files")["status"], "COMPLETE")
        self.assertEqual(check(res, "7.sshd_config")["status"], "COMPLETE")
        self.assertEqual(area(res, "device_loss")["status"], "COMPLETE")
        self.assertEqual(area(res, "neighbour")["status"], "NOT_CHECKED")
        self.assertEqual(area(res, "active_tests")["status"], "NOT_CHECKED")
        # never claims the whole perimeter
        self.assertLess(res["counts"]["COMPLETE"], 13)
        self.assertIn("COMPLETE means the check looked", res["verdict"])

    def test_empty_evidence_is_never_complete(self):
        fx = Fixture(evidence={}, projects=None)
        try:
            res = fx.result()
            self.assertEqual(res["counts"]["COMPLETE"] + res["counts"]["PARTIAL"], 0)
            for a in res["areas"]:
                for c in a["checks"]:
                    self.assertNotEqual(c["status"], "COMPLETE", c["id"])
            self.assertTrue(res["verdict"].startswith("0 of 13 areas checked"))
        finally:
            fx.close()

    def test_each_missing_file_flips_its_check_to_not_checked(self):
        for name in GOOD:
            fx = Fixture()
            try:
                fx.drop(name)
                res = fx.result()
                for a in res["areas"]:
                    for c in a["checks"]:
                        if name in c["evidence"] and c["status"] != "NEEDS_HUMAN":
                            self.assertEqual(c["status"], "NOT_CHECKED", f"{c['id']} with {name} missing")
            finally:
                fx.close()

    def test_invalid_json_is_not_checked(self):
        for name in [k for k in GOOD if k.endswith(".json")]:
            fx = Fixture()
            try:
                fx.put(name, "{not json")
                res = fx.result()
                for a in res["areas"]:
                    for c in a["checks"]:
                        if name in c["evidence"]:
                            self.assertEqual(c["status"], "NOT_CHECKED", f"{c['id']} with invalid {name}")
            finally:
                fx.close()

    def test_p2_incomplete_and_skipped_transcripts(self):
        self.fx.put("P2-aggregate.txt", GOOD["P2-aggregate.txt"].replace("coverage=COMPLETE", "coverage=INCOMPLETE"))
        self.fx.put("P2-coverage-gaps.txt", "sqlite_skipped_over_200mb /synthetic/db\nsqlite_skipped_over_200mb /synthetic/db2\n")
        c = check(self.fx.result(), "1.files")
        self.assertEqual(c["status"], "PARTIAL")
        self.assertIn("2 sqlite_skipped_over_200mb", c["reason"])
        self.assertNotIn("/synthetic", c["reason"])
        self.fx.put("P2-aggregate.txt", "scanner failed\n")
        self.assertEqual(check(self.fx.result(), "1.files")["status"], "NOT_CHECKED")
        self.fx.put("P2-aggregate.txt", GOOD["P2-aggregate.txt"])
        self.fx.put("P2-skipped-over-20mb.txt", "4\n")
        self.assertEqual(check(self.fx.result(), "1.history_transcripts")["status"], "PARTIAL")

    def test_failed_step_caps_at_partial(self):
        fx = Fixture(steps={s: {"exit": 0} for s in steps_mod.STEP_ORDER})
        try:
            self.assertEqual(check(fx.result(), "4.user_persistence")["status"], "COMPLETE")
        finally:
            fx.close()
        st = {s: {"exit": 0} for s in steps_mod.STEP_ORDER}
        st["P1"] = {"exit": 1}
        fx = Fixture(steps=st)
        try:
            c = check(fx.result(), "4.user_persistence")
            self.assertEqual(c["status"], "PARTIAL")
            self.assertIn("P1 exited 1", c["reason"])
        finally:
            fx.close()
        st = {s: {"exit": 0} for s in steps_mod.STEP_ORDER}
        st["P2"] = {"exit": 2}
        fx = Fixture(steps=st)
        try:
            res = fx.result()
            self.assertEqual(check(res, "1.permissions")["status"], "COMPLETE")  # ok_exits [0, 2]
            self.assertEqual(check(res, "11.token_files")["status"], "PARTIAL")
        finally:
            fx.close()
        st = {s: {"exit": 0} for s in steps_mod.STEP_ORDER if s != "P4"}
        fx = Fixture(steps=st)
        try:
            self.assertEqual(check(fx.result(), "3.os_updates")["status"], "PARTIAL")
        finally:
            fx.close()

    def test_specific_fail_closed_rules(self):
        self.fx.put("P9-synth-summary.json", json.dumps({"secret_hits": 2, "sast_hits": 0, "sast_scanned": 0}))
        self.fx.put("P4-updates.txt", "  \n")
        self.fx.put("P6-firewall.txt", "nft: not_checked (needs root)\n")
        self.fx.put("P6-ssh.txt", "/etc/ssh/sshd_config:5:PasswordAuthentication no\n")
        self.fx.put("D1-ssh-summary.txt", "ssh_logs: not_checked (needs adm)\n")
        self.fx.put("P4-agent-configs.json", json.dumps({"coverage": "INCOMPLETE"}))
        self.fx.put("P5-git-reach.json", json.dumps({"not_checked": ["codex (x)"]}))
        self.fx.put("P8-coverage-gaps.txt", "semgrep_failed project=/synthetic/repo\n")
        self.fx.put("P4-vulns-summary.tsv", GOOD["P4-vulns-summary.tsv"] + "NOT_CHECKED\t-\t-\t-\t-\tno_osv_reports\t-\tUNKNOWN\n")
        self.fx.put("P1-persistence.tsv", GOOD["P1-persistence.tsv"] + "ERROR\tcrontab unreadable\n")
        self.fx.put("P6-docker-logs.json", json.dumps({"docker_status": "not_checked", "docker_access": {"socket_exists": True}}))
        res = self.fx.result()
        expect = {
            "1.detector_selftest": "NOT_CHECKED", "3.sast_selftest": "NOT_CHECKED", "3.os_updates": "NOT_CHECKED",
            "5.firewall": "PARTIAL", "7.sshd_config": "PARTIAL", "7.ssh_logs": "NOT_CHECKED",
            "2.config_content": "PARTIAL", "2.git_reach": "PARTIAL", "3.sast": "PARTIAL",
            "3.advisories": "NOT_CHECKED", "4.user_persistence": "PARTIAL", "5.docker": "NOT_CHECKED",
            "12.offhost_logs": "NOT_CHECKED",
        }
        for cid, st in expect.items():
            self.assertEqual(check(res, cid)["status"], st, cid)

    def test_needs_projects_and_items(self):
        fx = Fixture(projects="")
        try:
            self.assertEqual(check(fx.result(), "3.advisories")["status"], "NOT_CHECKED")
        finally:
            fx.close()
        self.fx.put("P6-device-loss.json", json.dumps({"items": [{"check": "ssh_agent_keys", "status": "ok"}]}))
        self.assertEqual(check(self.fx.result(), "8.agent_lock")["status"], "PARTIAL")
        self.fx.put("P10-backup-reach.json", json.dumps({"items": [{"check": "backup_delete_reach", "status": "not_checked"}]}))
        self.assertEqual(check(self.fx.result(), "9.delete_reach")["status"], "NEEDS_HUMAN")

    def test_human_attestation_and_active_evidence(self):
        self.assertEqual(check(self.fx.result(), "10.human_checklist")["status"], "NEEDS_HUMAN")
        keys = {"mfa": "passkey", "recovery_checked": True, "sessions_checked": True, "oauth_scopes_checked": True}
        self.fx.put("P3-human-checklist.json", json.dumps({"accounts": [dict(asset_id="email", **keys), {"asset_id": "code", "mfa": "totp"}]}))
        self.assertEqual(check(self.fx.result(), "10.human_checklist")["status"], "NEEDS_HUMAN")
        self.fx.put("P3-human-checklist.json", json.dumps({"accounts": [dict(asset_id="email", **keys)]}))
        self.assertEqual(check(self.fx.result(), "10.human_checklist")["status"], "COMPLETE")
        self.fx.put("T1-reach.json", "{bad")
        self.assertEqual(check(self.fx.result(), "6.reach")["status"], "NOT_CHECKED")
        self.fx.put("T1-reach.json", json.dumps({"ports": []}))
        self.assertEqual(check(self.fx.result(), "6.reach")["status"], "COMPLETE")

    def test_platform_filter(self):
        lin = self.fx.result("linux")
        mac = self.fx.result("macos")
        self.assertIn("7.ssh_logs", [c["id"] for c in area(lin, "remote_access")["checks"]])
        self.assertNotIn("7.ssh_logs", [c["id"] for c in area(mac, "remote_access")["checks"]])
        self.assertEqual(check(mac, "7.ssh_logs_macos")["status"], "NOT_CHECKED")

    def test_cli_writes_json_and_md(self):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cov.main(["--audit-dir", self.fx.audit, "--map", MAP, "--platform", "linux"])
        self.assertEqual(rc, 0)
        data = json.load(open(os.path.join(self.fx.ev, "coverage.json")))
        self.assertEqual(len(data["areas"]), 13)
        md = open(os.path.join(self.fx.ev, "coverage.md")).read()
        self.assertIn("| # | Area | Status |", md)
        self.assertIn("Out of scope", md)
        self.assertEqual(os.stat(os.path.join(self.fx.ev, "coverage.json")).st_mode & 0o777, 0o600)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cov.main(["--audit-dir", self.fx.audit, "--map", "/nonexistent/map.yaml", "--no-write"]), 3)


class ReportCoverageTest(unittest.TestCase):
    def run_builder(self, audit, *extra):
        out = os.path.join(audit, "REPORT.md")
        subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "build-report.py"), "--audit-dir", audit,
                        "--host", "fixture-host", "--out", out, *extra], check=True, capture_output=True, text=True)
        return open(out).read()

    def test_coverage_on_top_before_top5(self):
        fx = Fixture()
        try:
            rep = self.run_builder(fx.audit)
            self.assertLess(rep.index("## Coverage (what was actually checked)"), rep.index("## Top 5"))
            self.assertRegex(rep, r"\*\*Coverage verdict:\*\* \d+ of 13 areas checked")
            self.assertIn("| 13 | Active tests (T1-T4) | **NOT_CHECKED** |", rep)
            self.assertIn("**Out of scope:**", rep)
        finally:
            fx.close()

    def test_unreadable_map_fails_closed_in_report(self):
        fx = Fixture()
        try:
            rep = self.run_builder(fx.audit, "--coverage-map", "/nonexistent/coverage.yaml")
            self.assertIn("**Coverage verdict: NOT_CHECKED.**", rep)
            self.assertLess(rep.index("Coverage verdict"), rep.index("## Top 5"))
        finally:
            fx.close()


class SharedStepTableTest(unittest.TestCase):
    def test_open_auditor_uses_the_shared_table(self):
        oa = load("od_open_auditor_test", os.path.join(TOOLS, "open-auditor.py"))
        self.assertIs(type(oa.FIXED_STEPS), dict)
        self.assertEqual(oa.FIXED_STEPS, steps_mod.FIXED_STEPS)
        enum = oa.TOOLS_SCHEMA[0]["function"]["parameters"]["properties"]["step_id"]["enum"]
        self.assertEqual(enum, steps_mod.STEP_ORDER)
        src = open(os.path.join(TOOLS, "open-auditor.py")).read()
        self.assertNotIn("FIXED_STEPS = {", src)


class HarnessFixesTest(unittest.TestCase):
    def test_p9_fake_aws_key_matches_gitleaks_charset(self):
        with tempfile.TemporaryDirectory() as td:
            for _ in range(20):
                subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "make-fixtures.py"), td], check=True, capture_output=True)
                key = re.search(r"AWS_ACCESS_KEY_ID=(\S+)", open(os.path.join(td, "fake.env")).read()).group(1)
                self.assertRegex(key, r"^AKIA[A-Z2-7]{16}$")

    def test_setup_uses_osv_scanner_v2_offline_layout(self):
        src = open(os.path.join(TOOLS, "setup.sh")).read()
        self.assertIn("./osv-db/osv-scalibr/${eco}/all.zip", src)


class CliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def test_parser(self):
        a = cli.build_parser().parse_args(["audit", "--workdir", "/w", "--tools-dir", "/t", "--no-install"])
        self.assertEqual((a.command, a.workdir, a.tools_dir, a.no_install, a.step_timeout), ("audit", "/w", "/t", True, 3600))
        self.assertEqual(cli.build_parser().parse_args(["coverage"]).workdir, "./open-defense-audit")
        rc, _, _ = self.run_cli([])
        self.assertEqual(rc, 2)

    def test_version(self):
        rc, out, _ = self.run_cli(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn(cli.__version__, out)

    def test_all_subcommands_implemented_no_stubs_left(self):
        self.assertEqual(cli.STUBS, {})

    def test_coverage_command_without_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, _ = self.run_cli(["coverage", "--workdir", td])
        self.assertEqual(rc, 0)
        self.assertIn("0 of 13 areas checked", out)

    def test_count_findings(self):
        rep = "| P5-001 | P5 | HIGH | x |\n| P2-001 | P2 | HIGH | y |\n| P6-021 | P6 | INFO | z |\n| - | - | - | - |\n"
        self.assertEqual(cli.count_findings(rep), {"HIGH": 2, "INFO": 1})

    def test_tools_copy_refuses_unmanaged_and_is_private(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "tools"))
            with self.assertRaises(cli.HarnessError):
                cli.install_tools_copy(TOOLS, td)
        with tempfile.TemporaryDirectory() as td:
            dest = cli.install_tools_copy(TOOLS, td)
            cli.install_tools_copy(TOOLS, td)  # managed copy is refreshed
            self.assertTrue(os.access(os.path.join(dest, "run-logged.sh"), os.X_OK))
            self.assertEqual(os.stat(os.path.join(dest, "rules.yml")).st_mode & 0o777, 0o600)
            self.assertFalse(os.path.exists(os.path.join(dest, "__pycache__")))

    def test_tools_not_verified_without_install_record(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "bin"))
            ok, why = cli.tools_verified(td, "x")
            self.assertFalse(ok)
            with self.assertRaises(cli.HarnessError):
                cli.ensure_tools(td, TOOLS, log=lambda *_: None, allow_install=False)

    def test_tools_verified_detects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            b = os.path.join(td, "bin")
            os.makedirs(os.path.join(b, "semgrep-venv", "bin"))
            os.makedirs(os.path.join(td, "osv-db", "osv-scalibr", "PyPI"))
            open(os.path.join(td, "osv-db", "osv-scalibr", "PyPI", "all.zip"), "w").close()
            for n in cli.EXPECTED_BINS:
                with open(os.path.join(b, n), "w") as f:
                    f.write("fake " + n)
            with open(os.path.join(b, cli.INSTALL_MANIFEST), "w") as f:
                json.dump({"setup_sha256": "s", "files": cli.bin_manifest(b)}, f)
            self.assertTrue(cli.tools_verified(td, "s")[0])
            self.assertFalse(cli.tools_verified(td, "other")[0])
            with open(os.path.join(b, "gitleaks"), "w") as f:
                f.write("tampered")
            self.assertFalse(cli.tools_verified(td, "s")[0])

    def test_reset_keeps_owner_answers_only(self):
        with tempfile.TemporaryDirectory() as td:
            ev = os.path.join(td, "audit", "evidence")
            os.makedirs(os.path.join(td, "audit", "raw"))
            os.makedirs(ev)
            for n in ("P10-recovery.json", "P3-human-checklist.json", "P2-aggregate.txt", "coverage.json"):
                open(os.path.join(ev, n), "w").close()
            open(os.path.join(td, "audit", "raw", "hmac.key"), "w").close()
            cli.reset_audit_dir(td)
            self.assertEqual(sorted(os.listdir(ev)), ["P10-recovery.json", "P3-human-checklist.json"])
            self.assertEqual(os.listdir(os.path.join(td, "audit", "raw")), ["steps"])
            self.assertTrue(os.path.isfile(os.path.join(td, "audit", "env.sh")))
            self.assertEqual(os.stat(os.path.join(td, "audit")).st_mode & 0o777, 0o700)

    def test_run_steps_records_exit_codes_without_printing_output(self):
        fake = types.SimpleNamespace(
            STEP_ORDER=["A", "B"],
            FIXED_STEPS={"A": 'echo "SYNTHETIC_SECRET_MARKER" > ./audit/evidence/A.txt', "B": "exit 3"})
        with tempfile.TemporaryDirectory() as td:
            cli.install_tools_copy(TOOLS, td)
            cli.reset_audit_dir(td)
            lines = []
            res = cli.run_steps(td, td, fake, timeout=30, log=lines.append)
            self.assertEqual(res["A"]["exit"], 0)
            self.assertEqual(res["B"]["exit"], 3)
            self.assertNotIn("SYNTHETIC_SECRET_MARKER", "\n".join(lines))
            steps = json.load(open(os.path.join(td, "audit", "evidence", "steps.json")))["steps"]
            self.assertEqual(steps["B"]["exit"], 3)
            self.assertTrue(os.path.isfile(os.path.join(td, "audit", "raw", "steps", "A.log")))
            log = open(os.path.join(td, "audit", "commands.log")).read()
            self.assertEqual(len(re.findall(r"exit=", log)), 2)

    def test_step_timeout_kills_group(self):
        fake = types.SimpleNamespace(STEP_ORDER=["S"], FIXED_STEPS={"S": "sleep 30"})
        with tempfile.TemporaryDirectory() as td:
            cli.install_tools_copy(TOOLS, td)
            cli.reset_audit_dir(td)
            res = cli.run_steps(td, td, fake, timeout=1, log=lambda *_: None)
            self.assertEqual(res["S"]["exit"], "timeout")


if __name__ == "__main__":
    unittest.main()


class ReviewHardening(unittest.TestCase):
    """Independent review of M1: symlinked audit dirs refused; D1 writes its summary without journalctl."""

    def test_symlinked_evidence_dir_refused(self):
        import importlib
        sys.path.insert(0, ROOT)
        cli = importlib.import_module("open_defense.cli")
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "audit"))
            target = os.path.join(t, "elsewhere")
            os.makedirs(target)
            os.symlink(target, os.path.join(t, "audit", "evidence"))
            with self.assertRaises(cli.HarnessError):
                cli.reset_audit_dir(t)

    def test_d1_without_journalctl(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("od_steps", os.path.join(ROOT, "tools", "pass1_steps.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "audit", "raw"))
            os.makedirs(os.path.join(t, "audit", "evidence"))
            env = {"PATH": "/nonexistent", "HOME": t}
            p = subprocess.run(["/bin/bash", "-c", m.FIXED_STEPS["D1"].replace("cat ", "/bin/cat ")],
                               cwd=t, env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("not_checked", open(os.path.join(t, "audit", "evidence", "D1-ssh-summary.txt")).read())
