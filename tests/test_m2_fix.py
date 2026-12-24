"""M2: the closure loop (`open-defense fix`): ledger, recipes, apply/verify/rollback/accept.

Fake HOME and synthetic evidence only: no network, no real user files, no pinned tools needed.
"""
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, ROOT)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fl = load("od_fixloop_test", os.path.join(TOOLS, "fixloop.py"))
steps_mod = load("od_steps_m2", os.path.join(TOOLS, "pass1_steps.py"))
from open_defense import cli  # noqa: E402

REPORT_ROWS = [
    "| P5-001 | P5 | HIGH | `P5-configs.txt` (Claude remoteControlAtStartup=True, Codex broad trust_level (~ or /tmp)) | Tighten | x | OPEN |",
    "| P3-001 | P3 | HIGH | `P3-cli-auth.txt`: 1 passphrase-less private SSH key(s) | Add passphrases | x | OPEN |",
    "| P4-010-HIGH | P4 | HIGH | `P4-supply-chain.json`: 1 item(s): package_cooldown_pnpm | Enable cooldowns | x | OPEN |",
    "| P5-010-CRIT | P5 | CRITICAL | `P5-mcp-egress.json`: 1 item(s): agent_full_reach | Isolate | x | OPEN |",
    "| P8-001 | P8 | MEDIUM | `P8-sast-summary.tsv`: 2 starter-rule SAST hit(s) | Review | x | OPEN |",
    "| P1-010 | P1 | INFO | `P1-persistence.tsv`: 3 startup/persistence entr(ies) | Owner reviews | x | NEEDS-HUMAN |",
]
SETTINGS_BYTES = b'{\n    "permissions": {"defaultMode": "auto"},\n    "remoteControlAtStartup": true,\n  "env": {"X": "1"}\n}\n'


def t1_doc(generated, open_ports, tested=None, extra=None):
    findings = [{"rule": "T1-HTTP-OPEN", "severity": "HIGH", "port": p, "detail": "answers without authentication on /",
                 "target": "100.64.0.10"} for p in open_ports]
    findings.append({"rule": "T1-SSH", "severity": "INFO", "port": 22, "detail": "SSH reachable", "target": "100.64.0.10"})
    findings += extra or []
    return {"check": "T1-neighbour-reach", "generated": generated, "targets": [{"target": "100.64.0.10", "status": "scanned"}],
            "ports_tested": sorted(set((tested if tested is not None else open_ports) + [22])), "coverage": "COMPLETE",
            "findings": findings}


class Env(unittest.TestCase):
    """Fake HOME + synthetic audit workdir for every test."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="od-m2-")
        self.home = os.path.join(self.tmp, "home")
        self.work = os.path.join(self.tmp, "work")
        self.audit = os.path.join(self.work, "audit")
        self.ev = os.path.join(self.audit, "evidence")
        os.makedirs(self.ev)
        os.makedirs(os.path.join(self.home, ".claude"))
        os.makedirs(os.path.join(self.home, ".codex"))
        self.settings = os.path.join(self.home, ".claude", "settings.json")
        with open(self.settings, "wb") as f:
            f.write(SETTINGS_BYTES)
        self.codex = os.path.join(self.home, ".codex", "config.toml")
        with open(self.codex, "w") as f:
            f.write(f'model = "x"\n\n[projects."{self.home}"]\ntrust_level = "trusted"\n\n[projects."/tmp"]\ntrust_level = "trusted"\n\n'
                    f'[projects."{self.home}/src/app"]\ntrust_level = "trusted"\n')
        self.patch = mock.patch.dict(os.environ, {"HOME": self.home, "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
                                                  "GIT_CONFIG_NOSYSTEM": "1"})
        self.patch.start()
        self.write_report(REPORT_ROWS)
        self.write_ev("P5-configs.txt", "CLAUDE_PERMISSIONS_SUMMARY {}\nCLAUDE_remoteControlAtStartup True\n")
        self.write_ev("P3-cli-auth.txt", "SSH_NO_PASSPHRASE /x/.ssh/id_test\n")
        self.write_ev("P4-supply-chain.json", json.dumps({"package_cooldowns": [
            {"ecosystem": "npm", "scope": "global", "rule": "package_cooldown_npm", "severity": "PASS"},
            {"ecosystem": "pnpm", "scope": "global", "rule": "package_cooldown_pnpm", "severity": "HIGH"}]}))
        self.write_ev("P5-mcp-egress.json", json.dumps({"agent_reach": {"rule": "agent_full_reach", "status": "finding", "severity": "CRITICAL"},
                                                        "egress": {"severity": "PASS"}}))
        self.write_ev("P8-sast-summary.tsv", "h\nrow\nrow\n")
        self.write_ev("P1-persistence.tsv", "h\n")
        with open(os.path.join(self.audit, "projects.txt"), "w") as f:
            f.write("")
        self.reg = fl.load_recipes()
        self.ctx = {"workdir": self.work, "audit": self.audit, "tools_dir": TOOLS, "bin_dir": os.path.join(self.tmp, "nobin"),
                    "osv_db": "", "map_path": os.path.join(ROOT, "coverage.yaml"), "timeout": 120}

    def tearDown(self):
        self.patch.stop()
        for base, dirs, _ in os.walk(self.tmp):
            for d in dirs:
                os.chmod(os.path.join(base, d), 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_report(self, rows):
        with open(os.path.join(self.audit, "REPORT.md"), "w") as f:
            f.write("# report\n\n## Findings: 1. Durable Controls\n| ID | Chapter | Severity | Evidence | Proposed Fix | Actor | Status |\n|---|---|---|---|---|---|---|\n")
            f.write("\n".join(rows) + "\n")

    def write_ev(self, name, text):
        with open(os.path.join(self.ev, name), "w") as f:
            f.write(text)

    def state(self):
        return fl.Ledger(self.audit).state()[0]

    def events(self):
        return fl.Ledger(self.audit).events()


class TestRecipes(unittest.TestCase):
    def test_registry_valid_and_covers_required_types(self):
        reg = fl.load_recipes()
        self.assertGreaterEqual(len(reg["recipes"]), 15)
        required = ["agent_full_reach", "ci_ai_bot_with_write_or_publish_secrets", "claude_remote_control", "codex_broad_trust",
                    "ssh_key_no_passphrase", "package_cooldown_global", "pth_files", "egress", "pull_request_target",
                    "unpinned_action", "revoke_list_present", "screen_lock", "ssh_agent_keys", "secret_candidates",
                    "T1-HTTP-OPEN", "T1-HTTP-OPEN-ADMIN", "T1-FUNNEL-PUBLIC", "repo_hooks_writable", "backup_delete_reach",
                    "tailnet_acl_flat"]
        for rule in required:
            self.assertIn(rule, reg["by_rule"], rule)
        for r in reg["recipes"]:
            v = r["verify"]
            if v["mode"] == "tool":
                self.assertTrue(os.path.isfile(os.path.join(TOOLS, v["tool"])), r["id"])
            if v["mode"] == "step":
                for s in v["steps"]:
                    self.assertIn(s, steps_mod.FIXED_STEPS, r["id"])
            self.assertTrue(r["rollback"]["steps"], r["id"])

    def test_registry_rejects_bad_recipes(self):
        with open(os.path.join(TOOLS, "fix_recipes.json")) as f:
            good = json.load(f)
        bad = json.loads(json.dumps(good))
        bad["recipes"][0]["kind"] = "yolo"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump(bad, t)
        try:
            with self.assertRaises(ValueError):
                fl.load_recipes(t.name)
        finally:
            os.unlink(t.name)


class TestLedger(Env):
    def test_import_idempotent_and_split(self):
        c1 = fl.do_import(self.audit, self.reg, map_path=self.ctx["map_path"])
        n_events = len(self.events())
        c2 = fl.do_import(self.audit, self.reg, map_path=self.ctx["map_path"])
        self.assertGreater(c1["new"], 0)
        self.assertEqual(c2["new"], 0)
        self.assertEqual(c2["unchanged"], c1["new"])
        self.assertEqual(len(self.events()), n_events, "re-import of the same evidence must not append events")
        st = self.state()
        self.assertIn("P5-001:claude-remote-control", st)
        self.assertIn("P5-001:codex-trust-narrow", st)
        self.assertEqual(st["P4-010-HIGH"]["recipe"], "package-cooldown")
        self.assertEqual(st["P5-010-CRIT"]["area"], "2")
        self.assertIsNone(st["P8-001"]["recipe"])
        self.assertEqual(st["P1-010"]["status"], "NEEDS_HUMAN")
        state_file = json.load(open(os.path.join(self.audit, "findings-state.json")))
        self.assertTrue(all("history" in f for f in state_file["findings"]))
        self.assertEqual(oct(os.stat(os.path.join(self.audit, "findings.jsonl")).st_mode & 0o777), "0o600")

    def test_ordering_by_severity(self):
        fl.do_import(self.audit, self.reg)
        rows = fl.cmd_list(self.ctx, self.reg)
        ranks = [fl.SEV_RANK[r["severity"]] for r in rows]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(rows[0]["id"], "P5-010-CRIT")

    def test_vanished_finding_closed_only_with_evidence(self):
        fl.do_import(self.audit, self.reg)
        rows = [r for r in REPORT_ROWS if "P3-001" not in r and "P8-001" not in r]
        self.write_report(rows)
        os.unlink(os.path.join(self.ev, "P8-sast-summary.tsv"))  # P8 evidence missing: absence proves nothing
        c = fl.do_import(self.audit, self.reg)
        st = self.state()
        self.assertEqual(st["P3-001"]["status"], "CLOSED")
        self.assertIn("sha256:", st["P3-001"]["history"][-1]["result"])
        self.assertEqual(st["P8-001"]["status"], "OPEN")
        self.assertEqual(c["kept_open_no_evidence"], 1)
        self.write_report(REPORT_ROWS)  # it comes back: regression reopens it
        fl.do_import(self.audit, self.reg)
        self.assertEqual(self.state()["P3-001"]["status"], "OPEN")

    def test_t1_import(self):
        p = os.path.join(self.tmp, "job.log")
        with open(p, "w") as f:
            f.write("noise\n=== T1-reach.json ===\n" + json.dumps(t1_doc("2026-12-01T10:00:00Z", [8460, 8461, 8462])) + "\nlogged out\n")
        fl.do_import(self.audit, self.reg, report=False, t1_path=p)
        st = self.state()
        self.assertEqual(st["T1-HTTP-OPEN:8460"]["recipe"], "t1-dashboard-bind")
        self.assertEqual(st["T1-HTTP-OPEN:8460"]["severity"], "HIGH")
        self.assertEqual(st["T1-SSH:22"]["status"], "INFO")
        self.assertEqual(st["T1-ACL-FLAT"]["ports"], [8460, 8461, 8462])
        self.assertEqual(st["T1-ACL-FLAT"]["recipe"], "tailnet-acl")
        n = len(self.events())
        fl.do_import(self.audit, self.reg, report=False, t1_path=p)
        self.assertEqual(len(self.events()), n)
        # a newer T1 run where 8461 is no longer open closes that finding (port was tested)
        p2 = os.path.join(self.tmp, "t1b.json")
        with open(p2, "w") as f:
            json.dump(t1_doc("2026-12-02T10:00:00Z", [8460, 8462], tested=[8460, 8461, 8462]), f)
        fl.do_import(self.audit, self.reg, report=False, t1_path=p2)
        st = self.state()
        self.assertEqual(st["T1-HTTP-OPEN:8461"]["status"], "CLOSED")
        self.assertEqual(st["T1-HTTP-OPEN:8460"]["status"], "OPEN")


class TestApply(Env):
    def test_apply_refuses_without_go_and_for_human(self):
        fl.do_import(self.audit, self.reg)
        before = open(self.settings, "rb").read()
        with self.assertRaises(fl.FixError) as e:
            fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=False)
        self.assertIn("--go", str(e.exception))
        with self.assertRaises(fl.FixError) as e:
            fl.cmd_apply(self.ctx, self.reg, "P3-001", go=True)
        self.assertIn("human step", str(e.exception))
        self.assertEqual(open(self.settings, "rb").read(), before)
        self.assertFalse(any(ev["action"] == "apply" for ev in self.events()))
        self.assertFalse(os.path.exists(os.path.join(self.audit, "fix-backups")))
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["fix", "apply", "P5-001:claude-remote-control", "--workdir", self.work])
        self.assertEqual(rc, 2)

    def test_apply_snapshot_verify_rollback_exact_bytes(self):
        fl.do_import(self.audit, self.reg)
        orig = hashlib.sha256(SETTINGS_BYTES).hexdigest()
        res = fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=True)
        self.assertEqual(res["status"], "CLOSED", res)
        self.assertIs(json.load(open(self.settings))["remoteControlAtStartup"], False)
        man = json.load(open(os.path.join(self.work, res["snapshot"], "manifest.json")))
        self.assertEqual(man["files"][0]["sha256"], orig)
        self.assertTrue(os.listdir(os.path.join(self.audit, "fix-verify")))
        rb = fl.cmd_rollback(self.ctx, self.reg, "P5-001:claude-remote-control")
        self.assertEqual(rb["status"], "OPEN")
        self.assertEqual(open(self.settings, "rb").read(), SETTINGS_BYTES)
        acts = [e["action"] for e in self.events() if e["id"] == "P5-001:claude-remote-control"]
        self.assertEqual(acts, ["import", "apply", "verify", "rollback"])

    def test_rollback_refuses_over_later_changes(self):
        fl.do_import(self.audit, self.reg)
        fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=True)
        with open(self.settings, "a") as f:
            f.write("\n")
        with self.assertRaises(fl.FixError):
            fl.cmd_rollback(self.ctx, self.reg, "P5-001:claude-remote-control")
        fl.cmd_rollback(self.ctx, self.reg, "P5-001:claude-remote-control", force=True)
        self.assertEqual(open(self.settings, "rb").read(), SETTINGS_BYTES)

    def test_created_file_removed_on_rollback(self):
        fl.do_import(self.audit, self.reg)
        res = fl.cmd_apply(self.ctx, self.reg, "P4-010-HIGH", go=True)
        rc = os.path.join(self.home, ".config", "pnpm", "rc")
        self.assertIn("minimum-release-age=10080", open(rc).read())
        self.assertFalse(os.path.exists(os.path.join(self.home, ".npmrc")), "npm already passed: never touched")
        self.assertIn(res["status"], ("CLOSED", "STILL_OPEN", "NOT_VERIFIED"))
        fl.cmd_rollback(self.ctx, self.reg, "P4-010-HIGH")
        self.assertFalse(os.path.exists(rc))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "pnpm")))

    def test_go_low_risk_only_low_auto(self):
        fl.do_import(self.audit, self.reg)
        codex_before = open(self.codex, "rb").read()
        res = fl.cmd_go_low_risk(self.ctx, self.reg)
        done = {r["id"] for r in res if r.get("status") != "SKIPPED"}
        self.assertIn("P5-001:claude-remote-control", done)
        self.assertNotIn("P5-001:codex-trust-narrow", done)
        self.assertNotIn("P3-001", done)
        for r in res:
            rec = self.reg["by_id"][r["recipe"]]
            self.assertEqual((rec["kind"], rec["risk"]), ("auto", "low"))
        self.assertEqual(open(self.codex, "rb").read(), codex_before, "medium-risk recipe must not run in the batch")
        for r in res:
            if r.get("snapshot"):
                self.assertTrue(os.path.isfile(os.path.join(self.work, r["snapshot"], "manifest.json")))

    def test_codex_trust_keeps_per_project(self):
        fl.do_import(self.audit, self.reg)
        fl.cmd_apply(self.ctx, self.reg, "P5-001:codex-trust-narrow", go=True, verify=False)
        text = open(self.codex).read()
        self.assertNotIn(f'[projects."{self.home}"]', text)
        self.assertNotIn('[projects."/tmp"]', text)
        self.assertIn(f'[projects."{self.home}/src/app"]', text)
        self.assertIn('model = "x"', text)

    def test_symlink_target_refused(self):
        fl.do_import(self.audit, self.reg)
        real = os.path.join(self.tmp, "real.json")
        shutil.move(self.settings, real)
        os.symlink(real, self.settings)
        with self.assertRaises(fl.FixError):
            fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=True)


class TestReviewHardening(Env):
    """Independent review of M2: rollback stays inside audit/fix-backups, refuses symlinks, diffs show no neighbour lines."""

    def test_rollback_refuses_tampered_snapshot_path(self):
        fl.do_import(self.audit, self.reg)
        res = fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=True)
        outside = os.path.join(self.work, "outside")
        shutil.copytree(os.path.join(self.work, res["snapshot"]), outside)
        led = os.path.join(self.audit, "findings.jsonl")
        text = open(led).read().replace(res["snapshot"], "outside")
        open(led, "w").write(text)
        with self.assertRaises(fl.FixError) as e:
            fl.cmd_rollback(self.ctx, self.reg, "P5-001:claude-remote-control")
        self.assertIn("outside audit/fix-backups", str(e.exception))

    def test_rollback_refuses_symlinked_target(self):
        fl.do_import(self.audit, self.reg)
        fl.cmd_apply(self.ctx, self.reg, "P5-001:claude-remote-control", go=True)
        real = os.path.join(self.tmp, "elsewhere.json")
        shutil.move(self.settings, real)
        os.symlink(real, self.settings)
        with self.assertRaises(fl.FixError):
            fl.cmd_rollback(self.ctx, self.reg, "P5-001:claude-remote-control", force=True)

    def test_diff_preview_has_no_context_lines(self):
        old = "registry=https://registry.example\n//registry.example/:_authToken=SYNTHETIC_NOT_A_SECRET\n"
        new = old + "minimum-release-age=10080\n"
        lines = fl._diff(old, new, os.path.join(self.home, ".npmrc"))
        self.assertTrue(any("minimum-release-age" in l for l in lines))
        self.assertFalse(any("_authToken" in l for l in lines), "a neighbouring token line must never be shown")


class TestVerify(Env):
    def test_verify_fail_closed(self):
        fl.do_import(self.audit, self.reg)
        reg = fl.load_recipes()
        rec = reg["by_id"]["claude-remote-control"]
        rec["verify"]["tool"] = "does-not-exist.py"
        r = fl.cmd_verify(self.ctx, reg, "P5-001:claude-remote-control")
        self.assertEqual(r["status"], "NOT_VERIFIED")
        rec["verify"] = {"mode": "tool", "tool": "p5-parse.py", "args": [], "stdout": "P5-configs.txt",
                         "predicate": {"op": "json_path_in", "file": "absent.json", "path": "a", "values": [1]}}
        self.assertEqual(fl.cmd_verify(self.ctx, reg, "P5-001:claude-remote-control")["status"], "NOT_VERIFIED")
        # settings.json unparseable: p5-parse prints PARSE_ERR, which must never read as "flag gone"
        with open(self.settings, "w") as f:
            f.write("{not json")
        self.assertEqual(fl.cmd_verify(self.ctx, self.reg, "P5-001:claude-remote-control")["status"], "NOT_VERIFIED")
        # a step whose pinned tools are missing (P6 needs gitleaks) is NOT_VERIFIED, never CLOSED
        r = fl.cmd_verify(self.ctx, self.reg, "P5-010-CRIT")
        self.assertEqual(r["status"], "NOT_VERIFIED")
        self.assertNotIn("CLOSED", [f["status"] for f in self.state().values() if f["id"].startswith("P5-")])

    def test_verify_still_open(self):
        fl.do_import(self.audit, self.reg)
        r = fl.cmd_verify(self.ctx, self.reg, "P5-001:claude-remote-control")
        self.assertEqual(r["status"], "STILL_OPEN")

    def test_step_verify_p3(self):
        fl.do_import(self.audit, self.reg)
        r = fl.cmd_done(self.ctx, self.reg, "P3-001")
        self.assertEqual(r["status"], "CLOSED", r)  # fake HOME has no ~/.ssh: no passphrase-less key left
        self.assertEqual(self.state()["P3-001"]["history"][-2]["by"], "human")

    def test_t1_verify_needs_fresh_evidence(self):
        p = os.path.join(self.tmp, "t1.json")
        with open(p, "w") as f:
            json.dump(t1_doc("2026-12-01T10:00:00Z", [8460]), f)
        fl.do_import(self.audit, self.reg, report=False, t1_path=p)
        self.assertEqual(fl.cmd_done(self.ctx, self.reg, "T1-HTTP-OPEN:8460", evidence=p)["status"], "NOT_VERIFIED")
        p2 = os.path.join(self.tmp, "t1b.json")
        with open(p2, "w") as f:
            json.dump(t1_doc("2026-12-02T10:00:00Z", [], tested=[]), f)
        self.assertEqual(fl.cmd_done(self.ctx, self.reg, "T1-HTTP-OPEN:8460", evidence=p2)["status"], "NOT_VERIFIED")
        with open(p2, "w") as f:
            json.dump(t1_doc("2026-12-02T10:00:00Z", [8460]), f)
        self.assertEqual(fl.cmd_done(self.ctx, self.reg, "T1-HTTP-OPEN:8460", evidence=p2)["status"], "STILL_OPEN")
        prot = [{"rule": "T1-HTTP-PROTECTED", "severity": "INFO", "port": 8460, "detail": "asks for credentials", "target": "100.64.0.10"}]
        with open(p2, "w") as f:
            json.dump(t1_doc("2026-12-02T10:00:00Z", [], tested=[8460], extra=prot), f)
        self.assertEqual(fl.cmd_done(self.ctx, self.reg, "T1-HTTP-OPEN:8460", evidence=p2)["status"], "CLOSED")


class TestAcceptAndStatus(Env):
    def test_accept_requires_reason_and_future_date(self):
        fl.do_import(self.audit, self.reg)
        future = (datetime.date.today() + datetime.timedelta(days=90)).isoformat()
        past = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        for reason, date in (("", future), ("short", future), ("a real reason here", ""), ("a real reason here", "31/12/2026"),
                             ("a real reason here", past)):
            with self.assertRaises(fl.FixError):
                fl.cmd_accept(self.ctx, self.reg, "P3-001", reason, date)
        r = fl.cmd_accept(self.ctx, self.reg, "P3-001", "tunnel key, scoped by from= on the server", future)
        self.assertEqual(r["status"], "ACCEPTED")
        st = fl.cmd_status(self.ctx, self.reg)
        self.assertIn("P3-001", st["accepted"])
        self.assertNotIn("P3-001", st["open_critical_high"])

    def test_expired_acceptance_counts_open_and_gaps(self):
        fl.do_import(self.audit, self.reg)
        led = fl.Ledger(self.audit)
        led.append("P3-001", "accept", "human", "accepted", {"status": "ACCEPTED", "reason": "old reason text", "review_date": "2020-01-01"})
        self.write_ev("coverage.json", json.dumps({"areas": [{"id": "6", "title": "Tailnet/LAN neighbour (T1)", "status": "NOT_CHECKED"},
                                                            {"id": "1", "title": "Secrets", "status": "COMPLETE"}]}))
        st = fl.cmd_status(self.ctx, self.reg)
        self.assertIn("P3-001", st["open_critical_high"])
        self.assertFalse(st["loop_complete"])
        self.assertEqual(st["unacknowledged_gaps"], 1)
        self.assertTrue(st["verdict"].startswith(f"{len(st['open_critical_high'])} CRITICAL/HIGH open"))
        fl.cmd_ack_gap(self.ctx, self.reg, "6", "no second device yet, T1 planned in January")
        self.assertEqual(fl.cmd_status(self.ctx, self.reg)["unacknowledged_gaps"], 0)

    def test_status_missing_coverage_fail_closed(self):
        fl.do_import(self.audit, self.reg)
        st = fl.cmd_status(self.ctx, self.reg)
        self.assertTrue(st["coverage_note"])
        self.assertEqual(st["unacknowledged_gaps"], 1)

    def test_cli_json_list_and_show(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["fix", "list", "--json", "--workdir", self.work])
        self.assertEqual(rc, 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(rows[0]["severity"], "CRITICAL")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["fix", "show", "P5-001:codex-trust-narrow", "--workdir", self.work])
        text = out.getvalue()
        self.assertIn("rollback:", text)
        self.assertIn("closed only if:", text)
        self.assertIn("approve with: go P5-001:codex-trust-narrow", text)
        self.assertNotIn(self.home, text, "plans show ~ instead of the home path")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["fix", "show", "P5-001", "--workdir", self.work]), 2)  # split: ask for a child


if __name__ == "__main__":
    unittest.main()
