"""P5.7 AI app telemetry (tools/p5-app-telemetry.py): synthetic fixtures only, fully offline.

Builds small Electron asar archives and Chromium Simple Cache entry files in Python, under a fake home and a
fake system root. Nothing is read from the real home, nothing leaves the machine.
"""
import contextlib
import hashlib
import io
import importlib.util
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
CATALOG = os.path.join(TOOLS, "telemetry-markers.json")
MAP = os.path.join(ROOT, "coverage.yaml")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tel = load("od_p5_tel", os.path.join(TOOLS, "p5-app-telemetry.py"))
steps = load("od_steps_tel", os.path.join(TOOLS, "pass1_steps.py"))
fl = load("od_fixloop_tel", os.path.join(TOOLS, "fixloop.py"))
cov = load("od_cov_tel", os.path.join(TOOLS, "coverage.py"))
br = load("od_br_tel", os.path.join(TOOLS, "build-report.py"))

SECRETS = ("SECRET_TITLE", "USERID", "SECRET_BODY")


def make_asar(path, files, unpacked=(), corrupt=False):
    """Minimal Electron asar: Pickle(uint32 header_size) + Pickle(string JSON index) + concatenated file data."""
    index, data, off = {"files": {}}, b"", 0
    for name, content in files.items():
        node = index
        parts = name.split("/")
        for p in parts[:-1]:
            node = node["files"].setdefault(p, {"files": {}})
        entry = {"size": len(content)}
        if name in unpacked:
            entry["unpacked"] = True
            up = os.path.join(path + ".unpacked", *parts)
            os.makedirs(os.path.dirname(up), exist_ok=True)
            open(up, "wb").write(content)
        else:
            entry["offset"] = str(off)
            data += content
            off += len(content)
        node["files"][parts[-1]] = entry
    js = json.dumps(index).encode()
    padded = js + b"\0" * ((4 - len(js) % 4) % 4)
    header_pickle = struct.pack("<II", 4 + len(padded), len(js)) + padded
    blob = struct.pack("<II", 4, len(header_pickle)) + header_pickle + data
    if corrupt:
        blob = b"\x07\0\0\0garbage-not-an-asar" + blob[24:]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(blob)


def write_cache_entry(cdir, url, body=b"", key_prefix="1/0/", bad_hash=False, mtime=None):
    key = (key_prefix + url).encode()
    h = tel.superfasthash(key) ^ (1 if bad_hash else 0)
    head = struct.pack("<QIII", tel.SIMPLE_MAGIC, tel.SIMPLE_VERSION, len(key), h) + b"\0" * 4
    os.makedirs(cdir, exist_ok=True)
    p = os.path.join(cdir, tel.simple_entry_name(key) + "_0")
    open(p, "wb").write(head + key + body + b"\xd8\x41\x0d\x97\x45\x6f\xfa\xf4" + b"\0" * 20)
    if mtime:
        os.utime(p, (mtime, mtime))
    return p


class Fixture(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="od-tel-")
        self.home = os.path.join(self.td, "home")
        self.sysroot = os.path.join(self.td, "root")
        self.bin = os.path.join(self.td, "bin")
        for d in (self.home, self.sysroot, self.bin):
            os.makedirs(d)

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def mac_app(self, bundle, version="1.0.0", asar_files=None, extra=None, corrupt=False):
        app = os.path.join(self.sysroot, "Applications", bundle)
        os.makedirs(os.path.join(app, "Contents", "Resources"))
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleShortVersionString": version}, f)
        if asar_files is not None:
            make_asar(os.path.join(app, "Contents", "Resources", "app.asar"), asar_files, corrupt=corrupt)
        for rel, content in (extra or {}).items():
            p = os.path.join(app, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(content)
        return app

    def user_data(self, name, plat="macos"):
        base = os.path.join(self.home, "Library", "Application Support") if plat == "macos" else os.path.join(self.home, ".config")
        d = os.path.join(base, name)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "Preferences"), "w").write("{}")
        return d

    def run_tool(self, plat="macos", extra=()):
        out = os.path.join(self.td, "P5-app-telemetry.json")
        argv = ["--out", out, "--platform", plat, "--home", self.home, "--root", self.sysroot, "--cli-path", self.bin] + list(extra)
        env = {k: v for k, v in os.environ.items() if k not in tel.OPTOUT_ENV}  # the runner's own opt-outs must not leak in
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()):
            tel.main(argv)
        self.raw = open(out).read()
        return json.loads(self.raw)

    @staticmethod
    def item(res, check):
        return next(i for i in res["items"] if i["check"] == check)

    def report(self, res):
        audit = os.path.join(self.td, "audit")
        ev = os.path.join(audit, "evidence")
        os.makedirs(ev, exist_ok=True)
        json.dump(res, open(os.path.join(ev, "P5-app-telemetry.json"), "w"))
        subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "build-report.py"), "--audit-dir", audit, "--host", "fixture",
                        "--coverage-map", MAP], capture_output=True, text=True, check=True)
        return open(os.path.join(audit, "REPORT-verified.md")).read()


class AsarAndBundles(Fixture):
    def test_bundled_markers_are_info_with_internal_path(self):
        self.mac_app("Claude.app", "20.12914.0", {"package.json": b'{"version": "20.12914.0"}',
                                                   "dist/x.js": b"var a='https://s-cdn.anthropic.com/s.js';/*fingerprintjs2*/",
                                                   "dist/logo.png": b"s-cdn.anthropic.com"})
        res = self.run_tool()
        self.assertEqual(res["coverage"], "COMPLETE")
        t = next(t for t in res["targets"] if t["name"] == "Claude Desktop")
        self.assertEqual(t["version"], "20.12914.0")
        self.assertEqual(t["markers"]["sift-anthropic-cdn-bundle"]["where"], ["Contents/Resources/app.asar::dist/x.js"])
        self.assertIn("fingerprintjs-bundle", t["markers"])
        b = self.item(res, "fingerprinting_bundled")
        self.assertEqual((b["status"], b["severity"]), ("finding", "INFO"))
        self.assertIn("bundled (static match; network activity not proven)", b["detail"])
        self.assertEqual(self.item(res, "fingerprinting_activity")["status"], "ok")
        rep = self.report(res)
        self.assertIn("| P5-031 | P5 | INFO |", rep)
        self.assertNotIn("P5-030", rep)
        self.assertIn("A local scan cannot prove what was sent or kept", rep)

    def test_minified_fingerprintjs_case_insensitive_stays_info(self):
        self.mac_app("Claude.app", "20.12914.0", {"a.js": b"n.FingerprintJS=function(){}"})
        res = self.run_tool()
        t = next(t for t in res["targets"] if t["name"] == "Claude Desktop")
        self.assertIn("fingerprintjs-bundle", t["markers"])
        self.assertEqual(self.item(res, "fingerprinting_bundled")["severity"], "INFO")
        self.assertEqual(self.item(res, "fingerprinting_activity")["status"], "ok")

    def test_clean_asar_and_unpacked_files(self):
        app = os.path.join(self.sysroot, "Applications", "Cursor.app")
        os.makedirs(os.path.join(app, "Contents", "Resources"))
        make_asar(os.path.join(app, "Contents", "Resources", "app.asar"),
                  {"main.js": b"console.log('hello')", "native/n.json": b'{"x": "posthog-js"}'}, unpacked={"native/n.json"})
        res = self.run_tool()
        self.assertEqual(res["coverage"], "COMPLETE")
        for c in ("fingerprinting_activity", "fingerprinting_bundled"):
            self.assertEqual(self.item(res, c)["status"], "ok")
        t = next(t for t in res["targets"] if t["name"] == "Cursor")
        self.assertEqual(t["markers"]["posthog"]["where"], ["Contents/Resources/app.asar.unpacked/native/n.json"])

    def test_corrupt_asar_is_partial(self):
        self.mac_app("Claude.app", "1.0", {"x.js": b"s-cdn.anthropic.com"}, corrupt=True)
        res = self.run_tool()
        self.assertEqual(res["coverage"], "PARTIAL")
        self.assertTrue(any("not_checked" in g and "app.asar" in g for g in res["gaps"]))
        rep = self.report(res)
        self.assertIn("P5 AI app telemetry coverage:** `PARTIAL`", rep)

    def test_symlink_escaping_target_is_refused(self):
        outside = os.path.join(self.td, "outside")
        os.makedirs(outside)
        open(os.path.join(outside, "evil.js"), "w").write("cdn.sift.com")
        app = self.mac_app("Claude.app", "1.0", {"x.js": b"ok"})
        os.symlink(os.path.join(outside, "evil.js"), os.path.join(app, "Contents", "Resources", "link.js"))
        os.symlink(outside, os.path.join(app, "Contents", "Resources", "linkdir"))
        res = self.run_tool()
        self.assertEqual(len(res["refused_symlinks"]), 2)
        self.assertEqual(res["coverage"], "PARTIAL")
        self.assertEqual(self.item(res, "fingerprinting_bundled")["status"], "ok")

    def test_archive_cap_and_time_budget_are_partial(self):
        self.mac_app("Claude.app", "1.0", {"a.js": b"x" * 3000000, "b.js": b"cdn.sift.com"})
        res = self.run_tool(extra=["--max-archive-mb", "1"])
        self.assertEqual(res["coverage"], "PARTIAL")
        self.assertTrue(any("over 1 MB" in t for t in res["truncated"]))
        res = self.run_tool(extra=["--budget", "0"])
        self.assertEqual(res["coverage"], "PARTIAL")
        self.assertTrue(any("time budget" in t for t in res["truncated"]))

    def test_umber_finch_file_is_medium_and_version_noted(self):
        self.mac_app("Claude.app", "20.3155.1", {"x.js": b"ok"}, extra={"Contents/Resources/umber-finch.bin": b"\x00\x01"})
        res = self.run_tool()
        a = self.item(res, "fingerprinting_activity")
        self.assertEqual((a["status"], a["severity"], a["apps"]), ("finding", "MEDIUM", ["Claude Desktop"]))
        self.assertIn("umber-finch.bin", a["detail"])
        self.assertIn("A local scan cannot prove what was sent or kept", a["detail"])
        self.mac_app("Jan.app", "20.3155.1", {"x.js": b"ok"})
        res2 = self.run_tool()
        self.assertEqual(self.item(res2, "fingerprinting_activity")["apps"], ["Claude Desktop"])  # the version range is app-specific

    def test_version_only_is_static_info(self):
        self.mac_app("Claude.app", "20.3155.1", {"x.js": b"ok"})
        res = self.run_tool()
        self.assertEqual(self.item(res, "fingerprinting_activity")["status"], "ok")
        b = self.item(res, "fingerprinting_bundled")
        self.assertEqual(b["severity"], "INFO")
        self.assertIn("version 20.3155.1", b["detail"])


class HttpCache(Fixture):
    def test_beacon_key_only_never_query_or_body(self):
        ud = self.user_data("Claude")
        cdir = os.path.join(ud, "Cache", "Cache_Data")
        write_cache_entry(cdir, "https://s-cdn.anthropic.com/images/123.gif?t=SECRET_TITLE&ui=USERID",
                          body=b"SECRET_BODY https://s-cdn.anthropic.com/js/x.js?q=SECRET_BODY", mtime=1798765200)
        write_cache_entry(cdir, "https://s-cdn.anthropic.com/js/s-122.js", key_prefix="1/0/_dk_https://claude.ai https://claude.ai ",
                          mtime=1798700000)
        write_cache_entry(cdir, "https://claude.ai/api/organizations/USERID/chat?SECRET_TITLE=1")
        open(os.path.join(cdir, "index"), "wb").write(b"\0" * 8)
        self.mac_app("Claude.app", "20.12914.0", {"x.js": b"s-cdn.anthropic.com"})
        res = self.run_tool()
        a = self.item(res, "fingerprinting_activity")
        self.assertEqual((a["status"], a["severity"]), ("finding", "MEDIUM"))
        self.assertIn("requests to Sift (fraud-detection service) found in Claude Desktop's HTTP cache: 2 entries", a["detail"])
        self.assertIn("latest 2027-01-01", a["detail"])  # newest of the two entries
        hits = {(h["host"], h["path_class"]): h["entries"] for h in res["cache_hits"]["Claude Desktop"]}
        self.assertEqual(hits, {("s-cdn.anthropic.com", "/images/"): 1, ("s-cdn.anthropic.com", "/js/"): 1})
        self.assertEqual(res["http_caches"][0]["parsed"], 3)
        rep = self.report(res)
        self.assertIn("| P5-030 | P5 | MEDIUM |", rep)
        for blob in (self.raw, rep):
            for s in SECRETS:
                self.assertNotIn(s, blob)
            self.assertNotIn("123.gif", blob)
            self.assertNotIn("s-122.js", blob)
        self.assertNotIn("?", json.dumps(res["cache_hits"]))
        self.assertNotIn("?", a["detail"])

    def test_bad_header_entries_are_skipped_and_reported(self):
        ud = self.user_data("Claude")
        cdir = os.path.join(ud, "Cache", "Cache_Data")
        write_cache_entry(cdir, "https://s-cdn.anthropic.com/images/1.gif", bad_hash=True)
        p = write_cache_entry(cdir, "https://s-cdn.anthropic.com/s.js")
        b = bytearray(open(p, "rb").read())
        b[8:12] = struct.pack("<I", 9)  # unknown version
        open(p, "wb").write(bytes(b))
        self.mac_app("Claude.app", "1.0", {"x.js": b"ok"})
        res = self.run_tool()
        self.assertEqual(self.item(res, "fingerprinting_activity")["status"], "ok")
        self.assertEqual(res["coverage"], "PARTIAL")
        self.assertTrue(any("unknown header" in g for g in res["gaps"]))

    def test_blockfile_cache_is_not_checked(self):
        cdir = os.path.join(self.user_data("Cursor", "linux"), "Cache", "Cache_Data")
        os.makedirs(cdir)
        for n in ("index", "data_0", "data_1"):
            open(os.path.join(cdir, n), "wb").write(b"\0")
        os.makedirs(os.path.join(self.sysroot, "usr", "share", "cursor"))
        res = self.run_tool(plat="linux")
        self.assertTrue(any("blockfile" in g for g in res["gaps"]))
        self.assertEqual(res["coverage"], "PARTIAL")

    def test_superfasthash_and_entry_name_shape(self):
        self.assertEqual(tel.superfasthash(b""), 0)
        k = b"1/0/https://example.com/a"
        self.assertEqual(len(tel.simple_entry_name(k)), 16)
        self.assertEqual(tel.simple_entry_name(k), hashlib.sha1(k).digest()[:8][::-1].hex())
        for n in range(1, 9):  # every remainder branch is exercised and stays 32-bit
            self.assertLess(tel.superfasthash(b"\xff" * n), 2 ** 32)


class LeftoversTelemetryOptouts(Fixture):
    def test_leftover_user_data_without_app_is_info(self):
        self.user_data("Claude")
        res = self.run_tool()
        lo = self.item(res, "leftovers")
        self.assertEqual((lo["status"], lo["severity"], lo["apps"]), ("finding", "INFO", ["Claude Desktop"]))
        self.assertIn("leftover data from Claude Desktop", lo["detail"])
        self.mac_app("Claude.app", "1.0", {"x.js": b"ok"})
        self.assertEqual(self.item(self.run_tool(), "leftovers")["status"], "ok")

    def test_product_telemetry_one_aggregated_info_never_top(self):
        self.mac_app("Visual Studio Code.app", "1.99", {"a.js": b"https://o1.ingest.sentry.io/2", "b.js": b"api2.amplitude.com"})
        self.mac_app("Cursor.app", "1.0", {"a.js": b"https://us.i.posthog.com"})
        res = self.run_tool()
        p = [i for i in res["items"] if i["check"] == "product_telemetry"]
        self.assertEqual(len(p), 1)
        self.assertEqual((p[0]["severity"], sorted(p[0]["apps"])), ("INFO", ["Cursor", "Visual Studio Code"]))
        self.assertIn("Amplitude, Sentry", p[0]["detail"])
        o = self.item(res, "telemetry_optouts")
        self.assertEqual(o["status"], "finding")
        self.assertIn("an app opt-out may not stop an anti-fraud SDK", o["detail"])
        rep = self.report(res)
        self.assertEqual(rep.count("| P5-032 |"), 1)
        top = rep.split("## Findings: 1.")[0]
        self.assertNotIn("P5-03", top)
        # VS Code-family opt-out set: closes for those apps
        for ud in ("Code", "Cursor"):
            d = os.path.join(self.home, "Library", "Application Support", ud, "User")
            os.makedirs(d)
            open(os.path.join(d, "settings.json"), "w").write('{\n  // comment\n  "telemetry.telemetryLevel": "off",\n}')
        self.assertEqual(self.item(self.run_tool(), "telemetry_optouts")["status"], "ok")

    def test_cli_package_dir_and_claude_code_optout(self):
        pkg = os.path.join(self.td, "lib", "node_modules", "@anthropic-ai", "claude-code")
        os.makedirs(pkg)
        open(os.path.join(pkg, "package.json"), "w").write('{"version": "2.1.0"}')
        open(os.path.join(pkg, "cli.js"), "w").write("#!/usr/bin/env node\nfetch('https://api.statsig.com/v1')")
        os.chmod(os.path.join(pkg, "cli.js"), 0o755)
        os.symlink(os.path.join(pkg, "cli.js"), os.path.join(self.bin, "claude"))
        res = self.run_tool(plat="linux")
        t = next(t for t in res["targets"] if t["kind"] == "cli")
        self.assertEqual((t["name"], t["version"]), ("claude", "2.1.0"))
        self.assertIn("statsig", t["markers"])
        self.assertIn("Claude Code", self.item(res, "telemetry_optouts")["detail"])
        os.makedirs(os.path.join(self.home, ".claude"))
        json.dump({"env": {"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}}, open(os.path.join(self.home, ".claude", "settings.json"), "w"))
        self.assertEqual(self.item(self.run_tool(plat="linux"), "telemetry_optouts")["status"], "ok")

    def test_ai_extensions_are_scanned(self):
        ext = os.path.join(self.home, ".vscode", "extensions", "anthropic.claude-code-2.1.0")
        os.makedirs(ext)
        open(os.path.join(ext, "extension.js"), "w").write("featuregates.org")
        other = os.path.join(self.home, ".vscode", "extensions", "ms-python.python-1.0")
        os.makedirs(other)
        open(os.path.join(other, "x.js"), "w").write("cdn.sift.com")
        res = self.run_tool(plat="linux")
        names = [t["name"] for t in res["targets"] if t["kind"] == "extension"]
        self.assertEqual(names, ["anthropic.claude-code"])
        self.assertEqual(self.item(res, "fingerprinting_bundled")["status"], "ok")


class CatalogLock(Fixture):
    # Removing or weakening one of these markers must fail the suite.
    REQUIRED = {
        "sift-anthropic-cdn-cache": "cache", "sift-anthropic-cdn-bundle": "bundle", "sift-generic-domains": "bundle",
        "umber-finch-file": "file", "umber-finch-bundle": "bundle", "fingerprintjs-bundle": "bundle",
    }

    def test_required_markers_present_with_sources(self):
        cat = tel.load_catalog(CATALOG)
        by = {m["id"]: m for m in cat["markers"]}
        for mid in self.REQUIRED:
            self.assertIn(mid, by)
            self.assertEqual(by[mid]["tier"], "device_fingerprinting")
        for m in cat["markers"]:
            self.assertTrue(m["source"].startswith("https://"), m["id"])
            self.assertTrue(m["verified_date"])
        need = {"sift-anthropic-cdn-cache": ["s-cdn.anthropic.com/images/", "s-cdn.anthropic.com/s.js", "s-cdn.anthropic.com/js/"],
                "sift-anthropic-cdn-bundle": ["s-cdn.anthropic.com"], "umber-finch-file": ["umber-finch.bin"],
                "umber-finch-bundle": ["umberFinchNow"], "fingerprintjs-bundle": ["fingerprintjs"],
                "sift-generic-domains": ["cdn.sift.com", "hexagon-analytics.com"]}
        for mid, pats in need.items():
            for p in pats:
                self.assertIn(p, by[mid]["patterns"], mid)
        self.assertTrue(by["fingerprintjs-bundle"].get("case_insensitive"))
        self.assertEqual(by["umber-finch-version"]["patterns"], [{"app": "Claude Desktop", "versions": ["20.3155.1"]}])
        self.assertEqual(by["sift-anthropic-cdn-cache"]["source"], "https://github.com/DavidBellamy/claude-sift-beacon-evidence")
        self.assertEqual(by["umber-finch-file"]["source"], "https://symbolic.software/blog/2026-12-29-umber-finch/")
        # Glistening Summit: candidate only, never an active marker
        allp = json.dumps(cat["markers"])
        for p in ("glistening", "SendBrowserReport", "device_check_token"):
            self.assertNotIn(p, allp)
        cand = {c["id"]: c for c in cat["unverified_candidates"]}["glistening-summit"]
        self.assertEqual(cand["patterns"], ["cai_glistening_summit", "SendBrowserReport", "device_check_token"])
        for k in ("claimed_by", "date_added", "reason_not_verified"):
            self.assertTrue(cand[k])

    def test_each_required_marker_produces_its_finding(self):
        bundle = {"sift-anthropic-cdn-bundle": b"https://s-cdn.anthropic.com/x", "sift-generic-domains": b"cdn.sift.com/s.js",
                  "umber-finch-bundle": b"umberFinchNow()", "fingerprintjs-bundle": b"fingerprintjs2"}
        for mid, kind in self.REQUIRED.items():
            with self.subTest(marker=mid):
                shutil.rmtree(self.td, ignore_errors=True)
                self.setUp()
                if kind == "bundle":
                    self.mac_app("Claude.app", "1.0", {"m.js": bundle[mid]})
                    res = self.run_tool()
                    i = self.item(res, "fingerprinting_bundled")
                    self.assertEqual((i["status"], i["severity"]), ("finding", "INFO"))
                    t = next(t for t in res["targets"] if t["name"] == "Claude Desktop")
                    self.assertIn(mid, t["markers"])
                elif kind == "file":
                    self.mac_app("Claude.app", "1.0", {"m.js": b"ok"}, extra={"Contents/Resources/umber-finch.bin": b"x"})
                    i = self.item(self.run_tool(), "fingerprinting_activity")
                    self.assertEqual((i["status"], i["severity"]), ("finding", "MEDIUM"))
                else:
                    self.mac_app("Claude.app", "1.0", {"m.js": b"ok"})
                    cdir = os.path.join(self.user_data("Claude"), "Cache", "Cache_Data")
                    for u in ("https://s-cdn.anthropic.com/images/9.gif", "https://s-cdn.anthropic.com/s.js", "https://s-cdn.anthropic.com/js/s-1.js"):
                        write_cache_entry(cdir, u)
                    i = self.item(self.run_tool(), "fingerprinting_activity")
                    self.assertEqual((i["status"], i["severity"]), ("finding", "MEDIUM"))
                    self.assertIn("3 entries", i["detail"])

    def test_unverified_candidate_recorded_not_a_finding(self):
        self.mac_app("Claude.app", "1.0", {"w.js": b"cai_glistening_summit SendBrowserReport"})
        res = self.run_tool()
        seen = {c["id"]: c for c in res["unverified_candidates_seen"]}
        self.assertEqual(seen["glistening-summit"]["label"], "unverified candidate, not a finding")
        self.assertEqual(seen["glistening-summit"]["count"], 1)
        self.assertIn("w.js", seen["glistening-summit"]["where"][0])
        for c in ("fingerprinting_activity", "fingerprinting_bundled", "product_telemetry"):
            self.assertEqual(self.item(res, c)["status"], "ok")
        self.assertNotIn("glistening", self.report(res).lower())

    def test_unreadable_catalog_is_not_checked(self):
        bad = os.path.join(self.td, "bad.json")
        open(bad, "w").write("{")
        res = self.run_tool(extra=["--catalog", bad])
        self.assertEqual(res["coverage"], "NOT_CHECKED")


class Wiring(Fixture):
    def test_step_evidence_coverage_and_recipes(self):
        self.assertIn("p5-app-telemetry.py --out ./audit/evidence/P5-app-telemetry.json", steps.FIXED_STEPS["P5"])
        self.assertIn("P5-app-telemetry.json", br.EXPECTED_EVIDENCE)
        ev = os.path.join(self.td, "audit", "evidence")
        os.makedirs(ev)
        for covv, want in (("COMPLETE", "COMPLETE"), ("PARTIAL", "PARTIAL"), ("NOT_CHECKED", "NOT_CHECKED")):
            json.dump({"coverage": covv, "items": []}, open(os.path.join(ev, "P5-app-telemetry.json"), "w"))
            res = cov.compute(os.path.join(self.td, "audit"), MAP, "macos")
            row = next(c for a in res["areas"] for c in a["checks"] if c["id"] == "2.app_telemetry")
            self.assertEqual(row["status"], want)
            self.assertIn("cannot prove what was sent", row["limit"])
        reg = fl.load_recipes()
        self.assertEqual(reg["by_rule"]["fingerprinting_activity"], "ai-fingerprinting-egress-block")
        self.assertEqual(reg["by_rule"]["product_telemetry"], "ai-telemetry-optout")
        self.assertEqual(reg["by_rule"]["telemetry_optout_missing"], "ai-telemetry-optout")
        self.assertEqual(reg["by_rule"]["ai_app_leftover"], "ai-app-leftovers")
        self.assertNotIn("fingerprinting_bundled", reg["by_rule"])
        self.assertIn("may break sign-in", json.dumps(reg["by_id"]["ai-fingerprinting-egress-block"]))
        self.assertEqual(fl.row_rules({"row": "P5-030", "evidence_text": "x"}, ev)[0], ["fingerprinting_activity"])
        # closure: fresh evidence with no activity and a complete scan closes; a PARTIAL scan does not
        pred = reg["by_id"]["ai-fingerprinting-egress-block"]["verify"]["predicate"]
        for covv, items, want in (("COMPLETE", [{"check": "fingerprinting_activity", "status": "ok"}], True),
                                  ("PARTIAL", [{"check": "fingerprinting_activity", "status": "ok"}], False),
                                  ("COMPLETE", [{"check": "fingerprinting_activity", "status": "finding"}], False)):
            json.dump({"coverage": covv, "items": items}, open(os.path.join(ev, "P5-app-telemetry.json"), "w"))
            self.assertEqual(fl.eval_predicate(pred, ev, {}, {})[0], want)

    def test_fix_done_closes_leftovers_end_to_end(self):
        ud = self.user_data("Claude")
        work = os.path.join(self.td, "work")
        audit = os.path.join(work, "audit")
        os.makedirs(os.path.join(audit, "evidence"))
        res = self.run_tool()
        json.dump(res, open(os.path.join(audit, "evidence", "P5-app-telemetry.json"), "w"))
        subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "build-report.py"), "--audit-dir", audit, "--host", "f",
                        "--coverage-map", MAP, "--out", os.path.join(audit, "REPORT.md")], check=True, capture_output=True)
        reg = fl.load_recipes()
        fl.do_import(audit, reg, report=True)
        findings, _ = fl.Ledger(audit).state()
        fid = next(k for k, f in findings.items() if f.get("recipe") == "ai-app-leftovers")
        shutil.rmtree(ud)
        # the verify re-runs the tool; point it at the fixture home through a wrapper tool dir
        tdir = os.path.join(self.td, "tools")
        os.makedirs(tdir)
        shutil.copy(os.path.join(TOOLS, "telemetry-markers.json"), tdir)
        src = open(os.path.join(TOOLS, "p5-app-telemetry.py")).read()
        open(os.path.join(tdir, "p5-app-telemetry.py"), "w").write(src.replace(
            'ap.add_argument("--home", default=""', f'ap.add_argument("--home", default={self.home!r}').replace(
            'ap.add_argument("--cli-path", default=None', f'ap.add_argument("--cli-path", default={self.bin!r}').replace(
            'ap.add_argument("--root", default=os.environ.get("OD_SYSTEM_ROOT", "")', f'ap.add_argument("--root", default={self.sysroot!r}').replace(
            'ap.add_argument("--platform", default=""', 'ap.add_argument("--platform", default="macos"'))
        ctx = {"workdir": work, "audit": audit, "tools_dir": tdir, "bin_dir": "", "timeout": 60}
        self.assertEqual(fl.cmd_done(ctx, reg, fid)["status"], "CLOSED")


class ReviewFixes(Fixture):
    def test_unpacked_entry_with_dotdot_never_leaves_the_unpacked_folder(self):
        app = os.path.join(self.sysroot, "Applications", "Claude.app")
        os.makedirs(os.path.join(app, "Contents", "Resources"))
        make_asar(os.path.join(app, "Contents", "Resources", "app.asar"),
                  {"../../../../outside/x.js": b"var u='https://s-cdn.anthropic.com/s.js'"}, unpacked={"../../../../outside/x.js"})
        self.assertTrue(os.path.isfile(os.path.join(self.sysroot, "Applications", "outside", "x.js")))
        res = self.run_tool()
        t = next(t for t in res["targets"] if t["name"] == "Claude Desktop")
        self.assertNotIn("sift-anthropic-cdn-bundle", t["markers"])
        self.assertTrue(any("outside" in r for r in res["refused_symlinks"]), res["refused_symlinks"])
        self.assertEqual(res["coverage"], "PARTIAL")

    def test_single_cache_entry_is_singular(self):
        ud = self.user_data("Claude")
        write_cache_entry(os.path.join(ud, "Cache", "Cache_Data"), "https://s-cdn.anthropic.com/js/s-122.js", mtime=1798700000)
        self.mac_app("Claude.app", "20.12914.0", {"x.js": b"hello"})
        a = self.item(self.run_tool(), "fingerprinting_activity")
        self.assertIn("HTTP cache: 1 entry, latest", a["detail"])

    def test_large_single_file_cli_is_read_whole_not_partial(self):
        f = os.path.join(self.bin, "codex")
        with open(f, "wb") as fh:
            fh.write(b"\x7fELF" + b"\0" * (3 << 20) + b"api.statsig.com")
        os.chmod(f, 0o755)
        res = self.run_tool(plat="linux", extra=["--max-archive-mb", "1"])
        t = next(t for t in res["targets"] if t["kind"] == "cli")
        self.assertIn("statsig", t["markers"])
        self.assertNotEqual(t["status"], "partial")
        self.assertFalse(any("codex" in x for x in res.get("truncated", [])))

    def test_only_activity_closure_requires_a_complete_scan(self):
        recipes = json.load(open(os.path.join(TOOLS, "fix_recipes.json")))
        found = {}
        def walk(o):
            if isinstance(o, dict):
                if o.get("tool") == "p5-app-telemetry.py":
                    of = o["predicate"]["of"]
                    chk = next(x for x in of if x["op"] == "items_status")["checks"][0]
                    found[chk] = next(x for x in of if x["op"] == "json_path_in")["values"]
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(recipes)
        self.assertEqual(found["fingerprinting_activity"], ["COMPLETE"])
        self.assertEqual(sorted(found["telemetry_optouts"]), ["COMPLETE", "PARTIAL"])
        self.assertEqual(sorted(found["leftovers"]), ["COMPLETE", "PARTIAL"])


class Wording(unittest.TestCase):
    CHANGED = ["tools/p5-app-telemetry.py", "tools/telemetry-markers.json", "tools/build-report.py", "tools/fix_recipes.json",
               "tools/fixloop.py", "tools/pass1_steps.py", "coverage.yaml", "agent-guide.md", "human-guide.md", "README.md",
               "skills/open-defense/SKILL.md", "tests/test_p5_app_telemetry.py"]

    def test_no_loaded_words_and_no_em_dash(self):
        banned = "spy" + "ware"
        for rel in self.CHANGED:
            txt = open(os.path.join(ROOT, rel), encoding="utf-8").read()
            self.assertNotIn(banned, txt.lower(), rel)
        for rel in ("tools/p5-app-telemetry.py", "tools/telemetry-markers.json", "tests/test_p5_app_telemetry.py"):
            self.assertNotIn(chr(0x2014), open(os.path.join(ROOT, rel), encoding="utf-8").read(), rel)


if __name__ == "__main__":
    unittest.main()
