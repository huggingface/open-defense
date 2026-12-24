"""P2.5: secrets inside agent/IDE SQLite stores (including a not-yet-checkpointed WAL) and local
settings files are found, reported by original path, and never printed."""
import os
import random
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
GITLEAKS = os.environ.get("GITLEAKS") or shutil.which("gitleaks")


def fake_token():
    # generated at run time so the repository never contains a token-shaped string
    return "ghp_" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(36))


@unittest.skipUnless(GITLEAKS and os.path.exists(GITLEAKS), "needs gitleaks (set $GITLEAKS)")
class P2AgentStores(unittest.TestCase):
    def test_sqlite_wal_and_settings_local(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as work:
            tok_db, tok_settings = fake_token(), fake_token()
            db_dir = os.path.join(home, ".config", "Cursor", "User", "globalStorage")
            os.makedirs(db_dir)
            db = os.path.join(db_dir, "state.vscdb")
            con = sqlite3.connect(db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE ItemTable (key TEXT, value BLOB)")
            con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("chat", f"export GITHUB_TOKEN={tok_db}".encode()))
            con.commit()  # data stays in state.vscdb-wal (no checkpoint), connection kept open
            proj = os.path.join(home, "src", "app", ".claude")
            os.makedirs(proj)
            with open(os.path.join(proj, "settings.local.json"), "w") as f:
                f.write('{"env": {"GITHUB_TOKEN": "%s"}}\n' % tok_settings)
            os.makedirs(os.path.join(work, "audit", "raw"))
            open(os.path.join(work, "audit", "projects.txt"), "w").close()
            env = {**os.environ, "HOME": home, "GITLEAKS": GITLEAKS, "SCOPE_DIRS": ""}
            col = subprocess.run([os.path.join(TOOLS, "p2-collect.sh")], cwd=work, env=env, capture_output=True, text=True)
            par = subprocess.run([sys.executable, "-B", os.path.join(TOOLS, "p2-parse.py")], cwd=work, env=env,
                                 capture_output=True, text=True)
            con.close()
            summary = open(os.path.join(work, "audit", "evidence", "P2-secrets-summary.tsv")).read()
            for out in (col.stdout, col.stderr, par.stdout, par.stderr, summary):
                self.assertNotIn(tok_db, out)
                self.assertNotIn(tok_settings, out)
            self.assertIn("state.vscdb [sqlite dump]", summary)
            self.assertIn("settings.local.json", summary)
            self.assertEqual(par.returncode, 0, open(os.path.join(work, "audit", "evidence", "P2-aggregate.txt")).read())


if __name__ == "__main__":
    unittest.main()
