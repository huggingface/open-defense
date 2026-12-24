#!/usr/bin/env python3
"""Generate ephemeral synthetic P9 fixtures under ./audit/raw/fixtures.

Creates random fake tokens (zero real credentials in git) and two small unsafe
code files so P9 verifies both Gitleaks and Semgrep CE end-to-end.
"""
import os
import secrets
import string
import sys

os.umask(0o077)
out_dir = sys.argv[1] if len(sys.argv) > 1 else "./audit/raw/fixtures"
os.makedirs(out_dir, mode=0o700, exist_ok=True)

alnum = string.ascii_letters + string.digits
fake_gh = "ghp_" + "".join(secrets.choice(alnum) for _ in range(36))
# AWS key ids are base32 ([A-Z2-7]); digits 0, 1, 8, 9 make Gitleaks ignore the fixture and P9 fail at random
fake_aws = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))

with open(os.path.join(out_dir, "fake.env"), "w") as f:
    f.write(f"GITHUB_TOKEN={fake_gh}\nAWS_ACCESS_KEY_ID={fake_aws}\n")

with open(os.path.join(out_dir, "unsafe.py"), "w") as f:
    f.write("import subprocess, yaml\n")
    f.write("def run(x):\n    subprocess.run(x, shell=True)\n    return yaml.load(x)\n")

with open(os.path.join(out_dir, "unsafe.js"), "w") as f:
    f.write("const cp = require('child_process');\nfunction f(x) { cp.exec(x); return eval(x); }\n")

print(f"SYNTHETIC_FIXTURES_CREATED dir={out_dir} files=3")
