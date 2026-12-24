#!/usr/bin/env python3
"""P8 CI/CD Workflow & Trusted Publishing Auditor (Offline, Read-Only, Stdlib Only):
Scans .github/workflows/*.{yml,yaml} across repositories for:
1. Unpinned third-party actions (uses: not pinned to 40-char commit SHA).
2. Missing top-level permissions: block or overly broad write-all permissions.
3. Dangerous pull_request_target trigger (especially with PR head checkout).
4. Script injection via untrusted ${{ github.event.* }} expressions inside run: steps.
5. Legacy static publish tokens in ~/.npmrc or ~/.pypirc (presence metadata only, never values)
   and emits a Trusted Publishing (OIDC) migration checklist.
"""
import argparse
import datetime
import json
import os
import re
import sys

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA40_RE = re.compile(r"@[0-9a-fA-F]{40}$")
PERMS_TOP_RE = re.compile(r"^permissions\s*:", re.M)
PERMS_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.M)
PRT_RE = re.compile(r"\bpull_request_target\b")
PR_HEAD_CHECKOUT_RE = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|pull_request\.head\.ref|discussion\.title|discussion\.body))\s*\}\}"
)
UNTRUSTED_TRIGGER_RE = re.compile(
    r"\b(issues|issue_comment|pull_request_target|pull_request_review|pull_request_review_comment|discussion|discussion_comment)\b"
)
AI_BOT_RE = re.compile(
    r"\b(claude-code|anthropics/claude|openai/codex|codex-action|cline|cursor-agent|copilot-swe|gemini-cli|ai-review|llm-agent)\b",
    re.I,
)
WRITE_OR_SECRET_RE = re.compile(
    r"(permissions\s*:\s*write-all|(?:contents|packages|id-token|actions|pull-requests)\s*:\s*write|\bsecrets\.[A-Za-z0-9_]+)",
    re.I,
)
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
SECURITY_SCANNER_RE = re.compile(
    r"^(?:aquasecurity/trivy|snyk/actions|checkmarx/|returntocorp/semgrep|semgrep/|gitleaks/gitleaks-action|github/codeql-action|anchore/scan-action|anchore/sbom-action|sonarsource/|bridgecrewio/checkov)",
    re.I,
)


def audit_workflow(path):
    findings = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        text = f.read()
    lines = text.splitlines()

    if not PERMS_TOP_RE.search(text):
        findings.append({"file": path, "line": 1, "rule": "missing_top_level_permissions", "severity": "MEDIUM", "detail": "No top-level permissions: block (defaults may grant broad write access)"})
    if PERMS_WRITE_ALL_RE.search(text):
        findings.append({"file": path, "line": 1, "rule": "permissions_write_all", "severity": "HIGH", "detail": "Workflow declares permissions: write-all"})

    has_prt = bool(PRT_RE.search(text))
    if has_prt:
        sev = "CRITICAL" if PR_HEAD_CHECKOUT_RE.search(text) else "HIGH"
        findings.append(
            {
                "file": path,
                "line": 1,
                "rule": "pull_request_target",
                "severity": sev,
                "detail": "pull_request_target runs with write/secret privileges" + (" and checks out PR head ref!" if sev == "CRITICAL" else ""),
            }
        )

    if UNTRUSTED_TRIGGER_RE.search(text) and AI_BOT_RE.search(text) and (not PERMS_TOP_RE.search(text) or WRITE_OR_SECRET_RE.search(text)):
        findings.append(
            {
                "file": path,
                "line": 1,
                "rule": "ci_ai_bot_with_write_or_publish_secrets",
                "severity": "CRITICAL",
                "detail": "Workflow triggered by untrusted external text runs an AI agent/bot while holding write permissions, OIDC id-token: write, or publish secrets",
            }
        )

    in_run = False
    run_indent = 0
    for idx, ln in enumerate(lines, 1):
        m_u = USES_RE.match(ln)
        if m_u:
            ref = m_u.group(1).strip("'\"")
            if ref.startswith("docker://"):
                if not DOCKER_DIGEST_RE.search(ref):
                    findings.append({"file": path, "line": idx, "rule": "unpinned_docker_action", "severity": "HIGH", "detail": f"Docker action not pinned to @sha256 digest: {ref}"})
            elif not ref.startswith("./") and not SHA40_RE.search(ref):
                if SECURITY_SCANNER_RE.search(ref):
                    findings.append({"file": path, "line": idx, "rule": "unpinned_security_scanner", "severity": "CRITICAL", "detail": f"Security scanner action not pinned to 40-char SHA: {ref}"})
                else:
                    findings.append({"file": path, "line": idx, "rule": "unpinned_action", "severity": "HIGH", "detail": f"Action not pinned to 40-char SHA: {ref}"})

        stripped = ln.lstrip()
        indent = len(ln) - len(stripped)
        if re.match(r"^-?\s*run\s*:", stripped):
            in_run = True
            run_indent = indent
            if UNTRUSTED_EXPR_RE.search(ln):
                findings.append({"file": path, "line": idx, "rule": "script_injection_in_run", "severity": "CRITICAL", "detail": "Untrusted github.event.* expression interpolated directly in run:"})
        elif in_run:
            if stripped and indent <= run_indent and not stripped.startswith("#"):
                in_run = False
            elif UNTRUSTED_EXPR_RE.search(ln):
                findings.append({"file": path, "line": idx, "rule": "script_injection_in_run", "severity": "CRITICAL", "detail": "Untrusted github.event.* expression interpolated inside run: block"})
    return findings


def check_legacy_publish_configs(home_dir):
    """Metadata-only check for static npm/PyPI publish tokens (never reads or prints secret values)."""
    legacy = []
    npmrc = os.path.join(home_dir, ".npmrc")
    if os.path.isfile(npmrc):
        with open(npmrc, encoding="utf-8", errors="ignore") as f:
            if re.search(r"_authToken\s*=", f.read()):
                legacy.append({"file": npmrc, "ecosystem": "npm", "severity": "MEDIUM", "recommendation": "Migrate to npm Trusted Publishing (OIDC) and revoke static _authToken"})
    pypirc = os.path.join(home_dir, ".pypirc")
    if os.path.isfile(pypirc):
        with open(pypirc, encoding="utf-8", errors="ignore") as f:
            if re.search(r"^\s*password\s*=", f.read(), re.M):
                legacy.append({"file": pypirc, "ecosystem": "PyPI", "severity": "MEDIUM", "recommendation": "Migrate to PyPI Trusted Publishing (OIDC) and remove static ~/.pypirc token"})
    return legacy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--projects-file", default="", help="Path to ./audit/projects.txt")
    ap.add_argument("--workflows-dir", default="", help="Optional single workflows directory to audit directly")
    ap.add_argument("--home", default=os.path.expanduser("~"), help="Home directory for .npmrc/.pypirc metadata check")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    os.umask(0o077)
    wf_files = []
    if args.workflows_dir and os.path.isdir(args.workflows_dir):
        for fn in sorted(os.listdir(args.workflows_dir)):
            if fn.endswith((".yml", ".yaml")):
                wf_files.append(os.path.join(args.workflows_dir, fn))
    if args.projects_file and os.path.isfile(args.projects_file):
        with open(args.projects_file, encoding="utf-8", errors="ignore") as f:
            for proj in [ln.strip() for ln in f if ln.strip()]:
                wdir = os.path.join(proj, ".github", "workflows")
                if os.path.isdir(wdir):
                    for fn in sorted(os.listdir(wdir)):
                        if fn.endswith((".yml", ".yaml")):
                            wf_files.append(os.path.join(wdir, fn))

    findings = []
    for wf in wf_files:
        findings.extend(audit_workflow(wf))

    legacy_tokens = check_legacy_publish_configs(args.home)
    report = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workflows_scanned": len(wf_files),
        "finding_count": len(findings),
        "legacy_publish_token_count": len(legacy_tokens),
        "findings": findings,
        "legacy_publish_configs": legacy_tokens,
        "trusted_publishing_checklist": [
            "PyPI: configure Trusted Publisher (GitHub Actions OIDC) in PyPI project settings; remove static ~/.pypirc tokens.",
            "npm: enable Trusted Publishing / provenance with id-token: write in release workflow only; revoke long-lived _authToken.",
        ],
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(json.dumps({"workflows_scanned": len(wf_files), "findings": len(findings), "legacy_publish_tokens": len(legacy_tokens)}))


if __name__ == "__main__":
    main()
