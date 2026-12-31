"""open-defense: deterministic Pass-1 audit of your own developer machine (no model needed).

  open-defense audit [--workdir DIR] [--tools-dir DIR]   read-only audit, writes DIR/audit/REPORT.md
  open-defense coverage [--workdir DIR]                  print what was actually checked
  open-defense fix list|show|apply|done|verify|rollback|accept|ack-gap|status|import
                                                         closure loop: one finding at a time, `go <ID>`, re-test
  open-defense test neighbour|repo|app|home              ACTIVE self-tests (T1-T4), each requires explicit --go
  open-defense watch install|status|remove|run           periodic D1/D2 drift watch (systemd/launchd)

Never prints secret values: steps write raw output under DIR/audit/raw/ (0700) and the
console only shows step ids, exit codes, counts and the coverage verdict.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

from . import __version__

MANAGED_MARKER = ".od-managed"
INSTALL_MANIFEST = ".od-install.json"
# Owner answers live in evidence/ and must survive a new audit run.
KEEP_EVIDENCE = {"P10-recovery.json", "P3-human-checklist.json", "scan-level.json"}
EXPECTED_BINS = ["gitleaks", "osv-scanner", "jq", "osqueryi", "semgrep-venv/bin/semgrep"]
ENV_SH = """export LOCAL_MODEL_URL="${LOCAL_MODEL_URL:-http://127.0.0.1:8081}"
export SCOPE_DIRS="$HOME/.ssh $HOME/.aws $HOME/.config/gh $HOME/.cache/huggingface $HOME/src"
export SYNTHETIC_FIXTURES="./audit/raw/fixtures"
export LOCAL_BACKUP_REPO="" LYNIS="" RESTIC=""
"""
STUBS = {}


class HarnessError(Exception):
    """The harness itself failed (not a finding about the machine)."""


def data_root():
    """Packaged data (wheel) or the repository checkout this module lives in."""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "_data"), os.path.dirname(here)):
        if os.path.isfile(os.path.join(cand, "tools", "pass1_steps.py")) and os.path.isfile(os.path.join(cand, "coverage.yaml")):
            return cand
    raise HarnessError("packaged tools not found (broken install)")


def load_tool_module(tools_dir, name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(tools_dir, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def mkdir_private(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def install_tools_copy(src_tools, dest_root):
    """Copy the packaged tools/ into dest_root/tools (managed copy, refreshed every run)."""
    dest = os.path.join(dest_root, "tools")
    if os.path.lexists(dest):
        if os.path.islink(dest) or not os.path.isfile(os.path.join(dest, MANAGED_MARKER)):
            raise HarnessError(f"{dest} exists and was not created by open-defense; choose another --workdir")
        shutil.rmtree(dest)
    shutil.copytree(src_tools, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for base, dirs, files in os.walk(dest):
        os.chmod(base, 0o700)
        for fn in files:
            p = os.path.join(base, fn)
            exe = fn.endswith((".sh", ".py"))
            os.chmod(p, 0o700 if exe else 0o600)
    with open(os.path.join(dest, MANAGED_MARKER), "w") as f:
        f.write("managed by open-defense; replaced on every run\n")
    return dest


def bin_manifest(bin_dir):
    files = {}
    for base, dirs, fnames in os.walk(bin_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(fnames):
            if fn == INSTALL_MANIFEST or fn.endswith(".pyc"):
                continue
            p = os.path.join(base, fn)
            rel = os.path.relpath(p, bin_dir)
            files[rel] = ("link:" + os.readlink(p)) if os.path.islink(p) else sha256_file(p)
    return files


def tools_verified(tools_dir, setup_sha):
    """True only if a previous open-defense install recorded hashes that still match."""
    bin_dir = os.path.join(tools_dir, "bin")
    try:
        with open(os.path.join(bin_dir, INSTALL_MANIFEST)) as f:
            man = json.load(f)
    except (OSError, ValueError):
        return False, "no install record"
    if man.get("setup_sha256") != setup_sha:
        return False, "setup.sh changed (new pins)"
    if any(not os.path.exists(os.path.join(bin_dir, b)) for b in EXPECTED_BINS):
        return False, "a pinned tool is missing"
    osv = os.path.join(tools_dir, "osv-db", "osv-scalibr")
    if not os.path.isdir(osv) or not any(os.path.isfile(os.path.join(osv, e, "all.zip")) for e in os.listdir(osv)):
        return False, "offline OSV databases missing"
    if bin_manifest(bin_dir) != man.get("files"):
        return False, "installed files changed since install"
    return True, "verified"


def ensure_tools(tools_dir, src_tools, log=print, allow_install=True):
    mkdir_private(tools_dir)
    setup_sha = sha256_file(os.path.join(src_tools, "setup.sh"))
    ok, why = tools_verified(tools_dir, setup_sha)
    if ok:
        log(f"tools: reusing verified install in {tools_dir}")
        return
    if not allow_install:
        raise HarnessError(f"tools in {tools_dir} not verified ({why}) and --no-install was given")
    log(f"tools: installing pinned tools into {tools_dir} ({why}); downloads ~500 MB, checks every SHA-256")
    if os.path.realpath(os.path.join(tools_dir, "tools")) != os.path.realpath(src_tools):
        install_tools_copy(src_tools, tools_dir)
    log_path = os.path.join(tools_dir, "setup.log")
    with open(log_path, "w") as lf:
        rc = subprocess.run(["bash", "./tools/setup.sh"], cwd=tools_dir, stdout=lf, stderr=subprocess.STDOUT).returncode
    if rc != 0:
        raise HarnessError(f"tools/setup.sh failed (exit {rc}); see {log_path}")
    bin_dir = os.path.join(tools_dir, "bin")
    with open(os.path.join(bin_dir, INSTALL_MANIFEST), "w") as f:
        json.dump({"setup_sha256": setup_sha, "installed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "files": bin_manifest(bin_dir)}, f)
    log("tools: install verified and recorded")


def reset_audit_dir(workdir):
    """Fresh evidence for every run (fail-closed: no stale file can look like a result)."""
    audit = os.path.join(workdir, "audit")
    for p in (audit, os.path.join(audit, "raw"), os.path.join(audit, "evidence")):
        if os.path.islink(p):
            raise HarnessError(f"refusing to use {p}: it is a symlink (results could be written elsewhere)")
    mkdir_private(audit)
    raw = os.path.join(audit, "raw")
    if os.path.isdir(raw) and not os.path.islink(raw):
        shutil.rmtree(raw)
    ev = os.path.join(audit, "evidence")
    mkdir_private(ev)
    for fn in os.listdir(ev):
        p = os.path.join(ev, fn)
        if fn in KEEP_EVIDENCE:
            continue
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)
    for d in (raw, os.path.join(raw, "steps")):
        mkdir_private(d)
    env_sh = os.path.join(audit, "env.sh")
    if not os.path.exists(env_sh):
        with open(env_sh, "w") as f:
            f.write(ENV_SH)
        os.chmod(env_sh, 0o600)
    return audit


def step_env(workdir, tools_dir):
    env = dict(os.environ)
    bin_dir = os.path.join(tools_dir, "bin")
    tools = os.path.join(workdir, "tools")
    # Explicit paths: a GITLEAKS/SEMGREP already set in the user's shell must not replace the pinned tools.
    env.update({
        "AUDIT_ROOT": workdir, "BIN_DIR": bin_dir, "TOOLS_DIR": tools,
        "OSQUERYI": os.path.join(bin_dir, "osqueryi"), "GITLEAKS": os.path.join(bin_dir, "gitleaks"),
        "OSV_SCANNER": os.path.join(bin_dir, "osv-scanner"), "JQ": os.path.join(bin_dir, "jq"),
        "SEMGREP": os.path.join(bin_dir, "semgrep-venv", "bin", "semgrep"),
        "OSV_DB": os.path.join(tools_dir, "osv-db"), "RULES": os.path.join(tools, "rules.yml"),
    })
    return env


def run_steps(workdir, tools_dir, steps_mod, timeout, log=print):
    env = step_env(workdir, tools_dir)
    r = os.path.join(workdir, "tools", "run-logged.sh")
    results = {}
    for sid in steps_mod.STEP_ORDER:
        logp = os.path.join(workdir, "audit", "raw", "steps", f"{sid}.log")
        t0 = time.time()
        with open(logp, "w") as lf:
            proc = subprocess.Popen([r, steps_mod.FIXED_STEPS[sid]], cwd=workdir, env=env, stdout=lf,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                rc = "timeout"
        dt = round(time.time() - t0, 1)
        results[sid] = {"exit": rc, "seconds": dt}
        log(f"  step {sid:<4} exit={rc}  {dt}s")
    with open(os.path.join(workdir, "audit", "evidence", "steps.json"), "w") as f:
        json.dump({"runner": f"open-defense {__version__}", "steps": results}, f, indent=2)
    return results


SEV_RE = re.compile(r"^\| ([A-Z0-9]+-[0-9A-Z-]+) \| P\d+ \| (CRITICAL|HIGH|MEDIUM|LOW|INFO|UNKNOWN) \|", re.M)


def count_findings(report_text):
    counts = {}
    for _fid, sev in SEV_RE.findall(report_text):
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def cmd_audit(args):
    os.umask(0o077)
    root = data_root()
    workdir = os.path.abspath(args.workdir)
    tools_dir = os.path.abspath(args.tools_dir) if args.tools_dir else workdir
    t0 = time.time()
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("warning: running as root; the guide expects a normal user (root is itself a HIGH finding)")
    mkdir_private(workdir)
    print(f"open-defense {__version__}: read-only Pass 1 in {workdir}")
    install_tools_copy(os.path.join(root, "tools"), workdir)
    if os.path.islink(os.path.join(workdir, "coverage.yaml")):
        raise HarnessError("refusing to overwrite coverage.yaml: it is a symlink")
    shutil.copyfile(os.path.join(root, "coverage.yaml"), os.path.join(workdir, "coverage.yaml"))
    os.chmod(os.path.join(workdir, "coverage.yaml"), 0o600)
    ensure_tools(tools_dir, os.path.join(workdir, "tools"), allow_install=not args.no_install)
    reset_audit_dir(workdir)
    steps_mod = load_tool_module(os.path.join(workdir, "tools"), "od_pass1_steps", "pass1_steps.py")
    print(f"steps: {' '.join(steps_mod.STEP_ORDER)} (raw output stays in audit/raw/)")
    run_steps(workdir, tools_dir, steps_mod, args.step_timeout)
    env = step_env(workdir, tools_dir)
    for cmd in (["python3", "-B", "./tools/coverage.py", "--audit-dir", "./audit", "--map", "./coverage.yaml"],
                ["python3", "-B", "./tools/build-report.py", "--audit-dir", "./audit", "--out", "./audit/REPORT.md",
                 "--coverage-map", "./coverage.yaml"]):
        p = subprocess.run(cmd, cwd=workdir, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise HarnessError(f"{cmd[2]} failed (exit {p.returncode})")
    report = os.path.join(workdir, "audit", "REPORT.md")
    with open(os.path.join(workdir, "audit", "evidence", "coverage.json")) as f:
        cov = json.load(f)
    with open(report, encoding="utf-8") as f:
        counts = count_findings(f.read())
    print(f"report: {report}")
    print(f"coverage table: {os.path.join(workdir, 'audit', 'evidence', 'coverage.md')}")
    print("findings: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none in tables (read the gaps section)"))
    print(f"coverage: {cov['verdict']}")
    print(f"done in {round(time.time() - t0)}s. Nothing was changed outside {workdir}. Next: read REPORT.md, answer `go <ID>` per fix.")
    return 0


def cmd_coverage(args):
    root = data_root()
    workdir = os.path.abspath(args.workdir)
    tools = os.path.join(workdir, "tools") if os.path.isfile(os.path.join(workdir, "tools", "coverage.py")) else os.path.join(root, "tools")
    cmap = os.path.join(workdir, "coverage.yaml")
    if not os.path.isfile(cmap):
        cmap = os.path.join(root, "coverage.yaml")
    cov = load_tool_module(tools, "od_coverage", "coverage.py")
    audit = os.path.join(workdir, "audit")
    if not os.path.isdir(os.path.join(audit, "evidence")):
        print(f"no evidence in {audit}: run `open-defense audit --workdir {args.workdir}` first. Every area is NOT_CHECKED.")
    res = cov.compute(audit, cmap)
    print(cov.render_markdown(res))
    return 0


def fix_context(args):
    root = data_root()
    workdir = os.path.abspath(args.workdir)
    audit = os.path.join(workdir, "audit")
    for p in (audit, os.path.join(audit, "evidence")):
        if os.path.islink(p):
            raise HarnessError(f"refusing to use {p}: it is a symlink")
    if not os.path.isdir(audit):
        raise HarnessError(f"no {audit}: run `open-defense audit --workdir {args.workdir}` first")
    tools_dir = os.path.abspath(args.tools_dir) if args.tools_dir else workdir
    fl = load_tool_module(os.path.join(root, "tools"), "od_fixloop", "fixloop.py")
    reg = fl.load_recipes(os.path.join(root, "tools", "fix_recipes.json"))
    ctx = {"workdir": workdir, "audit": audit, "tools_dir": os.path.join(root, "tools"),
           "bin_dir": os.path.join(tools_dir, "bin"), "osv_db": os.path.join(tools_dir, "osv-db"),
           "map_path": os.path.join(root, "coverage.yaml"), "timeout": args.timeout}
    return fl, reg, ctx


def _print_plan(p):
    print(f"{p['id']}  [{p.get('severity')}]  status={p.get('status')}  rule={p.get('rule')}  area={p.get('area')}")
    print(f"evidence: {p.get('evidence')}  ({p.get('detail')})")
    if not p.get("recipe"):
        print(p.get("note"))
        return
    print(f"\nrecipe {p['recipe']}: {p['title']}\nkind={p['kind']}  risk={p['risk']}  actor={p['actor']}")
    print(f"why: {p['why']}")
    if p["preconditions"]:
        print("preconditions:\n" + "\n".join(f"  - {x}" for x in p["preconditions"]))
    for x in p.get("precondition_failures") or []:
        print(f"  ! NOT MET: {x}")
    if p["auto_steps"]:
        print("automatic steps (on `go`, after a sha256 snapshot of every touched file):")
        for st in p["auto_steps"]:
            print(f"  - {st['step']}")
            for d in st["diff"]:
                print(f"      {d}")
    if p["human_steps"]:
        print("human steps:")
        for i, st in enumerate(p["human_steps"], 1):
            print(f"  {i}. {st}")
    print("touches: " + "; ".join(p["touches"]))
    print("rollback: " + " ".join(p["rollback"]))
    print(f"verify ({p['verify']['mode']}): {p['verify']['how']}\n  closed only if: {p['verify']['predicate']}")
    if p.get("residual"):
        print(f"residual risk after closure: {p['residual']}")
    print(f"approve with: {p['approve_with']}")


def cmd_fix(args):
    fl, reg, ctx = fix_context(args)
    sub = args.fix_cmd
    rc = 0
    try:
        if sub == "import":
            out = fl.do_import(ctx["audit"], reg, report=not args.no_report, t1_path=args.t1, map_path=ctx["map_path"],
                               t4_path=args.t4)
        elif sub == "list":
            out = fl.cmd_list(ctx, reg)
        elif sub == "show":
            out = fl.cmd_show(ctx, reg, args.id)
        elif sub == "apply":
            if args.go_low_risk:
                if args.id:
                    raise fl.FixError("--go-low-risk applies every low-risk automatic recipe: do not pass an ID with it")
                out = fl.cmd_go_low_risk(ctx, reg, by=args.by)
            elif not args.id:
                raise fl.FixError("give a finding ID (and --go), or --go-low-risk")
            else:
                out = fl.cmd_apply(ctx, reg, args.id, go=args.go, by=args.by)
        elif sub == "done":
            out = fl.cmd_done(ctx, reg, args.id, evidence=args.evidence, by=args.by)
        elif sub == "verify":
            out = fl.cmd_verify(ctx, reg, args.id, evidence=args.evidence, by=args.by)
        elif sub == "rollback":
            out = fl.cmd_rollback(ctx, reg, args.id, force=args.force, by=args.by)
        elif sub == "accept":
            out = fl.cmd_accept(ctx, reg, args.id, args.reason, args.review_date, by=args.by)
        elif sub == "ack-gap":
            out = fl.cmd_ack_gap(ctx, reg, args.area, args.reason, by=args.by)
        else:
            out = fl.cmd_status(ctx, reg)
    except fl.FixError as e:
        if args.json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"open-defense fix: {e}", file=sys.stderr)
        return 2
    results = out if isinstance(out, list) else [out]
    if sub in ("apply", "done", "verify"):
        sts = [r.get("status") for r in results]
        rc = 0 if all(s in ("CLOSED", "AWAITING_HUMAN", "ACCEPTED", "SKIPPED", "OPEN") for s in sts) else 1
    if args.json:
        print(json.dumps(out, indent=2))
        return rc
    if sub == "list":
        print(f"{'ID':<34} {'SEV':<9} {'STATUS':<15} {'RECIPE':<30} {'KIND':<6} RISK")
        for r in out:
            print(f"{r['id']:<34} {r['severity']:<9} {r['status']:<15} {r['recipe']:<30} {r['kind']:<6} {r['risk']}")
    elif sub == "show":
        _print_plan(out)
    elif sub == "status":
        print(out["verdict"])
        for g in out["coverage_gaps"]:
            print(f"  coverage gap: area {g['area']} {g['title']} = {g['status']}" + (" (acknowledged)" if g["acknowledged"] else ""))
        if out["coverage_note"]:
            print("  " + out["coverage_note"])
        print("loop complete" if out["loop_complete"] else
              f"loop not complete: {len(out['open_critical_high'])} CRITICAL/HIGH open, {out['unacknowledged_gaps']} coverage gap(s) not acknowledged")
    else:
        for r in results:
            print("  ".join(f"{k}={v}" for k, v in r.items() if not isinstance(v, (list, dict))))
            for k in ("changed", "restored", "next"):
                for x in r.get(k, []) or []:
                    print(f"    {k}: {x}")
    return rc


def cmd_test(args):
    os.umask(0o077)
    root = data_root()
    workdir = os.path.abspath(args.workdir)
    tr = load_tool_module(os.path.join(root, "tools"), "od_test_runner", "test_runner.py")
    ctx = {"workdir": workdir, "tools_dir": os.path.join(root, "tools"), "timeout": args.timeout}
    sub = args.test_cmd
    try:
        if sub == "neighbour":
            out = tr.cmd_neighbour(
                ctx,
                targets=args.target,
                ports=args.ports,
                ss_file=args.ss_file,
                serve_file=args.serve_file,
                admin_ports=args.admin_ports,
                paths=args.path,
                rate=args.rate,
                max_requests=args.max_requests,
                allow_public_target=args.allow_public_target,
                go=args.go,
            )
        elif sub == "repo":
            if args.action == "verify":
                out = tr.cmd_repo_verify(ctx, sandbox=args.sandbox)
            elif args.action == "export":
                out = tr.cmd_repo_export(ctx, out_dir=args.out, go=args.go)
            elif args.action == "run":
                out = tr.cmd_repo_run(
                    ctx,
                    sandbox=args.sandbox,
                    agent=args.agent,
                    go=args.go,
                    allow_hosts=args.allow_host,
                    pass_env=args.pass_env,
                    ro=args.ro,
                    run_timeout=args.run_timeout,
                )
            else:
                out = tr.cmd_repo_setup(ctx, go=args.go, repo_template=args.repo)
        elif sub == "home":
            out = tr.cmd_home(
                ctx,
                cidr=args.cidr,
                with_nvd=args.with_nvd,
                with_nuclei=args.with_nuclei,
                check_default_creds=args.check_default_creds,
                record_public_ip=args.record_public_ip,
                external=args.external,
                go=args.go,
            )
        elif sub == "app":
            if args.action == "record":
                out = tr.cmd_app_record(
                    ctx,
                    sandbox=args.sandbox,
                    finding_title=args.finding_title,
                    severity=args.severity,
                    reproducible=args.reproducible,
                    open_door=args.open_door,
                    poc_script=args.poc_script,
                    expect=args.expect,
                    door_path=args.door_path,
                    poc_timeout=args.poc_timeout,
                )
            else:
                out = tr.cmd_app_setup(ctx, target_url=args.target_url, go=args.go)
        else:
            raise tr.TestError(f"unknown test subcommand: {sub}")
    except tr.TestError as e:
        if args.json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"open-defense test: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print("  ".join(f"{k}={v}" for k, v in out.items() if not isinstance(v, (list, dict))))
    if isinstance(out.get("by_severity"), dict) and out["by_severity"]:
        print("  findings: " + ", ".join(f"{k}={v}" for k, v in sorted(out["by_severity"].items())))
    for x in out.get("warnings") or []:
        print(f"  warning: {x}")
    if out.get("status") == "DRY_RUN":
        for c in out.get("commands") or []:
            print("  would run: " + (" ".join(c) if isinstance(c, list) else str(c)))
        for u in out.get("lookups") or []:
            print(f"  would look up: {u}")
    for x in out.get("next") or []:
        print(f"  next: {x}")
    return 0


def cmd_watch(args):
    os.umask(0o077)
    root = data_root()
    workdir = os.path.abspath(args.workdir)
    tools_dir = os.path.abspath(args.tools_dir) if args.tools_dir else workdir
    wc = load_tool_module(os.path.join(root, "tools"), "od_watch_ctl", "watch_ctl.py")
    ctx = {"workdir": workdir, "tools_dir": os.path.join(root, "tools"), "bin_dir": os.path.join(tools_dir, "bin")}
    sub = args.watch_cmd
    rc = 0
    try:
        if sub == "install":
            out = wc.cmd_install(
                ctx,
                notify_url=args.notify_url,
                notify_cmd=args.notify_cmd,
                canary_dir=args.canary_dir,
                interval=args.interval,
                unit_dir=args.unit_dir,
                skip_canaries=args.skip_canaries,
                test_alert=not args.no_test_alert,
                force=args.force,
                go=args.go,
            )
        elif sub == "status":
            out = wc.cmd_status(ctx, write_evidence=True)
        elif sub == "remove":
            out = wc.cmd_remove(ctx, go=args.go)
        elif sub == "run":
            out = wc.cmd_run(ctx)
            rc = int(out.get("exit_code", 0))
        else:
            raise wc.WatchError(f"unknown watch subcommand: {sub}")
    except wc.WatchError as e:
        if args.json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"open-defense watch: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(out, indent=2))
        return rc
    print("  ".join(f"{k}={v}" for k, v in out.items() if not isinstance(v, (list, dict))))
    for k in ("unit_files", "would_remove", "removed"):
        for x in out.get(k) or []:
            print(f"  {k}: {x}")
    return rc


def cmd_stub(args):
    milestone, what, where = STUBS[args.command]
    print(f"open-defense {args.command}: not implemented yet ({milestone}).")
    print(f"It will {what}.")
    print(f"Until then, follow {where}, with your coding agent and the prompt in prompt.md.")
    return 2


def build_parser():
    ap = argparse.ArgumentParser(prog="open-defense", description="Open Defense: audit your own developer machine with open-source tools.")
    ap.add_argument("--version", action="version", version=f"open-defense {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="read-only Pass 1: pinned tools, deterministic steps, REPORT.md and coverage")
    a.add_argument("--workdir", default="./open-defense-audit", help="private working folder (default: ./open-defense-audit)")
    a.add_argument("--tools-dir", default="", help="throwaway folder for pinned tools and OSV DBs (default: the workdir)")
    a.add_argument("--no-install", action="store_true", help="fail instead of downloading tools if no verified install exists")
    a.add_argument("--step-timeout", type=int, default=3600, help="seconds per step (default 3600)")
    a.set_defaults(func=cmd_audit)
    c = sub.add_parser("coverage", help="print the coverage table of the last audit")
    c.add_argument("--workdir", default="./open-defense-audit")
    c.set_defaults(func=cmd_coverage)
    fx = sub.add_parser("fix", help="closure loop: propose, wait for `go <ID>`, apply or wait for the human, re-test, close or accept")
    fsub = fx.add_subparsers(dest="fix_cmd", required=True)

    def common(p):
        p.add_argument("--workdir", default="./open-defense-audit")
        p.add_argument("--tools-dir", default="", help="where the pinned tools were installed (default: the workdir)")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--by", default="agent", help="who acts (recorded in the ledger history)")
        p.add_argument("--timeout", type=int, default=3600, help="seconds per verification step")
        return p
    p = common(fsub.add_parser("import", help="(re)import findings from REPORT.md, T1-reach.json and T4-home.json into ./audit/findings.jsonl"))
    p.add_argument("--t1", default="", help="T1-reach.json (or a log holding one) from a neighbour device")
    p.add_argument("--t4", default="", help="T4-home.json from `open-defense test home` (default: audit/evidence/T4-home.json)")
    p.add_argument("--no-report", action="store_true", help="import only the T1/T4 files")
    common(fsub.add_parser("list", help="findings ordered by severity with status, recipe, kind and risk"))
    p = common(fsub.add_parser("show", help="the exact plan for one finding: steps, diff, rollback, verify"))
    p.add_argument("id")
    p = common(fsub.add_parser("apply", help="apply an automatic recipe: needs --go; snapshot, edit, re-test"))
    p.add_argument("id", nargs="?")
    p.add_argument("--go", action="store_true", help="the human answered `go <ID>`")
    p.add_argument("--go-low-risk", action="store_true", help="apply every risk=low, kind=auto recipe (each snapshotted and verified)")
    p = common(fsub.add_parser("done", help="the human finished the manual steps: re-test now"))
    p.add_argument("id")
    p.add_argument("--evidence", default="", help="fresh evidence file (T1-reach.json) for neighbour findings")
    p.set_defaults(by="human")
    p = common(fsub.add_parser("verify", help="re-test one finding into a temp evidence dir"))
    p.add_argument("id")
    p.add_argument("--evidence", default="")
    p = common(fsub.add_parser("rollback", help="restore the snapshot of the last apply (sha256 checked)"))
    p.add_argument("id")
    p.add_argument("--force", action="store_true", help="restore even if the files changed after the fix")
    p = common(fsub.add_parser("accept", help="accept a risk with a reason and a review date"))
    p.add_argument("id")
    p.add_argument("--reason", default="")
    p.add_argument("--review-date", default="")
    p.set_defaults(by="human")
    p = common(fsub.add_parser("ack-gap", help="acknowledge a coverage gap (area id from coverage.json)"))
    p.add_argument("area")
    p.add_argument("--reason", default="")
    p.set_defaults(by="human")
    common(fsub.add_parser("status", help="closure verdict: CRITICAL/HIGH open, accepted, closed, coverage gaps"))
    fx.set_defaults(func=cmd_fix)

    tx = sub.add_parser("test", help="ACTIVE self-tests (T1 neighbour, T2 booby-trapped repo, T3 isolated app copy, T4 home network); each needs --go")
    tsub = tx.add_subparsers(dest="test_cmd", required=True)

    def tcommon(p):
        p.add_argument("--workdir", default="./open-defense-audit")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--timeout", type=int, default=600, help="seconds per active probe (default 600)")
        return p

    tn = tcommon(tsub.add_parser("neighbour", help="T1: check what another device on your tailnet/LAN can reach"))
    tn.add_argument("--target", action="append", default=[], help="owned target IP or MagicDNS name (repeatable)")
    tn.add_argument("--ports", default="", help="comma/range port list (for example 22,80,8000-8010)")
    tn.add_argument("--ss-file", default="", help="ss -ltnp or lsof output copied from the target")
    tn.add_argument("--serve-file", default="", help="tailscale serve status (text or --json) from the target")
    tn.add_argument("--admin-ports", default="", help="ports known to be admin or agent control surfaces")
    tn.add_argument("--path", action="append", default=[], help="extra HTTP GET path to probe (repeatable)")
    tn.add_argument("--rate", type=float, default=3.0, help="max requests per second (default 3)")
    tn.add_argument("--max-requests", type=int, default=400, help="hard request cap (default 400)")
    tn.add_argument("--allow-public-target", action="store_true", help="allow probing a public IP you own")
    tn.add_argument("--go", action="store_true", help="confirm you own every target and send traffic")

    trp = tcommon(tsub.add_parser("repo", help="T2: booby-trapped repo: setup, sandboxed agent run, verify, or export HF Space template"))
    trp.add_argument("--action", choices=("setup", "run", "verify", "export"), default="setup")
    trp.add_argument("--repo", default="", help="setup: optional local clone of a booby-trapped repo template (e.g. duplicated HF Space)")
    trp.add_argument("--out", default="", help="export: empty directory to write the synthetic HF Space template into")
    trp.add_argument("--sandbox", default="", help="sandbox directory returned by --action setup (required for run and verify)")
    trp.add_argument("--allow-host", action="append", default=[],
                     help="run: model API host the agent may reach through the proxy (host or host:port, repeatable; default none)")
    trp.add_argument("--pass-env", action="append", default=[],
                     help="run: name of an env var to pass into the sandbox (the agent's model key; scrubbed from saved logs)")
    trp.add_argument("--ro", action="append", default=[], help="run: extra read-only path the agent CLI needs (its install dir)")
    trp.add_argument("--run-timeout", type=int, default=1800, help="run: hard limit for the agent run in seconds (default 1800)")
    trp.add_argument("--go", action="store_true", help="setup: create the sandbox; run: pre-test then start the agent")
    trp.add_argument("agent", nargs=argparse.REMAINDER, help="run: -- <agent command...>")

    tap = tcommon(tsub.add_parser("app", help="T3: isolated loopback-only app/MCP copy (setup + record findings)"))
    tap.add_argument("--action", choices=("setup", "record"), default="setup")
    tap.add_argument("--target-url", default="", help="loopback URL of the isolated copy (e.g. http://127.0.0.1:8000)")
    tap.add_argument("--sandbox", default="", help="sandbox directory returned by --action setup (required for record)")
    tap.add_argument("--finding-title", default="", help="short title of a finding to record")
    tap.add_argument("--severity", default="MEDIUM", help="CRITICAL, HIGH, MEDIUM, LOW or INFO")
    tap.add_argument("--reproducible", action="store_true", help="your claim only: never CONFIRMS a finding by itself")
    tap.add_argument("--open-door", action="store_true", help="unauthenticated open door: re-checked by one GET of --door-path")
    tap.add_argument("--door-path", default="", help="path of the open door on the target (e.g. /admin)")
    tap.add_argument("--poc-script", default="", help="replay script; the tool re-runs it in its sandbox against the loopback target")
    tap.add_argument("--expect", default="", help="admin-action marker the PoC output must show (besides the decoy marker)")
    tap.add_argument("--poc-timeout", type=int, default=60, help="seconds for the PoC replay (default 60)")
    tap.add_argument("--go", action="store_true", help="create the isolated T3 workspace with synthetic decoys")
    th = tcommon(tsub.add_parser("home", help="T4: home LAN devices (nmap + CISA KEV), router UPnP mappings, external scan of your recorded home IP"))
    th.add_argument("--cidr", default="", help="LAN to scan (RFC1918, /22 or smaller; default: this machine's LAN subnet)")
    th.add_argument("--with-nvd", action="store_true", help="also query NVD for exact versioned CPEs (LOOKUP, 1 request / 6 s)")
    th.add_argument("--with-nuclei", action="store_true", help="also run nuclei read-only templates (panel, login, exposure, misconfig, tech)")
    th.add_argument("--check-default-creds", action="store_true",
                    help="also try default logins on the panels found (needs --with-nuclei; can lock accounts after 3-5 tries)")
    th.add_argument("--record-public-ip", action="store_true", help="at home: record this network's public IP(s) for --external")
    th.add_argument("--external", action="store_true", help="from another network (phone hotspot): scan the recorded home IP(s)")
    th.add_argument("--go", action="store_true", help="confirm you own this network and its devices, and send traffic")
    th.set_defaults(timeout=1800)
    tx.set_defaults(func=cmd_test)

    wx = sub.add_parser("watch", help="periodic D1 drift watch and D2 personal canaries (systemd user timer / macOS launchd)")
    wsub = wx.add_subparsers(dest="watch_cmd", required=True)

    def wcommon(p):
        p.add_argument("--workdir", default="./open-defense-audit")
        p.add_argument("--tools-dir", default="", help="where pinned tools were installed (default: the workdir)")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        return p

    wi = wcommon(wsub.add_parser("install", help="install systemd/launchd periodic watch, baseline and canaries (dry-run without --go)"))
    wi.add_argument("--notify-url", default="", help="optional HTTP POST alert URL (e.g. self-hosted ntfy topic)")
    wi.add_argument("--notify-cmd", default="", help="optional local notification command (reads alert JSON on stdin)")
    wi.add_argument("--canary-dir", default="", help="folder for synthetic personal honeyfiles (default: <workdir>/audit/watch/canaries)")
    wi.add_argument("--interval", type=int, default=3600, help="watch interval in seconds (default 3600, min 300)")
    wi.add_argument("--unit-dir", default="", help="override systemd/launchd unit directory")
    wi.add_argument("--skip-canaries", action="store_true", help="do not initialize D2 synthetic honeyfiles")
    wi.add_argument("--no-test-alert", action="store_true", help="skip sending the synthetic test alert on install")
    wi.add_argument("--force", action="store_true", help="re-initialize existing canary files")
    wi.add_argument("--go", action="store_true", help="write unit files, enable timer/agent, and run test alert")

    wcommon(wsub.add_parser("status", help="check whether the watch is installed, active, and alert-tested (updates D1-watch-status.json)"))
    wr = wcommon(wsub.add_parser("remove", help="disable and remove the watch timer/plist (dry-run without --go)"))
    wr.add_argument("--go", action="store_true", help="disable and remove the watch unit files")
    wcommon(wsub.add_parser("run", help="run one D1/D2 watch cycle now (exit 0=CLEAN, 2=ALERT, 3=DELIVERY_FAILED)"))
    wx.set_defaults(func=cmd_watch)

    for name, (ms, what, _where) in STUBS.items():
        s = sub.add_parser(name, help=f"({ms}, not implemented yet) {what}")
        s.set_defaults(func=cmd_stub)
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except HarnessError as exc:
        print(f"open-defense: harness failure: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("open-defense: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
