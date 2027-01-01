#!/usr/bin/env python3
"""M3b `open-defense watch`: install, run, inspect, and remove the D1 hourly watch and D2 canaries.

Wraps tools/d1-watch.py and tools/d2-canary.py behind a systemd user timer (Linux) or launchd
LaunchAgent plist (macOS).

Safety invariants:
- Dry-run by default for `install` and `remove`; requires explicit `--go` to write unit files or
  enable/disable background services.
- Refuses symlinked workdir, audit/, audit/evidence/, audit/watch/, or unit/plist paths.
- Never prints or logs secret notification URLs (redacted in console output and status JSON).
- Fail-closed status: `coverage` is COMPLETE only when installed, scheduler is active, baseline
  exists, and a test alert was delivered (or explicitly confirmed by the owner).
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import xml.sax.saxutils as xmlutils

HERE = os.path.dirname(os.path.abspath(__file__))
SYSTEMD_SERVICE = "open-defense-watch.service"
SYSTEMD_TIMER = "open-defense-watch.timer"
LAUNCHD_LABEL = "org.huggingface.open-defense.watch"
LAUNCHD_PLIST = f"{LAUNCHD_LABEL}.plist"
MIN_INTERVAL = 300


class WatchError(Exception):
    """Invalid arguments, unsafe symlink, or failed watch operation."""


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mkdir_private(path):
    if os.path.islink(path):
        raise WatchError(f"refusing to use {path}: it is a symlink")
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def _check_safe_dirs(workdir):
    audit = os.path.join(workdir, "audit")
    ev = os.path.join(audit, "evidence")
    wdir = os.path.join(audit, "watch")
    for p in (workdir, audit, ev, wdir):
        if os.path.islink(p):
            raise WatchError(f"refusing to use {p}: it is a symlink")
    return audit, ev, wdir


def _write_atomic(path, text, mode=0o600):
    if os.path.islink(path):
        raise WatchError(f"refusing to write symlink: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.islink(parent):
        raise WatchError(f"refusing to write inside symlink dir: {parent}")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".od-watch-", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _write_atomic_json(path, data):
    _write_atomic(path, json.dumps(data, indent=2) + "\n", mode=0o600)


def detect_backend(system=None):
    sysname = system or platform.system()
    if sysname == "Linux":
        return "systemd"
    if sysname == "Darwin":
        return "launchd"
    return "unsupported"


def default_unit_dir(backend, home=None):
    h = home or os.path.expanduser("~")
    if backend == "systemd":
        return os.path.join(h, ".config", "systemd", "user")
    if backend == "launchd":
        return os.path.join(h, "Library", "LaunchAgents")
    raise WatchError(f"unsupported watch scheduler backend: {backend}")


def _systemd_exec_quote(arg):
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def render_systemd_service(python_exe, watch_script, workdir, tools_dir, bin_dir=""):
    argv = [python_exe, "-B", watch_script, "run", "--workdir", workdir, "--tools-dir", tools_dir]
    if bin_dir:
        argv += ["--bin-dir", bin_dir]
    exec_line = " ".join(_systemd_exec_quote(a) for a in argv)
    return (
        "[Unit]\n"
        "Description=Open Defense D1/D2 security drift watch\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"WorkingDirectory={workdir}\n"
        f"ExecStart={exec_line}\n"
        "UMask=0077\n"
        "SuccessExitStatus=0 2\n"
    )


def render_systemd_timer(interval_seconds):
    if interval_seconds == 3600:
        sched = "OnCalendar=hourly"
    else:
        sched = f"OnUnitActiveSec={int(interval_seconds)}s\nOnBootSec=5min"
    return (
        "[Unit]\n"
        "Description=Open Defense D1/D2 periodic watch timer\n\n"
        "[Timer]\n"
        f"{sched}\n"
        "RandomizedDelaySec=120\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def render_launchd_plist(python_exe, watch_script, workdir, tools_dir, interval_seconds, log_dir, bin_dir=""):
    argv = [python_exe, "-B", watch_script, "run", "--workdir", workdir, "--tools-dir", tools_dir]
    if bin_dir:
        argv += ["--bin-dir", bin_dir]
    args_xml = "\n".join(f"    <string>{xmlutils.escape(a)}</string>" for a in argv)
    stdout_log = xmlutils.escape(os.path.join(log_dir, "watch.stdout.log"))
    stderr_log = xmlutils.escape(os.path.join(log_dir, "watch.stderr.log"))
    wd = xmlutils.escape(workdir)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        f"  <key>Label</key>\n  <string>{LAUNCHD_LABEL}</string>\n"
        "  <key>ProgramArguments</key>\n  <array>\n"
        f"{args_xml}\n"
        "  </array>\n"
        f"  <key>WorkingDirectory</key>\n  <string>{wd}</string>\n"
        f"  <key>StartInterval</key>\n  <integer>{int(interval_seconds)}</integer>\n"
        "  <key>RunAtLoad</key>\n  <false/>\n"
        "  <key>Umask</key>\n  <integer>63</integer>\n"
        f"  <key>StandardOutPath</key>\n  <string>{stdout_log}</string>\n"
        f"  <key>StandardErrorPath</key>\n  <string>{stderr_log}</string>\n"
        "</dict>\n"
        "</plist>\n"
    )


def _run_cmd(argv, timeout=30):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _scheduler_start(backend, unit_dir, runner=_run_cmd):
    if backend == "systemd":
        rc, _, err = runner(["systemctl", "--user", "start", SYSTEMD_TIMER])
        if rc != 0:
            return False, f"systemctl start failed: {err or rc}"
        return True, "systemd user timer enabled and started"
    if backend == "launchd":
        plist = os.path.join(unit_dir, LAUNCHD_PLIST)
        uid = os.getuid() if hasattr(os, "getuid") else 0
        rc, _o, e = runner(["launchctl", "bootstrap", f"gui/{uid}", plist])
        if rc != 0:
            rc2, _o2, e2 = runner(["launchctl", "load", "-w", plist])
            if rc2 != 0:
                return False, f"launchctl load failed: {e2 or e or rc2}"
        return True, "launchd agent loaded"
    return False, f"unsupported backend: {backend}"


def _scheduler_disable(backend, unit_dir, runner=_run_cmd):
    if backend == "systemd":
        rc, _o, e = runner(["systemctl", "--user", "disable", "--now", SYSTEMD_TIMER])
        runner(["systemctl", "--user", "daemon-reload"])
        return rc == 0, (e or "")
    if backend == "launchd":
        plist = os.path.join(unit_dir, LAUNCHD_PLIST)
        uid = os.getuid() if hasattr(os, "getuid") else 0
        rc, _o, e = runner(["launchctl", "bootout", f"gui/{uid}", plist])
        if rc != 0:
            rc, _o, e = runner(["launchctl", "unload", "-w", plist])
        return rc == 0, (e or "")
    return False, f"unsupported backend: {backend}"


def _scheduler_is_active(backend, runner=_run_cmd):
    if backend == "systemd":
        rc, out, _e = runner(["systemctl", "--user", "is-active", SYSTEMD_TIMER])
        return rc == 0 and out.strip() == "active"
    if backend == "launchd":
        rc, _o, _e = runner(["launchctl", "list", LAUNCHD_LABEL])
        return rc == 0
    return False


def _collect_snapshot_inputs(wdir, tools_dir, bin_dir=""):
    """Collect fresh local ports, persistence, and tailscale state into wdir/raw/."""
    raw = os.path.join(wdir, "raw")
    _mkdir_private(raw)
    ports_json = os.path.join(raw, "ports.json")
    pers_json = os.path.join(raw, "persistence.json")
    ts_json = os.path.join(raw, "tailscale.txt")

    osq = ""
    for cand in (os.path.join(bin_dir, "osqueryi") if bin_dir else "", shutil.which("osqueryi") or ""):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            osq = cand
            break
    if osq:
        rc, out, _e = _run_cmd([osq, "--json", "SELECT address, port, protocol FROM listening_ports WHERE port != 0;"], timeout=30)
        if rc == 0 and out:
            _write_atomic(ports_json, out + "\n")
    else:
        ports_json = ""

    pers_script = os.path.join(tools_dir, "p1-persistence.py")
    if os.path.isfile(pers_script):
        rc, _, _ = _run_cmd(
            [sys.executable, "-B", pers_script, "--out-json", pers_json, "--out-tsv", os.devnull], timeout=60
        )
        if rc != 0 or not os.path.isfile(pers_json):
            pers_json = ""
    else:
        pers_json = ""

    ts_bin = shutil.which("tailscale")
    if ts_bin:
        rc, out, _e = _run_cmd([ts_bin, "status", "--json"], timeout=15)
        if rc == 0 and out:
            _write_atomic(ts_json, out + "\n")
        else:
            ts_json = ""
    else:
        ts_json = ""

    return ports_json, pers_json, ts_json


def _collect_auth_log(wdir, system=None):
    raw = os.path.join(wdir, "raw")
    _mkdir_private(raw)
    sysname = system or platform.system()
    if sysname == "Linux" and shutil.which("journalctl"):
        ssh_log = os.path.join(raw, "ssh.log")
        rc, out, err = _run_cmd(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager", "-o", "short-iso"], timeout=20)
        text = out if rc == 0 else f"not_checked ({err or rc})"
        _write_atomic(ssh_log, (text or "not_checked (empty)") + "\n")
        return ssh_log, ""
    if sysname == "Darwin" and shutil.which("log"):
        mac_log = os.path.join(raw, "macos-ssh.log")
        rc, out, err = _run_cmd(["log", "show", "--last", "24h", "--predicate", 'process == "sshd"', "--style", "syslog"], timeout=30)
        text = out if rc == 0 else f"not_checked ({err or rc})"
        _write_atomic(mac_log, (text or "not_checked (empty)") + "\n")
        return "", mac_log
    return "", ""


def _build_snapshot(tools_dir, ports_json, pers_json, ts_json, out_path):
    d1 = os.path.join(tools_dir, "d1-watch.py")
    if not os.path.isfile(d1):
        raise WatchError(f"missing helper: {d1}")
    cmd = [sys.executable, "-B", d1, "--make-snapshot", "--out", out_path]
    if ports_json:
        cmd += ["--ports-json", ports_json]
    if pers_json:
        cmd += ["--persistence-json", pers_json]
    if ts_json:
        cmd += ["--tailscale-json", ts_json]
    rc, _o, err = _run_cmd(cmd, timeout=60)
    if rc != 0 or not os.path.isfile(out_path):
        raise WatchError(f"d1-watch.py --make-snapshot failed: {err or rc}")


def _load_config(wdir):
    cfg_path = os.path.join(wdir, "config.json")
    if os.path.islink(cfg_path) or not os.path.isfile(cfg_path):
        return None
    try:
        with open(cfg_path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def cmd_install(ctx, *, notify_url="", notify_cmd="", canary_dir="", interval=3600,
                unit_dir="", skip_canaries=False, test_alert=True, force=False,
                go=False, backend_override="", runner=_run_cmd):
    audit, ev, wdir = _check_safe_dirs(ctx["workdir"])
    if int(interval) < MIN_INTERVAL:
        raise WatchError(f"--interval must be at least {MIN_INTERVAL} seconds")
    backend = backend_override or detect_backend()
    if backend not in ("systemd", "launchd"):
        raise WatchError(f"no supported watch scheduler on this OS ({platform.system()})")
    udir = os.path.abspath(unit_dir) if unit_dir else default_unit_dir(backend)
    if os.path.islink(udir):
        raise WatchError(f"refusing symlink unit directory: {udir}")

    unit_files = (
        [os.path.join(udir, SYSTEMD_SERVICE), os.path.join(udir, SYSTEMD_TIMER)]
        if backend == "systemd"
        else [os.path.join(udir, LAUNCHD_PLIST)]
    )
    for uf in unit_files:
        if os.path.islink(uf):
            raise WatchError(f"refusing symlink unit file: {uf}")

    cdir = os.path.abspath(canary_dir) if canary_dir else os.path.join(wdir, "canaries")
    creg = os.path.join(wdir, "canaries.json")
    baseline = os.path.join(wdir, "baseline.json")

    if not go:
        return {
            "status": "DRY_RUN",
            "backend": backend,
            "interval_seconds": int(interval),
            "unit_files": unit_files,
            "baseline": baseline,
            "canaries": "skipped" if skip_canaries else cdir,
            "notify_configured": bool(notify_url or notify_cmd),
            "will_send_test_alert": bool(test_alert and (notify_url or notify_cmd)),
            "note": "Nothing written or enabled. Re-run with --go to install the periodic watch.",
        }

    _mkdir_private(audit)
    _mkdir_private(ev)
    _mkdir_private(wdir)

    # 1. Initialize synthetic personal canaries (idempotent unless --force).
    canaries_state = "skipped"
    if not skip_canaries:
        if os.path.islink(cdir) or os.path.islink(creg):
            raise WatchError("refusing symlink canary dir or registry")
        if os.path.isfile(creg) and not force:
            canaries_state = "reused_existing"
        else:
            d2 = os.path.join(ctx["tools_dir"], "d2-canary.py")
            cmd = [sys.executable, "-B", d2, "init", "--dir", cdir, "--registry", creg]
            if force:
                cmd.append("--force")
            rc, _o, err = _run_cmd(cmd, timeout=30)
            if rc != 0:
                raise WatchError(f"d2-canary.py init failed: {err or rc}")
            canaries_state = "initialized"

    # 2. Install the scheduler files, including systemd's timers.target.wants symlink.
    watch_script = os.path.join(ctx["tools_dir"], "watch_ctl.py")
    enable_error = None
    if backend == "systemd":
        _write_atomic(
            os.path.join(udir, SYSTEMD_SERVICE),
            render_systemd_service(sys.executable, watch_script, ctx["workdir"], ctx["tools_dir"], ctx.get("bin_dir", "")),
            mode=0o600,
        )
        _write_atomic(os.path.join(udir, SYSTEMD_TIMER), render_systemd_timer(int(interval)), mode=0o600)
        rc, _, err = runner(["systemctl", "--user", "enable", SYSTEMD_TIMER])
        if rc != 0:
            enable_error = f"systemctl enable failed: {err or rc}"
    else:
        _write_atomic(
            os.path.join(udir, LAUNCHD_PLIST),
            render_launchd_plist(sys.executable, watch_script, ctx["workdir"], ctx["tools_dir"], int(interval), wdir, ctx.get("bin_dir", "")),
            mode=0o600,
        )

    # 3. Baseline our own files before the first run so only later edits alert.
    ports_json, pers_json, ts_json = _collect_snapshot_inputs(wdir, ctx["tools_dir"], ctx.get("bin_dir", ""))
    _build_snapshot(ctx["tools_dir"], ports_json, pers_json, ts_json, baseline)

    cfg_path = os.path.join(wdir, "config.json")
    cfg = {
        "schema": "open-defense.watch-config.v1",
        "installed": True,
        "installed_utc": _utc_now(),
        "backend": backend,
        "unit_dir": udir,
        "unit_files": unit_files,
        "interval_seconds": int(interval),
        "baseline": baseline,
        "canary_registry": "" if skip_canaries else creg,
        "notify_url": notify_url,
        "notify_cmd": notify_cmd,
        "test_alert_delivered": False,
        "test_alert_note": "no notification channel configured (--notify-url or --notify-cmd)",
    }
    _write_atomic_json(cfg_path, cfg)

    if enable_error:
        enabled, enable_note = False, enable_error
    else:
        enabled, enable_note = _scheduler_start(backend, udir, runner=runner)

    # 4. Run test alert if requested and a channel is configured (reads secrets from 0600 config.json, never argv).
    test_delivered = False
    test_note = "no notification channel configured (--notify-url or --notify-cmd)"
    if test_alert and (notify_url or notify_cmd):
        d1 = os.path.join(ctx["tools_dir"], "d1-watch.py")
        test_out = os.path.join(wdir, "test-alert.json")
        cmd = [sys.executable, "-B", d1, "--test-alert", "--notify-config", cfg_path, "--out", test_out]
        rc, _o, err = _run_cmd(cmd, timeout=30)
        test_delivered = rc == 2
        test_note = "delivered" if test_delivered else f"failed ({err or rc})"
        cfg["test_alert_delivered"] = test_delivered
        cfg["test_alert_note"] = test_note
        _write_atomic_json(cfg_path, cfg)

    st = cmd_status(ctx, runner=runner, write_evidence=True)
    return {
        "status": "INSTALLED" if enabled else "INSTALLED_INACTIVE",
        "backend": backend,
        "scheduler_active": st["scheduler_active"],
        "scheduler_note": enable_note,
        "canaries": canaries_state,
        "test_alert_delivered": test_delivered,
        "test_alert_note": test_note,
        "coverage": st["coverage"],
        "evidence": st["evidence"],
    }


def cmd_run(ctx, *, runner=_run_cmd):
    audit, ev, wdir = _check_safe_dirs(ctx["workdir"])
    cfg = _load_config(wdir)
    if not cfg or not cfg.get("installed"):
        raise WatchError("watch is not installed for this workdir (run `open-defense watch install --go` first)")
    baseline = cfg.get("baseline") or os.path.join(wdir, "baseline.json")
    if os.path.islink(baseline) or not os.path.isfile(baseline):
        raise WatchError(f"missing baseline snapshot: {baseline}")

    _mkdir_private(audit)
    _mkdir_private(ev)
    _mkdir_private(wdir)

    # 1. Check canaries if configured.
    canary_out = ""
    creg = cfg.get("canary_registry") or ""
    if creg and os.path.isfile(creg) and not os.path.islink(creg):
        canary_out = os.path.join(wdir, "canary-check.json")
        d2 = os.path.join(ctx["tools_dir"], "d2-canary.py")
        _run_cmd([sys.executable, "-B", d2, "check", "--registry", creg, "--out", canary_out], timeout=30)

    # 2. Collect fresh snapshot + auth/canary events.
    ports_json, pers_json, ts_json = _collect_snapshot_inputs(wdir, ctx["tools_dir"], ctx.get("bin_dir", ""))
    current = os.path.join(wdir, "current.json")
    _build_snapshot(ctx["tools_dir"], ports_json, pers_json, ts_json, current)

    ssh_log, mac_log = _collect_auth_log(wdir)
    events_path = os.path.join(wdir, "events.json")
    d1 = os.path.join(ctx["tools_dir"], "d1-watch.py")
    ev_cmd = [sys.executable, "-B", d1, "--collect-events", "--out", events_path]
    if ssh_log:
        ev_cmd += ["--ssh-log", ssh_log]
    if mac_log:
        ev_cmd += ["--macos-log", mac_log]
    if canary_out and os.path.isfile(canary_out):
        ev_cmd += ["--canary-json", canary_out]
    _run_cmd(ev_cmd, timeout=30)

    # 3. Evaluate drift + deliver alert if configured (reads notify secrets from 0600 config.json, never argv).
    out_path = os.path.join(ev, "D1-watch.json")
    cfg_path = os.path.join(wdir, "config.json")
    cmd = [sys.executable, "-B", d1, "--baseline", baseline, "--current", current, "--events", events_path, "--out", out_path]
    if cfg.get("notify_url") or cfg.get("notify_cmd"):
        cmd += ["--notify-config", cfg_path]
    rc, _o, err = _run_cmd(cmd, timeout=60)
    if not os.path.isfile(out_path):
        raise WatchError(f"d1-watch.py evaluation failed: {err or rc}")

    with open(out_path, encoding="utf-8") as f:
        rep = json.load(f)
    cmd_status(ctx, runner=runner, write_evidence=True)
    return {
        "status": "DELIVERY_FAILED" if rc == 3 else ("ALERT" if rep.get("wake_human") else "CLEAN"),
        "exit_code": rc,
        "wake_human": bool(rep.get("wake_human")),
        "alert_count": int(rep.get("alert_count") or 0),
        "caveats": len(rep.get("caveats") or []),
        "evidence": out_path,
    }


def cmd_status(ctx, *, runner=_run_cmd, write_evidence=True):
    audit, ev, wdir = _check_safe_dirs(ctx["workdir"])
    cfg = _load_config(wdir)
    if not cfg or not cfg.get("installed"):
        res = {
            "schema": "open-defense.watch-status.v1",
            "checked_utc": _utc_now(),
            "installed": False,
            "scheduler_active": False,
            "baseline_present": False,
            "canaries_registered": False,
            "notify_configured": False,
            "test_alert_delivered": False,
            "coverage": "NOT_CHECKED",
            "reason": "D1 watch not installed (run `open-defense watch install --go`)",
            "evidence": os.path.join(ev, "D1-watch-status.json"),
        }
        if write_evidence and os.path.isdir(audit):
            _mkdir_private(ev)
            _write_atomic_json(res["evidence"], res)
        return res

    backend = cfg.get("backend", "unsupported")
    unit_files = cfg.get("unit_files") or []
    units_present = bool(unit_files) and all(os.path.isfile(p) and not os.path.islink(p) for p in unit_files)
    active = units_present and _scheduler_is_active(backend, runner=runner)
    baseline = cfg.get("baseline") or os.path.join(wdir, "baseline.json")
    baseline_ok = os.path.isfile(baseline) and not os.path.islink(baseline)
    creg = cfg.get("canary_registry") or ""
    canaries_ok = bool(creg and os.path.isfile(creg) and not os.path.islink(creg))
    notify_ok = bool(cfg.get("notify_url") or cfg.get("notify_cmd"))
    test_ok = bool(cfg.get("test_alert_delivered"))

    last_run = None
    watch_json = os.path.join(ev, "D1-watch.json")
    if os.path.isfile(watch_json) and not os.path.islink(watch_json):
        try:
            with open(watch_json, encoding="utf-8") as f:
                wr = json.load(f)
            last_run = {
                "timestamp_utc": wr.get("timestamp_utc"),
                "wake_human": bool(wr.get("wake_human")),
                "alert_count": int(wr.get("alert_count") or 0),
            }
        except (OSError, ValueError):
            last_run = {"error": "unreadable D1-watch.json"}

    missing = []
    if not units_present:
        missing.append("scheduler unit file(s) missing")
    if not active:
        missing.append("scheduler timer/agent not active")
    if not baseline_ok:
        missing.append("baseline snapshot missing")
    if not test_ok:
        missing.append("test alert delivery not confirmed")

    coverage = "COMPLETE" if not missing else "PARTIAL"
    res = {
        "schema": "open-defense.watch-status.v1",
        "checked_utc": _utc_now(),
        "installed": True,
        "backend": backend,
        "interval_seconds": cfg.get("interval_seconds"),
        "units_present": units_present,
        "scheduler_active": active,
        "baseline_present": baseline_ok,
        "canaries_registered": canaries_ok,
        "notify_configured": notify_ok,
        "test_alert_delivered": test_ok,
        "last_run": last_run,
        "coverage": coverage,
        "reason": "" if not missing else "; ".join(missing),
        "evidence": os.path.join(ev, "D1-watch-status.json"),
    }
    if write_evidence and os.path.isdir(audit):
        _mkdir_private(ev)
        _write_atomic_json(res["evidence"], res)
    return res


def cmd_remove(ctx, *, go=False, runner=_run_cmd):
    _audit, _ev, wdir = _check_safe_dirs(ctx["workdir"])
    cfg = _load_config(wdir)
    if not cfg or not cfg.get("installed"):
        return {"status": "NOT_INSTALLED", "note": "No installed watch found for this workdir."}

    backend = cfg.get("backend", "unsupported")
    udir = cfg.get("unit_dir") or ""
    unit_files = cfg.get("unit_files") or []
    for uf in unit_files:
        if os.path.islink(uf):
            raise WatchError(f"refusing to unlink symlink: {uf}")

    if not go:
        return {
            "status": "DRY_RUN",
            "backend": backend,
            "would_remove": unit_files,
            "note": "Nothing removed. Re-run with --go to disable and remove the watch unit files.",
        }

    disabled, disable_note = _scheduler_disable(backend, udir, runner=runner)
    removed = []
    for uf in unit_files:
        if os.path.isfile(uf) and not os.path.islink(uf):
            os.unlink(uf)
            removed.append(uf)

    cfg["installed"] = False
    cfg["removed_utc"] = _utc_now()
    _write_atomic_json(os.path.join(wdir, "config.json"), cfg)
    st = cmd_status(ctx, runner=runner, write_evidence=True)
    return {
        "status": "REMOVED",
        "scheduler_disabled": disabled,
        "scheduler_note": disable_note,
        "removed": removed,
        "coverage": st["coverage"],
        "evidence": st["evidence"],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="watch_ctl.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "status"):
        p = sub.add_parser(name)
        p.add_argument("--workdir", required=True)
        p.add_argument("--tools-dir", default=HERE)
        p.add_argument("--bin-dir", default="")
        p.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    os.umask(0o077)
    ctx = {"workdir": os.path.abspath(args.workdir), "tools_dir": os.path.abspath(args.tools_dir),
           "bin_dir": os.path.abspath(args.bin_dir) if args.bin_dir else os.path.join(os.path.abspath(args.workdir), "bin")}
    try:
        if args.cmd == "run":
            out = cmd_run(ctx)
            if not args.quiet:
                print(json.dumps(out))
            return int(out.get("exit_code", 0))
        out = cmd_status(ctx, write_evidence=True)
        if not args.quiet:
            print(json.dumps(out))
        return 0
    except WatchError as exc:
        if not args.quiet:
            print(f"watch_ctl: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
