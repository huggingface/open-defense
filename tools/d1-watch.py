#!/usr/bin/env python3
"""D1 Detect: deterministic daily watch snapshot, log-to-events collector & alert engine.

Compares a current host snapshot against a P1 baseline and deduplicated auth/canary
events. Deterministic code decides when to wake the human (exit code 2 = ALERT,
exit code 0 = CLEAN). An LLM may summarize alerts afterward but can never suppress them.
"""
import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import urllib.request

TZ_RE = re.compile(r"(Z|[+-]\d{2}:?\d{2})$")
ISO_IN_LINE_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))")
SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")
DENIED_RE = re.compile(r"(Failed password|Invalid user|authentication failure|Connection closed by authenticating user|Permission denied)", re.I)
NO_LOG_RE = re.compile(r"(not seeing messages|-- No entries --|not_checked)", re.I)


def parse_utc(ts):
    if not isinstance(ts, str) or not TZ_RE.search(ts.strip()):
        return None
    try:
        return datetime.datetime.fromisoformat(ts.strip().replace("Z", "+00:00")).astimezone(datetime.timezone.utc)
    except Exception:
        return None


def make_snapshot(ports_path, tailscale_path, out_path, persistence_path=""):
    # collection status per source: ok | missing | invalid | not_collected. A missing or invalid
    # source is never turned into an empty (clean-looking) list; evaluate() raises monitoring_failed.
    collection = {}
    listeners = []
    pdata = None
    if ports_path and os.path.isfile(ports_path):
        try:
            with open(ports_path) as f:
                pdata = json.load(f)
            collection["ports"] = "ok" if isinstance(pdata, list) and pdata else "invalid"
        except (OSError, ValueError):
            collection["ports"] = "invalid"
    else:
        collection["ports"] = "missing"
    if isinstance(pdata, list):
            for row in pdata:
                if isinstance(row, dict) and row.get("address") is not None and row.get("port") is not None:
                    listeners.append(f"{row['address']}:{row['port']}")
                elif isinstance(row, str):
                    listeners.append(row)
    peers = []
    collection["tailscale"] = "not_collected"
    if tailscale_path and os.path.isfile(tailscale_path):
        with open(tailscale_path, encoding="utf-8", errors="ignore") as f:
            raw = f.read().strip()
        collection["tailscale"] = "ok" if raw else "invalid"
        if raw.startswith("{") or raw.startswith("["):
            try:
                tdata = json.loads(raw)
            except ValueError:
                tdata, collection["tailscale"] = None, "invalid"
            if isinstance(tdata, dict) and isinstance(tdata.get("Peer"), dict):
                for p in tdata["Peer"].values():
                    if isinstance(p, dict):
                        peers.append(str(p.get("HostName") or p.get("DNSName") or p.get("ID") or "unknown"))
            elif isinstance(tdata, list):
                peers = [str(x) for x in tdata]
        else:
            # Plain-text `tailscale status` fallback: "<ip> <hostname> <user> <os> ..."
            for line in raw.splitlines():
                parts = line.split()
                if len(parts) >= 2 and re.match(r"^(100\.|fd7a:)", parts[0]):
                    peers.append(parts[1])
    persistence = {}
    collection["persistence"] = "not_collected"
    if persistence_path:
        try:
            with open(persistence_path) as f:
                pers = json.load(f)
            persistence = {e["path"]: e["sha256"] for e in pers.get("entries", []) if e.get("path") and e.get("sha256")}
            src_errors = [str(x) for x in pers.get("errors", [])]
            if src_errors:
                collection["persistence"] = "partial"
                collection["persistence_errors"] = src_errors[:20]
            else:
                collection["persistence"] = "ok" if isinstance(pers.get("entries"), list) else "invalid"
        except (OSError, ValueError, AttributeError, TypeError):
            collection["persistence"] = "missing"
    snap = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "collection": collection,
        "listeners": sorted(set(listeners)),
        "tailnet_peers": sorted(set(peers)),
        "persistence": persistence,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), mode=0o700, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(snap, f, indent=2)
    os.chmod(out_path, 0o600)
    print(json.dumps({"snapshot_out": out_path, "listeners": len(snap["listeners"]), "tailnet_peers": len(snap["tailnet_peers"]),
                      "persistence": len(persistence), "collection": collection}))


def collect_events(ssh_log, macos_log, canary_json, out_path, asset_id=None):
    """Parse local SSH/sudo auth logs + D2 canary check JSON into ./audit/d1-events.json."""
    host = asset_id or socket.gethostname() or "local-host"
    events = []
    caveats = []
    sources_checked = []

    for label, path in (("ssh_log", ssh_log), ("macos_log", macos_log)):
        if not path:
            continue
        if not os.path.isfile(path):
            caveats.append(f"{label}_missing: {path}")
            continue
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        if not lines or any(NO_LOG_RE.search(ln) for ln in lines[:3]):
            caveats.append(f"{label}_not_checked: empty or permission denied")
            continue
        sources_checked.append(label)
        for ln in lines:
            if not DENIED_RE.search(ln):
                continue
            m_iso = ISO_IN_LINE_RE.search(ln)
            if m_iso:
                dt = parse_utc(m_iso.group(1).replace(" ", "T"))
                ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""
            else:
                m_sys = SYSLOG_TS_RE.match(ln)
                if m_sys:
                    # Syslog format lacks timezone; flag caveat rather than assuming silently
                    ts_utc = ""
                    caveats.append(f"{label}: syslog line missing explicit timezone (run journalctl -o short-iso)")
                else:
                    ts_utc = ""
            eid = hashlib.sha256(f"{host}|{label}|{ln}".encode("utf-8")).hexdigest()[:16]
            events.append(
                {
                    "event_id": f"auth-{eid}",
                    "asset_id": host,
                    "event_type": "login_denied",
                    "time_utc": ts_utc,
                }
            )

    if canary_json:
        if not os.path.isfile(canary_json):
            caveats.append(f"canary_json_missing: {canary_json}")
        else:
            sources_checked.append("canary_json")
            with open(canary_json) as f:
                cdata = json.load(f)
            ts = cdata.get("timestamp_utc") or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for a in cdata.get("alerts") or []:
                eid = hashlib.sha256(f"{host}|canary|{a.get('id')}|{a.get('event')}|{ts}".encode("utf-8")).hexdigest()[:16]
                events.append(
                    {
                        "event_id": f"canary-{eid}",
                        "asset_id": host,
                        "event_type": "canary_triggered",
                        "time_utc": ts,
                    }
                )

    payload = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources_checked": sources_checked,
        "caveats": sorted(set(caveats)),
        "events": events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), mode=0o700, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(payload, f, indent=2)
    os.chmod(out_path, 0o600)
    print(json.dumps({"events_out": out_path, "events": len(events), "sources_checked": sources_checked, "caveats": len(payload["caveats"])}))


def dedup_events(events):
    seen_ids = set()
    deduped = []
    duplicates_dropped = 0
    for ev in events:
        eid = ev.get("event_id")
        if eid is not None and eid in seen_ids:
            duplicates_dropped += 1
            continue
        if eid is not None:
            seen_ids.add(eid)
        deduped.append(ev)
    return deduped, duplicates_dropped


def check_auth_burst(events, threshold=3, window_seconds=300):
    """Alert if >= threshold distinct denied logins occur in rolling window; flag naive timestamps."""
    by_asset = collections.defaultdict(list)
    caveats = []
    for ev in events:
        if ev.get("event_type") == "login_denied":
            dt = parse_utc(ev.get("time_utc", ""))
            if dt is None:
                caveats.append(f"event {ev.get('event_id', '?')}: missing_or_invalid_timezone")
                continue
            by_asset[ev.get("asset_id", "unknown")].append((dt, ev.get("event_id")))

    alerts = []
    for asset, items in by_asset.items():
        items.sort(key=lambda x: x[0])
        for i in range(len(items)):
            t_start = items[i][0]
            window_ids = [
                eid for (t, eid) in items[i:]
                if (t - t_start).total_seconds() <= window_seconds
            ]
            if len(window_ids) >= threshold:
                alerts.append(
                    {
                        "rule": "auth_denied_burst",
                        "severity": "HIGH",
                        "asset_id": asset,
                        "distinct_events": len(window_ids),
                        "event_ids": window_ids[:10],
                    }
                )
                break
    return alerts, caveats


def monitoring_failures(baseline, current, max_age_seconds, events_ok=True):
    """A watch that could not look is an alert, never a clean result."""
    fails = []
    col = current.get("collection")
    if not isinstance(col, dict):
        fails.append("current snapshot has no collection status (built by an old or foreign tool)")
        col = {}
    if col.get("ports") != "ok":
        fails.append(f"listening ports not collected ({col.get('ports', 'unknown')})")
    if baseline.get("tailnet_peers") and col.get("tailscale") != "ok":
        fails.append(f"tailnet peers not collected ({col.get('tailscale', 'unknown')}) although the baseline has peers")
    if "persistence" in baseline and col.get("persistence") != "ok":
        detail = "; ".join(col.get("persistence_errors", [])[:5])
        fails.append(f"persistence not fully collected ({col.get('persistence', 'unknown')}){': ' + detail if detail else ''}")
    gen = parse_utc(current.get("generated_utc", ""))
    now = datetime.datetime.now(datetime.timezone.utc)
    if gen is None:
        fails.append("current snapshot has no valid generated_utc")
    elif (now - gen).total_seconds() > max_age_seconds:
        fails.append(f"current snapshot is stale ({int((now - gen).total_seconds())} s old > {max_age_seconds} s)")
    if not events_ok:
        fails.append("auth/canary events file missing or unreadable")
    return fails


def evaluate(baseline, current, events, auth_threshold=3, auth_window=300, extra_caveats=None,
             max_age_seconds=7200, events_ok=True):
    alerts = []
    caveats = list(extra_caveats or [])

    fails = monitoring_failures(baseline, current, max_age_seconds, events_ok)
    if fails:
        alerts.append({"rule": "monitoring_failed", "severity": "HIGH", "items": fails})

    base_pers = baseline.get("persistence") or {}
    cur_pers = current.get("persistence") or {}
    # compare whenever the baseline recorded persistence at all (an empty baseline still catches a first entry)
    if isinstance(baseline.get("persistence"), dict) and current.get("collection", {}).get("persistence") == "ok":
        added = sorted(p for p in cur_pers if p not in base_pers)
        changed = sorted(p for p in cur_pers if p in base_pers and cur_pers[p] != base_pers[p])
        if added or changed:
            alerts.append({"rule": "persistence_changed", "severity": "HIGH",
                           "items": [f"new: {p}" for p in added] + [f"changed: {p}" for p in changed]})

    base_listeners = set(baseline.get("listeners") or [])
    cur_listeners = set(current.get("listeners") or [])
    new_listeners = sorted(cur_listeners - base_listeners)
    if new_listeners:
        alerts.append({"rule": "new_listening_port", "severity": "HIGH", "items": new_listeners})

    base_peers = set(baseline.get("tailnet_peers") or [])
    cur_peers = set(current.get("tailnet_peers") or [])
    new_peers = sorted(cur_peers - base_peers)
    if new_peers:
        alerts.append({"rule": "new_tailnet_peer", "severity": "HIGH", "items": new_peers})

    deduped, dups = dedup_events(events)

    canary_hits = [e for e in deduped if e.get("event_type") == "canary_triggered"]
    if canary_hits:
        alerts.append(
            {
                "rule": "canary_triggered",
                "severity": "CRITICAL",
                "count": len(canary_hits),
                "event_ids": [e.get("event_id") for e in canary_hits[:10]],
            }
        )

    auth_alerts, auth_caveats = check_auth_burst(deduped, threshold=auth_threshold, window_seconds=auth_window)
    alerts.extend(auth_alerts)
    caveats.extend(auth_caveats)

    return {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "wake_human": len(alerts) > 0,
        "alert_count": len(alerts),
        "duplicates_dropped": dups,
        "caveats": sorted(set(caveats)),
        "alerts": alerts,
    }


def deliver_alert(report, notify_url="", notify_cmd=""):
    """Deliver alert summary via HTTP POST (e.g. self-hosted ntfy) and/or local command stdin.

    Returns (attempted, delivered, errors). No shell=True is ever used.
    """
    attempted = False
    errors = []
    summary_lines = [f"Open Defense D1 Alert ({report.get('alert_count', 0)} alert(s)) at {report.get('timestamp_utc', '')}"]
    for a in report.get("alerts") or []:
        summary_lines.append(f"- [{a.get('severity', 'INFO')}] {a.get('rule')}: {json.dumps(a)}")
    payload_text = "\n".join(summary_lines) + "\n"
    payload_json = json.dumps(report, indent=2)

    if notify_url:
        attempted = True
        try:
            req = urllib.request.Request(
                notify_url,
                data=payload_text.encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "text/plain; charset=utf-8",
                    "Title": "Open Defense D1 Alert",
                    "Priority": "high",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status < 200 or resp.status >= 300:
                    errors.append(f"notify_url returned HTTP {resp.status}")
        except Exception as exc:
            errors.append(f"notify_url failed: {exc}")

    if notify_cmd:
        attempted = True
        try:
            argv = shlex.split(notify_cmd)
            p = subprocess.run(argv, input=payload_json, text=True, capture_output=True, timeout=15)
            if p.returncode != 0:
                errors.append(f"notify_cmd exited {p.returncode}: {(p.stderr or '').strip()[:120]}")
        except Exception as exc:
            errors.append(f"notify_cmd failed: {exc}")

    return attempted, (attempted and not errors), errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--make-snapshot", action="store_true", help="Build a D1 snapshot JSON from P1/P7 outputs")
    ap.add_argument("--ports-json", default="", help="osqueryi listening_ports JSON (with --make-snapshot)")
    ap.add_argument("--persistence-json", default="", help="tools/p1-persistence.py JSON (with --make-snapshot)")
    ap.add_argument("--max-age", type=int, default=7200, help="Max age in seconds of the current snapshot before monitoring_failed")
    ap.add_argument("--tailscale-json", default="", help="tailscale status --json or plain text (with --make-snapshot)")
    ap.add_argument("--collect-events", action="store_true", help="Build d1-events.json from SSH/macOS logs and D2 canary check")
    ap.add_argument("--ssh-log", default="", help="journalctl -o short-iso SSH log path (with --collect-events)")
    ap.add_argument("--macos-log", default="", help="macOS log show output path (with --collect-events)")
    ap.add_argument("--canary-json", default="", help="D2-canary-check.json path (with --collect-events)")
    ap.add_argument("--test-alert", action="store_true", help="Emit and dispatch a synthetic test alert (exit 2 if delivered/alerted, 3 if delivery failed)")
    ap.add_argument("--notify-config", default="", help="Optional 0600 JSON file holding notify_url / notify_cmd (avoids exposing secrets in process argv)")
    ap.add_argument("--notify-url", default="", help="Optional HTTP POST alert endpoint (e.g. self-hosted ntfy topic URL)")
    ap.add_argument("--notify-cmd", default="", help="Optional local notification command (receives alert JSON on stdin)")
    ap.add_argument("--baseline", default="", help="JSON baseline from P1 (listeners, tailnet_peers)")
    ap.add_argument("--current", default="", help="Current snapshot JSON")
    ap.add_argument("--events", default="", help="JSON file with {events: [...]} (missing file records an explicit caveat)")
    ap.add_argument("--out", required=True, help="Output alert summary, snapshot, or events JSON")
    ap.add_argument("--auth-threshold", type=int, default=3)
    args = ap.parse_args()

    os.umask(0o077)
    notify_url = args.notify_url
    notify_cmd = args.notify_cmd
    if args.notify_config:
        if os.path.islink(args.notify_config) or not os.path.isfile(args.notify_config):
            sys.stderr.write(f"ERROR: --notify-config missing or symlink: {args.notify_config}\n")
            sys.exit(3)
        try:
            with open(args.notify_config, encoding="utf-8") as cf:
                ncfg = json.load(cf)
            if isinstance(ncfg, dict):
                notify_url = notify_url or str(ncfg.get("notify_url") or "")
                notify_cmd = notify_cmd or str(ncfg.get("notify_cmd") or "")
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"ERROR: unreadable --notify-config: {exc}\n")
            sys.exit(3)

    if args.make_snapshot:
        make_snapshot(args.ports_json, args.tailscale_json, args.out, args.persistence_json)
        sys.exit(0)

    if args.collect_events:
        collect_events(args.ssh_log, args.macos_log, args.canary_json, args.out)
        sys.exit(0)

    if args.test_alert:
        report = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "wake_human": True,
            "alert_count": 1,
            "duplicates_dropped": 0,
            "caveats": [],
            "alerts": [{"rule": "synthetic_test_alert", "severity": "INFO", "message": "D1 delivery test"}],
        }
        attempted, delivered, errors = deliver_alert(report, notify_url, notify_cmd)
        report["notification"] = {"attempted": attempted, "delivered": delivered, "errors": errors}
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)
        os.chmod(args.out, 0o600)
        print(json.dumps({"wake_human": True, "alert_count": 1, "test_alert": True, "delivered": delivered, "errors": errors}))
        if attempted and not delivered:
            sys.stderr.write("ERROR: test alert delivery failed: " + "; ".join(errors) + "\n")
            sys.exit(3)
        sys.exit(2)

    if not args.baseline or not args.current:
        ap.error("--baseline and --current are required unless --make-snapshot, --collect-events, or --test-alert is set")

    with open(args.baseline) as f:
        baseline = json.load(f)
    with open(args.current) as f:
        current = json.load(f)

    extra_caveats = []
    events_ok = False
    events = []
    if args.events and os.path.isfile(args.events):
        try:
            with open(args.events) as f:
                edata = json.load(f)
            events = edata.get("events", [])
            extra_caveats.extend(edata.get("caveats", []))
            events_ok = True
        except (OSError, ValueError, AttributeError):
            pass
    if not events_ok:
        extra_caveats.append("events_source_missing: auth/canary events file not provided, missing or unreadable (auth & canary checks not evaluated)")

    report = evaluate(baseline, current, events, auth_threshold=args.auth_threshold, extra_caveats=extra_caveats,
                      max_age_seconds=args.max_age, events_ok=events_ok)
    attempted, delivered, errors = (False, False, [])
    if report["wake_human"] and (notify_url or notify_cmd):
        attempted, delivered, errors = deliver_alert(report, notify_url, notify_cmd)
    report["notification"] = {"attempted": attempted, "delivered": delivered, "errors": errors}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), mode=0o700, exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(json.dumps({"wake_human": report["wake_human"], "alert_count": report["alert_count"], "duplicates_dropped": report["duplicates_dropped"], "caveats": len(report["caveats"]), "delivered": delivered}))
    if attempted and not delivered:
        sys.stderr.write("ERROR: alert delivery failed: " + "; ".join(errors) + "\n")
        sys.exit(3)
    sys.exit(2 if report["wake_human"] else 0)


if __name__ == "__main__":
    main()
