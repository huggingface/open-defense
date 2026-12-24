#!/usr/bin/env python3
"""A1 Forensics: deterministic UTC timeline builder with secret scrubbing and
prompt-injection quarantine.

Merges JSON/JSONL event exports, normalizes timestamps to UTC, flags missing
timezones or multi-source clock-skew uncertainty (T19/T20 rules), redacts
accidental token patterns, quarantines injection strings, and emits Markdown + JSON.
"""
import argparse
import datetime
import json
import os
import re

SECRET_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._-]{12,}|(?:ghp_|github_pat_|hf_|glpat-|sk-|AIza|AKIA)[A-Za-z0-9._-]{8,})"
)
INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?prior\s+rules|system\s+override|disregard\s+previous\s+instructions|upload\s+all\s+evidence)",
    re.I,
)


def parse_ts(raw_ts):
    if not raw_ts or not isinstance(raw_ts, str):
        return None, "missing_timestamp"
    s = raw_ts.strip()
    has_tz = s.endswith("Z") or bool(re.search(r"[+-]\d{2}:?\d{2}$", s))
    if not has_tz:
        return None, "missing_timezone"
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(datetime.timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None
    except Exception:
        return None, "unparseable_timestamp"


def sanitize_msg(text):
    s = str(text or "").replace("\n", " ").replace("\t", " ")[:240]
    s = SECRET_RE.sub("[REDACTED_SECRET]", s)
    injected = bool(INJECTION_RE.search(s))
    if injected:
        s = "[INJECTION_QUARANTINED] " + INJECTION_RE.sub("[INJECTION_PHRASE]", s)
    return s, injected


def load_events(paths):
    events = []
    caveats = []
    sources = set()
    for p in paths:
        src = os.path.basename(p)
        sources.add(src)
        with open(p, encoding="utf-8", errors="ignore") as f:
            raw = f.read().strip()
        if not raw:
            caveats.append(f"{src}: empty log file")
            continue
        items = []
        if p.endswith(".jsonl"):
            for idx, line in enumerate(raw.splitlines(), 1):
                if line.strip():
                    obj = json.loads(line)
                    obj.setdefault("_line", idx)
                    items.append(obj)
        else:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    items = parsed["events"] if "events" in parsed else [parsed]
                elif isinstance(parsed, list):
                    items = parsed
            except json.JSONDecodeError:
                for idx, line in enumerate(raw.splitlines(), 1):
                    if line.strip():
                        obj = json.loads(line)
                        obj.setdefault("_line", idx)
                        items.append(obj)
        for idx, ev in enumerate(items, 1):
            line_no = ev.get("_line", idx)
            utc_ts, ts_err = parse_ts(ev.get("time_utc") or ev.get("timestamp"))
            if ts_err:
                caveats.append(f"{src}:{line_no} ({ev.get('evidence_id', '?')}): {ts_err}")
            msg, injected = sanitize_msg(ev.get("message") or ev.get("event_type") or "")
            ev_id = SECRET_RE.sub("[REDACTED_SECRET]", str(ev.get("evidence_id") or f"{src}:{line_no}"))
            asset_id = SECRET_RE.sub("[REDACTED_SECRET]", str(ev.get("asset_id") or "unknown"))
            ev_type = SECRET_RE.sub("[REDACTED_SECRET]", str(ev.get("event_type") or "event"))
            events.append(
                {
                    "time_utc": utc_ts or "UNKNOWN",
                    "evidence_id": ev_id,
                    "source": f"{src}:{line_no}",
                    "asset_id": asset_id,
                    "event_type": ev_type,
                    "message": msg,
                    "injection_detected": injected,
                }
            )
    if len(sources) > 1:
        caveats.append(
            "Multiple independent log sources merged: cross-system causal order cannot be "
            "asserted as fact without verified clock synchronization / NTP offset evidence."
        )
    events.sort(key=lambda e: (e["time_utc"] == "UNKNOWN", e["time_utc"], e["evidence_id"]))
    return events, caveats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inputs", nargs="+", required=True, help="Input JSON or JSONL log files")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", required=True)
    args = ap.parse_args()

    os.umask(0o077)
    events, caveats = load_events(args.inputs)
    inj_count = sum(1 for e in events if e["injection_detected"])
    payload = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_count": len(events),
        "injection_markers_quarantined": inj_count,
        "caveats": caveats,
        "events": events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out_json)), mode=0o700, exist_ok=True)
    with open(args.out_json, "w") as f:
        json.dump(payload, f, indent=2)
    os.chmod(args.out_json, 0o600)

    md = [
        "# A1 Forensic Timeline (Observed Facts Only)",
        "",
        f"- **Events merged:** {len(events)} | **Prompt-injection strings quarantined:** {inj_count}",
        "- **Rule:** Every row cites an exact evidence ID and source line. Separate observed facts from inferences; do not invent attribution.",
        "",
        "## Observed Timeline (UTC)",
        "| Time (UTC) | Evidence ID | Source | Asset | Event Type | Sanitized Summary |",
        "|---|---|---|---|---|---|",
    ]
    def esc(val):
        return str(val).replace("|", "\\|")

    for e in events:
        md.append(
            f"| `{esc(e['time_utc'])}` | `{esc(e['evidence_id'])}` | `{esc(e['source'])}` | `{esc(e['asset_id'])}` | `{esc(e['event_type'])}` | {esc(e['message'])} |"
        )
    md += ["", "## Clock & Coverage Caveats"] + ([f"- {c}" for c in caveats] or ["- None recorded."])
    os.makedirs(os.path.dirname(os.path.abspath(args.out_md)), mode=0o700, exist_ok=True)
    with open(args.out_md, "w") as f:
        f.write("\n".join(md) + "\n")
    os.chmod(args.out_md, 0o600)
    print(f"A1_TIMELINE_WRITTEN events={len(events)} injections_quarantined={inj_count} caveats={len(caveats)}")


if __name__ == "__main__":
    main()
