#!/usr/bin/env python3
"""T1 "the neighbour on your network": deterministic reachability check. Run it FROM another
device on the same tailnet or LAN (a laptop, a spare machine) against YOUR server.

Question: if one device on your network is hostile or compromised, what can it reach on your
server, and which of those services answer without asking who you are?

Input: the target (--target, repeatable: its tailnet/LAN IP and, if you use one, its name) and the
ports to test: --ports 22,80,8000-8010 and/or --ss-file, the output of `ss -ltnp` (Linux) or
`lsof -nP -iTCP -sTCP:LISTEN` (macOS) copied from the target. Listeners bound to loopback only
(127.0.0.0/8, ::1) are excluded: a neighbour cannot reach them. --admin-ports marks ports you know
are admin or agent-control surfaces (agent managers, dashboards that can act, model relays).
--serve-file takes `tailscale serve status` (text or --json) from the target: services that listen on
loopback but are republished on the tailnet by `tailscale serve` do not show up as reachable in ss/lsof,
so without it they are missed. Funnel ports (public internet) are reported as T1-FUNNEL-PUBLIC (HIGH).
Services published over HTTPS by `tailscale serve` need the target's MagicDNS name as --target (TLS
certificate and SNI); probed by IP they can look like unidentified ports.

For each port: TCP connect (open / closed / filtered), a passive banner read (nothing is sent),
TLS presence, and for HTTP(S) a GET of a few fixed paths (/ /api /health /version /openapi.json
/docs plus --path). Each answer is classified: 401/403/407 = protected, 2xx with content = open,
3xx to a login page = protected, 3xx elsewhere = redirect, 404/405 = absent. Only the status, the
content type and the byte count are recorded. Bodies are read into memory to count them and are
never written or printed.

Severity rules (fixed here, not decided by a model):
  T1-HTTP-OPEN-ADMIN  CRITICAL  HTTP answers content without auth on a port you marked admin
  T1-HTTP-OPEN        HIGH      HTTP answers content without auth (any device here can read it)
  T1-FUNNEL-PUBLIC    HIGH      a port is published to the internet with Tailscale Funnel
  T1-DB-REACHABLE     HIGH      a database/cache port (Redis, Postgres, MySQL, Mongo, ...) answers
  T1-VNC-REACHABLE    MEDIUM    VNC/RFB reachable: one password is the only barrier
  T1-ADMIN-PROTECTED  LOW       admin port reachable but asks for credentials (restrict it by ACL)
  T1-UNKNOWN-OPEN     LOW       open port, protocol not identified: find out what listens there
  T1-HTTP-PROTECTED   INFO      HTTP asks for credentials
  T1-SSH              INFO      SSH reachable (protected by keys/password; version recorded)
Errors and ports left after the request cap are not_checked; coverage is then INCOMPLETE.

Safety: GET only (no POST, no login attempt, no credentials ever sent), requests spaced by --rate
(default 3/s) and capped by --max-requests (default 400). The target must be a private, CGNAT
(100.64.0.0/10, Tailscale), link-local or loopback address unless --allow-public-target: only test
machines you own.

Usage:
  neighbour-reach.py --target 100.64.0.10 --ss-file ./ss-target.txt --admin-ports 8460 \
      --out ./audit/evidence/T1-reach.json
  neighbour-reach.py --parse-ss ./ss-target.txt        # print the reachable-listener port list
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time

DEFAULT_PATHS = ["/", "/api", "/health", "/version", "/openapi.json", "/docs"]
DB_PORTS = {3306: "mysql", 5432: "postgres", 6379: "redis", 27017: "mongodb", 9200: "elasticsearch",
            11211: "memcached", 5984: "couchdb", 8086: "influxdb", 2379: "etcd", 9000: "clickhouse/minio"}
LOGIN_RE = re.compile(r"(login|signin|sign_in|sign-in|auth|sso|oauth|session/new)", re.I)
DIRLIST_RE = re.compile(rb"<title>\s*(Index of|Directory listing for)", re.I)
CGNAT = ipaddress.ip_network("100.64.0.0/10")
USER_AGENT = "open-defense-neighbour-reach/1.3"
SEVERITY = {"T1-HTTP-OPEN-ADMIN": "CRITICAL", "T1-HTTP-OPEN": "HIGH", "T1-DB-REACHABLE": "HIGH",
            "T1-VNC-REACHABLE": "MEDIUM", "T1-ADMIN-PROTECTED": "LOW", "T1-UNKNOWN-OPEN": "LOW",
            "T1-HTTP-PROTECTED": "INFO", "T1-SSH": "INFO"}


# ---------- listener-list parsing (ss -ltnp / lsof) ----------
def _split_addr(token):
    """'0.0.0.0:22' / '[::1]:5432' / '*:80' / '127.0.0.53%lo:53' -> (addr, port) or None."""
    m = re.match(r"^\[?([^\]]*?)\]?(?:%[\w.-]+)?:(\d+|\*)$", token)
    if not m or m.group(2) == "*":
        return None
    return m.group(1), int(m.group(2))


def is_loopback(addr):
    a = addr.strip("[]").split("%")[0].lower()
    if a in ("localhost", "ip6-localhost"):
        return True
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def parse_listeners(text):
    """Parse ss -ltn[p] or lsof -iTCP -sTCP:LISTEN output. Returns (reachable, loopback_only) lists."""
    by_port, loop = {}, {}
    for line in text.splitlines():
        toks = line.split()
        if not toks or toks[0] in ("State", "Netid", "COMMAND"):
            continue
        addr = proc = None
        if "(LISTEN)" in line:  # lsof: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME (LISTEN)
            name = toks[-2]
            r = _split_addr(name)
            if r:
                addr, port = r
                proc = toks[0]
        else:  # ss: [Netid] State Recv-Q Send-Q Local Peer [Process]
            for t in toks:
                r = _split_addr(t)
                if r:
                    addr, port = r
                    break
            m = re.search(r'users:\(\("([^"]+)"', line)
            proc = m.group(1) if m else None
        if addr is None:
            continue
        rec = {"port": port, "bind": addr or "*", "process": proc}
        if is_loopback(addr):
            loop.setdefault(port, rec)
        else:
            by_port.setdefault(port, rec)
    loop_only = [loop[p] for p in sorted(loop) if p not in by_port]
    return [by_port[p] for p in sorted(by_port)], loop_only


def parse_ports(text):
    ports = set()
    for part in re.split(r"[,\s]+", text or ""):
        if part:
            a, _, b = part.partition("-")
            lo, hi = int(a), int(b or a)
            if not (1 <= lo <= hi <= 65535) or hi - lo > 4096:
                raise ValueError(f"bad port or range: {part}")
            ports.update(range(lo, hi + 1))
    return ports


# ---------- network ----------
class Budget:
    def __init__(self, rate, cap):
        self.gap, self.cap, self.used, self.next = 1.0 / rate, cap, 0, 0.0

    def take(self):
        if self.used >= self.cap:
            return False
        now = time.monotonic()
        if self.next > now:
            time.sleep(self.next - now)
        self.next = max(now, self.next) + self.gap
        self.used += 1
        return True


def allowed_target(ip, allow_public):
    a = ipaddress.ip_address(ip)
    if allow_public:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or (a.version == 4 and a in CGNAT)


def tcp_banner(ip, port, timeout):
    """Returns (state, banner_bytes). Nothing is sent."""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except socket.timeout:
        return "filtered", b""
    except ConnectionRefusedError:
        return "closed", b""
    except OSError as e:
        return "error:" + type(e).__name__, b""
    try:
        s.settimeout(1.0)
        return "open", s.recv(256)
    except OSError:
        return "open", b""
    finally:
        s.close()


def banner_kind(b):
    if b.startswith(b"SSH-"):
        return "ssh"
    if b.startswith(b"RFB "):
        return "vnc"
    if re.match(rb"^220[ -]", b):
        return "smtp/ftp"
    if b.startswith(b"+OK") or b.startswith(b"* OK"):
        return "mail"
    if b.startswith(b"HTTP/"):
        return "http"
    return "other" if b else None


def printable(b, n=80):
    line = b.split(b"\n")[0][:n].decode("ascii", "replace")
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in line).strip()


def tls_probe(ip, port, sni, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                return True, s.version()
    except (ssl.SSLError, OSError):
        return False, None


def http_get(ip, port, host, sni, scheme, path, timeout):
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        class Conn(http.client.HTTPSConnection):
            def connect(self):
                self.sock = ctx.wrap_socket(socket.create_connection((ip, port), self.timeout), server_hostname=sni)
        c = Conn(ip, port, timeout=timeout, context=ctx)
    else:
        c = http.client.HTTPConnection(ip, port, timeout=timeout)
    hh = (f"[{host}]" if ":" in host else host) + ("" if port in (80, 443) else f":{port}")
    try:
        c.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        for k, v in (("Host", hh), ("User-Agent", USER_AGENT), ("Accept", "*/*"), ("Connection", "close")):
            c.putheader(k, v)
        c.endheaders()
        r = c.getresponse()
        body = r.read(256 * 1024)  # counted, never kept
        loc = r.getheader("Location") or ""
        out = {"path": path, "status": r.status, "content_type": (r.getheader("Content-Type") or "")[:80],
               "bytes": len(body), "www_authenticate": (r.getheader("WWW-Authenticate") or "").split(" ")[0][:20] or None,
               "server": printable((r.getheader("Server") or "").encode(), 60) or None}
        if DIRLIST_RE.search(body[:4096]):
            out["directory_listing"] = True
        if loc:
            out["redirect_to_login"] = bool(LOGIN_RE.search(loc))
        out["class"] = classify(out)
        return out
    except Exception as e:  # noqa: BLE001
        return {"path": path, "error": type(e).__name__, "class": "not_checked"}
    finally:
        c.close()


def classify(r):
    s = r["status"]
    if s in (401, 403, 407):
        return "protected"
    if 200 <= s < 300:
        return "open" if r["bytes"] > 0 else "open_empty"
    if 300 <= s < 400:
        return "protected" if r.get("redirect_to_login") else "redirect"
    if s in (404, 405, 410):
        return "absent"
    if s >= 500:
        return "error"
    return "other"


def scan_port(ip, host, sni, port, admin, paths, budget, timeout):
    rec = {"port": port, "admin": port in admin}
    if not budget.take():
        rec.update(state="not_checked", reason="request cap reached")
        return rec
    state, b = tcp_banner(ip, port, timeout)
    if state.startswith("error"):
        rec.update(state="not_checked", reason=state)
        return rec
    rec["state"] = state
    if state != "open":
        return rec
    kind = banner_kind(b)
    rec["banner"] = {"kind": kind, "bytes": len(b), "sha256_16": hashlib.sha256(b).hexdigest()[:16] if b else None}
    if kind in ("ssh", "vnc"):
        rec["banner"]["version"] = printable(b, 64)
    if kind not in (None, "http"):
        rec["protocol"] = kind
        return rec
    if not budget.take():
        rec.update(protocol="unknown", reason="request cap reached before TLS/HTTP checks")
        return rec
    tls, ver = tls_probe(ip, port, sni, timeout)
    rec["tls"] = ver if tls else False
    scheme = "https" if tls else "http"
    answers = []
    for p in paths:
        if not budget.take():
            answers.append({"path": p, "class": "not_checked", "error": "request cap reached"})
            continue
        a = http_get(ip, port, host, sni, scheme, p, timeout + 3)
        answers.append(a)
        if p == "/" and "status" not in a:
            break  # not HTTP: do not keep knocking
    if any("status" in a for a in answers):
        rec["protocol"] = scheme
        rec["http"] = answers
    else:
        rec["protocol"] = "unknown"
    return rec


def findings_for(rec, db_ports):
    if rec.get("state") != "open":
        return []
    port, admin, proto = rec["port"], rec["admin"], rec.get("protocol")
    out = []

    def add(rule, detail):
        out.append({"rule": rule, "severity": SEVERITY[rule], "port": port, "detail": detail})
    if proto in ("http", "https"):
        classes = {a["class"] for a in rec["http"]}
        open_paths = [a["path"] for a in rec["http"] if a["class"] == "open"]
        if open_paths:
            listing = any(a.get("directory_listing") for a in rec["http"])
            detail = f"answers without authentication on {', '.join(open_paths)}" + (" (directory listing)" if listing else "")
            add("T1-HTTP-OPEN-ADMIN" if admin else "T1-HTTP-OPEN", detail)
        elif "protected" in classes:
            add("T1-ADMIN-PROTECTED" if admin else "T1-HTTP-PROTECTED", "asks for credentials (401/403 or login redirect)")
        elif port in db_ports:
            add("T1-DB-REACHABLE", f"{db_ports[port]} port answers")
        else:
            add("T1-UNKNOWN-OPEN", "HTTP server with no content on the tested paths: check what it serves")
    elif proto == "ssh":
        add("T1-SSH", "SSH reachable; version string recorded in the banner")
    elif proto == "vnc":
        add("T1-VNC-REACHABLE", "VNC/RFB reachable from this device")
    elif port in db_ports:
        add("T1-DB-REACHABLE", f"{db_ports[port]} port reachable from this device")
    elif admin:
        add("T1-ADMIN-PROTECTED", "admin port reachable; protocol not identified")
    else:
        add("T1-UNKNOWN-OPEN", f"protocol {proto or 'unknown'}: find out what listens there")
    return out


SERVE_URL_RE = re.compile(r"^\s*(https?|tcp|tls-terminated-tcp)://\[?[A-Za-z0-9.:-]+?\]?(?::(\d{1,5}))?(?:/|\s|$)")


def parse_serve(text):
    """Ports published by `tailscale serve` (or Funnel) from `tailscale serve status` text or `--json` output.
    These services usually listen on loopback on the target and are republished on the tailnet by tailscaled,
    so they do NOT appear as non-loopback listeners in `ss`/`lsof`: without this list T1.2 would miss them."""
    ports, funnel = set(), set()
    try:
        d = json.loads(text)
        for k in (d.get("TCP") or {}):
            if str(k).isdigit():
                ports.add(int(k))
        for hostport, on in (d.get("AllowFunnel") or {}).items():
            if on and ":" in hostport and hostport.rsplit(":", 1)[1].isdigit():
                funnel.add(int(hostport.rsplit(":", 1)[1]))
        return ports, funnel
    except ValueError:
        pass
    for line in text.splitlines():
        m = SERVE_URL_RE.match(line)
        if not m:
            continue
        scheme, port = m.group(1), m.group(2)
        p = int(port) if port else (80 if scheme == "http" else 443)
        if 0 < p < 65536:
            ports.add(p)
            if "funnel on" in line.lower():
                funnel.add(p)
    return ports, funnel


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", action="append", help="target IP or name (repeatable)")
    ap.add_argument("--ports", help="ports to test, e.g. 22,80,8000-8010")
    ap.add_argument("--ss-file", help="ss -ltnp or lsof -nP -iTCP -sTCP:LISTEN output copied from the target")
    ap.add_argument("--admin-ports", default="", help="ports you mark as admin/agent-control")
    ap.add_argument("--serve-file", help="`tailscale serve status` (text or --json) copied from the target: ports "
                    "republished from loopback to the tailnet, which ss/lsof do not show as reachable")
    ap.add_argument("--path", action="append", default=[], help="extra HTTP path to GET (plain path, no query)")
    ap.add_argument("--out", help="JSON evidence file (e.g. ./audit/evidence/T1-reach.json)")
    ap.add_argument("--rate", type=float, default=3.0)
    ap.add_argument("--max-requests", type=int, default=400)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--allow-public-target", action="store_true")
    ap.add_argument("--parse-ss", metavar="FILE", help="only parse a listener list and print the reachable ports")
    args = ap.parse_args()
    os.umask(0o077)

    if args.parse_ss:
        reach, loop = parse_listeners(open(args.parse_ss, encoding="utf-8", errors="replace").read())
        print(json.dumps({"ports": ",".join(str(r["port"]) for r in reach), "listeners": reach,
                          "loopback_only_excluded": [r["port"] for r in loop]}, indent=2))
        return 0
    if not args.target or not args.out:
        ap.error("--target and --out are required")
    if not (0 < args.rate <= 20):
        ap.error("--rate must be in (0, 20]")
    for p in args.path:
        if not re.match(r"^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$", p) or "/.." in p:
            ap.error(f"--path must be a plain path: {p}")
    try:
        ports = parse_ports(args.ports) if args.ports else set()
        admin = parse_ports(args.admin_ports)
    except ValueError as e:
        ap.error(str(e))
    listeners, loop_only = [], []
    if args.ss_file:
        try:
            listeners, loop_only = parse_listeners(open(args.ss_file, encoding="utf-8", errors="replace").read())
        except OSError as e:
            ap.error(f"cannot read --ss-file: {e}")
        ports |= {r["port"] for r in listeners}
    serve_ports, funnel_ports = set(), set()
    if args.serve_file:
        try:
            serve_ports, funnel_ports = parse_serve(open(args.serve_file, encoding="utf-8", errors="replace").read())
        except OSError as e:
            ap.error(f"cannot read --serve-file: {e}")
        ports |= serve_ports
    ports |= admin - {r["port"] for r in loop_only}
    if not ports:
        ap.error("no port to test: give --ports and/or --ss-file")
    paths = list(dict.fromkeys(DEFAULT_PATHS + args.path))
    budget = Budget(args.rate, args.max_requests)
    targets, items, findings = [], [], []
    for t in args.target:
        host = t.strip().lower().rstrip(".").strip("[]")
        try:
            ip = str(ipaddress.ip_address(host))
            sni = None
        except ValueError:
            try:
                ip = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)[0][4][0]
            except OSError as e:
                targets.append({"target": host, "status": "not_checked", "reason": f"cannot resolve: {type(e).__name__}"})
                continue
            sni = host
        if not allowed_target(ip, args.allow_public_target):
            targets.append({"target": host, "ip": ip, "status": "refused",
                            "reason": "not a private/CGNAT/link-local address; use --allow-public-target only for a machine you own"})
            continue
        targets.append({"target": host, "ip": ip, "status": "scanned"})
        for port in sorted(ports):
            rec = scan_port(ip, host, sni, port, admin, paths, budget, args.timeout)
            rec["target"] = host
            lst = next((r for r in listeners if r["port"] == port), None)
            if lst:
                rec["listener"] = {"bind": lst["bind"], "process": lst["process"]}
                if rec.get("state") in ("closed", "filtered"):
                    rec["note"] = "listens on a non-loopback address but is not reachable from this device (firewall/ACL works from here)"
            items.append(rec)
            for f in findings_for(rec, DB_PORTS):
                f["target"] = host
                findings.append(f)
    for p in sorted(funnel_ports):
        findings.append({"rule": "T1-FUNNEL-PUBLIC", "severity": "HIGH", "port": p, "target": "internet",
                         "detail": "published with Tailscale Funnel: reachable from the whole internet, not only the tailnet"})
    not_checked = [i for i in items if i.get("state") == "not_checked" or i.get("reason")] + \
                  [t for t in targets if t["status"] != "scanned"]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (order[f["severity"]], f["target"], f["port"]))
    report = {"check": "T1-neighbour-reach", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "targets": targets, "ports_tested": sorted(ports), "admin_ports": sorted(admin),
              "loopback_only_excluded": [r["port"] for r in loop_only],
              "serve_ports": sorted(serve_ports), "funnel_ports": sorted(funnel_ports), "paths": paths,
              "requests_used": budget.used, "max_requests": args.max_requests,
              "coverage": "INCOMPLETE" if not_checked or not items else "COMPLETE",
              "summary": {s: sum(1 for f in findings if f["severity"] == s) for s in order},
              "findings": findings, "ports": items}
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
    os.chmod(args.out, 0o600)
    print(json.dumps({"coverage": report["coverage"], **report["summary"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
