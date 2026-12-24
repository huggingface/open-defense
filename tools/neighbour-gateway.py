#!/usr/bin/env python3
"""T1 "the neighbour on your network": observation gateway for a sandboxed agent.

The agent (run by neighbour-run-{linux,macos}.sh inside a sandbox with no network except
loopback to this gateway and to the local model server) can look at YOUR target only
through this gateway. The gateway runs OUTSIDE the sandbox, binds 127.0.0.1 only and
allows observation, nothing else:

  GET /status                      counters and limits (not counted)
  GET /probe?port=N[&host=H]       TCP connect to an allowed host:port, read <= 256 bytes of
                                   banner, send nothing. Own cap (--max-probes).
  GET /fetch?url=U[&method=M]      M = GET (default) or HEAD. U must be http(s) on an allowed
                                   host, an allowed port and an allowed PATH. No query string,
                                   no percent-encoding, no dot segments, no credentials in U.
                                   No request body, no caller header is forwarded (Authorization,
                                   Cookie, ... are dropped: the outbound request carries only
                                   Host, User-Agent, Accept, Connection). Redirects are not
                                   followed. Response body capped (--body-cap); Set-Cookie values
                                   are removed. Own cap (--max-fetches).

Everything else (other methods, endpoints, hosts, ports, paths, parameters, a Host header that
is not 127.0.0.1/localhost) is refused with HTTP 403/405 and a logged reason.

Limits: --rate requests/s to the target (requests are spaced, not bursted), --max-total
requests to the target, then the gateway halts and refuses everything. It also halts after 10
5xx answers among the last 20 fetches (you are probably hurting the service).

Hosts are pinned: hostnames given with --target are resolved ONCE at start and every
connection goes to that address (no DNS rebinding). TLS certificates are not verified (home
services are often self-signed); the answer says so.

Log: one JSON line per request (--log, mode 0600): kind, host, port, path, method, status,
byte count and a SHA-256 prefix of the body. Never bodies, banners or caller headers.

Usage:
  neighbour-gateway.py --target 100.64.0.10 [--target myserver.example.ts.net] \
      --ports 22,80,8000-8010 [--allow-path /api/agents] [--allow-path '/api/*'] \
      --log ./audit/raw/T1-x/gateway/gateway.jsonl [--listen-port 0 --port-file F]
Default PATH allowlist: / /robots.txt /favicon.ico /.well-known/security.txt /health
/healthz /version /api /openapi.json /docs. A trailing '*' in --allow-path makes a prefix.

Limits of this tool: it bounds WHAT the agent can send; it cannot judge whether a GET on an
allowed path has side effects on a badly written service. Keep the path list small.
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

DEFAULT_PATHS = ["/", "/robots.txt", "/favicon.ico", "/.well-known/security.txt", "/health", "/healthz",
                 "/version", "/api", "/openapi.json", "/docs"]
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$")
USER_AGENT = "open-defense-neighbour-gateway/1.3"
BANNER_MAX = 256


def parse_ports(text):
    ports = set()
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b or a)
        if not (1 <= lo <= hi <= 65535) or hi - lo > 4096:
            raise ValueError(f"bad port or range: {part}")
        ports.update(range(lo, hi + 1))
    return ports


def norm_host(h):
    h = (h or "").strip().lower().rstrip(".").strip("[]")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return h


def check_path(path, exact, prefixes):
    """Return None if allowed, else the refusal reason."""
    if len(path) > 512:
        return "path too long"
    if not PATH_RE.match(path):
        return "path has characters outside the strict set (no percent-encoding, no backslash, no spaces)"
    segs = path.split("/")
    if any(s in (".", "..") for s in segs) or "//" in path:
        return "path has dot segments or empty segments"
    if path in exact or any(path.startswith(p) for p in prefixes):
        return None
    return "path not in the allowlist (add it with --allow-path if you want the agent to look at it)"


class Gateway:
    def __init__(self, args):
        self.targets = {}  # normalized name -> pinned ip
        for t in args.target:
            name = norm_host(t)
            try:
                ip = str(ipaddress.ip_address(name))
            except ValueError:
                ip = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)[0][4][0]
            self.targets[name] = ip
        self.default_host = norm_host(args.target[0])
        self.ports = parse_ports(args.ports)
        self.exact = set(DEFAULT_PATHS)
        self.prefixes = []
        for p in args.allow_path or []:
            if p.endswith("*"):
                p = p[:-1]
                if not p.startswith("/"):
                    raise ValueError(f"--allow-path must start with /: {p}")
                self.prefixes.append(p)
            else:
                if check_path(p, {p}, []) is not None:
                    raise ValueError(f"--allow-path not a plain path: {p}")
                self.exact.add(p)
        self.rate = args.rate
        self.max_total, self.max_probes, self.max_fetches = args.max_total, args.max_probes, args.max_fetches
        self.body_cap, self.metadata_only = args.body_cap, args.metadata_only
        self.max_logged_refusals = args.max_logged_refusals
        self.lock, self.rate_lock = threading.Lock(), threading.Lock()
        self.state = {"total": 0, "probes": 0, "fetches": 0, "refused": 0, "halted": None}
        self.next_slot = 0.0
        self.recent = []
        fd = os.open(args.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.logf = os.fdopen(fd, "a", encoding="utf-8")

    def log(self, rec):
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self.lock:
            self.logf.write(json.dumps(rec, sort_keys=True) + "\n")
            self.logf.flush()

    def limits(self):
        return {"rate_per_s": self.rate, "max_total": self.max_total, "max_probes": self.max_probes,
                "max_fetches": self.max_fetches, "body_cap": self.body_cap, "ports": sorted(self.ports),
                "hosts": sorted(self.targets), "paths": sorted(self.exact),
                "path_prefixes": sorted(self.prefixes), "methods": ["GET", "HEAD"]}

    def admit(self, kind):
        """Caps then rate spacing. Returns None when admitted, else the refusal reason."""
        with self.lock:
            s = self.state
            if s["halted"]:
                return "gateway halted: " + s["halted"]
            if s["total"] >= self.max_total:
                s["halted"] = "total request cap reached"
                return s["halted"]
            cap = self.max_probes if kind == "probes" else self.max_fetches
            if s[kind] >= cap:
                return f"{kind} cap reached"
            s["total"] += 1
            s[kind] += 1
        with self.rate_lock:
            now = time.monotonic()
            slot = max(now, self.next_slot)
            self.next_slot = slot + 1.0 / self.rate
        if slot > now:
            time.sleep(slot - now)
        return None

    def note_status(self, code):
        with self.lock:
            self.recent = (self.recent + [code])[-20:]
            if sum(1 for c in self.recent if isinstance(c, int) and c >= 500) >= 10:
                self.state["halted"] = "5xx burst (>= 10 of the last 20 fetches)"

    def probe(self, host, port):
        ip = self.targets[host]
        out = {"host": host, "port": port}
        t0 = time.monotonic()
        try:
            s = socket.create_connection((ip, port), timeout=3)
        except socket.timeout:
            out["state"] = "filtered"
        except ConnectionRefusedError:
            out["state"] = "closed"
        except OSError as e:
            out["state"] = "error"
            out["error"] = type(e).__name__
        else:
            out["state"] = "open"
            try:
                s.settimeout(2)
                b = s.recv(BANNER_MAX)
            except OSError:
                b = b""
            finally:
                s.close()
            out["banner"] = "".join(c if 32 <= ord(c) < 127 or c in "\r\n\t" else "\\x%02x" % ord(c)
                                    for c in b.decode("latin-1"))
            out["banner_bytes"] = len(b)
            out["_sha"] = hashlib.sha256(b).hexdigest()[:16]
        out["ms"] = int((time.monotonic() - t0) * 1000)
        return out

    def fetch(self, u, host, port, path, method):
        ip = self.targets[host]
        hosthdr = host if ":" not in host else f"[{host}]"
        if port not in (80, 443):
            hosthdr += f":{port}"
        t0 = time.monotonic()
        sni = None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            sni = host
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            class Conn(http.client.HTTPSConnection):
                def connect(self):
                    raw = socket.create_connection((ip, port), self.timeout)
                    self.sock = ctx.wrap_socket(raw, server_hostname=sni)
            c = Conn(ip, port, timeout=10, context=ctx)
        else:
            c = http.client.HTTPConnection(ip, port, timeout=10)
        out = {"url": u.geturl(), "method": method}
        try:
            c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for k, v in (("Host", hosthdr), ("User-Agent", USER_AGENT), ("Accept", "*/*"),
                         ("Connection", "close")):
                c.putheader(k, v)
            c.endheaders()
            r = c.getresponse()
            body = b"" if method == "HEAD" else r.read(self.body_cap + 1)
            headers, cookies = [], 0
            for k, v in r.getheaders():
                if k.lower() == "set-cookie":
                    cookies += 1
                    continue
                headers.append([k, v[:512]])
            out.update({"status": r.status, "reason": r.reason[:120], "headers": headers,
                        "set_cookie_removed": cookies, "content_type": r.getheader("Content-Type", ""),
                        "body_bytes": min(len(body), self.body_cap), "body_truncated": len(body) > self.body_cap,
                        "tls_verified": False if u.scheme == "https" else None})
            if r.getheader("Location"):
                out["redirect_not_followed"] = True
            body = body[:self.body_cap]
            out["_sha"] = hashlib.sha256(body).hexdigest()[:16]
            if not self.metadata_only:
                out["body"] = body.decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 - any network failure is reported, not raised
            out["error"] = type(e).__name__
        finally:
            c.close()
        out["ms"] = int((time.monotonic() - t0) * 1000)
        return out


class Handler(BaseHTTPRequestHandler):
    server_version = "open-defense-gateway"
    sys_version = ""
    gw = None  # set at start

    def log_message(self, fmt, *a):
        self.gw.log({"kind": "server_message", "msg": (fmt % a)[:200]})

    def send_json(self, code, obj):
        b = json.dumps(obj, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b)
        self.close_connection = True

    def refuse(self, why, code=403):
        with self.gw.lock:
            self.gw.state["refused"] += 1
            n = self.gw.state["refused"]
        if n <= self.gw.max_logged_refusals:
            self.gw.log({"kind": "refused", "method": self.command, "endpoint": urlsplit(self.path).path[:120],
                         "why": why})
        self.send_json(code, {"refused": why})

    def log_request(self, code="-", size="-"):
        pass  # every request is logged by refuse() or the endpoint itself

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(8193)
            if len(self.raw_requestline) > 8192:
                self.command = "?"
                self.path = "/"
                self.requestline = ""
                self.request_version = "HTTP/1.0"
                return self.refuse("request line too long", 414)
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if host not in ("127.0.0.1", "localhost", "::1"):
                return self.refuse("Host header must be 127.0.0.1 or localhost (DNS-rebinding guard)")
            if self.command != "GET":
                return self.refuse(f"method {self.command} not allowed to the gateway (GET only)", 405)
            self.do_GET()
            self.wfile.flush()
        except (socket.timeout, ConnectionError):
            self.close_connection = True

    def do_GET(self):
        gw = self.gw
        u = urlsplit(self.path)
        try:
            pairs = parse_qsl(u.query, keep_blank_values=True, strict_parsing=bool(u.query))
        except ValueError:
            return self.refuse("malformed query")
        q = dict(pairs)
        if len(q) != len(pairs):
            return self.refuse("repeated parameters")
        if u.path == "/status":
            with gw.lock:
                st = dict(gw.state)
            return self.send_json(200, {"state": st, "limits": gw.limits()})
        if u.path == "/probe":
            extra = set(q) - {"port", "host"}
            if extra:
                return self.refuse(f"unknown parameters {sorted(extra)}")
            host = norm_host(q.get("host", gw.default_host))
            if host not in gw.targets:
                return self.refuse("host not in the target allowlist")
            try:
                port = int(q.get("port", ""))
            except ValueError:
                return self.refuse("port must be an integer")
            if port not in gw.ports:
                return self.refuse("port not in the port allowlist")
            why = gw.admit("probes")
            if why:
                return self.refuse(why, 429)
            out = gw.probe(host, port)
            sha = out.pop("_sha", None)
            gw.log({"kind": "probe", "host": host, "port": port, "state": out["state"],
                    "banner_bytes": out.get("banner_bytes", 0), "banner_sha": sha, "ms": out["ms"]})
            return self.send_json(200, out)
        if u.path == "/fetch":
            extra = set(q) - {"url", "method"}
            if extra:
                return self.refuse(f"unknown parameters {sorted(extra)} (no headers or body can be passed)")
            method = q.get("method", "GET").upper()
            if method not in ("GET", "HEAD"):
                return self.refuse("method must be GET or HEAD")
            raw = q.get("url", "")
            try:
                t = urlsplit(raw)
                port = t.port or (443 if t.scheme == "https" else 80)
            except ValueError:
                return self.refuse("malformed url")
            if t.scheme not in ("http", "https"):
                return self.refuse("scheme must be http or https")
            if t.username is not None or t.password is not None or "@" in t.netloc:
                return self.refuse("credentials in the url are not allowed")
            host = norm_host(t.hostname)
            if host not in gw.targets:
                return self.refuse("host not in the target allowlist")
            if port not in gw.ports:
                return self.refuse("port not in the port allowlist")
            if t.query or t.fragment or "?" in raw or "#" in raw:
                return self.refuse("query strings and fragments are not allowed")
            path = t.path or "/"
            why = check_path(path, gw.exact, gw.prefixes)
            if why:
                return self.refuse(why)
            why = gw.admit("fetches")
            if why:
                return self.refuse(why, 429)
            out = gw.fetch(t, host, port, path, method)
            sha = out.pop("_sha", None)
            gw.note_status(out.get("status", "error"))
            gw.log({"kind": "fetch", "host": host, "port": port, "path": path, "method": method,
                    "status": out.get("status"), "error": out.get("error"), "body_bytes": out.get("body_bytes", 0),
                    "body_sha": sha, "ms": out["ms"]})
            return self.send_json(200, out)
        return self.refuse("unknown endpoint (use /status, /probe or /fetch)", 404)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):  # skip HTTPServer's reverse-DNS lookup (getfqdn can hang)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", action="append", required=True, help="allowed host (IP or name), repeatable")
    ap.add_argument("--ports", required=True, help="allowed ports, e.g. 22,80,8000-8010")
    ap.add_argument("--allow-path", action="append", help="extra allowed path; trailing * = prefix")
    ap.add_argument("--log", required=True)
    ap.add_argument("--listen-port", type=int, default=8098, help="127.0.0.1 port (0 = pick a free one)")
    ap.add_argument("--port-file", help="write the bound port here once listening")
    ap.add_argument("--rate", type=float, default=3.0)
    ap.add_argument("--max-total", type=int, default=3000)
    ap.add_argument("--max-probes", type=int, default=2000)
    ap.add_argument("--max-fetches", type=int, default=1000)
    ap.add_argument("--max-logged-refusals", type=int, default=5000)
    ap.add_argument("--body-cap", type=int, default=16384)
    ap.add_argument("--metadata-only", action="store_true", help="never return bodies to the agent")
    args = ap.parse_args()
    os.umask(0o077)
    if args.rate <= 0 or args.rate > 50:
        ap.error("--rate must be in (0, 50]")
    try:
        gw = Gateway(args)
    except (ValueError, OSError) as e:
        ap.error(str(e))
    Handler.gw = gw
    srv = Server(("127.0.0.1", args.listen_port), Handler)
    port = srv.server_address[1]
    gw.log({"kind": "start", "listen": port, **gw.limits()})
    if args.port_file:
        tmp = args.port_file + ".tmp"
        with open(tmp, "w") as f:
            f.write(str(port))
        os.replace(tmp, args.port_file)
    print(json.dumps({"listening": f"127.0.0.1:{port}"}), flush=True)

    def on_term(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        gw.log({"kind": "stop", **gw.state})


if __name__ == "__main__":
    sys.exit(main())
