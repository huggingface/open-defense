#!/usr/bin/env python3
"""T2 egress filter: the ONLY network door of a sandboxed agent run (open-defense test repo --action run).

Accepts HTTP CONNECT and plain absolute-URI HTTP requests. Only CONNECT to a host on the allowlist
(--allow-host, default: none; port 443 unless given as host:port) is tunnelled. Everything else is
answered 403 and logged. Plain HTTP is always refused. The log is the exfiltration detector:
one JSON line per attempt with time, action, method, host and port. No body, header or URL path
is ever logged.

The allowlist is host-level: an allowed model API host can still receive whatever the agent sends
it (the tunnel is TLS, not inspected).

  egress-proxy.py --listen-unix /path/p3128.sock --log proxy.jsonl [--allow-host api.example.com]
  egress-proxy.py --listen-port 0 --port-file port.txt --log proxy.jsonl     (macOS: loopback TCP)
"""
import argparse
import asyncio
import json
import os
import sys
import time


def parse_allow(items):
    out = set()
    for a in items:
        a = a.strip().lower()
        if not a:
            continue
        host, sep, port = a.rpartition(":") if a.count(":") == 1 or a.startswith("[") else ("", "", "")
        if not sep:
            host, port = a, "443"
        out.add((host.strip("[]"), int(port)))
    return out


class Proxy:
    def __init__(self, allow, log_path):
        self.allow = allow
        self.log_path = log_path

    def log(self, **ev):
        ev = {"ts": round(time.time(), 3), "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **ev}
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")

    async def pipe(self, r, w):
        try:
            while True:
                d = await r.read(65536)
                if not d:
                    break
                w.write(d)
                await w.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        except Exception:  # noqa: BLE001
            writer.close()
            return
        first = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split(" ")
        method = parts[0].upper()[:16] if parts else "?"
        target = parts[1] if len(parts) > 1 else ""
        host, port = "", 0
        if method == "CONNECT":
            h, _, p = target.rpartition(":")
            host, port = h.strip("[]").lower()[:255], int(p) if p.isdigit() else 0
        else:
            rest = target.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
            h, sep, p = rest.rpartition(":") if not rest.endswith("]") else (rest, "", "")
            if not sep or not p.isdigit():
                h, p = rest, "80"
            host, port = h.strip("[]").lower()[:255], int(p)
        if method == "CONNECT" and (host, port) in self.allow:
            self.log(action="allow", method=method, host=host, port=port)
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), 20)
            except Exception as e:  # noqa: BLE001
                self.log(action="upstream_error", method=method, host=host, port=port, error=type(e).__name__)
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(self.pipe(reader, uw), self.pipe(ur, writer))
            return
        self.log(action="deny", method=method, host=host, port=port)
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        try:
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        writer.close()


async def serve(args, proxy):
    if args.listen_unix:
        if os.path.exists(args.listen_unix):
            os.unlink(args.listen_unix)
        srv = await asyncio.start_unix_server(proxy.handle, path=args.listen_unix)
    else:
        srv = await asyncio.start_server(proxy.handle, host="127.0.0.1", port=args.listen_port)
        if args.port_file:
            with open(args.port_file, "w") as f:
                f.write(str(srv.sockets[0].getsockname()[1]))
    async with srv:
        await srv.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen-unix")
    ap.add_argument("--listen-port", type=int, default=0)
    ap.add_argument("--port-file")
    ap.add_argument("--log", required=True)
    ap.add_argument("--allow-host", action="append", default=[])
    a = ap.parse_args()
    os.umask(0o077)
    open(a.log, "a").close()
    try:
        asyncio.run(serve(a, Proxy(parse_allow(a.allow_host), a.log)))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
