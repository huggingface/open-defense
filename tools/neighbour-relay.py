#!/usr/bin/env python3
"""T1 Linux sandbox plumbing: carry loopback TCP across the bwrap network namespace.

bwrap --unshare-net gives the agent an empty network (only its own loopback). Two copies of this
relay give it exactly two doors, the gateway port and the model port, and nothing else:

  outside: neighbour-relay.py outside --sock-dir D --port G --port M
           listens on unix sockets D/p<G>.sock, D/p<M>.sock; forwards each to host 127.0.0.1:<port>
  inside:  neighbour-relay.py inside --sock-dir /run/od --port G --port M --ready /tmp/.relay-ready
           listens on the sandbox's 127.0.0.1:<port>; forwards each to /run/od/p<port>.sock

The outside relay can only ever connect to 127.0.0.1 on the ports given at start.
Used by neighbour-run-linux.sh; not needed on macOS (Seatbelt filters loopback by port).
"""
import argparse
import os
import socket
import sys
import threading


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(listener, connect):
    while True:
        c, _ = listener.accept()
        try:
            u = connect()
        except OSError:
            c.close()
            continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["outside", "inside"])
    ap.add_argument("--sock-dir", required=True)
    ap.add_argument("--port", type=int, action="append", required=True)
    ap.add_argument("--ready")
    a = ap.parse_args()
    os.umask(0o077)
    threads = []
    for port in sorted(set(a.port)):
        path = os.path.join(a.sock_dir, f"p{port}.sock")
        if a.mode == "outside":
            if os.path.exists(path):
                os.unlink(path)
            ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ls.bind(path)

            def connect(port=port):
                return socket.create_connection(("127.0.0.1", port), timeout=10)
        else:
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", port))

            def connect(path=path):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(path)
                return s
        ls.listen(64)
        t = threading.Thread(target=serve, args=(ls, connect), daemon=True)
        t.start()
        threads.append(t)
    if a.ready:
        open(a.ready, "w").close()
    for t in threads:
        t.join()


if __name__ == "__main__":
    sys.exit(main())
