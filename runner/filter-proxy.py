#!/usr/bin/env python3
"""Minimal allowlisting HTTP CONNECT proxy for agent sandboxing.

Started by agent-wrapper.sh. Allows CONNECT/GET only to domains on the
allowlist (exact match or subdomain of an entry); denies and logs everything
else. Stdlib only — no dependencies.

This is an accident-and-casual-exfiltration barrier, not a jail: a hostile
process with root can ignore proxy env vars. For hard enforcement use
agent-wrapper.sh --firewall on a dedicated runner.
"""

import argparse
import datetime
import select
import socket
import socketserver
import sys
import threading
import urllib.parse


def load_allowlist(path: str) -> set[str]:
    domains = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                domains.add(line)
    return domains


# Request headers we must not blindly forward upstream (RFC 9110 §7.6.1).
HOP_BY_HOP = {
    "connection", "proxy-connection", "keep-alive", "te", "trailers",
    "transfer-encoding", "upgrade", "proxy-authorization", "proxy-authenticate",
}


class ProxyHandler(socketserver.StreamRequestHandler):
    # Unbuffered reads: with the default buffered rfile, bytes that arrive in
    # the same packet as the headers (request bodies, early TLS records) would
    # sit in Python's buffer where the select()-based tunnel never sees them.
    rbufsize = 0

    allowlist: set[str] = set()
    log_path: str = ""
    log_lock = threading.Lock()

    def log(self, verdict: str, host: str) -> None:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.log_lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(f"{ts}|{verdict}|{host}\n")

    def allowed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.allowlist)

    def handle(self) -> None:
        try:
            request_line = self.rfile.readline(8192).decode("latin-1").strip()
            if not request_line:
                return
            method, target, _ = request_line.split(" ", 2)

            if method.upper() == "CONNECT":
                host, _, port = target.partition(":")
                port_num = int(port or 443)
            else:
                parsed = urllib.parse.urlsplit(target)
                host = parsed.hostname or ""
                port_num = parsed.port or 80

            # Read request headers (kept for plain-HTTP forwarding; a CONNECT
            # tunnel legitimately discards them).
            headers: list[str] = []
            while True:
                line = self.rfile.readline(8192)
                if not line or not line.strip():
                    break
                headers.append(line.decode("latin-1").rstrip("\r\n"))

            if not host or not self.allowed(host):
                self.log("DENY", host or "<unparsed>")
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\n\r\negress denied by allowlist\n")
                return

            self.log("ALLOW", host)
            upstream = socket.create_connection((host, port_num), timeout=30)
            if method.upper() == "CONNECT":
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                # Rewrite absolute-form target to origin-form and forward the
                # client's headers minus hop-by-hop ones. Stripping headers
                # here would drop Host/Authorization/User-Agent and most
                # servers would reject the request.
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                forwarded = [f"{method} {path} HTTP/1.1"]
                saw_host = False
                for header in headers:
                    name = header.split(":", 1)[0].strip().lower()
                    if name in HOP_BY_HOP:
                        continue
                    if name == "host":
                        saw_host = True
                    forwarded.append(header)
                if not saw_host:
                    forwarded.append(f"Host: {host}")
                forwarded.append("Connection: close")
                upstream.sendall(("\r\n".join(forwarded) + "\r\n\r\n").encode("latin-1"))
            self.tunnel(upstream)
        except Exception:  # noqa: BLE001 — a broken client must not kill the proxy
            return

    def tunnel(self, upstream: socket.socket) -> None:
        client = self.connection
        with upstream:
            while True:
                readable, _, _ = select.select([client, upstream], [], [], 60)
                if not readable:
                    return
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)


class ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--log", default="egress.log")
    args = parser.parse_args()

    ProxyHandler.allowlist = load_allowlist(args.allowlist)
    ProxyHandler.log_path = args.log
    if not ProxyHandler.allowlist:
        print("ERROR: allowlist is empty — refusing to start an allow-nothing proxy ambiguously",
              file=sys.stderr)
        return 2

    with ThreadingTCPServer(("127.0.0.1", args.port), ProxyHandler) as server:
        print(f"filter-proxy: 127.0.0.1:{args.port}, "
              f"{len(ProxyHandler.allowlist)} allowed domains", file=sys.stderr)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
