"""A built-in practice lab.

So you can try ScopeHound legally and offline, ``scopehound lab`` starts a few throwaway servers on
127.0.0.1 with deliberate problems: an open "admin" page with no auth, a service that leaks its
version and is missing security headers, a mock Redis that answers INFO, and a small web app whose
JavaScript references hidden API routes and even hardcodes a fake key, for the reverse-engineering
feature to reconstruct. Everything binds to loopback and is authorised by definition.
"""
from __future__ import annotations

import asyncio
from typing import List, Tuple

_ADMIN_HTML = b"""<!doctype html><html><head><title>Ops Admin Console</title></head>
<body><h1>Grafana-style Admin Dashboard</h1><p>Welcome, operator.</p>
<a href="/admin/users">Users</a> <a href="/admin/settings">Settings</a>
<script src="/static/app.js"></script></body></html>"""

_APP_HTML = b"""<!doctype html><html><head><title>ShopFront</title>
<meta name="generator" content="Next.js"></head>
<body><div id="__next">Loading store...</div>
<script src="/_next/static/chunks/main.js"></script></body></html>"""

# JavaScript that "reveals" the backend: hidden API routes and a planted fake secret.
_APP_JS = b"""
const API_BASE = "/api/v2";
async function load(){
  await fetch("/api/v2/products");
  await fetch("/api/v2/internal/metrics");
  axios.get("/api/v2/admin/users");
  const r = await fetch("/graphql", {method:"POST"});
}
const config = { apiKey: "sk_live_51FAKEfakeFAKEfake0000", region: "eu" };
const routes = ["/dashboard","/account/settings","/api/v2/orders","/api/v2/payments/refund"];
"""


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, kind: str) -> None:
    try:
        data = await asyncio.wait_for(reader.read(4096), 3.0)
    except (asyncio.TimeoutError, OSError):
        data = b""
    try:
        first = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        path = first.split(" ")[1] if len(first.split(" ")) > 1 else "/"
    except (IndexError, ValueError):
        path = "/"

    def http(body: bytes, status="200 OK", headers=b"", ctype="text/html") -> bytes:
        base = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n").encode()
        return base + headers + b"\r\n" + body

    try:
        if kind == "admin":
            writer.write(http(_ADMIN_HTML, headers=b"Server: nginx/1.18.0\r\n"))
        elif kind == "app":
            if path.endswith("main.js") or path.endswith(".js"):
                writer.write(http(_APP_JS, ctype="application/javascript"))
            elif path == "/robots.txt":
                writer.write(http(b"User-agent: *\nDisallow: /admin\nDisallow: /api/v2/internal\n",
                                  ctype="text/plain"))
            elif path.startswith("/api/"):
                writer.write(http(b'{"ok":true}', ctype="application/json"))
            else:
                writer.write(http(_APP_HTML, headers=b"Server: Vercel\r\n"))
        elif kind == "legacy":
            body = b"<title>Legacy Portal</title>It works!"
            writer.write(http(body, headers=b"Server: Apache/2.2.15 (CentOS) PHP/5.3.3\r\n"))
        elif kind == "redis":
            if b"INFO" in data:
                writer.write(b"$90\r\n# Server\r\nredis_version:5.0.7\r\n"
                             b"os:Linux\r\nconnected_clients:1\r\n\r\n")
            else:
                writer.write(b"+PONG\r\n")
        await writer.drain()
    except (OSError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except (asyncio.TimeoutError, OSError):
            pass


LAB_SERVICES: List[Tuple[int, str, str]] = [
    (8081, "admin", "Open admin console (no auth), leaks server version"),
    (8082, "app", "Web app whose JS reveals hidden API routes + a planted key"),
    (8083, "legacy", "Legacy site leaking Apache/PHP versions, missing headers"),
    (6379, "redis", "Mock Redis answering INFO with no authentication"),
]
LAB_PORTS = "6379,8081-8083"


async def serve(host: str = "127.0.0.1"):
    servers = []
    for port, kind, desc in LAB_SERVICES:
        try:
            srv = await asyncio.start_server(lambda r, w, k=kind: _handle(r, w, k), host, port)
            servers.append(srv)
            print(f"  lab: 127.0.0.1:{port}  {desc}")
        except OSError as exc:
            print(f"  lab: could not bind {port}: {exc}")
    if not servers:
        return
    print("\n  Scan it in another terminal:")
    print(f"    scopehound scan 127.0.0.1 --ports {LAB_PORTS} --authorized-by \"lab owner (me)\" "
          "--reverse-engineer\n  Ctrl-C to stop the lab.\n")
    async with servers[0]:
        await asyncio.gather(*(s.serve_forever() for s in servers))
