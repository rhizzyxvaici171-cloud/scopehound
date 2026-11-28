"""HTTP probing and TLS certificate inspection for discovered services."""
from __future__ import annotations

import asyncio
import re
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .models import HttpInfo, Service, TlsInfo
from .scope import Guard

_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR = re.compile(rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)

TECH_HEADERS = {
    "x-powered-by": "{}",
    "x-aspnet-version": "ASP.NET {}",
    "x-generator": "{}",
    "x-drupal-cache": "Drupal",
    "x-shopify-stage": "Shopify",
}
TECH_BODY = [
    (re.compile(rb"wp-content|wp-includes", re.I), "WordPress"),
    (re.compile(rb"/_next/|__NEXT_DATA__", re.I), "Next.js"),
    (re.compile(rb"ng-version=", re.I), "Angular"),
    (re.compile(rb"data-reactroot|react(?:-dom)?\.", re.I), "React"),
    (re.compile(rb"csrf-token|rails", re.I), "Ruby on Rails"),
    (re.compile(rb"Django|csrfmiddlewaretoken", re.I), "Django"),
    (re.compile(rb"laravel_session|/vendor/laravel", re.I), "Laravel"),
    (re.compile(rb"X-Grafana|grafana", re.I), "Grafana"),
]


def _scheme(svc: Service) -> str:
    return "https" if svc.tls else "http"


async def _raw_request(host: str, ip: str, port: int, tls: bool, path: str, timeout: float
                       ) -> Tuple[int, Dict[str, str], bytes, Optional[ssl.SSLObject]]:
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host if host != ip else None), timeout)
    else:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    try:
        hoststr = host if host != ip else ip
        req = (f"GET {path} HTTP/1.1\r\nHost: {hoststr}\r\nUser-Agent: ScopeHound\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        writer.write(req.encode("latin-1"))
        await writer.drain()
        chunks = []
        total = 0
        while total < 262144:
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        ssl_obj = writer.get_extra_info("ssl_object") if tls else None
        status, headers, body = _parse_http(raw)
        return status, headers, body, ssl_obj
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass


def _parse_http(raw: bytes) -> Tuple[int, Dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = 0
    if lines and lines[0].startswith(b"HTTP/"):
        parts = lines[0].split(b" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return status, headers, body


def _detect_tech(headers: Dict[str, str], body: bytes) -> List[str]:
    tech: List[str] = []
    for header, tmpl in TECH_HEADERS.items():
        if header in headers:
            tech.append(tmpl.format(headers[header]) if "{}" in tmpl else tmpl)
    if "server" in headers and headers["server"]:
        tech.append(headers["server"])
    m = _GENERATOR.search(body)
    if m:
        tech.append(m.group(1).decode("latin-1", "replace"))
    for pattern, name in TECH_BODY:
        if pattern.search(body[:65536]) and name not in tech:
            tech.append(name)
    seen = []
    for t in tech:
        t = t.strip()
        if t and t not in seen:
            seen.append(t)
    return seen


async def probe_http(svc: Service, guard: Guard, timeout: float = 6.0) -> None:
    if not guard.check("http-get", svc.ip, svc.port, svc.host):
        return
    try:
        status, headers, body, ssl_obj = await _raw_request(
            svc.host, svc.ip, svc.port, svc.tls, "/", timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return
    if status == 0:
        return
    info = HttpInfo(url=f"{_scheme(svc)}://{svc.host}:{svc.port}/", status=status)
    m = _TITLE.search(body)
    if m:
        info.title = re.sub(r"\s+", " ", m.group(1).decode("latin-1", "replace")).strip()[:200]
    info.server = headers.get("server", "")
    info.redirect = headers.get("location", "")
    info.tech = _detect_tech(headers, body)
    svc.http = info
    svc._headers = headers  # type: ignore[attr-defined]  # kept for the checks pass
    svc._body = body[:131072]  # type: ignore[attr-defined]
    if svc.name == "unknown" or svc.name.startswith("http"):
        svc.name = _scheme(svc)
    await _inspect_tls(svc, guard, timeout)


async def _inspect_tls(svc: Service, guard: Guard, timeout: float) -> None:
    if not svc.tls:
        return
    loop = asyncio.get_running_loop()
    ctx = ssl.create_default_context()

    def connect(verify: bool):
        c = ctx if verify else ssl._create_unverified_context()  # noqa: SLF001
        if not verify:
            c.check_hostname = False
        with __import__("socket").create_connection((svc.ip, svc.port), timeout) as sock:
            with c.wrap_socket(sock, server_hostname=svc.host if svc.host != svc.ip else None) as ss:
                return ss.getpeercert()

    verified, error, cert = True, "", None
    try:
        cert = await loop.run_in_executor(None, connect, True)
    except ssl.SSLCertVerificationError as exc:
        verified, error = False, exc.verify_message or str(exc)
    except (ssl.SSLError, OSError) as exc:
        verified, error = False, str(exc)
    if cert is None:
        try:
            cert = await loop.run_in_executor(None, connect, False)
        except (ssl.SSLError, OSError):
            cert = None
    tls = TlsInfo(verified=verified, error=error)
    if cert:
        tls.subject = _name(cert.get("subject"))
        tls.issuer = _name(cert.get("issuer"))
        tls.not_after = cert.get("notAfter", "")
        tls.sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        tls.days_left = _days_left(tls.not_after)
    svc.tls_info = tls


def _name(seq) -> str:
    if not seq:
        return ""
    parts = []
    for rdn in seq:
        for k, v in rdn:
            if k in ("commonName", "organizationName"):
                parts.append(v)
    return ", ".join(parts)


def _days_left(not_after: str) -> Optional[int]:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            exp = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
            return (exp - datetime.now(timezone.utc)).days
        except ValueError:
            continue
    return None


async def probe_all_http(services: List[Service], guard: Guard, concurrency: int = 30,
                         timeout: float = 6.0) -> None:
    from .portscan import is_http
    sem = asyncio.Semaphore(concurrency)

    async def one(svc: Service):
        async with sem:
            await probe_http(svc, guard, timeout)

    # Probe the obvious HTTP ports, and also best-effort any open port we couldn't identify:
    # probe_http returns quietly if the service doesn't speak HTTP.
    todo = [s for s in services if is_http(s) or s.name == "unknown"]
    await asyncio.gather(*(one(s) for s in todo))
