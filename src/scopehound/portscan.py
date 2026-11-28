"""Asynchronous TCP connect scanner with lightweight service and banner detection.

A connect scan (full TCP handshake) needs no special privileges and is honest about what it does:
it opens a normal connection, reads a short banner if one is offered, and closes. Every connection
is cleared by the scope Guard first.
"""
from __future__ import annotations

import asyncio
import re
import ssl
from typing import Dict, List, Optional, Tuple

from .models import Service
from .scope import Guard

# A pragmatic default: common services, not all 65535 ports.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 587, 631, 993, 995,
    1025, 1433, 1521, 1723, 2049, 2082, 2083, 2375, 2376, 2379, 3000, 3306, 3389, 4444, 5000, 5432,
    5601, 5672, 5900, 5984, 6379, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8500, 8888, 9000, 9042,
    9090, 9200, 9300, 11211, 15672, 27017, 27018, 50070,
]

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
    135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 2379: "etcd",
    3000: "http-dev", 3306: "mysql", 3389: "rdp", 5000: "http-dev", 5432: "postgres", 5601: "kibana",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-alt", 8081: "http-alt", 8088: "http-alt", 8443: "https-alt",
    8500: "consul", 8888: "http-alt", 9000: "http-alt", 9042: "cassandra", 9090: "http-alt",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached", 15672: "rabbitmq-mgmt",
    27017: "mongodb", 27018: "mongodb", 50070: "hadoop",
}
TLS_PORTS = {443, 465, 993, 995, 8443, 2376}
HTTP_PORTS = {80, 443, 2375, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8500,
              8888, 9000, 9090, 9200, 15672, 50070}
PROBES: Dict[int, bytes] = {
    6379: b"INFO\r\n", 11211: b"stats\r\n", 25: b"", 2375: b"GET /version HTTP/1.0\r\n\r\n",
}

_BANNER_SIG = [
    (re.compile(rb"SSH-([\d.]+)-(\S+)"), "ssh", rb"\2"),
    (re.compile(rb"^220[- ].*?(?:ESMTP|SMTP)\s*(\S+)?", re.I), "smtp", rb"\1"),
    (re.compile(rb"^220[- ].*FTP", re.I), "ftp", b""),
    (re.compile(rb"redis_version:([\d.]+)"), "redis", rb"\1"),
    (re.compile(rb"^HTTP/1\.[01] "), "http", b""),
    (re.compile(rb"^\* OK.*IMAP", re.I), "imap", b""),
    (re.compile(rb"mongodb", re.I), "mongodb", b""),
]


def parse_ports(spec: str) -> List[int]:
    if spec.strip().lower() in ("top", "default", ""):
        return list(TOP_PORTS)
    if spec.strip().lower() == "all":
        return list(range(1, 65536))
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif part:
            ports.append(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError(f"port out of range: {bad[:5]}")
    return sorted(set(ports))


async def _tls_handshake(host: str, ip: str, port: int, timeout: float):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host if host != ip else None), timeout)
    return reader, writer


async def scan_port(host: str, ip: str, port: int, guard: Guard, timeout: float = 3.0) -> Optional[Service]:
    if not guard.check("connect", ip, port, host):
        return None
    use_tls = port in TLS_PORTS
    reader = writer = None
    try:
        try:
            if use_tls:
                reader, writer = await _tls_handshake(host, ip, port, timeout)
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (ConnectionRefusedError, asyncio.TimeoutError, OSError, ssl.SSLError):
            if use_tls:  # port open but not TLS? try plain
                try:
                    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
                    use_tls = False
                except (ConnectionRefusedError, asyncio.TimeoutError, OSError):
                    return None
            else:
                return None

        svc = Service(host=host, ip=ip, port=port, name=PORT_NAMES.get(port, "unknown"), tls=use_tls)
        banner = await _grab_banner(reader, writer, port, timeout)
        if banner:
            svc.banner = banner.decode("latin-1", "replace")[:400].strip()
            _fingerprint(svc, banner)
        return svc
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                pass


async def _grab_banner(reader, writer, port: int, timeout: float) -> bytes:
    try:
        probe = PROBES.get(port, b"")
        if probe:
            writer.write(probe)
            await writer.drain()
        return await asyncio.wait_for(reader.read(2048), min(timeout, 2.5))
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return b""


def _fingerprint(svc: Service, banner: bytes) -> None:
    for pattern, name, product in _BANNER_SIG:
        m = pattern.search(banner)
        if m:
            svc.name = name
            if product:
                try:
                    svc.product = m.expand(product).decode("latin-1", "replace").strip()
                except (re.error, IndexError, TypeError):
                    pass
            return


async def scan_host(host: str, ip: str, ports: List[int], guard: Guard, concurrency: int = 200,
                    timeout: float = 3.0) -> List[Service]:
    sem = asyncio.Semaphore(concurrency)
    results: List[Service] = []

    async def one(port: int):
        async with sem:
            svc = await scan_port(host, ip, port, guard, timeout)
            if svc:
                results.append(svc)

    await asyncio.gather(*(one(p) for p in ports))
    results.sort(key=lambda s: s.port)
    return results


def is_http(svc: Service) -> bool:
    return svc.port in HTTP_PORTS or svc.name.startswith("http") or svc.tls
