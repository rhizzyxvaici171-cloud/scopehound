"""A small asynchronous DNS client (A / AAAA / CNAME), so ScopeHound can see CNAME chains and
NXDOMAIN answers that the operating system's resolver hides. Falls back to the system resolver
when UDP to the configured resolver is blocked."""
from __future__ import annotations

import asyncio
import random
import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

A, CNAME, AAAA = 1, 5, 28
NOERROR, NXDOMAIN = 0, 3


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) < 64:
            raise ValueError(f"bad DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # recursion desired
    return header + encode_name(name) + struct.pack("!HH", qtype, 1)


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = offset
    for _ in range(128):  # loop guard against malicious compression pointers
        length = data[offset]
        if length & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            jumped = True
            offset = ptr
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels), end
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    raise ValueError("DNS name too long or looping")


@dataclass
class Answer:
    name: str
    rtype: int
    ttl: int
    value: str


def parse_response(data: bytes) -> Tuple[int, int, List[Answer]]:
    """Return (id, rcode, answers)."""
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(data, offset)
        offset += 4
    answers = []
    for _ in range(an):
        name, offset = _read_name(data, offset)
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        if rtype == A and rdlen == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == AAAA and rdlen == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == CNAME:
            value, _ = _read_name(data, offset)
        else:
            value = rdata.hex()
        answers.append(Answer(name.lower(), rtype, ttl, value.lower() if rtype == CNAME else value))
        offset += rdlen
    return qid, flags & 0x000F, answers


class _UDPQuery(asyncio.DatagramProtocol):
    def __init__(self, payload: bytes):
        self.payload = payload
        self.future: asyncio.Future = asyncio.get_running_loop().create_future()

    def connection_made(self, transport):
        transport.sendto(self.payload)

    def datagram_received(self, data, addr):
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc):
        if not self.future.done():
            self.future.set_exception(exc)


@dataclass
class Resolution:
    name: str
    ips: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    nxdomain: bool = False
    error: str = ""


class Resolver:
    def __init__(self, servers: Optional[List[str]] = None, timeout: float = 2.0, retries: int = 2):
        self.servers = servers or ["1.1.1.1", "8.8.8.8"]
        self.timeout = timeout
        self.retries = retries
        self._udp_broken = False

    async def query(self, name: str, qtype: int) -> Tuple[int, List[Answer]]:
        last_exc: Optional[Exception] = None
        loop = asyncio.get_running_loop()
        for attempt in range(self.retries + 1):
            server = self.servers[attempt % len(self.servers)]
            qid = random.randint(0, 0xFFFF)
            transport = None
            try:
                transport, proto = await loop.create_datagram_endpoint(
                    lambda: _UDPQuery(build_query(name, qtype, qid)), remote_addr=(server, 53))
                data = await asyncio.wait_for(proto.future, self.timeout)
                rid, rcode, answers = parse_response(data)
                if rid != qid:
                    raise ValueError("DNS id mismatch")
                return rcode, answers
            except (OSError, asyncio.TimeoutError, ValueError, struct.error, IndexError) as exc:
                last_exc = exc
            finally:
                if transport is not None:
                    transport.close()
        raise last_exc or TimeoutError(name)

    async def resolve(self, name: str) -> Resolution:
        res = Resolution(name.lower().rstrip("."))
        if not self._udp_broken:
            try:
                rcode, answers = await self.query(res.name, A)
                res.nxdomain = rcode == NXDOMAIN
                res.cnames = [a.value for a in answers if a.rtype == CNAME]
                res.ips = sorted({a.value for a in answers if a.rtype == A})
                return res
            except Exception as exc:  # resolver unreachable: fall back to the OS
                res.error = str(exc)
                if isinstance(exc, OSError):
                    self._udp_broken = True
        return await self._system(res)

    async def _system(self, res: Resolution) -> Resolution:
        loop = asyncio.get_running_loop()
        try:
            canonical, aliases, ips = await loop.run_in_executor(None, socket.gethostbyname_ex, res.name)
            res.ips = sorted(set(ips))
            res.cnames = [canonical.lower()] if canonical.lower() != res.name else []
            res.error = ""
        except socket.gaierror as exc:
            res.nxdomain = exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -999), 11001)
            res.error = "" if res.nxdomain else str(exc)
        return res
