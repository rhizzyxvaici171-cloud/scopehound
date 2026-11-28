"""Scope enforcement: the leash.

Nothing in ScopeHound opens a connection without asking the :class:`Guard` first. The guard
checks the hostname against the scope, then checks the address it resolved to, and writes every
decision to an append-only audit log.

Scope file format (one entry per line, ``#`` starts a comment)::

    # authorization: Engagement ACME-2026-11, approved by J. Okafor (CISO), valid until 2026-12-31
    example.com            exactly this host
    *.example.com          any subdomain of example.com (not the apex itself)
    203.0.113.0/24         an address range
    198.51.100.7           a single address
    !vpn.example.com       never touch this host (exclusions win over everything)
    !203.0.113.5           never touch this address
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ScopeError(ValueError):
    pass


def _norm_host(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _is_internal(ip: IPAddr) -> bool:
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast \
        or ip.is_unspecified


@dataclass
class Scope:
    hosts: List[str] = field(default_factory=list)          # exact names
    wildcards: List[str] = field(default_factory=list)      # "example.com" means *.example.com
    networks: List[IPNet] = field(default_factory=list)
    excluded_hosts: List[str] = field(default_factory=list)  # exact names or "*.x" patterns
    excluded_networks: List[IPNet] = field(default_factory=list)
    authorization: str = ""
    strict_ip: bool = False

    # ------------------------------------------------------------- building
    @classmethod
    def parse(cls, text: str) -> "Scope":
        scope = cls()
        for raw in text.splitlines():
            line = raw.strip()
            if line.lower().startswith("# authorization:"):
                scope.authorization = line.split(":", 1)[1].strip()
                continue
            line = line.split("#", 1)[0].strip()
            if line:
                scope.add(line)
        return scope

    @classmethod
    def load(cls, path: str) -> "Scope":
        with open(path, encoding="utf-8") as fh:
            return cls.parse(fh.read())

    def add(self, entry: str) -> None:
        entry = entry.strip()
        exclude = entry.startswith("!")
        if exclude:
            entry = entry[1:].strip()
        net = self._as_network(entry)
        if net is not None:
            (self.excluded_networks if exclude else self.networks).append(net)
            return
        name = _norm_host(entry)
        if not name or " " in name or "/" in name:
            raise ScopeError(f"not a host, wildcard or network: {entry!r}")
        if exclude:
            self.excluded_hosts.append(name)
        elif name.startswith("*."):
            self.wildcards.append(name[2:])
        elif "*" in name:
            raise ScopeError(f"wildcards are only allowed as a leading '*.': {entry!r}")
        else:
            self.hosts.append(name)

    @staticmethod
    def _as_network(entry: str) -> Optional[IPNet]:
        try:
            return ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return None

    def validate(self) -> None:
        if not (self.hosts or self.wildcards or self.networks):
            raise ScopeError("the scope is empty: list at least one host, '*.domain' or network")
        if len(self.authorization) < 8:
            raise ScopeError(
                "no authorization recorded. Add a line '# authorization: <who approved this test, "
                "reference, dates>' to the scope file, or pass --authorized-by. ScopeHound only "
                "scans systems you own or have written permission to test."
            )

    # ------------------------------------------------------------- checks
    def _excluded_name(self, name: str) -> bool:
        for pat in self.excluded_hosts:
            if pat.startswith("*.") and (name.endswith(pat[1:])):
                return True
            if name == pat:
                return True
        return False

    def host_allowed(self, name: str) -> Tuple[bool, str]:
        name = _norm_host(name)
        if self._excluded_name(name):
            return False, "explicitly excluded"
        if name in self.hosts:
            return True, "listed host"
        for base in self.wildcards:
            if name.endswith("." + base):
                return True, f"matches *.{base}"
        return False, "not in scope"

    def ip_allowed(self, ip: str, via_host: Optional[str] = None) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, "not an IP address"
        if any(addr in n for n in self.excluded_networks):
            return False, "address explicitly excluded"
        if any(addr in n for n in self.networks):
            return True, "listed network"
        if via_host is None:
            return False, "address not in scope"
        if self.strict_ip:
            return False, "strict mode: address of an in-scope host is not itself listed"
        if _is_internal(addr):
            # An in-scope public name that resolves to 10.x / 127.x / 169.254.x is how DNS
            # rebinding and SSRF-style accidents happen. Refuse unless the range is listed.
            return False, f"{via_host} resolves to internal address {ip} that is not listed in scope"
        return True, f"address of in-scope host {via_host}"

    def summary(self) -> List[str]:
        out = list(self.hosts) + [f"*.{w}" for w in self.wildcards] + [str(n) for n in self.networks]
        out += [f"!{h}" for h in self.excluded_hosts] + [f"!{n}" for n in self.excluded_networks]
        return out

    def apex_domains(self) -> List[str]:
        """Domains whose subdomains may be discovered."""
        return sorted(set(self.wildcards))


class Guard:
    """Every network action goes through here. Decisions are written to an audit log (JSON lines)."""

    def __init__(self, scope: Scope, audit_path: Optional[str] = None):
        self.scope = scope
        self.audit_path = audit_path
        self._lock = threading.Lock()
        self.allowed = 0
        self.blocked = 0
        self.blocked_targets: dict = {}

    def _log(self, record: dict) -> None:
        if not self.audit_path:
            return
        record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with self._lock, open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def check(self, action: str, ip: str, port: Optional[int] = None, host: Optional[str] = None) -> bool:
        """May we send ``action`` to ``ip`` (reached through ``host``)?"""
        if host and host != ip:
            ok, why = self.scope.host_allowed(host)
            if ok:
                ok, why = self.scope.ip_allowed(ip, via_host=host)
        else:
            ok, why = self.scope.ip_allowed(ip)
        with self._lock:
            if ok:
                self.allowed += 1
            else:
                self.blocked += 1
                self.blocked_targets.setdefault(f"{host or ip} ({ip})" if host and host != ip else ip, why)
        self._log({"action": action, "host": host, "ip": ip, "port": port,
                   "decision": "allow" if ok else "block", "reason": why})
        return ok

    def note(self, action: str, **fields) -> None:
        """Record an action that does not touch the target (e.g. a passive lookup)."""
        self._log({"action": action, **fields})
