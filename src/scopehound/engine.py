"""Orchestrates a scan: resolve and expand scope → discover → port scan → HTTP/TLS → checks →
optional target profiling. Everything runs behind the scope Guard."""
from __future__ import annotations

import asyncio
import time
from typing import Callable, Dict, List, Optional

from . import __version__
from .checks import run_checks
from .discovery import bruteforce, crtsh, detect_wildcard, load_wordlist, resolve_all
from .dns import Resolver
from .http import probe_all_http
from .models import Finding, Host, ScanResult, Service, Skipped
from .portscan import parse_ports, scan_host
from .profiler import Profile, profile_services
from .scope import Guard, Scope

Progress = Callable[[str], None]


def _noop(_: str) -> None:
    pass


class Engine:
    def __init__(self, scope: Scope, guard: Guard, *, ports: str = "top", discover: bool = True,
                 reverse_engineer: bool = False, wordlist: Optional[str] = None,
                 resolver: Optional[Resolver] = None, timeout: float = 3.0,
                 port_concurrency: int = 200, progress: Progress = _noop):
        self.scope = scope
        self.guard = guard
        self.ports = parse_ports(ports)
        self.discover = discover
        self.reverse_engineer = reverse_engineer
        self.wordlist = wordlist
        self.resolver = resolver or Resolver()
        self.timeout = timeout
        self.port_concurrency = port_concurrency
        self.progress = progress
        self.profiles: Dict[str, Profile] = {}

    async def run(self) -> ScanResult:
        result = ScanResult(tool_version=__version__, started=_now(),
                            authorization=self.scope.authorization, scope=self.scope.summary())
        seeds = self._seed_names()
        self.progress(f"Resolving {len(seeds)} seed name(s)")
        if self.discover and self.scope.apex_domains():
            seeds |= await self._discover(result)

        resolved = await resolve_all(seeds, self.resolver) if seeds else {}
        hosts, targets = self._filter_to_scope(resolved, result)
        hosts, targets = self._add_ip_targets(hosts, targets, result)
        result.hosts = hosts
        self.progress(f"{len(targets)} host/address pair(s) in scope and resolved")

        services: List[Service] = []
        for host, ip in targets:
            self.progress(f"Scanning {host} ({ip}) — {len(self.ports)} ports")
            found = await scan_host(host, ip, self.ports, self.guard, self.port_concurrency, self.timeout)
            services.extend(found)
        result.services = services
        self.progress(f"{len(services)} open service(s) found")

        if services:
            self.progress("Probing HTTP and TLS")
            await probe_all_http(services, self.guard, timeout=max(self.timeout * 2, 6.0))

        result.findings = run_checks(services)

        if self.reverse_engineer and services:
            self.progress("Reverse-engineering target architecture")
            self.profiles = await profile_services(services, self.guard,
                                                   timeout=max(self.timeout * 2, 8.0))
            result.findings.extend(self._profile_findings())
            result.findings = _dedupe(result.findings)

        result.stats = {
            "hosts_in_scope": len(hosts),
            "live_hosts": len({s.host for s in services}),
            "open_services": len(services),
            "findings": len(result.findings),
            "profiled": len(self.profiles),
            "connections_allowed": self.guard.allowed,
            "connections_blocked": self.guard.blocked,
        }
        result.finished = _now()
        return result

    # ------------------------------------------------------------- steps
    def _seed_names(self) -> set:
        return set(self.scope.hosts) | set(self.scope.apex_domains())

    def _ip_targets(self) -> List[str]:
        """Addresses to scan directly (no DNS), enumerated from listed networks."""
        ips: List[str] = []
        for net in self.scope.networks:
            if net.num_addresses == 1:
                ips.append(str(net.network_address))
            elif net.num_addresses <= 1024:
                ips.extend(str(h) for h in net.hosts())
            else:
                self.guard.note("scope-note", message=f"network {net} too large to enumerate "
                                f"({net.num_addresses} addresses); list hosts or a smaller range")
        return ips

    def _add_ip_targets(self, hosts, targets, result):
        existing = {ip for _, ip in targets}
        host_names = {h.name for h in hosts}
        for ip in self._ip_targets():
            if ip in existing:
                continue
            ok, why = self.scope.ip_allowed(ip)
            if not ok:
                result.skipped.append(Skipped(target=ip, reason=why))
                continue
            targets.append((ip, ip))
            existing.add(ip)
            if ip not in host_names:
                hosts.append(Host(name=ip, ips=[ip], sources=["scope"]))
                host_names.add(ip)
        hosts.sort(key=lambda h: h.name)
        return hosts, targets

    async def _discover(self, result: ScanResult) -> set:
        found: set = set()
        for domain in self.scope.apex_domains():
            self.progress(f"Discovering subdomains of {domain}")
            ct = await crtsh(domain, self.guard)
            wildcard_ips = await detect_wildcard(domain, self.resolver)
            if wildcard_ips:
                self.guard.note("wildcard-dns", domain=domain, ips=sorted(wildcard_ips))
            words = load_wordlist(self.wordlist)
            bf = await bruteforce(domain, self.resolver, words, wildcard_ips)
            found |= set(ct) | set(bf.keys())
            self.progress(f"  {domain}: {len(ct)} from certificates, {len(bf)} from brute force")
        return found

    def _filter_to_scope(self, resolved, result: ScanResult):
        hosts: List[Host] = []
        targets = []
        seen_pairs = set()
        for name, res in sorted(resolved.items()):
            allowed, why = self.scope.host_allowed(name)
            if not allowed:
                result.skipped.append(Skipped(target=name, reason=why))
                continue
            host = Host(name=name, ips=res.ips, cnames=res.cnames, nxdomain=res.nxdomain,
                        sources=["dns"])
            hosts.append(host)
            for ip in res.ips:
                ip_ok, ip_why = self.scope.ip_allowed(ip, via_host=name)
                if not ip_ok:
                    result.skipped.append(Skipped(target=f"{name} -> {ip}", reason=ip_why))
                    continue
                if (name, ip) not in seen_pairs:
                    seen_pairs.add((name, ip))
                    targets.append((name, ip))
        hosts.sort(key=lambda h: h.name)
        return hosts, targets

    def _profile_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for key, prof in self.profiles.items():
            for sec in prof.secrets:
                out.append(Finding(
                    check="js-secret", title="Possible secret in client-side JavaScript",
                    severity="high", host=prof.host, port=prof.port,
                    evidence=f"{sec.kind} found in {sec.script} (sample: {sec.sample}).",
                    remediation="Never ship secrets to the browser. Move it server-side and rotate it.",
                    references=[]))
            internal = [e.path for e in prof.endpoints
                        if "internal" in e.path or "/admin" in e.path]
            if internal:
                out.append(Finding(
                    check="exposed-routes", title="Internal/admin routes referenced by the front end",
                    severity="low", host=prof.host, port=prof.port,
                    evidence=f"Front-end code references {len(internal)} sensitive route(s), e.g. "
                             f"{', '.join(internal[:4])}.",
                    remediation="Ensure these routes enforce authorization server-side; don't rely "
                                "on them being hidden.", references=[]))
        return out


def _dedupe(findings: List[Finding]) -> List[Finding]:
    from .models import SEV_RANK
    best: Dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.key)
        if cur is None or SEV_RANK[f.severity] > SEV_RANK[cur.severity]:
            best[f.key] = f
    out = list(best.values())
    out.sort(key=lambda f: (-SEV_RANK[f.severity], f.host, f.port or 0))
    return out


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")
