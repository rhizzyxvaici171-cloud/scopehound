"""Result data types."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Host:
    name: str
    ips: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    nxdomain: bool = False


@dataclass
class HttpInfo:
    url: str
    status: int
    title: str = ""
    server: str = ""
    tech: List[str] = field(default_factory=list)
    redirect: str = ""


@dataclass
class TlsInfo:
    verified: bool
    error: str = ""
    subject: str = ""
    issuer: str = ""
    not_after: str = ""
    days_left: Optional[int] = None
    sans: List[str] = field(default_factory=list)


@dataclass
class Service:
    host: str
    ip: str
    port: int
    name: str = "unknown"
    product: str = ""
    banner: str = ""
    tls: bool = False
    http: Optional[HttpInfo] = None
    tls_info: Optional[TlsInfo] = None

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    host: str
    port: Optional[int]
    evidence: str
    remediation: str
    references: List[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.check}|{self.host}|{self.port or ''}"

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host


@dataclass
class Skipped:
    target: str
    reason: str


@dataclass
class ScanResult:
    tool_version: str
    started: str
    finished: str = ""
    authorization: str = ""
    scope: List[str] = field(default_factory=list)
    hosts: List[Host] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    skipped: List[Skipped] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        r = cls(tool_version=d.get("tool_version", "?"), started=d.get("started", ""))
        r.finished = d.get("finished", "")
        r.authorization = d.get("authorization", "")
        r.scope = list(d.get("scope", []))
        r.hosts = [Host(**h) for h in d.get("hosts", [])]
        for s in d.get("services", []):
            s = dict(s)
            http = s.pop("http", None)
            tls_info = s.pop("tls_info", None)
            svc = Service(**s)
            svc.http = HttpInfo(**http) if http else None
            svc.tls_info = TlsInfo(**tls_info) if tls_info else None
            r.services.append(svc)
        r.findings = [Finding(**f) for f in d.get("findings", [])]
        r.skipped = [Skipped(**s) for s in d.get("skipped", [])]
        r.stats = dict(d.get("stats", {}))
        return r
