"""Turn discovered services into findings: exposed admin surfaces, dangerous open services,
missing TLS, weak/expired certificates, missing security headers, and leaked server versions.

These are configuration and exposure checks, not exploitation. ScopeHound never sends an attack
payload; it reports what is reachable and how it is configured.
"""
from __future__ import annotations

from typing import Dict, List

from .models import Finding, Service

# Services that should essentially never be open to an attacker's position.
DANGEROUS = {
    "redis": ("critical", "Redis reachable", "Redis has no authentication by default and allows "
              "writing arbitrary keys, which is a common path to code execution.",
              "Bind Redis to localhost, require a password, and firewall the port."),
    "mongodb": ("critical", "MongoDB reachable", "Unauthenticated MongoDB exposes or lets an "
                "attacker overwrite the entire database.", "Enable authentication and restrict the port."),
    "memcached": ("high", "Memcached reachable", "Open memcached leaks cached data and is abused "
                  "for large reflection DDoS attacks.", "Bind to localhost and firewall UDP/TCP 11211."),
    "elasticsearch": ("critical", "Elasticsearch reachable", "An open Elasticsearch node exposes "
                      "all indexed data and admin APIs.", "Enable security and restrict access."),
    "docker": ("critical", "Docker API reachable", "The Docker daemon API grants full root-equivalent "
               "control of the host to anyone who can reach it.", "Never expose 2375/2376; use a socket proxy."),
    "etcd": ("critical", "etcd reachable", "etcd holds cluster secrets and configuration.",
             "Require client certificates and restrict the port."),
    "couchdb": ("high", "CouchDB reachable", "Exposed CouchDB can leak or allow writes to databases.",
                "Require authentication and bind to localhost."),
    "telnet": ("high", "Telnet open", "Telnet sends credentials in clear text.",
               "Disable Telnet and use SSH instead."),
    "vnc": ("high", "VNC reachable", "Remote desktop over VNC is often unauthenticated or weakly "
            "protected.", "Tunnel VNC over SSH/VPN and require strong auth."),
    "rdp": ("medium", "RDP reachable", "Exposed RDP is a top target for brute force and ransomware.",
            "Put RDP behind a VPN and enable Network Level Authentication."),
    "mysql": ("medium", "MySQL reachable", "A directly reachable database should not face attackers.",
              "Firewall the port; allow only application hosts."),
    "postgres": ("medium", "PostgreSQL reachable", "A directly reachable database should not face "
                 "attackers.", "Firewall the port; allow only application hosts."),
    "mssql": ("medium", "SQL Server reachable", "A directly reachable database should not face "
              "attackers.", "Firewall the port; allow only application hosts."),
    "smb": ("medium", "SMB reachable", "SMB exposed to untrusted networks has a long history of "
            "wormable flaws.", "Block 445 at the perimeter; patch and restrict."),
}

ADMIN_HINTS = ("grafana", "kibana", "jenkins", "phpmyadmin", "adminer", "rabbitmq", "consul",
               "traefik", "portainer", "login", "sign in", "dashboard", "admin")

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "low", "Add Strict-Transport-Security so browsers refuse "
                                  "to connect over plain HTTP."),
    "content-security-policy": ("Content-Security-Policy", "low", "Add a Content-Security-Policy to "
                                "limit where scripts and resources can load from."),
    "x-frame-options": ("X-Frame-Options / frame-ancestors", "info", "Prevent clickjacking with "
                        "X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    "x-content-type-options": ("X-Content-Type-Options", "info", "Add X-Content-Type-Options: nosniff."),
}


def _f(check, title, sev, svc: Service, evidence, fix, refs=None) -> Finding:
    return Finding(check=check, title=title, severity=sev, host=svc.host, port=svc.port,
                   evidence=evidence, remediation=fix, references=refs or [])


def run_checks(services: List[Service]) -> List[Finding]:
    findings: List[Finding] = []
    for svc in services:
        findings.extend(_check_service(svc))
    # de-duplicate by key, keep the most severe
    from .models import SEV_RANK
    best: Dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.key)
        if cur is None or SEV_RANK[f.severity] > SEV_RANK[cur.severity]:
            best[f.key] = f
    out = list(best.values())
    out.sort(key=lambda f: (-SEV_RANK[f.severity], f.host, f.port or 0))
    return out


def _check_service(svc: Service) -> List[Finding]:
    out: List[Finding] = []
    headers: Dict[str, str] = getattr(svc, "_headers", {})

    if svc.name in DANGEROUS:
        sev, title, why, fix = DANGEROUS[svc.name]
        ev = svc.banner[:120] if svc.banner else f"{svc.name} responded on {svc.port}"
        out.append(_f(f"exposed-{svc.name}", title, sev, svc, f"{why} ({ev})", fix))

    http = svc.http
    if http:
        title = (http.title or "").lower()
        server_txt = " ".join(http.tech + [http.server]).lower()
        if any(h in title or h in server_txt or h in svc.name for h in ADMIN_HINTS):
            auth = "www-authenticate" in headers or http.status in (401, 403)
            sev = "medium" if auth else "high"
            state = "requires authentication" if auth else "appears to be open"
            out.append(_f("admin-surface", "Management interface exposed", sev, svc,
                          f"{http.url} ({http.title or svc.name}) is reachable and {state}.",
                          "Restrict management interfaces to a VPN or trusted IPs; require strong auth."))

        if not svc.tls and http.status and http.status < 400 and svc.port in (80, 8080, 8000):
            out.append(_f("no-tls", "Service served over plain HTTP", "low", svc,
                          f"{http.url} responds without TLS.",
                          "Serve over HTTPS and redirect HTTP to HTTPS."))

        if svc.tls:
            for header, (label, sev, fix) in SECURITY_HEADERS.items():
                if header not in headers:
                    out.append(_f(f"header-{header}", f"Missing {label} header", sev, svc,
                                  f"{http.url} does not send {label}.", fix))

        if http.server and any(c.isdigit() for c in http.server):
            out.append(_f("version-leak", "Server version disclosed", "info", svc,
                          f"Server header reveals '{http.server}'.",
                          "Suppress version details in the Server header."))

    tls = svc.tls_info
    if tls:
        if not tls.verified and tls.error:
            sev = "medium"
            if "expired" in tls.error.lower():
                sev = "high"
            out.append(_f("tls-invalid", "TLS certificate problem", sev, svc,
                          f"Certificate did not verify: {tls.error}.",
                          "Install a valid certificate from a trusted CA that matches the hostname."))
        if tls.days_left is not None:
            if tls.days_left < 0:
                out.append(_f("tls-expired", "TLS certificate expired", "high", svc,
                              f"Certificate expired {abs(tls.days_left)} day(s) ago ({tls.not_after}).",
                              "Renew the certificate and automate renewal."))
            elif tls.days_left < 21:
                out.append(_f("tls-expiring", "TLS certificate expiring soon", "low", svc,
                              f"Certificate expires in {tls.days_left} day(s) ({tls.not_after}).",
                              "Renew now and automate renewal (e.g. ACME)."))
    return out
