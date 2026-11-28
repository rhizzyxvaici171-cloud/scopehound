"""Target profiling: reconstruct a web target's architecture.

When the operator asks for it (``--reverse-engineer``), ScopeHound goes beyond "what ports are
open" and tries to rebuild a picture of *how the target is built*: its page structure, the API
endpoints and routes it references, the paths hinted at in robots.txt and sitemaps, the endpoints
and configuration baked into its JavaScript, and the framework and versions behind it.

This is still passive-to-light interaction: ScopeHound only requests pages the target itself links
to or advertises, plus a small set of conventional locations (robots.txt, sitemap.xml). It sends no
exploit payloads. Every request is cleared by the scope Guard, so profiling can never wander off the
authorised target.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .http import _raw_request
from .models import Service
from .scope import Guard

# Endpoints referenced from HTML/JS.
_HREF = re.compile(rb"""(?:href|src|action)\s*=\s*["']([^"'#>]+)["']""", re.I)
# URL-ish and path-ish string literals inside JavaScript.
_JS_PATH = re.compile(rb"""["'`](/(?:api|v\d|graphql|rest|auth|admin|user|account|internal|_next|"""
                      rb"""static|assets|login|logout|register|upload|download|search|query|config|"""
                      rb"""settings|webhook|callback|oauth|token|session)[A-Za-z0-9_\-/.{}:$]*)["'`]""")
_JS_SRC = re.compile(rb"""<script[^>]+src\s*=\s*["']([^"']+\.js[^"']*)["']""", re.I)
_FETCH = re.compile(rb"""(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|patch|delete))\s*\(\s*["'`]([^"'`]+)["'`]""")
_API_ROUTE = re.compile(rb"""["'`]((?:/|https?://)[^"'`\s]*?/(?:api|v\d|graphql|rest)[^"'`\s]*)["'`]""")

# Things you really don't want baked into shipped JavaScript.
_SECRET_HINT = [
    (re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(rb"AIza[0-9A-Za-z_\-]{35}"), "Google API key"),
    (re.compile(rb"sk_live_[0-9A-Za-z]{10,}"), "Stripe live secret key"),
    (re.compile(rb"ghp_[0-9A-Za-z]{30,}"), "GitHub token"),
    (re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "JWT"),
    (re.compile(rb"""(?i)(?:api[_\-]?key|secret|passwd|password|token)["'\s:=]{1,4}["'][A-Za-z0-9_\-]{12,}["']"""),
     "hardcoded credential"),
]
COMMON_PATHS = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/humans.txt"]


@dataclass
class Endpoint:
    path: str
    kind: str          # "page", "api", "asset", "form"
    sources: Set[str] = field(default_factory=set)

    def to_dict(self):
        return {"path": self.path, "kind": self.kind, "sources": sorted(self.sources)}


@dataclass
class JsSecret:
    script: str
    kind: str
    sample: str

    def to_dict(self):
        return {"script": self.script, "kind": self.kind, "sample": self.sample}


@dataclass
class Profile:
    base_url: str
    host: str
    port: int
    title: str = ""
    technologies: List[str] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    api_endpoints: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    secrets: List[JsSecret] = field(default_factory=list)
    robots_disallow: List[str] = field(default_factory=list)
    sitemap_urls: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self):
        return {
            "base_url": self.base_url, "host": self.host, "port": self.port, "title": self.title,
            "technologies": self.technologies,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "api_endpoints": self.api_endpoints,
            "scripts": self.scripts,
            "secrets": [s.to_dict() for s in self.secrets],
            "robots_disallow": self.robots_disallow,
            "sitemap_urls": self.sitemap_urls,
            "notes": self.notes,
        }


def _same_target(url: str, host: str) -> bool:
    try:
        netloc = urllib.parse.urlsplit(url).netloc.split("@")[-1].split(":")[0].lower()
    except ValueError:
        return False
    return netloc == host.lower()


def _normalise(raw: str, base_path: str) -> Optional[str]:
    raw = raw.strip()
    if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "data:")):
        return None
    if raw.startswith("//") or raw.startswith("http"):
        return raw
    if raw.startswith("/"):
        return raw
    return urllib.parse.urljoin(base_path, raw)


def _classify(path: str) -> str:
    low = path.lower()
    if re.search(r"/(api|v\d+|graphql|rest)(/|$|\?)", low):
        return "api"
    if low.endswith((".js", ".css", ".png", ".jpg", ".svg", ".woff", ".woff2", ".ico", ".map")):
        return "asset"
    return "page"


class Profiler:
    def __init__(self, guard: Guard, timeout: float = 8.0, max_scripts: int = 15,
                 max_crawl: int = 25):
        self.guard = guard
        self.timeout = timeout
        self.max_scripts = max_scripts
        self.max_crawl = max_crawl

    async def _get(self, svc: Service, path: str) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        if not self.guard.check("profile-get", svc.ip, svc.port, svc.host):
            return None
        try:
            status, headers, body, _ = await _raw_request(
                svc.host, svc.ip, svc.port, svc.tls, path, self.timeout)
            return status, headers, body
        except (OSError, asyncio.TimeoutError, Exception):  # noqa: BLE001
            return None

    async def profile(self, svc: Service) -> Optional[Profile]:
        scheme = "https" if svc.tls else "http"
        base = f"{scheme}://{svc.host}:{svc.port}"
        prof = Profile(base_url=base + "/", host=svc.host, port=svc.port)
        if svc.http:
            prof.title = svc.http.title
            prof.technologies = list(svc.http.tech)

        endpoints: Dict[str, Endpoint] = {}

        def add(path: str, source: str):
            norm = _normalise(path, "/")
            if norm is None:
                return
            if norm.startswith(("http", "//")) and not _same_target(
                    norm if norm.startswith("http") else scheme + ":" + norm, svc.host):
                return
            p = urllib.parse.urlsplit(norm).path or norm
            if not p.startswith("/"):
                return
            p = p[:200]
            ep = endpoints.get(p)
            if ep is None:
                endpoints[p] = Endpoint(path=p, kind=_classify(p), sources={source})
            else:
                ep.sources.add(source)

        # 1. The landing page (reuse the body the HTTP pass already fetched, else fetch it).
        root_body = getattr(svc, "_body", b"")
        if not root_body:
            got = await self._get(svc, "/")
            if got:
                _, _, root_body = got
        if root_body:
            self._harvest_html(root_body, add)

        # 2. Conventional advertised locations.
        for path in COMMON_PATHS:
            got = await self._get(svc, path)
            if not got or got[0] != 200:
                continue
            _, _, body = got
            if path == "/robots.txt":
                prof.robots_disallow = self._parse_robots(body, add)
            elif path == "/sitemap.xml":
                prof.sitemap_urls = self._parse_sitemap(body, svc.host, add)[:50]
            elif path == "/.well-known/security.txt":
                prof.notes.append("Publishes a security.txt contact (good sign for coordinated disclosure).")

        # 3. JavaScript: the richest source of endpoints and, sometimes, secrets.
        scripts = sorted({p for p, e in endpoints.items() if e.kind == "asset" and p.endswith(".js")})
        scripts += self._script_srcs(root_body, svc.host)
        scripts = list(dict.fromkeys(scripts))[: self.max_scripts]
        for src in scripts:
            got = await self._get(svc, src)
            if not got or got[0] != 200:
                continue
            prof.scripts.append(src)
            _, _, body = got
            self._harvest_js(body, add)
            for pattern, kind in _SECRET_HINT:
                for m in pattern.finditer(body[:600000]):
                    sample = m.group(0).decode("latin-1", "replace")
                    sample = sample[:12] + "…" if len(sample) > 13 else sample
                    prof.secrets.append(JsSecret(script=src, kind=kind, sample=sample))
                    break

        eps = sorted(endpoints.values(), key=lambda e: (e.kind, e.path))
        prof.endpoints = eps
        prof.api_endpoints = sorted({e.path for e in eps if e.kind == "api"})
        if prof.api_endpoints:
            prof.notes.append(f"Reconstructed {len(prof.api_endpoints)} API endpoint(s) from the front end.")
        return prof

    # -------------------------------------------------------- harvesting
    def _harvest_html(self, body: bytes, add) -> None:
        for m in _HREF.finditer(body):
            add(m.group(1).decode("latin-1", "replace"), "html")
        for m in _API_ROUTE.finditer(body):
            add(m.group(1).decode("latin-1", "replace"), "html")

    def _harvest_js(self, body: bytes, add) -> None:
        for pattern, source in ((_JS_PATH, "js"), (_FETCH, "js:fetch"), (_API_ROUTE, "js:api")):
            for m in pattern.finditer(body):
                add(m.group(1).decode("latin-1", "replace"), source)

    def _script_srcs(self, body: bytes, host: str) -> List[str]:
        out = []
        for m in _JS_SRC.finditer(body or b""):
            src = m.group(1).decode("latin-1", "replace")
            norm = _normalise(src, "/")
            if norm and norm.startswith("/"):
                out.append(norm)
            elif norm and norm.startswith("http") and _same_target(norm, host):
                out.append(urllib.parse.urlsplit(norm).path)
        return out

    def _parse_robots(self, body: bytes, add) -> List[str]:
        disallow = []
        for line in body.decode("latin-1", "replace").splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    disallow.append(path)
                    add(path, "robots.txt")
        return disallow

    def _parse_sitemap(self, body: bytes, host: str, add) -> List[str]:
        urls = re.findall(rb"<loc>\s*([^<\s]+)\s*</loc>", body)
        out = []
        for u in urls:
            url = u.decode("latin-1", "replace")
            if _same_target(url, host):
                add(urllib.parse.urlsplit(url).path or "/", "sitemap")
                out.append(url)
        return out


async def profile_services(services: List[Service], guard: Guard, timeout: float = 8.0,
                           concurrency: int = 4) -> Dict[str, Profile]:
    from .portscan import is_http
    profiler = Profiler(guard, timeout)
    sem = asyncio.Semaphore(concurrency)
    profiles: Dict[str, Profile] = {}

    async def one(svc: Service):
        async with sem:
            prof = await profiler.profile(svc)
            if prof and (prof.endpoints or prof.robots_disallow or prof.secrets):
                profiles[svc.key] = prof

    await asyncio.gather(*(one(s) for s in services if is_http(s) and s.http))
    return profiles
