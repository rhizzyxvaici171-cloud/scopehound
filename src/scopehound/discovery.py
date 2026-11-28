"""Subdomain discovery: certificate transparency (passive) + DNS brute force, with wildcard
detection so a catch-all DNS record doesn't turn into thousands of fake hosts."""
from __future__ import annotations

import asyncio
import json
import random
import string
import urllib.parse
import urllib.request
from typing import Dict, Iterable, List, Optional, Set

from .dns import Resolution, Resolver
from .scope import Guard

WORDLIST = """
www mail api dev staging stage test admin portal vpn remote git gitlab github jenkins ci cd beta app
apps m mobile shop store blog docs doc status cdn static assets img images auth login sso id accounts
account dashboard grafana kibana prometheus monitor monitoring metrics logs ns1 ns2 mx smtp imap pop
webmail ftp sftp files file backup backups db mysql sql postgres redis es elastic search internal
intranet corp office owa exchange autodiscover cpanel whm phpmyadmin pma s3 storage media video chat
support help crm erp hr pay payment payments billing invoice demo sandbox uat qa preprod prod
production old new legacy v1 v2 api2 api-dev api-staging graphql gateway proxy edge origin node k8s
kube docker registry harbor vault sonar sonarqube nexus artifactory jira confluence wiki kb community
forum events careers jobs partners partner news press web web1 web2 server host cloud aws azure gcp
secure security dns router firewall fw gw mgmt management manage console panel cms wp wordpress
""".split()


async def crtsh(domain: str, guard: Guard, timeout: float = 25.0) -> Set[str]:
    """Certificate-transparency names for *.domain from crt.sh. Passive: never touches the target."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    guard.note("passive-lookup", source="crt.sh", domain=domain)

    def fetch() -> bytes:
        req = urllib.request.Request(url, headers={"User-Agent": "ScopeHound (+authorized security assessment)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
            return resp.read(20_000_000)

    try:
        data = await asyncio.get_running_loop().run_in_executor(None, fetch)
        rows = json.loads(data.decode("utf-8", "replace"))
    except Exception:
        return set()
    names: Set[str] = set()
    for row in rows:
        for value in str(row.get("name_value", "")).splitlines():
            value = value.strip().lower().lstrip("*.").rstrip(".")
            if value.endswith("." + domain) or value == domain:
                names.add(value)
    return names


def random_label(n: int = 14) -> str:
    return "sh-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


async def detect_wildcard(domain: str, resolver: Resolver) -> Set[str]:
    ips: Set[str] = set()
    for _ in range(2):
        res = await resolver.resolve(f"{random_label()}.{domain}")
        ips.update(res.ips)
    return ips


async def resolve_all(names: Iterable[str], resolver: Resolver, concurrency: int = 50) -> Dict[str, Resolution]:
    sem = asyncio.Semaphore(concurrency)
    out: Dict[str, Resolution] = {}

    async def one(n: str):
        async with sem:
            out[n] = await resolver.resolve(n)

    await asyncio.gather(*(one(n) for n in set(names)))
    return out


async def bruteforce(domain: str, resolver: Resolver, words: List[str], wildcard_ips: Set[str],
                     concurrency: int = 50) -> Dict[str, Resolution]:
    found = await resolve_all((f"{w}.{domain}" for w in words), resolver, concurrency)
    keep = {}
    for name, res in found.items():
        if res.ips and wildcard_ips and set(res.ips) <= wildcard_ips:
            continue  # only the catch-all answered
        if res.ips or res.cnames:
            keep[name] = res
    return keep


def load_wordlist(path: Optional[str]) -> List[str]:
    if not path:
        return list(WORDLIST)
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [w.strip().lower() for w in fh if w.strip() and not w.startswith("#")]
