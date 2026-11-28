<div align="center">

# 🐕 ScopeHound

**Authorized network reconnaissance that stays in scope.**

Point it at systems you're allowed to test. It finds the hosts, maps the open services, flags the
dangerous exposures, and — when you ask — **reverse-engineers a web target's architecture**: its
endpoints, hidden API routes, tech stack and any secrets leaked into the front end. It refuses to
touch anything outside your written scope, and logs every single connection.

[![CI](https://github.com/rhizzyxvaici171-cloud/scopehound/actions/workflows/ci.yml/badge.svg)](https://github.com/rhizzyxvaici171-cloud/scopehound/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

</div>

---

## Why another recon tool?

Most recon tools will happily scan whatever you type, and if DNS or a redirect sends them somewhere
else, they go. On a real engagement that's how you accidentally scan a third party and end up in
trouble. ScopeHound is built the other way round: **scope is the core, not a flag.**

- Nothing connects to anything until the **scope guard** has cleared both the hostname *and* the IP
  it resolved to.
- An in-scope public hostname that suddenly resolves to `10.x` or `127.0.0.1` (DNS rebinding, SSRF
  accidents) is **refused**, not followed.
- Every decision — allowed or blocked — is written to an **append-only audit log** you can hand to a
  client as proof you stayed in bounds.
- A scan won't even start without a recorded **authorization**.

It's zero-dependency Python, so it runs anywhere Python does, including a locked-down jump box.

## Install

```bash
pip install git+https://github.com/rhizzyxvaici171-cloud/scopehound
```

## Try it safely in 30 seconds

ScopeHound ships with a practice lab: a few deliberately-broken services on `127.0.0.1` that you own,
so you can see everything work without touching anyone else's systems.

```bash
scopehound lab          # in one terminal — starts the lab on loopback
```
```bash
# in another terminal
scopehound scan 127.0.0.1 --ports 6379,8081-8083 \
    --authorized-by "lab owner (me)" --reverse-engineer --html report.html
```

You'll see Redis flagged critical, an open admin console, a **Stripe key leaked in JavaScript**, and
the reverse-engineer step rebuild the app's API from its front-end code:

```
  FINDINGS
    🔴 CRITICAL  Redis reachable                       127.0.0.1:6379
    🟠 HIGH      Management interface exposed          127.0.0.1:8081
    🟠 HIGH      Possible secret in client-side JS     127.0.0.1:8082

  TARGET ARCHITECTURE (reverse-engineered)
    http://127.0.0.1:8082/   ShopFront
      stack: Next.js, Vercel
      API endpoints (8):
        /api/v2/products
        /api/v2/admin/users
        /api/v2/internal/metrics
        /api/v2/payments/refund
        /graphql
      robots.txt hides: /admin, /api/v2/internal
      ⚠ Stripe live secret key in /static/app.js
```

A sample HTML report is in [`docs/sample-report.html`](docs/sample-report.html) (live version on the
[project page](https://rhizzyxvaici171-cloud.github.io/scopehound/)).

## Real usage

```bash
# Create a scope file — this is where authorization lives.
cat > scope.txt <<'SCOPE'
# authorization: Engagement ACME-2026-11, approved by J. Okafor (CISO), valid to 2026-12-31
acme.example
*.acme.example
203.0.113.0/24
!vpn.acme.example          # never touch the VPN concentrator
SCOPE

scopehound scan --scope-file scope.txt --reverse-engineer \
    --html report.html --json scan.json --fail-on high
```

What happens, in order:

1. **Discover** — subdomains of each `*.domain` from certificate transparency (crt.sh, passive) and a
   built-in DNS brute-force wordlist, with wildcard-DNS detection so a catch-all record doesn't invent
   thousands of fake hosts.
2. **Resolve & gate** — every name is resolved with a built-in DNS client (so CNAME chains and
   NXDOMAIN are visible) and checked against scope. Out-of-scope names and addresses are dropped and
   logged.
3. **Port scan** — fast async TCP connect scan (no special privileges) of the top ports, a range, or
   `all`.
4. **Fingerprint** — banners, HTTP titles/servers, tech detection (WordPress, Next.js, Django,
   Grafana…), and TLS certificate inspection (validity, expiry, hostname mismatch).
5. **Check** — turns services into findings: exposed databases/Docker/Redis, open admin panels,
   plaintext HTTP, missing security headers, expired or invalid certificates, version disclosure.
6. **Reverse-engineer** *(with `--reverse-engineer`)* — see below.

## Reverse-engineering a target

With `--reverse-engineer` (alias `--profile`), ScopeHound reconstructs how each web target is built,
using only pages the target itself links to or advertises — no exploit payloads:

- **Endpoint map** — crawls the landing page and parses `robots.txt` and `sitemap.xml`.
- **API reconstruction** — pulls `fetch`/`axios`/route strings out of the site's JavaScript to
  recover API endpoints that aren't linked anywhere, like `/api/v2/payments/refund` or `/graphql`.
- **Stack fingerprint** — framework, server and generator.
- **Leaked secrets** — flags API keys, tokens and JWTs hardcoded into shipped JavaScript.

Every one of those requests still goes through the scope guard, so profiling can't wander off-target.

## Output

| Flag | What you get |
|---|---|
| *(default)* | Coloured console report |
| `--html FILE` | Self-contained interactive report (findings, services, architecture) |
| `--json FILE` | Full machine-readable results (`-` for stdout) |
| `--markdown FILE` | Summary for tickets / `$GITHUB_STEP_SUMMARY` |
| the audit log | `scopehound-audit-<time>.jsonl`, one JSON line per decision |

### Watching a target over time

```bash
scopehound scan --scope-file scope.txt --json monday.json --quiet
# ...later...
scopehound scan --scope-file scope.txt --json friday.json --quiet
scopehound diff monday.json friday.json
```

shows exactly what opened, closed, appeared or was fixed between two scans — useful for monitoring an
attack surface or proving remediation.

## Scope file reference

```
# authorization: <who approved this, reference, dates>   (required)
example.com            an exact host
*.example.com          any subdomain (not the apex itself)
203.0.113.0/24         a network range
198.51.100.7           a single address
!secret.example.com    never touch this (exclusions always win)
!203.0.113.5           never touch this address
```

Useful switches: `--ports top|all|80,443,8000-8100`, `--no-discover`, `--strict-ip` (only scan
addresses you listed literally), `--exclude`, `--resolver 1.1.1.1,8.8.8.8`, `--fail-on high` (exit 1
for CI gating), `--concurrency`, `--timeout`.

## Safety model

- **Authorization required.** No `# authorization:` line and no `--authorized-by` → the scan refuses
  to run.
- **Two-stage gate.** Host must be in scope *and* the resolved IP must be in scope. Private/loopback
  addresses behind a public name are refused unless you list the range explicitly.
- **Exclusions win** over every include.
- **Audit everything.** The log is append-only and records allows and blocks alike.
- **No exploitation.** ScopeHound reports what's reachable and how it's configured. It never sends
  attack payloads or tries credentials.

See [SECURITY.md](SECURITY.md). Only scan systems you own or are authorized in writing to test;
unauthorized scanning may be illegal.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

The scope guard has the heaviest test coverage, including DNS-rebinding and suffix-trick cases. The
end-to-end test boots the lab on loopback and scans it, so the whole pipeline — including
reverse-engineering — is exercised on every run.

## Roadmap

- [ ] UDP probes (DNS, SNMP, NTP) and IPv6 targets
- [ ] Import/﻿export scope from Burp, nmap and bug-bounty scope files
- [ ] Pluggable checks and a YAML signature format
- [ ] Rate shaping and politeness windows per host
- [ ] Optional nmap handoff for deep service/version detection

## License

MIT © Rhizzy X Vaici
