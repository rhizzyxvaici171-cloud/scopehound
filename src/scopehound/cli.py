"""ScopeHound command line."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from typing import Dict, List, Optional

from . import __version__
from .dns import Resolver
from .engine import Engine
from .models import ScanResult
from .profiler import Profile
from .report import render_console, render_diff, render_json, render_markdown
from .scope import Guard, Scope, ScopeError

BANNER = r"""
  ____                      _   _                       _
 / ___|  ___ ___  _ __  ___| | | | ___  _   _ _ __   __| |
 \___ \ / __/ _ \| '_ \/ _ \ |_| |/ _ \| | | | '_ \ / _` |
  ___) | (_| (_) | |_) |  __/  _  | (_) | |_| | | | | (_| |
 |____/ \___\___/| .__/ \___|_| |_|\___/ \__,_|_| |_|\__,_|
                 |_|   authorized recon that stays in scope
"""

CONSENT = """\
ScopeHound actively connects to the systems in your scope. Only scan systems you own or have
explicit written permission to test. Unauthorized scanning may be illegal.
"""


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")
    return True


def _progress(enabled: bool):
    def emit(msg: str):
        if enabled:
            print(f"  · {msg}", file=sys.stderr, flush=True)
    return emit


def build_scope(args) -> Scope:
    scope = Scope()
    if getattr(args, "scope_file", None):
        scope = Scope.load(args.scope_file)
    for t in getattr(args, "targets", []) or []:
        scope.add(t)
    for e in getattr(args, "exclude", []) or []:
        scope.add("!" + e)
    if getattr(args, "authorized_by", None):
        scope.authorization = args.authorized_by
    if getattr(args, "strict_ip", False):
        scope.strict_ip = True
    return scope


def cmd_scan(args) -> int:
    color = _use_color(args.no_color)
    if not args.yes:
        sys.stderr.write(CONSENT)
    try:
        scope = build_scope(args)
        scope.validate()
    except (ScopeError, FileNotFoundError) as exc:
        print(f"scopehound: {exc}", file=sys.stderr)
        return 2

    audit = args.audit or f"scopehound-audit-{time.strftime('%Y%m%d-%H%M%S')}.jsonl"
    guard = Guard(scope, audit_path=audit)
    resolver = Resolver(servers=args.resolver.split(",") if args.resolver else None)
    engine = Engine(scope, guard, ports=args.ports, discover=not args.no_discover,
                    reverse_engineer=args.reverse_engineer, wordlist=args.wordlist,
                    resolver=resolver, timeout=args.timeout, port_concurrency=args.concurrency,
                    progress=_progress(not args.quiet))
    try:
        result = asyncio.run(engine.run())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    profiles = engine.profiles
    if not args.quiet and args.json != "-":
        sys.stdout.write(render_console(result, profiles, color=color))
        print(f"  audit log: {audit}", file=sys.stderr)

    _write_outputs(args, result, profiles)

    if args.fail_on != "none":
        from .models import SEV_RANK
        threshold = SEV_RANK[args.fail_on]
        hits = [f for f in result.findings if SEV_RANK[f.severity] >= threshold]
        if hits:
            if not args.quiet:
                print(f"  {len(hits)} finding(s) at or above '{args.fail_on}'.", file=sys.stderr)
            return 1
    return 0


def _write_outputs(args, result: ScanResult, profiles: Dict[str, Profile]) -> None:
    if args.json:
        _emit(args.json, render_json(result, profiles))
    if args.markdown:
        _emit(args.markdown, render_markdown(result, profiles))
    if args.html:
        from .htmlreport import render_html
        _emit(args.html, render_html(result, profiles))
        if not args.quiet and args.json != "-":
            print(f"  HTML report: {args.html}", file=sys.stderr)


def _emit(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def cmd_lab(args) -> int:
    from . import lab
    print("  ScopeHound practice lab (loopback only, safe to scan):\n")
    try:
        asyncio.run(lab.serve())
    except KeyboardInterrupt:
        print("\n  lab stopped.")
    return 0


def cmd_diff(args) -> int:
    old = ScanResult.from_dict(json.load(open(args.old, encoding="utf-8")))
    new = ScanResult.from_dict(json.load(open(args.new, encoding="utf-8")))
    sys.stdout.write(render_diff(old, new, color=_use_color(args.no_color)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scopehound",
        description="Authorized network reconnaissance that stays in scope. Discovers hosts, scans "
                    "ports, fingerprints services, flags exposures, and (on request) reverse-engineers "
                    "a web target's architecture — never touching anything outside your scope.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  scopehound scan example.com '*.example.com' --authorized-by \"me, I own it\" "
               "--reverse-engineer --html report.html\n")
    p.add_argument("--version", action="version", version=f"scopehound {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    s = sub.add_parser("scan", help="scan an authorized scope")
    s.add_argument("targets", nargs="*", help="hosts, *.domain wildcards or CIDR ranges to include")
    s.add_argument("--scope-file", help="file listing scope (and a '# authorization:' line)")
    s.add_argument("--authorized-by", help="record who authorized this test (required if not in scope file)")
    s.add_argument("--exclude", action="append", default=[], help="host or network to never touch")
    s.add_argument("--ports", default="top", help="'top' (default), 'all', or e.g. 80,443,8000-8100")
    s.add_argument("--no-discover", action="store_true", help="don't look for subdomains")
    s.add_argument("--reverse-engineer", "--profile", dest="reverse_engineer", action="store_true",
                   help="reconstruct each web target's architecture (endpoints, APIs, stack, JS secrets)")
    s.add_argument("--wordlist", help="subdomain wordlist file (one name per line)")
    s.add_argument("--resolver", help="comma-separated DNS servers (default 1.1.1.1,8.8.8.8)")
    s.add_argument("--strict-ip", action="store_true",
                   help="only scan IPs explicitly listed (don't follow an in-scope host to its address)")
    s.add_argument("--timeout", type=float, default=3.0, help="per-connection timeout seconds")
    s.add_argument("--concurrency", type=int, default=200, help="parallel port connections per host")
    s.add_argument("--audit", help="audit log path (default scopehound-audit-<time>.jsonl)")
    s.add_argument("--html", metavar="FILE", help="write the interactive HTML report")
    s.add_argument("--json", metavar="FILE", help="write JSON ('-' for stdout)")
    s.add_argument("--markdown", metavar="FILE", help="write a Markdown report")
    s.add_argument("--fail-on", choices=["none", "info", "low", "medium", "high", "critical"],
                   default="none", help="exit 1 if a finding is at least this severe")
    s.add_argument("--yes", action="store_true", help="skip the authorization reminder")
    s.add_argument("-q", "--quiet", action="store_true", help="suppress progress and console report")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    lab = sub.add_parser("lab", help="start a safe practice lab on localhost")
    lab.set_defaults(func=cmd_lab)

    d = sub.add_parser("diff", help="compare two JSON scans (what changed)")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--no-color", action="store_true")
    d.set_defaults(func=cmd_diff)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)
