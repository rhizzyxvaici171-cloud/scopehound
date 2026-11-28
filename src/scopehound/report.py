"""Console, Markdown and JSON reporting, plus a diff between two scans."""
from __future__ import annotations

import html
import json
from typing import Dict, List, Optional, Tuple

from . import __version__
from .models import SEV_RANK, Finding, ScanResult
from .profiler import Profile

SEV_COLOR = {"critical": "1;97;41", "high": "1;91", "medium": "1;93", "low": "96", "info": "90"}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


class Paint:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.on else text


def render_console(result: ScanResult, profiles: Optional[Dict[str, Profile]] = None,
                   color: bool = True) -> str:
    p = Paint(color)
    out: List[str] = [""]
    w = out.append
    w(p("  ScopeHound", "1;96") + p(f" {__version__}", "2") +
      p("  ·  authorized recon that stays in scope", "2"))
    w(p(f"  authorization: {result.authorization or '(none recorded)'}", "2"))
    w(p(f"  scope: {', '.join(result.scope)}", "2"))
    w("")
    s = result.stats
    w(f"  {p(str(s.get('live_hosts', 0)), '1')} live host(s)  ·  "
      f"{p(str(s.get('open_services', 0)), '1')} open service(s)  ·  "
      f"{p(str(s.get('findings', 0)), '1')} finding(s)  ·  "
      f"{p(str(s.get('connections_blocked', 0)), '1;91' if s.get('connections_blocked') else '2')} "
      f"out-of-scope connection(s) blocked")
    w("")

    for host in result.hosts:
        svcs = [sv for sv in result.services if sv.host == host.name]
        if not svcs and not host.ips:
            continue
        line = p(f"  {host.name}", "1;97")
        if host.ips:
            line += p(f"  {', '.join(host.ips)}", "2")
        if host.cnames:
            line += p(f"  (cname: {' -> '.join(host.cnames)})", "2")
        w(line)
        for sv in svcs:
            label = sv.name + (f" {sv.product}" if sv.product else "")
            extra = ""
            if sv.http and sv.http.title:
                extra = p(f'  "{sv.http.title}"', "2")
            elif sv.banner:
                extra = p(f"  {sv.banner.splitlines()[0][:60]}", "2")
            tech = p(f"  [{', '.join(sv.http.tech[:3])}]", "2") if sv.http and sv.http.tech else ""
            w(f"      {p(str(sv.port), '96')}/tcp  {label}{tech}{extra}")
        w("")

    if result.findings:
        w(p("  FINDINGS", "1"))
        for f in result.findings:
            badge = p(f" {f.severity.upper()} ", SEV_COLOR[f.severity])
            w(f"   {badge} {p(f.title, '1')}  {p(f.target, '96')}")
            w(p(f"        {f.evidence}", "0"))
            w(p(f"        fix: {f.remediation}", "2"))
        w("")
    else:
        w(p("  No findings.", "1;92"))
        w("")

    if profiles:
        w(p("  TARGET ARCHITECTURE (reverse-engineered)", "1;95"))
        for key, prof in profiles.items():
            w(f"   {p(prof.base_url, '1')}  {p(prof.title, '2')}")
            if prof.technologies:
                w(p(f"      stack: {', '.join(prof.technologies[:6])}", "2"))
            if prof.api_endpoints:
                w(p(f"      API endpoints ({len(prof.api_endpoints)}):", "95"))
                for ep in prof.api_endpoints[:12]:
                    w(p(f"        {ep}", "0"))
                if len(prof.api_endpoints) > 12:
                    w(p(f"        … {len(prof.api_endpoints) - 12} more", "2"))
            pages = [e.path for e in prof.endpoints if e.kind == "page"]
            if pages:
                w(p(f"      pages ({len(pages)}): {', '.join(pages[:8])}"
                    + (" …" if len(pages) > 8 else ""), "2"))
            if prof.robots_disallow:
                w(p(f"      robots.txt hides: {', '.join(prof.robots_disallow[:6])}", "2"))
            if prof.secrets:
                for sec in prof.secrets:
                    w(p(f"      ⚠ {sec.kind} in {sec.script} ({sec.sample})", "1;91"))
            w("")

    if result.skipped:
        w(p(f"  {len(result.skipped)} target(s) skipped as out of scope "
            f"(see audit log).", "2"))
        w("")
    return "\n".join(out) + "\n"


def render_markdown(result: ScanResult, profiles: Optional[Dict[str, Profile]] = None) -> str:
    s = result.stats
    md = [f"# ScopeHound report", "",
          f"- **Authorization:** {result.authorization or '_none recorded_'}",
          f"- **Scope:** {', '.join(f'`{x}`' for x in result.scope)}",
          f"- **Scanned:** {result.started} → {result.finished}",
          f"- **Result:** {s.get('live_hosts', 0)} live hosts, {s.get('open_services', 0)} services, "
          f"{s.get('findings', 0)} findings, {s.get('connections_blocked', 0)} out-of-scope connections blocked",
          ""]
    if result.findings:
        md += ["## Findings", "", "| Severity | Finding | Target | Fix |", "|---|---|---|---|"]
        for f in result.findings:
            md.append(f"| {SEV_ICON[f.severity]} {f.severity} | {f.title} | `{f.target}` | "
                      f"{f.remediation} |")
        md.append("")
        for f in result.findings:
            md += [f"### {SEV_ICON[f.severity]} {f.title} — `{f.target}`", "",
                   f"**Severity:** {f.severity}  ", f"**Evidence:** {f.evidence}  ",
                   f"**Remediation:** {f.remediation}", ""]
    else:
        md += ["## Findings", "", "No findings.", ""]

    md += ["## Services", "", "| Host | Port | Service | Details |", "|---|---|---|---|"]
    for sv in result.services:
        detail = sv.http.title if sv.http and sv.http.title else sv.banner.splitlines()[0][:60] if sv.banner else ""
        tech = f" ({', '.join(sv.http.tech[:3])})" if sv.http and sv.http.tech else ""
        md.append(f"| {sv.host} | {sv.port} | {sv.name}{tech} | {detail} |")
    md.append("")

    if profiles:
        md += ["## Reverse-engineered architecture", ""]
        for prof in profiles.values():
            md += [f"### {prof.base_url}", ""]
            if prof.technologies:
                md.append(f"- **Stack:** {', '.join(prof.technologies)}")
            if prof.api_endpoints:
                md.append(f"- **API endpoints:** " + ", ".join(f"`{e}`" for e in prof.api_endpoints))
            if prof.robots_disallow:
                md.append(f"- **robots.txt hides:** " + ", ".join(f"`{r}`" for r in prof.robots_disallow))
            if prof.secrets:
                for sec in prof.secrets:
                    md.append(f"- ⚠️ **{sec.kind}** in `{sec.script}`")
            md.append("")
    md += ["---", f"_Generated by ScopeHound {__version__}. Authorized testing only._"]
    return "\n".join(md) + "\n"


def render_json(result: ScanResult, profiles: Optional[Dict[str, Profile]] = None) -> str:
    data = result.to_dict()
    if profiles:
        data["profiles"] = {k: v.to_dict() for k, v in profiles.items()}
    return json.dumps(data, indent=2)


def diff_scans(old: ScanResult, new: ScanResult) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Return (new_services, closed_services, new_findings, resolved_findings) as readable strings."""
    old_svc = {f"{s.host}:{s.port}" for s in old.services}
    new_svc = {f"{s.host}:{s.port}" for s in new.services}
    old_find = {f.key: f for f in old.findings}
    new_find = {f.key: f for f in new.findings}
    opened = sorted(new_svc - old_svc)
    closed = sorted(old_svc - new_svc)
    added = [f"{SEV_ICON[f.severity]} {f.title} ({f.target})"
             for k, f in new_find.items() if k not in old_find]
    gone = [f"{f.title} ({f.target})" for k, f in old_find.items() if k not in new_find]
    return opened, closed, sorted(added), sorted(gone)


def render_diff(old: ScanResult, new: ScanResult, color: bool = True) -> str:
    p = Paint(color)
    opened, closed, added, gone = diff_scans(old, new)
    out = ["", p("  ScopeHound diff", "1;96"),
           p(f"  {old.started}  →  {new.started}", "2"), ""]
    def section(title, items, code):
        out.append(p(f"  {title} ({len(items)})", code))
        for it in items:
            out.append(f"      {it}")
        if not items:
            out.append(p("      none", "2"))
        out.append("")
    section("NEW services", opened, "1;91")
    section("NEW findings", added, "1;91")
    section("Closed services", closed, "1;92")
    section("Resolved findings", gone, "1;92")
    return "\n".join(out)
