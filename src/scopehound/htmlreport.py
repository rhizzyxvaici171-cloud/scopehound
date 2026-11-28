"""Self-contained interactive HTML report."""
from __future__ import annotations

import html as _html
import json
from typing import Dict, Optional

from . import __version__
from .models import ScanResult
from .profiler import Profile


def render_html(result: ScanResult, profiles: Optional[Dict[str, Profile]] = None) -> str:
    data = result.to_dict()
    data["profiles"] = {k: v.to_dict() for k, v in (profiles or {}).items()}
    data["tool_version"] = __version__
    safe = (json.dumps(data, ensure_ascii=True)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))
    title = _html.escape(f"ScopeHound report — {', '.join(result.scope[:3])}")
    return _TEMPLATE.replace("__TITLE__", title).replace("__DATA__", safe)


_TEMPLATE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>__TITLE__</title>
<style>
:root{--bg:#0b0e14;--panel:#121622;--panel2:#1a2030;--line:#262d40;--text:#e6e9f2;--muted:#8792a8;
--crit:#ff4d61;--high:#ff8a3d;--med:#ffce54;--low:#4db5ff;--info:#7a86a0;--ok:#3ddc97;--accent:#38e1c2}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
code,.mono{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:.86em}
header{padding:34px 40px 24px;border-bottom:1px solid var(--line);
background:radial-gradient(800px 280px at 8% -40%,rgba(56,225,194,.15),transparent),
radial-gradient(700px 240px at 92% -50%,rgba(77,181,255,.13),transparent)}
.brand{display:flex;align-items:center;gap:12px;font-size:22px;font-weight:700}
.brand svg{width:30px;height:30px}
.auth{margin-top:10px;padding:8px 12px;border:1px solid var(--line);border-radius:8px;
background:var(--panel);color:var(--muted);font-size:13px;display:inline-block}
.auth b{color:var(--text)}
main{padding:26px 40px 70px;max-width:1300px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:1.3px;color:var(--muted);margin:36px 0 14px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:15px 17px}
.stat .v{font-size:28px;font-weight:700}.stat .k{color:var(--muted);font-size:13px;margin-top:3px}
.stat.block .v{color:var(--crit)}
.badge{display:inline-block;border-radius:6px;padding:2px 8px;font-size:11.5px;font-weight:700;letter-spacing:.4px}
.critical{background:var(--crit);color:#120306}.high{background:var(--high);color:#1a0d02}
.medium{background:var(--med);color:#1a1500}.low{background:var(--low);color:#021019}.info{background:var(--info);color:#070a12}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin-bottom:10px;overflow:hidden}
.finding{border-left:3px solid var(--line);padding:13px 16px}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}.finding.info{border-left-color:var(--info)}
.finding h3{margin:0 0 4px;font-size:15px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.finding .tgt{color:var(--accent)}.finding .ev{color:var(--text);margin:4px 0}
.finding .fix{color:var(--muted);font-size:13.5px}
.host{padding:14px 16px}.host h3{margin:0;font-size:16px}.host .ips{color:var(--muted);font-size:13px;margin-left:8px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);font-size:13.5px;vertical-align:top}
th{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}
.tag{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:1px 8px;font-size:11.5px;color:var(--muted);margin:1px 3px 1px 0}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.toolbar button{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:5px 11px;cursor:pointer;font:inherit;font-size:13px}
.toolbar button.on{border-color:var(--accent);background:rgba(56,225,194,.12)}
.prof{padding:14px 16px}.prof h3{margin:0 0 6px}.epcol{columns:2;column-gap:20px}
@media(max-width:700px){.epcol{columns:1}main,header{padding-left:18px;padding-right:18px}}
.ep{font-family:ui-monospace,monospace;font-size:12.5px;padding:2px 0;break-inside:avoid}
.ep.api{color:var(--accent)}.secret{color:var(--crit);font-weight:600}
footer{color:var(--muted);font-size:13px;padding:18px 40px;border-top:1px solid var(--line)}
.empty{color:var(--ok)}
</style></head><body>
<header>
<div class="brand"><svg viewBox="0 0 32 32" fill="none" stroke="#38e1c2" stroke-width="2.2"><circle cx="13" cy="13" r="8"/><path d="M19 19l8 8" stroke="#4db5ff"/><path d="M13 9v8M9 13h8" stroke="#e6e9f2" stroke-width="1.6"/></svg>ScopeHound</div>
<div class="auth" id="auth"></div>
</header>
<main>
<div class="stats" id="stats"></div>
<h2>Findings</h2><div class="toolbar" id="sevfilter"></div><div id="findings"></div>
<h2>Hosts &amp; services</h2><div id="hosts"></div>
<section id="profsec" style="display:none"><h2>Reverse-engineered architecture</h2><div id="profiles"></div></section>
</main>
<footer id="foot"></footer>
<script id="data" type="application/json">__DATA__</script>
<script>
"use strict";
const D=JSON.parse(document.getElementById("data").textContent);
const SEV=["critical","high","medium","low","info"];const RANK={critical:0,high:1,medium:2,low:3,info:4};
function el(t,p,...k){const e=document.createElement(t);for(const[a,v]of Object.entries(p||{})){
if(a==="class")e.className=v;else if(a==="html")e.innerHTML=v;else e.setAttribute(a,v);}
for(const c of k.flat())if(c!=null)e.append(c instanceof Node?c:document.createTextNode(String(c)));return e;}
document.getElementById("auth").innerHTML="<b>Authorization:</b> "+(D.authorization?esc(D.authorization):"<i>none recorded</i>")+" &nbsp;·&nbsp; <b>Scope:</b> "+D.scope.map(s=>"<code>"+esc(s)+"</code>").join(", ");
function esc(s){return String(s).replace(/[<>&]/g,c=>({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]));}
const st=D.stats||{};
const cards=[[st.live_hosts||0,"live hosts"],[st.open_services||0,"open services"],[st.findings||0,"findings"],[st.profiled||0,"targets profiled"]];
const sb=document.getElementById("stats");
cards.forEach(([v,k])=>sb.append(el("div",{class:"stat"},el("div",{class:"v"},v),el("div",{class:"k"},k))));
sb.append(el("div",{class:"stat block"},el("div",{class:"v"},st.connections_blocked||0),el("div",{class:"k"},"out-of-scope blocked")));

let sevOn=new Set(SEV);
const fb=document.getElementById("sevfilter");
function countsBy(){const c={};for(const f of D.findings)c[f.severity]=(c[f.severity]||0)+1;return c;}
function drawFilter(){fb.replaceChildren();const c=countsBy();
for(const s of SEV){if(!c[s])continue;
fb.append(el("button",{class:sevOn.has(s)?"on":"",onclick:()=>{sevOn.has(s)?sevOn.delete(s):sevOn.add(s);drawFilter();drawFindings();}},
el("span",{class:"badge "+s},s.toUpperCase())," ",String(c[s])));}}
fb.addEventListener("click",()=>{});
function drawFindings(){const box=document.getElementById("findings");box.replaceChildren();
const fs=D.findings.filter(f=>sevOn.has(f.severity)).sort((a,b)=>RANK[a.severity]-RANK[b.severity]);
if(!D.findings.length){box.append(el("div",{class:"card finding"},el("h3",{},el("span",{class:"empty"},"No findings.")))); return;}
for(const f of fs){box.append(el("div",{class:"card finding "+f.severity},
el("h3",{},el("span",{class:"badge "+f.severity},f.severity.toUpperCase()),f.title,el("span",{class:"tgt mono"},f.target)),
el("div",{class:"ev"},f.evidence),el("div",{class:"fix"},"Fix: "+f.remediation)));}}
drawFilter();drawFindings();

const hb=document.getElementById("hosts");
for(const h of D.hosts){const svcs=D.services.filter(s=>s.host===h.name);
if(!svcs.length&&!(h.ips||[]).length)continue;
const card=el("div",{class:"card host"},el("h3",{},h.name,el("span",{class:"ips mono"},(h.ips||[]).join(", ")+(h.cnames&&h.cnames.length?"  cname: "+h.cnames.join(" → "):""))));
if(svcs.length){const tbl=el("table",{},el("thead",{},el("tr",{},["Port","Service","Title / banner","Tech"].map(x=>el("th",{},x)))));
const tb=el("tbody");
for(const s of svcs){const title=s.http&&s.http.title?s.http.title:(s.banner||"").split("\n")[0].slice(0,70);
tb.append(el("tr",{},el("td",{class:"mono"},s.port+"/tcp"),el("td",{},s.name+(s.product?" "+s.product:"")),
el("td",{},title),el("td",{},(s.http&&s.http.tech||[]).map(t=>el("span",{class:"tag"},t)))));}
tbl.append(tb);card.append(tbl);}hb.append(card);}

const profs=Object.values(D.profiles||{});
if(profs.length){document.getElementById("profsec").style.display="";const pb=document.getElementById("profiles");
for(const p of profs){const card=el("div",{class:"card prof"},el("h3",{},p.base_url),p.title?el("div",{class:"k"},p.title):null);
if(p.technologies&&p.technologies.length)card.append(el("div",{},"Stack: ",p.technologies.map(t=>el("span",{class:"tag"},t))));
for(const s of(p.secrets||[]))card.append(el("div",{class:"secret"},"⚠ "+s.kind+" in "+s.script+" ("+s.sample+")"));
const eps=(p.endpoints||[]);const api=eps.filter(e=>e.kind==="api");const pages=eps.filter(e=>e.kind==="page");
if(api.length){card.append(el("div",{style:"margin-top:8px;color:var(--accent);font-weight:600"},"API endpoints ("+api.length+")"));
const col=el("div",{class:"epcol"});api.forEach(e=>col.append(el("div",{class:"ep api"},e.path)));card.append(col);}
if(pages.length){card.append(el("div",{style:"margin-top:8px;color:var(--muted)"},"Pages ("+pages.length+")"));
const col=el("div",{class:"epcol"});pages.forEach(e=>col.append(el("div",{class:"ep"},e.path)));card.append(col);}
if(p.robots_disallow&&p.robots_disallow.length)card.append(el("div",{style:"margin-top:8px;color:var(--muted)"},"robots.txt hides: "+p.robots_disallow.join(", ")));
pb.append(card);}}

document.getElementById("foot").innerHTML="Generated by ScopeHound "+esc(D.tool_version)+" · "+esc(D.started)+" → "+esc(D.finished)+" · Authorized testing only. Secrets are shown truncated.";
</script></body></html>
"""
