from __future__ import annotations

import html
import json

from a2sv.models import ScanReport

_CSS = """
:root{--bg:#0b1020;--panel:#131b30;--panel2:#1a2440;--text:#e8edf7;--muted:#94a3b8;--border:#263354;--accent:#4f8cff;
--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#3b82f6;--info:#64748b;--ok:#22c55e}
@media(prefers-color-scheme:light){:root{--bg:#f4f7fb;--panel:#fff;--panel2:#f8fafc;--text:#0f172a;--muted:#475569;--border:#e2e8f0}}
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
header{padding:28px 36px;background:linear-gradient(120deg,#0f1a36,#1e3a8a);color:#fff;border-bottom:1px solid var(--border)}
header h1{margin:0 0 6px;font-size:26px;letter-spacing:-.4px}header .meta{font-size:13px;opacity:.85}
.wrap{max-width:1320px;margin:0 auto;padding:24px 28px 64px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:22px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px 18px}
.card .lbl{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
.card .val{font-size:30px;font-weight:800;margin-top:4px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0;align-items:center}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 12px;font-size:13px}
input{flex:1;min-width:220px}
.endpoint{background:var(--panel);border:1px solid var(--border);border-radius:12px;margin-bottom:16px;overflow:hidden}
.ep-head{display:flex;flex-wrap:wrap;gap:14px;align-items:center;padding:16px 18px;cursor:pointer;border-bottom:1px solid transparent}
.ep-head:hover{background:var(--panel2)}
.ep-title{font-weight:700;font-size:16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid var(--border);color:var(--muted)}
.grade{font-size:15px;font-weight:800;padding:3px 11px;border-radius:8px;background:var(--panel2)}
.g-A{color:var(--ok)}.g-B{color:var(--med)}.g-C{color:var(--high)}.g-F,.g-D,.g-E,.g-T,.g-M{color:var(--crit)}
.ep-body{display:none;padding:6px 18px 18px}.endpoint.open .ep-body{display:block}.endpoint.open .ep-head{border-bottom-color:var(--border)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin:12px 0}
.kv{background:var(--panel2);border-radius:8px;padding:10px 12px;font-size:12px;word-break:break-word}
.kv b{color:var(--muted);display:block;font-size:10px;text-transform:uppercase;letter-spacing:.6px;margin-bottom:3px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted)}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:800;text-transform:uppercase;color:#fff}
.sev-critical{background:var(--crit)}.sev-high{background:var(--high)}.sev-medium{background:var(--med);color:#111}
.sev-low{background:var(--low)}.sev-info,.sev-none{background:var(--info)}
.kev{background:#dc2626;color:#fff;font-size:10px;padding:1px 6px;border-radius:4px;font-weight:800;margin-left:4px}
details{margin-top:6px}summary{cursor:pointer;color:var(--accent);font-size:12px}
pre{background:#0a0f1d;color:#dbe7ff;padding:12px;border-radius:8px;overflow:auto;font-size:11.5px;max-height:300px}
.pill-pass{color:var(--ok);font-weight:700}.pill-fail{color:var(--crit);font-weight:700}
.muted{color:var(--muted)}
@media(max-width:700px){header{padding:20px}.wrap{padding:16px}th:nth-child(4),td:nth-child(4){display:none}}
"""

_JS = """
function toggleEp(el){el.closest('.endpoint').classList.toggle('open')}
function filterAll(){
  const q=document.getElementById('q').value.toLowerCase();
  const sev=document.getElementById('sev').value;
  const onlyIssues=document.getElementById('issuesOnly').checked;
  document.querySelectorAll('.endpoint').forEach(ep=>{
    const text=ep.innerText.toLowerCase();
    const epSev=ep.dataset.maxsev||'none';
    const rank={none:0,info:1,low:2,medium:3,high:4,critical:5};
    let show=text.includes(q);
    if(sev && rank[epSev]<rank[sev]) show=false;
    if(onlyIssues && rank[epSev]===0) show=false;
    ep.style.display=show?'':'none';
    if(q && show) ep.classList.add('open');
  });
}
function expandAll(open){document.querySelectorAll('.endpoint').forEach(e=>e.classList.toggle('open',open))}
"""


def _e(v: object) -> str:
    return html.escape(str(v if v is not None else ""))


def to_html(report: ScanReport) -> str:
    s = report.summary
    v = s.vulnerabilities
    cards = [
        ("Targets", s.total_targets, "var(--accent)"),
        ("Critical", v.get("critical", 0), "var(--crit)"),
        ("High", v.get("high", 0), "var(--high)"),
        ("Medium", v.get("medium", 0), "var(--med)"),
        ("Low / Info", f"{v.get('low', 0)} / {v.get('info', 0)}", "var(--low)"),
        ("Expiring ≤30d", s.expiring_within_30d, "var(--high)"),
        ("Avg Risk", f"{s.average_risk_score:.1f}", "var(--text)"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="lbl">{_e(lbl)}</div><div class="val" style="color:{col}">{_e(val)}</div></div>'
        for lbl, val, col in cards
    )

    eps: list[str] = []
    for r in report.results:
        leaf = r.leaf_certificate
        issues = sorted(r.issues, key=lambda f: -f.severity.rank)
        comp_html = "".join(
            f'<div class="kv"><b>{_e(fw)}</b><span class="{"pill-pass" if c.passed else "pill-fail"}">'
            f'{"✔ PASS" if c.passed else "✘ FAIL"}</span>'
            + ("" if c.passed else "<br>" + "<br>".join(f"• {_e(x.control)}: {_e(x.reason)}" for x in c.failed_controls))
            + "</div>"
            for fw, c in r.compliance.items()
        )
        rows: list[str] = []
        for f in r.findings:
            if f.status.value in ("not_vulnerable", "skipped"):
                continue
            snippets = "".join(
                f"<h4 style='margin:8px 0 4px'>🛠️ {_e(srv)} config</h4><pre>{_e(code)}</pre>"
                for srv, code in list(f.config_snippets.items())[:3]
            )
            rems = "".join(f"<li>{_e(rem)}</li>" for rem in f.remediation)
            refs = " · ".join(f'<a href="{_e(u)}" target="_blank" rel="noopener" style="color:var(--accent)">{_e(u.split("/")[-1] or u)}</a>' for u in f.references[:4])
            rows.append(
                f"<tr><td><span class='badge sev-{_e(f.severity.value)}'>{_e(f.severity.value)}</span></td>"
                f"<td><b>{_e(f.title)}</b>{'<span class=kev>CISA KEV</span>' if f.kev else ''}<br>"
                f"<span class='muted'>{_e(', '.join(f.cves) or f.plugin_id)}</span></td>"
                f"<td>{_e(f.cvss31_score) if f.cvss31_score is not None else '—'}<br><span class='muted'>v4: {_e(f.cvss40_score) if f.cvss40_score is not None else '—'}</span></td>"
                f"<td>{_e(f.summary)}"
                f"<details><summary>Evidence, remediation &amp; config snippets</summary>"
                f"<ul>{rems}</ul>{snippets}"
                f"<pre>{_e(json.dumps(f.evidence, indent=2, default=str))}</pre>"
                f"<div class='muted'>{refs}</div></details></td></tr>"
            )
        table_html = (
            "<table><thead><tr><th>Severity</th><th>Finding</th><th>CVSS</th><th>Summary &amp; Proof</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>"
            if rows else '<p class="muted" style="padding:8px 0">✅ No vulnerabilities or errors detected by selected checks.</p>'
        )
        err_html = f'<div class="kv" style="border-left:3px solid var(--crit)"><b>Error</b>{_e(r.error)}</div>' if r.error else ""
        cert_html = (
            f'<div class="kv"><b>Leaf Certificate</b>{_e(leaf.subject)}<br>'
            f'<span class="muted">Issuer: {_e(leaf.issuer)} · {_e(leaf.key_type)} {_e(leaf.key_size)} · {_e(leaf.signature_hash)}</span><br>'
            f'<span class="muted">Expires: {_e(leaf.not_after.strftime("%Y-%m-%d") if leaf.not_after else "?")} ({_e(leaf.days_to_expiry)}d) · SANs: {_e(", ".join(leaf.san_dns[:6]))}</span></div>'
            if leaf else '<div class="kv"><b>Leaf Certificate</b>None captured</div>'
        )
        open_cls = " open" if any(f.severity.rank >= 4 for f in issues) else ""
        eps.append(
            f'<section class="endpoint{open_cls}" data-maxsev="{_e(r.max_severity.value)}">'
            f'<div class="ep-head" onclick="toggleEp(this)">'
            f'<span class="ep-title">{_e(r.target.key)}</span>'
            f'<span class="grade g-{_e(r.grade[0])}">Grade {_e(r.grade)}</span>'
            f'<span class="chip">Risk {_e(r.risk_score)}</span>'
            f'<span class="chip">{_e(", ".join(r.tls.supported_protocols) or "no TLS")}</span>'
            f'<span class="chip">{len(issues)} issue(s)</span>'
            f'<span class="chip">{"✅ reachable" if r.reachable else "❌ unreachable"}</span>'
            f'<span class="muted" style="margin-left:auto;font-size:12px">{_e(r.duration_ms)} ms ▾</span>'
            f"</div><div class='ep-body'>{err_html}"
            f'<div class="grid2">{cert_html}'
            f'<div class="kv"><b>Negotiated Session</b>{_e(r.tls.negotiated_protocol or "—")} · {_e(r.tls.cipher_iana or r.tls.negotiated_cipher or "—")}<br>'
            f'<span class="muted">ALPN: {_e(r.tls.alpn or "—")} · Group: {_e(r.tls.ecdhe_curve or (str(r.tls.dh_bits) + "-bit DHE" if r.tls.dh_bits else "—"))} · '
            f'OCSP stapled: {_e("yes" if r.tls.ocsp_stapled else "no")} · HSTS: {_e(r.http.hsts or "missing") if r.http else "n/a"}</span></div></div>'
            + (f'<h4 style="margin:10px 0 4px">Compliance</h4><div class="grid2">{comp_html}</div>' if comp_html else "")
            + table_html
            + "</div></section>"
        )

    # Raw-text <script type="application/json"> blocks are not entity-decoded by browsers;
    # use JSON \u escapes so JSON.parse(textContent) is valid and </script> cannot break out.
    data_json = (
        report.model_dump_json()
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>A2SV Security Report — {_e(report.scan_id[:8])}</title><style>{_CSS}</style></head>
<body>
<header><h1>🔐 A2SV TLS/SSL &amp; PKI Security Report</h1>
<div class="meta">Scan <code>{_e(report.scan_id)}</code> · Profile <b>{_e(report.profile)}</b> · Engine v{_e(report.tool_version)} · {_e(report.started_at.strftime("%Y-%m-%d %H:%M:%S UTC"))} · {report.duration_ms / 1000:.2f}s</div>
</header>
<main class="wrap">
<div class="cards">{cards_html}</div>
<div class="toolbar">
  <input id="q" type="search" placeholder="🔍 Filter by host, CVE, plugin, or keyword…" oninput="filterAll()">
  <select id="sev" onchange="filterAll()"><option value="">All severities</option><option value="critical">Critical+</option><option value="high">High+</option><option value="medium">Medium+</option><option value="low">Low+</option></select>
  <label style="font-size:13px"><input id="issuesOnly" type="checkbox" checked style="min-width:auto;flex:none" onchange="filterAll()"> Hide clean hosts</label>
  <button onclick="expandAll(true)" style="padding:8px 12px;border-radius:8px;border:1px solid var(--border);background:var(--panel);color:var(--text);cursor:pointer">Expand all</button>
  <button onclick="expandAll(false)" style="padding:8px 12px;border-radius:8px;border:1px solid var(--border);background:var(--panel);color:var(--text);cursor:pointer">Collapse all</button>
  <button onclick='downloadJSON()' style="padding:8px 12px;border-radius:8px;border:1px solid var(--border);background:var(--accent);color:#fff;cursor:pointer">⬇ JSON</button>
</div>
{''.join(eps) if eps else '<p class="muted">No endpoints scanned.</p>'}
</main>
<script id="report-data" type="application/json">{data_json}</script>
<script>{_JS}
function downloadJSON(){{const d=JSON.parse(document.getElementById('report-data').textContent);const b=new Blob([JSON.stringify(d,null,2)],{{type:'application/json'}});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='a2sv-{ _e(report.scan_id[:8]) }.json';a.click();}}
filterAll();
</script></body></html>"""
