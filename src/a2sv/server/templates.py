from __future__ import annotations

from a2sv import __version__

DASHBOARD_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>A2SV Command Center</title>
<style>
:root{{--bg:#080d1a;--panel:#10192e;--panel2:#16223d;--text:#e6edf8;--muted:#8ea0bf;--border:#223257;--accent:#4f8cff;--ok:#22c55e;--warn:#eab308;--high:#f97316;--crit:#ef4444}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(1200px 600px at 80% -10%,#14254a 0%,var(--bg) 60%);color:var(--text);font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;min-height:100vh}}
nav{{display:flex;align-items:center;justify-content:space-between;padding:16px 28px;border-bottom:1px solid var(--border);background:rgba(8,13,26,.8);backdrop-filter:blur(10px);position:sticky;top:0;z-index:5}}
.brand{{font-weight:800;font-size:20px;letter-spacing:-.5px}}.brand span{{color:var(--accent)}}
.wrap{{max-width:1360px;margin:0 auto;padding:24px 28px 60px}}
input,select,button,textarea{{background:var(--panel2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 12px;font-size:13px;font-family:inherit}}
button{{cursor:pointer;font-weight:600}}button.primary{{background:var(--accent);border-color:var(--accent);color:#fff}}button:hover{{filter:brightness(1.12)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin:18px 0 24px}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px}}
.card .l{{font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);font-weight:700}}
.card .v{{font-size:30px;font-weight:800;margin-top:6px}}
.tabs{{display:flex;gap:8px;border-bottom:1px solid var(--border);margin-bottom:18px;flex-wrap:wrap}}
.tab{{padding:10px 16px;border:none;border-bottom:2px solid transparent;background:none;border-radius:0;color:var(--muted)}}
.tab.active{{color:var(--text);border-bottom-color:var(--accent)}}
.panel{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:18px}}
h2{{margin:0 0 14px;font-size:17px}}h3{{margin:0 0 8px;font-size:14px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border)}}
th{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px}}
.badge{{padding:2px 8px;border-radius:6px;font-size:11px;font-weight:800;text-transform:uppercase}}
.critical{{background:#7f1d1d;color:#fecaca}}.high{{background:#7c2d12;color:#fed7aa}}.medium{{background:#713f12;color:#fef08a}}.low{{background:#1e3a8a;color:#bfdbfe}}.info,.none{{background:#334155;color:#e2e8f0}}
.grade{{font-weight:800;font-size:15px}}.ok{{color:var(--ok)}}.bad{{color:var(--crit)}}.warn{{color:var(--warn)}}
.row{{display:flex;gap:10px;flex-wrap:wrap;align-items:center}}.grow{{flex:1;min-width:240px}}
#liveLog{{background:#050912;border:1px solid var(--border);border-radius:10px;height:220px;overflow:auto;padding:12px;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#b7c8e8;display:none}}
.bar{{height:8px;background:var(--panel2);border-radius:99px;overflow:hidden;margin:10px 0}}.bar>div{{height:100%;background:linear-gradient(90deg,var(--accent),var(--ok));width:0%;transition:width .3s}}
.hidden{{display:none}}.muted{{color:var(--muted)}}a{{color:var(--accent);text-decoration:none}}
pre{{background:#050912;padding:12px;border-radius:8px;overflow:auto;font-size:12px;max-height:360px}}
.toast{{position:fixed;right:20px;bottom:20px;background:var(--panel2);border:1px solid var(--accent);padding:12px 16px;border-radius:10px;display:none;z-index:20}}
</style>
</head>
<body>
<nav>
  <div class="brand">🔐 A2SV <span>Command Center</span> <small class="muted" style="font-weight:500;font-size:12px">v{__version__}</small></div>
  <div class="row">
    <input id="tokenInput" type="password" placeholder="API token" style="width:210px">
    <button onclick="saveToken()">Save token</button>
    <span id="authState" class="muted" style="font-size:12px"></span>
    <a href="/docs" target="_blank" style="font-size:13px">OpenAPI ↗</a>
  </div>
</nav>
<div class="wrap">
  <div class="cards" id="kpiCards"></div>
  <div class="row" style="margin-bottom:18px">
    <div class="panel grow" style="margin:0"><h3>SSL Grade Distribution</h3><div id="gradeChart" class="row" style="gap:16px;min-height:70px;align-items:flex-end"></div></div>
    <div class="panel grow" style="margin:0"><h3>Quick Launch</h3>
      <form id="scanForm" onsubmit="startScan(event)">
        <div class="row"><input class="grow" id="scanTargets" placeholder="example.com, https://internal:8443, 10.0.0.0/28" required>
        <select id="scanProfile"><option value="full">full</option><option value="quick">quick</option><option value="passive">passive</option><option value="pci-dss">pci-dss</option><option value="nist-800-52r2">nist-800-52r2</option><option value="aggressive">aggressive</option></select>
        <button class="primary" type="submit">▶ Scan</button></div>
        <div class="row" style="margin-top:8px;font-size:12px" class="muted">
          <label><input type="checkbox" id="scanScope"> I am authorized for CIDR ranges</label>
          <label><input type="checkbox" id="scanAgg"> Aggressive probes</label>
          <input id="scanPorts" placeholder="Ports (default 443)" style="width:170px">
        </div>
      </form>
    </div>
  </div>
  <div id="livePanel" class="panel hidden">
    <div class="row" style="justify-content:space-between"><h2 style="margin:0">Live Scan <code id="liveScanId"></code></h2><span id="liveStatus" class="muted"></span></div>
    <div class="bar"><div id="liveBar"></div></div>
    <div id="liveLog" style="display:block"></div>
  </div>
  <div class="tabs">
    <button class="tab active" onclick="showTab('scans',this)">🖥️ Latest Findings</button>
    <button class="tab" onclick="showTab('certs',this)">📜 Certificates &amp; Expiry</button>
    <button class="tab" onclick="showTab('history',this)">🕒 Scan History</button>
    <button class="tab" onclick="showTab('schedules',this)">⏰ Schedules</button>
    <button class="tab" onclick="showTab('audit',this)">🛡️ Audit Log</button>
  </div>
  <div id="tab-scans" class="panel"><h2>Latest Findings</h2><div id="findingsTable" class="muted">Loading…</div></div>
  <div id="tab-certs" class="panel hidden"><h2>Certificate Inventory (sorted by expiry)</h2><div id="certsTable"></div></div>
  <div id="tab-history" class="panel hidden"><h2>Scan History</h2><div id="historyTable"></div></div>
  <div id="tab-schedules" class="panel hidden">
    <h2>Continuous Monitoring Schedules</h2>
    <form onsubmit="createSchedule(event)" class="row" style="margin-bottom:14px">
      <input id="schedName" placeholder="Schedule name" required>
      <input id="schedTargets" class="grow" placeholder="Targets (comma separated)" required>
      <input id="schedMins" type="number" value="1440" min="1" style="width:110px" title="Every N minutes">
      <button class="primary">+ Add schedule</button>
    </form>
    <div id="schedTable" class="muted">Use <code>a2sv schedule</code> or the form above to add recurring scans.</div>
  </div>
  <div id="tab-audit" class="panel hidden"><h2>Immutable Audit Trail</h2><div id="auditTable"></div></div>
</div>
<div id="toast" class="toast"></div>
<script>
const TOKEN_KEY='a2sv_token';
document.getElementById('tokenInput').value=localStorage.getItem(TOKEN_KEY)||'';
function tok(){{return localStorage.getItem(TOKEN_KEY)||''}}
function saveToken(){{localStorage.setItem(TOKEN_KEY,document.getElementById('tokenInput').value);toast('Token saved');refreshAll()}}
function toast(m){{const t=document.getElementById('toast');t.textContent=m;t.style.display='block';setTimeout(()=>t.style.display='none',2600)}}
function esc(s){{return String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]))}}
async function api(path,opts={{}}){{
  opts.headers={{...(opts.headers||{{}})}};
  if(tok())opts.headers['Authorization']='Bearer '+tok();
  if(opts.body && typeof opts.body==='object'){{opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(opts.body)}}
  const r=await fetch(path,opts);
  if(r.status===401){{document.getElementById('authState').textContent='🔒 token required';throw new Error('Unauthorized — enter API token above')}}
  if(r.status===403){{document.getElementById('authState').textContent='⛔ insufficient role';throw new Error('Forbidden — insufficient role')}}
  document.getElementById('authState').textContent=tok()?'🔓 authenticated':'';
  if(!r.ok)throw new Error((await r.text()).slice(0,200));
  return r.status===204?null:r.json();
}}
function showTab(name,btn){{document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));btn.classList.add('active');
  ['scans','certs','history','schedules','audit'].forEach(n=>document.getElementById('tab-'+n).classList.toggle('hidden',n!==name));}}
let ws=null;
async function startScan(e){{e.preventDefault();
  const targets=document.getElementById('scanTargets').value.split(/[\\n,]+/).map(s=>s.trim()).filter(Boolean);
  const portsRaw=document.getElementById('scanPorts').value.trim();
  const body={{targets,profile:document.getElementById('scanProfile').value,
    acknowledge_scope:document.getElementById('scanScope').checked,aggressive:document.getElementById('scanAgg').checked,
    ports:portsRaw?portsRaw.split(',').map(Number):[443]}};
  try{{const job=await api('/api/v1/scans',{{method:'POST',body}});toast('Scan queued: '+job.scan_id.slice(0,8));watchScan(job.scan_id);}}
  catch(err){{toast(err.message)}}
}}
function watchScan(id){{
  document.getElementById('livePanel').classList.remove('hidden');
  document.getElementById('liveScanId').textContent=id.slice(0,8);
  document.getElementById('liveLog').innerHTML='';
  if(ws)ws.close();
  const proto=location.protocol==='https:'?'wss':'ws';
  ws=new WebSocket(`${{proto}}://${{location.host}}/api/v1/scans/${{id}}/events?token=${{encodeURIComponent(tok())}}`);
  ws.onmessage=(ev)=>{{const d=JSON.parse(ev.data);const log=document.getElementById('liveLog');
    if(d.type==='target_finished'){{document.getElementById('liveStatus').textContent=`${{d.completed}}/${{d.total}} completed`;
      document.getElementById('liveBar').style.width=(100*d.completed/Math.max(1,d.total))+'%';}}
    log.innerHTML+=`<div>[${{esc(d.type)}}] ${{esc(d.target||'')}} ${{d.grade?'grade='+esc(d.grade)+' issues='+esc(d.issues):''}}</div>`;
    log.scrollTop=log.scrollHeight;
    if(d.type==='finished'){{document.getElementById('liveStatus').textContent='✅ Finished';refreshAll();ws.close();}}
  }};
  ws.onerror=()=>{{setTimeout(refreshAll,3000)}};
}}
async function refreshAll(){{
  try{{
    const inv=await api('/api/v1/dashboard/summary');
    const s=inv.summary||{{}};const v=s.vulnerabilities||{{}};
    document.getElementById('kpiCards').innerHTML=[
      ['Assets',inv.asset_count??0,'var(--accent)'],['Critical',v.critical??0,'var(--crit)'],['High',v.high??0,'var(--high)'],
      ['Medium',v.medium??0,'var(--warn)'],['Expiring ≤30d',inv.expiring_30d??0,'var(--high)'],['Avg Risk',(s.average_risk_score??0).toFixed(1),'var(--text)']
    ].map(([l,val,c])=>`<div class="card"><div class="l">${{esc(l)}}</div><div class="v" style="color:${{c}}">${{esc(val)}}</div></div>`).join('');
    const gd=s.grade_distribution||{{}};const maxG=Math.max(1,...Object.values(gd));
    document.getElementById('gradeChart').innerHTML=Object.entries(gd).map(([g,n])=>
      `<div style="text-align:center;flex:1"><div style="height:${{Math.max(8,55*n/maxG)}}px;background:${{g.startsWith('A')?'var(--ok)':(g==='B'?'var(--warn)':'var(--crit)')}};border-radius:6px 6px 0 0"></div><b>${{esc(g)}}</b><br><small class="muted">${{n}}</small></div>`).join('')||'<span class="muted">No scans yet — launch your first scan above.</span>';
    const f=inv.findings||[];
    document.getElementById('findingsTable').innerHTML=f.length?`<table><thead><tr><th>Severity</th><th>Target</th><th>Finding</th><th>CVSS</th><th>Summary</th></tr></thead><tbody>`+
      f.map(x=>`<tr><td><span class="badge ${{esc(x.severity)}}">${{esc(x.severity)}}</span></td><td><code>${{esc(x.target)}}</code></td><td><b>${{esc(x.title)}}</b>${{x.kev?' 🚨':''}}<br><small class="muted">${{esc((x.cves||[]).join(', '))}}</small></td><td>${{esc(x.cvss31_score??'—')}}</td><td>${{esc(x.summary)}}</td></tr>`).join('')+'</tbody></table>':'<span class="ok">✅ No active findings in latest scan.</span>';
    const certs=inv.certificates||[];
    document.getElementById('certsTable').innerHTML=certs.length?`<table><thead><tr><th>Target</th><th>Subject</th><th>Issuer</th><th>Expires</th><th>Days</th></tr></thead><tbody>`+
      certs.map(c=>`<tr><td><code>${{esc(c.target_key)}}</code></td><td>${{esc(c.subject)}}</td><td>${{esc(c.issuer)}}</td><td>${{esc((c.not_after||'').slice(0,10))}}</td><td class="${{c.days_to_expiry<0?'bad':(c.days_to_expiry<=30?'warn':'ok')}}">${{esc(c.days_to_expiry)}}</td></tr>`).join('')+'</tbody></table>':'<span class="muted">No certificates indexed yet.</span>';
    const hist=await api('/api/v1/scans?limit=25');
    document.getElementById('historyTable').innerHTML=hist.length?`<table><thead><tr><th>Scan ID</th><th>Started</th><th>Profile</th><th>Targets</th><th>Crit/High</th><th>Actions</th></tr></thead><tbody>`+
      hist.map(h=>`<tr><td><code>${{esc(h.scan_id.slice(0,8))}}</code></td><td>${{esc((h.started_at||'').replace('T',' ').slice(0,19))}}</td><td>${{esc(h.profile)}}</td><td>${{esc(h.summary.total_targets)}}</td><td>${{esc(h.summary.vulnerabilities.critical)}} / ${{esc(h.summary.vulnerabilities.high)}}</td><td><a href="/api/v1/scans/${{h.scan_id}}?format=html&token=${{encodeURIComponent(tok())}}" target="_blank">HTML</a> · <a href="/api/v1/scans/${{h.scan_id}}?format=pdf&token=${{encodeURIComponent(tok())}}">PDF</a> · <a href="/api/v1/scans/${{h.scan_id}}?format=sarif&token=${{encodeURIComponent(tok())}}">SARIF</a> · <button onclick="watchScan('${{h.scan_id}}')">Live/Log</button></td></tr>`).join('')+'</tbody></table>':'<span class="muted">No scans yet.</span>';
    try{{const audit=await api('/api/v1/audit?limit=50');
      document.getElementById('auditTable').innerHTML=audit.length?`<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody>`+
        audit.map(a=>`<tr><td>${{esc(a.ts.slice(0,19))}}</td><td>${{esc(a.actor)}}</td><td><code>${{esc(a.action)}}</code></td><td><small>${{esc(JSON.stringify(a.details))}}</small></td></tr>`).join('')+'</tbody></table>':'<span class="muted">No audit entries yet.</span>';
    }}catch(e){{document.getElementById('auditTable').innerHTML='<span class="muted">Requires auditor/admin role.</span>';}}
  }}catch(e){{document.getElementById('findingsTable').textContent=e.message;}}
}}
async function createSchedule(e){{e.preventDefault();
  try{{await api('/api/v1/schedules',{{method:'POST',body:{{name:document.getElementById('schedName').value,
    targets:document.getElementById('schedTargets').value.split(',').map(s=>s.trim()).filter(Boolean),
    interval_minutes:Number(document.getElementById('schedMins').value)||1440,profile:'full'}}}});toast('Schedule created');}}
  catch(err){{toast(err.message)}}
}}
refreshAll();setInterval(refreshAll,20000);
</script>
</body></html>
"""
