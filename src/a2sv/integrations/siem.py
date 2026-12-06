from __future__ import annotations

import json
from typing import Any

import httpx

from a2sv.models import ScanReport, Status


def _cef_hdr(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_ext(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\r")


def report_to_cef_events(report: ScanReport) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    sev_cef = {"critical": 10, "high": 8, "medium": 6, "low": 3, "info": 1, "none": 0}
    for r in report.results:
        for f in r.findings:
            if f.status != Status.VULNERABLE or f.severity.value == "none":
                continue
            ext = (
                f"destinationHostName={_cef_ext(r.target.host)} destinationPort={r.target.port} "
                f"cs1={_cef_ext(','.join(f.cves))} cs1Label=CVEs cs2={_cef_ext(r.grade)} cs2Label=TLSGrade "
                f"cn1={f.cvss31_score or 0} cn1Label=CVSSv31 cn2={r.risk_score:.1f} cn2Label=RiskScore"
            )
            cef = (
                f"CEF:0|A2SV|A2SV|{_cef_hdr(report.tool_version)}|{_cef_hdr(f.plugin_id)}|"
                f"{_cef_hdr(f.title)}|{sev_cef.get(f.severity.value, 3)}|{ext} msg={_cef_ext(f.summary[:200])}"
            )
            events.append(
                {
                    "scan_id": report.scan_id,
                    "target": r.target.key,
                    "host": r.target.host,
                    "port": r.target.port,
                    "grade": r.grade,
                    "risk_score": r.risk_score,
                    "plugin_id": f.plugin_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "cves": f.cves,
                    "cvss31": f.cvss31_score,
                    "kev": f.kev,
                    "summary": f.summary,
                    "cef": cef,
                    "@timestamp": (report.finished_at or report.started_at).isoformat(),
                }
            )
    return events


async def send_splunk_hec(
    hec_url: str, token: str, report: ScanReport, index: str | None = None, sourcetype: str = "a2sv:finding", timeout: float = 10.0
) -> dict[str, Any]:
    events = report_to_cef_events(report)
    sent = 0
    url = hec_url.rstrip("/")
    if not url.endswith("/services/collector/event"):
        url += "/services/collector/event"
    headers = {"Authorization": f"Splunk {token}"}
    async with httpx.AsyncClient(timeout=timeout, verify=True) as client:
        for ev in events:
            payload: dict[str, Any] = {"time": report.started_at.timestamp(), "sourcetype": sourcetype, "event": ev}
            if index:
                payload["index"] = index
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            sent += 1
    return {"sent": sent}


async def send_elasticsearch(
    base_url: str,
    report: ScanReport,
    index: str = "a2sv-findings",
    api_key: str | None = None,
    auth: tuple[str, str] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    events = report_to_cef_events(report)
    lines: list[str] = []
    for i, ev in enumerate(events):
        doc_id = f"{report.scan_id}-{i}"
        lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}))
        lines.append(json.dumps(ev))
    body = ("\n".join(lines) + "\n").encode()
    headers = {"Content-Type": "application/x-ndjson"}
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    async with httpx.AsyncClient(timeout=timeout, auth=auth) as client:
        resp = await client.post(f"{base_url.rstrip('/')}/_bulk", content=body, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return {"indexed": len(events), "errors": bool(data.get("errors"))}


def jira_idempotency_label(target: str, plugin_id: str) -> str:
    safe_t = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in target)[:80]
    return f"a2sv-{safe_t}-{plugin_id}"[:120]


async def upsert_jira_issues(
    base_url: str,
    email: str,
    api_token: str,
    project_key: str,
    report: ScanReport,
    issue_type: str = "Bug",
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    created: list[dict[str, Any]] = []
    async with httpx.AsyncClient(base_url=base_url.rstrip("/"), auth=(email, api_token), timeout=timeout) as client:
        for r in report.results:
            for f in r.issues:
                if f.severity.rank < 3:
                    continue
                label = jira_idempotency_label(r.target.key, f.plugin_id)
                jql = f'project = "{project_key}" AND labels = "{label}"'
                search = await client.get("/rest/api/3/search/jql", params={"jql": jql, "maxResults": 1, "fields": "summary,status"})
                summary = f"[A2SV {f.severity.value.upper()}] {f.title} on {r.target.key}"
                desc = (
                    f"*Target:* {r.target.key}\n*Severity:* {f.severity.value} (CVSS {f.cvss31_score})\n"
                    f"*CVEs:* {', '.join(f.cves) or 'n/a'}\n*Evidence:* {f.summary}\n"
                    f"*Remediation:*\n" + "\n".join(f"# {x}" for x in f.remediation) + f"\n*Scan:* {report.scan_id}"
                )
                existing = search.json().get("issues", []) if search.status_code == 200 else []
                if existing:
                    key = existing[0]["key"]
                    await client.post(f"/rest/api/3/issue/{key}/comment", json={"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": f"Re-confirmed by A2SV scan {report.scan_id}: {f.summary}"}]}]}})
                    created.append({"key": key, "action": "updated", "target": r.target.key, "plugin": f.plugin_id})
                else:
                    payload = {
                        "fields": {
                            "project": {"key": project_key},
                            "summary": summary[:250],
                            "issuetype": {"name": issue_type},
                            "labels": [label, "a2sv", "tls-security"],
                            "description": {
                                "type": "doc", "version": 1,
                                "content": [{"type": "paragraph", "content": [{"type": "text", "text": desc[:30000]}]}],
                            },
                        }
                    }
                    resp = await client.post("/rest/api/3/issue", json=payload)
                    if resp.status_code < 300:
                        created.append({"key": resp.json().get("key"), "action": "created", "target": r.target.key, "plugin": f.plugin_id})
    return created


async def upsert_servicenow(
    instance_url: str,
    username: str,
    password: str,
    report: ScanReport,
    assignment_group: str | None = None,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    impact_map = {"critical": "1", "high": "2", "medium": "3", "low": "3", "info": "3"}
    async with httpx.AsyncClient(base_url=instance_url.rstrip("/"), auth=(username, password), timeout=timeout) as client:
        for r in report.results:
            for f in r.issues:
                if f.severity.rank < 3:
                    continue
                corr_id = f"a2sv:{r.target.key}:{f.plugin_id}"
                fields: dict[str, Any] = {
                    "short_description": f"[A2SV] {f.title} on {r.target.key}"[:160],
                    "description": f"{f.summary}\n\nRemediation:\n" + "\n".join(f"- {x}" for x in f.remediation) + f"\nScan: {report.scan_id}",
                    "impact": impact_map.get(f.severity.value, "3"),
                    "urgency": "2" if f.severity.value in ("critical", "high") else "3",
                    "correlation_id": corr_id,
                    "correlation_display": "A2SV",
                    "category": "Security",
                }
                if assignment_group:
                    fields["assignment_group"] = assignment_group
                resp = await client.post("/api/now/table/incident", json=fields, headers={"Accept": "application/json"})
                if resp.status_code < 300:
                    res = resp.json().get("result", {})
                    out.append({"number": res.get("number"), "sys_id": res.get("sys_id"), "target": r.target.key})
    return out
