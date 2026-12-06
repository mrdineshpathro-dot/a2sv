from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
import ssl
import uuid
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import httpx

from a2sv.config import ScanConfig
from a2sv.models import Finding, ScanReport, Severity, Status
from a2sv.store.database import ScanStore


def sign_payload(secret: str | bytes, body: bytes, timestamp: str) -> str:
    key = secret.encode() if isinstance(secret, str) else secret
    msg = timestamp.encode() + b"." + body
    return "sha256=" + hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_signature(secret: str | bytes, body: bytes, timestamp: str, signature: str) -> bool:
    expected = sign_payload(secret, body, timestamp)
    return hmac.compare_digest(expected, signature)


def _alertable_findings(report: ScanReport, min_severity: Severity = Severity.HIGH) -> list[tuple[str, Finding]]:
    out: list[tuple[str, Finding]] = []
    for r in report.results:
        for f in r.findings:
            if f.status == Status.VULNERABLE and (f.severity.rank >= min_severity.rank or f.kev):
                out.append((r.target.key, f))
            elif f.plugin_id == "expiry" and f.status == Status.VULNERABLE:
                out.append((r.target.key, f))
    return out


def format_slack_payload(report: ScanReport, items: list[tuple[str, Finding]]) -> dict[str, Any]:
    s = report.summary
    lines = []
    for target, f in items[:10]:
        kev = " 🚨 *CISA KEV*" if f.kev else ""
        cves = f" ({', '.join(f.cves)})" if f.cves else ""
        lines.append(f"• *{f.severity.value.upper()}* `{target}` — *{f.title}*{cves}{kev}: {f.summary[:140]}")
    more = f"\n_…and {len(items) - 10} more findings_" if len(items) > 10 else ""
    return {
        "text": f"A2SV scan alert: {len(items)} high/critical/expiry findings across {s.total_targets} targets",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"🔐 A2SV Security Alert ({len(items)} findings)"},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Scan:* `{report.scan_id}` · *Profile:* `{report.profile}`\n"
                        f"🔴 Critical: *{s.vulnerabilities.get('critical', 0)}* · "
                        f"🟠 High: *{s.vulnerabilities.get('high', 0)}* · "
                        f"🟡 Medium: *{s.vulnerabilities.get('medium', 0)}* · "
                        f"Avg Risk: *{s.average_risk_score:.1f}*/100"
                    ),
                },
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines) + more}},
        ],
    }


def format_teams_payload(report: ScanReport, items: list[tuple[str, Finding]]) -> dict[str, Any]:
    facts = [
        {"title": f"{f.severity.value.upper()} · {t}", "value": f"**{f.title}** {', '.join(f.cves)} — {f.summary[:160]}"}
        for t, f in items[:8]
    ]
    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": "D13438" if items else "107C10",
        "summary": f"A2SV alert: {len(items)} findings",
        "sections": [
            {
                "activityTitle": f"🔐 A2SV Scan Alert — {report.scan_id[:8]}",
                "activitySubtitle": f"Profile {report.profile} · {report.summary.total_targets} targets · Avg risk {report.summary.average_risk_score}",
                "facts": facts,
                "markdown": True,
            }
        ],
    }


def format_discord_payload(report: ScanReport, items: list[tuple[str, Finding]]) -> dict[str, Any]:
    desc = "\n".join(f"**[{f.severity.value.upper()}]** `{t}` — **{f.title}**: {f.summary[:120]}" for t, f in items[:10])
    return {
        "username": "A2SV Scanner",
        "embeds": [
            {
                "title": f"🔐 A2SV Security Alert ({len(items)} findings)",
                "description": desc[:3900] or "Scan completed",
                "color": 0xEF4444 if report.summary.vulnerabilities.get("critical") else 0xF97316,
                "footer": {"text": f"A2SV v{report.tool_version} · {report.scan_id}"},
            }
        ],
    }


async def send_webhook(
    url: str,
    report: ScanReport,
    items: list[tuple[str, Finding]],
    secret: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    host = (urlparse(url).hostname or "").lower()
    if "hooks.slack.com" in host:
        payload: Any = format_slack_payload(report, items)
    elif "discord" in host:
        payload = format_discord_payload(report, items)
    elif "webhook.office" in host or "logic.azure" in host or "powerautomate" in host:
        payload = format_teams_payload(report, items)
    else:
        payload = {
            "event": "a2sv.scan.alert",
            "scan_id": report.scan_id,
            "profile": report.profile,
            "summary": report.summary.model_dump(mode="json"),
            "findings": [
                {"target": t, **f.model_dump(mode="json")} for t, f in items
            ],
        }
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "User-Agent": f"A2SV/{report.tool_version}"}
    if secret:
        ts = str(int(report.finished_at.timestamp())) if report.finished_at else "0"
        headers["X-A2SV-Timestamp"] = ts
        headers["X-A2SV-Signature"] = sign_payload(secret, body, ts)
        headers["X-A2SV-Delivery"] = str(uuid.uuid4())
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, content=body, headers=headers)
        return {"url_host": host, "status_code": resp.status_code, "ok": resp.status_code < 300}


async def send_pagerduty(routing_key: str, report: ScanReport, items: list[tuple[str, Finding]], timeout: float = 10.0) -> dict[str, Any]:
    severity = "critical" if report.summary.vulnerabilities.get("critical") else "error"
    payload = {
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": f"a2sv-{report.scan_id}",
        "payload": {
            "summary": f"A2SV: {len(items)} high/critical TLS findings across {report.summary.total_targets} targets",
            "source": "a2sv",
            "severity": severity,
            "custom_details": {"scan_id": report.scan_id, "summary": report.summary.model_dump(mode="json")},
        },
    }
    async with httpx.AsyncClient(timeout=timeout) as client:
        r = await client.post("https://events.pagerduty.com/v2/enqueue", json=payload)
        return {"status_code": r.status_code, "ok": r.status_code < 300}


def send_email_alert(
    smtp_url: str, sender: str, recipients: list[str], report: ScanReport, items: list[tuple[str, Finding]], password: str | None = None
) -> bool:
    u = urlparse(smtp_url)
    msg = EmailMessage()
    msg["Subject"] = f"[A2SV] {len(items)} TLS security findings (scan {report.scan_id[:8]})"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    lines = [f"A2SV Scan {report.scan_id} ({report.profile})", ""]
    for t, f in items[:50]:
        lines.append(f"[{f.severity.value.upper()}] {t} — {f.title} {', '.join(f.cves)}: {f.summary}")
    msg.set_content("\n".join(lines))
    ctx = ssl.create_default_context()
    port = u.port or (465 if u.scheme == "smtps" else 587)
    if u.scheme == "smtps":
        server: smtplib.SMTP = smtplib.SMTP_SSL(u.hostname, port, context=ctx, timeout=10)
    else:
        server = smtplib.SMTP(u.hostname, port, timeout=10)
        server.starttls(context=ctx)
    with server:
        if u.username and password:
            server.login(u.username, password)
        server.send_message(msg)
    return True


async def dispatch_report_alerts(
    report: ScanReport, config: ScanConfig, store: ScanStore | None = None
) -> list[dict[str, Any]]:
    items = _alertable_findings(report, Severity.HIGH)
    if not items:
        return []
    results: list[dict[str, Any]] = []
    for url in config.webhooks:
        # Keyed by target+plugin+severity (NOT scan_id) so recurring scheduled scans honor cooldown dedupe.
        dedupe_key = hashlib.sha256(
            (
                f"{url}|"
                + ",".join(
                    f"{t}:{f.plugin_id}:{f.severity.value}"
                    for t, f in sorted(items, key=lambda x: (x[0], x[1].plugin_id))[:25]
                )
            ).encode()
        ).hexdigest()
        if store and not store.should_alert(dedupe_key, config.alert_cooldown_minutes * 60):
            results.append({"url_host": urlparse(url).hostname, "skipped": "cooldown"})
            continue
        results.append(await send_webhook(url, report, items, config.webhook_secret, config.effective_timeout))
    return results
