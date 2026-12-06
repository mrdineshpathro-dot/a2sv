from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import httpx
import pytest

from a2sv.config import ScanConfig
from a2sv.integrations.alerts import dispatch_report_alerts, sign_payload, verify_signature
from a2sv.integrations.siem import (
    jira_idempotency_label,
    report_to_cef_events,
    send_elasticsearch,
    send_splunk_hec,
    upsert_jira_issues,
)
from a2sv.integrations.updater import _parse_version, update_cve_feed
from a2sv.models import EndpointResult, Finding, ScanReport, Severity, Status, Target
from a2sv.store.database import ScanStore, diff_reports


def _make_report(scan_id: str, host: str = "web.example.test", sev: Severity = Severity.HIGH, pid: str = "heartbleed") -> ScanReport:
    rep = ScanReport(scan_id=scan_id, profile="full")
    r = EndpointResult(target=Target(host=host, port=443), reachable=True)
    r.findings.append(
        Finding(
            plugin_id=pid, title=f"{pid} finding", category="legacy", status=Status.VULNERABLE,
            severity=sev, summary=f"{host} has {pid}", cves=["CVE-2014-0160"] if pid == "heartbleed" else [],
            cvss31_score=7.5, kev=(pid == "heartbleed"), remediation=["Patch OpenSSL"],
        )
    )
    r.finalize()
    rep.results.append(r)
    rep.finalize()
    return rep


def test_scan_store_plain_and_encrypted_at_rest(tmp_path: Path):
    for encrypt in (False, True):
        db_path = tmp_path / ("enc.db" if encrypt else "plain.db")
        store = ScanStore(db_path, encrypt=encrypt)
        rep = _make_report("scan-001")
        store.save_report(rep)
        store.close()

        raw_db = db_path.read_bytes()
        if encrypt:
            assert b"web.example.test" not in raw_db
            key_file = db_path.parent / "store.key"
            assert key_file.exists()
            assert (key_file.stat().st_mode & 0o077) == 0
        else:
            assert b"web.example.test" in raw_db

        reopened = ScanStore(db_path, encrypt=encrypt)
        loaded = reopened.get_report("scan-001")
        assert loaded is not None
        assert loaded.results[0].target.host == "web.example.test"
        assert loaded.results[0].findings[0].kev is True
        reopened.audit("tester", "unit.check", {"ok": True})
        audit = reopened.list_audit()
        assert audit[0]["actor"] == "tester" and audit[0]["action"] == "unit.check"
        reopened.close()


def test_diff_reports_and_regressions():
    base = _make_report("base-1", sev=Severity.MEDIUM, pid="sweet32")
    base.results.append(_make_report("base-1", host="old.example.test").results[0])
    base.finalize()
    cur = _make_report("cur-1", sev=Severity.HIGH, pid="sweet32")  # escalated
    cur.results.append(_make_report("cur-1", host="new.example.test", pid="heartbleed").results[0])
    cur.finalize()
    d = diff_reports(base, cur)
    assert d.has_regressions is True
    assert any(i.target == "new.example.test:443" for i in d.new_issues)
    assert any(i.target == "web.example.test:443" for i in d.escalated_issues)
    assert any(i.target == "old.example.test:443" for i in d.fixed_issues)


def test_scheduler_store_claim_idempotency(tmp_path: Path):
    store = ScanStore(tmp_path / "sched.db")
    store.upsert_schedule("s1", "nightly", ["example.test"], {"profile": "quick"}, 3600, next_run=time.time() - 10)
    due = store.due_schedules()
    assert len(due) == 1 and due[0]["schedule_id"] == "s1"
    store.touch_schedule("s1", 3600)
    assert store.due_schedules() == []
    store.close()


def test_webhook_hmac_and_cooldown_dedupe(tmp_path: Path):
    secret = "super-secret"
    body = b'{"ok":true}'
    sig = sign_payload(secret, body, "1700000000")
    assert sig.startswith("sha256=")
    assert verify_signature(secret, body, "1700000000", sig)
    assert not verify_signature(secret, body + b"x", "1700000000", sig)
    assert not verify_signature("wrong", body, "1700000000", sig)

    store = ScanStore(tmp_path / "alerts.db")
    rep1 = _make_report("scan-a")
    rep2 = _make_report("scan-b")  # same findings, different scan_id
    cfg = ScanConfig(webhooks=["https://siem.example.test/hook"], webhook_secret=secret, alert_cooldown_minutes=60)

    import a2sv.integrations.alerts as alerts_mod

    calls: list[dict] = []

    class DummyResp:
        status_code = 202

    class DummyClient:
        def __init__(self, *a, **kw): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *a): ...
        async def post(self, url, content=None, headers=None, **kw):
            calls.append({"url": url, "content": content, "headers": headers})
            return DummyResp()

    orig = httpx.AsyncClient
    alerts_mod.httpx.AsyncClient = DummyClient  # type: ignore[misc]
    try:
        import asyncio

        r1 = asyncio.run(dispatch_report_alerts(rep1, cfg, store))
        r2 = asyncio.run(dispatch_report_alerts(rep2, cfg, store))
        assert len(calls) == 1
        assert r1[0]["ok"] is True
        assert r2[0]["skipped"] == "cooldown"
        hdrs = calls[0]["headers"]
        assert verify_signature(secret, calls[0]["content"], hdrs["X-A2SV-Timestamp"], hdrs["X-A2SV-Signature"])
    finally:
        alerts_mod.httpx.AsyncClient = orig  # type: ignore[misc]
        store.close()


def test_cef_splunk_elastic_and_jira_idempotency(monkeypatch):
    rep = _make_report("siem-scan")
    events = report_to_cef_events(rep)
    assert len(events) == 1
    cef = events[0]["cef"]
    assert cef.startswith("CEF:0|A2SV|A2SV|2.0.0|")
    label = jira_idempotency_label("web.example.test:443", "heartbleed")
    assert label == "a2sv-web.example.test-443-heartbleed"

    import a2sv.integrations.siem as siem_mod

    posts: list[dict] = []

    class Resp:
        status_code = 200

        def __init__(self, data): self._d = data
        def raise_for_status(self): return None
        def json(self): return self._d

    class FakeClient:
        def __init__(self, *a, **kw): self.kw = kw
        async def __aenter__(self): return self
        async def __aexit__(self, *a): ...
        async def post(self, url, **kw):
            posts.append({"method": "POST", "url": url, **kw})
            if url.endswith("/_bulk"):
                return Resp({"errors": False})
            if url.endswith("/rest/api/3/issue"):
                return Resp({"key": "SEC-42"})
            return Resp({"text": "Success"})
        async def get(self, url, **kw):
            posts.append({"method": "GET", "url": url, **kw})
            return Resp({"issues": []})

    monkeypatch.setattr(siem_mod.httpx, "AsyncClient", FakeClient)
    import asyncio

    assert asyncio.run(send_splunk_hec("https://splunk.test:8088", "tok", rep))["sent"] == 1
    assert asyncio.run(send_elasticsearch("https://es.test:9200", rep, api_key="k"))["indexed"] == 1
    j1 = asyncio.run(upsert_jira_issues("https://jira.test", "u@x", "t", "SEC", rep))
    assert j1 == [{"key": "SEC-42", "action": "created", "target": "web.example.test:443", "plugin": "heartbleed"}]
    bulk = next(p for p in posts if p["url"].endswith("/_bulk"))
    first_line = json.loads(bulk["content"].splitlines()[0])
    assert first_line["index"]["_index"] == "a2sv-findings"


@pytest.mark.asyncio
async def test_update_cve_feed_sha256_verification(tmp_path: Path, monkeypatch):
    import a2sv.integrations.updater as upd_mod

    feed_bytes = json.dumps({"CVE-2099-0001": {"cvss31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "kev": True}}).encode()
    good_hash = hashlib.sha256(feed_bytes).hexdigest()

    class Resp:
        content = feed_bytes

        def raise_for_status(self): return None

    class Client:
        def __init__(self, *a, **kw): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *a): ...
        async def get(self, url): return Resp()

    monkeypatch.setattr(upd_mod.httpx, "AsyncClient", Client)
    dest = tmp_path / "feed.json"
    res = await update_cve_feed("https://feeds.test/cve.json", dest, sha256_hex=good_hash)
    assert res["entries"] == 1 and res["sha256"] == good_hash
    assert json.loads(dest.read_text())["CVE-2099-0001"]["kev"] is True
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        await update_cve_feed("https://feeds.test/cve.json", dest, sha256_hex="0" * 64)
    assert _parse_version("v2.1.0") > _parse_version("2.0.0")
