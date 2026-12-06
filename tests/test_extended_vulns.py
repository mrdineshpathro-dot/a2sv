from __future__ import annotations

import pytest
from conftest import CertMaterial, RawServer, make_multi_legacy_handler
from test_legacy_plugins import _scan_raw

from a2sv.models import Severity, Status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "pid", "expected"),
    [
        ("sweet32", "sweet32", Status.VULNERABLE),
        ("safe", "sweet32", Status.NOT_VULNERABLE),
        ("ticketbleed", "ticketbleed", Status.VULNERABLE),
        ("safe", "ticketbleed", Status.NOT_VULNERABLE),
        ("sloth", "sloth", Status.VULNERABLE),
        ("safe", "sloth", Status.NOT_VULNERABLE),
        ("raccoon", "raccoon", Status.VULNERABLE),
        ("dhe_fresh", "raccoon", Status.NOT_VULNERABLE),
        ("reneg_insecure", "renegotiation", Status.VULNERABLE),
        ("safe", "renegotiation", Status.NOT_VULNERABLE),
        ("robot", "robot", Status.VULNERABLE),
        ("robot_uniform", "robot", Status.NOT_VULNERABLE),
    ],
)
async def test_extended_vulnerability_probes(cert_material: CertMaterial, mode: str, pid: str, expected: Status):
    with RawServer(make_multi_legacy_handler(cert_material, mode)) as srv:
        res = await _scan_raw(srv.port, [pid])
        # Every finding must round-trip through JSON without bytes/encoding errors.
        _ = res.model_dump_json()
        f = next(f for f in res.findings if f.plugin_id == pid)
        assert f.status == expected, f"{pid} on {mode}: {f.status} — {f.summary} ({f.evidence})"


@pytest.mark.asyncio
async def test_robot_strong_vs_uniform_oracle_details(cert_material: CertMaterial):
    with RawServer(make_multi_legacy_handler(cert_material, "robot")) as srv:
        res = await _scan_raw(srv.port, ["robot"])
        f = next(f for f in res.findings if f.plugin_id == "robot")
        assert f.status == Status.VULNERABLE
        assert f.severity == Severity.HIGH
        assert "Strong Bleichenbacher oracle" in f.summary
        assert len(f.evidence["probe_responses"]) == 5

    with RawServer(make_multi_legacy_handler(cert_material, "robot_uniform")) as srv:
        res = await _scan_raw(srv.port, ["robot"])
        f = next(f for f in res.findings if f.plugin_id == "robot")
        assert f.status == Status.NOT_VULNERABLE
        assert "Uniform error behavior" in f.summary


@pytest.mark.asyncio
async def test_aggressive_selection_and_downgrade_sentinel(cert_material: CertMaterial):
    from a2sv.config import ScanConfig
    from a2sv.plugins import select_plugins

    default_ids = {p.id for p in select_plugins(ScanConfig())}
    agg_ids = {p.id for p in select_plugins(ScanConfig(aggressive=True))}
    assert "tls_poodle" not in default_ids and "tls_poodle" in agg_ids
    assert "reneg_dos" not in default_ids and "reneg_dos" in agg_ids
    assert "openssl_state" not in default_ids and "openssl_state" in agg_ids

    with RawServer(make_multi_legacy_handler(cert_material, "early_data")) as srv:
        res = await _scan_raw(srv.port, ["tls13"])
        t13 = [f for f in res.findings if f.plugin_id == "tls13"]
        assert any(f.status == Status.VULNERABLE and "0-RTT" in f.summary for f in t13), [f.summary for f in t13]

    with RawServer(make_multi_legacy_handler(cert_material, "sentinel_missing")) as srv:
        res = await _scan_raw(srv.port, ["tls13"])
        t13 = [f for f in res.findings if f.plugin_id == "tls13"]
        assert any(f.status == Status.VULNERABLE and "sentinel" in f.summary.lower() for f in t13), [f.summary for f in t13]
