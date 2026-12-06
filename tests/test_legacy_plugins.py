from __future__ import annotations

import pytest
from conftest import (
    CertMaterial,
    RawServer,
    make_ccs_handler,
    make_heartbleed_handler,
    make_multi_legacy_handler,
)

from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.models import Status, Target
from a2sv.plugins import all_plugins


async def _scan_raw(port: int, plugin_ids: list[str], *, aggressive: bool = False):
    reg = all_plugins()
    plugins = [reg[pid]() for pid in plugin_ids]
    cfg = ScanConfig(
        timeout=2.0, retries=0, http_probe=False, quiet=True, aggressive=aggressive,
        concurrency=2, no_sni=True,
    )
    target = Target(host="127.0.0.1", port=port)
    async with Scanner(cfg, plugins=plugins, persist=False) as scanner:
        report = await scanner.scan([target])
    return report.results[0]


@pytest.mark.asyncio
async def test_heartbleed_vulnerable_and_patched(cert_material: CertMaterial):
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=True)) as srv:
        res = await _scan_raw(srv.port, ["heartbleed"])
        f = next(f for f in res.findings if f.plugin_id == "heartbleed")
        assert f.status == Status.VULNERABLE
        assert f.severity.value == "high"
        assert f.kev is True
        assert f.cvss31_score == 7.5
        # CRITICAL: leaked memory canary must never appear in serialized reports — only hashed/redacted.
        dumped = res.model_dump_json()
        assert "SECRET_CANARY_MEMORY_LEAK" not in dumped
        leaked = f.evidence["leaked_bytes"]
        assert leaked["redacted"] is True and leaked["length"] > 16

    with RawServer(make_heartbleed_handler(cert_material, vulnerable=False)) as srv:
        res = await _scan_raw(srv.port, ["heartbleed"])
        f = next(f for f in res.findings if f.plugin_id == "heartbleed")
        assert f.status == Status.NOT_VULNERABLE


@pytest.mark.asyncio
async def test_ccs_injection_vulnerable_and_patched(cert_material: CertMaterial):
    with RawServer(make_ccs_handler(cert_material, vulnerable=True)) as srv:
        res = await _scan_raw(srv.port, ["ccs"])
        f = next(f for f in res.findings if f.plugin_id == "ccs")
        assert f.status == Status.VULNERABLE
        assert f.cvss31_score == 8.1
        assert f.kev is True

    with RawServer(make_ccs_handler(cert_material, vulnerable=False)) as srv:
        res = await _scan_raw(srv.port, ["ccs"])
        f = next(f for f in res.findings if f.plugin_id == "ccs")
        assert f.status == Status.NOT_VULNERABLE


@pytest.mark.asyncio
async def test_poodle_freak_logjam_drown_crime_anonymous(cert_material: CertMaterial):
    # Vulnerable handlers
    expectations = {
        "poodle": ("CVE-2014-3566", Status.VULNERABLE),
        "freak": ("CVE-2015-0204", Status.VULNERABLE),
        "logjam": ("CVE-2015-4000", Status.VULNERABLE),
        "drown": ("CVE-2016-0800", Status.VULNERABLE),
        "crime": ("CVE-2012-4929", Status.VULNERABLE),
        "anon": ("CVE-2007-1858", Status.VULNERABLE),
    }
    for mode, (cve, expected) in expectations.items():
        pid = "anonymous" if mode == "anon" else mode
        with RawServer(make_multi_legacy_handler(cert_material, mode)) as srv:
            res = await _scan_raw(srv.port, [pid])
            f = next(f for f in res.findings if f.plugin_id == pid)
            assert f.status == expected, f"{pid} failed on {mode}: {f.model_dump()}"
            assert cve in f.cves

    # Logjam specifically records measured DH bit-length (512) and escalates to HIGH for <=768 bits.
    with RawServer(make_multi_legacy_handler(cert_material, "logjam")) as srv:
        res = await _scan_raw(srv.port, ["logjam"])
        f = next(f for f in res.findings if f.plugin_id == "logjam")
        assert f.evidence["dh_bits"] == 512
        assert f.severity.value == "high"

    # Patched / safe handlers reject weak offers.
    for pid in ("poodle", "freak", "anonymous"):
        with RawServer(make_multi_legacy_handler(cert_material, "safe")) as srv:
            res = await _scan_raw(srv.port, [pid])
            f = next(f for f in res.findings if f.plugin_id == pid)
            assert f.status == Status.NOT_VULNERABLE, f"{pid} safe check got {f.status}: {f.summary}"


@pytest.mark.asyncio
async def test_drown_cross_host_key_reuse_correlation(cert_material: CertMaterial):
    # One host speaks SSLv2 with the same SPKI; a second TLS-only host shares that key -> both flagged.
    reg = all_plugins()
    plugins = [reg["drown"](), reg["key_reuse"]()]
    with RawServer(make_multi_legacy_handler(cert_material, "drown")) as srv1, RawServer(
        make_multi_legacy_handler(cert_material, "safe")
    ) as srv2:
        cfg = ScanConfig(timeout=2.0, retries=0, http_probe=False, quiet=True)
        t1 = Target(host="127.0.0.1", port=srv1.port)
        t2 = Target(host="localhost", ip="127.0.0.1", port=srv2.port)
        async with Scanner(cfg, plugins=plugins, persist=False) as scanner:
            report = await scanner.scan([t1, t2])
        r2 = next(r for r in report.results if r.target.port == srv2.port)
        kr = next(f for f in r2.findings if f.plugin_id == "key_reuse")
        assert kr.status == Status.VULNERABLE
        assert kr.severity.value == "high"
        assert len(report.correlations["sslv2_exposed_spkis"]) == 1
