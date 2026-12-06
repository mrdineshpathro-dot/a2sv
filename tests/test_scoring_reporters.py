from __future__ import annotations

import csv
import hashlib
import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from conftest import RawServer, make_heartbleed_handler

from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.models import ScanReport, Severity, Status
from a2sv.reporters import SUPPORTED_FORMATS, infer_format, render_report, write_report
from a2sv.reporters.evidence import write_evidence_bundle
from a2sv.scoring.cvss import CVECatalog
from a2sv.scoring.grading import evaluate_compliance, render_remediation


@pytest.fixture(scope="module")
def vulnerable_report(tmp_path_factory) -> ScanReport:
    import asyncio

    from conftest import make_cert_material

    mat = make_cert_material(tmp_path_factory.mktemp("rep_certs"), "good")

    async def run() -> ScanReport:
        with RawServer(make_heartbleed_handler(mat, vulnerable=True)) as srv:
            from a2sv.models import Target
            from a2sv.plugins import all_plugins

            reg = all_plugins()
            cfg = ScanConfig(timeout=2.0, retries=0, http_probe=False, quiet=True, no_sni=True)
            plugins = [reg[k]() for k in ("protocols", "heartbleed", "chain", "expiry", "weak_keys", "pqc")]
            async with Scanner(cfg, plugins=plugins, persist=False) as s:
                return await s.scan([Target(host="127.0.0.1", port=srv.port)])

    return asyncio.run(run())


def test_cve_catalog_cvss31_cvss40_kev():
    cat = CVECatalog()
    hb = cat.get("CVE-2014-0160")
    assert hb
    from a2sv.models import Finding
    from a2sv.scoring.cvss import cvss31_score

    assert cvss31_score(hb["cvss31"]) == 7.5
    assert hb["cvss31"].startswith("CVSS:3.1/")
    assert hb["kev"] is True
    enriched = cat.enrich(Finding(plugin_id="ccs", title="CCS", status=Status.VULNERABLE, severity=Severity.HIGH, cves=["CVE-2014-0224"]))
    assert enriched.cvss40_vector and enriched.cvss40_score is not None
    assert 0 < enriched.cvss40_score <= 10


def test_custom_epss_enrichment(tmp_path: Path):
    feed = tmp_path / "epss.json"
    feed.write_text(json.dumps({"CVE-2014-0160": {"epss": 0.975, "percentile": 0.999, "kev": True}}))
    cat = CVECatalog(feed)
    assert cat.get("CVE-2014-0160")["epss"] == pytest.approx(0.975)


def test_grade_caps_and_compliance(vulnerable_report: ScanReport):
    r = vulnerable_report.results[0]
    assert r.grade in ("F", "T")  # Heartbleed forces cap F unless chain untrusted (T)
    assert any(f.kev for f in r.findings if f.plugin_id == "heartbleed")
    assert r.risk_score > 50
    comp = evaluate_compliance(r, ["PCI DSS 4.0", "NIST SP 800-52r2", "Mozilla Modern"])
    assert not comp["PCI DSS 4.0"].passed
    assert not comp["Mozilla Modern"].passed
    rem = render_remediation("nginx")
    assert "TLSv1.3" in rem["nginx"] and "ssl_protocols" in rem["nginx"]
    assert "SSLProtocol" in render_remediation("apache")["apache"]
    hap = render_remediation("haproxy")["haproxy"]
    assert "ssl-default-bind" in hap or "TLSv1.3" in hap


@pytest.mark.parametrize("fmt", [f for f in SUPPORTED_FORMATS if f not in ("markdown", "jsonl")])
def test_all_report_formats_render(vulnerable_report: ScanReport, fmt: str):
    out = render_report(vulnerable_report, fmt)
    assert out
    if fmt == "pdf":
        assert isinstance(out, bytes) and out.startswith(b"%PDF-1.4") and b"%%EOF" in out
        return
    assert isinstance(out, str)
    if fmt == "json":
        parsed = json.loads(out)
        assert parsed["schema_version"] == "2.0"
        assert len(parsed["results"]) == 1
    elif fmt == "ndjson":
        lines = [json.loads(line) for line in out.strip().splitlines()]
        assert lines[0]["type"] in ("scan_meta", "summary", "meta")
        assert len(lines) >= 2
    elif fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(out)))
        assert any(row["plugin_id"] == "heartbleed" for row in rows)
    elif fmt in ("xml", "junit"):
        root = ET.fromstring(out)
        assert root.tag in ("a2sv", "a2sv-report", "testsuites", "testsuite")
    elif fmt == "sarif":
        sarif = json.loads(out)
        assert sarif["version"] == "2.1.0"
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "A2SV"
        rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
        assert any("heartbleed" in r.lower() for r in rules)
        assert run["results"]
    elif fmt == "cbom":
        cbom = json.loads(out)
        assert cbom["bomFormat"] == "CycloneDX"
        assert cbom["specVersion"] in ("1.5", "1.6")
        assert cbom["components"]
    elif fmt == "md":
        assert "|" in out and "Heartbleed" in out
    elif fmt == "html":
        assert "<!DOCTYPE html>" in out or "<html" in out
        assert "heartbleed" in out
        # Must not contain unescaped </script> inside embedded JSON payload
        assert out.count("<script") == out.count("</script>")
    elif fmt == "console":
        assert "heartbleed" in out.lower()


def test_infer_format_and_write_report(tmp_path: Path, vulnerable_report: ScanReport):
    assert infer_format("x.cbom.json") == "cbom"
    assert infer_format("x.junit.xml") == "junit"
    assert infer_format("x.sarif") == "sarif"
    assert infer_format(None, "console") == "console"
    pdf_path = tmp_path / "out" / "r.pdf"
    write_report(vulnerable_report, pdf_path)
    assert pdf_path.read_bytes().startswith(b"%PDF-1.4")
    html_path = tmp_path / "r.html"
    write_report(vulnerable_report, html_path)
    assert "A2SV" in html_path.read_text()


def test_evidence_bundle_manifest_and_redaction(tmp_path: Path, vulnerable_report: ScanReport):
    root = write_evidence_bundle(vulnerable_report, tmp_path / "evidence")
    manifest = (root / "MANIFEST.sha256").read_text().strip().splitlines()
    assert manifest
    for line in manifest:
        digest, rel = line.split("  ", 1)
        blob = (root / rel).read_bytes()
        assert hashlib.sha256(blob).hexdigest() == digest
        assert b"SECRET_CANARY_MEMORY_LEAK" not in blob
    pems = list(root.rglob("*.pem"))
    assert pems and pems[0].read_text().startswith("-----BEGIN CERTIFICATE-----")
    assert not list(root.rglob("*.key"))
