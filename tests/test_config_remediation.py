from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from a2sv.cli import app
from a2sv.config import ScanConfig, build_config
from a2sv.scoring.cvss import CVECatalog
from a2sv.scoring.grading import match_server_stack, render_remediation

runner = CliRunner()


@pytest.fixture(scope="module")
def vulnerable_report(tmp_path_factory):
    import asyncio

    from conftest import RawServer, make_cert_material, make_heartbleed_handler

    from a2sv.engine.scanner import Scanner
    from a2sv.models import Target
    from a2sv.plugins import select_plugins

    mat = make_cert_material(tmp_path_factory.mktemp("cfg_certs"), "good")
    cfg = ScanConfig(include=["heartbleed", "protocols"], timeout=2.0, retries=0, http_probe=False, quiet=True, no_sni=True)

    async def run():
        with RawServer(make_heartbleed_handler(mat, vulnerable=True)) as srv:
            async with Scanner(cfg, plugins=select_plugins(cfg), persist=False) as s:
                return await s.scan([Target(host="127.0.0.1", port=srv.port)])

    return asyncio.run(run())


def test_example_toml_loads_and_normalizes_aliases(tmp_path: Path):
    repo_example = Path(__file__).resolve().parents[1] / "deploy" / "a2sv.example.toml"
    cfg = build_config(repo_example)
    assert cfg.fail_on is None  # fail_on = "none" must disable gating, not become Severity.NONE
    assert cfg.fail_on_incomplete is True
    assert "PCI DSS 4.0" in cfg.compliance

    custom = tmp_path / "a2sv.toml"
    custom.write_text(
        'rate = 12.5\nallow_cidr = ["10.0.0.0/8"]\ndeny_cidr = ["10.9.0.0/16"]\n'
        'no_private = true\nwebhook = "https://example.com/hook"\ndb = "/tmp/x.db"\nfail_on = "none"\n'
    )
    c2 = build_config(custom)
    assert c2.rate_limit == 12.5
    assert c2.allow_cidrs == ["10.0.0.0/8"]
    assert c2.deny_cidrs == ["10.9.0.0/16"]
    assert c2.allow_private is False
    assert c2.webhooks == ["https://example.com/hook"]
    assert c2.database == "/tmp/x.db"
    assert c2.fail_on is None


def test_unknown_config_keys_are_rejected_not_silently_ignored(tmp_path: Path):
    bad = tmp_path / "bad.toml"
    bad.write_text('deny_cidrr = ["10.0.0.0/8"]\n')
    with pytest.raises(ValidationError):
        build_config(bad)
    with pytest.raises(ValidationError):
        ScanConfig(nonexistent_flag=True)


def test_remediation_snippets_scoped_to_detected_server(vulnerable_report):
    # Without --server-type / matching Server header, findings must NOT embed all 10 templates.
    for f in vulnerable_report.results[0].findings:
        assert len(f.config_snippets) <= 1
    assert render_remediation("cloudflare") == {}
    assert list(render_remediation("Microsoft-IIS/10.0")) == ["iis"]
    assert list(render_remediation("openresty/1.25.3")) == ["nginx"]
    assert match_server_stack("AWS") == "aws_elb"
    assert len(render_remediation(None)) == 10


def test_remediate_cli_report_plan_and_cbom_positional(vulnerable_report, tmp_path: Path):
    rep_path = tmp_path / "rep.json"
    rep_path.write_text(vulnerable_report.model_dump_json(indent=2))
    r = runner.invoke(app, ["remediate", "--report", str(rep_path), "--server", "nginx"])
    assert r.exit_code == 0, r.output
    assert "PRIORITIZED ACTION PLAN" in r.output
    assert "NGINX" in r.output and "MICROSOFT-IIS" not in r.output and "POSTFIX" not in r.output

    bad = runner.invoke(app, ["remediate", "--server", "not-a-server"])
    assert bad.exit_code == 2

    cbom_out = tmp_path / "out.cbom.json"
    c = runner.invoke(app, ["cbom", str(rep_path), "-o", str(cbom_out)])
    assert c.exit_code == 0
    assert json.loads(cbom_out.read_text())["bomFormat"] == "CycloneDX"


def test_epss_csv_feed_merge(tmp_path: Path):
    csv_path = tmp_path / "epss.csv"
    csv_path.write_text(
        "#model_version=v2026.01.01,score_date=2026-12-06\n"
        "cve,epss,percentile\n"
        "CVE-2014-0160,0.94510,0.99900\n"
    )
    cat = CVECatalog(csv_path)
    entry = cat.get("CVE-2014-0160")
    assert entry["epss"] == pytest.approx(0.9451)
    assert entry["epss_percentile"] == pytest.approx(0.999)
    assert "cvss31" in entry  # built-in catalog data preserved
