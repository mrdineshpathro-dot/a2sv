from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import CertMaterial, RawServer, make_heartbleed_handler
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from a2sv.cli import app
from a2sv.server.app import create_app
from a2sv.server.auth import AuthManager

runner = CliRunner()

TOKENS = {
    "admin-tok": {"user": "alice", "role": "admin"},
    "op-tok": {"user": "bob", "role": "operator"},
    "view-tok": {"user": "carol", "role": "viewer"},
    "audit-tok": {"user": "dave", "role": "auditor"},
    "agent-tok": {"user": "worker-1", "role": "agent"},
}


@pytest.fixture
def api_client(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("A2SV_API_TOKENS", json.dumps(TOKENS))
    monkeypatch.delenv("A2SV_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("A2SV_ADMIN_TOKEN", raising=False)
    application = create_app(str(tmp_path / "api.db"), encrypt_store=True)
    with TestClient(application) as client:
        yield client


def _hdr(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {role}-tok"}


def test_api_auth_rbac_and_dashboard(api_client: TestClient):
    assert api_client.get("/api/v1/health").json()["version"] == "2.0.0"
    assert b"A2SV Command Center" in api_client.get("/").content
    assert api_client.get("/api/v1/plugins").status_code == 401
    plugins = api_client.get("/api/v1/plugins", headers=_hdr("view")).json()
    assert len(plugins) == 37
    # Viewer cannot launch scans or read audit log or mint tokens.
    assert api_client.post("/api/v1/scans", json={"targets": ["127.0.0.1"]}, headers=_hdr("view")).status_code == 403
    assert api_client.get("/api/v1/audit", headers=_hdr("view")).status_code == 403
    assert api_client.get("/api/v1/audit", headers=_hdr("audit")).status_code == 200
    assert api_client.post("/api/v1/tokens", json={"subject": "x", "role": "viewer"}, headers=_hdr("op")).status_code == 403
    minted = api_client.post("/api/v1/tokens", json={"subject": "ci-bot", "role": "viewer"}, headers=_hdr("admin"))
    assert minted.status_code == 201
    assert api_client.get("/api/v1/profiles", headers={"Authorization": f"Bearer {minted.json()['token']}"}).status_code == 200


def test_api_live_scan_and_report_export(api_client: TestClient, cert_material: CertMaterial):
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=True)) as srv:
        resp = api_client.post(
            "/api/v1/scans",
            json={"targets": [f"127.0.0.1:{srv.port}"], "include": ["heartbleed"], "timeout": 2.0},
            headers=_hdr("op"),
        )
        assert resp.status_code == 202, resp.text
        scan_id = resp.json()["scan_id"]
        deadline = time.time() + 10
        while time.time() < deadline:
            st = api_client.get(f"/api/v1/scans/{scan_id}/status", headers=_hdr("view")).json()["status"]
            if st in ("finished", "failed"):
                break
            time.sleep(0.05)
        assert st == "finished"

    rep = api_client.get(f"/api/v1/scans/{scan_id}", headers=_hdr("view")).json()
    hb = next(f for f in rep["results"][0]["findings"] if f["plugin_id"] == "heartbleed")
    assert hb["status"] == "vulnerable" and hb["kev"] is True
    # Query-token export for browser downloads.
    pdf = api_client.get(f"/api/v1/scans/{scan_id}?format=pdf&token=view-tok")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-1.4")
    html = api_client.get(f"/api/v1/scans/{scan_id}?format=html&token=view-tok")
    assert html.status_code == 200 and "A2SV" in html.text
    sarif = api_client.get(f"/api/v1/scans/{scan_id}?format=sarif&token=view-tok").json()
    assert sarif["version"] == "2.1.0"
    summary = api_client.get("/api/v1/dashboard/summary", headers=_hdr("view")).json()
    assert summary["latest_scan_id"] == scan_id
    assert any(f["plugin_id"] == "heartbleed" for f in summary["findings"])
    audit_actions = [a["action"] for a in api_client.get("/api/v1/audit", headers=_hdr("audit")).json()]
    assert "scan.submit" in audit_actions


def test_api_cidr_requires_scope_ack(api_client: TestClient):
    r = api_client.post("/api/v1/scans", json={"targets": ["10.0.0.0/28"]}, headers=_hdr("op"))
    assert r.status_code == 400 and "acknowledge_scope" in r.text


def test_api_agent_claim_and_hmac_result(api_client: TestClient):
    r = api_client.post(
        "/api/v1/scans", json={"targets": ["127.0.0.1:443"], "dispatch": "agent"}, headers=_hdr("op")
    )
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    # Viewer cannot claim agent jobs.
    assert api_client.post("/api/v1/agents/jobs/claim", json={}, headers=_hdr("view")).status_code == 403
    claim = api_client.post("/api/v1/agents/jobs/claim", json={"agent_name": "w1"}, headers=_hdr("agent"))
    assert claim.status_code == 200
    job = claim.json()
    assert job["scan_id"] == scan_id
    assert api_client.post("/api/v1/agents/jobs/claim", json={}, headers=_hdr("agent")).status_code == 204

    from test_store_integrations import _make_report

    rep = _make_report(scan_id, host="10.20.30.40")
    payload = rep.model_dump_json().encode()
    bad = api_client.post(
        f"/api/v1/agents/jobs/{scan_id}/result", content=payload,
        headers={**_hdr("agent"), "Content-Type": "application/json", "X-A2SV-Signature": "sha256=" + "0" * 64},
    )
    assert bad.status_code == 401
    sig = hmac.new(b"agent-tok", payload, hashlib.sha256).hexdigest()
    ok = api_client.post(
        f"/api/v1/agents/jobs/{scan_id}/result", content=payload,
        headers={**_hdr("agent"), "Content-Type": "application/json", "X-A2SV-Signature": f"sha256={sig}"},
    )
    assert ok.status_code == 200
    stored = api_client.get(f"/api/v1/scans/{scan_id}", headers=_hdr("view")).json()
    assert stored["results"][0]["target"]["host"] == "10.20.30.40"


def test_oidc_rs256_jwt_verification(monkeypatch):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    kid = "test-key-1"

    def b64u(n: int) -> str:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    jwks = {"keys": [{"kty": "RSA", "kid": kid, "alg": "RS256", "n": b64u(pub.n), "e": b64u(pub.e)}]}

    class Resp:
        def raise_for_status(self): return None
        def json(self): return jwks

    class Client:
        def __init__(self, *a, **kw): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *a): ...
        async def get(self, url): return Resp()

    import a2sv.server.auth as auth_mod

    monkeypatch.setattr(auth_mod.httpx, "AsyncClient", Client)
    monkeypatch.setenv("A2SV_OIDC_JWKS_URL", "https://idp.test/jwks.json")
    monkeypatch.setenv("A2SV_OIDC_ISSUER", "https://idp.test/")
    monkeypatch.setenv("A2SV_OIDC_AUDIENCE", "a2sv-api")
    auth = AuthManager()
    def sign_jwt(payload: dict) -> str:
        def enc(o: dict) -> str:
            return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).decode().rstrip("=")

        signing_input = f"{enc({'alg': 'RS256', 'typ': 'JWT', 'kid': kid})}.{enc(payload)}"
        sig = priv.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{base64.urlsafe_b64encode(sig).decode().rstrip('=')}"

    now = int(time.time())
    claims = {"sub": "oidc-admin", "iss": "https://idp.test/", "aud": "a2sv-api", "exp": now + 300, "a2sv_role": "operator"}
    token = sign_jwt(claims)

    import asyncio

    from fastapi import HTTPException

    principal = asyncio.run(auth.authenticate(token))
    assert principal.subject == "oidc-admin" and principal.role == "operator"
    bad_tok = sign_jwt({**claims, "aud": "wrong-audience"})
    with pytest.raises(HTTPException):
        asyncio.run(auth.authenticate(bad_tok))
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(HTTPException):
        asyncio.run(auth.authenticate(tampered))


def test_cli_subcommands_and_v16_flags(tmp_path: Path, cert_material: CertMaterial):
    assert runner.invoke(app, ["--help"]).exit_code == 0
    p = runner.invoke(app, ["plugins", "--format", "json"])
    assert p.exit_code == 0 and len(json.loads(p.stdout)) == 37
    assert runner.invoke(app, ["profiles"]).exit_code == 0
    rem = runner.invoke(app, ["remediate", "--server", "nginx"])
    assert rem.exit_code == 0 and "TLSv1.3" in rem.stdout

    out_json = tmp_path / "scan.json"
    out_sarif = tmp_path / "scan.sarif"
    out_html = tmp_path / "scan.html"
    out_pdf = tmp_path / "scan.pdf"
    out_cbom = tmp_path / "scan.cbom.json"
    with socket.socket() as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        fixed_port = tmp_sock.getsockname()[1]
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=True), port=fixed_port) as srv:
        args = [
            "scan", "-t", f"127.0.0.1:{srv.port}", "-m", "heartbleed", "-d", "n",
            "--timeout", "2", "--retries", "0", "--no-store",
            "-o", str(out_json), "-o", str(out_sarif), "-o", str(out_html),
            "-o", str(out_pdf), "-o", str(out_cbom), "--fail-on", "high",
        ]
        res = runner.invoke(app, args)
        assert res.exit_code == 1, res.output  # vulnerable >= high -> exit 1
    for f in (out_json, out_sarif, out_html, out_pdf, out_cbom):
        assert f.exists() and f.stat().st_size > 50

    # Same scan against unchanged baseline -> no NEW/escalated regressions -> exit 0.
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=True), port=fixed_port) as srv:
        res2 = runner.invoke(app, [
            "scan", "-t", f"127.0.0.1:{srv.port}", "-m", "heartbleed", "-d", "n",
            "--timeout", "2", "--retries", "0", "--no-store", "--baseline", str(out_json), "--fail-on", "high",
        ])
        assert res2.exit_code == 0, res2.output

    # Patched server -> exit 0 even with --fail-on critical/high.
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=False)) as srv:
        res3 = runner.invoke(app, [
            "scan", "-t", f"127.0.0.1:{srv.port}", "-m", "heartbleed", "-d", "n",
            "--timeout", "2", "--retries", "0", "--no-store", "--fail-on", "medium",
        ])
        assert res3.exit_code == 0, res3.output

    diff = runner.invoke(app, ["diff", str(out_json), str(out_json), "--format", "json"])
    assert diff.exit_code == 0
    assert json.loads(diff.stdout)["new_issues"] == []


def test_cli_exit_codes_2_and_3_and_stdout_dash(tmp_path: Path, cert_material: CertMaterial):
    # Scope violation without --acknowledge-scope -> exit 2
    r2 = runner.invoke(app, ["scan", "10.0.0.0/28", "--no-store", "-d", "n"])
    assert r2.exit_code == 2
    # Unreachable closed local port -> exit 3 by default (incomplete scan)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
    r3 = runner.invoke(app, ["scan", f"127.0.0.1:{free_port}", "--timeout", "1", "--retries", "0", "--no-store", "-d", "n"])
    assert r3.exit_code == 3
    r0 = runner.invoke(app, ["scan", f"127.0.0.1:{free_port}", "--timeout", "1", "--retries", "0", "--no-store", "-d", "n", "--no-fail-on-incomplete"])
    assert r0.exit_code == 0
    # -o - --format pdf emits binary PDF to stdout
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=False)) as srv:
        rp = runner.invoke(app, [
            "scan", f"127.0.0.1:{srv.port}", "-m", "heartbleed", "--timeout", "2", "--retries", "0",
            "--no-store", "-d", "n", "-o", "-", "--format", "pdf",
        ])
        assert rp.exit_code == 0
        assert rp.stdout_bytes.startswith(b"%PDF-1.4")


def test_root_a2sv_py_shim_subprocess():
    repo_root = Path(__file__).resolve().parents[1]
    for flag in ("--version", "-v"):
        proc = subprocess.run([sys.executable, str(repo_root / "a2sv.py"), flag], capture_output=True, text=True, timeout=20)
        assert proc.returncode == 0 and "2.0.0" in proc.stdout
    proc = subprocess.run([sys.executable, str(repo_root / "a2sv.py"), "plugins", "--format", "json"], capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0 and len(json.loads(proc.stdout)) == 37
