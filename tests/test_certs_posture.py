from __future__ import annotations

import datetime
from pathlib import Path

import pytest
from conftest import CertMaterial, ModernTLSServer, RawServer, make_multi_legacy_handler
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.models import Status, Target
from a2sv.plugins import all_plugins
from a2sv.transport.session import _ROCA_PRIMES, is_roca_vulnerable, match_hostname, parse_certificate_der


async def _scan_modern(
    port: int, *, host: str = "localhost", ip: str | None = None, starttls: str | None = None, profile: str = "full"
):
    cfg = ScanConfig(timeout=3.0, retries=0, http_probe=True, quiet=True, profile=profile)
    target = Target(host=host, ip=ip, port=port, starttls=starttls)
    async with Scanner(cfg, persist=False) as scanner:
        report = await scanner.scan([target])
    return report.results[0]


@pytest.mark.asyncio
async def test_full_scan_against_real_modern_tls13_server(modern_tls_server):
    res = await _scan_modern(modern_tls_server.port, host="localhost")
    assert res.reachable, res.error
    assert res.tls.negotiated_protocol in ("TLS1.3", "TLS1.2")
    assert "TLS1.3" in res.tls.supported_protocols
    assert res.leaf_certificate is not None
    assert res.leaf_certificate.key_type == "RSA"
    assert res.http is not None
    assert bool(res.http.hsts) and "max-age=31536000" in res.http.hsts
    assert res.http.server == "nginx"
    by_id = {f.plugin_id: f for f in res.findings}
    for legacy_id in ("heartbleed", "ccs", "poodle", "freak", "logjam", "drown", "crime", "anonymous"):
        assert by_id[legacy_id].status == Status.NOT_VULNERABLE, f"{legacy_id}: {by_id[legacy_id].summary}"
    for pid in ("hostname", "https_hygiene", "pqc", "protocols", "curves", "expiry", "weak_keys", "roca", "ct"):
        assert pid in by_id, f"missing plugin {pid}"
    assert by_id["hostname"].status == Status.NOT_VULNERABLE
    assert by_id["expiry"].status == Status.NOT_VULNERABLE
    assert by_id["weak_keys"].status == Status.NOT_VULNERABLE
    # Self-signed test cert -> chain plugin flags untrusted/self-signed, keeping grade realistic (not A+).
    assert by_id["chain"].status == Status.VULNERABLE
    assert res.grade == "T"  # SSL Labs convention: T = untrusted/self-signed chain
    assert res.compliance  # full profile evaluates PCI/NIST/Mozilla


@pytest.mark.asyncio
async def test_smtp_starttls_full_handshake(smtp_starttls_server):
    res = await _scan_modern(smtp_starttls_server.port, host="localhost", starttls="smtp")
    assert res.reachable, res.error
    assert res.target.starttls == "smtp"
    assert "TLS1.3" in res.tls.supported_protocols
    assert res.leaf_certificate is not None


@pytest.mark.asyncio
async def test_expired_and_weak_key_certs(expired_material: CertMaterial, weak_material: CertMaterial):
    with ModernTLSServer(expired_material, min_version=__import__("ssl").TLSVersion.TLSv1_2) as srv:
        res = await _scan_modern(srv.port, host="mismatch.invalid", ip="127.0.0.1")
        by_id = {f.plugin_id: f for f in res.findings}
        assert by_id["expiry"].status == Status.VULNERABLE
        assert by_id["expiry"].severity.value in ("high", "critical")
        assert by_id["hostname"].status == Status.VULNERABLE
    with ModernTLSServer(weak_material, min_version=__import__("ssl").TLSVersion.TLSv1_2, seclevel0=True) as srv:
        res = await _scan_modern(srv.port, host="mismatch.invalid", ip="127.0.0.1")
        by_id = {f.plugin_id: f for f in res.findings}
        assert by_id["weak_keys"].status == Status.VULNERABLE
        assert any(any("1024" in r or "SHA1" in r for r in w["reasons"]) for w in by_id["weak_keys"].evidence["weak_certificates"])


def _make_roca_cert_der(tmp_path: Path) -> bytes:
    """Construct a genuine Infineon-structured modulus n = k*M + 65537^a mod M and embed in a signed cert."""
    import math
    import random

    M = math.prod(_ROCA_PRIMES)
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    target_bits = 1024
    rng = random.Random(1337)
    a = rng.randrange(1, 200)
    residue = pow(65537, a, M)
    # k chosen so k*M + residue has 1024 bits and is odd.
    k_min = (1 << (target_bits - 1)) // M
    k_max = ((1 << target_bits) - 1) // M
    while True:
        k = rng.randrange(k_min, k_max)
        n = k * M + residue
        if n % 2 == 1 and math.gcd(n, 65537) == 1:
            break
    pub = rsa.RSAPublicNumbers(65537, n).public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "roca.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(signer, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.mark.asyncio
async def test_roca_true_positive_and_negative(tmp_path: Path, cert_material: CertMaterial):
    roca_der = _make_roca_cert_der(tmp_path)
    assert is_roca_vulnerable(roca_der) is True
    assert is_roca_vulnerable(cert_material.cert_der) is False

    def handler(conn, first):
        return make_multi_legacy_handler(CertMaterial(b"", b"", roca_der, None, tmp_path / "x", tmp_path / "y"), "safe")(conn, first)

    reg = all_plugins()
    with RawServer(handler) as srv:
        cfg = ScanConfig(timeout=2.0, retries=0, http_probe=False, quiet=True)
        async with Scanner(cfg, plugins=[reg["roca"]()], persist=False) as scanner:
            report = await scanner.scan([Target(host="127.0.0.1", port=srv.port)])
        f = next(f for f in report.results[0].findings if f.plugin_id == "roca")
        assert f.status == Status.VULNERABLE
        assert "CVE-2017-15361" in f.cves
        assert f.severity.value == "high"


def test_match_hostname_rules(cert_material: CertMaterial):
    info = parse_certificate_der(cert_material.cert_der)
    assert match_hostname(info, "example.test")[0] is True
    assert match_hostname(info, "api.example.test")[0] is True
    assert match_hostname(info, "a.b.example.test")[0] is False  # wildcard single-label only
    assert match_hostname(info, "127.0.0.1")[0] is True
    assert match_hostname(info, "10.0.0.1")[0] is False


@pytest.mark.asyncio
async def test_pqc_and_gmtls_posture(cert_material: CertMaterial):
    with RawServer(make_multi_legacy_handler(cert_material, "safe")) as srv:
        cfg = ScanConfig(timeout=2.0, retries=0, http_probe=False, quiet=True)
        reg = all_plugins()
        async with Scanner(cfg, plugins=[reg["pqc"](), reg["gmtls"](), reg["http2_quic"]()], persist=False) as scanner:
            report = await scanner.scan([Target(host="127.0.0.1", port=srv.port)])
        by_id = {f.plugin_id: f for f in report.results[0].findings}
        assert by_id["pqc"].status == Status.VULNERABLE
        assert by_id["gmtls"].status == Status.NOT_VULNERABLE
        # http2_quic has requires_http=True and is correctly skipped on a non-HTTP raw TLS port.
        assert "http2_quic" not in by_id or by_id["http2_quic"].status in (Status.NOT_VULNERABLE, Status.INCONCLUSIVE)
