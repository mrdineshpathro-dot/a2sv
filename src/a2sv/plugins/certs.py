from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp as x509_ocsp

from a2sv.data import load_json
from a2sv.engine.dns import TYPE_TLSA, lookup_caa, query_dns
from a2sv.models import Finding, Severity, Status
from a2sv.plugins import register
from a2sv.plugins.base import CheckPlugin, ScanContext
from a2sv.transport.records import EXT_SCT
from a2sv.transport.session import (
    is_roca_vulnerable,
    match_hostname,
    parse_certificate_der,
    verify_chain_signatures,
)

_DEBIAN_WEAK_START = datetime(2006, 9, 17, tzinfo=timezone.utc)
_DEBIAN_WEAK_END = datetime(2008, 5, 13, tzinfo=timezone.utc)
_PUBLIC_CT_DEADLINE = datetime(2018, 4, 1, tzinfo=timezone.utc)
_WEAK_CURVES = {"secp192r1", "prime192v1", "secp224r1", "secp160r1", "secp160k1", "secp160r2", "sect163k1", "sect163r2"}


@register
class ChainValidationPlugin(CheckPlugin):
    """X.509 chain signatures, trust anchor verification, self-signed certs & AIA fetching."""

    id = "chain"
    title = "Certificate Chain & Trust Validation"
    category = "certificate"
    cves = ()
    cwe = "CWE-295"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "chain")
    remediation = (
        "Serve the full intermediate certificate chain (leaf + intermediates, excluding root).",
        "Use a certificate issued by a trusted CA (or configure --ca-bundle for private enterprise PKI).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        ders = list(ctx.shared.get("raw_chain_der") or [])
        if not ders:
            return [ctx.make_finding(p, Status.ERROR, "No certificate chain captured")]
        sig_ok, sig_reason = verify_chain_signatures(ders)
        leaf = ctx.result.leaf_certificate
        fetched_aia: list[str] = []
        if not sig_ok and "Incomplete chain" in sig_reason and ctx.config.fetch_aia and leaf and leaf.aia_urls:
            for url in leaf.aia_urls[:2]:
                if not url.lower().startswith("http://"):
                    continue
                try:
                    async with httpx.AsyncClient(timeout=ctx.config.effective_timeout, follow_redirects=False) as client:
                        resp = await client.get(url)
                    if resp.status_code == 200 and len(resp.content) < 65536:
                        data = resp.content
                        try:
                            cert_obj = x509.load_der_x509_certificate(data)
                            der_issuer = cert_obj.public_bytes(Encoding.DER)
                        except Exception:
                            pem = x509.load_pem_x509_certificates(data)
                            der_issuer = pem[0].public_bytes(Encoding.DER) if pem else b""
                        if der_issuer:
                            ders.append(der_issuer)
                            fetched_aia.append(url)
                            ctx.result.certificates.append(parse_certificate_der(der_issuer))
                            sig_ok, sig_reason = verify_chain_signatures(ders)
                            break
                except Exception:
                    continue

        trusted = bool(ctx.verified and ctx.verified.success)
        verify_err = ctx.verified.verify_error if ctx.verified else None
        self_signed = bool(leaf and leaf.is_self_signed)
        sha1_intermediates = [c.common_name or c.subject for c in ctx.result.certificates[1:] if c.signature_hash in ("SHA1", "MD5")]
        leaf_is_ca = bool(leaf and leaf.is_ca)

        issues: list[str] = []
        sev = Severity.HIGH
        if not sig_ok:
            issues.append(sig_reason)
        if self_signed:
            issues.append("Self-signed leaf certificate")
        if not trusted and not self_signed and sig_ok:
            # Incomplete chain sent by server often still validates if AIA fetching happened; keep untrusted-root distinct.
            if len(ders) == 1:
                issues.append("Server omitted intermediate certificates (incomplete chain / untrusted without AIA)")
                sev = Severity.MEDIUM
            elif verify_err:
                issues.append(f"Trust verification failed: {verify_err}")
        if sha1_intermediates:
            issues.append(f"Intermediate(s) signed with SHA-1/MD5: {', '.join(sha1_intermediates)}")
        if leaf_is_ca:
            issues.append("End-entity leaf certificate has BasicConstraints CA=TRUE")
            sev = Severity.CRITICAL

        if issues:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "; ".join(issues),
                    severity=sev,
                    evidence={
                        "chain_length": len(ders),
                        "chain_signatures_valid": sig_ok,
                        "trusted_by_store": trusted,
                        "verify_error": verify_err,
                        "self_signed": self_signed,
                        "aia_fetched": fetched_aia,
                    },
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"Chain valid ({len(ders)} certificates) and trusted by configured CA store",
                evidence={"chain_length": len(ders), "trusted_by_store": trusted, "aia_fetched": fetched_aia},
            )
        ]


@register
class ExpiryPlugin(CheckPlugin):
    """Certificate expiry, not-yet-valid, renewal windows & CA/B Forum maximum lifetime rules."""

    id = "expiry"
    title = "Certificate Validity & Lifetime Policy"
    category = "certificate"
    cves = ()
    cwe = "CWE-298"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "expiry")
    remediation = (
        "Renew and deploy the certificate before expiry; automate issuance with ACME (certbot/lego/step-ca).",
        "Keep public TLS certificate validity within CA/Browser Forum limits (<=398 days; shorter under 2026+ schedules).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        findings: list[Finding] = []
        for idx, cert in enumerate(ctx.result.certificates):
            label = "Leaf certificate" if idx == 0 else f"Chain certificate #{idx} ({cert.common_name or cert.subject[:40]})"
            days = cert.days_to_expiry
            lifetime = cert.lifetime_days
            if cert.is_expired:
                findings.append(
                    ctx.make_finding(
                        p, Status.VULNERABLE, f"{label} expired {-days if days is not None else '?'} days ago",
                        severity=Severity.HIGH,
                        evidence={"index": idx, "subject": cert.subject, "not_after": cert.not_after.isoformat() if cert.not_after else None, "days_to_expiry": days},
                    )
                )
            elif cert.not_yet_valid:
                findings.append(
                    ctx.make_finding(
                        p, Status.VULNERABLE, f"{label} is not yet valid",
                        severity=Severity.HIGH,
                        evidence={"index": idx, "not_before": cert.not_before.isoformat() if cert.not_before else None},
                    )
                )
            elif days is not None and days <= 30:
                sev = Severity.HIGH if days <= 7 else (Severity.MEDIUM if days <= 14 else Severity.LOW)
                findings.append(
                    ctx.make_finding(
                        p, Status.VULNERABLE, f"{label} expires in {days} days",
                        severity=sev,
                        tags=["renewal"],
                        evidence={"index": idx, "subject": cert.subject, "days_to_expiry": days, "not_after": cert.not_after.isoformat() if cert.not_after else None},
                    )
                )
            if idx == 0 and not cert.is_self_signed and lifetime is not None and cert.not_before and cert.not_before >= _PUBLIC_CT_DEADLINE:
                # Public CA/B Forum limit: 398 days since 2020-09-01 (825/732 before that).
                limit = 398 if cert.not_before >= datetime(2020, 9, 1, tzinfo=timezone.utc) else 825
                if lifetime > limit + 2:
                    findings.append(
                        ctx.make_finding(
                            p, Status.VULNERABLE,
                            f"Public leaf lifetime {lifetime} days exceeds CA/B Forum {limit}-day limit",
                            severity=Severity.LOW,
                            evidence={"lifetime_days": lifetime, "limit_days": limit},
                        )
                    )
        if findings:
            return findings
        leaf = ctx.result.leaf_certificate
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"All {len(ctx.result.certificates)} certificate(s) within validity window (leaf expires in {leaf.days_to_expiry} days)" if leaf else "No certs",
                evidence={"leaf_days_to_expiry": leaf.days_to_expiry if leaf else None},
            )
        ]


@register
class WeakKeysPlugin(CheckPlugin):
    """Weak RSA/ECDSA/DSA keys, MD5/SHA-1 signatures, Debian PRNG window & default snakeoil certs."""

    id = "weak_keys"
    title = "Weak Key / Signature / Default Certificate"
    category = "certificate"
    cves = ()
    cwe = "CWE-326"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "key-strength")
    remediation = (
        "Reissue certificates with RSA >= 2048 bits (3072+ recommended) or ECDSA P-256/P-384 / Ed25519 and SHA-256+.",
        "Replace vendor default/snakeoil certificates and private keys immediately.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        bad: list[dict] = []
        snakeoil_db = load_json("snakeoil.json")
        defaults = [s.lower() for s in snakeoil_db.get("known_default_subjects", [])]
        for idx, c in enumerate(ctx.result.certificates):
            reasons: list[str] = []
            sev = Severity.HIGH
            if c.key_type == "RSA":
                if c.key_size < 1024:
                    reasons.append(f"Trivially factorable {c.key_size}-bit RSA key")
                    sev = Severity.CRITICAL
                elif c.key_size < 2048:
                    reasons.append(f"Weak {c.key_size}-bit RSA key (<2048)")
                if c.public_key_exponent and c.public_key_exponent < 65537:
                    reasons.append(f"Unusual small RSA public exponent e={c.public_key_exponent}")
                    sev = Severity.MEDIUM
                if c.not_before and _DEBIAN_WEAK_START <= c.not_before <= _DEBIAN_WEAK_END:
                    reasons.append("Generated during Debian OpenSSL predictable-PRNG window (CVE-2008-0166) — check against key blacklist")
                    sev = Severity.CRITICAL
            elif c.key_type == "DSA":
                reasons.append("Deprecated DSA public key")
                sev = Severity.MEDIUM
            elif c.key_type == "ECDSA":
                if (c.curve and c.curve.lower() in _WEAK_CURVES) or (c.key_size and c.key_size < 256):
                    reasons.append(f"Weak elliptic curve {c.curve or c.key_size}")
                    sev = Severity.HIGH
            if c.signature_hash in ("MD5", "SHA1"):
                reasons.append(f"Collision-prone {c.signature_hash} certificate signature")
                sev = Severity.HIGH
            subj_l = c.subject.lower()
            if idx == 0 and any(d.lower() in subj_l for d in defaults):
                reasons.append("Matches known vendor-default / snakeoil certificate subject")
                sev = Severity.HIGH
            if reasons:
                bad.append({"index": idx, "subject": c.subject, "reasons": reasons, "severity": sev.value})
        if bad:
            worst = max((Severity(b["severity"]) for b in bad), key=lambda s: s.rank)
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "; ".join(f"[#{b['index']}] " + ", ".join(b["reasons"]) for b in bad),
                    severity=worst,
                    cves=("CVE-2008-0166",) if any("Debian" in r for b in bad for r in b["reasons"]) else (),
                    evidence={"weak_certificates": bad},
                )
            ]
        leaf = ctx.result.leaf_certificate
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"Strong key material ({leaf.key_type} {leaf.key_size}{' ' + leaf.curve if leaf and leaf.curve else ''}, {leaf.signature_hash})" if leaf else "No certs",
                evidence={"key_type": leaf.key_type if leaf else None, "key_size": leaf.key_size if leaf else None},
            )
        ]

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings = await super().run(ctx)
        return findings


@register
class RocaPlugin(CheckPlugin):
    """CVE-2017-15361 — ROCA mathematical fingerprint for Infineon RSA moduli."""

    id = "roca"
    title = "ROCA Vulnerable RSA Modulus"
    category = "certificate"
    cves = ("CVE-2017-15361",)
    cwe = "CWE-330"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "rsa", "roca")
    references = ("https://crocs.fi.muni.cz/public/papers/rsa_ccs17",)
    remediation = ("Replace Infineon TPM/YubiKey-generated RSA keys after firmware update; revoke affected certificates.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        hits: list[str] = []
        for c in ctx.result.certificates:
            if c.key_type == "RSA" and is_roca_vulnerable(c):
                hits.append(f"{c.common_name or c.subject} ({c.key_size}-bit)")
        if hits:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"ROCA-vulnerable RSA key detected: {', '.join(hits)}",
                    evidence={"affected": hits},
                )
            ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No Infineon ROCA residue pattern detected")]


@register
class HostnamePlugin(CheckPlugin):
    """RFC 6125 SAN/CN hostname matching, wildcard over-breadth & internal name leakage."""

    id = "hostname"
    title = "Certificate Hostname / SAN Mismatch"
    category = "certificate"
    cves = ()
    cwe = "CWE-297"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "san")
    remediation = ("Include every served DNS name (and IP SAN if accessed by IP) in the certificate SAN extension.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        leaf = ctx.result.leaf_certificate
        if not leaf:
            return [ctx.make_finding(p, Status.ERROR, "No leaf certificate")]
        name = ctx.target.server_name
        if not name:
            if leaf.san_ips:
                ok, reason = match_hostname(leaf, ctx.target.address)
            else:
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        "Target accessed by IP address without SNI, but certificate contains no IP SANs",
                        severity=Severity.LOW,
                        confidence=0.8,
                        evidence={"san_dns": leaf.san_dns, "san_ips": leaf.san_ips},
                    )
                ]
        else:
            ok, reason = match_hostname(leaf, name)
        internal_leaks = [
            s for s in leaf.san_dns
            if s.lower() != "localhost"
            and (any(s.lower().endswith(t) for t in (".local", ".internal", ".lan", ".corp", ".home", ".intranet")) or "." not in s)
        ]
        if not ok:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    reason,
                    evidence={"checked_name": name or ctx.target.address, "san_dns": leaf.san_dns, "san_ips": leaf.san_ips, "common_name": leaf.common_name},
                )
            ]
        if internal_leaks:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Hostname matches, but certificate leaks internal names: {', '.join(internal_leaks)}",
                    severity=Severity.INFO,
                    evidence={"matched": reason, "internal_names": internal_leaks},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                reason,
                evidence={"san_dns": leaf.san_dns, "san_ips": leaf.san_ips},
            )
        ]


@register
class CertificateTransparencyPlugin(CheckPlugin):
    """CT SCT compliance verification & optional crt.sh subdomain discovery (--ct-enum)."""

    id = "ct"
    title = "Certificate Transparency (SCT) Compliance"
    category = "certificate"
    cves = ()
    cwe = "CWE-345"
    default_severity = Severity.LOW
    passive = True
    tags = ("pki", "ct")
    references = ("https://certificate.transparency.dev/",)
    remediation = ("Ensure the public CA includes valid Signed Certificate Timestamps (SCTs) in newly issued certificates.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        leaf = ctx.result.leaf_certificate
        if not leaf:
            return [ctx.make_finding(p, Status.ERROR, "No leaf certificate")]
        tls_sct = bool(ctx.flight and ctx.flight.server_hello and EXT_SCT in ctx.flight.server_hello.extensions)
        has_sct = leaf.sct_count > 0 or tls_sct
        discovered: list[str] = []
        if ctx.config.ct_enum and ctx.target.server_name:
            domain = ctx.target.server_name.lstrip("*.")
            if domain.count(".") >= 1:
                url = f"https://crt.sh/?q=%25.{domain}&output=json"
                try:
                    async with httpx.AsyncClient(timeout=ctx.config.effective_timeout) as client:
                        r = await client.get(url)
                    if r.status_code == 200:
                        names: set[str] = set()
                        for row in r.json()[:5000]:
                            for n in str(row.get("name_value", "")).splitlines():
                                n = n.strip().lower()
                                if n.endswith(domain.lower()):
                                    names.add(n)
                        discovered = sorted(names)[:200]
                        ctx.shared.setdefault("ct_discovered", {})[domain] = discovered
                except Exception:
                    pass
        needs_ct = not leaf.is_self_signed and bool(leaf.not_before and leaf.not_before >= _PUBLIC_CT_DEADLINE)
        if needs_ct and not has_sct:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Publicly-issued post-2018 certificate lacks embedded/TLS SCTs (Chrome/Apple CT policy failure)",
                    severity=Severity.LOW,
                    evidence={"embedded_scts": leaf.sct_count, "tls_sct_extension": tls_sct, "ct_subdomains_found": len(discovered)},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"CT {'present (' + str(leaf.sct_count) + ' embedded SCTs)' if has_sct else 'not required (private/self-signed/pre-2018)'}",
                evidence={"embedded_scts": leaf.sct_count, "tls_sct_extension": tls_sct, "discovered_subdomains": discovered[:20]},
            )
        ]


@register
class OCSPStaplingPlugin(CheckPlugin):
    """OCSP stapling freshness/status, Must-Staple enforcement & optional live OCSP revocation check."""

    id = "ocsp"
    title = "OCSP Stapling & Certificate Revocation"
    category = "certificate"
    cves = ()
    cwe = "CWE-299"
    default_severity = Severity.HIGH
    passive = True
    tags = ("pki", "revocation", "ocsp")
    remediation = (
        "Enable OCSP stapling (ssl_stapling on; ssl_stapling_verify on) and monitor staple refresh.",
        "If certificate is revoked, reissue immediately and remove compromised keys.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        leaf = ctx.result.leaf_certificate
        if not leaf:
            return [ctx.make_finding(p, Status.ERROR, "No leaf certificate")]
        staple = ctx.flight.certificate_status if ctx.flight else None
        stapled = False
        staple_info: dict = {}
        if staple and len(staple) > 4 and staple[0] == 1:
            stapled = True
            raw_der = staple[4 : 4 + int.from_bytes(staple[1:4], "big")]
            try:
                resp = x509_ocsp.load_der_ocsp_response(raw_der)
                rstatus = str(resp.response_status).split(".")[-1]
                staple_info["response_status"] = rstatus
                if rstatus == "SUCCESSFUL":
                    cert_status = str(resp.certificate_status).split(".")[-1]
                    staple_info["certificate_status"] = cert_status
                    staple_info["responder"] = resp.responder_name or str(resp.responder_key_hash or "")
                    if resp.this_update_utc:
                        age_h = (datetime.now(timezone.utc) - resp.this_update_utc).total_seconds() / 3600
                        staple_info["age_hours"] = round(age_h, 2)
                ctx.result.tls.ocsp_status = staple_info.get("certificate_status", rstatus)
            except Exception as exc:
                staple_info["parse_error"] = str(exc)
        ctx.result.tls.ocsp_stapled = stapled

        if staple_info.get("certificate_status") == "REVOKED":
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE, "Certificate is REVOKED according to stapled OCSP response",
                    severity=Severity.CRITICAL, evidence=staple_info,
                )
            ]
        if stapled and staple_info.get("age_hours", 0) > 168:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE, f"Stale OCSP staple ({staple_info['age_hours']}h old)",
                    severity=Severity.MEDIUM, evidence=staple_info,
                )
            ]
        if leaf.has_must_staple and not stapled:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Certificate asserts OCSP Must-Staple (TLSFeature 5) but server sent no OCSP staple",
                    severity=Severity.MEDIUM,
                    evidence={"must_staple": True, "stapled": False},
                )
            ]
        live_info: dict = {}
        if ctx.config.check_revocation and not stapled and len(ctx.result.certificates) >= 2 and leaf.ocsp_urls:
            live_info = await self._live_ocsp(ctx)
            if live_info.get("certificate_status") == "REVOKED":
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE, "Certificate is REVOKED according to live OCSP responder",
                        severity=Severity.CRITICAL, evidence=live_info,
                    )
                ]
        if not stapled:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "OCSP stapling not provided by server (soft-fail revocation checks on clients)",
                    severity=Severity.LOW,
                    evidence={"stapled": False, "must_staple": leaf.has_must_staple, "ocsp_urls": leaf.ocsp_urls, **live_info},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "Valid OCSP staple provided (status GOOD)",
                evidence=staple_info,
            )
        ]

    async def _live_ocsp(self, ctx: ScanContext) -> dict:
        leaf_cert = x509.load_pem_x509_certificate(ctx.result.certificates[0].pem.encode())
        issuer_cert = x509.load_pem_x509_certificate(ctx.result.certificates[1].pem.encode())
        builder = (
            x509_ocsp.OCSPRequestBuilder()
            .add_certificate(leaf_cert, issuer_cert, hashes.SHA1())
        )
        req = builder.build()
        url = ctx.result.certificates[0].ocsp_urls[0]
        try:
            async with httpx.AsyncClient(timeout=ctx.config.effective_timeout) as client:
                r = await client.post(url, content=req.public_bytes(Encoding.DER), headers={"Content-Type": "application/ocsp-request"})
            resp = x509_ocsp.load_der_ocsp_response(r.content)
            return {
                "live_ocsp_status": str(resp.response_status).split(".")[-1],
                "certificate_status": str(resp.certificate_status).split(".")[-1] if str(resp.response_status).endswith("SUCCESSFUL") else None,
            }
        except Exception as exc:
            return {"live_ocsp_error": str(exc)}


@register
class CAADanePlugin(CheckPlugin):
    """DNS CAA authorization & DANE/TLSA (RFC 6698) certificate association validation."""

    id = "caa"
    title = "CAA / DANE-TLSA DNS Policy"
    category = "certificate"
    cves = ()
    cwe = "CWE-295"
    default_severity = Severity.INFO
    passive = True
    tags = ("dns", "caa", "dane")
    remediation = (
        "Publish CAA records (e.g., 0 issue \"letsencrypt.org\") restricting which CAs may issue for your domain.",
        "If DANE TLSA records exist, ensure they match the currently served SPKI/certificate before key rotation.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        host = ctx.target.server_name
        leaf = ctx.result.leaf_certificate
        if not host or not leaf:
            return [ctx.make_finding(p, Status.SKIPPED, "Requires DNS hostname and certificate")]
        base_domain = ".".join(host.lstrip("*.").split(".")[-2:]) if host.count(".") >= 1 else host
        caa_records, caa_at = await lookup_caa(host, ctx.config.dns_server, min(ctx.config.effective_timeout, 3.0))
        issuer_org = ""
        for part in leaf.issuer.split(","):
            part = part.strip()
            if part.startswith(("O=", "CN=")):
                issuer_org = part.split("=", 1)[1].lower()
                break
        caa_domains = {
            "letsencrypt.org": ["let's encrypt", "letsencrypt"],
            "digicert.com": ["digicert", "geotrust", "thawte", "rapidssl"],
            "sectigo.com": ["sectigo", "comodo"],
            "pki.goog": ["google", "globalsign"],
            "amazon.com": ["amazon"],
            "globalsign.com": ["globalsign"],
            "entrust.net": ["entrust"],
            "ssl.com": ["ssl.com"],
            "zerossl.com": ["zerossl"],
        }
        issues: list[str] = []
        if caa_records:
            issue_vals = [r["value"].split(";")[0].strip().lower() for r in caa_records if r.get("tag") == "issue"]
            if issue_vals and ";" not in issue_vals:
                allowed_names = [n for dom in issue_vals for n in caa_domains.get(dom, [dom])]
                if not any(n in leaf.issuer.lower() for n in allowed_names) and not leaf.is_self_signed:
                    issues.append(f"Issuing CA ({issuer_org or leaf.issuer}) not authorized by CAA issue records {issue_vals} at {caa_at}")
        tlsa_info: list[dict] = []
        try:
            qname = f"_{ctx.target.port}_tcp.{host}"
            tresp = await query_dns(qname, TYPE_TLSA, ctx.config.dns_server, min(ctx.config.effective_timeout, 3.0))
            for a in tresp.answers:
                if isinstance(a.parsed, dict):
                    tlsa_info.append(a.parsed)
                    mt = a.parsed["matching_type"]
                    sel = a.parsed["selector"]
                    cert_obj = x509.load_pem_x509_certificate(leaf.pem.encode())
                    target_bytes = (
                        cert_obj.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                        if sel == 1 else cert_obj.public_bytes(Encoding.DER)
                    )
                    if mt == 1:
                        digest = hashlib.sha256(target_bytes).hexdigest()
                    elif mt == 2:
                        digest = hashlib.sha512(target_bytes).hexdigest()
                    else:
                        digest = target_bytes.hex()
                    if digest.lower() != a.parsed["association_data"].lower():
                        issues.append(f"DANE TLSA record at {qname} does not match served leaf certificate (usage={a.parsed['usage']})")
        except Exception:
            pass

        if issues:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE, "; ".join(issues), severity=Severity.MEDIUM,
                    evidence={"caa_records": caa_records, "caa_found_at": caa_at, "tlsa_records": tlsa_info},
                )
            ]
        if not caa_records:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"No DNS CAA record restricts certificate issuance for {base_domain}",
                    severity=Severity.INFO,
                    evidence={"caa_records": [], "tlsa_records": tlsa_info},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"CAA policy present at {caa_at}" + (" and DANE TLSA matches" if tlsa_info else ""),
                evidence={"caa_records": caa_records, "caa_found_at": caa_at, "tlsa_records": tlsa_info},
            )
        ]


@register
class KeyReusePlugin(CheckPlugin):
    """Cross-host SPKI/certificate reuse correlation & unexpected key rotation vs baseline."""

    id = "key_reuse"
    title = "Cross-Host Private Key / Certificate Reuse"
    category = "certificate"
    cves = ()
    cwe = "CWE-323"
    default_severity = Severity.LOW
    passive = True
    tags = ("pki", "key-reuse", "drown-blast-radius")
    remediation = (
        "Avoid sharing one RSA private key across TLS and legacy SSLv2/non-HTTP services (DROWN blast radius).",
        "Use unique keys per security zone or host where practical.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        leaf = ctx.result.leaf_certificate
        if not leaf:
            return [ctx.make_finding(p, Status.ERROR, "No leaf certificate")]
        spki_hosts: dict[str, set[str]] = ctx.shared.setdefault("spki_hosts", {})
        spki_hosts.setdefault(leaf.spki_sha256, set()).add(ctx.target.host)
        hosts = spki_hosts[leaf.spki_sha256]
        sslv2_spkis: set[str] = ctx.shared.get("sslv2_spkis", set())
        baseline_spki = ctx.shared.get("baseline_spkis", {}).get(ctx.target.key)
        rotated_unexpectedly = bool(baseline_spki and baseline_spki != leaf.spki_sha256)
        if leaf.spki_sha256 in sslv2_spkis:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "RSA public key is also exposed on an SSLv2-enabled service (general DROWN blast radius)",
                    severity=Severity.HIGH,
                    evidence={"spki_sha256": leaf.spki_sha256, "shared_hosts": sorted(hosts)},
                )
            ]
        if rotated_unexpectedly:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Public key changed since baseline scan (verify planned renewal vs unauthorized replacement)",
                    severity=Severity.MEDIUM,
                    evidence={"previous_spki_sha256": baseline_spki, "current_spki_sha256": leaf.spki_sha256},
                )
            ]
        if len(hosts) >= 5 and leaf.key_type == "RSA":
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Same RSA public key shared across {len(hosts)} scanned hosts",
                    severity=Severity.LOW,
                    evidence={"spki_sha256": leaf.spki_sha256, "host_count": len(hosts), "sample_hosts": sorted(hosts)[:10]},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"Key reuse within expected scope ({len(hosts)} host(s))",
                evidence={"spki_sha256": leaf.spki_sha256, "host_count": len(hosts)},
            )
        ]
