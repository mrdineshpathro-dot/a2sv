from __future__ import annotations

import asyncio
import re

from a2sv.models import Finding, HTTPInfo, Severity, Status
from a2sv.plugins import register
from a2sv.plugins.base import CheckPlugin, ScanContext
from a2sv.transport.ciphers import (
    GMTLS_CIPHERS,
    H2_PROHIBITED,
    MODERN_CIPHERS,
    STATIC_RSA_CIPHERS,
    TLS13_CIPHERS,
    cipher_name,
    get_cipher,
    group_name,
)
from a2sv.transport.records import ECDHEParams
from a2sv.transport.session import close_writer, open_stream, probe_quic_supported


@register
class ProtocolsPlugin(CheckPlugin):
    """Enumerate SSLv3 / TLS 1.0–1.3 support, deprecated protocol floor & TLS_FALLBACK_SCSV."""

    id = "protocols"
    title = "Deprecated SSL/TLS Protocol Versions"
    category = "posture"
    cves = ()
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    passive = True
    tags = ("protocol", "posture")
    remediation = ("Disable SSLv3, TLS 1.0, and TLS 1.1; enable TLS 1.2 and TLS 1.3.",)

    _PROBES = [
        ("TLS1.3", 0x0303, [0x0304, 0x0303], [*TLS13_CIPHERS, *MODERN_CIPHERS]),
        ("TLS1.2", 0x0303, None, [*MODERN_CIPHERS, *STATIC_RSA_CIPHERS]),
        ("TLS1.1", 0x0302, None, [0xC014, 0xC013, 0x0035, 0x002F, 0x000A]),
        ("TLS1.0", 0x0301, None, [0xC014, 0xC013, 0x0035, 0x002F, 0x000A]),
        ("SSLv3", 0x0300, None, [0x002F, 0x0035, 0x000A, 0x0005]),
    ]

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        supported: list[str] = list(ctx.result.tls.supported_protocols)
        selected_ciphers: list[str] = list(ctx.result.tls.supported_ciphers)
        for label, ver, sup_vers, ciphers in self._PROBES:
            if label in supported:
                continue
            try:
                if label == "TLS1.2" and ctx.flight and ctx.flight.server_hello:
                    sh = ctx.flight.server_hello
                elif label == "TLS1.3" and ctx.flight and ctx.flight.server_hello and ctx.flight.server_hello.selected_version == 0x0304:
                    sh = ctx.flight.server_hello
                else:
                    kwargs: dict = dict(
                        ciphers=ciphers, hello_version=ver,
                        record_version=0x0300 if ver == 0x0300 else 0x0301,
                        alpn=None, heartbeat=False, status_request=False, session_ticket=None,
                        padding_to=None, stop_after_hello=True,
                    )
                    if ver == 0x0300:
                        kwargs.update(groups=[], sigalgs=[], extended_master_secret=False, sct=False)
                    if sup_vers:
                        kwargs["supported_versions"] = sup_vers
                    flight = await ctx.probe(f"proto_{label}", **kwargs)
                    sh = flight.server_hello
                if not sh:
                    continue
                actual = sh.version_label
                if label == "SSLv3" and actual == "SSLv3":
                    supported.append("SSLv3")
                elif label != "SSLv3":
                    expected_max = {"TLS1.3": 0x0304, "TLS1.2": 0x0303, "TLS1.1": 0x0302, "TLS1.0": 0x0301}[label]
                    if sh.selected_version <= expected_max:
                        if actual not in supported:
                            supported.append(actual)
                        cname = cipher_name(sh.cipher)
                        if cname not in selected_ciphers and not cname.startswith("TLS_EMPTY"):
                            selected_ciphers.append(cname)
            except Exception as exc:
                ctx.notes.append(f"Protocol probe {label} failed: {exc}")
        order = ["SSLv2", "SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "DTLS1.0", "DTLS1.2", "DTLS1.3", "GMTLS1.1"]
        supported.sort(key=lambda x: order.index(x) if x in order else 99)
        ctx.result.tls.supported_protocols = supported
        ctx.result.tls.supported_ciphers = selected_ciphers

        # Fallback SCSV check when highest protocol > TLS 1.0
        if any(x in supported for x in ("TLS1.2", "TLS1.3")) and "TLS1.0" not in supported:
            fb = await ctx.probe(
                "fallback_scsv",
                ciphers=[*MODERN_CIPHERS, 0x002F, 0x5600],
                hello_version=0x0301, record_version=0x0301, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None, stop_after_hello=True,
            )
            has_fb = bool(fb.fatal_alert and fb.fatal_alert.description == 86)
            ctx.result.tls.fallback_scsv = has_fb

        deprecated = [x for x in supported if x in ("SSLv2", "SSLv3", "TLS1.0", "TLS1.1")]
        findings: list[Finding] = []
        if deprecated:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Deprecated protocol versions enabled: {', '.join(deprecated)}",
                    severity=Severity.HIGH if any(x in deprecated for x in ("SSLv2", "SSLv3")) else Severity.MEDIUM,
                    evidence={"supported_protocols": supported, "deprecated": deprecated, "fallback_scsv": ctx.result.tls.fallback_scsv},
                )
            )
        else:
            findings.append(
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"Modern protocols only: {', '.join(supported) or ctx.result.tls.negotiated_protocol}",
                    evidence={"supported_protocols": supported, "fallback_scsv": ctx.result.tls.fallback_scsv},
                )
            )
        if "TLS1.3" not in supported and ctx.result.tls.negotiated_protocol not in ("TLSv1.3", "TLS1.3"):
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "TLS 1.3 not supported (misses forward-secret-only handshake, 1-RTT, AEAD-only)",
                    severity=Severity.INFO,
                    tags=["posture", "modernization"],
                    evidence={"supported_protocols": supported},
                )
            )
        return findings


@register
class CurvesPlugin(CheckPlugin):
    """Weak elliptic curves (secp192/224, binary curves) & CurveSwap-style weak-group acceptance."""

    id = "curves"
    title = "Weak Elliptic Curves / ECDHE Groups"
    category = "posture"
    cves = ()
    cwe = "CWE-326"
    default_severity = Severity.MEDIUM
    passive = True
    tags = ("ecc", "curves")
    references = ("https://curveswap.org/",)
    remediation = ("Restrict ECDHE groups to X25519, secp256r1 (P-256), secp384r1 (P-384) and RFC 7919 ffdhe2048+.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        weak_groups = [
            (19, "secp192r1"), (21, "secp224r1"), (22, "secp256k1"), (1, "sect163k1"),
        ]
        accepted_weak: list[str] = []
        negotiated_curve: str | None = None
        if ctx.flight and isinstance(ctx.flight.server_key_exchange, ECDHEParams):
            negotiated_curve = ctx.flight.server_key_exchange.curve_name
        if ctx.flight and ctx.flight.server_hello and ctx.flight.server_hello.key_share_group:
            negotiated_curve = group_name(ctx.flight.server_hello.key_share_group)
        if negotiated_curve:
            ctx.result.tls.ecdhe_curve = negotiated_curve

        for gid, gname in weak_groups:
            flight = await ctx.probe(
                f"curve_{gid}",
                ciphers=[0xC02F, 0xC027, 0xC013, 0xC014, 0xC02B, 0xC023],
                hello_version=0x0303, record_version=0x0301,
                groups=[gid], alpn=None, heartbeat=False, status_request=False,
                session_ticket=None, padding_to=None,
            )
            ske = flight.server_key_exchange
            if isinstance(ske, ECDHEParams) and ske.named_curve == gid:
                accepted_weak.append(gname)
        if accepted_weak:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Server accepts weak/non-recommended curves: {', '.join(accepted_weak)}",
                    severity=Severity.MEDIUM if any(g in accepted_weak for g in ("secp192r1", "sect163k1")) else Severity.LOW,
                    evidence={"accepted_weak_groups": accepted_weak, "default_curve": negotiated_curve},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"Weak curves rejected (default group: {negotiated_curve or 'n/a'})",
                evidence={"default_curve": negotiated_curve},
            )
        ]


@register
class TLS13Plugin(CheckPlugin):
    """RFC 8446 TLS 1.3 downgrade sentinel & 0-RTT early-data acceptance."""

    id = "tls13"
    title = "TLS 1.3 Downgrade Protection & 0-RTT"
    category = "posture"
    cves = ()
    cwe = "CWE-757"
    default_severity = Severity.MEDIUM
    passive = False
    tags = ("tls1.3", "0-rtt", "downgrade")
    remediation = (
        "Ensure TLS 1.3 stacks embed RFC 8446 §4.1.3 DOWNGRD sentinels when negotiating TLS 1.2 or lower.",
        "Disable 0-RTT early data on state-changing endpoints or enforce anti-replay + safe-method allowlists.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        supports_13 = "TLS1.3" in ctx.result.tls.supported_protocols or (
            ctx.result.tls.negotiated_protocol in ("TLSv1.3", "TLS1.3")
        )
        findings: list[Finding] = []
        if supports_13:
            fb = await ctx.probe(
                "tls13_sentinel",
                ciphers=[*MODERN_CIPHERS, 0x002F], hello_version=0x0303, record_version=0x0301,
                supported_versions=[0x0303, 0x0302, 0x0301], alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None, stop_after_hello=True,
            )
            sh = fb.server_hello
            if sh and sh.selected_version <= 0x0303:
                ok = sh.has_downgrade_sentinel
                ctx.result.tls.downgrade_sentinel = ok
                if not ok:
                    findings.append(
                        ctx.make_finding(
                            p, Status.VULNERABLE,
                            "TLS 1.3-capable server negotiated TLS 1.2 without RFC 8446 DOWNGRD sentinel in ServerRandom",
                            severity=Severity.MEDIUM,
                            evidence={"negotiated": sh.version_label, "server_random_tail": sh.random[-8:].hex()},
                        )
                    )
                else:
                    findings.append(
                        ctx.make_finding(
                            p, Status.NOT_VULNERABLE,
                            "RFC 8446 downgrade sentinel correctly set on TLS 1.2 fallback",
                            evidence={"server_random_tail": sh.random[-8:].hex()},
                        )
                    )
        # 0-RTT offer check
        early = await ctx.probe(
            "tls13_early_data",
            ciphers=TLS13_CIPHERS, hello_version=0x0303, record_version=0x0301,
            supported_versions=[0x0304, 0x0303], early_data=True, alpn=None,
            heartbeat=False, status_request=False, session_ticket=b"", padding_to=None, stop_after_hello=True,
        )
        if early.server_hello and early.server_hello.has_early_data:
            ctx.result.tls.early_data = True
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Server signals acceptance of TLS 1.3 0-RTT early data (replay risk on non-idempotent requests)",
                    severity=Severity.LOW,
                    evidence={"early_data_accepted": True},
                )
            )
        if not findings:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "TLS 1.3 downgrade/0-RTT posture clean" if supports_13 else "TLS 1.3 not enabled (no downgrade sentinel required)",
                    evidence={"tls13_supported": supports_13},
                )
            ]
        return findings


@register
class HTTPSHygienePlugin(CheckPlugin):
    """HTTPS HSTS, HTTP->HTTPS redirect, mixed content & BREACH HTTP compression indicators."""

    id = "https_hygiene"
    title = "HTTPS / HSTS / BREACH Hygiene"
    category = "http"
    cves = ()
    cwe = "CWE-319"
    default_severity = Severity.MEDIUM
    passive = True
    requires_http = True
    tags = ("hsts", "http", "breach")
    remediation = (
        "Set Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
        "Redirect all plain HTTP (port 80) traffic to HTTPS before serving content.",
        "Avoid reflecting user input alongside CSRF tokens in HTTP-compressed (gzip) responses (BREACH).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        info = await self._fetch_https(ctx)
        ctx.result.http = info
        findings: list[Finding] = []
        if info.error and info.status_code is None:
            return [ctx.make_finding(p, Status.INCONCLUSIVE, f"HTTP probe over TLS inconclusive: {info.error}", confidence=0.5)]

        age = info.hsts_max_age
        if age is None:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE, "Missing Strict-Transport-Security (HSTS) header on HTTPS response",
                    severity=Severity.MEDIUM,
                    evidence={"status_code": info.status_code, "url": info.url},
                )
            )
        elif age < 15552000:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE, f"HSTS max-age too short ({age}s < 15552000s / 6 months)",
                    severity=Severity.LOW,
                    evidence={"hsts": info.hsts},
                )
            )
        else:
            findings.append(
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE, f"HSTS enabled (max-age={age}{', includeSubDomains' if info.hsts_include_subdomains else ''})",
                    evidence={"hsts": info.hsts},
                )
            )

        if info.content_encoding and ("gzip" in info.content_encoding.lower() or "deflate" in info.content_encoding.lower()):
            reflected = ctx.shared.get("breach_reflected", False)
            findings.append(
                ctx.make_finding(
                    p,
                    Status.VULNERABLE if reflected else Status.NOT_VULNERABLE,
                    "HTTP response compression enabled WITH reflected input alongside cookie auth (BREACH exposure)"
                    if reflected else "HTTP gzip enabled but reflected secret/input pattern not confirmed (BREACH not indicated)",
                    severity=Severity.LOW if reflected else Severity.NONE,
                    tags=["breach"],
                    evidence={"content_encoding": info.content_encoding, "input_reflected": bool(reflected)},
                )
            )
        if info.mixed_content_count > 0:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Detected {info.mixed_content_count} active mixed-content http:// resource reference(s)",
                    severity=Severity.LOW,
                    evidence={"mixed_content_count": info.mixed_content_count},
                )
            )
        return findings

    async def _fetch_https(self, ctx: ScanContext) -> HTTPInfo:
        t = ctx.target
        if t.transport.value == "udp":
            return HTTPInfo(error="UDP/QUIC endpoint — HTTP/3 probe not performed over TCP")
        info = HTTPInfo(url=f"https://{t.server_name or t.host}:{t.port}/")
        try:
            import ssl as _ssl

            from a2sv.transport.session import connect_socket

            def _do() -> tuple[int | None, dict[str, str], bytes, str | None]:
                s = connect_socket(t.address, t.port, ctx.config.effective_timeout, ctx.config.proxy)
                c = _ssl.create_default_context(cafile=ctx.config.ca_bundle)
                c.check_hostname = False
                c.verify_mode = _ssl.CERT_NONE
                c.set_alpn_protocols(["http/1.1"])
                ss = c.wrap_socket(s, server_hostname=t.server_name)
                host_hdr = t.server_name or t.host
                if t.port not in (80, 443):
                    host_hdr = f"{host_hdr}:{t.port}"
                req = (
                    f"GET /?a2sv_canary=7f3a9c2e HTTP/1.1\r\nHost: {host_hdr}\r\n"
                    "User-Agent: A2SV/2.0 (+TLS security audit)\r\nAccept: text/html,*/*;q=0.8\r\n"
                    "Accept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n"
                )
                ss.sendall(req.encode("ascii"))
                raw = b""
                while len(raw) < 262144:
                    chunk = ss.recv(16384)
                    if not chunk:
                        break
                    raw += chunk
                ss.close()
                head, _, body = raw.partition(b"\r\n\r\n")
                lines = head.decode("latin-1", "replace").split("\r\n")
                status = None
                if lines and lines[0].startswith("HTTP/"):
                    parts = lines[0].split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        status = int(parts[1])
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                return status, headers, body, None

            status, headers, body, err = await asyncio.to_thread(_do)
            info.status_code = status
            info.server = headers.get("server")
            info.hsts = headers.get("strict-transport-security")
            if info.hsts:
                m = re.search(r"max-age\s*=\s*(\d+)", info.hsts, re.I)
                if m:
                    info.hsts_max_age = int(m.group(1))
                info.hsts_include_subdomains = "includesubdomains" in info.hsts.lower()
                info.hsts_preload = "preload" in info.hsts.lower()
            info.content_encoding = headers.get("content-encoding")
            if headers.get("alt-svc"):
                ctx.shared["alt_svc"] = headers["alt-svc"]
            body_text = body.decode("utf-8", "ignore")
            if info.content_encoding in ("gzip", "deflate"):
                ctx.shared["breach_reflected"] = "7f3a9c2e" in body_text and ("set-cookie" in headers)
            else:
                mixed = re.findall(r'(?:src|action|formaction)\s*=\s*["\']http://', body_text, re.I)
                info.mixed_content_count = len(mixed)
            if err:
                info.error = err
        except Exception as exc:
            info.error = str(exc) or type(exc).__name__
        return info


@register
class HTTP2QUICPlugin(CheckPlugin):
    """HTTP/2 ALPN + RFC 7540 §9.2.2 prohibited ciphers & QUIC/HTTP3 discovery via Alt-Svc."""

    id = "http2_quic"
    title = "HTTP/2 Cipher Compliance & HTTP/3 QUIC"
    category = "http"
    cves = ()
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    passive = False
    requires_http = True
    tags = ("http2", "http3", "quic", "alpn")
    remediation = ("Remove RFC 7540 Appendix A prohibited cipher suites from HTTP/2 listeners (CBC, 3DES, RC4, static RSA).",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        h2 = await ctx.probe(
            "h2_alpn",
            ciphers=[0xC02F, 0xC030, 0xC027, 0xC028, 0x002F, 0x0035, 0xCCA8],
            hello_version=0x0303, record_version=0x0301,
            supported_versions=[0x0304, 0x0303], alpn=["h2", "http/1.1"],
            heartbeat=False, status_request=False, session_ticket=None, padding_to=None, stop_after_hello=True,
        )
        sh = h2.server_hello
        findings: list[Finding] = []
        h2_ok = bool(sh and sh.alpn == "h2")
        prohibited_selected = bool(sh and sh.cipher in H2_PROHIBITED)
        if h2_ok and prohibited_selected:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"HTTP/2 negotiated with RFC 7540-prohibited cipher {cipher_name(sh.cipher)}",
                    severity=Severity.MEDIUM,
                    evidence={"alpn": "h2", "cipher": cipher_name(sh.cipher)},
                )
            )
        elif h2_ok:
            findings.append(
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"HTTP/2 negotiated with compliant AEAD suite {cipher_name(sh.cipher)}",
                    evidence={"alpn": "h2", "cipher": cipher_name(sh.cipher)},
                )
            )
        else:
            findings.append(
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"HTTP/2 (h2) not negotiated (selected ALPN: {sh.alpn if sh else None})",
                    severity=Severity.INFO,
                    evidence={"alpn": sh.alpn if sh else None},
                )
            )
        alt_svc = str(ctx.shared.get("alt_svc") or "")
        if "h3" in alt_svc.lower():
            udp_target = ctx.target.model_copy(update={"transport": "udp"})
            quic = await probe_quic_supported(udp_target, ctx.config)
            if quic.get("supported"):
                findings.append(
                    ctx.make_finding(
                        p, Status.NOT_VULNERABLE,
                        "HTTP/3 QUIC endpoint confirmed via Version Negotiation",
                        tags=["quic-confirmed"],
                        evidence={"alt_svc": alt_svc, "quic": quic},
                    )
                )
            else:
                findings.append(
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        "Alt-Svc advertises HTTP/3 (h3) but UDP QUIC probe did not confirm a listener",
                        severity=Severity.LOW,
                        evidence={"alt_svc": alt_svc, "quic": quic},
                    )
                )
        return findings


@register
class PQCPlugin(CheckPlugin):
    """Post-Quantum hybrid key exchange readiness (X25519MLKEM768 / SecP256r1MLKEM768) & HNDL exposure."""

    id = "pqc"
    title = "Post-Quantum Cryptography (PQC) Readiness"
    category = "posture"
    cves = ()
    cwe = "CWE-327"
    default_severity = Severity.INFO
    passive = False
    tags = ("pqc", "mlkem", "hndl", "inventory")
    references = ("https://csrc.nist.gov/projects/post-quantum-cryptography",)
    remediation = (
        "Enable hybrid post-quantum key exchange (X25519MLKEM768) at CDN/ingress/OpenSSL 3.5+ / BoringSSL terminators.",
        "Prioritize long-lived confidential data against Harvest-Now-Decrypt-Later (HNDL) collection.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        pqc_groups = [4589, 4588, 25497]  # X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00
        flight = await ctx.probe(
            "pqc_hybrid",
            ciphers=TLS13_CIPHERS, hello_version=0x0303, record_version=0x0301,
            groups=[*pqc_groups, 29, 23], key_share_groups=[4589, 29],
            supported_versions=[0x0304], alpn=None,
            heartbeat=False, status_request=False, session_ticket=None, padding_to=None, stop_after_hello=True,
        )
        sh = flight.server_hello
        selected = sh.key_share_group if sh else None
        if selected in pqc_groups:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"Hybrid post-quantum key exchange negotiated: {group_name(selected)}",
                    evidence={"pqc_ready": True, "selected_group": group_name(selected), "group_id": selected},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.VULNERABLE,
                "Classical-only key exchange (ECDHE/RSA) — susceptible to Harvest-Now-Decrypt-Later for long-lived secrets",
                severity=Severity.INFO,
                evidence={
                    "pqc_ready": False,
                    "selected_group": group_name(selected) if selected else ctx.result.tls.ecdhe_curve,
                    "offered_hybrid_groups": [group_name(g) for g in pqc_groups],
                },
            )
        ]


@register
class GmTLSPlugin(CheckPlugin):
    """Chinese National Cryptography GmTLS / TLCP (0x0101, SM2/SM3/SM4) detection & posture."""

    id = "gmtls"
    title = "GmTLS / TLCP (SM2/SM3/SM4) Detection"
    category = "posture"
    cves = ()
    cwe = "CWE-327"
    default_severity = Severity.INFO
    passive = False
    tags = ("gmtls", "sm2", "tlcp")
    remediation = (
        "For GmTLS endpoints, deploy separate SM2 signing and encryption certificates per GM/T 0024.",
        "Patch OpenSSL/Tongsuo against CVE-2021-3711 (SM2 decryption buffer overflow).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        flight = await ctx.probe(
            "gmtls",
            ciphers=GMTLS_CIPHERS or [0xE013, 0xE053, 0xE011],
            hello_version=0x0101, record_version=0x0101,
            groups=[41], sigalgs=[0x0708], alpn=None,
            heartbeat=False, status_request=False, session_ticket=None,
            extended_master_secret=False, sct=False, padding_to=None,
        )
        sh = flight.server_hello
        if sh and (sh.selected_version == 0x0101 or get_cipher(sh.cipher) and "SM" in cipher_name(sh.cipher)):
            if "GMTLS1.1" not in ctx.result.tls.supported_protocols:
                ctx.result.tls.supported_protocols.append("GMTLS1.1")
            dual_cert = len(flight.certificates_der) >= 2
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"GmTLS/TLCP enabled with {cipher_name(sh.cipher)} ({'dual' if dual_cert else 'single'} cert flight)",
                    tags=["gmtls-detected"],
                    evidence={"cipher": cipher_name(sh.cipher), "certificates_in_flight": len(flight.certificates_der), "cve_2021_3711_note": "Verify Tongsuo/OpenSSL >= 1.1.1l for SM2 decryption"},
                )
            ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "GmTLS/TLCP not enabled on endpoint", evidence={"gmtls": False})]


@register
class RDPTLSPlugin(CheckPlugin):
    """RDP TLS & Network Level Authentication (CredSSP/NLA) enforcement."""

    id = "rdp_tls"
    title = "RDP TLS / NLA Enforcement"
    category = "posture"
    cves = ()
    cwe = "CWE-306"
    default_severity = Severity.MEDIUM
    passive = True
    tags = ("rdp", "nla")
    remediation = ("Require Network Level Authentication (NLA) and TLS 1.2+ Security Layer on RDP hosts; disable Standard RDP Security.",)

    def is_applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.starttls == "rdp" or ctx.target.port == 3389 or ctx.target.tags.get("service") == "ms-wbt-server"

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        meta = (ctx.unverified.starttls_meta if ctx.unverified else {}) or ctx.starttls_meta
        if not meta:
            try:
                reader, writer = await open_stream(ctx.target, ctx.config)
                from a2sv.engine.starttls import StartTLSError, negotiate_starttls

                try:
                    meta = await negotiate_starttls(reader, writer, "rdp", ctx.target.server_name, ctx.config.effective_timeout)
                except StartTLSError as exc:
                    return [
                        ctx.make_finding(p, Status.VULNERABLE, str(exc), severity=Severity.HIGH, evidence={"error": str(exc)})
                    ]
                finally:
                    await close_writer(writer)
            except Exception as exc:
                return [ctx.make_finding(p, Status.ERROR, f"RDP negotiation failed: {exc}")]
        nla = bool(meta.get("nla"))
        if not nla:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "RDP TLS enabled without Network Level Authentication (CredSSP/HYBRID)",
                    severity=Severity.MEDIUM,
                    evidence=meta,
                )
            ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "RDP enforces TLS with NLA (CredSSP)", evidence=meta)]
