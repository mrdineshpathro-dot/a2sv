from __future__ import annotations

import asyncio
import hashlib
import struct

from a2sv.models import Finding, Severity, Status
from a2sv.plugins import register
from a2sv.plugins.base import CheckPlugin, ScanContext
from a2sv.transport.ciphers import (
    ANON_CIPHERS,
    MODERN_CIPHERS,
    NULL_CIPHERS,
    STATIC_RSA_CIPHERS,
    cipher_name,
    get_cipher,
)
from a2sv.transport.records import (
    CT_ALERT,
    CT_CHANGE_CIPHER_SPEC,
    CT_HANDSHAKE,
    CT_HEARTBEAT,
    DHEParams,
    RecordError,
    build_client_hello,
    build_sslv2_client_hello,
    make_record,
    parse_sslv2_message,
    read_record,
    read_server_flight,
)
from a2sv.transport.session import close_writer, prepare_plain_stream

SSL3_RSA_CIPHERS = [0x002F, 0x0035, 0x000A, 0x0005, 0x0004, 0x0009, 0xC013, 0xC014, 0xC012, 0xC009, 0xC00A]
EXPORT_RSA_CIPHERS = [0x0008, 0x0006, 0x0003, 0x0060, 0x0061, 0x0062, 0x0064]
EXPORT_DHE_CIPHERS = [0x0014, 0x0011, 0x0063, 0x0065, 0x0017, 0x0019]


@register
class HeartbleedPlugin(CheckPlugin):
    """CVE-2014-0160 — OpenSSL Heartbeat extension out-of-bounds memory read."""

    id = "heartbleed"
    title = "OpenSSL Heartbleed"
    category = "legacy"
    cves = ("CVE-2014-0160",)
    cwe = "CWE-125"
    default_severity = Severity.HIGH
    aliases = ("heart",)
    tags = ("memory-disclosure", "openssl")
    remediation = (
        "Upgrade OpenSSL to 1.0.1g or later (or a supported OpenSSL 3.x release) and restart all TLS services.",
        "Revoke and reissue certificates: private keys may have been exposed from process memory.",
        "Invalidate active sessions/tokens that traversed the vulnerable endpoint.",
    )
    references = ("https://heartbleed.com/",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # Determine best cleartext version <= TLS 1.2 from preflight or direct probes.
        candidate_versions: list[int] = []
        if ctx.flight and ctx.flight.server_hello:
            v = ctx.flight.server_hello.selected_version
            if v in (0x0301, 0x0302, 0x0303):
                candidate_versions.append(v)
        for v in (0x0303, 0x0302, 0x0301):
            if v not in candidate_versions:
                candidate_versions.append(v)

        for ver in candidate_versions:
            hello_ver = ver
            rec_ver = 0x0301 if ver > 0x0301 else ver
            try:
                reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
            except Exception as exc:
                if ver == candidate_versions[0]:
                    return [ctx.make_finding(p, Status.ERROR, f"Connection failed: {exc}", evidence={"error": str(exc)})]
                continue
            try:
                await ctx.throttle()
                pkt, _ = build_client_hello(
                    ciphers=MODERN_CIPHERS + STATIC_RSA_CIPHERS,
                    hello_version=hello_ver,
                    record_version=rec_ver,
                    sni=None if ctx.config.no_sni else ctx.target.server_name,
                    alpn=None,
                    heartbeat=True,
                    status_request=False,
                    session_ticket=None,
                    padding_to=None,
                )
                writer.write(pkt)
                await writer.drain()
                flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
                sh = flight.server_hello
                if not sh:
                    continue
                neg_ver = sh.selected_version
                if not sh.heartbeat_allowed:
                    return [
                        ctx.make_finding(
                            p, Status.NOT_VULNERABLE,
                            f"{sh.version_label} negotiated without Heartbeat extension",
                            evidence={"version": sh.version_label, "cipher": cipher_name(sh.cipher)},
                        )
                    ]
                ctx.result.tls.heartbeat_offered = True
                hb_rec_ver = min(neg_ver, 0x0303)
                # HeartbeatRequest: type=1 (request), payload_length=0x4000 (16384), no payload -> over-read
                hb_payload = struct.pack("!BH", 1, 0x4000) + b"A" * 16
                writer.write(make_record(CT_HEARTBEAT, hb_rec_ver, hb_payload))
                await writer.drain()
                for _ in range(8):
                    try:
                        rec = await read_record(reader, timeout=ctx.config.effective_timeout)
                    except (TimeoutError, asyncio.TimeoutError):
                        return [
                            ctx.make_finding(
                                p, Status.NOT_VULNERABLE,
                                "Server silently discarded oversized Heartbeat request (RFC 6520 compliant)",
                                confidence=0.9,
                                evidence={"version": sh.version_label, "behavior": "rfc6520_discard"},
                            )
                        ]
                    except (asyncio.IncompleteReadError, ConnectionError):
                        return [
                            ctx.make_finding(
                                p, Status.NOT_VULNERABLE,
                                "Server closed connection without returning Heartbeat memory",
                                confidence=0.85,
                                evidence={"version": sh.version_label, "behavior": "eof_without_heartbeat"},
                            )
                        ]
                    if rec.content_type == CT_HEARTBEAT:
                        if len(rec.payload) >= 3:
                            msg_type = rec.payload[0]
                            declared = struct.unpack("!H", rec.payload[1:3])[0]
                            returned_body = rec.payload[3:]
                            leaked = max(0, len(returned_body) - declared)
                            if msg_type == 2 and (len(rec.payload) > 19 and (declared > 16 or leaked > 0 or len(rec.payload) > 3)):
                                leaked_bytes = returned_body[declared:] if declared <= len(returned_body) else returned_body
                                return [
                                    ctx.make_finding(
                                        p, Status.VULNERABLE,
                                        f"Server returned {len(rec.payload)}-byte Heartbeat response to 16-byte probe (memory over-read)",
                                        evidence={
                                            "version": sh.version_label,
                                            "cipher": cipher_name(sh.cipher),
                                            "requested_payload_length": 16384,
                                            "declared_echo_length": declared,
                                            "response_bytes": len(rec.payload),
                                            "leaked_bytes": leaked_bytes or rec.payload,
                                        },
                                    )
                                ]
                        return [
                            ctx.make_finding(
                                p, Status.NOT_VULNERABLE,
                                "Malformed Heartbeat handled without returning extra memory",
                                evidence={"response_bytes": len(rec.payload)},
                            )
                        ]
                    if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
                        desc = rec.payload[1]
                        return [
                            ctx.make_finding(
                                p, Status.NOT_VULNERABLE,
                                f"Server rejected Heartbeat request with TLS alert {desc}",
                                evidence={"version": sh.version_label, "alert_level": rec.payload[0], "alert_description": desc},
                            )
                        ]
            finally:
                await close_writer(writer)
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "TLS 1.0–1.2 Heartbeat handshake not accepted (TLS 1.3-only or unsupported suites)",
                confidence=0.8,
                evidence={"tls13_only": "TLS1.3" in ctx.result.tls.supported_protocols},
            )
        ]


@register
class CCSInjectionPlugin(CheckPlugin):
    """CVE-2014-0224 — OpenSSL accepts ChangeCipherSpec before master key is established."""

    id = "ccs"
    title = "OpenSSL CCS Injection (Early ChangeCipherSpec)"
    category = "legacy"
    cves = ("CVE-2014-0224",)
    cwe = "CWE-325"
    default_severity = Severity.HIGH
    aliases = ("ccsinjection", "early_ccs")
    tags = ("mitm", "openssl")
    remediation = (
        "Upgrade OpenSSL to 0.9.8za / 1.0.0m / 1.0.1h or later (or supported OpenSSL 3.x).",
        "Restart all services linked against the vulnerable OpenSSL library.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # CCS Injection affects OpenSSL clients/servers on TLS 1.0-1.2 (RSA/ECDHE/DHE handshakes).
        try:
            reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
        except Exception as exc:
            return [ctx.make_finding(p, Status.ERROR, f"Connection failed: {exc}", evidence={"error": str(exc)})]
        try:
            await ctx.throttle()
            ciphers = [c for c in (0xC02F, 0xC030, 0x0033, 0x0039, 0x002F, 0x0035)]
            pkt, _ = build_client_hello(
                ciphers=ciphers,
                hello_version=0x0303,
                record_version=0x0301,
                sni=None if ctx.config.no_sni else ctx.target.server_name,
                alpn=None,
                heartbeat=False,
                status_request=False,
                session_ticket=None,
                padding_to=None,
            )
            writer.write(pkt)
            await writer.drain()
            flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
            sh = flight.server_hello
            if not sh or not flight.hello_done:
                if "TLS1.3" in ctx.result.tls.supported_protocols and not sh:
                    return [ctx.make_finding(p, Status.NOT_VULNERABLE, "TLS 1.3-only endpoint (CCS state machine not applicable)")]
                return [ctx.make_finding(p, Status.INCONCLUSIVE, "Incomplete ServerHello flight for CCS probe", confidence=0.5)]
            ver = min(sh.selected_version, 0x0303)
            # 1) Send premature ChangeCipherSpec immediately after ServerHelloDone.
            writer.write(make_record(CT_CHANGE_CIPHER_SPEC, ver, b"\x01"))
            await writer.drain()
            immediate_alert: int | None = None
            closed_early = False
            try:
                rec = await read_record(reader, timeout=1.0)
                if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
                    immediate_alert = rec.payload[1]
            except (TimeoutError, asyncio.TimeoutError):
                pass
            except (asyncio.IncompleteReadError, ConnectionError):
                closed_early = True

            if immediate_alert is not None:
                return [
                    ctx.make_finding(
                        p, Status.NOT_VULNERABLE,
                        f"Server rejected early ChangeCipherSpec with alert {immediate_alert}",
                        evidence={"version": sh.version_label, "cipher": cipher_name(sh.cipher), "early_ccs_alert": immediate_alert},
                    )
                ]
            if closed_early:
                # Middleboxes / patched stacks may drop immediately; send Finished on a second probe to distinguish.
                return [
                    ctx.make_finding(
                        p, Status.NOT_VULNERABLE,
                        "Connection terminated upon early ChangeCipherSpec",
                        confidence=0.85,
                        evidence={"version": sh.version_label, "behavior": "eof_on_early_ccs"},
                    )
                ]

            # 2) Send bogus encrypted Finished — vulnerable stacks switched cipher state and attempt AEAD/CBC decryption.
            bogus_finished = make_record(CT_HANDSHAKE, ver, b"\x14" + b"\x00" * 43)
            writer.write(bogus_finished)
            await writer.drain()
            alerts: list[int] = []
            for _ in range(5):
                try:
                    rec = await read_record(reader, timeout=1.5)
                except (TimeoutError, asyncio.TimeoutError):
                    break
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
                    alerts.append(rec.payload[1])
                    break
            if any(a in (20, 21, 51) for a in alerts):
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        "Server accepted premature ChangeCipherSpec and attempted to decrypt Finished",
                        evidence={"version": sh.version_label, "cipher": cipher_name(sh.cipher), "alerts_after_finished": alerts},
                    )
                ]
            if any(a in (10, 40, 47, 50, 70) for a in alerts):
                return [
                    ctx.make_finding(
                        p, Status.NOT_VULNERABLE,
                        f"Server rejected early CCS handshake sequence with alert {alerts[0]}",
                        evidence={"alerts_after_finished": alerts},
                    )
                ]
            return [
                ctx.make_finding(
                    p, Status.INCONCLUSIVE,
                    "No definitive TLS alert after early CCS probe (possible middlebox filtering)",
                    confidence=0.5,
                    evidence={"alerts_after_finished": alerts},
                )
            ]
        finally:
            await close_writer(writer)


@register
class PoodlePlugin(CheckPlugin):
    """CVE-2014-3566 — SSLv3 protocol enabled (POODLE CBC padding oracle)."""

    id = "poodle"
    title = "SSLv3 POODLE"
    category = "legacy"
    cves = ("CVE-2014-3566",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    tags = ("protocol", "downgrade")
    remediation = (
        "Disable SSLv3 on all server listeners (ssl_protocols TLSv1.2 TLSv1.3).",
        "Support TLS_FALLBACK_SCSV to prevent forced protocol downgrades.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        flight = await ctx.probe(
            "ssl3",
            ciphers=SSL3_RSA_CIPHERS,
            hello_version=0x0300,
            record_version=0x0300,
            groups=[],
            sigalgs=[],
            alpn=None,
            heartbeat=False,
            status_request=False,
            session_ticket=None,
            extended_master_secret=False,
            sct=False,
            padding_to=None,
        )
        sh = flight.server_hello
        if sh and sh.selected_version == 0x0300:
            cs = get_cipher(sh.cipher)
            if "SSLv3" not in ctx.result.tls.supported_protocols:
                ctx.result.tls.supported_protocols.append("SSLv3")
            cbc = bool(cs.cbc) if cs else False
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"SSLv3 accepted with {cipher_name(sh.cipher)} ({'CBC' if cbc else 'non-CBC'})",
                    severity=Severity.MEDIUM if cbc else Severity.LOW,
                    confidence=1.0 if cbc else 0.85,
                    evidence={"cipher": cipher_name(sh.cipher), "cbc": cbc, "protocol": "SSLv3"},
                )
            ]
        alert = str(flight.fatal_alert) if flight.fatal_alert else None
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "SSLv3 handshake rejected",
                evidence={"alert": alert},
            )
        ]


@register
class FreakPlugin(CheckPlugin):
    """CVE-2015-0204 — RSA_EXPORT cipher suites accepted (512-bit factorable key exchange)."""

    id = "freak"
    title = "OpenSSL FREAK (RSA_EXPORT)"
    category = "legacy"
    cves = ("CVE-2015-0204",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    tags = ("export-crypto", "downgrade")
    remediation = (
        "Disable all EXPORT cipher suites on the server.",
        "Upgrade OpenSSL (client-side CVE-2015-0204 allowed export downgrade even when not offered).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        flight = await ctx.probe(
            "export_rsa",
            ciphers=EXPORT_RSA_CIPHERS,
            hello_version=0x0303,
            record_version=0x0301,
            alpn=None,
            heartbeat=False,
            status_request=False,
            session_ticket=None,
            padding_to=None,
        )
        sh = flight.server_hello
        if sh:
            cs = get_cipher(sh.cipher)
            if cs and cs.export:
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        f"Server negotiated export-grade {cs.name} ({cs.bits}-bit)",
                        evidence={"cipher": cs.name, "bits": cs.bits, "version": sh.version_label},
                    )
                ]
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"Server did not select EXPORT cipher ({cipher_name(sh.cipher)})",
                    evidence={"selected": cipher_name(sh.cipher)},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "EXPORT_RSA cipher offer rejected",
                evidence={"alert": str(flight.fatal_alert) if flight.fatal_alert else None},
            )
        ]


@register
class LogjamPlugin(CheckPlugin):
    """CVE-2015-4000 — Weak / export Diffie-Hellman ephemeral parameters."""

    id = "logjam"
    title = "OpenSSL LOGJAM (Weak DHE)"
    category = "legacy"
    cves = ("CVE-2015-4000",)
    cwe = "CWE-326"
    default_severity = Severity.MEDIUM
    tags = ("key-exchange", "dh")
    remediation = (
        "Disable DHE_EXPORT suites and use ECDHE or DHE with at least 2048-bit primes (RFC 7919 ffdhe2048+).",
        "Generate unique DH parameters (openssl dhparam 2048) or prefer ECDHE X25519/P-256.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        flight = await ctx.probe(
            "dhe",
            ciphers=[0x0033, 0x0039, 0x0067, 0x006B, 0x009E, 0x009F, 0x0016, *EXPORT_DHE_CIPHERS[:2], 0xC02F, 0x002F],
            hello_version=0x0303,
            record_version=0x0301,
            alpn=None,
            heartbeat=False,
            status_request=False,
            session_ticket=None,
            padding_to=None,
        )
        sh = flight.server_hello
        if not sh:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "No DHE handshake negotiated",
                    confidence=0.8,
                    evidence={"alert": str(flight.fatal_alert) if flight.fatal_alert else None},
                )
            ]
        cs = get_cipher(sh.cipher)
        if not cs or "DHE" not in cs.kex or "ECDHE" in cs.kex:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"Server selected {cipher_name(sh.cipher)} (not finite-field DHE)",
                    evidence={"cipher": cipher_name(sh.cipher)},
                )
            ]
        ske = flight.server_key_exchange
        bits = ske.bits if isinstance(ske, DHEParams) else None
        if bits:
            ctx.result.tls.dh_bits = bits
            ctx.result.tls.dh_group = f"custom-{bits}"
            if isinstance(ske, DHEParams):
                ys_hash = hashlib.sha256(ske.ys).hexdigest()
                if ys_hash not in ctx.result.tls.dh_public_keys:
                    ctx.result.tls.dh_public_keys.append(ys_hash)
        if cs.export or (bits is not None and bits <= 768):
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Export/trivial DHE negotiated: {cs.name} with {bits or 'export'}-bit prime",
                    severity=Severity.HIGH,
                    evidence={"cipher": cs.name, "dh_bits": bits, "export": cs.export},
                )
            ]
        if bits is not None and bits < 2048:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"DHE prime is {bits} bits (<2048-bit Logjam precomputation threshold)",
                    severity=Severity.MEDIUM,
                    evidence={"cipher": cs.name, "dh_bits": bits, "export": False},
                )
            ]
        if bits is not None:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"DHE prime strength adequate ({bits} bits)",
                    evidence={"cipher": cs.name, "dh_bits": bits},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.INCONCLUSIVE,
                f"Negotiated {cs.name} but could not parse DH prime size",
                confidence=0.5,
                evidence={"cipher": cs.name},
            )
        ]


@register
class DrownPlugin(CheckPlugin):
    """CVE-2016-0800 — SSLv2 enabled (DROWN cross-protocol Bleichenbacher attack)."""

    id = "drown"
    title = "SSLv2 DROWN"
    category = "legacy"
    cves = ("CVE-2016-0800",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    tags = ("sslv2", "cross-protocol")
    remediation = (
        "Disable SSLv2 on every server sharing this RSA key/certificate (including SMTP/IMAP/POP services).",
        "Rotate RSA private keys if SSLv2 private-key exposure via special DROWN (CVE-2016-0703) is suspected.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        if ctx.target.transport.value == "udp":
            return [ctx.make_finding(p, Status.SKIPPED, "SSLv2 is TCP-only")]
        try:
            reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
        except Exception as exc:
            return [ctx.make_finding(p, Status.ERROR, f"Connection failed: {exc}", evidence={"error": str(exc)})]
        try:
            await ctx.throttle()
            writer.write(build_sslv2_client_hello())
            await writer.drain()
            try:
                data = await asyncio.wait_for(reader.read(8192), timeout=ctx.config.effective_timeout)
            except (TimeoutError, asyncio.TimeoutError):
                data = b""
            if not data:
                return [ctx.make_finding(p, Status.NOT_VULNERABLE, "SSLv2 ClientHello rejected / no response")]
            try:
                sh = parse_sslv2_message(data)
            except RecordError:
                sh = None
            if sh is None:
                return [ctx.make_finding(p, Status.NOT_VULNERABLE, "Server does not speak SSLv2")]
            if "SSLv2" not in ctx.result.tls.supported_protocols:
                ctx.result.tls.supported_protocols.insert(0, "SSLv2")
            same_cert = False
            v2_fp = None
            if sh.certificate_der:
                from a2sv.transport.session import parse_certificate_der

                try:
                    v2_cert = parse_certificate_der(sh.certificate_der, include_pem=False)
                    v2_fp = v2_cert.sha256_fingerprint
                    leaf = ctx.result.leaf_certificate
                    same_cert = bool(leaf and leaf.sha256_fingerprint == v2_fp)
                    ctx.shared.setdefault("sslv2_spkis", set()).add(v2_cert.spki_sha256)
                except Exception:
                    pass
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"SSLv2 accepted ({len(sh.cipher_specs)} cipher kinds){' — same certificate as TLS' if same_cert else ''}",
                    severity=Severity.MEDIUM if same_cert else Severity.HIGH,
                    evidence={
                        "sslv2_ciphers": sh.cipher_specs,
                        "same_certificate_as_tls": same_cert,
                        "sslv2_cert_sha256": v2_fp,
                    },
                )
            ]
        finally:
            await close_writer(writer)


@register
class CrimePlugin(CheckPlugin):
    """CVE-2012-4929 — TLS-level DEFLATE compression or SPDY/3.x header compression."""

    id = "crime"
    title = "CRIME (TLS / SPDY Compression)"
    category = "legacy"
    cves = ("CVE-2012-4929",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    tags = ("compression",)
    passive = False
    remediation = (
        "Disable TLS-level DEFLATE compression (SSLCompression off / OpenSSL OP_NO_COMPRESSION).",
        "Disable SPDY/3.x; use HTTP/2 (HPACK QPACK mitigations) or HTTP/3.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # 1) Offer DEFLATE (1) + null (0) in TLS 1.2 ClientHello.
        flight = await ctx.probe(
            "deflate",
            ciphers=MODERN_CIPHERS + STATIC_RSA_CIPHERS,
            hello_version=0x0303,
            record_version=0x0301,
            compression=[1, 0],
            alpn=["spdy/3", "spdy/3.1", "h2", "http/1.1"],
            extra_extensions={0x3374: b""},  # NPN (Next Protocol Negotiation)
            heartbeat=False,
            status_request=False,
            session_ticket=None,
            padding_to=None,
        )
        sh = flight.server_hello
        if not sh:
            return [
                ctx.make_finding(
                    p, Status.INCONCLUSIVE if not ctx.flight else Status.NOT_VULNERABLE,
                    "Could not complete compression probe handshake" if not ctx.flight else "Preflight negotiated without compression",
                    confidence=0.7,
                )
            ]
        methods = ["null" if sh.compression == 0 else ("deflate" if sh.compression == 1 else str(sh.compression))]
        ctx.result.tls.compression_methods = list(dict.fromkeys([*ctx.result.tls.compression_methods, *methods]))
        npn_raw = sh.extensions.get(0x3374)
        npn_protos: list[str] = []
        if npn_raw:
            off = 0
            while off < len(npn_raw):
                ln = npn_raw[off]
                npn_protos.append(npn_raw[off + 1 : off + 1 + ln].decode("ascii", "replace"))
                off += 1 + ln
        advertised = list(dict.fromkeys([*ctx.result.tls.alpn_advertised, *npn_protos]))
        ctx.result.tls.alpn_advertised = advertised
        spdy = [x for x in [sh.alpn, *npn_protos] if x and x.startswith("spdy/") and x != "spdy/4"]
        if sh.compression != 0 or spdy:
            reasons = []
            if sh.compression != 0:
                reasons.append(f"TLS compression method {sh.compression} (DEFLATE) selected")
            if spdy:
                reasons.append(f"SPDY compression protocols advertised: {', '.join(spdy)}")
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "; ".join(reasons),
                    evidence={"compression_method": sh.compression, "spdy_protocols": spdy, "alpn": sh.alpn},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "TLS null compression only; no SPDY <4 advertised",
                evidence={"compression_method": sh.compression, "alpn": sh.alpn, "npn": npn_protos},
            )
        ]


@register
class AnonymousCipherPlugin(CheckPlugin):
    """CVE-2007-1858 — Anonymous (aNULL) or NULL-encryption (eNULL) cipher suites."""

    id = "anonymous"
    title = "Anonymous / NULL Cipher Suites"
    category = "legacy"
    cves = ("CVE-2007-1858",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    aliases = ("anon", "null_cipher")
    tags = ("cipher", "authentication")
    remediation = (
        "Disable aNULL and eNULL cipher suites (append '!aNULL:!eNULL' to server cipher list).",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        anon_offer = ANON_CIPHERS
        flight = await ctx.probe(
            "anon_null",
            ciphers=anon_offer + NULL_CIPHERS,
            hello_version=0x0303,
            record_version=0x0301,
            alpn=None,
            heartbeat=False,
            status_request=False,
            session_ticket=None,
            padding_to=None,
        )
        sh = flight.server_hello
        if sh:
            cs = get_cipher(sh.cipher)
            if cs and (cs.anon or cs.null):
                sev = Severity.HIGH if cs.null else Severity.MEDIUM
                kind = "unencrypted NULL (eNULL)" if cs.null else "unauthenticated anonymous (aNULL)"
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        f"Server accepted {kind} suite {cs.name}",
                        severity=sev,
                        evidence={"cipher": cs.name, "kind": "eNULL" if cs.null else "aNULL", "version": sh.version_label},
                    )
                ]
            # Handshake succeeded with an unexpected non-anon cipher -> not vulnerable to anon offer.
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    f"Server did not select aNULL/eNULL (selected {cipher_name(sh.cipher)})",
                    evidence={"selected": cipher_name(sh.cipher)},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "Anonymous/NULL cipher offer rejected by server",
                evidence={"alert": str(flight.fatal_alert) if flight.fatal_alert else None},
            )
        ]
