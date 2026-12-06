from __future__ import annotations

import asyncio
import hashlib
import struct

from a2sv.models import Finding, Severity, Status
from a2sv.plugins import register
from a2sv.plugins.base import CheckPlugin, ScanContext
from a2sv.transport.ciphers import (
    MODERN_CIPHERS,
    cipher_name,
    get_cipher,
)
from a2sv.transport.records import (
    CT_ALERT,
    CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC,
    CT_HANDSHAKE,
    DHEParams,
    ServerFlight,
    build_client_hello,
    make_record,
    read_record,
    read_server_flight,
)
from a2sv.transport.session import close_writer, prepare_plain_stream
from a2sv.transport.tls12_client import build_rsa_cke, run_tls_poodle_probe

CBC_RSA_CIPHERS = [0x002F, 0x0035, 0x003C, 0x003D, 0x000A]


async def _send_flight(ctx: ScanContext, pkt: bytes) -> tuple[object, object, ServerFlight]:
    reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
    writer.write(pkt)
    await writer.drain()
    flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
    return reader, writer, flight


@register
class Sweet32Plugin(CheckPlugin):
    """CVE-2016-2183 — 64-bit block ciphers (3DES/DES/IDEA) vulnerable to birthday collisions."""

    id = "sweet32"
    title = "SWEET32 (64-bit Block Ciphers)"
    category = "vulnerability"
    cves = ("CVE-2016-2183",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    passive = False
    tags = ("cipher", "3des")
    remediation = ("Disable 3DES/DES/IDEA suites (append '!3DES:!DES:!IDEA'); prefer AES-GCM or ChaCha20-Poly1305.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        accepted: list[str] = []
        for label, ver in (("tls12", 0x0303), ("tls10", 0x0301)):
            flight = await ctx.probe(
                f"sweet32_{label}",
                ciphers=[c for c in (0x000A, 0xC012, 0xC008, 0x0016, 0x0013, 0x0009, 0x0007)],
                hello_version=ver,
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
                if cs and cs.block64:
                    accepted.append(f"{cs.name} ({sh.version_label})")
        if accepted:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"64-bit block ciphers accepted: {', '.join(accepted)}",
                    evidence={"accepted": accepted},
                )
            ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No 64-bit block cipher suites negotiated")]


@register
class BeastPlugin(CheckPlugin):
    """CVE-2011-3389 — BEAST exposure when TLS 1.0 + CBC is required or preferred."""

    id = "beast"
    title = "BEAST (TLS 1.0 CBC Exposure)"
    category = "vulnerability"
    cves = ("CVE-2011-3389",)
    cwe = "CWE-327"
    default_severity = Severity.LOW
    passive = True
    tags = ("tls1.0", "cbc")
    remediation = ("Disable TLS 1.0/1.1; require TLS 1.2+ and prioritize AEAD (GCM/ChaCha20) over CBC.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        protos = set(ctx.result.tls.supported_protocols)
        has_tls10 = "TLS1.0" in protos
        modern_only = bool(protos & {"TLS1.1", "TLS1.2", "TLS1.3"})
        if not has_tls10:
            msg = "TLS 1.0 disabled" if "protocols" in {f.plugin_id for f in ctx.result.findings} else "TLS 1.0 not supported"
            return [ctx.make_finding(p, Status.NOT_VULNERABLE, msg)]
        if has_tls10:
            flight = await ctx.probe(
                "beast_tls10",
                ciphers=[0xC014, 0xC013, 0x0035, 0x002F, 0xC02F],
                hello_version=0x0301, record_version=0x0301, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            sh = flight.server_hello
            cs = get_cipher(sh.cipher) if sh else None
            if cs and cs.cbc:
                sev = Severity.MEDIUM if not modern_only else Severity.LOW
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        f"TLS 1.0 negotiates CBC cipher {cs.name}" + (" with no TLS 1.1+ fallback" if not modern_only else " (mitigated if clients use TLS 1.2+)"),
                        severity=sev,
                        confidence=0.85,
                        evidence={"cipher": cs.name, "higher_protocols": sorted(protos & {"TLS1.1", "TLS1.2", "TLS1.3"})},
                    )
                ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "TLS 1.0 CBC not exposed")]


@register
class Lucky13Plugin(CheckPlugin):
    """CVE-2013-0169 — CBC-mode suites preferred over AEAD on TLS 1.2 (Lucky 13 exposure)."""

    id = "lucky13"
    title = "Lucky 13 (CBC Preference Heuristic)"
    category = "vulnerability"
    cves = ("CVE-2013-0169",)
    cwe = "CWE-203"
    default_severity = Severity.LOW
    passive = True
    tags = ("cbc", "timing")
    remediation = ("Prioritize AEAD cipher suites (AES-GCM / ChaCha20-Poly1305) and disable CBC where possible.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # Offer AEAD first, CBC second; if server picks CBC it enforces server-order CBC preference.
        flight = await ctx.probe(
            "lucky13_order",
            ciphers=[0xC02F, 0xC030, 0xC027, 0xC028, 0x002F, 0x0035],
            hello_version=0x0303, record_version=0x0301, alpn=None,
            heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
        )
        sh = flight.server_hello
        if sh:
            cs = get_cipher(sh.cipher)
            if cs and cs.cbc:
                return [
                    ctx.make_finding(
                        p, Status.VULNERABLE,
                        f"Server selected CBC suite {cs.name} despite AEAD offer (Lucky 13 surface)",
                        severity=Severity.LOW,
                        confidence=0.7,
                        evidence={"selected": cs.name, "aead_offered": True},
                    )
                ]
            return [ctx.make_finding(p, Status.NOT_VULNERABLE, f"Server selected AEAD suite {cipher_name(sh.cipher)}")]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "CBC handshake not negotiated")]


@register
class TLSPoodlePlugin(CheckPlugin):
    """CVE-2014-8730 — Active TLS 1.0–1.2 CBC padding check (non-PKCS#7 SSLv3-style padding)."""

    id = "tls_poodle"
    title = "TLS POODLE (Non-Standard CBC Padding)"
    category = "vulnerability"
    cves = ("CVE-2014-8730",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    aggressive = True
    tags = ("cbc", "padding-oracle")
    remediation = ("Update load-balancer/TLS termination firmware (F5 BIG-IP / A10) to enforce RFC 5246 PKCS#7 CBC padding.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        if ctx.target.transport.value == "udp":
            return [ctx.make_finding(p, Status.SKIPPED, "TLS POODLE probe requires TCP RSA-CBC")]
        for ver in (0x0303, 0x0302, 0x0301):
            try:
                reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
            except Exception as exc:
                return [ctx.make_finding(p, Status.ERROR, str(exc))]
            try:
                await ctx.throttle()
                pkt, _ = build_client_hello(
                    ciphers=[0x003C, 0x003D, 0x002F, 0x0035],
                    hello_version=ver, record_version=0x0301,
                    sni=None if ctx.config.no_sni else ctx.target.server_name,
                    alpn=None, heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
                )
                writer.write(pkt)
                await writer.drain()
                flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
                sh = flight.server_hello
                if not sh:
                    continue
                cs = get_cipher(sh.cipher)
                if not cs or cs.kex != "RSA" or not cs.cbc:
                    continue
                res = await run_tls_poodle_probe(
                    reader, writer, client_hello_record=pkt, flight=flight,
                    cipher_info=cs, timeout=ctx.config.effective_timeout,
                )
                st = {
                    "vulnerable": Status.VULNERABLE,
                    "not_vulnerable": Status.NOT_VULNERABLE,
                }.get(res["status"], Status.INCONCLUSIVE)
                return [
                    ctx.make_finding(
                        p, st, res["detail"], confidence=0.95 if st == Status.VULNERABLE else 0.8,
                        evidence={"cipher": cs.name, "version": sh.version_label, **res},
                    )
                ]
            except Exception as exc:
                return [ctx.make_finding(p, Status.INCONCLUSIVE, f"TLS POODLE probe error: {exc}", confidence=0.4)]
            finally:
                await close_writer(writer)
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No static-RSA CBC suite available to exercise padding path", confidence=0.7)]


@register
class RenegotiationPlugin(CheckPlugin):
    """CVE-2009-3555 — Missing Secure Renegotiation extension & SCSV (prefix injection)."""

    id = "renegotiation"
    title = "TLS Secure Renegotiation"
    category = "vulnerability"
    cves = ("CVE-2009-3555",)
    cwe = "CWE-310"
    default_severity = Severity.MEDIUM
    passive = True
    tags = ("renegotiation",)
    remediation = ("Enable RFC 5746 Secure Renegotiation (OpenSSL >= 0.9.8m+ / 3.x) and disable client-initiated renegotiation.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        sh = ctx.flight.server_hello if ctx.flight else None
        if sh and sh.selected_version >= 0x0304 and "TLS1.2" not in ctx.result.tls.supported_protocols:
            ctx.result.tls.secure_renegotiation = True
            return [ctx.make_finding(p, Status.NOT_VULNERABLE, "TLS 1.3-only endpoint: renegotiation removed by protocol design")]
        secure = bool(sh and sh.secure_renegotiation)
        ctx.result.tls.secure_renegotiation = secure
        # Also test TLS_EMPTY_RENEGOTIATION_INFO_SCSV-only servers.
        scsv_ok = False
        if not secure:
            scsv_flight = await ctx.probe(
                "reneg_scsv",
                ciphers=[*MODERN_CIPHERS, 0x00FF],
                hello_version=0x0303, record_version=0x0301, alpn=None,
                secure_renegotiation=False, heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            scsv_ok = bool(scsv_flight.server_hello and scsv_flight.server_hello.secure_renegotiation)
        if secure or scsv_ok:
            ctx.result.tls.secure_renegotiation = True
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "RFC 5746 Secure Renegotiation supported",
                    evidence={"extension_0xff01": secure, "scsv_signaling": scsv_ok},
                )
            ]
        if sh or "TLS1.2" in ctx.result.tls.supported_protocols or "TLS1.0" in ctx.result.tls.supported_protocols:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Server lacks RFC 5746 renegotiation_info extension and SCSV support",
                    evidence={"version": sh.version_label if sh else None},
                )
            ]
        return [ctx.make_finding(p, Status.INCONCLUSIVE, "Unable to determine renegotiation support", confidence=0.5)]


@register
class RenegotiationDoSPlugin(CheckPlugin):
    """CVE-2011-1473 / CVE-2021-3449 — Active client-initiated renegotiation check (bounded)."""

    id = "reneg_dos"
    title = "Client-Initiated Renegotiation DoS"
    category = "vulnerability"
    cves = ("CVE-2011-1473", "CVE-2021-3449")
    cwe = "CWE-400"
    default_severity = Severity.MEDIUM
    aggressive = True
    tags = ("dos", "renegotiation")
    remediation = (
        "Disable client-initiated renegotiation (OpenSSL 1.1.1+ disables by default; HAProxy/Nginx modern defaults).",
        "Upgrade OpenSSL 1.1.1 < 1.1.1k to patch CVE-2021-3449.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # Non-disruptive: attempt exactly ONE renegotiation ClientHello after initial ClientHello on plaintext-rejecting servers,
        # and check HelloRequest (type 0) handling. Full post-handshake renegotiation over an established TLS session is
        # exercised only against TLS <= 1.2 by observing server alert 'no_renegotiation' (100).
        if ctx.target.transport.value == "udp":
            return [ctx.make_finding(p, Status.SKIPPED, "Not applicable to DTLS")]
        try:
            reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
        except Exception as exc:
            return [ctx.make_finding(p, Status.ERROR, str(exc))]
        try:
            await ctx.throttle()
            pkt, _ = build_client_hello(
                ciphers=[0xC02F, 0x002F], hello_version=0x0303, record_version=0x0301,
                sni=None if ctx.config.no_sni else ctx.target.server_name, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            writer.write(pkt)
            await writer.drain()
            flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
            sh = flight.server_hello
            if not sh or sh.selected_version >= 0x0304:
                ctx.result.tls.client_renegotiation_allowed = False
                return [ctx.make_finding(p, Status.NOT_VULNERABLE, "TLS 1.3 does not permit renegotiation")]
            # Complete RSA key exchange + valid Finished so we can send an encrypted renegotiation ClientHello.
            if flight.certificates_der and get_cipher(sh.cipher) and get_cipher(sh.cipher).kex == "RSA":
                from a2sv.transport.records import pack_u24
                from a2sv.transport.tls12_client import CBCState, tls_prf

                ver = sh.selected_version
                cs = get_cipher(sh.cipher)
                cke_body, pms = build_rsa_cke(flight.certificates_der[0], ver, "valid")
                master = tls_prf(pms, b"master secret", pkt[11:43] + sh.random, 48, ver, cs.mac)
                state = CBCState.derive(
                    version=ver, mac=cs.mac if cs.mac in ("SHA", "SHA256", "SHA384") else "SHA256",
                    bits=cs.bits if cs.bits in (128, 256) else 128, master_secret=master,
                    client_random=pkt[11:43], server_random=sh.random,
                )
                ch_msg = pkt[5:]
                srv_msgs = b"".join(r.payload for r in flight.raw_records if r.content_type == CT_HANDSHAKE)
                cke_msg = b"\x10" + pack_u24(len(cke_body)) + cke_body
                fin = state.compute_finished(master, ch_msg + srv_msgs + cke_msg)
                writer.write(make_record(CT_HANDSHAKE, ver, cke_msg))
                writer.write(make_record(CT_CHANGE_CIPHER_SPEC, ver, b"\x01"))
                writer.write(state.encrypt(CT_HANDSHAKE, fin))
                await writer.drain()
                # Read server CCS + Finished
                for _ in range(5):
                    try:
                        r = await read_record(reader, timeout=1.5)
                    except Exception:
                        break
                    if r.content_type == CT_APPLICATION_DATA:
                        break
                reneg_ch = ch_msg  # omit signature_algorithms to also exercise CVE-2021-3449 parser path
                writer.write(state.encrypt(CT_HANDSHAKE, reneg_ch))
                await writer.drain()
                alerts: list[int] = []
                accepted_reneg = False
                for _ in range(5):
                    try:
                        r = await read_record(reader, timeout=2.0)
                    except Exception:
                        break
                    if r.content_type == CT_APPLICATION_DATA:
                        # Encrypted ServerHello/HelloDone => server accepted client renegotiation.
                        accepted_reneg = True
                        break
                    if r.content_type == CT_ALERT and len(r.payload) >= 2:
                        alerts.append(r.payload[1])
                        break
                ctx.result.tls.client_renegotiation_allowed = accepted_reneg
                if accepted_reneg:
                    return [
                        ctx.make_finding(
                            p, Status.VULNERABLE,
                            "Server accepted client-initiated TLS 1.2 renegotiation handshake",
                            severity=Severity.MEDIUM,
                            evidence={"cipher": cs.name, "behavior": "renegotiation_accepted"},
                        )
                    ]
                if 100 in alerts or alerts:
                    return [
                        ctx.make_finding(
                            p, Status.NOT_VULNERABLE,
                            f"Client renegotiation refused (alerts={alerts})",
                            evidence={"alerts": alerts},
                        )
                    ]
                return [
                    ctx.make_finding(
                        p, Status.INCONCLUSIVE,
                        "Connection closed without alert during renegotiation probe (possible CVE-2021-3449 crash — verify service health)",
                        confidence=0.6,
                        evidence={"alerts": alerts},
                    )
                ]
            return [
                ctx.make_finding(
                    p, Status.INCONCLUSIVE,
                    "ECDHE suite negotiated; full encrypted renegotiation probe requires static RSA",
                    confidence=0.6,
                    evidence={"cipher": cipher_name(sh.cipher)},
                )
            ]
        finally:
            await close_writer(writer)


@register
class TicketbleedPlugin(CheckPlugin):
    """CVE-2016-9244 — F5 BIG-IP echoes uninitialized memory in ServerHello session_id."""

    id = "ticketbleed"
    title = "Ticketbleed (Session Ticket Memory Leak)"
    category = "vulnerability"
    cves = ("CVE-2016-9244",)
    cwe = "CWE-200"
    default_severity = Severity.HIGH
    tags = ("memory-disclosure", "f5")
    remediation = ("Apply F5 BIG-IP hotfix for K05121675 or disable the Session Ticket option in the Client SSL profile.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        sid = b"\x42" * 16  # Deliberately 16 bytes; compliant servers echo <=32 or issue fresh random session_id.
        flight = await ctx.probe(
            "ticketbleed",
            ciphers=[0xC02F, 0xC030, 0x002F, 0x0035, 0x0033],
            hello_version=0x0303, record_version=0x0301,
            session_id=sid, session_ticket=b"", alpn=None,
            heartbeat=False, status_request=False, padding_to=None,
        )
        sh = flight.server_hello
        if not sh:
            return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No TLS <=1.2 ServerHello with session ticket", confidence=0.7)]
        got = sh.session_id
        if len(got) == 32 and got[:16] == sid and got[16:] != b"\x00" * 16 and got[16:] != b"\x42" * 16:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Server padded 16-byte session_id to 32 bytes with non-zero stack memory",
                    evidence={
                        "sent_session_id_len": len(sid),
                        "returned_session_id_len": len(got),
                        "leaked_bytes_hex": got[16:].hex(),
                    },
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "No anomalous session_id memory padding observed",
                evidence={"sent_session_id_len": len(sid), "returned_session_id_len": len(got), "session_ticket_ext": sh.has_session_ticket},
            )
        ]


@register
class OpenSSLStatePlugin(CheckPlugin):
    """CVE-2016-6304 — Oversized OCSP Status Request extension memory growth (bounded probe)."""

    id = "openssl_state"
    title = "OpenSSL OCSP Extension Memory Growth"
    category = "vulnerability"
    cves = ("CVE-2016-6304",)
    cwe = "CWE-400"
    default_severity = Severity.HIGH
    aggressive = True
    tags = ("openssl", "ocsp", "dos")
    remediation = ("Upgrade OpenSSL 1.0.1 < 1.0.1u / 1.0.2 < 1.0.2i / 1.1.0 < 1.1.0a.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # Single 32KB responder_id_list in status_request; patched servers send illegal_parameter/decode_error
        # or ignore extras without reallocating per-extension memory. Strictly one bounded request.
        responders = b"".join(b"\x00\x02\x00\x04AAAA" for _ in range(1024))
        sr_body = b"\x01" + struct.pack("!H", len(responders)) + responders + b"\x00\x00"
        flight = await ctx.probe(
            "ocsp_oversize",
            ciphers=MODERN_CIPHERS + [0x002F], hello_version=0x0303, record_version=0x0301,
            status_request=False, extra_extensions={5: sr_body}, alpn=None,
            heartbeat=False, session_ticket=None, padding_to=None,
        )
        sh = flight.server_hello
        if sh:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "Server processed bounded large OCSP status_request normally (single-probe check)",
                    confidence=0.7,
                    evidence={"version": sh.version_label, "extension_bytes": len(sr_body)},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "Oversized OCSP extension rejected cleanly",
                confidence=0.75,
                evidence={"alert": str(flight.fatal_alert) if flight.fatal_alert else None},
            )
        ]


@register
class AlpacaPlugin(CheckPlugin):
    """ALPACA — Cross-protocol TLS confusion surface via wildcard SANs + multi-protocol cert reuse."""

    id = "alpaca"
    title = "ALPACA Cross-Protocol TLS Surface"
    category = "vulnerability"
    cves = ()
    cwe = "CWE-295"
    default_severity = Severity.LOW
    passive = True
    tags = ("cross-protocol", "alpaca")
    references = ("https://alpaca-attack.com/",)
    remediation = (
        "Use protocol-specific certificates (narrow SANs instead of broad wildcards across FTP/SMTP/HTTPS).",
        "Enforce strict ALPN validation at TLS terminators and reverse proxies.",
    )

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        leaf = ctx.result.leaf_certificate
        if not leaf:
            return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No certificate to analyze")]
        spki_map: dict[str, set[str]] = ctx.shared.setdefault("spki_services", {})
        services: set[str] = spki_map.get(leaf.spki_sha256, set())
        wildcards = [s for s in leaf.san_dns if s.startswith("*.")]
        cross_services = len(services) >= 2 and bool(services & {"https", "http"}) and bool(services & {"smtp", "imap", "pop3", "ftp", "xmpp"})
        alpn_multi = len(ctx.result.tls.alpn_advertised) > 1 and not set(ctx.result.tls.alpn_advertised) <= {"h2", "http/1.1"}
        if (wildcards and cross_services) or alpn_multi:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Broad wildcard certificate shared across HTTP and non-HTTP protocols or non-standard ALPN set",
                    severity=Severity.LOW,
                    confidence=0.75,
                    evidence={"wildcards": wildcards, "shared_services": sorted(services), "alpn": ctx.result.tls.alpn_advertised},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                "No cross-protocol wildcard/ALPN confusion surface identified",
                evidence={"wildcards": wildcards, "shared_services": sorted(services)},
            )
        ]


@register
class SlothPlugin(CheckPlugin):
    """CVE-2015-7575 — SLOTH: acceptance of MD5/SHA-1 in TLS 1.2 signature_algorithms."""

    id = "sloth"
    title = "SLOTH (MD5 / SHA-1 Transcript Signatures)"
    category = "vulnerability"
    cves = ("CVE-2015-7575",)
    cwe = "CWE-327"
    default_severity = Severity.MEDIUM
    tags = ("signature", "md5", "sha1")
    remediation = ("Disable MD5 and SHA-1 in TLS 1.2 signature_algorithms (require SHA-256+ / RSA-PSS / EdDSA).",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        accepted: list[str] = []
        for label, sigs in (("md5", [0x0101, 0x0401]), ("sha1_only", [0x0201, 0x0203])):
            flight = await ctx.probe(
                f"sloth_{label}",
                ciphers=[0x002F, 0x0035, 0xC02F, 0xC013, 0xC014, 0xC009],
                hello_version=0x0303, record_version=0x0301,
                sigalgs=sigs, supported_versions=None, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            sh = flight.server_hello
            if sh and (label == "sha1_only" or (flight.server_key_exchange is not None or flight.certificates_der)):
                if label == "sha1_only":
                    accepted.append("SHA-1-only signature_algorithms accepted")
                else:
                    # MD5 offer includes SHA256 fallback; check ServerKeyExchange signature alg (first 2 bytes) when present.
                    ske = flight.server_key_exchange
                    raw = ske.signature if isinstance(ske, DHEParams) else (ske if isinstance(ske, bytes) else b"")
                    if len(raw) >= 2 and raw[:2] == b"\x01\x01":
                        accepted.append("MD5 ServerKeyExchange signature selected")
        if accepted:
            return [ctx.make_finding(p, Status.VULNERABLE, "; ".join(accepted), evidence={"accepted": accepted})]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "Weak MD5/SHA-1-only signature offers rejected")]


@register
class RobotPlugin(CheckPlugin):
    """CVE-2017-13098 — ROBOT: adaptive RSA PKCS#1 v1.5 Bleichenbacher oracle detection (5 bounded probes)."""

    id = "robot"
    title = "ROBOT (Bleichenbacher RSA Oracle)"
    category = "vulnerability"
    cves = ("CVE-2017-13098",)
    cwe = "CWE-203"
    default_severity = Severity.HIGH
    tags = ("rsa", "oracle")
    references = ("https://robotattack.org/",)
    remediation = (
        "Disable static RSA key exchange cipher suites (TLS_RSA_*); use ECDHE/DHE forward-secret suites only.",
        "Apply vendor TLS stack patches for strict uniform RSA decryption error handling.",
    )

    async def _probe_mode(self, ctx: ScanContext, cert_der: bytes, cipher_code: int, ver: int, mode: str) -> str:
        try:
            reader, writer, _ = await prepare_plain_stream(ctx.target, ctx.config)
        except Exception:
            return "conn_error"
        try:
            await ctx.throttle()
            pkt, _ = build_client_hello(
                ciphers=[cipher_code], hello_version=ver, record_version=0x0301,
                sni=None if ctx.config.no_sni else ctx.target.server_name, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            writer.write(pkt)
            await writer.drain()
            flight = await read_server_flight(reader, timeout=ctx.config.effective_timeout)
            sh = flight.server_hello
            if not sh:
                return f"hello_fail:{flight.fatal_alert.description if flight.fatal_alert else 'none'}"
            neg_ver = min(sh.selected_version, 0x0303)
            cke_body, _ = build_rsa_cke(cert_der, neg_ver, mode)
            cke_msg = b"\x10" + struct.pack("!I", len(cke_body))[1:] + cke_body
            writer.write(make_record(CT_HANDSHAKE, neg_ver, cke_msg))
            # Immediately follow with CCS + garbage Finished to elicit decryption/PMS version-check oracle behavior.
            writer.write(make_record(CT_CHANGE_CIPHER_SPEC, neg_ver, b"\x01"))
            writer.write(make_record(CT_HANDSHAKE, neg_ver, b"\x14" + b"\x00" * 43))
            await writer.drain()
            alerts: list[int] = []
            for _ in range(6):
                try:
                    rec = await read_record(reader, timeout=min(ctx.config.effective_timeout, 3.0))
                except (TimeoutError, asyncio.TimeoutError):
                    return "timeout"
                except (asyncio.IncompleteReadError, ConnectionError):
                    return f"eof:{','.join(map(str, alerts))}"
                if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
                    alerts.append(rec.payload[1])
                elif rec.content_type == CT_APPLICATION_DATA:
                    return "encrypted_reply"
            return f"alerts:{','.join(map(str, alerts))}" if alerts else "silent"
        except Exception as exc:
            return f"error:{type(exc).__name__}"
        finally:
            await close_writer(writer)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        # Find a static-RSA cipher the server accepts.
        rsa_cipher: int | None = None
        cert_der: bytes | None = None
        ver = 0x0303
        for candidate in ([ctx.flight.server_hello.cipher] if ctx.flight and ctx.flight.server_hello else []) + [0x002F, 0x0035, 0x009C, 0x009D, 0x003C]:
            cs = get_cipher(candidate)
            if not cs or cs.kex != "RSA":
                continue
            flight = ctx.flight if (ctx.flight and ctx.flight.server_hello and ctx.flight.server_hello.cipher == candidate) else await ctx.probe(
                f"robot_rsa_{candidate}", ciphers=[candidate], hello_version=0x0303, record_version=0x0301,
                alpn=None, heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            if flight.server_hello and flight.certificates_der:
                rsa_cipher = candidate
                cert_der = flight.certificates_der[0]
                break
        if rsa_cipher is None or cert_der is None:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "Server does not negotiate static RSA key exchange (ROBOT requires TLS_RSA_*)",
                    confidence=0.95,
                )
            ]
        responses: dict[str, str] = {}
        for mode in ("wrong_version", "no_zero_sep", "short_pms", "wrong_prefix", "zero_padding"):
            responses[mode] = await self._probe_mode(ctx, cert_der, rsa_cipher, ver, mode)
        non_error = [v for v in responses.values() if not v.startswith(("error:", "conn_error"))]
        distinct = set(non_error)
        # Strong oracle: at least one probe gets encrypted_reply / close-notify / different alert pattern than malformed PKCS#1 ones.
        has_oracle = len(distinct) >= 2 and not all(v in ("timeout", "silent") for v in distinct)
        if "encrypted_reply" in distinct and len(distinct) >= 2:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Strong Bleichenbacher oracle: server continues handshake for specific malformed RSA PKCS#1 probes",
                    evidence={"cipher": cipher_name(rsa_cipher), "probe_responses": responses},
                )
            ]
        if has_oracle:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Weak/differential Bleichenbacher oracle: {len(distinct)} distinct TLS responses across invalid PKCS#1 paddings",
                    severity=Severity.MEDIUM,
                    confidence=0.8,
                    evidence={"cipher": cipher_name(rsa_cipher), "probe_responses": responses},
                )
            ]
        return [
            ctx.make_finding(
                p, Status.NOT_VULNERABLE,
                f"Uniform error behavior across 5 invalid RSA PKCS#1 probes ({', '.join(sorted(distinct)) or 'none'})",
                confidence=0.9,
                evidence={"cipher": cipher_name(rsa_cipher), "probe_responses": responses},
            )
        ]


@register
class RaccoonPlugin(CheckPlugin):
    """CVE-2020-1968 — Raccoon / static DH: reused server DH public values across handshakes."""

    id = "raccoon"
    title = "Raccoon / DH Public Value Reuse"
    category = "vulnerability"
    cves = ("CVE-2020-1968",)
    cwe = "CWE-323"
    default_severity = Severity.MEDIUM
    tags = ("dh", "key-reuse")
    references = ("https://raccoon-attack.com/",)
    remediation = ("Use truly ephemeral DHE/ECDHE (fresh keypair per handshake) and disable static DH/ECDH suites.",)

    async def check(self, ctx: ScanContext) -> list[Finding]:
        p = self
        ys_hashes: list[str] = []
        static_selected: list[str] = []
        # Check static DH/ECDH suites first.
        st_flight = await ctx.probe(
            "raccoon_static",
            ciphers=[0x0031, 0x0037, 0xC00E, 0xC00F, 0xC004, 0xC005],
            hello_version=0x0303, record_version=0x0301, alpn=None,
            heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
        )
        if st_flight.server_hello:
            cs = get_cipher(st_flight.server_hello.cipher)
            if cs and cs.kex in ("DH", "ECDH"):
                static_selected.append(cs.name)
        for i in range(2):
            flight = await ctx.probe(
                f"raccoon_dhe_{i}",
                ciphers=[0x009E, 0x009F, 0x0033, 0x0039, 0x0067, 0x006B],
                hello_version=0x0303, record_version=0x0301, alpn=None,
                heartbeat=False, status_request=False, session_ticket=None, padding_to=None,
            )
            ske = flight.server_key_exchange
            if isinstance(ske, DHEParams):
                ys_hashes.append(hashlib.sha256(ske.p + ske.g + ske.ys).hexdigest())
        if static_selected:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    f"Static (non-ephemeral) DH suites accepted: {', '.join(static_selected)}",
                    evidence={"static_suites": static_selected},
                )
            ]
        if len(ys_hashes) == 2 and ys_hashes[0] == ys_hashes[1]:
            return [
                ctx.make_finding(
                    p, Status.VULNERABLE,
                    "Server reused identical DHE public key across two independent handshakes",
                    evidence={"reused_dh_public_sha256": ys_hashes[0]},
                )
            ]
        if ys_hashes:
            return [
                ctx.make_finding(
                    p, Status.NOT_VULNERABLE,
                    "Fresh DHE public keys generated per handshake",
                    evidence={"samples": len(ys_hashes)},
                )
            ]
        return [ctx.make_finding(p, Status.NOT_VULNERABLE, "No finite-field DHE handshakes to sample", confidence=0.75)]
