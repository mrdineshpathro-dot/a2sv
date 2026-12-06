from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import socket
import ssl
import struct
from dataclasses import dataclass, field
from datetime import timezone
from typing import Any
from urllib.parse import unquote, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from a2sv.config import ScanConfig
from a2sv.engine.starttls import StartTLSError, negotiate_starttls
from a2sv.models import CertificateInfo, Target
from a2sv.transport.ciphers import MODERN_CIPHERS
from a2sv.transport.records import (
    CT_HANDSHAKE,
    ServerFlight,
    build_client_hello,
    read_server_flight,
)

DEFAULT_STARTTLS_MAP: dict[int, str] = {
    25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 389: "ldap", 21: "ftp",
    5222: "xmpp", 5269: "xmpp", 5432: "postgres", 3306: "mysql", 119: "nntp",
    4190: "sieve", 3389: "rdp",
}


@dataclass
class ProxyConfig:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None


def parse_proxy(url: str | None) -> ProxyConfig | None:
    if not url:
        return None
    u = urlparse(url if "://" in url else f"http://{url}")
    scheme = (u.scheme or "http").lower()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        raise ValueError(f"Unsupported proxy scheme: {scheme}")
    if not u.hostname:
        raise ValueError("Proxy URL missing hostname")
    port = u.port or (1080 if scheme.startswith("socks") else 8080)
    return ProxyConfig(scheme, u.hostname, port, unquote(u.username) if u.username else None, unquote(u.password) if u.password else None)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Proxy closed connection during handshake")
        buf += chunk
    return buf


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 16384) -> bytes:
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Proxy closed connection during handshake")
        buf += chunk
        if len(buf) > limit:
            raise ConnectionError("Proxy response exceeded limit")
    return buf


def connect_socket(host: str, port: int, timeout: float, proxy_url: str | None = None) -> socket.socket:
    proxy = parse_proxy(proxy_url)
    dst_host, dst_port = (proxy.host, proxy.port) if proxy else (host, port)
    sock = socket.create_connection((dst_host, dst_port), timeout=timeout)
    sock.settimeout(timeout)
    if not proxy:
        return sock
    try:
        if proxy.scheme in ("http", "https"):
            if proxy.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=proxy.host)
                sock.settimeout(timeout)
            target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            headers = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", "Proxy-Connection: keep-alive"]
            if proxy.username:
                cred = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
                headers.append(f"Proxy-Authorization: Basic {cred}")
            sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
            resp = _recv_until(sock, b"\r\n\r\n")
            status_line = resp.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = status_line.split()
            if len(parts) < 2 or parts[1] != "200":
                raise ConnectionError(f"HTTP CONNECT proxy refused: {status_line[:80]}")
        else:  # SOCKS5 / SOCKS5h
            methods = b"\x00\x02" if proxy.username else b"\x00"
            sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
            ver, method = _recv_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise ConnectionError("SOCKS5 proxy refused authentication methods")
            if method == 0x02:
                u = (proxy.username or "").encode()
                p = (proxy.password or "").encode()
                sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                if _recv_exact(sock, 2)[1] != 0:
                    raise ConnectionError("SOCKS5 username/password authentication failed")
            try:
                ip = ipaddress.ip_address(host)
                atyp = 1 if ip.version == 4 else 4
                addr = ip.packed
            except ValueError:
                encoded = host.encode("idna")
                if proxy.scheme == "socks5":
                    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                    addr = socket.inet_aton(str(infos[0][4][0]))
                    atyp = 1
                else:
                    atyp = 3
                    addr = bytes([len(encoded)]) + encoded
            sock.sendall(b"\x05\x01\x00" + bytes([atyp]) + addr + struct.pack("!H", port))
            rver, rep, _, ratyp = _recv_exact(sock, 4)
            if rver != 5 or rep != 0:
                raise ConnectionError(f"SOCKS5 connect failed with reply code {rep}")
            if ratyp == 1:
                _recv_exact(sock, 4 + 2)
            elif ratyp == 4:
                _recv_exact(sock, 16 + 2)
            elif ratyp == 3:
                ln = _recv_exact(sock, 1)[0]
                _recv_exact(sock, ln + 2)
        return sock
    except Exception:
        sock.close()
        raise


async def open_stream(target: Target, config: ScanConfig) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    timeout = config.effective_timeout
    if config.proxy:
        sock = await asyncio.to_thread(connect_socket, target.address, target.port, timeout, config.proxy)
        sock.setblocking(False)
        return await asyncio.open_connection(sock=sock)
    return await asyncio.wait_for(asyncio.open_connection(target.address, target.port), timeout=timeout)


async def close_writer(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


async def prepare_plain_stream(
    target: Target, config: ScanConfig
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await open_stream(target, config)
    meta: dict[str, Any] = {}
    if target.starttls:
        try:
            meta = await negotiate_starttls(reader, writer, target.starttls, target.server_name, config.effective_timeout)
        except Exception:
            await close_writer(writer)
            raise
    return reader, writer, meta


async def probe_flight(
    target: Target,
    config: ScanConfig,
    stop_after_hello: bool = False,
    **hello_kwargs: Any,
) -> ServerFlight:
    """Send a custom ClientHello (over direct TLS or after STARTTLS) and parse the cleartext server flight."""
    if target.transport.value == "udp":
        return await probe_dtls_flight(target, config, hello_kwargs.get("ciphers", MODERN_CIPHERS))
    reader, writer, _ = await prepare_plain_stream(target, config)
    try:
        kwargs = dict(hello_kwargs)
        if "sni" not in kwargs:
            kwargs["sni"] = None if config.no_sni else target.server_name
        pkt, _ = build_client_hello(**kwargs)
        writer.write(pkt)
        await writer.drain()
        return await read_server_flight(reader, timeout=config.effective_timeout, stop_after_hello=stop_after_hello)
    finally:
        await close_writer(writer)


# ---------------- X.509 helpers ----------------

def _format_name(name: x509.Name) -> str:
    parts = []
    for attr in name:
        key = attr.oid._name if attr.oid._name and attr.oid._name != "Unknown OID" else attr.oid.dotted_string
        short = {
            "countryName": "C", "stateOrProvinceName": "ST", "localityName": "L",
            "organizationName": "O", "organizationalUnitName": "OU", "commonName": "CN",
            "emailAddress": "emailAddress", "serialNumber": "serialNumber",
        }.get(key, key)
        val = attr.value.decode("utf-8", "replace") if isinstance(attr.value, bytes) else str(attr.value)
        parts.append(f"{short}={val}")
    return ", ".join(parts)


def _to_utc(dt) -> Any:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_certificate_der(der: bytes, include_pem: bool = True) -> CertificateInfo:
    cert = x509.load_der_x509_certificate(der)
    pub = cert.public_key()
    key_type = type(pub).__name__
    key_size = getattr(pub, "key_size", 0) or 0
    curve = getattr(getattr(pub, "curve", None), "name", None)
    exponent = None
    modulus_md5 = None
    spki = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if isinstance(pub, rsa.RSAPublicKey):
        key_type = "RSA"
        nums = pub.public_numbers()
        exponent = nums.e
        n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
        modulus_md5 = hashlib.md5(n_bytes).hexdigest()  # noqa: S324 - fingerprint identifier only
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type = "ECDSA"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
        key_size = 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_type = "Ed448"
        key_size = 456
    elif isinstance(pub, dsa.DSAPublicKey):
        key_type = "DSA"

    san_dns: list[str] = []
    san_ips: list[str] = []
    is_ca = False
    must_staple = False
    sct_count = 0
    aia_urls: list[str] = []
    ocsp_urls: list[str] = []
    crl_urls: list[str] = []

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_dns = list(san.get_values_for_type(x509.DNSName))
        san_ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        pass
    try:
        tlsf = cert.extensions.get_extension_for_class(x509.TLSFeature).value
        must_staple = any(int(f) == 5 for f in tlsf)
    except (x509.ExtensionNotFound, ValueError, AttributeError):
        pass
    try:
        sct_ext = cert.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value
        sct_count = len(sct_ext)
    except (x509.ExtensionNotFound, ValueError):
        pass
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        for desc in aia:
            loc = desc.access_location
            if isinstance(loc, x509.UniformResourceIdentifier):
                if desc.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                    aia_urls.append(loc.value)
                elif desc.access_method == AuthorityInformationAccessOID.OCSP:
                    ocsp_urls.append(loc.value)
    except x509.ExtensionNotFound:
        pass
    try:
        crl = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        for dp in crl:
            for gn in dp.full_name or []:
                if isinstance(gn, x509.UniformResourceIdentifier):
                    crl_urls.append(gn.value)
    except x509.ExtensionNotFound:
        pass

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    raw_cn = cn_attrs[0].value if cn_attrs else None
    cn = raw_cn.decode("utf-8", "replace") if isinstance(raw_cn, bytes) else raw_cn
    sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else None
    try:
        nb = _to_utc(cert.not_valid_before_utc)
        na = _to_utc(cert.not_valid_after_utc)
    except AttributeError:  # cryptography < 42
        nb = _to_utc(cert.not_valid_before)
        na = _to_utc(cert.not_valid_after)

    return CertificateInfo(
        subject=_format_name(cert.subject),
        issuer=_format_name(cert.issuer),
        common_name=cn,
        serial_number=f"{cert.serial_number:X}",
        version=cert.version.value + 1,
        not_before=nb,
        not_after=na,
        san_dns=list(san_dns),
        san_ips=list(san_ips),
        signature_algorithm=cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string,
        signature_hash=sig_hash,
        key_type=key_type,
        key_size=key_size,
        curve=curve,
        public_key_exponent=exponent,
        sha256_fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
        sha1_fingerprint=cert.fingerprint(hashes.SHA1()).hex(),
        spki_sha256=hashlib.sha256(spki).hexdigest(),
        modulus_md5=modulus_md5,
        is_self_signed=cert.subject == cert.issuer,
        is_ca=is_ca,
        has_must_staple=must_staple,
        sct_count=sct_count,
        aia_urls=aia_urls,
        ocsp_urls=ocsp_urls,
        crl_urls=crl_urls,
        pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii") if include_pem else "",
    )


def match_hostname(cert: CertificateInfo, hostname: str) -> tuple[bool, str]:
    """RFC 6125 / 9525 style SAN matching (IP SANs for IP literals, wildcard left-most label only)."""
    if not hostname:
        return False, "No hostname provided"
    try:
        ip = ipaddress.ip_address(hostname)
        ok = str(ip) in [str(ipaddress.ip_address(x)) for x in cert.san_ips if _safe_ip(x)]
        return ok, "Matched IP SAN" if ok else f"IP {hostname} not present in certificate IP SANs ({cert.san_ips})"
    except ValueError:
        pass
    if cert.san_ips and not cert.san_dns:
        return False, "Certificate has IP SANs only; hostname not present"
    candidates = list(cert.san_dns)
    if not candidates and cert.common_name:
        candidates = [cert.common_name]
        cn_fallback = True
    else:
        cn_fallback = False
    if not candidates:
        return False, "Certificate contains no dNSName SANs or Common Name"
    host = hostname.lower().rstrip(".")
    for pattern in candidates:
        pat = pattern.lower().rstrip(".")
        if "*" not in pat:
            if host == pat:
                return True, "Matched CN fallback (legacy)" if cn_fallback else f"Matched SAN {pattern}"
        else:
            labels = pat.split(".")
            hlabels = host.split(".")
            if len(labels) == len(hlabels) and len(labels) >= 3 and labels[0].startswith("*"):
                prefix = labels[0][1:]
                if (not prefix or hlabels[0].startswith(prefix)) and hlabels[1:] == labels[1:]:
                    return True, f"Matched wildcard SAN {pattern}"
    return False, f"Hostname '{hostname}' does not match SANs {candidates}"


def _safe_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


# ROCA primality-residue fingerprint (Nemec et al., CCS 2017).
_ROCA_PRIMES = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167]
# Infineon RSALib generates primes as p = k*M + (65537^a mod M). Therefore every residue
# n mod p_i of a ROCA modulus lies in the multiplicative subgroup <65537> mod p_i.
# Computing the masks directly avoids transcription/alignment errors (~1ms, FP rate 2^-30.04).
_ROCA_GENERATOR = 65537
_ROCA_MASKS = [
    sum(1 << r for r in {pow(_ROCA_GENERATOR, i, p) for i in range(p)})
    for p in _ROCA_PRIMES
]


def is_roca_vulnerable(der_or_cert: bytes | CertificateInfo) -> bool:
    if isinstance(der_or_cert, CertificateInfo):
        if not der_or_cert.pem or der_or_cert.key_type != "RSA":
            return False
        pub = x509.load_pem_x509_certificate(der_or_cert.pem.encode()).public_key()
    else:
        pub = x509.load_der_x509_certificate(der_or_cert).public_key()
    if not isinstance(pub, rsa.RSAPublicKey):
        return False
    n = pub.public_numbers().n
    for p, mask in zip(_ROCA_PRIMES, _ROCA_MASKS):
        if not (mask & (1 << (n % p))):
            return False
    return True


# ---------------- Modern verified handshake ----------------

@dataclass
class ModernHandshake:
    success: bool = False
    protocol: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    alpn: str | None = None
    leaf_der: bytes | None = None
    chain_der: list[bytes] = field(default_factory=list)
    verified: bool = False
    verify_error: str | None = None
    error: str | None = None
    session_reused: bool = False
    starttls_meta: dict[str, Any] = field(default_factory=dict)


_OPENSSL_TO_IANA_FRAGMENTS = {
    "ECDHE-RSA-AES128-GCM-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}


def openssl_cipher_to_iana(name: str | None) -> str | None:
    if not name:
        return None
    if name.startswith("TLS_"):
        return name
    return _OPENSSL_TO_IANA_FRAGMENTS.get(name, name)


def _sync_starttls(sock: socket.socket, protocol: str, host: str | None, timeout: float) -> dict[str, Any]:
    """Run the async STARTTLS negotiator over a blocking socket using a temporary event loop bridge."""
    # Reuse asyncio implementation on a duplicate socket so sync & async paths share one code base.
    dup = sock.dup()
    dup.setblocking(False)

    async def _run() -> dict[str, Any]:
        reader, writer = await asyncio.open_connection(sock=dup)
        try:
            meta = await negotiate_starttls(reader, writer, protocol, host, timeout)
            writer.transport.abort()
            return meta
        finally:
            try:
                writer.close()
            except Exception:
                pass

    return asyncio.run(_run())


def _sync_modern_handshake(
    target: Target,
    config: ScanConfig,
    verify: bool,
    min_version: ssl.TLSVersion | None = None,
    max_version: ssl.TLSVersion | None = None,
    ciphers: str | None = None,
    ciphersuites: str | None = None,
    alpn: list[str] | None = None,
) -> ModernHandshake:
    out = ModernHandshake()
    sock: socket.socket | None = None
    ssock: ssl.SSLSocket | None = None
    try:
        timeout = config.effective_timeout
        sock = connect_socket(target.address, target.port, timeout, config.proxy)
        server_hostname = None if config.no_sni else (target.server_name or (target.host if not target.sni else None))
        if target.starttls:
            out.starttls_meta = _sync_starttls(sock, target.starttls, target.server_name or target.host, timeout)
        ctx = ssl.create_default_context(cafile=config.ca_bundle)
        if not verify or not server_hostname:
            ctx.check_hostname = False
            if not verify:
                ctx.verify_mode = ssl.CERT_NONE
        ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        if min_version is not None:
            ctx.minimum_version = min_version
        if max_version is not None:
            ctx.maximum_version = max_version
        if ciphers:
            try:
                ctx.set_ciphers(ciphers)
            except ssl.SSLError:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        else:
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        if ciphersuites and hasattr(ctx, "set_ciphersuites"):
            ctx.set_ciphersuites(ciphersuites)  # type: ignore[attr-defined]
        if config.client_cert:
            ctx.load_cert_chain(config.client_cert, config.client_key)
        ctx.set_alpn_protocols(alpn if alpn is not None else target.alpn)
        ssock = ctx.wrap_socket(sock, server_hostname=server_hostname)
        sock = None
        out.success = True
        out.protocol = ssock.version()
        cinfo = ssock.cipher()
        if cinfo:
            out.cipher_name = cinfo[0]
            out.cipher_bits = cinfo[2]
        out.alpn = ssock.selected_alpn_protocol()
        out.leaf_der = ssock.getpeercert(binary_form=True)
        for attr in ("get_verified_chain", "get_unverified_chain"):
            obj = getattr(ssock, "_sslobj", None) or ssock
            getter = getattr(obj, attr, None)
            if getter:
                try:
                    raw_chain = getter()
                    ders = []
                    for item in raw_chain or []:
                        if isinstance(item, bytes):
                            ders.append(ssl.PEM_cert_to_DER_cert(item.decode("ascii")) if item.startswith(b"-----BEGIN") else item)
                        elif isinstance(item, str):
                            ders.append(ssl.PEM_cert_to_DER_cert(item))
                        elif hasattr(item, "public_bytes"):
                            raw_item = item.public_bytes()
                            if isinstance(raw_item, str):
                                ders.append(ssl.PEM_cert_to_DER_cert(raw_item))
                            elif raw_item.startswith(b"-----BEGIN"):
                                ders.append(ssl.PEM_cert_to_DER_cert(raw_item.decode("ascii")))
                            else:
                                ders.append(raw_item)
                    if ders:
                        out.chain_der = ders
                        if attr == "get_verified_chain":
                            out.verified = True
                        break
                except Exception:
                    pass
        if verify:
            out.verified = True
        out.session_reused = getattr(ssock, "session_reused", False)
    except ssl.SSLCertVerificationError as exc:
        out.verified = False
        out.verify_error = f"{exc.verify_message} (code {exc.verify_code})"
        out.error = f"Certificate verification failed: {exc.verify_message}"
    except (ssl.SSLError, OSError, StartTLSError, TimeoutError) as exc:
        out.error = str(exc) or type(exc).__name__
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return out


async def modern_handshake(target: Target, config: ScanConfig, verify: bool = False, **kwargs: Any) -> ModernHandshake:
    return await asyncio.to_thread(_sync_modern_handshake, target, config, verify, **kwargs)


# ---------------- DTLS (UDP) ----------------

class _UDPFlightProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.queue.put_nowait(data)


class _UDPReaderAdapter:
    """Adapts DTLS datagrams to read_server_flight by stripping the 12-byte DTLS record header."""

    def __init__(self, queue: asyncio.Queue[bytes]) -> None:
        self.queue = queue
        self.buf = b""

    async def readexactly(self, n: int) -> bytes:
        while len(self.buf) < n:
            pkt = await self.queue.get()
            # DTLS record: type(1) version(2) epoch(2) seq(6) len(2) payload
            off = 0
            while off + 13 <= len(pkt):
                ctype = pkt[off]
                length = struct.unpack_from("!H", pkt, off + 11)[0]
                body = pkt[off + 13 : off + 13 + length]
                if len(body) < length:
                    break
                # Synthesize TLS-style 5-byte record header for read_record()
                ver = 0x0303
                self.buf += struct.pack("!BHH", ctype, ver, length) + body
                off += 13 + length
        out, self.buf = self.buf[:n], self.buf[n:]
        if len(out) < n:
            raise asyncio.IncompleteReadError(out, n)
        return out


async def probe_dtls_flight(target: Target, config: ScanConfig, ciphers: list[int]) -> ServerFlight:
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        _UDPFlightProtocol, remote_addr=(target.address, target.port)
    )
    try:
        # DTLS 1.2 ClientHello includes a 2-byte msg_seq + 3-byte frag_off + 3-byte frag_len in handshake header.
        # Build a standard TLS 1.2 ClientHello body then wrap in DTLS handshake + DTLS record headers.
        full_ch, _ = build_client_hello(
            ciphers=ciphers, hello_version=0x0303, record_version=0x0301,
            sni=target.server_name, alpn=None, heartbeat=True,
        )
        hs_body = full_ch[9:]  # skip 5-byte record header + 1-byte type + 3-byte len
        hs_len = len(hs_body)
        # Add cookie (len 0) right after compression methods for DTLS: standard CH lacks cookie field,
        # so insert 0x00 before extensions length (last 2 bytes if exts present).
        body_with_cookie = hs_body[:-2] + b"\x00" + hs_body[-2:] if len(hs_body) > 4 else hs_body
        hs_len = len(body_with_cookie)
        dtls_hs = (
            b"\x01" + struct.pack("!I", hs_len)[1:] + b"\x00\x00" + b"\x00\x00\x00" + struct.pack("!I", hs_len)[1:] + body_with_cookie
        )
        dtls_rec = struct.pack("!BH2s6sH", CT_HANDSHAKE, 0xFEFD, b"\x00\x00", b"\x00" * 6, len(dtls_hs)) + dtls_hs
        transport.sendto(dtls_rec)
        flight = await read_server_flight(_UDPReaderAdapter(proto.queue), timeout=config.effective_timeout)  # type: ignore[arg-type]
        if flight.server_hello:
            flight.server_hello.extensions[-1] = b"DTLS1.2"
        return flight
    finally:
        transport.close()


# ---------------- QUIC (HTTP/3) discovery ----------------

_QUIC_VERSIONS = [b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf"]  # v1, v2


async def probe_quic_supported(target: Target, config: ScanConfig) -> dict[str, Any]:
    """Send a QUIC Version Negotiation probe (unknown version) to detect a listening QUIC/HTTP3 endpoint."""
    loop = asyncio.get_running_loop()
    try:
        transport, proto = await loop.create_datagram_endpoint(
            _UDPFlightProtocol, remote_addr=(target.address, target.port)
        )
    except OSError as exc:
        return {"supported": False, "error": str(exc)}
    try:
        import os

        dcid = os.urandom(8)
        scid = os.urandom(8)
        # Long header, unknown version 0x0a0a0a0a forces Version Negotiation from compliant servers.
        pkt = b"\xc0\x0a\x0a\x0a\x0a" + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00" * 1200
        transport.sendto(pkt[:1200])
        try:
            resp = await asyncio.wait_for(proto.queue.get(), timeout=min(config.effective_timeout, 3.0))
        except (TimeoutError, asyncio.TimeoutError):
            return {"supported": False}
        if len(resp) >= 7 and resp[0] & 0x80 and resp[1:5] == b"\x00\x00\x00\x00":
            dlen = resp[5]
            off = 6 + dlen
            slen = resp[off]
            off += 1 + slen
            vers = [resp[i : i + 4].hex() for i in range(off, len(resp) - 3, 4)]
            return {"supported": True, "versions": vers, "transport": "quic/udp"}
        return {"supported": len(resp) > 40, "response_bytes": len(resp)}
    except OSError as exc:
        return {"supported": False, "error": str(exc)}
    finally:
        transport.close()


# ---------------- Chain signature & trust verification ----------------

def verify_chain_signatures(der_chain: list[bytes]) -> tuple[bool, str]:
    """Verify each cert's signature against the next cert in the chain and self-signed root."""
    if not der_chain:
        return False, "No certificate chain presented"
    certs = [x509.load_der_x509_certificate(d) for d in der_chain]
    for i, child in enumerate(certs):
        issuer = certs[i + 1] if i + 1 < len(certs) else (child if child.subject == child.issuer else None)
        if issuer is None:
            if i == 0:
                return False, "Incomplete chain: issuer certificate not sent by server"
            continue
        if child.issuer != issuer.subject:
            return False, f"Chain order/issuer mismatch at certificate index {i}"
        try:
            pub = issuer.public_key()
            sig_alg = child.signature_hash_algorithm
            if not isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)) and sig_alg is None:
                return False, f"Missing signature hash algorithm at certificate index {i}"
            if isinstance(pub, rsa.RSAPublicKey):
                assert sig_alg is not None
                pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), sig_alg)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                assert sig_alg is not None
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(sig_alg))
            elif isinstance(pub, ed25519.Ed25519PublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes)
            elif isinstance(pub, ed448.Ed448PublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes)
            elif isinstance(pub, dsa.DSAPublicKey):
                assert sig_alg is not None
                pub.verify(child.signature, child.tbs_certificate_bytes, sig_alg)
        except Exception as exc:
            return False, f"Signature verification failed at index {i}: {type(exc).__name__}"
    has_server_auth = True
    try:
        eku = certs[0].extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        has_server_auth = ExtendedKeyUsageOID.SERVER_AUTH in eku
    except x509.ExtensionNotFound:
        pass
    if not has_server_auth:
        return False, "Leaf certificate EKU does not include serverAuth"
    return True, "All presented chain signatures valid"
