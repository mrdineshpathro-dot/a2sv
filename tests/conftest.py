from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from a2sv.transport.records import (
    CT_ALERT,
    CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC,
    CT_HANDSHAKE,
    CT_HEARTBEAT,
    make_handshake,
    make_record,
    pack_u16,
    read_u16,
    read_u24,
)


@dataclass
class CertMaterial:
    cert_pem: bytes
    key_pem: bytes
    cert_der: bytes
    private_key: object
    cert_path: Path
    key_path: Path


def make_cert_material(
    tmp_dir: Path,
    name: str = "good",
    *,
    key_type: str = "rsa2048",
    days_valid: int = 90,
    days_ago: int = 10,
    sans_dns: list[str] | None = None,
    sans_ips: list[str] | None = None,
    sig_hash=hashes.SHA256(),
    must_staple: bool = False,
) -> CertMaterial:
    if key_type == "rsa1024":
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    elif key_type == "ecdsa":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    import ipaddress

    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp PKI"),
            x509.NameAttribute(NameOID.COMMON_NAME, "example.test"),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=days_ago))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    general_names: list[x509.GeneralName] = [x509.DNSName(d) for d in (sans_dns or ["localhost", "example.test", "*.example.test"])]
    general_names += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in (sans_ips or ["127.0.0.1"])]
    builder = builder.add_extension(x509.SubjectAlternativeName(general_names), critical=False)
    if must_staple:
        builder = builder.add_extension(x509.TLSFeature([x509.TLSFeatureType.status_request]), critical=False)
    cert = builder.sign(key, sig_hash)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_path = tmp_dir / f"{name}.crt.pem"
    key_path = tmp_dir / f"{name}.key.pem"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    return CertMaterial(cert_pem, key_pem, cert.public_bytes(serialization.Encoding.DER), key, cert_path, key_path)


@pytest.fixture(scope="session")
def cert_material(tmp_path_factory) -> CertMaterial:
    return make_cert_material(tmp_path_factory.mktemp("certs"), "good")


@pytest.fixture(scope="session")
def expired_material(tmp_path_factory) -> CertMaterial:
    return make_cert_material(tmp_path_factory.mktemp("certs_exp"), "expired", days_valid=-5, days_ago=60)


@pytest.fixture(scope="session")
def weak_material(tmp_path_factory) -> CertMaterial:
    return make_cert_material(
        tmp_path_factory.mktemp("certs_weak"), "weak",
        key_type="rsa1024", sans_dns=["wronghost.invalid"], sans_ips=[],
    )


@dataclass
class ClientHelloInfo:
    raw: bytes
    record_version: int
    hello_version: int
    random: bytes
    session_id: bytes
    ciphers: list[int]
    compression: list[int]
    extensions: dict[int, bytes] = field(default_factory=dict)

    @property
    def sni(self) -> str | None:
        raw = self.extensions.get(0)
        if not raw or len(raw) < 5:
            return None
        ln = read_u16(raw, 3)
        return raw[5 : 5 + ln].decode("ascii", "replace")

    @property
    def max_supported_version(self) -> int:
        raw = self.extensions.get(43)
        if raw and len(raw) >= 3:
            n = raw[0]
            vers = [read_u16(raw, 1 + i) for i in range(0, min(n, len(raw) - 1), 2)]
            return max(vers) if vers else self.hello_version
        return self.hello_version


def parse_client_hello_bytes(raw: bytes) -> ClientHelloInfo | None:
    if len(raw) < 9 or raw[0] != 0x16:
        return None
    rec_ver = read_u16(raw, 1)
    off = 5
    if raw[off] != 0x01:
        return None
    hlen = read_u24(raw, off + 1)
    body = raw[off + 4 : off + 4 + hlen]
    hver = read_u16(body, 0)
    rnd = body[2:34]
    slen = body[34]
    sid = body[35 : 35 + slen]
    p = 35 + slen
    clen = read_u16(body, p)
    p += 2
    ciphers = [read_u16(body, p + i) for i in range(0, clen, 2)]
    p += clen
    comp_len = body[p]
    p += 1
    comp = list(body[p : p + comp_len])
    p += comp_len
    exts: dict[int, bytes] = {}
    if p + 2 <= len(body):
        elen = read_u16(body, p)
        p += 2
        end = min(len(body), p + elen)
        while p + 4 <= end:
            et = read_u16(body, p)
            el = read_u16(body, p + 2)
            p += 4
            exts[et] = body[p : p + el]
            p += el
    return ClientHelloInfo(raw, rec_ver, hver, rnd, sid, ciphers, comp, exts)


def _recv_n(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def read_client_hello_from_sock(sock: socket.socket) -> bytes:
    first = _recv_n(sock, 2)
    if len(first) < 2:
        return first
    if first[0] & 0x80 and first[0] != 0x16:
        # SSLv2 2-byte header
        length = ((first[0] & 0x7F) << 8) | first[1]
        return first + _recv_n(sock, length)
    rest_hdr = _recv_n(sock, 3)
    if len(rest_hdr) < 3:
        return first + rest_hdr
    length = struct.unpack("!H", rest_hdr[1:3])[0]
    return first + rest_hdr + _recv_n(sock, length)


def build_mock_server_hello(
    *,
    version: int = 0x0303,
    cipher: int = 0xC02F,
    compression: int = 0,
    session_id: bytes = b"",
    random_bytes: bytes | None = None,
    extensions: dict[int, bytes] | None = None,
    supported_version_ext: int | None = None,
) -> bytes:
    import os

    rnd = random_bytes if random_bytes is not None else os.urandom(32)
    body = (
        pack_u16(version) + rnd + bytes([len(session_id)]) + session_id
        + pack_u16(cipher) + bytes([compression])
    )
    exts = dict(extensions or {})
    if supported_version_ext is not None:
        exts[43] = pack_u16(supported_version_ext)
    if exts:
        blob = b"".join(pack_u16(k) + pack_u16(len(v)) + v for k, v in exts.items())
        body += pack_u16(len(blob)) + blob
    return make_handshake(2, body, 0x0303 if version >= 0x0301 else version)


def build_mock_certificate(cert_der: bytes, version: int = 0x0303) -> bytes:
    entry = struct.pack("!I", len(cert_der))[1:] + cert_der
    return make_handshake(11, struct.pack("!I", len(entry))[1:] + entry, version)


def build_mock_ske_dhe(bits: int = 512, ys: bytes | None = None, version: int = 0x0303, sig_alg: bytes = b"\x04\x01") -> bytes:
    nbytes = bits // 8
    # Construct a big-endian integer with exact bit length `bits`.
    p_int = (1 << (bits - 1)) | ((1 << (bits - 2)) + 12345)
    p = p_int.to_bytes(nbytes, "big")
    g = b"\x02"
    pub = ys if ys is not None else (b"\x55" * (nbytes - 1))
    body = (
        pack_u16(len(p)) + p + pack_u16(len(g)) + g + pack_u16(len(pub)) + pub
        + sig_alg + pack_u16(4) + b"\x00" * 4
    )
    return make_handshake(12, body, version)


SERVER_HELLO_DONE = make_handshake(14, b"", 0x0303)


def make_alert_bytes(desc: int, level: int = 2, version: int = 0x0303) -> bytes:
    return make_record(CT_ALERT, version, bytes([level, desc]))


Handler = Callable[[socket.socket, bytes], None]


class RawServer:
    """Threaded TCP server executing a scripted handler per connection on 127.0.0.1."""

    def __init__(self, handler: Handler, port: int = 0) -> None:
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def __enter__(self) -> RawServer:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                pass
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            if self._stop.is_set():
                conn.close()
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.0)
            first = read_client_hello_from_sock(conn)
            if first:
                self.handler(conn, first)
        except Exception:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass


class ModernTLSServer:
    """Real OpenSSL-backed local TLS 1.2/1.3 server (optionally behind SMTP STARTTLS)."""

    def __init__(
        self,
        material: CertMaterial,
        *,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.MAXIMUM_SUPPORTED,
        hsts: str | None = "max-age=31536000; includeSubDomains",
        smtp_starttls: bool = False,
        seclevel0: bool = False,
    ) -> None:
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if seclevel0:
            self.ctx.set_ciphers("ALL:@SECLEVEL=0")
        self.ctx.load_cert_chain(str(material.cert_path), str(material.key_path))
        self.ctx.minimum_version = min_version
        self.ctx.maximum_version = max_version
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.hsts = hsts
        self.smtp_starttls = smtp_starttls
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def __enter__(self) -> ModernTLSServer:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                pass
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            if self._stop.is_set():
                conn.close()
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            if self.smtp_starttls:
                conn.sendall(b"220 lab.local ESMTP ready\r\n")
                buf = b""
                while b"\r\n" not in buf:
                    buf += conn.recv(1024)
                if not buf.upper().startswith(b"EHLO"):
                    conn.sendall(b"500 expected EHLO\r\n")
                    return
                conn.sendall(b"250-lab.local\r\n250 STARTTLS\r\n")
                buf = b""
                while b"\r\n" not in buf:
                    buf += conn.recv(1024)
                if not buf.upper().startswith(b"STARTTLS"):
                    return
                conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            ssock = self.ctx.wrap_socket(conn, server_side=True)
            try:
                req = ssock.recv(4096)
                if req.startswith(b"GET") or req.startswith(b"HEAD"):
                    headers = ["HTTP/1.1 200 OK", "Content-Type: text/html", "Server: nginx", "Connection: close"]
                    if self.hsts:
                        headers.append(f"Strict-Transport-Security: {self.hsts}")
                    headers.append("Alt-Svc: h3=\":443\"")
                    body = b"<html><body>ok</body></html>"
                    ssock.sendall(("\r\n".join(headers) + f"\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
            except (TimeoutError, socket.timeout, ssl.SSLError, OSError):
                pass
            finally:
                try:
                    ssock.close()
                except OSError:
                    pass
        except Exception:
            try:
                conn.close()
            except OSError:
                pass


@pytest.fixture
def modern_tls_server(cert_material: CertMaterial):
    with ModernTLSServer(cert_material) as srv:
        yield srv


@pytest.fixture
def smtp_starttls_server(cert_material: CertMaterial):
    with ModernTLSServer(cert_material, smtp_starttls=True) as srv:
        yield srv


# ---------------- Scripted vulnerability handlers ----------------

def make_heartbleed_handler(cert: CertMaterial, vulnerable: bool) -> Handler:
    def handle(conn: socket.socket, first: bytes) -> None:
        ch = parse_client_hello_bytes(first)
        if not ch:
            return
        cipher = next((c for c in ch.ciphers if c in (0xC02F, 0x002F, 0x0035)), 0x002F)
        ver = min(ch.hello_version, 0x0303)
        if ver < 0x0301:
            conn.sendall(make_alert_bytes(70, version=0x0300))
            return
        exts = {15: b"\x01", 0xFF01: b"\x00"}
        conn.sendall(
            build_mock_server_hello(version=ver, cipher=cipher, session_id=ch.session_id, extensions=exts)
            + build_mock_certificate(cert.cert_der, ver)
            + make_handshake(14, b"", ver)
        )
        # Read heartbeat request
        hdr = _recv_n(conn, 5)
        if len(hdr) < 5 or hdr[0] != CT_HEARTBEAT:
            return
        ln = read_u16(hdr, 3)
        _ = _recv_n(conn, ln)
        if vulnerable:
            leaked = b"A" * 16 + b"SECRET_CANARY_MEMORY_LEAK" * 10
            conn.sendall(make_record(CT_HEARTBEAT, ver, b"\x02\x40\x00" + leaked))
        else:
            conn.sendall(make_alert_bytes(10, version=ver))

    return handle


def make_ccs_handler(cert: CertMaterial, vulnerable: bool) -> Handler:
    def handle(conn: socket.socket, first: bytes) -> None:
        ch = parse_client_hello_bytes(first)
        if not ch:
            return
        ver = min(ch.hello_version, 0x0303)
        cipher = next((c for c in ch.ciphers if c in (0xC02F, 0x0033, 0x002F)), 0x002F)
        conn.sendall(
            build_mock_server_hello(version=ver, cipher=cipher, session_id=ch.session_id, extensions={0xFF01: b"\x00"})
            + build_mock_certificate(cert.cert_der, ver)
            + make_handshake(14, b"", ver)
        )
        hdr = _recv_n(conn, 5)
        if len(hdr) < 5 or hdr[0] != CT_CHANGE_CIPHER_SPEC:
            conn.sendall(make_alert_bytes(10, version=ver))
            return
        _recv_n(conn, read_u16(hdr, 3))
        if not vulnerable:
            conn.sendall(make_alert_bytes(10, version=ver))
            return
        # Vulnerable: wait for bogus Finished (client observes early-CCS silence for 1.0s first), then bad_record_mac (20)
        conn.settimeout(2.5)
        hdr2 = _recv_n(conn, 5)
        if len(hdr2) >= 5:
            _recv_n(conn, read_u16(hdr2, 3))
        conn.sendall(make_alert_bytes(20, version=ver))

    return handle


def make_multi_legacy_handler(cert: CertMaterial, mode: str) -> Handler:
    """mode: poodle | freak | logjam | drown | crime | anon | ticketbleed | sweet32 | sloth | robot | raccoon | reneg_insecure | safe"""
    constant_ys = b"\x77" * 63

    def handle(conn: socket.socket, first: bytes) -> None:
        if mode == "drown" and first and first[0] & 0x80 and first[0] != 0x16:
            cert_b = cert.cert_der
            specs = b"\x07\x00\xc0\x05\x00\x80"
            conn_id = b"\x11" * 16
            body = (
                b"\x04\x00\x01" + pack_u16(0x0002)
                + pack_u16(len(cert_b)) + pack_u16(len(specs)) + pack_u16(len(conn_id))
                + cert_b + specs + conn_id
            )
            conn.sendall(struct.pack("!H", 0x8000 | len(body)) + body)
            return
        ch = parse_client_hello_bytes(first)
        if not ch:
            return
        hver = ch.hello_version
        if hver == 0x0300:
            if mode == "poodle":
                conn.sendall(
                    build_mock_server_hello(version=0x0300, cipher=0x002F, session_id=ch.session_id)
                    + build_mock_certificate(cert.cert_der, 0x0300)
                    + make_handshake(14, b"", 0x0300)
                )
            else:
                conn.sendall(make_alert_bytes(70, version=0x0300))
            return
        ver = min(hver, 0x0303)
        if mode in ("pqc", "early_data", "sentinel_missing") and ch.max_supported_version <= 0x0303:
            # TLS 1.3-capable server negotiating TLS 1.2 must set RFC 8446 DOWNGRD sentinel (unless testing missing sentinel).
            tail = b"\x00" * 8 if mode == "sentinel_missing" else b"\x44\x4f\x57\x4e\x47\x52\x44\x01"
            conn.sendall(
                build_mock_server_hello(version=0x0303, cipher=0xC02F, random_bytes=b"\x00" * 24 + tail, extensions={0xFF01: b"\x00"})
                + build_mock_certificate(cert.cert_der, 0x0303)
                + make_handshake(14, b"", 0x0303)
            )
            return
        if mode in ("pqc", "early_data", "sentinel_missing") and 43 in ch.extensions and ch.max_supported_version == 0x0304:
            ks = ch.extensions.get(51, b"")
            sel_group = read_u16(ks, 2) if len(ks) >= 4 else 29
            if mode == "pqc" and 4589 in [read_u16(ks, i) for i in range(2, max(2, len(ks) - 3), 1) if False]:
                sel_group = 4589
            ext = {51: pack_u16(sel_group) + pack_u16(32) + b"\x01" * 32}
            if mode == "early_data":
                ext[42] = b""
            conn.sendall(
                build_mock_server_hello(version=0x0303, cipher=0x1301, session_id=ch.session_id, random_bytes=b"\x01" * 32, supported_version_ext=0x0304, extensions=ext)
                + make_record(CT_CHANGE_CIPHER_SPEC, 0x0303, b"\x01")
                + make_record(CT_APPLICATION_DATA, 0x0303, b"\x17" * 64)
            )
            return

        chosen = 0xC02F
        ske = b""
        send_cert = True
        comp = 0
        sid = ch.session_id if len(ch.session_id) <= 32 else b""
        exts: dict[int, bytes] = {0xFF01: b"\x00"} if mode != "reneg_insecure" else {}

        def pick(cands: list[int]) -> int | None:
            return next((c for c in ch.ciphers if c in cands), None)

        if mode == "freak" and (c := pick([0x0008, 0x0006, 0x0003, 0x0062])):
            chosen = c
        elif mode == "logjam" and (c := pick([0x0033, 0x0039, 0x009E])):
            chosen = c
            ske = build_mock_ske_dhe(bits=512, version=ver)
        elif mode == "raccoon" and (c := pick([0x009E, 0x009F, 0x0033, 0x0039, 0x0067, 0x006B])):
            chosen = c
            ske = build_mock_ske_dhe(bits=2048, ys=constant_ys, version=ver)
        elif mode == "dhe_fresh" and (c := pick([0x009E, 0x009F, 0x0033, 0x0039, 0x0067, 0x006B])):
            import os

            chosen = c
            ske = build_mock_ske_dhe(bits=2048, ys=b"\x01" + os.urandom(62), version=ver)
        elif mode == "crime":
            chosen = pick([0xC02F, 0x002F]) or 0x002F
            if 1 in ch.compression:
                comp = 1
        elif mode == "anon" and (c := pick([0x003A, 0x0018, 0x0034, 0xC019])):
            chosen = c
            send_cert = False
        elif mode == "ticketbleed":
            chosen = pick([0xC02F, 0x002F]) or 0x002F
            if len(ch.session_id) == 16:
                sid = ch.session_id + b"\xde\xad\xbe\xef" * 4
            exts[35] = b""
        elif mode == "sweet32" and (c := pick([0x000A, 0xC012, 0xC008])):
            chosen = c
        elif mode == "sloth":
            sa = ch.extensions.get(13, b"")
            sigs = [read_u16(sa, 2 + i) for i in range(0, max(0, len(sa) - 2), 2)]
            if sigs and all(s in (0x0201, 0x0203) for s in sigs):
                chosen = pick([0xC014, 0x002F, 0xC013]) or 0x002F
            elif 0x0101 in sigs:
                chosen = pick([0xC02F, 0x002F]) or 0x002F
            elif any(s >= 0x0401 for s in sigs):
                chosen = pick([0xC02F, 0xC030, 0x002F]) or 0xC02F
            else:
                conn.sendall(make_alert_bytes(40, version=ver))
                return
        elif mode in ("poodle", "freak", "logjam", "anon", "sweet32") and not set(ch.ciphers) & set([0xC02F, 0xC030, 0x002F, 0x0035, 0xC014, 0xC027]):
            conn.sendall(make_alert_bytes(40, version=ver))
            return
        else:
            sa = ch.extensions.get(13)
            if sa and len(sa) >= 4:
                sigs = [read_u16(sa, 2 + i) for i in range(0, min(read_u16(sa, 0), len(sa) - 2), 2)]
                if sigs and all(s < 0x0401 for s in sigs):
                    conn.sendall(make_alert_bytes(40, version=ver))
                    return
            strong = pick([0xC02F, 0xC030, 0xC027, 0x002F, 0x0035, 0xC014])
            if strong is None:
                conn.sendall(make_alert_bytes(40, version=ver))
                return
            chosen = strong

        out = build_mock_server_hello(version=ver, cipher=chosen, compression=comp, session_id=sid, extensions=exts)
        if send_cert:
            out += build_mock_certificate(cert.cert_der, ver)
        out += ske + make_handshake(14, b"", ver)
        conn.sendall(out)

        if mode in ("robot", "robot_uniform"):
            # Read ClientKeyExchange -> RSA-decrypt to emulate a Bleichenbacher oracle (or uniform patched stack).
            conn.settimeout(2.0)
            hdr = _recv_n(conn, 5)
            if len(hdr) < 5:
                return
            payload = _recv_n(conn, read_u16(hdr, 3))
            if hdr[0] == CT_HANDSHAKE and payload and payload[0] == 16:
                elen = read_u16(payload, 4)
                enc_pms = payload[6 : 6 + elen]
                # Drain CCS + Finished sent immediately after CKE so closing doesn't emit TCP RST.
                _ = _recv_n(conn, 55)
                # Note: OpenSSL 3 uses implicit rejection in PKCS1v15 decrypt, so check raw EM bytes explicitly.
                nums = cert.private_key.private_numbers()
                pub = nums.public_numbers
                k = (pub.n.bit_length() + 7) // 8
                m_int = pow(int.from_bytes(enc_pms, "big"), nums.d, pub.n)
                em = m_int.to_bytes(k, "big")
                sep = em.find(b"\x00", 2)
                valid_pkcs1 = em.startswith(b"\x00\x02") and sep >= 10 and (k - sep - 1) == 48
                if valid_pkcs1 and mode == "robot":
                    # Vulnerable stack accepts valid PKCS#1 padding even with wrong PMS version -> continues handshake!
                    conn.sendall(make_record(CT_APPLICATION_DATA, ver, b"\x00" * 32))
                    return
                conn.sendall(make_alert_bytes(40, version=ver))

    return handle
