#!/usr/bin/env python3
"""Isolated deterministic TLS/PKI vulnerability lab for A2SV v2.0.

SECURITY WARNING: Every listener in this process is INTENTIONALLY VULNERABLE
(except the explicitly marked *patched* / *modern* control endpoints).
Run ONLY on an isolated internal container network (`internal: true`).

Generates fresh ephemeral certificates at startup (no static private keys in Git)
and serves both scripted wire-level vulnerability oracles (Heartbleed, Early-CCS,
POODLE, FREAK, Logjam, DROWN, CRIME, Anon-DH, SWEET32, ROBOT, Ticketbleed,
Sloth, Raccoon, insecure renegotiation, missing TLS 1.3 downgrade sentinel) and
real OpenSSL (`ssl` module) endpoints for modern TLS 1.2/1.3 + PKI fixtures.
"""
from __future__ import annotations

import datetime
import http.server
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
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

BIND_HOST = os.environ.get("LAB_BIND", "0.0.0.0")
PORT_OFFSET = int(os.environ.get("LAB_PORT_OFFSET", "0"))


# ------------------------------ Ephemeral PKI ------------------------------

@dataclass
class CertMaterial:
    cert_pem: bytes
    key_pem: bytes
    cert_der: bytes
    private_key: rsa.RSAPrivateKey
    cert_path: Path
    key_path: Path


def _issue_cert(
    out_dir: Path,
    name: str,
    cn: str,
    *,
    bits: int = 2048,
    days_not_before: int = -2,
    days_not_after: int = 365,
    sans_dns: tuple[str, ...] = ("good.lab.a2sv.test", "localhost", "lab"),
    sans_ips: tuple[str, ...] = ("127.0.0.1",),
    issuer_cert: x509.Certificate | None = None,
    issuer_key: rsa.RSAPrivateKey | None = None,
) -> CertMaterial:
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    sans: list[x509.GeneralName] = [x509.DNSName(d) for d in sans_dns]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in sans_ips]
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days_not_before))
        .not_valid_after(now + datetime.timedelta(days=days_not_after))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_path = out_dir / f"{name}.crt.pem"
    key_path = out_dir / f"{name}.key.pem"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    key_path.chmod(0o600)
    return CertMaterial(cert_pem, key_pem, cert.public_bytes(serialization.Encoding.DER), key, cert_path, key_path)


# ------------------------- Scripted TLS wire emulators -------------------------

@dataclass
class ClientHelloInfo:
    hello_version: int
    session_id: bytes
    ciphers: list[int]
    compression: list[int]
    extensions: dict[int, bytes] = field(default_factory=dict)

    @property
    def max_supported_version(self) -> int:
        raw = self.extensions.get(43)
        if raw and len(raw) >= 3:
            n = raw[0]
            vers = [read_u16(raw, 1 + i) for i in range(0, min(n, len(raw) - 1), 2)]
            return max(vers) if vers else self.hello_version
        return self.hello_version


def parse_client_hello(raw: bytes) -> ClientHelloInfo | None:
    if len(raw) < 9 or raw[0] != 0x16 or raw[5] != 0x01:
        return None
    hlen = read_u24(raw, 6)
    body = raw[9 : 9 + hlen]
    if len(body) < 38:
        return None
    hver = read_u16(body, 0)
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
    return ClientHelloInfo(hver, sid, ciphers, comp, exts)


def _recv_n(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def read_first_flight(sock: socket.socket) -> bytes:
    first = _recv_n(sock, 2)
    if len(first) < 2:
        return first
    if first[0] & 0x80 and first[0] != 0x16:
        length = ((first[0] & 0x7F) << 8) | first[1]
        return first + _recv_n(sock, length)
    rest = _recv_n(sock, 3)
    if len(rest) < 3:
        return first + rest
    return first + rest + _recv_n(sock, struct.unpack("!H", rest[1:3])[0])


def server_hello(
    *,
    version: int = 0x0303,
    cipher: int = 0xC02F,
    compression: int = 0,
    session_id: bytes = b"",
    random_bytes: bytes | None = None,
    extensions: dict[int, bytes] | None = None,
    supported_version_ext: int | None = None,
) -> bytes:
    rnd = random_bytes if random_bytes is not None else os.urandom(32)
    body = pack_u16(version) + rnd + bytes([len(session_id)]) + session_id + pack_u16(cipher) + bytes([compression])
    exts = dict(extensions or {})
    if supported_version_ext is not None:
        exts[43] = pack_u16(supported_version_ext)
    if exts:
        blob = b"".join(pack_u16(k) + pack_u16(len(v)) + v for k, v in exts.items())
        body += pack_u16(len(blob)) + blob
    return make_handshake(2, body, 0x0303 if version >= 0x0301 else version)


def certificate_msg(cert_der: bytes, version: int = 0x0303) -> bytes:
    entry = struct.pack("!I", len(cert_der))[1:] + cert_der
    return make_handshake(11, struct.pack("!I", len(entry))[1:] + entry, version)


def ske_dhe(bits: int = 512, ys: bytes | None = None, version: int = 0x0303) -> bytes:
    nbytes = bits // 8
    p_int = (1 << (bits - 1)) | ((1 << (bits - 2)) + 12345)
    p = p_int.to_bytes(nbytes, "big")
    pub = ys if ys is not None else (b"\x55" * (nbytes - 1))
    body = (
        pack_u16(len(p)) + p + pack_u16(1) + b"\x02" + pack_u16(len(pub)) + pub
        + b"\x04\x01" + pack_u16(4) + b"\x00" * 4
    )
    return make_handshake(12, body, version)


def alert(desc: int, version: int = 0x0303) -> bytes:
    return make_record(CT_ALERT, version, bytes([2, desc]))


def heartbleed_handler(cert: CertMaterial, vulnerable: bool) -> Callable[[socket.socket, bytes], None]:
    def handle(conn: socket.socket, first: bytes) -> None:
        ch = parse_client_hello(first)
        if not ch:
            return
        cipher = next((c for c in ch.ciphers if c in (0xC02F, 0x002F, 0x0035)), 0x002F)
        ver = min(ch.hello_version, 0x0303)
        if ver < 0x0301:
            conn.sendall(alert(70, 0x0300))
            return
        conn.sendall(
            server_hello(version=ver, cipher=cipher, session_id=ch.session_id, extensions={15: b"\x01", 0xFF01: b"\x00"})
            + certificate_msg(cert.cert_der, ver)
            + make_handshake(14, b"", ver)
        )
        hdr = _recv_n(conn, 5)
        if len(hdr) < 5 or hdr[0] != CT_HEARTBEAT:
            return
        _recv_n(conn, read_u16(hdr, 3))
        if vulnerable:
            leaked = b"A" * 16 + b"A2SV_LAB_SECRET_CANARY:" + os.urandom(24).hex().encode()
            conn.sendall(make_record(CT_HEARTBEAT, ver, b"\x02" + pack_u16(len(leaked)) + leaked))
        else:
            conn.sendall(alert(10, ver))

    return handle


def ccs_handler(cert: CertMaterial, vulnerable: bool) -> Callable[[socket.socket, bytes], None]:
    def handle(conn: socket.socket, first: bytes) -> None:
        ch = parse_client_hello(first)
        if not ch:
            return
        ver = min(ch.hello_version, 0x0303)
        cipher = next((c for c in ch.ciphers if c in (0xC02F, 0x0033, 0x002F)), 0x002F)
        conn.sendall(
            server_hello(version=ver, cipher=cipher, session_id=ch.session_id, extensions={0xFF01: b"\x00"})
            + certificate_msg(cert.cert_der, ver)
            + make_handshake(14, b"", ver)
        )
        hdr = _recv_n(conn, 5)
        if len(hdr) < 5 or hdr[0] != CT_CHANGE_CIPHER_SPEC:
            conn.sendall(alert(10, ver))
            return
        _recv_n(conn, read_u16(hdr, 3))
        if not vulnerable:
            conn.sendall(alert(10, ver))
            return
        conn.settimeout(2.5)
        hdr2 = _recv_n(conn, 5)
        if len(hdr2) >= 5:
            _recv_n(conn, read_u16(hdr2, 3))
        conn.sendall(alert(20, ver))

    return handle


def legacy_handler(cert: CertMaterial, mode: str) -> Callable[[socket.socket, bytes], None]:
    constant_ys = b"\x77" * 63

    def handle(conn: socket.socket, first: bytes) -> None:
        if mode == "drown" and first and first[0] & 0x80 and first[0] != 0x16:
            specs = b"\x07\x00\xc0\x05\x00\x80"
            conn_id = b"\x11" * 16
            body = (
                b"\x04\x00\x01" + pack_u16(0x0002)
                + pack_u16(len(cert.cert_der)) + pack_u16(len(specs)) + pack_u16(len(conn_id))
                + cert.cert_der + specs + conn_id
            )
            conn.sendall(struct.pack("!H", 0x8000 | len(body)) + body)
            return
        ch = parse_client_hello(first)
        if not ch:
            return
        hver = ch.hello_version
        if hver == 0x0300:
            if mode == "poodle":
                conn.sendall(
                    server_hello(version=0x0300, cipher=0x002F, session_id=ch.session_id)
                    + certificate_msg(cert.cert_der, 0x0300)
                    + make_handshake(14, b"", 0x0300)
                )
            else:
                conn.sendall(alert(70, 0x0300))
            return
        ver = min(hver, 0x0303)
        if mode in ("sentinel_missing", "early_data") and ch.max_supported_version <= 0x0303:
            tail = b"\x00" * 8 if mode == "sentinel_missing" else b"\x44\x4f\x57\x4e\x47\x52\x44\x01"
            conn.sendall(
                server_hello(
                    version=0x0303, cipher=0xC02F, random_bytes=b"\x00" * 24 + tail, extensions={0xFF01: b"\x00"}
                )
                + certificate_msg(cert.cert_der, 0x0303)
                + make_handshake(14, b"", 0x0303)
            )
            return
        if mode == "early_data" and 43 in ch.extensions and ch.max_supported_version == 0x0304:
            ks = ch.extensions.get(51, b"\x00\x1d")
            sel_group = read_u16(ks, 2) if len(ks) >= 4 else 29
            conn.sendall(
                server_hello(
                    version=0x0303,
                    cipher=0x1301,
                    session_id=ch.session_id,
                    random_bytes=b"\x01" * 32,
                    supported_version_ext=0x0304,
                    extensions={51: pack_u16(sel_group) + pack_u16(32) + b"\x01" * 32, 42: b""},
                )
                + make_record(CT_CHANGE_CIPHER_SPEC, 0x0303, b"\x01")
                + make_record(CT_APPLICATION_DATA, 0x0303, b"\x17" * 64)
            )
            return

        chosen = 0xC02F
        ske = b""
        send_cert = True
        comp = 0
        sid = ch.session_id if len(ch.session_id) <= 32 else b""
        exts: dict[int, bytes] = {} if mode == "reneg_insecure" else {0xFF01: b"\x00"}

        def pick(cands: list[int]) -> int | None:
            return next((c for c in ch.ciphers if c in cands), None)

        if mode == "weak_suites":
            # Combined FREAK (EXPORT) + Logjam (512-bit DHE) + SWEET32 (3DES) + Anonymous DH + CRIME oracle.
            if (c := pick([0x0008, 0x0006, 0x0003, 0x0062])):
                chosen = c
            elif (c := pick([0x0033, 0x0039])):
                chosen = c
                ske = ske_dhe(bits=512, version=ver)
            elif (c := pick([0x000A, 0xC012, 0xC008])):
                chosen = c
            elif (c := pick([0x003A, 0x0018, 0x0034, 0xC019])):
                chosen = c
                send_cert = False
            else:
                chosen = pick([0xC02F, 0x002F]) or 0x002F
                if 1 in ch.compression:
                    comp = 1
        elif mode == "raccoon" and (c := pick([0x009E, 0x009F, 0x0033, 0x0039, 0x0067, 0x006B])):
            chosen = c
            ske = ske_dhe(bits=2048, ys=constant_ys, version=ver)
        elif mode == "ticketbleed":
            chosen = pick([0xC02F, 0x002F]) or 0x002F
            if len(ch.session_id) == 16:
                sid = ch.session_id + b"\xde\xad\xbe\xef" * 4
            exts[35] = b""
        elif mode in ("robot", "robot_uniform"):
            chosen = pick([0x002F, 0x0035]) or 0x002F
        elif mode in ("sloth", "reneg_insecure", "safe"):
            sa = ch.extensions.get(13)
            sigs = (
                [read_u16(sa, 2 + i) for i in range(0, min(read_u16(sa, 0), len(sa) - 2), 2)]
                if sa and len(sa) >= 4
                else []
            )
            if mode == "sloth" and sigs:
                if all(s in (0x0201, 0x0203) for s in sigs):
                    chosen = pick([0xC014, 0x002F, 0xC013]) or 0x002F
                elif 0x0101 in sigs:
                    chosen = pick([0xC02F, 0x002F]) or 0x002F
            elif sigs and all(s < 0x0401 for s in sigs):
                conn.sendall(alert(40, ver))
                return
            else:
                strong = pick([0xC02F, 0xC030, 0xC027, 0x002F, 0x0035, 0xC014])
                if strong is None:
                    conn.sendall(alert(40, ver))
                    return
                chosen = strong

        out = server_hello(version=ver, cipher=chosen, compression=comp, session_id=sid, extensions=exts)
        if send_cert:
            out += certificate_msg(cert.cert_der, ver)
        out += ske + make_handshake(14, b"", ver)
        conn.sendall(out)

        if mode in ("robot", "robot_uniform"):
            conn.settimeout(2.0)
            hdr = _recv_n(conn, 5)
            if len(hdr) < 5:
                return
            payload = _recv_n(conn, read_u16(hdr, 3))
            if hdr[0] == CT_HANDSHAKE and payload and payload[0] == 16:
                elen = read_u16(payload, 4)
                enc_pms = payload[6 : 6 + elen]
                _ = _recv_n(conn, 55)  # drain CCS + Finished so close doesn't emit TCP RST
                nums = cert.private_key.private_numbers()
                pub = nums.public_numbers
                k = (pub.n.bit_length() + 7) // 8
                em = pow(int.from_bytes(enc_pms, "big"), nums.d, pub.n).to_bytes(k, "big")
                sep = em.find(b"\x00", 2)
                if em.startswith(b"\x00\x02") and sep >= 10 and (k - sep - 1) == 48 and mode == "robot":
                    conn.sendall(make_record(CT_APPLICATION_DATA, ver, b"\x00" * 32))
                    return
                conn.sendall(alert(40, ver))

    return handle


# ------------------------------ Real OpenSSL TLS ------------------------------

class _QuietHTTPS(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b'{"lab":"a2sv","service":"modern-control","hsts":true}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return


def serve_real_tls(port: int, mat: CertMaterial, *, modern: bool = True, http_hsts: bool = False) -> threading.Thread:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if modern:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    else:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    ctx.load_cert_chain(str(mat.cert_path), str(mat.key_path))

    def run() -> None:
        if http_hsts:
            srv = http.server.ThreadingHTTPServer((BIND_HOST, port), _QuietHTTPS)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            srv.serve_forever()
            return
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((BIND_HOST, port))
        lsock.listen(128)
        while True:
            conn, _ = lsock.accept()
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(2.0)
                    tls.recv(1024)
            except Exception:
                conn.close()

    t = threading.Thread(target=run, daemon=True, name=f"real-tls-{port}")
    t.start()
    return t


def serve_smtp_starttls(port: int, mat: CertMaterial) -> threading.Thread:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.load_cert_chain(str(mat.cert_path), str(mat.key_path))

    def client(conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            conn.sendall(b"220 lab.a2sv.test ESMTP Postfix-lab\r\n")
            f = conn.makefile("rb")
            while line := f.readline():
                cmd = line.strip().upper()
                if cmd.startswith(b"EHLO"):
                    conn.sendall(
                        b"250-lab.a2sv.test\r\n250-STARTTLS\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN\r\n"
                    )
                elif cmd.startswith(b"STARTTLS"):
                    conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    f.close()
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(64)
                    except Exception:
                        pass
                    return
                elif cmd.startswith(b"QUIT"):
                    conn.sendall(b"221 Bye\r\n")
                    return
                else:
                    conn.sendall(b"250 OK\r\n")
        except Exception:
            pass
        finally:
            conn.close()

    def run() -> None:
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((BIND_HOST, port))
        lsock.listen(64)
        while True:
            conn, _ = lsock.accept()
            threading.Thread(target=client, args=(conn,), daemon=True).start()

    t = threading.Thread(target=run, daemon=True, name="smtp-starttls")
    t.start()
    return t


def serve_raw(port: int, handler: Callable[[socket.socket, bytes], None]) -> threading.Thread:
    def client(conn: socket.socket) -> None:
        try:
            conn.settimeout(4.0)
            first = read_first_flight(conn)
            if first:
                handler(conn, first)
        except Exception:
            pass
        finally:
            conn.close()

    def run() -> None:
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((BIND_HOST, port))
        lsock.listen(128)
        while True:
            conn, _ = lsock.accept()
            threading.Thread(target=client, args=(conn,), daemon=True).start()

    t = threading.Thread(target=run, daemon=True, name=f"raw-{port}")
    t.start()
    return t


class _HealthHandler(http.server.BaseHTTPRequestHandler):
    endpoints: dict[int, dict[str, str]] = {}

    def do_GET(self) -> None:  # noqa: N802
        payload = json.dumps({"status": "ok", "endpoints": self.endpoints}, indent=2).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:
        return


def main() -> None:
    cert_dir = Path(os.environ.get("LAB_CERT_DIR", tempfile.mkdtemp(prefix="a2sv-lab-certs-")))
    cert_dir.mkdir(parents=True, exist_ok=True)
    if PORT_OFFSET:
        print(f"[lab] using port offset +{PORT_OFFSET}", flush=True)
    print(f"[lab] generating ephemeral PKI fixtures in {cert_dir}", flush=True)
    good = _issue_cert(cert_dir, "good", "good.lab.a2sv.test")
    shared = _issue_cert(cert_dir, "shared-drown", "shared.lab.a2sv.test", sans_dns=("shared.lab.a2sv.test", "localhost"))
    expired = _issue_cert(cert_dir, "expired", "expired.lab.a2sv.test", days_not_before=-400, days_not_after=-10)
    wronghost = _issue_cert(
        cert_dir, "wronghost", "wrong.example.invalid", sans_dns=("wrong.example.invalid",), sans_ips=()
    )
    weak = _issue_cert(cert_dir, "weak1024", "weak.lab.a2sv.test", bits=1024)

    # Export public certs (NOT private keys) so operators can trust the lab CA if desired.
    (cert_dir / "README-public-certs.txt").write_text(
        "Public certificates only. Private keys live in this ephemeral tmpfs and are never published.\n"
    )

    endpoints: dict[int, dict[str, str]] = {}

    def reg(port: int, kind: str, expect: str, thread: threading.Thread) -> None:
        endpoints[port + PORT_OFFSET] = {"type": kind, "expect": expect}
        print(f"[lab] listening :{port + PORT_OFFSET:<5} {kind:<22} -> {expect}", flush=True)

    raw = serve_raw
    real = serve_real_tls
    reg(8443, "heartbleed-vuln", "heartbleed=VULNERABLE", raw(8443 + PORT_OFFSET, heartbleed_handler(good, True)))
    reg(9443, "heartbleed-patched", "heartbleed=NOT_VULNERABLE", raw(9443 + PORT_OFFSET, heartbleed_handler(good, False)))
    reg(8444, "early-ccs-vuln", "ccs=VULNERABLE", raw(8444 + PORT_OFFSET, ccs_handler(good, True)))
    reg(9444, "early-ccs-patched", "ccs=NOT_VULNERABLE", raw(9444 + PORT_OFFSET, ccs_handler(good, False)))
    reg(8445, "sslv3-poodle", "poodle=VULNERABLE", raw(8445 + PORT_OFFSET, legacy_handler(good, "poodle")))
    reg(
        8446,
        "weak-suites",
        "freak/logjam/sweet32/anonymous/crime",
        raw(8446 + PORT_OFFSET, legacy_handler(shared, "weak_suites")),
    )
    reg(8447, "sslv2-drown", "drown=VULNERABLE + key_reuse", raw(8447 + PORT_OFFSET, legacy_handler(shared, "drown")))
    reg(
        8448,
        "modern-tls13-https",
        "control: TLS1.2/1.3 + HSTS",
        real(8448 + PORT_OFFSET, good, modern=True, http_hsts=True),
    )
    reg(8449, "expired-cert", "expiry=VULNERABLE", real(8449 + PORT_OFFSET, expired, modern=True))
    reg(8450, "wrong-hostname", "hostname=VULNERABLE", real(8450 + PORT_OFFSET, wronghost, modern=True))
    reg(8451, "rsa-1024-weak-key", "weak_keys=VULNERABLE", real(8451 + PORT_OFFSET, weak, modern=False))
    reg(8452, "robot-strong-oracle", "robot=VULNERABLE", raw(8452 + PORT_OFFSET, legacy_handler(good, "robot")))
    reg(8453, "robot-uniform", "robot=NOT_VULNERABLE", raw(8453 + PORT_OFFSET, legacy_handler(good, "robot_uniform")))
    reg(8454, "ticketbleed", "ticketbleed=VULNERABLE", raw(8454 + PORT_OFFSET, legacy_handler(good, "ticketbleed")))
    reg(
        8455,
        "reneg-sloth",
        "renegotiation=VULNERABLE (+sloth)",
        raw(8455 + PORT_OFFSET, legacy_handler(good, "reneg_insecure")),
    )
    reg(
        8456,
        "tls13-downgrade-0rtt",
        "tls13=VULNERABLE (sentinel+0rtt)",
        raw(8456 + PORT_OFFSET, legacy_handler(good, "early_data")),
    )
    reg(8457, "raccoon-static-dh", "raccoon=VULNERABLE", raw(8457 + PORT_OFFSET, legacy_handler(good, "raccoon")))
    reg(9445, "patched-control", "legacy checks NOT_VULNERABLE", raw(9445 + PORT_OFFSET, legacy_handler(good, "safe")))
    reg(2525, "smtp-starttls", "starttls=smtp + protocols TLS1.0", serve_smtp_starttls(2525 + PORT_OFFSET, good))
    reg(8000, "http-health", "lab catalog JSON", threading.current_thread())

    _HealthHandler.endpoints = endpoints
    print(f"[lab] ALL LISTENERS READY — health on :{8000 + PORT_OFFSET}", flush=True)
    http.server.ThreadingHTTPServer((BIND_HOST, 8000 + PORT_OFFSET), _HealthHandler).serve_forever()


if __name__ == "__main__":
    main()
