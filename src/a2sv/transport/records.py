from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass, field
from typing import Any

from a2sv.transport.ciphers import group_name, version_name

# Content types
CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23
CT_HEARTBEAT = 24

# Handshake types
HS_HELLO_REQUEST = 0
HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2
HS_NEW_SESSION_TICKET = 4
HS_ENCRYPTED_EXTENSIONS = 8
HS_CERTIFICATE = 11
HS_SERVER_KEY_EXCHANGE = 12
HS_CERTIFICATE_REQUEST = 13
HS_SERVER_HELLO_DONE = 14
HS_CERTIFICATE_STATUS = 22

# Extensions
EXT_SERVER_NAME = 0
EXT_STATUS_REQUEST = 5
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_SCT = 18
EXT_PADDING = 21
EXT_EXTENDED_MASTER_SECRET = 23
EXT_SESSION_TICKET = 35
EXT_EARLY_DATA = 42
EXT_SUPPORTED_VERSIONS = 43
EXT_COOKIE = 44
EXT_PSK_KEY_EXCHANGE_MODES = 45
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01
EXT_HEARTBEAT = 15

ALERT_DESCRIPTIONS: dict[int, str] = {
    0: "close_notify", 1: "end_of_early_data", 10: "unexpected_message", 20: "bad_record_mac",
    21: "decryption_failed", 22: "record_overflow", 30: "decompression_failure",
    40: "handshake_failure", 41: "no_certificate", 42: "bad_certificate",
    43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired",
    46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
    49: "access_denied", 50: "decode_error", 51: "decrypt_error", 60: "export_restriction",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    86: "inappropriate_fallback", 90: "user_canceled", 100: "no_renegotiation",
    109: "missing_extension", 110: "unsupported_extension", 111: "certificate_unobtainable",
    112: "unrecognized_name", 113: "bad_certificate_status_response",
    114: "bad_certificate_hash_value", 115: "unknown_psk_identity", 116: "certificate_required",
    120: "no_application_protocol",
}

SSLV2_CIPHER_KINDS: dict[bytes, str] = {
    b"\x01\x00\x80": "SSL_CK_RC4_128_WITH_MD5",
    b"\x02\x00\x80": "SSL_CK_RC4_128_EXPORT40_WITH_MD5",
    b"\x03\x00\x80": "SSL_CK_RC2_128_CBC_WITH_MD5",
    b"\x04\x00\x80": "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
    b"\x05\x00\x80": "SSL_CK_IDEA_128_CBC_WITH_MD5",
    b"\x06\x00\x40": "SSL_CK_DES_64_CBC_WITH_MD5",
    b"\x07\x00\xc0": "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
    b"\x08\x00\x80": "SSL_CK_RC4_64_WITH_MD5",
}

MAX_RECORD_SIZE = 18432
MAX_HANDSHAKE_SIZE = 1 << 20  # 1 MiB cap against hostile length fields


class RecordError(ValueError):
    """Raised when a TLS/SSL record is malformed or truncated."""


def pack_u16(n: int) -> bytes:
    return struct.pack("!H", n)


def pack_u24(n: int) -> bytes:
    return struct.pack("!I", n)[1:]


def read_u16(buf: bytes, off: int = 0) -> int:
    if off + 2 > len(buf):
        raise RecordError("Truncated uint16")
    return struct.unpack_from("!H", buf, off)[0]


def read_u24(buf: bytes, off: int = 0) -> int:
    if off + 3 > len(buf):
        raise RecordError("Truncated uint24")
    return struct.unpack_from("!I", b"\x00" + buf[off : off + 3])[0]


def make_record(content_type: int, version: int, payload: bytes) -> bytes:
    if len(payload) > MAX_RECORD_SIZE:
        raise RecordError(f"Record payload too large: {len(payload)}")
    return struct.pack("!BHH", content_type, version, len(payload)) + payload


def make_handshake(msg_type: int, body: bytes, version: int = 0x0301) -> bytes:
    return make_record(CT_HANDSHAKE, version, bytes([msg_type]) + pack_u24(len(body)) + body)


def make_alert(level: int, description: int, version: int = 0x0303) -> bytes:
    return make_record(CT_ALERT, version, bytes([level, description]))


@dataclass
class TLSRecord:
    content_type: int
    version: int
    payload: bytes

    def pack(self) -> bytes:
        return make_record(self.content_type, self.version, self.payload)

    @classmethod
    def from_bytes(cls, data: bytes, offset: int = 0) -> tuple[TLSRecord, int]:
        if len(data) - offset < 5:
            raise RecordError("Truncated TLS record header")
        ct, ver, length = struct.unpack_from("!BHH", data, offset)
        if length > MAX_RECORD_SIZE:
            raise RecordError(f"Oversized TLS record: {length}")
        end = offset + 5 + length
        if end > len(data):
            raise RecordError("Truncated TLS record payload")
        return cls(ct, ver, data[offset + 5 : end]), end


async def read_record(reader: asyncio.StreamReader, timeout: float = 5.0) -> TLSRecord:
    hdr = await asyncio.wait_for(reader.readexactly(5), timeout=timeout)
    ct, ver, length = struct.unpack("!BHH", hdr)
    if length > MAX_RECORD_SIZE:
        raise RecordError(f"Oversized TLS record length {length}")
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=timeout) if length else b""
    return TLSRecord(ct, ver, payload)


@dataclass
class HandshakeMessage:
    msg_type: int
    body: bytes


def parse_handshake_stream(buffer: bytes) -> tuple[list[HandshakeMessage], bytes]:
    """Parse complete handshake messages out of a buffer; return (messages, remaining_bytes)."""
    msgs: list[HandshakeMessage] = []
    off = 0
    while off + 4 <= len(buffer):
        msg_type = buffer[off]
        length = read_u24(buffer, off + 1)
        if length > MAX_HANDSHAKE_SIZE:
            raise RecordError(f"Handshake message length {length} exceeds cap")
        if off + 4 + length > len(buffer):
            break
        msgs.append(HandshakeMessage(msg_type, buffer[off + 4 : off + 4 + length]))
        off += 4 + length
    return msgs, buffer[off:]


def build_sni_extension(hostname: str) -> bytes:
    name = hostname.encode("idna")
    entry = b"\x00" + pack_u16(len(name)) + name
    return pack_u16(len(entry)) + entry


def build_alpn_extension(protocols: list[str]) -> bytes:
    entries = b"".join(bytes([len(p.encode())]) + p.encode() for p in protocols if 0 < len(p.encode()) < 256)
    return pack_u16(len(entries)) + entries


def generate_key_shares(groups: list[int]) -> tuple[bytes, dict[int, object]]:
    """Generate real ECDHE key shares for TLS 1.3 ClientHello (x25519, secp256r1, secp384r1).

    Returns (extension_data_bytes, private_keys_by_group). Hybrid PQC groups get a random
    placeholder share sized per ML-KEM-768 encapsulation key (1184 bytes) + X25519 (32 bytes)
    so servers that support draft/standard hybrid groups can select them without crashing.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, x25519

    privs: dict[int, object] = {}
    entries: list[bytes] = []
    k: Any = None
    for g in groups:
        pub: bytes | None = None
        if g == 29:  # x25519
            k = x25519.X25519PrivateKey.generate()
            privs[g] = k
            pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        elif g == 23:  # secp256r1
            k = ec.generate_private_key(ec.SECP256R1())
            privs[g] = k
            pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        elif g == 24:  # secp384r1
            k = ec.generate_private_key(ec.SECP384R1())
            privs[g] = k
            pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        elif g in (4589, 25497):  # X25519MLKEM768 (0x11ec) / X25519Kyber768Draft00 (0x6399)
            pub = os.urandom(1184 + 32)
        elif g == 4588:  # SecP256r1MLKEM768
            k = ec.generate_private_key(ec.SECP256R1())
            privs[g] = k
            ec_pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            pub = os.urandom(1184) + ec_pub
        if pub is not None:
            entries.append(pack_u16(g) + pack_u16(len(pub)) + pub)
    if not entries:
        return b"\x00\x00", privs
    body = b"".join(entries)
    return pack_u16(len(body)) + body, privs


DEFAULT_GROUPS = [29, 23, 24, 25, 30, 256, 257]
DEFAULT_SIGALGS = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806,
    0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
]


def build_client_hello(
    *,
    ciphers: list[int],
    hello_version: int = 0x0303,
    record_version: int | None = None,
    sni: str | None = None,
    alpn: list[str] | None = None,
    groups: list[int] | None = None,
    sigalgs: list[int] | None = None,
    supported_versions: list[int] | None = None,
    compression: list[int] | None = None,
    random_bytes: bytes | None = None,
    session_id: bytes = b"",
    heartbeat: bool = True,
    secure_renegotiation: bool = True,
    renegotiation_data: bytes = b"",
    status_request: bool = True,
    session_ticket: bytes | None = b"",
    extended_master_secret: bool = True,
    sct: bool = True,
    early_data: bool = False,
    key_share_groups: list[int] | None = None,
    extra_extensions: dict[int, bytes] | None = None,
    padding_to: int | None = 512,
) -> tuple[bytes, dict[int, object]]:
    """Build a TLS/SSLv3/GmTLS ClientHello record. Returns (record_bytes, tls13_privkeys)."""
    if record_version is None:
        record_version = 0x0301 if hello_version >= 0x0301 and hello_version != 0x0101 else hello_version
    rnd = random_bytes if random_bytes is not None else os.urandom(32)
    if len(rnd) != 32:
        raise ValueError("Client random must be 32 bytes")
    comp = compression if compression is not None else [0]
    cipher_bytes = b"".join(pack_u16(c) for c in ciphers)

    exts: dict[int, bytes] = {}
    if sni:
        exts[EXT_SERVER_NAME] = build_sni_extension(sni)
    if alpn:
        exts[EXT_ALPN] = build_alpn_extension(alpn)
    if status_request:
        exts[EXT_STATUS_REQUEST] = b"\x01\x00\x00\x00\x00"
    if hello_version >= 0x0301:
        grp = groups if groups is not None else DEFAULT_GROUPS
        exts[EXT_SUPPORTED_GROUPS] = pack_u16(2 * len(grp)) + b"".join(pack_u16(g) for g in grp)
        exts[EXT_EC_POINT_FORMATS] = b"\x01\x00"
        if hello_version >= 0x0303 or supported_versions:
            sa = sigalgs if sigalgs is not None else DEFAULT_SIGALGS
            exts[EXT_SIGNATURE_ALGORITHMS] = pack_u16(2 * len(sa)) + b"".join(pack_u16(s) for s in sa)
    if sct:
        exts[EXT_SCT] = b""
    if extended_master_secret:
        exts[EXT_EXTENDED_MASTER_SECRET] = b""
    if session_ticket is not None:
        exts[EXT_SESSION_TICKET] = session_ticket
    if secure_renegotiation:
        exts[EXT_RENEGOTIATION_INFO] = bytes([len(renegotiation_data)]) + renegotiation_data
    if heartbeat:
        exts[EXT_HEARTBEAT] = b"\x01"  # peer_allowed_to_send
    if supported_versions:
        vers = b"".join(pack_u16(v) for v in supported_versions)
        exts[EXT_SUPPORTED_VERSIONS] = bytes([len(vers)]) + vers
        ks_groups = key_share_groups if key_share_groups is not None else [g for g in (groups or DEFAULT_GROUPS) if g in (29, 23, 24, 4589, 4588)]
        if not ks_groups:
            ks_groups = [29, 23]
        ks_data, privs = generate_key_shares(ks_groups)
        exts[EXT_KEY_SHARE] = ks_data
        exts[EXT_PSK_KEY_EXCHANGE_MODES] = b"\x01\x01"  # psk_dhe_ke
        if early_data:
            exts[EXT_EARLY_DATA] = b""
    else:
        privs = {}
    if extra_extensions:
        exts.update(extra_extensions)

    def encode_exts(d: dict[int, bytes]) -> bytes:
        return b"".join(pack_u16(k) + pack_u16(len(v)) + v for k, v in sorted(d.items()))

    ext_blob = encode_exts(exts)
    if padding_to and len(ext_blob) < padding_to and (256 <= len(ext_blob) < padding_to):
        pad_len = padding_to - len(ext_blob) - (4 if EXT_PADDING not in exts else 0)
        if pad_len > 0:
            exts[EXT_PADDING] = b"\x00" * pad_len
            ext_blob = encode_exts(exts)

    body = (
        pack_u16(hello_version)
        + rnd
        + bytes([len(session_id)])
        + session_id
        + pack_u16(len(cipher_bytes))
        + cipher_bytes
        + bytes([len(comp)])
        + bytes(comp)
    )
    if exts:
        body += pack_u16(len(ext_blob)) + ext_blob
    return make_handshake(HS_CLIENT_HELLO, body, record_version), privs


@dataclass
class ServerHello:
    legacy_version: int
    random: bytes
    session_id: bytes
    cipher: int
    compression: int
    extensions: dict[int, bytes] = field(default_factory=dict)

    @property
    def selected_version(self) -> int:
        if EXT_SUPPORTED_VERSIONS in self.extensions and len(self.extensions[EXT_SUPPORTED_VERSIONS]) >= 2:
            return read_u16(self.extensions[EXT_SUPPORTED_VERSIONS])
        return self.legacy_version

    @property
    def version_label(self) -> str:
        return version_name(self.selected_version)

    @property
    def alpn(self) -> str | None:
        raw = self.extensions.get(EXT_ALPN)
        if not raw or len(raw) < 3:
            return None
        try:
            ln = raw[2]
            if 3 + ln > len(raw):
                return None
            return raw[3 : 3 + ln].decode("ascii", "replace")
        except Exception:
            return None

    @property
    def secure_renegotiation(self) -> bool:
        return EXT_RENEGOTIATION_INFO in self.extensions

    @property
    def heartbeat_allowed(self) -> bool:
        raw = self.extensions.get(EXT_HEARTBEAT)
        return bool(raw and raw[0] == 1)

    @property
    def has_session_ticket(self) -> bool:
        return EXT_SESSION_TICKET in self.extensions

    @property
    def has_status_request(self) -> bool:
        return EXT_STATUS_REQUEST in self.extensions

    @property
    def has_early_data(self) -> bool:
        return EXT_EARLY_DATA in self.extensions

    @property
    def key_share_group(self) -> int | None:
        raw = self.extensions.get(EXT_KEY_SHARE)
        return read_u16(raw) if raw and len(raw) >= 2 else None

    @property
    def supported_groups(self) -> list[int]:
        raw = self.extensions.get(EXT_SUPPORTED_GROUPS)
        if not raw or len(raw) < 2:
            return []
        n = read_u16(raw)
        return [read_u16(raw, 2 + i) for i in range(0, min(n, len(raw) - 2), 2)]

    @property
    def has_downgrade_sentinel(self) -> bool:
        if self.selected_version >= 0x0304:
            return False  # RFC 8446 downgrade sentinel only applies when negotiating TLS 1.2 or below
        tail = self.random[-8:]
        if self.selected_version == 0x0303:
            return tail == b"\x44\x4f\x57\x4e\x47\x52\x44\x01"
        if 0x0300 <= self.selected_version <= 0x0302:
            return tail == b"\x44\x4f\x57\x4e\x47\x52\x44\x00"
        return False

    @classmethod
    def parse(cls, body: bytes) -> ServerHello:
        if len(body) < 38:
            raise RecordError("ServerHello too short")
        ver = read_u16(body, 0)
        rnd = body[2:34]
        sid_len = body[34]
        off = 35 + sid_len
        if off + 3 > len(body):
            raise RecordError("ServerHello session_id out of bounds")
        sid = body[35:off]
        cipher = read_u16(body, off)
        comp = body[off + 2]
        off += 3
        exts: dict[int, bytes] = {}
        if off + 2 <= len(body):
            ext_total = read_u16(body, off)
            off += 2
            end = min(len(body), off + ext_total)
            while off + 4 <= end:
                etype = read_u16(body, off)
                elen = read_u16(body, off + 2)
                off += 4
                if off + elen > end:
                    raise RecordError("Extension length out of bounds in ServerHello")
                exts[etype] = body[off : off + elen]
                off += elen
        return cls(ver, rnd, sid, cipher, comp, exts)


@dataclass
class DHEParams:
    p: bytes
    g: bytes
    ys: bytes
    signature: bytes = b""

    @property
    def bits(self) -> int:
        return int.from_bytes(self.p, "big").bit_length() if self.p else 0


@dataclass
class ECDHEParams:
    curve_type: int
    named_curve: int | None
    public_key: bytes
    signature: bytes = b""

    @property
    def curve_name(self) -> str:
        return group_name(self.named_curve) if self.named_curve is not None else f"curve_type_{self.curve_type}"


def parse_server_key_exchange(body: bytes, cipher_kex: str, version: int = 0x0303) -> DHEParams | ECDHEParams | bytes:
    try:
        if "DHE" in cipher_kex and "ECDHE" not in cipher_kex:
            off = 0
            p_len = read_u16(body, off)
            off += 2
            p = body[off : off + p_len]
            off += p_len
            g_len = read_u16(body, off)
            off += 2
            g = body[off : off + g_len]
            off += g_len
            ys_len = read_u16(body, off)
            off += 2
            ys = body[off : off + ys_len]
            off += ys_len
            if len(p) < 2 or len(ys) < 1:
                raise RecordError("Short DHE parameters")
            return DHEParams(p=p, g=g, ys=ys, signature=body[off:])
        if "ECDHE" in cipher_kex or cipher_kex in ("ECC",):
            if len(body) < 4:
                raise RecordError("Short ECDHE SKE")
            ctype = body[0]
            curve = read_u16(body, 1) if ctype == 3 else None
            plen = body[3]
            if 4 + plen > len(body):
                raise RecordError("ECDHE pubkey out of bounds")
            return ECDHEParams(ctype, curve, body[4 : 4 + plen], body[4 + plen :])
    except RecordError:
        raise
    except Exception as exc:
        raise RecordError(f"Malformed ServerKeyExchange: {exc}") from exc
    return body


def parse_certificate_list(body: bytes) -> list[bytes]:
    """Parse TLS <=1.2 Certificate message into DER certificates."""
    if len(body) < 3:
        raise RecordError("Certificate message too short")
    total = read_u24(body, 0)
    off = 3
    end = min(len(body), 3 + total)
    certs: list[bytes] = []
    while off + 3 <= end:
        clen = read_u24(body, off)
        off += 3
        if off + clen > end:
            raise RecordError("Certificate entry exceeds declared length")
        certs.append(body[off : off + clen])
        off += clen
    return certs


@dataclass
class Alert:
    level: int
    description: int

    @property
    def name(self) -> str:
        return ALERT_DESCRIPTIONS.get(self.description, f"alert_{self.description}")

    def __str__(self) -> str:
        lvl = {1: "warning", 2: "fatal"}.get(self.level, str(self.level))
        return f"{lvl}:{self.name}({self.description})"


@dataclass
class ServerFlight:
    server_hello: ServerHello | None = None
    certificates_der: list[bytes] = field(default_factory=list)
    server_key_exchange: DHEParams | ECDHEParams | bytes | None = None
    certificate_request: bytes | None = None
    certificate_status: bytes | None = None
    new_session_ticket: bytes | None = None
    alerts: list[Alert] = field(default_factory=list)
    hello_done: bool = False
    encrypted_records: int = 0
    raw_records: list[TLSRecord] = field(default_factory=list)
    closed_cleanly: bool = False

    @property
    def fatal_alert(self) -> Alert | None:
        for a in self.alerts:
            if a.level == 2:
                return a
        return self.alerts[-1] if self.alerts else None


async def read_server_flight(
    reader: asyncio.StreamReader,
    timeout: float = 5.0,
    stop_after_hello: bool = False,
    max_records: int = 64,
) -> ServerFlight:
    """Read ServerHello..ServerHelloDone (or TLS 1.3 ServerHello + first encrypted flight).

    Correctly reassembles handshake messages fragmented across records and multiple
    handshake messages coalesced into one record.
    """
    from a2sv.transport.ciphers import get_cipher

    flight = ServerFlight()
    hs_buffer = b""
    for _ in range(max_records):
        try:
            rec = await read_record(reader, timeout=timeout)
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError, asyncio.TimeoutError):
            break
        flight.raw_records.append(rec)
        if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
            for i in range(0, len(rec.payload) - 1, 2):
                flight.alerts.append(Alert(rec.payload[i], rec.payload[i + 1]))
            break
        if rec.content_type == CT_APPLICATION_DATA:
            flight.encrypted_records += 1
            # TLS 1.3 server sends encrypted handshake flight right after ServerHello.
            if flight.server_hello and flight.server_hello.selected_version >= 0x0304:
                break
            continue
        if rec.content_type != CT_HANDSHAKE:
            continue
        hs_buffer += rec.payload
        try:
            msgs, hs_buffer = parse_handshake_stream(hs_buffer)
        except RecordError:
            break
        for msg in msgs:
            if msg.msg_type == HS_SERVER_HELLO:
                try:
                    flight.server_hello = ServerHello.parse(msg.body)
                except RecordError:
                    return flight
                if stop_after_hello:
                    return flight
            elif msg.msg_type == HS_CERTIFICATE:
                if not flight.certificates_der:
                    try:
                        flight.certificates_der = parse_certificate_list(msg.body)
                    except RecordError:
                        pass
            elif msg.msg_type == HS_SERVER_KEY_EXCHANGE:
                kex = ""
                ver = 0x0303
                if flight.server_hello:
                    cs = get_cipher(flight.server_hello.cipher)
                    kex = cs.kex if cs else ""
                    ver = flight.server_hello.selected_version
                try:
                    flight.server_key_exchange = parse_server_key_exchange(msg.body, kex, ver)
                except RecordError:
                    flight.server_key_exchange = msg.body
            elif msg.msg_type == HS_CERTIFICATE_REQUEST:
                flight.certificate_request = msg.body
            elif msg.msg_type == HS_CERTIFICATE_STATUS:
                flight.certificate_status = msg.body
            elif msg.msg_type == HS_NEW_SESSION_TICKET:
                flight.new_session_ticket = msg.body
            elif msg.msg_type == HS_SERVER_HELLO_DONE:
                flight.hello_done = True
                return flight
        if flight.server_hello and flight.server_hello.selected_version >= 0x0304 and flight.encrypted_records:
            return flight
    return flight


# ---------------- SSLv2 (DROWN) ----------------

def build_sslv2_client_hello(
    challenge: bytes | None = None,
    cipher_kinds: list[bytes] | None = None,
    version: int = 0x0002,
) -> bytes:
    chal = challenge if challenge is not None else b"A" * 16
    kinds = cipher_kinds if cipher_kinds is not None else list(SSLV2_CIPHER_KINDS.keys())
    specs = b"".join(kinds)
    body = (
        b"\x01"
        + pack_u16(version)
        + pack_u16(len(specs))
        + pack_u16(0)
        + pack_u16(len(chal))
        + specs
        + chal
    )
    if len(body) > 0x7FFF:
        raise RecordError("SSLv2 ClientHello too large")
    return struct.pack("!H", 0x8000 | len(body)) + body


@dataclass
class SSLv2ServerHello:
    session_id_hit: int
    cert_type: int
    version: int
    certificate_der: bytes
    cipher_specs: list[str]
    connection_id: bytes


def parse_sslv2_message(data: bytes) -> SSLv2ServerHello | None:
    if len(data) < 3:
        raise RecordError("SSLv2 record too short")
    if data[0] & 0x80:
        length = ((data[0] & 0x7F) << 8) | data[1]
        hdr = 2
    else:
        if len(data) < 3:
            raise RecordError("SSLv2 3-byte header truncated")
        length = ((data[0] & 0x3F) << 8) | data[1]
        hdr = 3
    payload = data[hdr : hdr + length]
    if not payload:
        raise RecordError("Empty SSLv2 payload")
    msg_type = payload[0]
    if msg_type == 0x04:  # SERVER-HELLO
        if len(payload) < 11:
            raise RecordError("SSLv2 ServerHello truncated")
        hit, ctype = payload[1], payload[2]
        ver = read_u16(payload, 3)
        clen = read_u16(payload, 5)
        slen = read_u16(payload, 7)
        idlen = read_u16(payload, 9)
        off = 11
        if off + clen + slen + idlen > len(payload):
            raise RecordError("SSLv2 ServerHello fields out of bounds")
        cert = payload[off : off + clen]
        off += clen
        specs_raw = payload[off : off + slen]
        off += slen
        conn_id = payload[off : off + idlen]
        specs = [SSLV2_CIPHER_KINDS.get(specs_raw[i : i + 3], specs_raw[i : i + 3].hex()) for i in range(0, len(specs_raw) - 2, 3)]
        return SSLv2ServerHello(hit, ctype, ver, cert, specs, conn_id)
    if msg_type == 0x00:  # ERROR
        return None
    return None
