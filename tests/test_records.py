from __future__ import annotations

import asyncio
import os
import struct

import pytest
from conftest import build_mock_certificate, build_mock_server_hello, parse_client_hello_bytes
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from a2sv.transport.records import (
    CT_APPLICATION_DATA,
    EXT_ALPN,
    EXT_HEARTBEAT,
    EXT_RENEGOTIATION_INFO,
    RecordError,
    ServerHello,
    TLSRecord,
    build_client_hello,
    build_sslv2_client_hello,
    make_handshake,
    pack_u16,
    parse_certificate_list,
    parse_handshake_stream,
    parse_server_key_exchange,
    parse_sslv2_message,
    read_server_flight,
)
from a2sv.transport.tls12_client import CBCState, tls_prf


def test_client_hello_extensions_and_sni():
    pkt, privs = build_client_hello(
        ciphers=[0x1301, 0xC02F],
        hello_version=0x0303,
        sni="example.test",
        alpn=["h2", "http/1.1"],
        supported_versions=[0x0304, 0x0303],
    )
    ch = parse_client_hello_bytes(pkt)
    assert ch is not None
    assert ch.sni == "example.test"
    assert 0x1301 in ch.ciphers and 0xC02F in ch.ciphers
    assert ch.extensions[EXT_HEARTBEAT] == b"\x01"
    assert ch.extensions[EXT_RENEGOTIATION_INFO] == b"\x00"
    assert ch.max_supported_version == 0x0304
    assert 29 in privs or 23 in privs
    assert len(pkt) >= 512  # padding extension applied


def test_client_hello_no_sni_and_sslv3():
    pkt, privs = build_client_hello(
        ciphers=[0x002F, 0x000A], hello_version=0x0300, record_version=0x0300,
        groups=[], sigalgs=[], alpn=None, heartbeat=False, status_request=False,
        session_ticket=None, extended_master_secret=False, sct=False, padding_to=None,
    )
    ch = parse_client_hello_bytes(pkt)
    assert ch is not None
    assert ch.hello_version == 0x0300
    assert ch.record_version == 0x0300
    assert ch.sni is None
    assert privs == {}


def test_server_hello_parse_alpn_sentinel_early_data():
    alpn = pack_u16(3) + b"\x02h2"
    rnd = b"\x00" * 24 + b"\x44\x4f\x57\x4e\x47\x52\x44\x01"
    rec = build_mock_server_hello(
        version=0x0303, cipher=0xC02F, random_bytes=rnd,
        extensions={EXT_ALPN: alpn, EXT_RENEGOTIATION_INFO: b"\x00", 42: b"", 15: b"\x01"},
    )
    msgs, rest = parse_handshake_stream(rec[5:])
    assert rest == b""
    sh = ServerHello.parse(msgs[0].body)
    assert sh.alpn == "h2"
    assert sh.has_downgrade_sentinel is True
    assert sh.has_early_data is True
    assert sh.secure_renegotiation is True
    assert sh.heartbeat_allowed is True
    assert sh.version_label == "TLS1.2"


def test_handshake_fragmentation_and_coalescing():
    m1 = b"\x02\x00\x00\x03abc"
    m2 = b"\x0e\x00\x00\x00"
    combined = m1[:5] + m1[5:] + m2
    # Fragment across arbitrary byte boundaries
    part1, part2 = combined[:6], combined[6:]
    msgs1, rem = parse_handshake_stream(part1)
    assert msgs1 == []
    msgs2, rem2 = parse_handshake_stream(rem + part2)
    assert rem2 == b""
    assert [m.msg_type for m in msgs2] == [2, 14]
    assert msgs2[0].body == b"abc"


@pytest.mark.parametrize("bad", [
    b"", b"\x16\x03", b"\x16\x03\x03\xff\xff",
    b"\x02\x00", b"\x02\x00\x00\x05ab",
])
def test_malformed_records_raise_record_error_not_struct_error(bad: bytes):
    with pytest.raises(RecordError):
        if bad.startswith(b"\x02"):
            ServerHello.parse(bad[4:])
        else:
            TLSRecord.from_bytes(bad)


def test_oversized_handshake_length_capped():
    buf = b"\x0b\xff\xff\xff" + b"\x00" * 10
    with pytest.raises(RecordError):
        parse_handshake_stream(buf)


def test_certificate_list_bounds():
    cert_der = b"\x30\x03\x02\x01\x01"
    rec = build_mock_certificate(cert_der)
    msgs, _ = parse_handshake_stream(rec[5:])
    assert parse_certificate_list(msgs[0].body) == [cert_der]
    with pytest.raises(RecordError):
        parse_certificate_list(b"\x00\x00\x06\x00\x00\x10short")


def test_dhe_and_ecdhe_ske_parsing():
    p = ((1 << 511) | 7).to_bytes(64, "big")
    body = pack_u16(64) + p + pack_u16(1) + b"\x02" + pack_u16(64) + b"\x11" * 64 + b"\x04\x01\x00\x04abcd"
    ske = parse_server_key_exchange(body, "DHE", 0x0303)
    assert ske.bits == 512
    ecdhe = parse_server_key_exchange(b"\x03\x00\x1d\x20" + b"\x09" * 32, "ECDHE", 0x0303)
    assert ecdhe.named_curve == 29
    assert ecdhe.curve_name == "x25519"


def test_sslv2_roundtrip():
    pkt = build_sslv2_client_hello()
    assert pkt[0] & 0x80
    cert_b = b"\x30\x03\x02\x01\x01"
    body = b"\x04\x00\x01\x00\x02" + pack_u16(len(cert_b)) + pack_u16(3) + pack_u16(4) + cert_b + b"\x07\x00\xc0" + b"abcd"
    srv = struct.pack("!H", 0x8000 | len(body)) + body
    parsed = parse_sslv2_message(srv)
    assert parsed is not None
    assert parsed.certificate_der == cert_b
    assert "SSL_CK_DES_192_EDE3_CBC_WITH_MD5" in parsed.cipher_specs


def test_tls12_prf_rfc_property_and_cbc_padding_roundtrip():
    secret = os.urandom(48)
    out = tls_prf(secret, b"test label", b"seed", 100, 0x0303, "SHA256")
    assert len(out) == 100
    assert out != tls_prf(secret, b"test label", b"seeD", 100, 0x0303, "SHA256")
    # TLS 1.0 PRF = P_MD5(S1) XOR P_SHA1(S2) consistency (deterministic)
    v10 = tls_prf(secret, b"label", b"seed", 48, 0x0301, "SHA")
    assert v10 == tls_prf(secret, b"label", b"seed", 48, 0x0301, "SHA")

    # Replicate encrypt with fixed IV by testing TLS 1.0 implicit-IV layout (no explicit IV prefix)
    st10 = CBCState.derive(version=0x0301, mac="SHA", bits=128, master_secret=secret, client_random=b"c" * 32, server_random=b"s" * 32)
    rec = st10.encrypt(CT_APPLICATION_DATA, b"hello world", sslv3_padding=False)
    ct = rec[5:]
    dec = Cipher(algorithms.AES(st10.enc_key), modes.CBC(st10.fixed_iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    pad_len = padded[-1] + 1
    assert padded[-pad_len:] == bytes([pad_len - 1]) * pad_len
    body = padded[:-pad_len]
    assert body[:11] == b"hello world"
    mac = body[11:]
    hm = hmac.HMAC(st10.mac_secret, hashes.SHA1())
    hm.update(struct.pack("!Q", 0) + bytes([CT_APPLICATION_DATA]) + struct.pack("!HH", 0x0301, 11) + b"hello world")
    hm.verify(mac)


@pytest.mark.asyncio
async def test_read_server_flight_over_stream():
    flight_bytes = (
        build_mock_server_hello(version=0x0303, cipher=0x002F)
        + build_mock_certificate(b"\x30\x03\x02\x01\x01")
        + make_handshake(14, b"")
    )
    reader = asyncio.StreamReader()
    # Split across arbitrary TCP chunk boundaries to test stream reassembly
    reader.feed_data(flight_bytes[:17])
    reader.feed_data(flight_bytes[17:60])
    reader.feed_data(flight_bytes[60:])
    reader.feed_eof()
    flight = await read_server_flight(reader, timeout=1.0)
    assert flight.server_hello is not None
    assert flight.server_hello.cipher == 0x002F
    assert flight.hello_done is True
    assert len(flight.certificates_der) == 1
