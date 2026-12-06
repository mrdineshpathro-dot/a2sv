from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from a2sv.transport.records import (
    CT_ALERT,
    CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC,
    CT_HANDSHAKE,
    make_record,
    pack_u24,
    read_record,
)

TLS10 = 0x0301
TLS11 = 0x0302
TLS12 = 0x0303


def _p_hash(hash_name: str, secret: bytes, seed: bytes, length: int) -> bytes:
    out = b""
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, hash_name).digest()
        out += hmac.new(secret, a + seed, hash_name).digest()
    return out[:length]


def tls_prf(secret: bytes, label: bytes, seed: bytes, length: int, version: int = TLS12, mac: str = "SHA256") -> bytes:
    full_seed = label + seed
    if version >= TLS12:
        algo = "sha384" if mac == "SHA384" else "sha256"
        return _p_hash(algo, secret, full_seed, length)
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[len(secret) - half :]
    md5_part = _p_hash("md5", s1, full_seed, length)
    sha1_part = _p_hash("sha1", s2, full_seed, length)
    return bytes(a ^ b for a, b in zip(md5_part, sha1_part))


def rsa_key_info(cert_der: bytes) -> tuple[int, int, int]:
    cert = x509.load_der_x509_certificate(cert_der)
    pub = cert.public_key()
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError("Certificate public key is not RSA")
    nums = pub.public_numbers()
    k = (nums.n.bit_length() + 7) // 8
    return nums.n, nums.e, k


def build_rsa_cke(cert_der: bytes, client_version: int = TLS12, mode: str = "valid") -> tuple[bytes, bytes]:
    """Build ClientKeyExchange body (2-byte len + RSA EncryptedPreMasterSecret).

    Modes for Bleichenbacher/ROBOT oracles:
      valid           — RFC-compliant PKCS#1 v1.5 + correct version
      wrong_version   — valid PKCS#1 padding, wrong TLS version in PMS
      no_zero_sep     — 0x00 0x02 PS... (no 0x00 separator before PMS)
      short_pms       — valid padding but PMS shorter than 48 bytes
      wrong_prefix    — leading 0x01 instead of 0x02 block type
      zero_padding    — all-zero encrypted block
    """
    n, e, k = rsa_key_info(cert_der)
    pms = struct.pack("!H", client_version) + os.urandom(46)
    if mode == "valid":
        pub = x509.load_der_x509_certificate(cert_der).public_key()
        if not isinstance(pub, rsa.RSAPublicKey):
            raise ValueError("Certificate public key is not RSA")
        enc = pub.encrypt(pms, asym_padding.PKCS1v15())
        return struct.pack("!H", len(enc)) + enc, pms
    if mode == "zero_padding":
        enc = (0).to_bytes(k, "big")
        return struct.pack("!H", len(enc)) + enc, pms
    if mode == "wrong_version":
        pms = struct.pack("!H", 0x0302 if client_version != 0x0302 else 0x0303) + pms[2:]
        ps = b"\xab" * (k - 3 - len(pms))
        em = b"\x00\x02" + ps + b"\x00" + pms
    elif mode == "no_zero_sep":
        nz_pms = bytes((b % 255) + 1 for b in pms)  # ensure no accidental 0x00 separator inside PMS
        ps = b"\xcd" * (k - 2 - len(nz_pms))
        em = b"\x00\x02" + ps + nz_pms
    elif mode == "short_pms":
        short = os.urandom(16)
        ps = b"\xef" * (k - 3 - len(short))
        em = b"\x00\x02" + ps + b"\x00" + short
    elif mode == "wrong_prefix":
        em = b"\x01\x02" + b"\x99" * (k - 3 - 48) + b"\x00" + pms
    else:
        raise ValueError(f"Unknown CKE probe mode: {mode}")
    c = pow(int.from_bytes(em, "big"), e, n)
    enc = c.to_bytes(k, "big")
    return struct.pack("!H", len(enc)) + enc, pms


@dataclass
class CBCState:
    version: int
    mac_len: int
    mac_name: str
    key_len: int
    iv_len: int = 16
    mac_secret: bytes = b""
    enc_key: bytes = b""
    fixed_iv: bytes = b""
    seq: int = 0

    @classmethod
    def derive(
        cls,
        *,
        version: int,
        mac: str,
        bits: int,
        master_secret: bytes,
        client_random: bytes,
        server_random: bytes,
    ) -> CBCState:
        key_len = 32 if bits == 256 else 16
        mac_len = {"SHA": 20, "SHA256": 32, "SHA384": 48}[mac]
        mac_name = {"SHA": "sha1", "SHA256": "sha256", "SHA384": "sha384"}[mac]
        iv_len = 16 if version <= TLS10 else 0
        needed = 2 * mac_len + 2 * key_len + 2 * iv_len
        kb = tls_prf(master_secret, b"key expansion", server_random + client_random, needed, version, mac)
        off = 0
        c_mac = kb[off : off + mac_len]
        off += 2 * mac_len
        c_key = kb[off : off + key_len]
        off += 2 * key_len
        c_iv = kb[off : off + iv_len] if iv_len else b""
        return cls(version, mac_len, mac_name, key_len, 16, c_mac, c_key, c_iv)

    def encrypt(
        self,
        content_type: int,
        plaintext: bytes,
        sslv3_padding: bool = False,
        corrupt_last_byte: bool = False,
    ) -> bytes:
        mac = hmac.new(
            self.mac_secret,
            struct.pack("!Q", self.seq) + bytes([content_type]) + struct.pack("!H", self.version) + struct.pack("!H", len(plaintext)) + plaintext,
            self.mac_name,
        ).digest()
        body = plaintext + mac
        pad_len = 16 - (len(body) % 16)
        if sslv3_padding:
            # SSLv3-style padding: arbitrary pad bytes, last byte = pad_len - 1 (or corrupted if corrupt_last_byte)
            tail = (pad_len - 1) if not corrupt_last_byte else ((pad_len) & 0xFF)
            padding_bytes = os.urandom(pad_len - 1) + bytes([tail])
        else:
            # PKCS#7 TLS padding: all pad bytes equal pad_len - 1
            padding_bytes = bytes([pad_len - 1]) * pad_len
        padded = body + padding_bytes
        iv = self.fixed_iv if self.version <= TLS10 else os.urandom(16)
        cipher = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv))
        enc = cipher.encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        self.seq += 1
        payload = (iv + ciphertext) if self.version > TLS10 else ciphertext
        return make_record(content_type, self.version, payload)

    def compute_finished(self, master_secret: bytes, handshake_hash_input: bytes) -> bytes:
        if self.version >= TLS12:
            h = hashlib.sha256(handshake_hash_input).digest()
        else:
            h = hashlib.md5(handshake_hash_input).digest() + hashlib.sha1(handshake_hash_input).digest()
        verify = tls_prf(master_secret, b"client finished", h, 12, self.version, self.mac_name.upper().replace("SHA1", "SHA"))
        return b"\x14" + pack_u24(12) + verify


async def run_tls_poodle_probe(reader, writer, *, client_hello_record: bytes, flight, cipher_info, timeout: float) -> dict:
    """Complete an RSA + AES-CBC handshake and test whether non-PKCS#7 CBC padding is accepted.

    Returns dict(status='vulnerable'|'not_vulnerable'|'inconclusive', detail=..., alerts=[...]).
    """

    sh = flight.server_hello
    if not sh or not flight.certificates_der:
        return {"status": "inconclusive", "detail": "Missing ServerHello or certificate"}
    version = sh.selected_version
    mac = cipher_info.mac if cipher_info.mac in ("SHA", "SHA256") else "SHA256"
    bits = cipher_info.bits if cipher_info.bits in (128, 256) else 128
    cke_body, pms = build_rsa_cke(flight.certificates_der[0], version, "valid")
    master = tls_prf(pms, b"master secret", client_hello_record[11:43] + sh.random, 48, version, mac)
    state = CBCState.derive(
        version=version, mac=mac, bits=bits, master_secret=master,
        client_random=client_hello_record[11:43], server_random=sh.random,
    )
    # Reconstruct transcript hash: ClientHello + all server handshake messages up to ServerHelloDone.
    ch_msg = client_hello_record[5:]
    server_msgs = b""
    for rec in flight.raw_records:
        if rec.content_type == CT_HANDSHAKE:
            server_msgs += rec.payload
    cke_msg = b"\x10" + pack_u24(len(cke_body)) + cke_body
    transcript = ch_msg + server_msgs + cke_msg
    finished_msg = state.compute_finished(master, transcript)

    writer.write(make_record(CT_HANDSHAKE, version, cke_msg))
    writer.write(make_record(CT_CHANGE_CIPHER_SPEC, version, b"\x01"))
    writer.write(state.encrypt(CT_HANDSHAKE, finished_msg))
    await writer.drain()

    alerts: list[str] = []
    # Read server CCS + encrypted Finished (or fatal alert if handshake failed).
    for _ in range(6):
        try:
            rec = await read_record(reader, timeout=min(timeout, 3.0))
        except Exception:
            break
        if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
            alerts.append(f"{rec.payload[0]}:{rec.payload[1]}")
            return {"status": "inconclusive", "detail": f"Server rejected handshake with alert {rec.payload[1]}", "alerts": alerts}
        if rec.content_type == CT_APPLICATION_DATA:
            # Server sent encrypted Finished/NewSessionTicket — handshake accepted.
            break

    # Now send an application-data record whose padding bytes are SSLv3-style (arbitrary bytes + valid length).
    http_probe = b"GET / HTTP/1.0\r\n\r\n"
    pkt = state.encrypt(CT_APPLICATION_DATA, http_probe, sslv3_padding=True, corrupt_last_byte=False)
    writer.write(pkt)
    await writer.drain()
    for _ in range(6):
        try:
            rec = await read_record(reader, timeout=min(timeout, 3.0))
        except Exception:
            break
        if rec.content_type == CT_ALERT and len(rec.payload) >= 2:
            desc = rec.payload[1]
            alerts.append(f"{rec.payload[0]}:{desc}")
            if desc in (20, 21, 51):  # bad_record_mac / decryption_failed / decrypt_error
                return {"status": "not_vulnerable", "detail": f"Rejected non-PKCS#7 padding with alert {desc}", "alerts": alerts}
            if desc == 0 and rec.payload[0] == 1:
                return {"status": "vulnerable", "detail": "Accepted non-PKCS#7 padding then sent close_notify", "alerts": alerts}
        if rec.content_type == CT_APPLICATION_DATA:
            return {"status": "vulnerable", "detail": "Server decrypted record with non-PKCS#7 SSLv3-style padding", "alerts": alerts}
    return {"status": "inconclusive", "detail": "No conclusive response to padding probe", "alerts": alerts}
