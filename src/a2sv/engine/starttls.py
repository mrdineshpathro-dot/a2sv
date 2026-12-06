from __future__ import annotations

import asyncio
import re
import struct

SUPPORTED_STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "nntp", "sieve", "rdp")


class StartTLSError(ConnectionError):
    pass


async def _readline(reader: asyncio.StreamReader, timeout: float) -> str:
    line = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not line:
        raise StartTLSError("Peer closed connection during STARTTLS negotiation")
    return line.decode("latin-1", "replace").rstrip("\r\n")


async def _sendline(writer: asyncio.StreamWriter, line: str) -> None:
    writer.write(line.encode("latin-1") + b"\r\n")
    await writer.drain()


async def _smtp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    greeting = await _readline(reader, timeout)
    if not greeting.startswith("220"):
        raise StartTLSError(f"Unexpected SMTP greeting: {greeting[:80]}")
    while greeting.startswith("220-"):
        greeting = await _readline(reader, timeout)
    ehlo_name = host if host and "." in host else "a2sv.scan.local"
    await _sendline(writer, f"EHLO {ehlo_name}")
    caps: list[str] = []
    while True:
        line = await _readline(reader, timeout)
        if not line.startswith("250"):
            raise StartTLSError(f"EHLO rejected: {line[:80]}")
        caps.append(line[4:].strip().upper())
        if line.startswith("250 "):
            break
    if not any(c.startswith("STARTTLS") for c in caps):
        raise StartTLSError("Server does not advertise STARTTLS")
    await _sendline(writer, "STARTTLS")
    resp = await _readline(reader, timeout)
    if not resp.startswith("220"):
        raise StartTLSError(f"STARTTLS rejected: {resp[:80]}")
    return {"service": "smtp", "capabilities": [c for c in caps if c != "STARTTLS"]}


async def _imap(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    banner = await _readline(reader, timeout)
    if not banner.upper().startswith("* OK"):
        raise StartTLSError(f"Unexpected IMAP greeting: {banner[:80]}")
    await _sendline(writer, "a2sv1 CAPABILITY")
    caps = banner.upper()
    while True:
        line = await _readline(reader, timeout)
        caps += " " + line.upper()
        if line.startswith("a2sv1 "):
            if "OK" not in line.upper():
                raise StartTLSError(f"IMAP CAPABILITY failed: {line[:80]}")
            break
    if "STARTTLS" not in caps:
        raise StartTLSError("IMAP server does not advertise STARTTLS")
    await _sendline(writer, "a2sv2 STARTTLS")
    resp = await _readline(reader, timeout)
    if not resp.upper().startswith("A2SV2 OK"):
        raise StartTLSError(f"IMAP STARTTLS rejected: {resp[:80]}")
    return {"service": "imap"}


async def _pop3(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    banner = await _readline(reader, timeout)
    if not banner.startswith("+OK"):
        raise StartTLSError(f"Unexpected POP3 greeting: {banner[:80]}")
    await _sendline(writer, "STLS")
    resp = await _readline(reader, timeout)
    if not resp.startswith("+OK"):
        raise StartTLSError(f"POP3 STLS rejected: {resp[:80]}")
    return {"service": "pop3"}


async def _ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    line = await _readline(reader, timeout)
    if not line.startswith("220"):
        raise StartTLSError(f"Unexpected FTP greeting: {line[:80]}")
    while line.startswith("220-"):
        line = await _readline(reader, timeout)
    await _sendline(writer, "AUTH TLS")
    resp = await _readline(reader, timeout)
    if not resp.startswith("234"):
        raise StartTLSError(f"FTP AUTH TLS rejected: {resp[:80]}")
    return {"service": "ftp"}


def _ber_length(data: bytes, off: int) -> tuple[int, int]:
    if off >= len(data):
        raise StartTLSError("Truncated BER length")
    b = data[off]
    if b < 0x80:
        return b, off + 1
    n = b & 0x7F
    if n == 0 or n > 4 or off + 1 + n > len(data):
        raise StartTLSError("Unsupported BER length")
    return int.from_bytes(data[off + 1 : off + 1 + n], "big"), off + 1 + n


async def _ldap(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    # LDAPMessage msgID=1, ExtendedRequest requestName=1.3.6.1.4.1.1466.20037
    req = bytes.fromhex("301d02010177188016312e332e362e312e342e312e313436362e3230303337")
    writer.write(req)
    await writer.drain()
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if hdr[0] != 0x30:
        raise StartTLSError("Invalid LDAP BER sequence")
    if hdr[1] < 0x80:
        length = hdr[1]
        prefix = hdr[1:2]
    else:
        n = hdr[1] & 0x7F
        raw_len = await asyncio.wait_for(reader.readexactly(n), timeout=timeout)
        length = int.from_bytes(raw_len, "big")
        prefix = raw_len
    if length > 65536:
        raise StartTLSError("Oversized LDAP response")
    body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    full = hdr[:1] + prefix + body
    _, content_off = _ber_length(full, 1)
    if content_off >= len(full) or full[content_off] != 0x02:
        raise StartTLSError("Invalid LDAP messageID")
    id_len, val_off = _ber_length(full, content_off + 1)
    op_off = val_off + id_len
    if op_off + 1 >= len(full) or full[op_off] != 0x78:
        raise StartTLSError(f"Unexpected LDAP protocolOp tag at {op_off}")
    _, resp_off = _ber_length(full, op_off + 1)
    if resp_off >= len(full) or full[resp_off] != 0x0A:
        raise StartTLSError("Missing LDAP ExtendedResponse resultCode ENUMERATED")
    rc_len, rc_off = _ber_length(full, resp_off + 1)
    if rc_len == 0 or rc_off + rc_len > len(full):
        raise StartTLSError("Truncated LDAP resultCode")
    result_code = int.from_bytes(full[rc_off : rc_off + rc_len], "big")
    if result_code != 0:
        raise StartTLSError(f"LDAP StartTLS refused with resultCode={result_code}")
    return {"service": "ldap", "result_code": result_code}


async def _xmpp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    domain = host or "localhost"
    stream = (
        f"<?xml version='1.0'?><stream:stream to='{domain}' xmlns='jabber:client' "
        "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
    )
    writer.write(stream.encode())
    await writer.drain()
    buf = b""
    while b"</stream:features>" not in buf and b"/>" not in buf.split(b"<stream:features", 1)[-1]:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        if not chunk or len(buf) > 65536:
            raise StartTLSError("XMPP stream features incomplete")
        buf += chunk
    if b"starttls" not in buf.lower():
        raise StartTLSError("XMPP server does not offer STARTTLS")
    writer.write(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    await writer.drain()
    resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
    if b"proceed" not in resp.lower():
        raise StartTLSError(f"XMPP STARTTLS rejected: {resp[:80]!r}")
    return {"service": "xmpp"}


async def _postgres(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    writer.write(struct.pack("!II", 8, 80877103))  # SSLRequest 1234.5679
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(1), timeout=timeout)
    if resp != b"S":
        raise StartTLSError(f"PostgreSQL refused SSLRequest ({resp!r})")
    return {"service": "postgres"}


async def _mysql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    plen = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    seq = hdr[3]
    payload = await asyncio.wait_for(reader.readexactly(plen), timeout=timeout)
    if not payload or payload[0] == 0xFF:
        raise StartTLSError(f"MySQL error packet: {payload[3:60]!r}")
    # CLIENT_LONG_PASSWORD|LONG_FLAG|PROTOCOL_41|SSL|TRANSACTIONS|SECURE_CONNECTION|MULTI_RESULTS
    caps = 0x00000001 | 0x00000004 | 0x00000200 | 0x00000800 | 0x00002000 | 0x00008000 | 0x00020000
    ssl_req = struct.pack("<IIB23x", caps, 16 * 1024 * 1024, 0x21)
    writer.write(bytes([len(ssl_req), 0, 0, (seq + 1) & 0xFF]) + ssl_req)
    await writer.drain()
    server_ver = ""
    m = re.match(rb"\x0a([^\x00]+)", payload)
    if m:
        server_ver = m.group(1).decode("ascii", "replace")
    return {"service": "mysql", "server_version": server_ver}


async def _nntp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    banner = await _readline(reader, timeout)
    if not banner.startswith(("200", "201")):
        raise StartTLSError(f"Unexpected NNTP greeting: {banner[:80]}")
    await _sendline(writer, "STARTTLS")
    resp = await _readline(reader, timeout)
    if not resp.startswith("382"):
        raise StartTLSError(f"NNTP STARTTLS rejected: {resp[:80]}")
    return {"service": "nntp"}


async def _sieve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    has_stls = False
    for _ in range(20):
        line = await _readline(reader, timeout)
        if "STARTTLS" in line.upper():
            has_stls = True
        if line.startswith("OK"):
            break
    if not has_stls:
        raise StartTLSError("Sieve server does not advertise STARTTLS")
    await _sendline(writer, "STARTTLS")
    resp = await _readline(reader, timeout)
    if not resp.startswith("OK"):
        raise StartTLSError(f"Sieve STARTTLS rejected: {resp[:80]}")
    return {"service": "sieve"}


async def _rdp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, timeout: float) -> dict:
    # TPKT + X.224 CR + RDP_NEG_REQ requesting SSL(1) | HYBRID CredSSP(2) | HYBRID_EX(8)
    pkt = bytes.fromhex("030000130ee00000000000010008000b000000")
    writer.write(pkt)
    await writer.drain()
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if hdr[0] != 0x03:
        raise StartTLSError("Invalid RDP TPKT header")
    total = struct.unpack("!H", hdr[2:4])[0]
    if total < 11 or total > 4096:
        raise StartTLSError(f"Invalid RDP TPKT length {total}")
    body = await asyncio.wait_for(reader.readexactly(total - 4), timeout=timeout)
    selected = 0
    neg_type = None
    for i in range(max(0, len(body) - 7)):  # 8-byte RDP_NEG_RSP/RDP_NEG_FAILURE needs i+8 <= len(body)
        if body[i] in (0x02, 0x03) and body[i + 2 : i + 4] == b"\x08\x00":
            neg_type = body[i]
            selected = struct.unpack_from("<I", body, i + 4)[0]
            break
    if neg_type == 0x03:
        raise StartTLSError(f"RDP negotiation failure flags=0x{selected:x}")
    if selected & 0x0B == 0:
        raise StartTLSError("RDP server selected legacy Standard RDP Security (no TLS)")
    return {"service": "rdp", "selected_protocol": selected, "nla": bool(selected & 0x0A)}


_HANDLERS = {
    "smtp": _smtp, "imap": _imap, "pop3": _pop3, "ftp": _ftp, "ldap": _ldap,
    "xmpp": _xmpp, "postgres": _postgres, "mysql": _mysql, "nntp": _nntp,
    "sieve": _sieve, "rdp": _rdp,
}


async def negotiate_starttls(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    protocol: str,
    host: str | None,
    timeout: float = 6.0,
) -> dict:
    handler = _HANDLERS.get(protocol.lower())
    if not handler:
        raise StartTLSError(f"Unsupported STARTTLS protocol: {protocol}")
    return await asyncio.wait_for(handler(reader, writer, host or "localhost", timeout), timeout=timeout + 2.0)
