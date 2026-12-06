from __future__ import annotations

import asyncio
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path

TYPE_A = 1
TYPE_AAAA = 28
TYPE_TLSA = 52
TYPE_CAA = 257
CLASS_IN = 1


class DNSError(OSError):
    pass


@dataclass
class DNSRecord:
    name: str
    rtype: int
    rdata: bytes
    ttl: int
    parsed: object = None


@dataclass
class DNSResponse:
    rcode: int
    answers: list[DNSRecord] = field(default_factory=list)


def system_nameservers() -> list[str]:
    servers: list[str] = []
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1].split("%", 1)[0])
    return servers or ["8.8.8.8", "1.1.1.1"]


def encode_qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 1 <= len(raw) <= 63:
            raise DNSError(f"Invalid DNS label in {name}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def decode_name(msg: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    if depth > 20:
        raise DNSError("DNS compression pointer loop")
    labels: list[str] = []
    while True:
        if off >= len(msg):
            raise DNSError("Truncated DNS name")
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DNSError("Truncated DNS pointer")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            sub, _ = decode_name(msg, ptr, depth + 1)
            labels.append(sub)
            return ".".join(x for x in labels if x), off + 2
        if ln > 63 or off + 1 + ln > len(msg):
            raise DNSError("Invalid DNS label length")
        labels.append(msg[off + 1 : off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels), off


def parse_dns_response(msg: bytes, expected_id: int) -> DNSResponse:
    if len(msg) < 12:
        raise DNSError("DNS response too short")
    tid, flags, qd, an, _, _ = struct.unpack_from("!HHHHHH", msg, 0)
    if tid != expected_id:
        raise DNSError("DNS transaction ID mismatch")
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):
        _, off = decode_name(msg, off)
        off += 4
    answers: list[DNSRecord] = []
    for _ in range(an):
        name, off = decode_name(msg, off)
        if off + 10 > len(msg):
            raise DNSError("Truncated DNS resource record")
        rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
        off += 10
        if off + rdlen > len(msg):
            raise DNSError("Truncated DNS rdata")
        rdata = msg[off : off + rdlen]
        parsed: object = rdata
        if rtype == TYPE_A and rdlen == 4:
            import ipaddress

            parsed = str(ipaddress.IPv4Address(rdata))
        elif rtype == TYPE_AAAA and rdlen == 16:
            import ipaddress

            parsed = str(ipaddress.IPv6Address(rdata))
        elif rtype == TYPE_CAA and rdlen >= 2:
            flags_caa = rdata[0]
            tag_len = rdata[1]
            if 2 + tag_len <= rdlen:
                tag = rdata[2 : 2 + tag_len].decode("ascii", "replace").lower()
                value = rdata[2 + tag_len :].decode("utf-8", "replace").strip('"')
                parsed = {"flags": flags_caa, "critical": bool(flags_caa & 0x80), "tag": tag, "value": value}
        elif rtype == TYPE_TLSA and rdlen >= 4:
            parsed = {
                "usage": rdata[0], "selector": rdata[1], "matching_type": rdata[2],
                "association_data": rdata[3:].hex(),
            }
        answers.append(DNSRecord(name, rtype, rdata, ttl, parsed))
        off += rdlen
    return DNSResponse(rcode, answers)


class _DNSUDP(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def query_dns(name: str, rtype: int, server: str | None = None, timeout: float = 3.0) -> DNSResponse:
    servers = [server] if server else system_nameservers()
    last_err: Exception | None = None
    for ns in servers[:2]:
        tid = random.randint(1, 0xFFFE)
        query = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + encode_qname(name) + struct.pack("!HH", rtype, CLASS_IN)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        port = 53
        host = ns
        if ns.startswith("[") and "]:" in ns:
            h, p = ns[1:].split("]:", 1)
            host, port = h, int(p)
        transport, _ = await loop.create_datagram_endpoint(lambda: _DNSUDP(fut), remote_addr=(host, port))
        try:
            transport.sendto(query)
            raw = await asyncio.wait_for(fut, timeout=timeout)
            if len(raw) > 512 and raw[2] & 0x02:  # TC bit set — retry over TCP
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
                try:
                    writer.write(struct.pack("!H", len(query)) + query)
                    await writer.drain()
                    ln = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout))[0]
                    raw = await asyncio.wait_for(reader.readexactly(ln), timeout=timeout)
                finally:
                    writer.close()
                    await writer.wait_closed()
            return parse_dns_response(raw, tid)
        except Exception as exc:
            last_err = exc
        finally:
            transport.close()
    raise DNSError(f"DNS query failed for {name} (type {rtype}): {last_err}")


async def resolve_host_ips(hostname: str, ipv4: bool = True, ipv6: bool = True, server: str | None = None, timeout: float = 3.0) -> list[str]:
    import ipaddress

    try:
        return [str(ipaddress.ip_address(hostname))]
    except ValueError:
        pass
    if not server:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(hostname, None, type=0), timeout=timeout)
        ips = []
        for family, _, _, _, sockaddr in infos:
            if family == 2 and ipv4:
                ips.append(sockaddr[0])
            elif family == 10 and ipv6:
                ips.append(sockaddr[0].split("%", 1)[0])
        return list(dict.fromkeys(ips))
    ips = []
    if ipv4:
        try:
            r = await query_dns(hostname, TYPE_A, server, timeout)
            ips.extend(str(a.parsed) for a in r.answers if a.rtype == TYPE_A)
        except DNSError:
            pass
    if ipv6:
        try:
            r = await query_dns(hostname, TYPE_AAAA, server, timeout)
            ips.extend(str(a.parsed) for a in r.answers if a.rtype == TYPE_AAAA)
        except DNSError:
            pass
    return list(dict.fromkeys(ips))


async def lookup_caa(domain: str, server: str | None = None, timeout: float = 3.0) -> tuple[list[dict], str | None]:
    """RFC 8659 CAA lookup with parent-domain tree climbing."""
    labels = domain.rstrip(".").split(".")
    if len(labels) > 2:
        labels = labels[1:]  # Start at registrable-ish parent for subdomains, then walk up
    for i in range(max(1, len(labels) - 1)):
        candidate = ".".join(labels[i:])
        try:
            resp = await query_dns(candidate, TYPE_CAA, server, timeout)
        except DNSError:
            return [], None
        if resp.rcode == 0 and resp.answers:
            return [a.parsed for a in resp.answers if isinstance(a.parsed, dict)], candidate
    return [], None
