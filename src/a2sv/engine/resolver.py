from __future__ import annotations

import csv
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from a2sv.config import IMPLICIT_TLS_PORTS, STARTTLS_PORTS
from a2sv.engine.scope import ScopeGuard, ScopeViolation
from a2sv.models import Target, Transport

SCHEME_DEFAULTS: dict[str, tuple[int, str | None, Transport]] = {
    "https": (443, None, Transport.TCP),
    "http": (80, None, Transport.TCP),
    "ssl": (443, None, Transport.TCP),
    "tls": (443, None, Transport.TCP),
    "dtls": (443, None, Transport.UDP),
    "quic": (443, None, Transport.UDP),
    "http3": (443, None, Transport.UDP),
    "smtp": (25, "smtp", Transport.TCP),
    "smtps": (465, None, Transport.TCP),
    "imap": (143, "imap", Transport.TCP),
    "imaps": (993, None, Transport.TCP),
    "pop3": (110, "pop3", Transport.TCP),
    "pop3s": (995, None, Transport.TCP),
    "ldap": (389, "ldap", Transport.TCP),
    "ldaps": (636, None, Transport.TCP),
    "ftp": (21, "ftp", Transport.TCP),
    "ftps": (990, None, Transport.TCP),
    "xmpp": (5222, "xmpp", Transport.TCP),
    "postgres": (5432, "postgres", Transport.TCP),
    "postgresql": (5432, "postgres", Transport.TCP),
    "pgsql": (5432, "postgres", Transport.TCP),
    "mysql": (3306, "mysql", Transport.TCP),
    "nntp": (119, "nntp", Transport.TCP),
    "nntps": (563, None, Transport.TCP),
    "sieve": (4190, "sieve", Transport.TCP),
    "rdp": (3389, "rdp", Transport.TCP),
    "sip": (5061, None, Transport.TCP),
    "sips": (5061, None, Transport.TCP),
    "redis": (6379, None, Transport.TCP),
    "rediss": (6380, None, Transport.TCP),
    "mqtt": (8883, None, Transport.TCP),
    "mqtts": (8883, None, Transport.TCP),
}

_IPV6_WITH_PORT = re.compile(r"^\[(?P<ip>[0-9a-fA-F:]+)\](?::(?P<port>\d+))?$")


def parse_port_spec(spec: str | None) -> list[int]:
    if not spec:
        return [443]
    ports: list[int] = []
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            start, end = int(lo), int(hi)
            if start > end or end - start > 10000:
                raise ValueError(f"Invalid port range: {part}")
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    for p in ports:
        if not (1 <= p <= 65535):
            raise ValueError(f"Port out of range: {p}")
    return list(dict.fromkeys(ports))


def parse_target_string(
    raw: str,
    default_port: int | None = None,
    sni_override: str | None = None,
    starttls: str | None = None,
    auto_starttls: bool = True,
) -> list[Target]:
    """Parse a single host/URL/IP:port token into one or more Targets (CIDRs expand)."""
    text = raw.strip()
    if not text or text.startswith("#"):
        return []

    sni_fragment: str | None = None
    if "#" in text and "://" not in text.split("#", 1)[0]:
        text, sni_fragment = text.split("#", 1)
    elif "#" in text and "://" in text:
        text, sni_fragment = text.split("#", 1)

    scheme: str | None = None
    starttls_from_scheme: str | None = None
    transport = Transport.TCP
    scheme_port: int | None = None
    userinfo_sni: str | None = None

    if "://" in text:
        u = urlparse(text)
        scheme = u.scheme.lower()
        if scheme not in SCHEME_DEFAULTS:
            raise ValueError(f"Unsupported scheme '{scheme}' in {raw}")
        scheme_port, starttls_from_scheme, transport = SCHEME_DEFAULTS[scheme]
        if u.username and u.hostname:
            # https://sni.example.com@10.0.0.5:8443 -> connect IP, send SNI sni.example.com
            userinfo_sni = u.username
        host = u.hostname or ""
        try:
            port = u.port
        except ValueError as exc:
            raise ValueError(f"Invalid port in {raw}") from exc
        if scheme == "http" and port is None and default_port is None:
            # Plain http:// without port is only useful as an HTTP redirect hint; normalize to 443 if desired by caller.
            port = 80
        cidr = u.path.lstrip("/") if u.path.startswith("/") and re.match(r"^\d{1,3}$", u.path.lstrip("/")) else None
        if cidr:
            host = f"{host}/{cidr}"
    else:
        # Optional sni@ip:port syntax
        if "@" in text and not text.startswith("@"):
            left, right = text.split("@", 1)
            if left and right:
                userinfo_sni = left
                text = right
        m = _IPV6_WITH_PORT.match(text)
        if m:
            host = m.group("ip")
            port = int(m.group("port")) if m.group("port") else None
        else:
            # host:port[/cidr] or host[/cidr]
            cidr = None
            if "/" in text:
                base, cidr_part = text.rsplit("/", 1)
                if cidr_part.isdigit():
                    host, cidr = base, cidr_part
                else:
                    host = text.split("/", 1)[0]
            else:
                host = text
            if cidr:
                host = f"{host}/{cidr}"
                base_host = host.split("/", 1)[0]
                if ":" in base_host and base_host.count(":") == 1:
                    h_only, p_only = base_host.split(":", 1)
                    host = f"{h_only}/{cidr}"
                    port = int(p_only) if p_only.isdigit() else None
                else:
                    port = None
            elif host.count(":") == 1:
                h_only, p_only = host.rsplit(":", 1)
                if p_only.isdigit():
                    host, port = h_only, int(p_only)
                else:
                    raise ValueError(f"Invalid port in target '{raw}'")
            else:
                port = None

    if not host:
        raise ValueError(f"Empty host in target '{raw}'")

    final_port = port or default_port or scheme_port or 443
    if not (1 <= final_port <= 65535):
        raise ValueError(f"Port {final_port} out of range in '{raw}'")
    final_sni = sni_override or sni_fragment or userinfo_sni or None
    final_starttls = starttls or starttls_from_scheme
    if not final_starttls and auto_starttls:
        final_starttls = STARTTLS_PORTS.get(final_port) if STARTTLS_PORTS.get(final_port) else None
    if not final_starttls and final_port in IMPLICIT_TLS_PORTS:
        # Implicit TLS service port — tag service name for reporting without STARTTLS upgrade
        service_tag = IMPLICIT_TLS_PORTS[final_port]
    else:
        service_tag = None

    if "/" in host:
        net = ipaddress.ip_network(host, strict=False)
        hosts = [str(net.network_address)] if net.num_addresses == 1 else [str(ip) for ip in net.hosts()]
        if net.prefixlen in (31, 128) and net.num_addresses > 1:
            hosts = [str(ip) for ip in net]
        targets = [
            Target(host=h, port=final_port, sni=final_sni, transport=transport, starttls=final_starttls, source="cidr")
            for h in hosts
        ]
    else:
        tags = {"service": service_tag} if service_tag else {}
        targets = [
            Target(
                host=host.strip("[]"), port=final_port, sni=final_sni,
                transport=transport, starttls=final_starttls, source=scheme or "cli", tags=tags,
            )
        ]
    return targets


def import_nmap_xml(source: str | Path) -> list[Target]:
    p = Path(source)
    text = p.read_text(encoding="utf-8") if p.exists() else str(source)
    root = ET.fromstring(text)
    targets: list[Target] = []
    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address[@addrtype='ipv6']")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        hn_el = host_el.find("hostnames/hostname")
        hostname = hn_el.get("name") if hn_el is not None else None
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc = port_el.find("service")
            tunnel = svc.get("tunnel") if svc is not None else None
            svc_name = (svc.get("name") if svc is not None else "") or ""
            portid = int(port_el.get("portid", "443"))
            proto = Transport.UDP if port_el.get("protocol") == "udp" else Transport.TCP
            is_tls = tunnel == "ssl" or svc_name in ("https", "ssl", "ldaps", "imaps", "pop3s", "smtps", "ftps") or portid in IMPLICIT_TLS_PORTS
            stls = None
            if not is_tls:
                stls = STARTTLS_PORTS.get(portid)
                if not stls and svc_name not in ("http", "http-alt", "http-proxy"):
                    continue
            sni = None
            for script in port_el.findall("script"):
                if script.get("id") in ("ssl-cert", "tls-alpn") and hostname:
                    sni = hostname
            if not is_tls and not stls:
                continue
            targets.append(
                Target(
                    host=hostname or ip, ip=ip if hostname else None, port=portid, sni=sni,
                    transport=proto, starttls=stls, source="nmap",
                    tags={"service": svc_name} if svc_name else {},
                )
            )
    return targets


def load_target_source(source: str | Path) -> list[tuple[Target | None, str | None]]:
    p = Path(source)
    if p.name == "-" or str(source) == "-":
        import sys

        lines = sys.stdin.read().splitlines()
        return _parse_lines(lines)
    if not p.exists():
        raise FileNotFoundError(f"Target file not found: {p}")
    if p.suffix.lower() == ".xml":
        return [(t, None) for t in import_nmap_xml(p)]
    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        out: list[tuple[Target | None, str | None]] = []
        items = data if isinstance(data, list) else data.get("targets", [])
        for item in items:
            if isinstance(item, str):
                out.extend(_parse_lines([item]))
            elif isinstance(item, dict):
                out.append((Target(**item), None))
        return out
    return _parse_lines(p.read_text(encoding="utf-8").splitlines())


def _parse_lines(lines: list[str]) -> list[tuple[Target | None, str | None]]:
    out: list[tuple[Target | None, str | None]] = []
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if "," in line and "://" not in line:
                row = next(csv.reader([line]))
                host = row[0].strip()
                port = int(row[1]) if len(row) > 1 and row[1].strip() else None
                sni = row[2].strip() or None if len(row) > 2 else None
                stls = row[3].strip() or None if len(row) > 3 else None
                for t in parse_target_string(host, default_port=port, sni_override=sni, starttls=stls):
                    t.source = "file"
                    out.append((t, None))
            else:
                for t in parse_target_string(line):
                    t.source = "file"
                    out.append((t, None))
        except Exception as exc:
            out.append((None, f"Line {idx} ('{line[:60]}'): {exc}"))
    return out


def expand_inputs(
    inputs: list[str],
    ports: list[int] | None = None,
    sni: str | None = None,
    starttls: str | None = None,
    transport: Transport = Transport.TCP,
    guard: ScopeGuard | None = None,
    source_files: list[str] | None = None,
) -> tuple[list[Target], list[str]]:
    """Expand CLI targets, target files, and port lists into deduplicated Target objects."""
    port_list = ports or [443]
    results: list[Target] = []
    errors: list[str] = []
    seen: set[tuple] = set()

    def add(target: Target) -> None:
        if guard:
            try:
                guard.check_host(target.host)
                if target.ip:
                    guard.check_ip(target.ip, target)
                else:
                    try:
                        ipaddress.ip_address(target.host)
                        guard.check_ip(target.host, target)
                    except ValueError:
                        pass
                guard.reserve()
            except ScopeViolation as exc:
                errors.append(str(exc))
                return
        dedup_key = (target.host.lower(), target.port, target.sni, target.ip, target.transport.value, target.starttls)
        if dedup_key not in seen:
            seen.add(dedup_key)
            results.append(target)

    multi_port = len(port_list) > 1
    for raw in inputs:
        raw = raw.strip()
        if not raw:
            continue
        try:
            if multi_port:
                # Explicit port/URL in target wins; otherwise fan out across --ports
                has_explicit = bool(re.search(r":\d+(?:/|$|#)", raw)) or "://" in raw
                if has_explicit:
                    parsed = parse_target_string(raw, sni_override=sni, starttls=starttls)
                else:
                    parsed = []
                    for p in port_list:
                        parsed.extend(parse_target_string(raw, default_port=p, sni_override=sni, starttls=starttls))
            else:
                parsed = parse_target_string(raw, default_port=port_list[0], sni_override=sni, starttls=starttls)
            if guard:
                guard.authorize_expansion(raw, len(parsed))
            for t in parsed:
                if transport != Transport.TCP:
                    t.transport = transport
                add(t)
        except ScopeViolation as exc:
            errors.append(str(exc))
        except Exception as exc:
            errors.append(f"Invalid target '{raw}': {exc}")

    for f in source_files or []:
        if f.endswith(".xml") and Path(f).exists():
            try:
                for t in import_nmap_xml(f):
                    add(t)
            except Exception as exc:
                errors.append(f"Failed parsing Nmap XML {f}: {exc}")
            continue
        try:
            for t, err in load_target_source(f):
                if err:
                    errors.append(f"{f}: {err}")
                elif t:
                    if sni and not t.sni:
                        t.sni = sni
                    if starttls and not t.starttls:
                        t.starttls = starttls
                    add(t)
        except Exception as exc:
            errors.append(str(exc))
    return results, errors
