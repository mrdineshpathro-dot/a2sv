from __future__ import annotations

import ipaddress
from pathlib import Path

from a2sv.config import ScanConfig
from a2sv.models import Target

DEFAULT_DENIED_NETWORKS = (
    "0.0.0.0/8",        # "this host on this network"
    "224.0.0.0/4",      # IPv4 multicast
    "240.0.0.0/4",      # reserved / broadcast
    "ff00::/8",         # IPv6 multicast
    "169.254.169.254/32",  # Cloud instance metadata (IPv4)
    "fd00:ec2::254/128",   # Cloud instance metadata (IPv6)
)


class ScopeViolation(PermissionError):
    pass


class ScopeGuard:
    def __init__(self, config: ScanConfig, ignore_file: str | Path | None = None) -> None:
        self.config = config
        self.denied = [ipaddress.ip_network(n) for n in DEFAULT_DENIED_NETWORKS]
        for c in config.deny_cidrs:
            self.denied.append(ipaddress.ip_network(c, strict=False))
        self.allowed = [ipaddress.ip_network(c, strict=False) for c in config.allow_cidrs]
        self.ignored_hosts: set[str] = set()
        path = Path(ignore_file) if ignore_file else Path(".a2sv-ignore")
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    self.denied.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    self.ignored_hosts.add(line.lower().rstrip("."))
        self._count = 0

    def authorize_expansion(self, raw_input: str, expanded_count: int) -> None:
        """Range sweeps (>16 hosts) or subnet inputs require explicit scope acknowledgement."""
        is_subnet = "/" in raw_input or "-" in raw_input and not raw_input.startswith("http")
        if is_subnet and expanded_count > 1:
            _, _, aggressive = self.config.resolved_selection()
            if not (self.config.acknowledge_scope or self.config.allow_cidrs):
                raise ScopeViolation(
                    f"Subnet/range scan '{raw_input}' ({expanded_count} hosts) requires explicit authorization: "
                    "pass --acknowledge-scope or set allow_cidrs in a2sv.toml. "
                    f"Only scan networks you own or are permitted to test."
                )

    def check_ip(self, ip_str: str, target: Target) -> None:
        ip = ipaddress.ip_address(ip_str)
        for net in self.denied:
            if ip.version == net.version and ip in net:
                raise ScopeViolation(f"Target {target.key} ({ip}) is blocked by scope denylist ({net})")
        if self.allowed and not any(ip.version == n.version and ip in n for n in self.allowed):
            raise ScopeViolation(f"Target {target.key} ({ip}) is outside configured allow_cidrs")
        if not self.config.allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local):
            raise ScopeViolation(f"Private/local address {ip} blocked (allow_private=false)")
        if ip.is_multicast or ip.is_unspecified:
            raise ScopeViolation(f"Non-unicast address {ip} blocked")

    def check_host(self, host: str) -> None:
        h = host.lower().rstrip(".")
        if h in self.ignored_hosts:
            raise ScopeViolation(f"Host {host} is listed in .a2sv-ignore")
        for pat in self.ignored_hosts:
            if pat.startswith("*.") and h.endswith(pat[1:]):
                raise ScopeViolation(f"Host {host} matches .a2sv-ignore pattern {pat}")

    def reserve(self) -> None:
        self._count += 1
        if self._count > self.config.max_targets:
            raise ScopeViolation(
                f"Circuit breaker tripped: target count exceeds max_targets={self.config.max_targets}"
            )
