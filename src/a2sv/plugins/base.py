from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any, Awaitable, Callable

from a2sv.config import ScanConfig
from a2sv.models import EndpointResult, Finding, Severity, Status, Target
from a2sv.scoring.cvss import CVECatalog
from a2sv.scoring.grading import render_remediation
from a2sv.transport.ciphers import MODERN_CIPHERS
from a2sv.transport.records import ServerFlight
from a2sv.transport.session import ModernHandshake, probe_flight


class ScanContext:
    """Per-endpoint state shared across plugins (preflight handshake, cert chain, caches)."""

    def __init__(
        self,
        target: Target,
        config: ScanConfig,
        result: EndpointResult,
        catalog: CVECatalog,
        rate_waiter: Callable[[], Awaitable[None]] | None = None,
        aggressive: bool = False,
    ) -> None:
        self.target = target
        self.config = config
        self.result = result
        self.catalog = catalog
        self.aggressive = aggressive
        self.flight: ServerFlight | None = None
        self.unverified: ModernHandshake | None = None
        self.verified: ModernHandshake | None = None
        self.starttls_meta: dict[str, Any] = {}
        self._flights: dict[str, ServerFlight] = {}
        self._rate_waiter = rate_waiter
        self.shared: dict[str, Any] = {}  # Cross-endpoint scan-level state (SPKI index, etc.)
        self.notes: list[str] = []

    @property
    def passive(self) -> bool:
        """True when running under the passive-only profile (no active probe plugins)."""
        return self.config.profile == "passive"

    async def throttle(self) -> None:
        if self._rate_waiter:
            await self._rate_waiter()

    async def probe(self, cache_key: str | None = None, stop_after_hello: bool = False, **hello_kwargs: Any) -> ServerFlight:
        if cache_key and cache_key in self._flights:
            return self._flights[cache_key]
        await self.throttle()
        kwargs = dict(hello_kwargs)
        kwargs.setdefault("ciphers", MODERN_CIPHERS)
        flight = await probe_flight(self.target, self.config, stop_after_hello=stop_after_hello, **kwargs)
        if cache_key:
            self._flights[cache_key] = flight
        return flight

    def is_http_like(self) -> bool:
        t = self.target
        if t.starttls:
            return False
        if t.tags.get("service") in ("https", "http", "http-alt"):
            return True
        alpn = (self.result.tls.alpn or "").lower()
        if alpn in ("h2", "http/1.1", "http/1.0"):
            return True
        return t.port in (80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443, 10443)

    def make_finding(
        self,
        plugin: CheckPlugin,
        status: Status,
        summary: str = "",
        *,
        severity: Severity | None = None,
        confidence: float = 1.0,
        details: str = "",
        evidence: dict[str, Any] | None = None,
        remediation: list[str] | None = None,
        references: list[str] | None = None,
        tags: list[str] | None = None,
        cves: tuple[str, ...] | list[str] | None = None,
    ) -> Finding:
        sev = severity if severity is not None else (plugin.default_severity if status == Status.VULNERABLE else Severity.NONE)
        snippets: dict[str, str] = {}
        if status == Status.VULNERABLE and sev not in (Severity.NONE, Severity.INFO):
            server = self.config.server_type or (self.result.http.server if self.result.http else None)
            if server:
                snippets = render_remediation(server)
        all_cves = list(dict.fromkeys([*plugin.cves, *(cves or ())]))
        refs = list(references or plugin.references)
        for cve in all_cves:
            ref = f"https://nvd.nist.gov/vuln/detail/{cve}"
            if ref not in refs:
                refs.append(ref)
        f = Finding(
            plugin_id=plugin.id,
            title=plugin.title,
            category=plugin.category,
            status=status,
            severity=sev,
            cves=all_cves,
            cwe=plugin.cwe,
            confidence=confidence,
            summary=summary,
            details=details,
            evidence=evidence or {},
            remediation=list(remediation if remediation is not None else plugin.remediation),
            config_snippets=snippets,
            references=refs,
            tags=list(dict.fromkeys([*plugin.tags, *(tags or [])])),
            aggressive=plugin.aggressive,
        )
        return self.catalog.enrich(f)


class CheckPlugin(ABC):
    id: str = ""
    title: str = ""
    category: str = "vulnerability"
    cves: tuple[str, ...] = ()
    cwe: str | None = None
    default_severity: Severity = Severity.MEDIUM
    aggressive: bool = False
    passive: bool = False
    requires_http: bool = False
    aliases: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    remediation: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    description: str = ""

    def is_applicable(self, ctx: ScanContext) -> bool:
        if self.requires_http and not ctx.is_http_like():
            return False
        return True

    @abstractmethod
    async def check(self, ctx: ScanContext) -> list[Finding]:
        ...

    async def run(self, ctx: ScanContext) -> list[Finding]:
        start = time.perf_counter()
        findings = await self.check(ctx)
        elapsed = int((time.perf_counter() - start) * 1000)
        for f in findings:
            f.duration_ms = elapsed
        return findings

    @classmethod
    def metadata(cls) -> dict[str, Any]:
        return {
            "id": cls.id,
            "title": cls.title,
            "category": cls.category,
            "cves": list(cls.cves),
            "cwe": cls.cwe,
            "default_severity": cls.default_severity.value,
            "aggressive": cls.aggressive,
            "passive": cls.passive,
            "requires_http": cls.requires_http,
            "aliases": list(cls.aliases),
            "tags": list(cls.tags),
            "description": cls.description or (cls.__doc__ or "").strip(),
        }
