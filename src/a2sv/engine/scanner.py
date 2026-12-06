from __future__ import annotations

import asyncio
import contextlib
import hashlib
import random
import time
from typing import Any, Awaitable, Callable, Iterable

from a2sv.config import ScanConfig
from a2sv.engine.dns import resolve_host_ips
from a2sv.engine.scope import ScopeGuard, ScopeViolation
from a2sv.models import EndpointResult, ScanReport, Severity, Status, Target, Transport
from a2sv.plugins import select_plugins
from a2sv.plugins.base import CheckPlugin, ScanContext
from a2sv.scoring.cvss import CVECatalog, risk_score_for_findings
from a2sv.scoring.grading import compute_grade, evaluate_compliance
from a2sv.store.database import ScanStore
from a2sv.transport.ciphers import MODERN_CIPHERS, STATIC_RSA_CIPHERS, TLS13_CIPHERS, cipher_name, get_cipher
from a2sv.transport.records import DHEParams, ECDHEParams, group_name
from a2sv.transport.session import (
    ModernHandshake,
    close_writer,
    modern_handshake,
    parse_certificate_der,
    probe_flight,
)

ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class RateLimiter:
    """Async min-interval limiter with monotonic scheduling (smooth pacing, no thundering herd)."""

    def __init__(self, rate_per_sec: float) -> None:
        self.interval = 1.0 / rate_per_sec if rate_per_sec and rate_per_sec > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next_at = 0.0

    async def acquire(self) -> None:
        if self.interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = max(0.0, self._next_at - now)
            self._next_at = max(now, self._next_at) + self.interval
        if wait > 0:
            await asyncio.sleep(wait)


class Scanner:
    """Async A2SV scan engine. Usable standalone via `async with Scanner(config) as s: report = await s.scan(targets)`."""

    def __init__(
        self,
        config: ScanConfig | None = None,
        *,
        profile: str | None = None,
        plugins: list[CheckPlugin] | None = None,
        plugin_dirs: list[str] | None = None,
        store: ScanStore | None = None,
        guard: ScopeGuard | None = None,
        persist: bool = True,
    ) -> None:
        self.config = config or ScanConfig(profile=profile or "full")
        self.plugin_dirs = plugin_dirs or []
        self._plugins = plugins
        self.guard = guard or ScopeGuard(self.config)
        self.catalog = CVECatalog(self.config.epss_feed)
        self._own_store = store is None and persist
        self.store = store if store is not None else (ScanStore(self.config.database, self.config.encrypt_store) if persist else None)
        self.persist = persist and self.store is not None
        self._global_limiter = RateLimiter(self.config.rate_limit)
        self._host_limiters: dict[str, RateLimiter] = {}
        self._shared: dict[str, Any] = {}
        self._report: ScanReport | None = None
        self._total = 0
        self._completed = 0
        self._cancelled = False

    async def __aenter__(self) -> Scanner:
        if self.store and self.persist:
            self._shared["baseline_spkis"] = await asyncio.to_thread(self.store.baseline_spkis)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._own_store and self.store:
            await asyncio.to_thread(self.store.close)

    def _get_plugins(self) -> list[CheckPlugin]:
        if self._plugins is not None:
            return self._plugins
        self._plugins = select_plugins(self.config, self.plugin_dirs)
        return self._plugins

    async def _emit(self, event: dict[str, Any], cb: ProgressCallback | None) -> None:
        if cb is None:
            return
        res = cb(event)
        if asyncio.iscoroutine(res):
            await res

    async def _throttle(self, target: Target) -> None:
        await self._global_limiter.acquire()
        if self.config.per_host_rate > 0:
            key = target.address
            if key not in self._host_limiters:
                self._host_limiters[key] = RateLimiter(self.config.per_host_rate)
            await self._host_limiters[key].acquire()

    async def _with_retries(self, fn: Callable[[], Awaitable[Any]], attempts: int) -> Any:
        last_exc: Exception | None = None
        for attempt in range(attempts + 1):
            if self._cancelled:
                raise asyncio.CancelledError()
            try:
                return await fn()
            except (TimeoutError, asyncio.TimeoutError, ConnectionError, OSError) as exc:
                last_exc = exc
                if attempt < attempts:
                    delay = self.config.backoff * (2 ** attempt) + random.uniform(0.0, 0.15)
                    await asyncio.sleep(delay)
        if last_exc:
            raise last_exc
        return None

    @staticmethod
    async def _pick_reachable_ip(ips: list[str], target: Target, timeout: float) -> str | None:
        """Select the first resolved IP (in resolver preference order) that accepts TCP on target.port."""
        sem = asyncio.Semaphore(4)
        per_attempt = max(0.5, min(timeout, 3.0))

        async def try_ip(ip: str) -> str | None:
            async with sem:
                try:
                    _, w = await asyncio.wait_for(asyncio.open_connection(ip, target.port), timeout=per_attempt)
                    await close_writer(w)
                    return ip
                except Exception:
                    return None

        results = await asyncio.gather(*(try_ip(ip) for ip in ips))
        return next((ip for ip in results if ip is not None), None)

    async def _preflight(self, target: Target, ctx: ScanContext) -> None:
        result = ctx.result
        cfg = self.config
        # 1) Resolve hostnames to A/AAAA within family policy + scope check.
        if target.ip:
            ips = [target.ip]
        else:
            try:
                ips = await resolve_host_ips(target.host, cfg.ipv4, cfg.ipv6, cfg.dns_server, min(cfg.effective_timeout, 4.0))
            except Exception as exc:
                result.error = f"DNS resolution failed: {exc}"
                return
        if not ips:
            families = "/".join(x for x, on in (("A", cfg.ipv4), ("AAAA", cfg.ipv6)) if on)
            result.error = f"No {families} records found for {target.host}"
            return
        result.resolved_ips = ips
        for ip in ips:
            self.guard.check_ip(ip, target)
        if not target.ip:
            if len(ips) > 1 and not cfg.proxy:
                chosen = await self._pick_reachable_ip(ips, target, cfg.effective_timeout)
                if chosen is None:
                    result.error = f"Connection refused/unreachable on all {len(ips)} resolved IPs for {target.host}:{target.port}"
                    return
                target.ip = chosen
            else:
                target.ip = ips[0]

        # 2) Modern TLS handshake (unverified + verified) and raw cleartext flight in parallel.
        await self._throttle(target)

        async def _raw_flight():
            await self._throttle(target)
            if target.transport == Transport.UDP:
                return await probe_flight(target, cfg, ciphers=MODERN_CIPHERS)
            return await probe_flight(
                target, cfg,
                ciphers=[*TLS13_CIPHERS, *MODERN_CIPHERS, *STATIC_RSA_CIPHERS],
                hello_version=0x0303, record_version=0x0301,
                supported_versions=[0x0304, 0x0303],
                alpn=target.alpn if not target.starttls else None,
                heartbeat=True, status_request=True, session_ticket=b"", sct=True,
            )

        async def _modern(verify: bool) -> ModernHandshake:
            if target.transport == Transport.UDP:
                return ModernHandshake(error="UDP/DTLS endpoint — modern TCP handshake skipped")
            await self._throttle(target)
            return await self._with_retries(lambda: modern_handshake(target, cfg, verify=verify), 0)

        try:
            flight, unverified, verified = await asyncio.gather(
                self._with_retries(_raw_flight, 0),
                _modern(False),
                _modern(True),
            )
        except Exception as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            return

        ctx.flight = flight
        ctx.unverified = unverified
        ctx.verified = verified
        ctx.starttls_meta = dict(unverified.starttls_meta or {})
        sh = flight.server_hello if flight else None

        if unverified.success:
            result.reachable = True
            result.tls.negotiated_protocol = (unverified.protocol or "").replace("v", "")
            result.tls.negotiated_cipher = unverified.cipher_name
            from a2sv.transport.session import openssl_cipher_to_iana

            result.tls.cipher_iana = openssl_cipher_to_iana(unverified.cipher_name)
            result.tls.cipher_bits = unverified.cipher_bits
            result.tls.alpn = unverified.alpn
            if unverified.protocol and unverified.protocol.replace("v", "") not in result.tls.supported_protocols:
                result.tls.supported_protocols.append(unverified.protocol.replace("v", ""))
        elif sh:
            result.reachable = True
            result.tls.negotiated_protocol = sh.version_label
            result.tls.cipher_iana = cipher_name(sh.cipher)
            result.tls.alpn = sh.alpn
            if sh.version_label not in result.tls.supported_protocols:
                result.tls.supported_protocols.append(sh.version_label)

        if sh:
            cs = get_cipher(sh.cipher)
            if cs and not result.tls.cipher_iana:
                result.tls.cipher_iana = cs.name
                result.tls.cipher_bits = cs.bits
            if cs and cs.name not in result.tls.supported_ciphers and not cs.is_scsv:
                result.tls.supported_ciphers.append(cs.name)
            result.tls.secure_renegotiation = sh.secure_renegotiation
            result.tls.heartbeat_offered = sh.heartbeat_allowed
            result.tls.session_tickets = sh.has_session_ticket
            if sh.key_share_group:
                result.tls.ecdhe_curve = group_name(sh.key_share_group)
                result.tls.supported_groups.append(group_name(sh.key_share_group))
            if isinstance(flight.server_key_exchange, DHEParams):
                result.tls.dh_bits = flight.server_key_exchange.bits
                p_fp = hashlib.sha256(flight.server_key_exchange.p).hexdigest()
                self._shared.setdefault("dh_primes", {}).setdefault(p_fp, set()).add(target.key)
            elif isinstance(flight.server_key_exchange, ECDHEParams):
                result.tls.ecdhe_curve = flight.server_key_exchange.curve_name

        # 3) Extract certificate chain (prefer exact server-sent flight chain; fallback to TLS 1.3 ssl chain/leaf).
        ders = list(flight.certificates_der) if flight and flight.certificates_der else []
        if not ders:
            if unverified.chain_der:
                ders = list(unverified.chain_der)
            elif unverified.leaf_der:
                ders = [unverified.leaf_der]
        if ders:
            ctx.shared["raw_chain_der"] = ders
            for idx, der in enumerate(ders[:10]):
                try:
                    cinfo = parse_certificate_der(der)
                    result.certificates.append(cinfo)
                    if idx == 0:
                        service = target.starttls or target.tags.get("service") or ("https" if target.port in (443, 8443) else "tls")
                        self._shared.setdefault("spki_services", {}).setdefault(cinfo.spki_sha256, set()).add(service)
                        self._shared.setdefault("spki_hosts", {}).setdefault(cinfo.spki_sha256, set()).add(target.host)
                except Exception as exc:
                    ctx.notes.append(f"Certificate #{idx} parse error: {exc}")

        if not result.reachable:
            result.error = unverified.error or (
                str(flight.fatal_alert) if flight and flight.fatal_alert else "No TLS ServerHello received"
            )
        elif verified and not verified.success and verified.verify_error:
            result.tls.supported_groups = list(dict.fromkeys(result.tls.supported_groups))

    async def _http_redirect_check(self, target: Target) -> bool | None:
        if target.port != 443 or target.starttls or target.transport == Transport.UDP:
            return None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(target.address, 80), timeout=2.5)
        except Exception:
            return None
        try:
            host = target.server_name or target.host
            writer.write(
                f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: A2SV/2.0\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            head = await asyncio.wait_for(reader.read(4096), timeout=2.5)
            text = head.decode("latin-1", "replace")
            first = text.split("\r\n", 1)[0]
            if any(first.startswith(f"HTTP/1.{v} {code}") for v in (0, 1) for code in (301, 302, 303, 307, 308)):
                for line in text.split("\r\n")[1:]:
                    if line.lower().startswith("location:") and "https://" in line.lower():
                        return True
            return False
        except Exception:
            return None
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def scan_endpoint(self, target: Target, plugins: list[CheckPlugin] | None = None) -> EndpointResult:
        result = EndpointResult(target=target)
        _, _, aggressive = self.config.resolved_selection()
        ctx = ScanContext(
            target=target, config=self.config, result=result, catalog=self.catalog,
            rate_waiter=lambda: self._throttle(target), aggressive=aggressive,
        )
        # Share scan-level correlation maps while keeping raw_chain_der endpoint-local.
        shared_maps = {
            k: self._shared[k]
            for k in ("spki_services", "spki_hosts", "sslv2_spkis", "baseline_spkis", "dh_primes", "ct_discovered")
            if k in self._shared
        }
        ctx.shared.update(shared_maps)
        ctx.shared["spki_services"] = self._shared.setdefault("spki_services", {})
        ctx.shared["spki_hosts"] = self._shared.setdefault("spki_hosts", {})
        ctx.shared["sslv2_spkis"] = self._shared.setdefault("sslv2_spkis", set())
        ctx.shared["dh_primes"] = self._shared.setdefault("dh_primes", {})

        try:
            await asyncio.wait_for(self._preflight(target, ctx), timeout=self.config.effective_timeout * 4 + 8)
        except ScopeViolation as exc:
            result.error = f"Scope blocked: {exc}"
            result.finalize()
            return result
        except (TimeoutError, asyncio.TimeoutError):
            if not result.reachable:
                result.error = result.error or "Preflight handshake timed out"
        except Exception as exc:
            if not result.reachable:
                result.error = result.error or f"{type(exc).__name__}: {exc}"

        if result.reachable:
            active_plugins = plugins if plugins is not None else self._get_plugins()
            if self.config.http_probe and any(pl.id == "https_hygiene" for pl in active_plugins):
                redirect_ok = await self._http_redirect_check(target)
                if redirect_ok is not None:
                    ctx.shared["http_redirects_to_https"] = redirect_ok
            for plugin in active_plugins:
                if self._cancelled:
                    break
                try:
                    if not plugin.is_applicable(ctx):
                        continue
                    plugin_timeout = self.config.effective_timeout * 6 + 10
                    findings = await asyncio.wait_for(plugin.run(ctx), timeout=plugin_timeout)
                    result.findings.extend(findings)
                except (TimeoutError, asyncio.TimeoutError):
                    result.findings.append(
                        ctx.make_finding(
                            plugin, Status.ERROR, f"Plugin '{plugin.id}' timed out",
                            evidence={"timeout_seconds": self.config.effective_timeout * 6 + 10},
                        )
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    result.findings.append(
                        ctx.make_finding(
                            plugin, Status.ERROR,
                            f"Plugin '{plugin.id}' raised {type(exc).__name__}: {str(exc)[:200]}",
                            evidence={"exception": type(exc).__name__},
                        )
                    )
            if result.http is None and "http_redirects_to_https" in ctx.shared:
                from a2sv.models import HTTPInfo

                result.http = HTTPInfo(http_redirects_to_https=ctx.shared["http_redirects_to_https"])
            elif result.http is not None and "http_redirects_to_https" in ctx.shared:
                result.http.http_redirects_to_https = ctx.shared["http_redirects_to_https"]
                if result.http.http_redirects_to_https is False:
                    for f in result.findings:
                        if f.plugin_id == "https_hygiene" and f.status == Status.NOT_VULNERABLE:
                            pass
                    result.findings.append(
                        ctx.make_finding(
                            next((pl for pl in active_plugins if pl.id == "https_hygiene"), active_plugins[0]),
                            Status.VULNERABLE,
                            "Plain HTTP (port 80) does not redirect to HTTPS",
                            severity=Severity.MEDIUM,
                            evidence={"port_80_redirects_to_https": False},
                        )
                    )

        result.grade, result.grade_score = compute_grade(result)
        result.compliance = evaluate_compliance(result, self.config.resolved_compliance())
        result.risk_score = risk_score_for_findings(result.findings, internet_facing=True)
        result.finalize()
        return result

    async def scan(
        self,
        targets: Iterable[Target],
        progress: ProgressCallback | None = None,
        scan_id: str | None = None,
    ) -> ScanReport:
        from a2sv import __version__

        target_list = list(targets)
        _, _, aggressive = self.config.resolved_selection()
        self._total = len(target_list)
        self._completed = 0
        self._cancelled = False
        kwargs: dict[str, Any] = {"profile": self.config.profile, "aggressive": aggressive, "tool_version": __version__}
        if scan_id:
            kwargs["scan_id"] = scan_id
        report = ScanReport(**kwargs)
        self._report = report
        plugins = self._get_plugins()
        sem = asyncio.Semaphore(self.config.concurrency)
        lock = asyncio.Lock()

        await self._emit({"type": "started", "total": self._total, "plugins": len(plugins), "scan_id": report.scan_id}, progress)

        async def worker(idx: int, target: Target) -> None:
            async with sem:
                if self._cancelled:
                    return
                await self._emit({"type": "target_started", "index": idx, "total": self._total, "target": target.key}, progress)
                try:
                    res = await self.scan_endpoint(target, plugins)
                except asyncio.CancelledError:
                    return
                except Exception as exc:
                    res = EndpointResult(target=target, error=f"Unhandled worker error: {exc}")
                    res.finalize()
                async with lock:
                    report.results.append(res)
                    self._completed += 1
                    await self._emit(
                        {
                            "type": "target_finished", "completed": self._completed, "total": self._total,
                            "target": target.key, "grade": res.grade, "issues": len(res.issues),
                            "reachable": res.reachable, "risk_score": res.risk_score,
                        },
                        progress,
                    )

        tasks = [asyncio.create_task(worker(i, t)) for i, t in enumerate(target_list)]
        try:
            await asyncio.gather(*tasks)
        except (KeyboardInterrupt, asyncio.CancelledError):
            self._cancelled = True
            report.errors.append("Scan interrupted — partial results preserved")
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        # Post-scan cross-endpoint correlation pass (DROWN shared-key blast radius & fleet key reuse).
        self._apply_correlations(report, plugins)
        report.finalize()

        if self.persist and self.store:
            with contextlib.suppress(Exception):
                await self.store.save_report_async(report)
        if self.config.evidence_dir:
            from a2sv.reporters.evidence import write_evidence_bundle

            with contextlib.suppress(Exception):
                await asyncio.to_thread(write_evidence_bundle, report, self.config.evidence_dir)
        if self.config.webhooks:
            from a2sv.integrations.alerts import dispatch_report_alerts

            with contextlib.suppress(Exception):
                await dispatch_report_alerts(report, self.config, self.store)
        await self._emit({"type": "finished", "scan_id": report.scan_id, "summary": report.summary.model_dump()}, progress)
        return report

    def _apply_correlations(self, report: ScanReport, plugins: list[CheckPlugin]) -> None:
        spki_hosts: dict[str, set[str]] = self._shared.get("spki_hosts", {})
        spki_services: dict[str, set[str]] = self._shared.get("spki_services", {})
        sslv2_spkis: set[str] = self._shared.get("sslv2_spkis", set())
        dh_primes: dict[str, set[str]] = self._shared.get("dh_primes", {})
        report.correlations = {
            "shared_spki": {
                spki: sorted(hosts) for spki, hosts in spki_hosts.items() if len(hosts) > 1
            },
            "spki_services": {spki: sorted(svcs) for spki, svcs in spki_services.items()},
            "sslv2_exposed_spkis": sorted(sslv2_spkis),
            "shared_dh_primes": {
                fp: sorted(keys) for fp, keys in dh_primes.items() if len(keys) > 1
            },
            "ct_discovered": self._shared.get("ct_discovered", {}),
        }
        key_reuse_cls = next((p for p in plugins if p.id == "key_reuse"), None)
        if key_reuse_cls:
            for r in report.results:
                leaf = r.leaf_certificate
                if not leaf:
                    continue
                if leaf.spki_sha256 in sslv2_spkis:
                    existing = next((f for f in r.findings if f.plugin_id == "key_reuse"), None)
                    if existing and existing.status != Status.VULNERABLE:
                        existing.status = Status.VULNERABLE
                        existing.severity = Severity.HIGH
                        existing.summary = "RSA public key is also exposed on an SSLv2-enabled service (general DROWN blast radius)"
                        existing.evidence = {"spki_sha256": leaf.spki_sha256, "sslv2_shared_key": True}
                        r.grade, r.grade_score = compute_grade(r)
                        r.risk_score = risk_score_for_findings(r.findings)
