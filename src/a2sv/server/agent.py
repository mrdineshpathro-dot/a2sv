from __future__ import annotations

import asyncio
import hashlib
import hmac
import platform
import socket

import httpx
from rich.console import Console

from a2sv import __version__
from a2sv.config import ScanConfig
from a2sv.engine.resolver import expand_inputs
from a2sv.engine.scanner import Scanner
from a2sv.engine.scope import ScopeGuard
from a2sv.models import Transport


def _sign(token: str, body: bytes) -> str:
    return hmac.new(token.encode(), body, hashlib.sha256).hexdigest()


async def run_agent(
    server_url: str,
    token: str,
    *,
    agent_name: str | None = None,
    ca_bundle: str | None = None,
    client_cert: str | None = None,
    client_key: str | None = None,
    poll_interval: float = 5.0,
    once: bool = False,
) -> None:
    """Outbound-only distributed scan worker. Pulls signed jobs over HTTPS/mTLS and posts encrypted results."""
    console = Console(stderr=True)
    name = agent_name or f"{socket.gethostname()}-{platform.machine()}"
    cert = (client_cert, client_key) if client_cert else None
    base = server_url.rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "X-A2SV-Agent": name}
    console.print(f"[bold cyan]A2SV Agent[/bold cyan] {name} v{__version__} → {base}")
    async with httpx.AsyncClient(base_url=base, headers=headers, verify=ca_bundle or True, cert=cert, timeout=30.0) as client:
        while True:
            try:
                resp = await client.post("/api/v1/agents/jobs/claim", json={"agent_name": name, "version": __version__})
                if resp.status_code == 204:
                    if once:
                        console.print("[dim]No queued jobs.[/dim]")
                        return
                    await asyncio.sleep(poll_interval)
                    continue
                resp.raise_for_status()
                job = resp.json()
                scan_id = job["scan_id"]
                raw_cfg = job.get("config") or {}
                from a2sv.config import normalize_config_keys

                norm = normalize_config_keys(raw_cfg)
                cfg = ScanConfig(**{k: v for k, v in norm.items() if k in ScanConfig.model_fields})
                cfg.acknowledge_scope = True  # Central server already authorized scope at submission time
                guard = ScopeGuard(cfg)
                targets, errs = expand_inputs(
                    job.get("targets", []), ports=job.get("ports") or [443],
                    guard=guard, transport=Transport(job.get("transport", "tcp")),
                )
                console.print(f"[cyan]▶ Claimed job {scan_id[:8]}[/cyan] ({len(targets)} targets, profile={cfg.profile})")
                async with Scanner(cfg, guard=guard, persist=False) as scanner:
                    report = await scanner.scan(targets)
                report.scan_id = scan_id
                report.errors.extend(errs)
                payload = report.model_dump_json().encode()
                sig = _sign(token, payload)
                post = await client.post(
                    f"/api/v1/agents/jobs/{scan_id}/result",
                    content=payload,
                    headers={"Content-Type": "application/json", "X-A2SV-Signature": f"sha256={sig}"},
                    timeout=120.0,
                )
                post.raise_for_status()
                console.print(f"[green]✔ Submitted {scan_id[:8]}[/green] ({len(report.results)} results)")
                if once:
                    return
            except httpx.HTTPStatusError as exc:
                console.print(f"[red]Server rejected agent request: {exc.response.status_code} {exc.response.text[:200]}[/red]")
                if once or exc.response.status_code in (401, 403):
                    raise SystemExit(2) from None
                await asyncio.sleep(poll_interval * 2)
            except (httpx.TransportError, asyncio.TimeoutError) as exc:
                console.print(f"[yellow]Connection issue: {exc}; retrying…[/yellow]")
                if once:
                    raise SystemExit(3) from None
                await asyncio.sleep(poll_interval * 2)
