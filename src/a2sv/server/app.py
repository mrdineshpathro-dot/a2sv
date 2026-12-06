from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import logging
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from a2sv import __version__
from a2sv.config import PROFILE_DEFINITIONS, ScanConfig
from a2sv.engine.resolver import expand_inputs
from a2sv.engine.scanner import Scanner
from a2sv.engine.scope import ScopeGuard, ScopeViolation
from a2sv.models import ScanReport, Transport
from a2sv.reporters import render_report
from a2sv.server.auth import AuthManager, Principal, authenticate_ws, require_role
from a2sv.server.scheduler import ScanScheduler
from a2sv.server.templates import DASHBOARD_HTML
from a2sv.store.database import ScanStore, diff_reports

logger = logging.getLogger("a2sv.server")


class ScanRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1)
    ports: list[int] = Field(default_factory=lambda: [443])
    profile: str = "full"
    aggressive: bool = False
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    sni: str | None = None
    starttls: str | None = None
    transport: Transport = Transport.TCP
    acknowledge_scope: bool = False
    concurrency: int = Field(default=25, ge=1, le=200)
    timeout: float = Field(default=6.0, gt=0, le=60)
    webhooks: list[str] = Field(default_factory=list)
    dispatch: str = "local"  # local | agent


class ScheduleRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    targets: list[str] = Field(..., min_length=1)
    interval_minutes: int = Field(default=1440, ge=1, le=525600)
    profile: str = "full"
    acknowledge_scope: bool = False


class TokenCreateRequest(BaseModel):
    subject: str = Field(..., min_length=1, max_length=120)
    role: str = "viewer"
    allow_cidrs: list[str] = Field(default_factory=list)


class AgentClaimRequest(BaseModel):
    agent_name: str = "agent"
    version: str = ""


class ScanManager:
    def __init__(self, store: ScanStore) -> None:
        self.store = store
        self.events: dict[str, list[dict[str, Any]]] = {}
        self.subscribers: dict[str, list[asyncio.Queue]] = {}
        self.status: dict[str, str] = {}
        self.reports: dict[str, ScanReport] = {}
        self.tasks: dict[str, asyncio.Task] = {}
        self.agent_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.agent_jobs: dict[str, dict[str, Any]] = {}
        self.agent_tokens: dict[str, str] = {}

    async def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        buf = self.events.setdefault(scan_id, [])
        buf.append(event)
        if len(buf) > 5000:
            del buf[:1000]
        for q in list(self.subscribers.get(scan_id, [])):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            q.put_nowait(event)

    async def submit_local(self, targets: list[str], cfg_overrides: dict[str, Any], principal: Principal) -> str:
        scan_id = str(uuid.uuid4())
        self.status[scan_id] = "queued"

        async def _run() -> None:
            self.status[scan_id] = "running"
            try:
                from a2sv.config import normalize_config_keys

                norm = normalize_config_keys(cfg_overrides)
                cfg = ScanConfig(**{k: v for k, v in norm.items() if k in ScanConfig.model_fields})
                guard = ScopeGuard(cfg)
                ports = cfg_overrides.get("ports") or [443]
                resolved, errs = expand_inputs(
                    targets, ports=ports, sni=cfg_overrides.get("sni"),
                    starttls=cfg_overrides.get("starttls"), transport=cfg_overrides.get("transport", Transport.TCP),
                    guard=guard,
                )
                if errs:
                    await self.publish(scan_id, {"type": "warning", "errors": errs})
                if not resolved:
                    raise ScopeViolation("No in-scope targets to scan: " + "; ".join(errs[:3]))
                async with Scanner(cfg, store=self.store, guard=guard, persist=True) as scanner:
                    report = await scanner.scan(resolved, progress=lambda ev: self.publish(scan_id, ev), scan_id=scan_id)
                self.reports[scan_id] = report
                self.status[scan_id] = "finished"
                await self.publish(scan_id, {"type": "finished", "scan_id": scan_id, "summary": report.summary.model_dump(mode="json")})
            except Exception as exc:
                self.status[scan_id] = "failed"
                await self.publish(scan_id, {"type": "error", "scan_id": scan_id, "error": str(exc)})
                await self.publish(scan_id, {"type": "finished", "scan_id": scan_id, "error": str(exc)})
                await asyncio.to_thread(self.store.audit, principal.subject, "scan.failed", {"scan_id": scan_id, "error": str(exc)})

        self.tasks[scan_id] = asyncio.create_task(_run(), name=f"a2sv-scan-{scan_id[:8]}")
        return scan_id

    async def shutdown(self) -> None:
        for t in self.tasks.values():
            t.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks.values(), return_exceptions=True)


def _extract_request_token(request: Request, query_token: str | None) -> str | None:
    if query_token:
        return query_token
    hdr = request.headers.get("Authorization", "")
    if hdr.lower().startswith("bearer "):
        return hdr[7:].strip()
    return request.headers.get("X-A2SV-Token")


def create_app(database: str = ".a2sv/a2sv.db", encrypt_store: bool = False) -> FastAPI:
    store = ScanStore(database, encrypt=encrypt_store)
    auth = AuthManager()
    manager = ScanManager(store)
    scheduler: ScanScheduler | None = None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal scheduler

        async def _scheduled_submit(targets: list[str], cfg: dict[str, Any]) -> str:
            return await manager.submit_local(targets, cfg, Principal("scheduler", "admin", [], "system"))

        scheduler = ScanScheduler(store, _scheduled_submit)
        await scheduler.start()
        if auth.generated_admin_token:
            logger.warning("A2SV bootstrap admin token (set A2SV_ADMIN_TOKEN to override): %s", auth.generated_admin_token)
            print(f"\n[A2SV] Bootstrap admin API token: {auth.generated_admin_token}\n", flush=True)
        try:
            yield
        finally:
            if scheduler:
                await scheduler.stop()
            await manager.shutdown()
            await asyncio.to_thread(store.close)

    app = FastAPI(
        title="A2SV API",
        description="Auto Scanning to SSL/TLS Vulnerability — TLS, PKI, PQC & Compliance platform.",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.auth = auth
    app.state.manager = manager

    def query_or_header_principal(min_role: str):
        async def _dep(request: Request, token: str | None = Query(None)) -> Principal:
            principal = await auth.authenticate(_extract_request_token(request, token))
            from a2sv.server.auth import ROLE_RANK

            if ROLE_RANK.get(principal.role, 0) < ROLE_RANK[min_role]:
                raise HTTPException(status_code=403, detail=f"Requires role '{min_role}'")
            request.state.principal = principal
            return principal

        return Depends(_dep)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard() -> HTMLResponse:
        return HTMLResponse(DASHBOARD_HTML)

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "time": datetime.now(timezone.utc).isoformat()}

    @app.get("/api/v1/plugins")
    async def list_plugins(_: Principal = require_role("viewer")) -> list[dict[str, Any]]:
        from a2sv.plugins import all_plugins

        reg = all_plugins()
        return [reg[k].metadata() for k in sorted(reg)]

    @app.get("/api/v1/profiles")
    async def list_profiles(_: Principal = require_role("viewer")) -> dict[str, Any]:
        return PROFILE_DEFINITIONS

    @app.post("/api/v1/scans", status_code=202)
    async def create_scan(req: ScanRequest, principal: Principal = require_role("operator")) -> dict[str, Any]:
        if req.profile not in PROFILE_DEFINITIONS:
            raise HTTPException(status_code=400, detail=f"Unknown profile '{req.profile}'")
        for p in req.ports:
            if not 1 <= p <= 65535:
                raise HTTPException(status_code=400, detail=f"Invalid port {p}")
        # Enforce token-level CIDR restrictions.
        allow_cidrs = list(principal.allow_cidrs)
        if any("/" in t or (":" in t and t.count(":") > 2 and "/" in t) for t in req.targets) and not (req.acknowledge_scope or allow_cidrs):
            raise HTTPException(status_code=400, detail="CIDR scans require acknowledge_scope=true (authorized use only)")
        if req.aggressive and principal.role not in ("admin", "operator"):
            raise HTTPException(status_code=403, detail="Aggressive scans require operator or admin role")

        overrides: dict[str, Any] = {
            "profile": req.profile, "ports": req.ports, "aggressive": req.aggressive,
            "include": req.include, "exclude": req.exclude, "sni": req.sni, "starttls": req.starttls,
            "transport": req.transport, "acknowledge_scope": req.acknowledge_scope or bool(allow_cidrs),
            "allow_cidrs": allow_cidrs, "concurrency": req.concurrency, "timeout": req.timeout,
            "webhooks": req.webhooks, "database": database,
        }
        await asyncio.to_thread(
            store.audit, principal.subject, "scan.submit",
            {"targets": req.targets, "profile": req.profile, "aggressive": req.aggressive, "dispatch": req.dispatch},
        )
        if req.dispatch == "agent":
            scan_id = str(uuid.uuid4())
            job = {"scan_id": scan_id, "targets": req.targets, "config": overrides, "submitted_by": principal.subject}
            manager.agent_jobs[scan_id] = job
            manager.status[scan_id] = "queued_for_agent"
            manager.agent_tokens[scan_id] = secrets.token_urlsafe(32)
            await manager.agent_queue.put({**job, "agent_secret": manager.agent_tokens[scan_id]})
            return {"scan_id": scan_id, "status": "queued_for_agent"}
        scan_id = await manager.submit_local(req.targets, overrides, principal)
        return {"scan_id": scan_id, "status": "queued"}

    @app.get("/api/v1/scans")
    async def list_scans(limit: int = Query(25, ge=1, le=200), _: Principal = require_role("viewer")) -> list[dict[str, Any]]:
        return await asyncio.to_thread(store.list_scans, limit)

    def _get_report(scan_id: str) -> ScanReport:
        if scan_id in manager.reports:
            return manager.reports[scan_id]
        rep = store.get_report(scan_id)
        if not rep:
            raise HTTPException(status_code=404, detail="Scan report not found")
        return rep

    @app.get("/api/v1/scans/{scan_id}")
    async def get_scan(
        scan_id: str,
        fmt: str = Query("json", alias="format"),
        _: Principal = query_or_header_principal("viewer"),
    ) -> Response:
        rep = await asyncio.to_thread(_get_report, scan_id)
        if fmt == "json":
            return JSONResponse(rep.model_dump(mode="json"))
        try:
            data = render_report(rep, fmt)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        media = {
            "html": "text/html; charset=utf-8", "pdf": "application/pdf", "csv": "text/csv; charset=utf-8",
            "sarif": "application/sarif+json", "cbom": "application/vnd.cyclonedx+json",
            "md": "text/markdown; charset=utf-8", "markdown": "text/markdown; charset=utf-8",
            "xml": "application/xml", "junit": "application/xml", "ndjson": "application/x-ndjson",
        }.get(fmt, "application/json")
        return Response(content=data, media_type=media)

    @app.get("/api/v1/scans/{scan_id}/status")
    async def scan_status(scan_id: str, _: Principal = require_role("viewer")) -> dict[str, Any]:
        return {"scan_id": scan_id, "status": manager.status.get(scan_id, "stored"), "events": len(manager.events.get(scan_id, []))}

    @app.get("/api/v1/scans/{scan_id}/diff")
    async def scan_diff(scan_id: str, _: Principal = require_role("viewer")) -> dict[str, Any]:
        cur = await asyncio.to_thread(_get_report, scan_id)
        scans = await asyncio.to_thread(store.list_scans, 50)
        prev = next((s for s in scans if s["scan_id"] != scan_id and s["started_at"] <= cur.started_at.isoformat()), None)
        base = await asyncio.to_thread(store.get_report, prev["scan_id"]) if prev else None
        return diff_reports(base, cur).model_dump(mode="json")

    @app.websocket("/api/v1/scans/{scan_id}/events")
    async def scan_events(websocket: WebSocket, scan_id: str) -> None:
        principal = await authenticate_ws(websocket, auth)
        if not principal:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        history = list(manager.events.get(scan_id, []))
        # Replay stored finished results if scan predates this server process.
        if not history:
            rep = await asyncio.to_thread(store.get_report, scan_id)
            if rep:
                for r in rep.results:
                    await websocket.send_json({
                        "type": "target_finished", "target": r.target.key, "grade": r.grade,
                        "issues": len(r.issues), "completed": 1, "total": len(rep.results),
                    })
                await websocket.send_json({"type": "finished", "scan_id": scan_id, "summary": rep.summary.model_dump(mode="json")})
                await websocket.close()
                return
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        manager.subscribers.setdefault(scan_id, []).append(q)
        try:
            for ev in history:
                await websocket.send_json(ev)
            if manager.status.get(scan_id) in ("finished", "failed") and history and history[-1].get("type") == "finished":
                await websocket.close()
                return
            while True:
                ev = await q.get()
                await websocket.send_json(ev)
                if ev.get("type") == "finished":
                    break
        except WebSocketDisconnect:
            pass
        finally:
            manager.subscribers.get(scan_id, []).remove(q)

    @app.get("/api/v1/dashboard/summary")
    async def dashboard_summary(_: Principal = require_role("viewer")) -> dict[str, Any]:
        latest = await asyncio.to_thread(store.latest_report)
        certs = await asyncio.to_thread(store.inventory)
        now = datetime.now(timezone.utc)
        for c in certs:
            if c.get("not_after"):
                c["days_to_expiry"] = int((datetime.fromisoformat(c["not_after"]) - now).total_seconds() // 86400)
        findings: list[dict[str, Any]] = []
        if latest:
            for r in latest.results:
                for f in r.issues:
                    findings.append({"target": r.target.key, **f.model_dump(mode="json")})
        findings.sort(key=lambda x: -({"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(x["severity"], 0)))
        return {
            "latest_scan_id": latest.scan_id if latest else None,
            "summary": latest.summary.model_dump(mode="json") if latest else None,
            "asset_count": len({c["target_key"] for c in certs}),
            "expiring_30d": sum(1 for c in certs if 0 <= c.get("days_to_expiry", 9999) <= 30),
            "certificates": certs[:200],
            "findings": findings[:100],
        }

    @app.get("/api/v1/inventory/certificates")
    async def cert_inventory(_: Principal = require_role("viewer")) -> list[dict[str, Any]]:
        return await asyncio.to_thread(store.inventory)

    @app.post("/api/v1/schedules", status_code=201)
    async def create_schedule(req: ScheduleRequest, principal: Principal = require_role("operator")) -> dict[str, Any]:
        sid = str(uuid.uuid4())
        cfg = {"profile": req.profile, "acknowledge_scope": req.acknowledge_scope, "allow_cidrs": principal.allow_cidrs}
        await asyncio.to_thread(store.upsert_schedule, sid, req.name, req.targets, cfg, req.interval_minutes * 60)
        await asyncio.to_thread(store.audit, principal.subject, "schedule.create", {"schedule_id": sid, "name": req.name, "targets": req.targets})
        return {"schedule_id": sid, "name": req.name}

    @app.get("/api/v1/audit")
    async def audit_log(limit: int = Query(100, ge=1, le=1000), _: Principal = require_role("auditor")) -> list[dict[str, Any]]:
        return await asyncio.to_thread(store.list_audit, limit)

    @app.post("/api/v1/tokens", status_code=201)
    async def create_token(req: TokenCreateRequest, principal: Principal = require_role("admin")) -> dict[str, Any]:
        token = "a2sv_" + secrets.token_urlsafe(32)
        try:
            auth.add_token(token, req.subject, req.role, req.allow_cidrs)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await asyncio.to_thread(store.audit, principal.subject, "token.create", {"subject": req.subject, "role": req.role})
        return {"token": token, "subject": req.subject, "role": req.role, "note": "Store this token now; only its SHA-256 hash is retained in memory."}

    @app.post("/api/v1/agents/jobs/claim")
    async def agent_claim(req: AgentClaimRequest, principal: Principal = require_role("agent")) -> Response:
        try:
            job = manager.agent_queue.get_nowait()
        except asyncio.QueueEmpty:
            return Response(status_code=204)
        secret = job.pop("agent_secret")
        # Return job signed with a per-job HMAC key derived from the agent bearer token context.
        await asyncio.to_thread(store.audit, principal.subject, "agent.claim", {"scan_id": job["scan_id"], "agent": req.agent_name})
        return JSONResponse({**job, "hmac_secret": secret})

    @app.post("/api/v1/agents/jobs/{scan_id}/result")
    async def agent_result(scan_id: str, request: Request) -> dict[str, Any]:
        body = await request.body()
        secret = manager.agent_tokens.get(scan_id)
        if not secret:
            raise HTTPException(status_code=404, detail="Unknown or already-completed agent job")
        sig = request.headers.get("X-A2SV-Signature", "").removeprefix("sha256=")
        # Accept signature with per-job secret OR bearer token (agent CLI signs with its API token).
        bearer = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        ok = hmac.compare_digest(sig, hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()) or (
            bool(bearer) and hmac.compare_digest(sig, hmac.new(bearer.encode(), body, hashlib.sha256).hexdigest())
        )
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid result HMAC signature")
        await auth.authenticate(bearer or None)
        rep = ScanReport.model_validate_json(body.decode("utf-8"))
        rep.scan_id = scan_id
        await store.save_report_async(rep)
        manager.reports[scan_id] = rep
        manager.status[scan_id] = "finished"
        manager.agent_tokens.pop(scan_id, None)
        await manager.publish(scan_id, {"type": "finished", "scan_id": scan_id, "summary": rep.summary.model_dump(mode="json")})
        await asyncio.to_thread(store.audit, "agent", "agent.result", {"scan_id": scan_id, "targets": len(rep.results)})
        return {"status": "accepted", "scan_id": scan_id}

    return app


def main() -> None:
    import uvicorn

    uvicorn.run(create_app(), host="0.0.0.0", port=8080)


if __name__ == "__main__":
    main()
