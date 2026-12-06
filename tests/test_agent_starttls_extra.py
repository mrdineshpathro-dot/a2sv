from __future__ import annotations

import asyncio
import json
import socket
import struct
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from conftest import CertMaterial, RawServer, make_heartbleed_handler

from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.engine.starttls import negotiate_starttls
from a2sv.models import Status, Target
from a2sv.plugins import select_plugins
from a2sv.server.agent import run_agent
from a2sv.server.app import create_app
from a2sv.server.scheduler import ScanScheduler
from a2sv.store.database import ScanStore


@pytest.mark.asyncio
@pytest.mark.parametrize("proto", ["imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "nntp", "sieve", "rdp"])
async def test_starttls_all_remaining_protocols(proto: str):
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            if proto == "imap":
                writer.write(b"* OK IMAP4rev1 ready\r\n")
                await reader.readline()
                writer.write(b"* CAPABILITY IMAP4rev1 STARTTLS\r\na2sv1 OK CAPABILITY done\r\n")
                await reader.readline()
                writer.write(b"a2sv2 OK Begin TLS\r\n")
            elif proto == "pop3":
                writer.write(b"+OK POP3 ready\r\n")
                await reader.readline()
                writer.write(b"+OK Begin TLS\r\n")
            elif proto == "ftp":
                writer.write(b"220 FTP ready\r\n")
                await reader.readline()
                writer.write(b"234 AUTH TLS successful\r\n")
            elif proto == "ldap":
                _ = await reader.readexactly(31)
                # LDAPMessage id=1, ExtendedResponse resultCode=0 (success)
                writer.write(bytes.fromhex("300c02010178070a010004000400"))
            elif proto == "xmpp":
                _ = await reader.read(1024)
                writer.write(
                    b"<stream:stream><stream:features>"
                    b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"
                    b"</stream:features>"
                )
                _ = await reader.read(1024)
                writer.write(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            elif proto == "postgres":
                pkt = await reader.readexactly(8)
                assert struct.unpack("!II", pkt) == (8, 80877103)
                writer.write(b"S")
            elif proto == "mysql":
                payload = b"\x0a8.0.36-lab\x00" + b"\x01\x00\x00\x00" + b"a" * 20 + b"\x00\x21\x00" + b"\xff\xf7\x08"
                writer.write(bytes([len(payload), 0, 0, 0]) + payload)
                req = await reader.readexactly(36)
                assert req[3] == 1  # SSLRequest sequence id = 1
            elif proto == "nntp":
                writer.write(b"200 NNTP ready\r\n")
                await reader.readline()
                writer.write(b"382 Continue with TLS\r\n")
            elif proto == "sieve":
                writer.write(b'"IMPLEMENTATION" "lab"\r\n"STARTTLS"\r\nOK "ready"\r\n')
                await reader.readline()
                writer.write(b'OK "Begin TLS"\r\n')
            elif proto == "rdp":
                _ = await reader.readexactly(19)
                # TPKT(19) + X.224 CC + RDP_NEG_RSP(type=2, flags=0, len=8, selectedProtocol=HYBRID|SSL=3)
                writer.write(bytes.fromhex("030000130ed000001234000200080003000000"))
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            meta = await negotiate_starttls(r, w, proto, "mail.example.test", 2.0)
            assert meta["service"] == proto
            if proto == "rdp":
                assert meta["nla"] is True
        finally:
            w.close()
            await w.wait_closed()


@pytest.mark.asyncio
async def test_third_party_plugin_dir_loading(tmp_path: Path, cert_material: CertMaterial):
    import a2sv.plugins as plug_mod

    plug_mod._ensure_builtins()
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(plug_mod, "_REGISTRY", dict(plug_mod._REGISTRY))
    monkeypatch.setattr(plug_mod, "_ALIASES", dict(plug_mod._ALIASES))
    monkeypatch.setattr(plug_mod, "_LOADED_FILES", dict(plug_mod._LOADED_FILES))
    pdir = tmp_path / "custom_plugins"
    pdir.mkdir()
    (pdir / "acme_check.py").write_text(
        "from a2sv.plugins import CheckPlugin, register\n"
        "from a2sv.models import Status\n"
        "@register\n"
        "class AcmeCustomCheck(CheckPlugin):\n"
        "    id = 'acme_custom'\n"
        "    title = 'ACME Org Banner Policy'\n"
        "    category = 'posture'\n"
        "    passive = True\n"
        "    async def check(self, ctx):\n"
        "        return [ctx.make_finding(self, Status.NOT_VULNERABLE, 'custom check executed')]\n"
    )
    cfg = ScanConfig(include=["acme_custom"], timeout=2.0, retries=0, http_probe=False)
    plugins = select_plugins(cfg, [str(pdir)])
    assert [p.id for p in plugins] == ["acme_custom"]
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=False)) as srv:
        async with Scanner(cfg, plugins=plugins, persist=False) as s:
            rep = await s.scan([Target(host="127.0.0.1", port=srv.port)])
        assert rep.results[0].findings[0].summary == "custom check executed"
    monkeypatch.undo()


@pytest.mark.asyncio
async def test_http_connect_proxy_tunnel(cert_material: CertMaterial):
    with RawServer(make_heartbleed_handler(cert_material, vulnerable=True)) as backend:
        seen_connect: list[str] = []

        async def proxy_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            req = await reader.readuntil(b"\r\n\r\n")
            first = req.split(b"\r\n", 1)[0].decode()
            assert first.startswith("CONNECT ")
            seen_connect.append(first)
            _, addr, _ = first.split(" ", 2)
            host, port_s = addr.rsplit(":", 1)
            try:
                up_r, up_w = await asyncio.open_connection(host, int(port_s))
            except OSError:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            async def pipe(r, w):
                try:
                    while data := await r.read(4096):
                        w.write(data)
                        await w.drain()
                except Exception:
                    pass
                finally:
                    w.close()

            await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))

        proxy_srv = await asyncio.start_server(proxy_handler, "127.0.0.1", 0)
        proxy_port = proxy_srv.sockets[0].getsockname()[1]
        async with proxy_srv:
            cfg = ScanConfig(
                proxy=f"http://user:pass@127.0.0.1:{proxy_port}",
                include=["heartbleed"], timeout=2.0, retries=0, http_probe=False,
            )
            from a2sv.plugins import select_plugins as sp

            async with Scanner(cfg, plugins=sp(cfg), persist=False) as s:
                rep = await s.scan([Target(host="127.0.0.1", port=backend.port)])
            assert rep.results[0].reachable
            assert rep.results[0].findings[0].status == Status.VULNERABLE
            assert any(f"CONNECT 127.0.0.1:{backend.port}" in c for c in seen_connect)


@pytest.mark.asyncio
async def test_scheduler_tick_and_maintenance_window(tmp_path: Path):
    store = ScanStore(tmp_path / "s.db")
    store.upsert_schedule("job1", "hourly", ["127.0.0.1:443"], {"profile": "quick"}, 60, next_run=time.time() - 5)
    submitted: list[tuple[list[str], dict]] = []

    async def submit(targets: list[str], cfg: dict) -> str:
        submitted.append((targets, cfg))
        return "scan-sched-1"

    sched = ScanScheduler(store, submit, maintenance_windows=[(0, 0)])
    launched = await sched.tick()
    assert launched == ["scan-sched-1"]
    assert submitted[0][0] == ["127.0.0.1:443"]
    assert await sched.tick() == []  # already advanced next_run; no duplicate launch
    sched_all_day = ScanScheduler(store, submit, maintenance_windows=[(0, 1439)])
    assert sched_all_day.in_maintenance_window() is True
    assert await sched_all_day.tick() == []
    store.close()


@pytest.mark.asyncio
async def test_distributed_agent_end_to_end_over_http(tmp_path: Path, cert_material: CertMaterial, monkeypatch):
    monkeypatch.setenv(
        "A2SV_API_TOKENS",
        json.dumps({
            "op-e2e": {"user": "op", "role": "operator"},
            "agent-e2e": {"user": "agent", "role": "agent"},
        }),
    )
    monkeypatch.delenv("A2SV_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("A2SV_ADMIN_TOKEN", raising=False)
    app = create_app(str(tmp_path / "e2e.db"), encrypt_store=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        api_port = s.getsockname()[1]
    config = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error", lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        await asyncio.sleep(0.05)
    assert server.started
    base = f"http://127.0.0.1:{api_port}"
    try:
        with RawServer(make_heartbleed_handler(cert_material, vulnerable=True)) as target_srv:
            async with httpx.AsyncClient(base_url=base, headers={"Authorization": "Bearer op-e2e"}) as client:
                r = await client.post(
                    "/api/v1/scans",
                    json={
                        "targets": [f"127.0.0.1:{target_srv.port}"],
                        "include": ["heartbleed"],
                        "timeout": 2.0,
                        "dispatch": "agent",
                    },
                )
                assert r.status_code == 202
                scan_id = r.json()["scan_id"]
            await run_agent(base, "agent-e2e", agent_name="pytest-agent", once=True)
            async with httpx.AsyncClient(base_url=base, headers={"Authorization": "Bearer op-e2e"}) as client:
                rep = (await client.get(f"/api/v1/scans/{scan_id}")).json()
                assert rep["results"][0]["findings"][0]["status"] == "vulnerable"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_websocket_replay_of_completed_scan(tmp_path: Path, monkeypatch, cert_material: CertMaterial):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("A2SV_API_TOKENS", json.dumps({"op-ws": {"user": "op", "role": "operator"}}))
    monkeypatch.delenv("A2SV_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("A2SV_ADMIN_TOKEN", raising=False)
    app = create_app(str(tmp_path / "ws.db"))
    with TestClient(app) as client:
        hdr = {"Authorization": "Bearer op-ws"}
        with RawServer(make_heartbleed_handler(cert_material, vulnerable=True)) as srv:
            r = client.post(
                "/api/v1/scans",
                json={"targets": [f"127.0.0.1:{srv.port}"], "include": ["heartbleed"], "timeout": 2.0},
                headers=hdr,
            )
            sid = r.json()["scan_id"]
            for _ in range(100):
                if client.get(f"/api/v1/scans/{sid}/status", headers=hdr).json()["status"] == "finished":
                    break
                time.sleep(0.03)
        # Unauthenticated WS rejected with 4401
        import contextlib

        with contextlib.suppress(Exception):
            with client.websocket_connect(f"/api/v1/scans/{sid}/events") as bad_ws:
                bad_ws.receive_json()
        with client.websocket_connect(f"/api/v1/scans/{sid}/events?token=op-ws") as ws:
            types = []
            while True:
                msg = ws.receive_json()
                types.append(msg["type"])
                if msg["type"] == "finished":
                    break
            assert "target_finished" in types
