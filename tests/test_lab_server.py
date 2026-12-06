from __future__ import annotations

import asyncio
import os
import socket
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.models import Status, Target
from a2sv.plugins import select_plugins

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_SCRIPT = REPO_ROOT / "deploy" / "lab" / "lab_server.py"


@pytest.mark.asyncio
async def test_deploy_lab_vulnerable_and_patched_endpoints(tmp_path: Path):
    # Pick a free 1000-port-aligned offset so fixed lab ports (8000..9445) never collide.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        base = s.getsockname()[1]
    offset = max(10000, (base // 1000) * 1000 - 8000)
    while True:
        try:
            probe = socket.socket()
            probe.bind(("127.0.0.1", 8000 + offset))
            probe.close()
            probe = socket.socket()
            probe.bind(("127.0.0.1", 9445 + offset))
            probe.close()
            break
        except OSError:
            offset += 1000
            if offset > 50000:
                pytest.skip("no free port window for lab server")

    env = {**os.environ, "LAB_BIND": "127.0.0.1", "LAB_PORT_OFFSET": str(offset), "LAB_CERT_DIR": str(tmp_path / "certs")}
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(LAB_SCRIPT),
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        assert proc.stdout is not None
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=5)
            if b"ALL LISTENERS READY" in line:
                break
            if not line:
                pytest.fail("lab server exited during startup")
        else:
            pytest.fail("lab server did not become ready in time")

        import json

        catalog = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{8000 + offset}/", timeout=2).read())
        assert catalog["status"] == "ok" and len(catalog["endpoints"]) == 20

        cfg = ScanConfig(
            timeout=3.0,
            retries=0,
            concurrency=10,
            no_sni=True,
            http_probe=True,
            quiet=True,
        )
        ports = [8443, 9443, 8444, 9444, 8445, 8446, 8447, 8448, 8449, 8450, 8451, 8452, 8453, 8454, 8455, 8456, 8457, 9445]
        targets = [Target(host="127.0.0.1", port=p + offset) for p in ports]
        targets.append(Target(host="127.0.0.1", port=2525 + offset, starttls="smtp"))
        plugins = select_plugins(cfg)
        async with Scanner(cfg, plugins=plugins, persist=False) as scanner:
            report = await scanner.scan(targets)

        by_port: dict[int, dict[str, Status]] = {}
        for res in report.results:
            p = res.target.port - offset
            by_port[p] = {f.plugin_id: f.status for f in res.findings}

        def vuln(port: int, plugin: str) -> None:
            got = by_port.get(port, {}).get(plugin)
            assert got == Status.VULNERABLE, f"port {port} plugin {plugin}: expected VULNERABLE, got {got}"

        def clean(port: int, plugin: str) -> None:
            got = by_port.get(port, {}).get(plugin)
            assert got == Status.NOT_VULNERABLE, f"port {port} plugin {plugin}: expected NOT_VULNERABLE, got {got}"

        vuln(8443, "heartbleed")
        clean(9443, "heartbleed")
        vuln(8444, "ccs")
        clean(9444, "ccs")
        vuln(8445, "poodle")
        for plg in ("freak", "logjam", "sweet32", "anonymous"):
            vuln(8446, plg)
        vuln(8447, "drown")
        vuln(8449, "expiry")
        vuln(8450, "hostname")
        vuln(8451, "weak_keys")
        vuln(8452, "robot")
        clean(8453, "robot")
        vuln(8454, "ticketbleed")
        vuln(8455, "renegotiation")
        vuln(8456, "tls13")
        vuln(8457, "raccoon")
        for plg in ("heartbleed", "ccs", "poodle", "freak", "logjam", "drown", "robot", "ticketbleed"):
            clean(9445, plg)
        # Modern control 8448 negotiates TLS 1.3 & HSTS; legacy vulns negative (self-signed chain expected).
        for plg in ("heartbleed", "ccs", "poodle", "freak", "logjam", "drown", "sweet32", "anonymous"):
            clean(8448, plg)
        vuln(2525, "protocols")
    finally:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except TimeoutError:
            proc.kill()
            await proc.wait()
