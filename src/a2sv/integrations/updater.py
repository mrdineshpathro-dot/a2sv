from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx

from a2sv import __version__

PYPI_JSON_URL = "https://pypi.org/pypi/a2sv/json"


def _parse_version(v: str) -> tuple[int, ...]:
    parts: list[int] = []
    for tok in v.lstrip("v").split("."):
        digits = "".join(ch for ch in tok if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


async def check_pypi_release(timeout: float = 10.0) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.get(PYPI_JSON_URL)
        resp.raise_for_status()
        data = resp.json()
    latest = data["info"]["version"]
    files = data["releases"].get(latest, [])
    wheels = [
        {
            "filename": f["filename"],
            "url": f["url"],
            "sha256": (f.get("digests") or {}).get("sha256"),
            "size": f.get("size"),
        }
        for f in files
        if f["filename"].endswith(".whl")
    ]
    return {
        "current_version": __version__,
        "latest_version": latest,
        "update_available": _parse_version(latest) > _parse_version(__version__),
        "wheels": wheels,
        # Never runs `git reset --hard`; only installs a SHA-256 verified wheel from PyPI.
        "install_method": "sha256-verified-wheel",
    }


async def self_update(apply: bool = False, expected_sha256: str | None = None, timeout: float = 30.0) -> dict[str, Any]:
    info = await check_pypi_release(timeout=min(timeout, 10.0))
    if not apply or not info["update_available"]:
        return info
    wheels = info["wheels"]
    if not wheels:
        raise RuntimeError("No wheel artifact published for latest release; refusing unsafe source overwrite")
    wheel = wheels[0]
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.get(wheel["url"])
        resp.raise_for_status()
        blob = resp.content
    digest = hashlib.sha256(blob).hexdigest()
    if wheel["sha256"] and not hmac.compare_digest(digest, wheel["sha256"]):
        raise RuntimeError(f"Wheel SHA-256 mismatch: got {digest}, expected {wheel['sha256']}")
    if expected_sha256 and not hmac.compare_digest(digest, expected_sha256.lower()):
        raise RuntimeError("Wheel SHA-256 does not match pinned --sha256 value")
    cache = Path.home() / ".cache" / "a2sv" / wheel["filename"]
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(blob)
    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", "--no-deps", str(cache)]
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out, _ = await proc.communicate()
    return {
        **info,
        "applied": proc.returncode == 0,
        "verified_sha256": digest,
        "pip_output_tail": out.decode("utf-8", "replace")[-1200:],
    }


async def update_cve_feed(feed_url: str, destination: str | Path, sha256_hex: str | None = None, timeout: float = 30.0) -> dict[str, Any]:
    """Download and validate a custom CVE/EPSS/KEV enrichment feed (optionally pinned by SHA-256)."""
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.get(feed_url)
        resp.raise_for_status()
        blob = resp.content
    digest = hashlib.sha256(blob).hexdigest()
    if sha256_hex and not hmac.compare_digest(digest, sha256_hex.lower()):
        raise RuntimeError(f"Feed SHA-256 mismatch: expected {sha256_hex}, got {digest}")
    parsed = json.loads(blob.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("CVE feed must be a JSON object keyed by CVE ID")
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    tmp.write_bytes(blob)
    tmp.replace(dest)
    return {"destination": str(dest), "entries": len(parsed), "sha256": digest}
