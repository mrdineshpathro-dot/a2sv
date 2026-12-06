from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from a2sv.models import EndpointResult, ScanReport


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", value)[:120]


def write_evidence_bundle(report: ScanReport, base_dir: str | Path) -> Path:
    """Write PEM chains, redacted finding evidence & SHA-256 manifest for auditors."""
    root = Path(base_dir) / report.scan_id
    root.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, str] = {}

    def record_file(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        rel = str(path.relative_to(root))
        manifest[rel] = hashlib.sha256(data).hexdigest()

    record_file(root / "report.json", report.model_dump_json(indent=2).encode("utf-8"))
    for r in report.results:
        tdir = root / "targets" / _safe_name(r.target.key)
        _write_endpoint_evidence(r, tdir, record_file)
    manifest_text = "\n".join(f"{digest}  {rel}" for rel, digest in sorted(manifest.items())) + "\n"
    (root / "MANIFEST.sha256").write_text(manifest_text, encoding="utf-8")
    meta = {
        "scan_id": report.scan_id,
        "tool": report.tool,
        "tool_version": report.tool_version,
        "generated_files": len(manifest),
        "manifest_sha256": hashlib.sha256(manifest_text.encode()).hexdigest(),
        "note": "Raw memory disclosures and private keys are redacted/hashed by design.",
    }
    (root / "bundle.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return root


def _write_endpoint_evidence(r: EndpointResult, tdir: Path, record_file) -> None:
    for idx, cert in enumerate(r.certificates):
        if cert.pem:
            record_file(tdir / "certificates" / f"{idx}_{cert.sha256_fingerprint[:12]}.pem", cert.pem.encode("ascii"))
    if r.certificates and all(c.pem for c in r.certificates):
        chain_pem = "".join(c.pem for c in r.certificates)
        record_file(tdir / "certificates" / "chain.pem", chain_pem.encode("ascii"))
    summary: dict[str, Any] = {
        "target": r.target.model_dump(mode="json"),
        "started_at": r.started_at.isoformat(),
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        "tls": r.tls.model_dump(mode="json"),
        "grade": r.grade,
        "grade_score": r.grade_score,
        "risk_score": r.risk_score,
        "compliance": {k: v.model_dump(mode="json") for k, v in r.compliance.items()},
        "http": r.http.model_dump(mode="json") if r.http else None,
        "findings": [f.model_dump(mode="json") for f in r.findings],
    }
    record_file(tdir / "endpoint_evidence.json", json.dumps(summary, indent=2, default=str).encode("utf-8"))
