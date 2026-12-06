"""A2SV — Auto Scanning to SSL/TLS Vulnerability (v2.0).

Modern asynchronous TLS/SSL vulnerability, PKI, and cryptographic posture platform.
Use only against systems you own or are explicitly authorized to test.
"""

from __future__ import annotations

__version__ = "2.0.0"
SCHEMA_VERSION = "2.0"

from a2sv.models import (  # noqa: E402
    CertificateInfo,
    EndpointResult,
    Finding,
    ScanReport,
    Severity,
    Status,
    Target,
)

__all__ = [
    "__version__",
    "SCHEMA_VERSION",
    "CertificateInfo",
    "EndpointResult",
    "Finding",
    "ScanReport",
    "Severity",
    "Status",
    "Target",
]
