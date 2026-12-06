from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Status(str, Enum):
    VULNERABLE = "vulnerable"
    NOT_VULNERABLE = "not_vulnerable"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"
    SKIPPED = "skipped"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_score(cls, score: float | None) -> Severity:
        if score is None or score <= 0:
            return cls.NONE
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        return cls.LOW


_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.NONE: 0,
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.NONE]


class Transport(str, Enum):
    TCP = "tcp"
    UDP = "udp"


# Sensitive data patterns redacted before persistence or display.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_RE = re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+")


def redact_text(value: str, max_len: int = 2048) -> str:
    value = _PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", value)
    value = _BEARER_RE.sub(r"\1[REDACTED]", value)
    if len(value) > max_len:
        return value[:max_len] + f"...[truncated {len(value) - max_len} chars]"
    return value


def redact_evidence(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if any(s in k.lower() for s in ("password", "secret", "token", "private_key", "raw_memory", "leaked_bytes")):
                if k.lower() in ("raw_memory", "leaked_bytes") and isinstance(v, (bytes, str)):
                    raw = v if isinstance(v, bytes) else v.encode("utf-8", "replace")
                    out[k] = {
                        "redacted": True,
                        "length": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                    }
                    continue
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_evidence(v)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_evidence(v) for v in value]
    if isinstance(value, bytes):
        return {"length": len(value), "sha256": hashlib.sha256(value).hexdigest(), "hex_preview": value[:32].hex()}
    return value


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Target(BaseModel):
    model_config = ConfigDict(frozen=False)

    host: str
    port: int = Field(default=443, ge=1, le=65535)
    sni: str | None = None
    ip: str | None = None
    transport: Transport = Transport.TCP
    starttls: str | None = None  # smtp, imap, pop3, ftp, ldap, xmpp, postgres, mysql, nntp, sieve, rdp
    alpn: list[str] = Field(default_factory=lambda: ["h2", "http/1.1"])
    source: str = "cli"
    tags: dict[str, str] = Field(default_factory=dict)

    @field_validator("host", "sni", mode="before")
    @classmethod
    def _strip_host(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.strip().strip("[]").rstrip(".") or None
        return v

    @field_validator("starttls", mode="before")
    @classmethod
    def _norm_starttls(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.strip().lower()
            return None if v in ("", "none", "direct", "tls", "https") else v
        return v

    @computed_field  # type: ignore[prop-decorator]
    @property
    def address(self) -> str:
        return self.ip or self.host

    @computed_field  # type: ignore[prop-decorator]
    @property
    def server_name(self) -> str | None:
        if self.sni:
            return self.sni
        return None if _is_ip(self.host) else self.host

    @computed_field  # type: ignore[prop-decorator]
    @property
    def key(self) -> str:
        host_part = f"[{self.address}]" if ":" in self.address else self.address
        suffix = f"@{self.sni}" if self.sni else ""
        proto = f"/{self.starttls}" if self.starttls else ""
        return f"{host_part}:{self.port}{suffix}{proto}"

    def __str__(self) -> str:
        return self.key


class CertificateInfo(BaseModel):
    subject: str = ""
    issuer: str = ""
    common_name: str | None = None
    serial_number: str = ""
    version: int = 3
    not_before: datetime | None = None
    not_after: datetime | None = None
    san_dns: list[str] = Field(default_factory=list)
    san_ips: list[str] = Field(default_factory=list)
    signature_algorithm: str = ""
    signature_hash: str | None = None
    key_type: str = ""
    key_size: int = 0
    curve: str | None = None
    public_key_exponent: int | None = None
    sha256_fingerprint: str = ""
    sha1_fingerprint: str = ""
    spki_sha256: str = ""
    modulus_md5: str | None = None
    is_self_signed: bool = False
    is_ca: bool = False
    has_must_staple: bool = False
    sct_count: int = 0
    aia_urls: list[str] = Field(default_factory=list)
    ocsp_urls: list[str] = Field(default_factory=list)
    crl_urls: list[str] = Field(default_factory=list)
    pem: str = ""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def days_to_expiry(self) -> int | None:
        if self.not_after is None:
            return None
        delta = self.not_after - utcnow()
        return int(delta.total_seconds() // 86400)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def lifetime_days(self) -> int | None:
        if self.not_before is None or self.not_after is None:
            return None
        return int((self.not_after - self.not_before).total_seconds() // 86400)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_expired(self) -> bool:
        return bool(self.not_after and self.not_after < utcnow())

    @computed_field  # type: ignore[prop-decorator]
    @property
    def not_yet_valid(self) -> bool:
        return bool(self.not_before and self.not_before > utcnow())


class TLSParams(BaseModel):
    negotiated_protocol: str | None = None
    negotiated_cipher: str | None = None
    cipher_iana: str | None = None
    cipher_bits: int | None = None
    supported_protocols: list[str] = Field(default_factory=list)
    supported_ciphers: list[str] = Field(default_factory=list)
    alpn: str | None = None
    alpn_advertised: list[str] = Field(default_factory=list)
    supported_groups: list[str] = Field(default_factory=list)
    signature_algorithms: list[str] = Field(default_factory=list)
    compression_methods: list[str] = Field(default_factory=list)
    secure_renegotiation: bool | None = None
    client_renegotiation_allowed: bool | None = None
    heartbeat_offered: bool | None = None
    session_tickets: bool | None = None
    ocsp_stapled: bool = False
    ocsp_status: str | None = None
    early_data: bool = False
    downgrade_sentinel: bool | None = None
    dh_bits: int | None = None
    dh_group: str | None = None
    dh_public_keys: list[str] = Field(default_factory=list)
    ecdhe_curve: str | None = None
    server_preference: bool | None = None
    fallback_scsv: bool | None = None


class HTTPInfo(BaseModel):
    url: str | None = None
    status_code: int | None = None
    server: str | None = None
    hsts: str | None = None
    hsts_max_age: int | None = None
    hsts_include_subdomains: bool = False
    hsts_preload: bool = False
    content_encoding: str | None = None
    http_redirects_to_https: bool | None = None
    mixed_content_count: int = 0
    error: str | None = None


class Finding(BaseModel):
    plugin_id: str
    title: str
    category: str = "vulnerability"
    status: Status
    severity: Severity = Severity.NONE
    cves: list[str] = Field(default_factory=list)
    cwe: str | None = None
    cvss31_score: float | None = None
    cvss31_vector: str | None = None
    cvss40_score: float | None = None
    cvss40_vector: str | None = None
    epss: float | None = None
    kev: bool = False
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    summary: str = ""
    details: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: list[str] = Field(default_factory=list)
    config_snippets: dict[str, str] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    aggressive: bool = False
    duration_ms: int = 0

    @field_validator("evidence", mode="before")
    @classmethod
    def _redact(cls, v: Any) -> dict[str, Any]:
        return redact_evidence(v or {})

    @model_validator(mode="after")
    def _derive_severity(self) -> Finding:
        if self.status != Status.VULNERABLE:
            if self.status == Status.NOT_VULNERABLE:
                self.severity = Severity.NONE
            elif self.severity == Severity.NONE and self.cvss31_score:
                self.severity = Severity.from_score(self.cvss31_score)
        elif self.cvss31_score is not None and self.severity in (Severity.NONE, Severity.INFO):
            self.severity = Severity.from_score(self.cvss31_score)
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_issue(self) -> bool:
        return self.status == Status.VULNERABLE and self.severity not in (Severity.NONE,)


class ControlResult(BaseModel):
    control: str
    title: str
    passed: bool
    reason: str = ""


class ComplianceResult(BaseModel):
    framework: str
    passed: bool
    controls: list[ControlResult] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def failed_controls(self) -> list[ControlResult]:
        return [c for c in self.controls if not c.passed]


class EndpointResult(BaseModel):
    target: Target
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    duration_ms: int = 0
    reachable: bool = False
    error: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    tls: TLSParams = Field(default_factory=TLSParams)
    certificates: list[CertificateInfo] = Field(default_factory=list)
    http: HTTPInfo | None = None
    findings: list[Finding] = Field(default_factory=list)
    grade: str = "N/A"
    grade_score: int = 0
    risk_score: float = 0.0
    compliance: dict[str, ComplianceResult] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def leaf_certificate(self) -> CertificateInfo | None:
        return self.certificates[0] if self.certificates else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def issues(self) -> list[Finding]:
        return [f for f in self.findings if f.is_issue]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def max_severity(self) -> Severity:
        issues = self.issues
        return max((f.severity for f in issues), key=lambda s: s.rank) if issues else Severity.NONE

    def finalize(self) -> None:
        self.finished_at = utcnow()
        self.duration_ms = max(0, int((self.finished_at - self.started_at).total_seconds() * 1000))


class ScanSummary(BaseModel):
    total_targets: int = 0
    reachable_targets: int = 0
    unreachable_targets: int = 0
    targets_with_issues: int = 0
    total_findings_run: int = 0
    vulnerabilities: dict[str, int] = Field(default_factory=lambda: {s.value: 0 for s in SEVERITY_ORDER})
    inconclusive_checks: int = 0
    error_checks: int = 0
    grade_distribution: dict[str, int] = Field(default_factory=dict)
    expiring_within_30d: int = 0
    expired_certificates: int = 0
    average_risk_score: float = 0.0


class ScanReport(BaseModel):
    schema_version: str = "2.0"
    tool: str = "a2sv"
    tool_version: str = "2.0.0"
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    profile: str = "full"
    aggressive: bool = False
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    duration_ms: int = 0
    results: list[EndpointResult] = Field(default_factory=list)
    correlations: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)

    def finalize(self) -> ScanReport:
        from a2sv import __version__

        self.tool_version = __version__
        self.finished_at = utcnow()
        self.duration_ms = max(0, int((self.finished_at - self.started_at).total_seconds() * 1000))
        s = ScanSummary(total_targets=len(self.results))
        risk_sum = 0.0
        seen_expiring: set[str] = set()
        for r in self.results:
            s.grade_distribution[r.grade] = s.grade_distribution.get(r.grade, 0) + 1
            risk_sum += r.risk_score
            if r.reachable:
                s.reachable_targets += 1
            else:
                s.unreachable_targets += 1
            if r.issues:
                s.targets_with_issues += 1
            for f in r.findings:
                s.total_findings_run += 1
                if f.status == Status.VULNERABLE:
                    s.vulnerabilities[f.severity.value] = s.vulnerabilities.get(f.severity.value, 0) + 1
                elif f.status == Status.INCONCLUSIVE:
                    s.inconclusive_checks += 1
                elif f.status == Status.ERROR:
                    s.error_checks += 1
            for cert in r.certificates:
                if not cert.sha256_fingerprint or cert.sha256_fingerprint in seen_expiring:
                    continue
                seen_expiring.add(cert.sha256_fingerprint)
                if cert.is_expired:
                    s.expired_certificates += 1
                elif cert.days_to_expiry is not None and cert.days_to_expiry <= 30:
                    s.expiring_within_30d += 1
        s.average_risk_score = round(risk_sum / len(self.results), 2) if self.results else 0.0
        self.summary = s
        return self
