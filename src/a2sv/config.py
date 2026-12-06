from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from a2sv.models import Severity

_CONFIG_ALIASES: dict[str, str] = {
    "rate": "rate_limit",
    "allow_cidr": "allow_cidrs",
    "deny_cidr": "deny_cidrs",
    "db": "database",
    "webhook": "webhooks",
}


def normalize_config_keys(data: dict[str, Any]) -> dict[str, Any]:
    """Accept CLI-spelled keys in TOML/YAML/API configs so typos never silently disable safety limits."""
    out: dict[str, Any] = {}
    for k, v in data.items():
        if k == "no_private":
            out["allow_private"] = not bool(v)
        elif k == "no_http":
            out["http_probe"] = not bool(v)
        elif k == "webhook":
            out["webhooks"] = [v] if isinstance(v, str) else list(v or [])
        else:
            out[_CONFIG_ALIASES.get(k, k)] = v
    return out

DEFAULT_PORTS_BY_SERVICE: dict[str, list[int]] = {
    "https": [443, 8443, 9443, 10443],
    "smtp": [25, 465, 587],
    "imap": [143, 993],
    "pop3": [110, 995],
    "ldap": [389, 636],
    "ftp": [21, 990],
    "xmpp": [5222, 5269],
    "postgres": [5432],
    "mysql": [3306],
    "nntp": [119, 563],
    "sieve": [4190],
    "rdp": [3389],
    "sip": [5061],
    "redis": [6379, 6380],
    "mqtt": [8883],
}

IMPLICIT_TLS_PORTS: dict[int, str] = {
    993: "imap",
    995: "pop3",
    465: "smtp",
    636: "ldap",
    990: "ftp",
    563: "nntp",
    5061: "sip",
    6380: "redis",
    8883: "mqtt",
}

STARTTLS_PORTS: dict[int, str] = {
    25: "smtp",
    587: "smtp",
    143: "imap",
    110: "pop3",
    389: "ldap",
    21: "ftp",
    5222: "xmpp",
    5269: "xmpp",
    5432: "postgres",
    3306: "mysql",
    119: "nntp",
    4190: "sieve",
    3389: "rdp",
}

PROFILE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "quick": {
        "description": "Fast posture + critical legacy checks (TLS versions, certs, Heartbleed, CCS, weak ciphers).",
        "include": [
            "protocols", "chain", "expiry", "hostname", "weak_keys", "heartbleed", "ccs",
            "poodle", "anonymous", "crime", "freak", "logjam", "curves", "tls13", "pqc",
        ],
        "exclude": ["robot", "alpaca", "raccoon", "ct_enum"],
    },
    "full": {
        "description": "All non-destructive vulnerability, PKI, protocol, HTTP hygiene, and PQC checks.",
        "include": [],
        "exclude": [],
    },
    "passive": {
        "description": "Handshake & certificate-only inspection; no exploit/crafted-record probes.",
        "include": [
            "protocols", "chain", "expiry", "hostname", "weak_keys", "roca", "ct", "ocsp",
            "caa", "curves", "tls13", "pqc", "https_hygiene", "http2_quic", "sweet32", "beast",
            "lucky13", "sloth", "renegotiation", "crime",
        ],
        "exclude": [],
    },
    "pci-dss": {
        "description": "PCI DSS v4.0 TLS configuration audit (Req. 2.2.7 & 4.2.1).",
        "include": [],
        "exclude": [],
        "compliance": ["PCI DSS 4.0"],
    },
    "nist-800-52r2": {
        "description": "NIST SP 800-52r2 government TLS server configuration audit.",
        "include": [],
        "exclude": [],
        "compliance": ["NIST SP 800-52r2"],
    },
    "mozilla-modern": {
        "description": "Mozilla Modern TLS profile (TLS 1.3 only, AEAD, PFS).",
        "include": [],
        "exclude": [],
        "compliance": ["Mozilla Modern"],
    },
    "aggressive": {
        "description": "Full suite including active renegotiation/edge-case probes (requires --aggressive).",
        "include": [],
        "exclude": [],
        "aggressive": True,
    },
}


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str = "full"
    concurrency: int = Field(default=50, ge=1, le=2000)
    rate_limit: float = Field(default=0.0, ge=0.0, description="Global handshakes/sec cap (0 = unlimited)")
    per_host_rate: float = Field(default=0.0, ge=0.0, description="Per-host handshakes/sec cap")
    timeout: float = Field(default=6.0, gt=0.0, le=120.0)
    retries: int = Field(default=1, ge=0, le=5)
    backoff: float = Field(default=0.4, ge=0.0)
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    aggressive: bool = False
    acknowledge_scope: bool = False
    max_targets: int = Field(default=4096, ge=1)
    allow_cidrs: list[str] = Field(default_factory=list)
    deny_cidrs: list[str] = Field(default_factory=list)
    allow_private: bool = True
    no_sni: bool = False
    ipv4: bool = True
    ipv6: bool = True
    ca_bundle: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    proxy: str | None = None
    dns_server: str | None = None
    fetch_aia: bool = False
    check_revocation: bool = False
    ct_enum: bool = False
    http_probe: bool = True
    fail_on: Severity | None = None
    fail_on_incomplete: bool = True
    compliance: list[str] = Field(default_factory=list)
    server_type: str | None = None
    evidence_dir: str | None = None
    database: str = ".a2sv/a2sv.db"
    encrypt_store: bool = False
    webhooks: list[str] = Field(default_factory=list)
    webhook_secret: str | None = None
    alert_cooldown_minutes: int = 60
    epss_feed: str | None = ".a2sv/cve_feed.json"
    quiet: bool = False
    no_color: bool = False

    @field_validator("fail_on", mode="before")
    @classmethod
    def _normalize_fail_on(cls, v: Any) -> Any:
        if isinstance(v, str) and v.strip().lower() in ("", "none", "off", "false", "never"):
            return None
        return v

    def resolved_selection(self) -> tuple[list[str], list[str], bool]:
        prof = PROFILE_DEFINITIONS.get(self.profile, PROFILE_DEFINITIONS["full"])
        inc = list(dict.fromkeys([*prof.get("include", []), *self.include]))
        exc = list(dict.fromkeys([*prof.get("exclude", []), *self.exclude]))
        return inc, exc, bool(self.aggressive or prof.get("aggressive", False))

    def resolved_compliance(self) -> list[str]:
        prof = PROFILE_DEFINITIONS.get(self.profile, PROFILE_DEFINITIONS["full"])
        if self.compliance:
            return list(dict.fromkeys(self.compliance))
        if prof.get("compliance"):
            return list(prof["compliance"])
        if self.profile in ("full", "aggressive"):
            return ["PCI DSS 4.0", "NIST SP 800-52r2", "Mozilla Intermediate"]
        return []

    @property
    def effective_timeout(self) -> float:
        return float(os.environ.get("A2SV_TIMEOUT", self.timeout))


def load_config_file(path: str | Path | None = None) -> dict[str, Any]:
    candidates: list[Path] = []
    if path:
        candidates.append(Path(path))
    else:
        env_path = os.environ.get("A2SV_CONFIG")
        if env_path:
            candidates.append(Path(env_path))
        candidates.extend([Path("a2sv.toml"), Path("a2sv.yaml"), Path("a2sv.yml"), Path(".a2sv.toml")])
        pyproject = Path("pyproject.toml")
        if pyproject.exists():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                tool_cfg = data.get("tool", {}).get("a2sv")
                if isinstance(tool_cfg, dict):
                    return tool_cfg
            except Exception:
                pass
    for candidate in candidates:
        if not candidate.exists():
            if path:
                raise FileNotFoundError(f"Config file not found: {candidate}")
            continue
        text = candidate.read_text(encoding="utf-8")
        if candidate.suffix == ".toml":
            data = tomllib.loads(text)
            return data.get("scan", data)
        loaded = yaml.safe_load(text) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Config file {candidate} must contain a mapping")
        return loaded.get("scan", loaded)
    if path:
        raise FileNotFoundError(f"Config file not found: {path}")
    return {}


def build_config(config_path: str | Path | None = None, **overrides: Any) -> ScanConfig:
    file_data = load_config_file(config_path)
    env_map: dict[str, Any] = {}
    if os.environ.get("A2SV_PROXY"):
        env_map["proxy"] = os.environ["A2SV_PROXY"]
    if os.environ.get("A2SV_WEBHOOK"):
        env_map["webhooks"] = [w.strip() for w in os.environ["A2SV_WEBHOOK"].split(",") if w.strip()]
    if os.environ.get("A2SV_WEBHOOK_SECRET"):
        env_map["webhook_secret"] = os.environ["A2SV_WEBHOOK_SECRET"]
    if os.environ.get("A2SV_CONCURRENCY"):
        env_map["concurrency"] = int(os.environ["A2SV_CONCURRENCY"])
    clean_overrides = {k: v for k, v in overrides.items() if v is not None and v != []}
    merged = normalize_config_keys({**file_data, **env_map, **clean_overrides})
    return ScanConfig(**merged)
