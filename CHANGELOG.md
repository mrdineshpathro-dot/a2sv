# Changelog

All notable changes to **A2SV (Auto Scanning to SSL/TLS Vulnerability)** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-06

Ground-up Python 3.10+ rewrite delivering all **62 approved roadmap features** (Groups A–H in `ROADMAP.md`).
Replaces the legacy Python 2 `a2sv.py` + `module/*.py` implementation while preserving v1.6 CLI flag compatibility.

### Added

- **Packaging & typed core (#1, #5, #7)**
  - `src/a2sv/` layout with Hatchling build (`pyproject.toml`), `py.typed`, extras `server` / `cloud` / `dev` / `all`,
    console scripts `a2sv` and `a2sv-server`, versioned JSON report schema `2.0`.
  - Pydantic v2 models (`Target`, `Finding`, `CertificateInfo`, `EndpointResult`, `ScanReport`, `DiffResult`) and
    structured exceptions replacing bare `quit()` calls.
  - TOML/YAML configuration (`a2sv.toml`, `a2sv.yaml`, `.a2sv.toml`, `[tool.a2sv]`, `$A2SV_CONFIG`) with
    CLI > env > file > defaults precedence and 7 scan profiles (`quick`, `full`, `passive`, `pci-dss`,
    `nist-800-52r2`, `mozilla-modern`, `aggressive`).
- **Async engine & OpenSSL-independent transport (#3, #4, #6, #62)**
  - Pure-Python TLS/DTLS record & handshake builders supporting SSLv2 SERVER-HELLO, SSLv3, TLS 1.0–1.3,
    EXPORT/RC4/3DES/ADH suites, GmTLS `0x0101`, and hybrid PQC key shares (`X25519MLKEM768`, `SecP256r1MLKEM768`).
  - Full minimal TLS 1.2 client (PRF + RSA CKE oracle modes) and `asyncio` OpenSSL modern handshake capturing
    full DER chains, ALPN, OCSP staples, and negotiated parameters.
  - Concurrent endpoint scanning (`--concurrency`), global/per-host token-bucket rate limits (`--rate`,
    `--per-host-rate`), retries with backoff, dual-stack reachable-IP selection, and `Ctrl+C` partial-report flush.
  - SNI multi-tenancy (`sni@ip:port`, `--sni`, `--no-sni`), HTTP CONNECT & SOCKS5 proxies (`--proxy`),
    client-cert mTLS (`--client-cert`/`--client-key`), custom DNS (`--dns-server`), and private PKI `--ca-bundle`.
- **37 check plugins across 3 categories (#2, #8–#34)**
  - **Legacy repaired (8):** `heartbleed`, `ccs`, `poodle`, `freak`, `logjam`, `drown`, `crime`, `anonymous`.
  - **Extended protocol/crypto (12):** `robot`, `sweet32`, `beast`, `lucky13`, `tls_poodle`*, `renegotiation`,
    `reneg_dos`*, `ticketbleed`*, `openssl_state`*, `alpaca`, `sloth`, `raccoon` (*= requires `--aggressive`).
  - **PKI (9):** `chain` (per-hop signature verification + AIA fetch), `expiry`, `weak_keys` (incl. Debian PRNG &
    snakeoil/default device keys), `roca` (exact `<65537> mod p` subgroup masks), `hostname`, `ct`, `ocsp`,
    `key_reuse` (cross-host SPKI/SHA-256 correlation), `caa` (CAA + DANE/TLSA).
  - **Posture & emerging (8):** `protocols`, `curves`, `tls13` (`DOWNGRD` sentinel + 0-RTT), `https_hygiene`,
    `http2_quic` (RFC 7540 §9.2.2 + QUIC Initial), `pqc`, `gmtls`, `rdp_tls` (CredSSP/NLA).
  - Third-party plugin SDK (`CheckPlugin`, `@register`, `ScanContext`) via `--plugin-dir` and `a2sv.plugins`
    entry points, with idempotent module caching.
- **Discovery & STARTTLS (#35–#42)**
  - CIDR/IPv6/URL normalization, Nmap/Masscan XML/GNMAP/JSON & target files/stdin, Kubernetes Ingress/Gateway YAML,
    AWS ELBv2/CloudFront/API Gateway (+ Azure/GCP connectors), crt.sh CT enumeration, Shodan query import.
  - Multi-port auto-classification and STARTTLS state machines for SMTP, IMAP, POP3, FTP, LDAP (BER ExtendedRequest),
    XMPP, PostgreSQL, MySQL, NNTP, Sieve, and RDP negotiation.
- **Scoring, grading, compliance & remediation (#44–#46)**
  - CVSS v3.1 & v4.0 numeric scoring (`cvss` library verified across 22 cataloged CVEs), environmental modifiers,
    CISA KEV flagging, offline EPSS enrichment (`a2sv update-db`).
  - `A+`–`F` (+ `T`/`M`) grading, `0–100` risk scoring, and control mapping for PCI DSS 4.0, NIST SP 800-52r2,
    HIPAA, SOC 2, and Mozilla Modern/Intermediate/Old.
  - Hardened config generator (`a2sv remediate`) for Nginx, Apache, HAProxy, Envoy, Tomcat, IIS, Postfix, Dovecot,
    AWS ELB, and OpenSSL.
- **Reporters, CBOM & evidence (#43, #48–#50, #59)**
  - 13 formats: `console`, `json`, `ndjson`, `jsonl`, `csv`, `xml`, `junit`, `sarif` (2.1.0), `md`, `markdown`,
    self-contained interactive `html`, zero-dependency executive `pdf`, and CycloneDX 1.6 `cbom`.
  - Multi-output `-o` repetition in a single scan and `-o -` stdout streaming (including binary PDF).
  - SHA-256-hashed auditor evidence bundles (`--evidence-dir`) with automatic leaked-memory redaction.
  - Rich live progress & shell completions (`--install-completion`).
- **Encrypted store & baseline diffing (#47, #62)**
  - SQLite history, cross-scan certificate/key inventory, and baseline diffing (`--baseline`, `--save-baseline`,
    `a2sv diff BASE CUR [--format console|json]`) gating CI only on new or escalated regressions.
  - Optional Fernet encryption at rest (`--encrypt-store`) covering both report blobs and searchable index fields
    (findings, certificates, audit log, schedules), keyed by `$A2SV_STORE_KEY` or `0600` `store.key`.
- **Alerts, SIEM, ticketing & safe updater (#54, #58, #62)**
  - Slack, Teams, Discord, PagerDuty/Opsgenie, SMTP, and HMAC-SHA256-signed generic webhooks with store-backed
    cooldown deduplication.
  - Splunk HEC, Elasticsearch/OpenSearch, CEF (ArcSight/Sentinel) event formatting, and idempotent Jira/ServiceNow
    ticket helpers.
  - Non-destructive SHA-256-verified `self-update` / `-u` — **never** runs `git reset --hard`.
- **Platform: API, dashboard, RBAC/OIDC, scheduler & agents (#51–#53, #55, #56)**
  - FastAPI REST + WebSocket live events (`/api/v1/scans/{id}/events`) + OpenAPI docs + single-file Web Command Center.
  - RBAC (`viewer` < `auditor` < `operator`/`agent` < `admin`), scoped API tokens, OIDC RS256 JWKS verification,
    and immutable audit logging.
  - Continuous-monitoring scheduler with maintenance windows and outbound-only distributed agents (`a2sv agent`)
    using HMAC-SHA256-signed result submission over HTTPS/mTLS.
- **DevSecOps, deployment & validation (#57, #60, #61)**
  - Deterministic exit codes (`0` clean, `1` findings/regressions ≥ `--fail-on`, `2` usage/scope error, `3`
    interrupted or all targets unreachable — enabled by default; `--no-fail-on-incomplete` opts out).
  - Official composite GitHub Action (`deploy/action.yml`) with SARIF upload & PR step summary.
  - Multi-stage non-root `Dockerfile` (UID `10001`), `deploy/docker-compose.yml`, GHCR + Sigstore-attested release
    workflow, 4-version CI matrix, Renovate config, and safe `install.sh`.
  - Isolated vulnerable TLS lab (`deploy/lab/`, UID `10002`, ephemeral startup PKI, `internal: true` network)
    with 19 positive/negative TLS & SMTP endpoints.
  - Python 3 `a2sv.py` compatibility shim (`__path__` bridge) supporting all v1.6 flags.
  - 99 automated tests (77% statement coverage) including real Uvicorn agent round-trips, OIDC signing,
    all 11 STARTTLS protocols, HTTP CONNECT tunneling, plugin loading, and full `deploy/lab` verification.

### Fixed

- All Python 2 syntax/indentation errors and removed EOL base-image assumptions.
- Heartbleed global-state leak, inverted `anonymous` and `crime` boolean logic, Logjam `DEH` typo and DH prime
  bit-length measurement, FREAK raw ClientHello handling, DROWN result assignment and hardcoded `www.etisalat.eg` SNI,
  Heartbleed/CCS CVE label swap in docs, malformed `" +END` banner, and mislabeled CVSS v2 score column.
- Destructive `updateVersion()` (`git reset --hard HEAD`) replaced with verified package updates.
- LDAP STARTTLS BER `resultCode` ENUMERATED parsing and RDP 8-byte `RDP_NEG_RSP` boundary scan discovered by tests.
- Plugin directory double-execution (`Duplicate plugin id`), API scan double-persistence under overwritten `scan_id`,
  alert cooldown key instability across scans, HTML report escaped-float formatting crash, CEF escaping, and
  binary PDF output to `-o -`.

### Removed

- Legacy Python 2 `module/*.py` files and root `docker-compose.yml` (replaced by `deploy/docker-compose.yml`).

### Breaking Changes

- Requires **Python 3.10+** (Python 2.7 is no longer supported).
- Default invocation prints help unless targets or v1.6 flags are provided; `python a2sv.py -t host` still scans.
- All-targets-unreachable or interrupted scans now exit `3` by default (`fail_on_incomplete = true`); pass
  `--no-fail-on-incomplete` to restore exit `0` on unreachable targets.

## [1.6] - 2016 (legacy)

- Legacy Python 2 release: `a2sv.py` + 9 check modules (`heartbleed`, `ccs`, `poodle`, `freak`, `logjam`, `drown`,
  `crime`, `anonymous`, `updateVersion`).

[2.0.0]: https://github.com/mrdineshpathro-dot/a2sv/releases/tag/v2.0.0
