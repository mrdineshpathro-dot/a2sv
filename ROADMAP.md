# A2SV v2.0+ Power-Up Plan — Architecture & 62 New Features

> **Goal:** Evolve A2SV from a Python 2 script checking 8 legacy SSL bugs into a fast, accurate, extensible TLS/SSL & PKI security platform — usable as a CLI, a Python SDK, a CI/CD gate, and a continuous monitoring service.

> **Authorized use only:** Active TLS vulnerability probes (Heartbleed, ROBOT, renegotiation, etc.) must only be run against systems you own or have explicit permission to test. v2.0 makes scope enforcement and non-destructive defaults first-class features.

---

## 1. Current State Audit — What Must Be Fixed First

A2SV v1.6 (`a2sv.py` + `module/M_*.py`) has a solid, simple idea, but adding features on top of the current code without fixing its foundation would bake in false negatives and crashes:

| Area | Issue found in current code | Impact |
|---|---|---|
| Runtime | Python 2.7 only (`print` statements, `urlparse`, `Queue`, `urllib2`, `.iteritems()`, `.decode('hex')`), mixed tabs/spaces, `Dockerfile` uses EOL `python:2-alpine` | Cannot run on modern Python; security & maintenance dead end |
| Heartbleed (`M_heartbleed.py`) | `hit_hb()` sets local `state = "0x01"` without `global state`; `m_heartbleed_run()` always returns module-global `"0x00"` | **Never reports a host as vulnerable** |
| Anonymous cipher (`M_anonymous.py`) | Uses invalid OpenSSL flag `--cipher` and returns `"0x01"` (Vulnerable) when `"handshake failure"` is found | **Inverted result + broken CLI invocation** |
| CRIME (`M_crime.py`) | Returns `"0x00"` when `"Protocols advertised by server"` is present and `"0x01"` otherwise; checks NPN/SPDY instead of TLS compression | **Inverted/false positives on almost every host** |
| LOGJAM (`M_logjam.py`) | Searches for `"Cipher is DEH"` (typo for `DHE`) and never measures DH prime size (<1024-bit) | **Always reports Not Vulnerable** |
| FREAK / Logjam / CRIME | Shell out to host `openssl s_client`; OpenSSL 1.1.1+/3.x removes EXPORT/legacy ciphers at default security levels | Detection depends on the *scanner's* OpenSSL build, not the target |
| DROWN (`a2sv.py`, `M_drown.py`) | Single-module `-m drown` writes to `logjam_result`; `check_tls()` hardcodes SNI `www.etisalat.eg` | Wrong report column; wrong virtual host tested |
| CCS / POODLE | ~200-line `ssl3_cipher` dict & helpers copy-pasted in both files; wildcard imports overwrite each other; undefined `rule.waitForData()`; `quit()` on connect error | One unreachable host aborts an entire batch scan |
| Target handling | `socket.gethostbyname()` rejects URLs, CIDRs (`netaddr` is installed but unused), and IPv6; one DNS failure kills the run; no SNI (`-servername`) | Cannot scan modern virtual-hosted HTTPS correctly |
| Updater & output | `updateVersion()` runs `git reset --hard HEAD` (destroys local edits); CVSS column prints v2 vectors labeled "Base Score"; README swaps Heartbleed/CCS CVEs; malformed banner string `" +END` | Data-loss risk & misleading reports |

**Rule for the roadmap:** Phase 0/1 replaces the fragile global-state script with a clean Python 3 core while porting and fixing the original 8 checks so every subsequent feature lands on tested ground.

---

## 2. Target Architecture & Tech Stack

### High-level pipeline

```text
Inputs (CLI / YAML / CIDR / Cloud / CT / API)
      │
      ▼
[Target Resolver] ──► DNS (A/AAAA), CIDR expand, URL parse, SNI, STARTTLS service detect
      │
      ▼
[Async Scan Engine] ──► Concurrency limiter, per-host rate limit, retries, timeouts, scope guard
      │
      ▼
[TLS Transport Layer]
   ├─ Modern handshakes: Python ssl / cryptography / sslyze
   └─ Legacy & raw probes: pure-Python TLS record builder (no dependence on host OpenSSL 3)
      │
      ▼
[Plugin Registry] ──► Vuln Checks │ Cipher/Protocol Audit │ Cert & PKI │ HTTP/TLS Hygiene │ PQC
      │                  (each returns typed Finding + evidence + confidence)
      ▼
[Enrichment & Scoring] ──► CVSS 3.1/4.0, EPSS/KEV, Grading (A+–F), Compliance mapping, Remediation
      │
      ▼
[Outputs] ──► Rich CLI/TUI │ JSON/CSV/SARIF/CBOM │ HTML/PDF │ SQLite/Postgres │ Webhooks/SIEM/API
```

### Proposed repository layout

```text
a2sv/
├── pyproject.toml               # pip-installable package + `a2sv` console entrypoint
├── src/a2sv/
│   ├── cli.py                   # Typer/Click CLI (backward-compatible v1 flags)
│   ├── config.py                # YAML/TOML profiles + env overrides (pydantic-settings)
│   ├── models.py                # Target, Endpoint, Finding, ScanReport, Evidence (Pydantic v2)
│   ├── engine/
│   │   ├── scheduler.py         # asyncio semaphore + per-host rate limiter
│   │   ├── resolver.py          # CIDR/IPv6/URL/DNS/SNI normalization
│   │   ├── starttls.py          # SMTP/IMAP/POP3/LDAP/FTP/XMPP/Postgres/MySQL/RDP upgrades
│   │   └── scope.py             # Allowlist/denylist & safety guardrails
│   ├── transport/
│   │   ├── modern.py            # TLS 1.2/1.3 via ssl + cryptography
│   │   ├── records.py           # Shared TLS/SSLv2/SSLv3 record & ClientHello builder (replaces dup code)
│   │   └── ciphers.py           # Single IANA cipher-suite registry (incl. TLS 1.3, ChaCha20, GmTLS)
│   ├── plugins/
│   │   ├── base.py              # CheckPlugin protocol: id, cve, requirements, run(ctx) -> list[Finding]
│   │   ├── legacy/              # Fixed original 8 modules (heartbleed, ccs, poodle, freak, logjam, drown, crime, anon)
│   │   ├── vulns/               # ROBOT, Sweet32, Lucky13, Ticketbleed, Renegotiation, ALPACA, etc.
│   │   ├── certs/               # Chain, expiry, ROCA, CT, OCSP, CAA, key reuse
│   │   └── posture/             # TLS 1.3, 0-RTT, curves, PQC, HSTS, compliance
│   ├── scoring/                 # CVSS 3.1/4.0, SSL grade, PCI/NIST/Mozilla mapping
│   ├── reporters/               # console, json, ndjson, csv, sarif, html, pdf, cbom
│   ├── store/                   # SQLite/Postgres history, baselines, diffing
│   ├── server/                  # FastAPI app + WebSocket progress (Phase 4)
│   └── workers/                 # Distributed scan agents (Phase 4)
├── data/                        # IANA ciphers, snakeoil keys, Mozilla/PCI profiles, remediation templates
├── tests/
│   ├── unit/                    # Parsers against golden wire captures (offline, deterministic)
│   ├── integration/             # Docker TLS lab (vulnerable & patched servers)
│   └── e2e/                     # CLI contract, exit codes, SARIF schema validation
└── deploy/
    ├── docker-compose.yml       # API + Postgres + Redis + worker + lab targets
    └── lab/                     # Intentionally vulnerable test containers (isolated network)
```

### Recommended stack

- **Language & packaging:** Python 3.11–3.13, `pyproject.toml` (Hatchling/setuptools), `pipx install a2sv`, published Docker image (`python:3.12-slim`, non-root, pinned digest).
- **Data & validation:** `pydantic` v2 + `pydantic-settings`.
- **Crypto & TLS:** `cryptography` (X.509 parsing, chain building, ROCA check), `sslyze` (optional accelerator for modern TLS/cert checks), plus an in-repo pure-Python TLS record/probe layer so SSLv2/SSLv3/EXPORT/CCS/Heartbeat probes work identically regardless of system OpenSSL 3 policy.
- **Concurrency:** `asyncio` with bounded semaphores + `asyncio.wait_for` timeouts (thread pool only around blocking crypto calls).
- **CLI/TUI:** `typer` (or `click`) + `rich` (tables, progress bars, tree views).
- **Quality gates:** `ruff` (lint + format), `mypy --strict` on core models/parsers, `pytest` + `pytest-asyncio`, coverage ≥ 85% on parsers/plugins.
- **Server (Phase 4):** `FastAPI`, `SQLAlchemy` 2 async, `PostgreSQL`, `Redis` + `arq`/`Celery`, lightweight React/HTMX dashboard.

### Core data model (replaces global `"0x00"`/`"0x01"` strings)

```python
class Status(str, Enum):
    VULNERABLE = "vulnerable"
    NOT_VULNERABLE = "not_vulnerable"
    INCONCLUSIVE = "inconclusive"   # e.g., timeout, MITM middlebox, ambiguous alert
    ERROR = "error"
    SKIPPED = "skipped"

class Finding(BaseModel):
    plugin_id: str                  # "heartbleed"
    title: str                      # "OpenSSL Heartbleed"
    cves: list[str]                 # ["CVE-2014-0160"]
    status: Status
    severity: Literal["critical", "high", "medium", "low", "info", "none"]
    cvss31_score: float | None
    cvss31_vector: str | None
    cvss40_vector: str | None
    confidence: float               # 0.0–1.0
    summary: str
    evidence: dict[str, Any]        # negotiated version/cipher, DH bits, alert code, redacted proof
    remediation: list[str]
    references: list[str]
    duration_ms: int
```

**Key accuracy win:** distinguishing `INCONCLUSIVE` from `NOT_VULNERABLE` eliminates the current tool's biggest false-negative pattern (treating timeouts/OpenSSL client errors as "safe").

---

## 3. The 62 New Features

Each feature lists **what it adds**, **how it is built**, and its **delivery phase** (P0–P5). Effort key: **S** (1–3 days), **M** (4–8 days), **L** (2–4 weeks).

### Category A — Core Engine, Accuracy & Developer Experience (8 features)

1. **Python 3.12 Typed Core & `pipx` Package** *(P1 · M)* — Full Python 3 rewrite with `src/` layout, Pydantic models, proper exceptions instead of `quit()`, and a real `a2sv` console command. Fixes all Python 2 syntax/tab errors and the EOL Docker base.
2. **Fixed & Verified Legacy 8 Checks** *(P0–P1 · M)* — Repair Heartbleed global-state bug, Anonymous/CRIME inverted logic, Logjam `DEH` typo + DH prime bit-length measurement, FREAK raw ClientHello, DROWN result assignment + dynamic SNI, and CCS/POODLE code deduplication. Backed by regression tests.
3. **OpenSSL-Independent Raw TLS Probe Engine** *(P1 · L)* — Pure-Python TLS record/handshake builder (replacing duplicated `makeHello`/`getSSLRecords`) so SSLv3, EXPORT, RC4, early-CCS, and heartbeat probes work even when local OpenSSL 3 disables them. Centralizes IANA cipher IDs in one module.
4. **Async Parallel Scanning & Rate Limiting** *(P1 · M)* — Scan hundreds of hosts concurrently (`--concurrency 50`) with global and per-host QPS caps (`--rate 10`), configurable `--timeout`, `--retries` with backoff/jitter, and graceful `Ctrl+C` partial-report flushing.
5. **Plugin SDK & Dynamic Module Registry** *(P1 · M)* — Auto-discovered `CheckPlugin` classes with metadata (`id`, `cves`, `requires`, `aggressive`, `tags`). Enable `--include heartbleed,robot`, `--exclude dos`, or load third-party checks via Python entry points (`--plugin-dir ./my_checks`).
6. **SNI-Aware Multi-Tenant Scanning** *(P1 · S)* — Always send the hostname in the SNI extension (`--sni`, `--no-sni`), support IP+hostname pairs (`host:443@10.0.0.5`), and optionally enumerate certificates across multiple SNI names on one IP. Replaces the hardcoded `www.etisalat.eg` payload in DROWN.
7. **Scan Profiles & YAML/TOML Config Files** *(P1 · S)* — Named presets (`quick`, `full`, `pci-dss`, `nist-800-52r2`, `passive`, `aggressive`) in `a2sv.toml` or `--profile`, merging CLI > env vars > project config > defaults.
8. **Confidence Scoring & Evidence Capture** *(P2 · M)* — Every finding records structured proof (server hello version, chosen cipher, DH parameter size, TLS alert description, OCSP response) and a `Vulnerable / Not Vulnerable / Inconclusive / Error` state with a confidence score. Optional `--save-evidence` writes PEM certs and sanitized handshake transcripts.

### Category B — New Vulnerability & Protocol Checks (14 features)

9. **ROBOT (Bleichenbacher Oracle, CVE-2017-13098 & variants)** *(P2 · L)* — Detect RSA PKCS#1 v1.5 decryption oracles using adaptive probe sets with safe request caps; auto-suggests disabling static RSA key exchange.
10. **SWEET32 Birthday Attack (CVE-2016-2183)** *(P2 · S)* — Flag 64-bit block ciphers (3DES, Blowfish, IDEA) negotiated on TLS 1.0–1.2, scoring higher when TLS 1.3/AES-GCM alternatives exist but server preference is misordered.
11. **BEAST & CBC-in-TLS 1.0 Exposure (CVE-2011-3389)** *(P2 · S)* — Identify TLS 1.0-only endpoints with CBC ciphers lacking TLS 1.1+, and check whether server-side cipher preference mitigates or worsens exposure.
12. **Lucky 13 / CBC Padding Exposure Heuristics (CVE-2013-0169)** *(P2 · M)* — Non-intrusive identification of CBC-mode cipher reliance without AEAD fallback (GCM/CCM/ChaCha20-Poly1305) and library/version correlation from handshake behavior.
13. **TLS POODLE (CVE-2014-8730)** *(P2 · M)* — Check whether TLS 1.0–1.2 implementations accept non-compliant SSLv3-style CBC padding (F5/A10/load-balancer flaw), distinct from SSLv3 POODLE.
14. **Insecure & Client-Initiated Renegotiation (CVE-2009-3555, CVE-2011-1473, CVE-2021-3449)** *(P2 · M)* — Check Secure Renegotiation extension support; separately gate active client-renegotiation DoS and TLS 1.2 renegotiation-CCS probes behind `--aggressive`.
15. **Ticketbleed (CVE-2016-9244)** *(P2 · M)* — Send crafted SessionTicket extension lengths and inspect NewSessionTicket memory echo to detect F5 session-ticket memory disclosure.
16. **OpenSSL State/Truncation CVEs (CVE-2016-6304, CVE-2017-3731, CVE-2021-3711)** *(P3 · M)* — Fingerprint vulnerable OpenSSL behavioral patterns (OCSP status extension length handling, truncated ChaCha20-Poly1305, SM2 buffer handling) with non-crashing probes.
17. **ALPACA Cross-Protocol TLS Confusion** *(P3 · M)* — Analyze SAN wildcard scope + ALPN advertisement to determine whether a certificate valid for HTTPS is also presented on FTP/SMTP/IMAP ports sharing keys.
18. **SLOTH / Weak Transcript Hashes (CVE-2015-7575)** *(P2 · S)* — Test acceptance of MD5 and SHA-1 in TLS 1.2 `signature_algorithms` for server authentication and client-cert requests.
19. **RACCOON / Static & Reused Diffie-Hellman Exposure (CVE-2020-1968)** *(P3 · M)* — Collect multiple DHE handshakes to detect reused DH public values or non-ephemeral/static DH suites that enable timing/key-recovery attacks.
20. **Weak Curves & CurveSwap Checks** *(P2 · S)* — Flag deprecated/insecure curves (secp160/192/224, binary curves sect*, explicit curves, small DH groups) and validate server curve selection.
21. **TLS 1.3 Downgrade & 0-RTT Replay Risk Audit** *(P2 · M)* — Verify TLS 1.3 downgrade sentinel (`DOWNGRD` in server random), check protocol floor enforcement, and flag risky 0-RTT early-data enablement on state-changing endpoints.
22. **DTLS Security Checks (DTLS 1.0/1.2/1.3 & Heartbleed)** *(P4 · L)* — UDP DTLS handshake probing for VPNs, WebRTC/SIP gateways, and Cisco/older OpenSSL DTLS Heartbleed exposure (`--transport udp`).
23. **GmTLS / TLCP (Chinese National Cryptography) Support** *(P5 · M)* — Detect GMTLS 1.1 (`0x0101`), SM2/SM3/SM4 cipher suites, and dual-certificate (sign + encrypt) chains.
24. **Post-Quantum Cryptography (PQC) Readiness Audit** *(P5 · M)* — Detect hybrid key exchange support (`X25519MLKEM768`, `SecP256r1MLKEM768`), inventory quantum-vulnerable RSA/ECDHE-only assets, and track certificate signature PQC migration readiness.

### Category C — Certificate, PKI & Trust Intelligence (10 features)

25. **Full Certificate Chain Building & AIA Fetching** *(P2 · M)* — Parse the entire presented chain with `cryptography`, detect incomplete chains, optionally fetch missing intermediates via AIA (`--fetch-aia`), and validate against system, Mozilla, or custom `--ca-bundle` roots (including enterprise private CAs).
26. **Expiry, Lifetime & Renewal Policy Monitor** *(P2 · S)* — Flag expired, not-yet-valid, <30/<14/<7-day expiry, and policy violations (public CA 398-day limits, CA/Browser Forum short-lifetime transitions, internal max-lifetime rules from config).
27. **Weak Key & Signature Algorithm Detection** *(P2 · S)* — Flag RSA <2048-bit, odd/exotic key sizes, ECDSA on weak curves, DSA, MD5/SHA-1 signatures, duplicate Debian OpenSSL weak keys (CVE-2008-0166 blacklist), and common embedded-device default/snakeoil private keys.
28. **ROCA Vulnerable RSA Key Detection (CVE-2017-15361)** *(P2 · S)* — Fast mathematical primality-residue fingerprint test for Infineon TPM/smartcard-generated RSA moduli using the public ROCA detection algorithm.
29. **Hostname, SAN & Wildcard Scope Analysis** *(P2 · S)* — Validate DNS/IP SANs and CN fallback, catch left-most-label wildcard mistakes (`*.example.com` not covering `example.com` or `a.b.example.com`), over-broad wildcards, and internal names leaking in public certs.
30. **Certificate Transparency (CT) Log & SCT Verification** *(P2 · M)* — Verify embedded SCTs / TLS SCT extension against known CT logs, flag non-CT-compliant public certs, and query crt.sh/CT APIs (`--ct-enum`) to discover forgotten subdomains and shadow certs for in-scope domains.
31. **OCSP Stapling, Must-Staple & Revocation Checks** *(P2 · M)* — Request CertificateStatus during handshake, validate OCSP response freshness/signature/`thisUpdate`/`nextUpdate`, check `TLSFeature` (Must-Staple) consistency, and optionally query CRLs/live OCSP responders.
32. **Cross-Host Key & Certificate Reuse Correlation** *(P3 · M)* — Index SPKI/SHA-256 fingerprints across all scanned IPs to generalize DROWN/key-compromise blast radius: find every host sharing a private key or certificate, and detect unexpected key changes between scans.
33. **CAA & DANE/TLSA DNS Validation** *(P2 · S)* — Query CAA records to verify the issuing CA is authorized (and check `iodef`/`issuewild`), plus validate DANE TLSA records against the served leaf certificate when DNSSEC/DANE is in use.
34. **HTTPS-to-TLS Hygiene Correlation** *(P2 · S)* — Optional lightweight HTTP probe after TLS checks: HTTP→HTTPS redirect correctness, HSTS (`max-age`, `includeSubDomains`, `preload`), mixed-content indicators, and TLS-version redirect loops.

### Category D — Target Discovery, Reach & Protocol Support (8 features)

35. **CIDR, Range, ASN & File Input Expansion** *(P1 · S)* — Actually use `ipaddress`/`netaddr` to expand `10.0.0.0/24`, IPv6 CIDRs, `host:port` lists, and Nmap GNMAP/XML imports, with `--max-targets` circuit breaker and per-line DNS error isolation.
36. **URL Normalization & IPv6 / Dual-Stack Support** *(P1 · S)* — Accept `https://example.com:8443/path`, bare hostnames, and `[2001:db8::1]:443`; scan A and AAAA independently (`--ipv4`, `--ipv6`, or both) and report per-address results.
37. **Multi-Port & Service Auto-Discovery** *(P2 · M)* — `--ports 443,8443,993,995,465,587,25,636,21,3389,5432,3306` or top-N TLS port presets with TCP connect preflight and automatic direct-TLS vs STARTTLS classification.
38. **Full STARTTLS Protocol Support** *(P2 · M)* — Protocol-specific upgrade state machines for SMTP (EHLO/STARTTLS), IMAP, POP3, LDAP (StartTLS extended op), FTP (AUTH TLS), XMPP, PostgreSQL SSLRequest, MySQL TLS negotiation, Sieve, and NNTP — running all TLS checks after upgrade.
39. **RDP, SIP over TLS, Redis & MQTT TLS Probing** *(P3 · M)* — Support RDP TLS/CredSSP negotiation (NLA downgrade insight), SIP-TLS (5061), Redis (6379/6380), and MQTTs (8883), including client-auth requirements.
40. **HTTP/2 & HTTP/3 (QUIC) Crypto Analysis** *(P3 · L)* — Inspect ALPN (`h2`, `http/1.1`), flag HTTP/2-prohibited TLS 1.2 cipher suites (RFC 7540 §9.2.2 blacklist), and probe QUIC Initial packets to audit HTTP/3 TLS 1.3 configuration independently of TCP/443.
41. **Cloud Load Balancer & Ingress Inventory Import** *(P3 · M)* — Read-only connectors (`--from-aws`, `--from-k8s`) to enumerate AWS ALB/NLB/CloudFront/API Gateway listeners & SSL policies, Azure Application Gateway/Front Door, GCP load balancers, and Kubernetes Ingress/ Gateway API hosts.
42. **Passive Intelligence Import (Shodan / Censys / crt.sh)** *(P3 · M)* — Build target inventories and passive TLS posture baselines from user-supplied API keys/exports before launching any active probes, reducing scan time on large estates.

### Category E — Reporting, Scoring & Remediation (8 features)

43. **Multi-Format Machine-Readable Exports** *(P1–P2 · M)* — `--format json|ndjson|csv|xml|sarif|junit|html|pdf|md` with a versioned JSON schema (`schema_version`), streaming NDJSON for huge scans, and JUnit/SARIF 2.1.0 for CI security dashboards.
44. **CVSS v3.1 & v4.0 Numeric Scoring + EPSS/KEV Enrichment** *(P2 · M)* — Replace mislabeled CVSS v2 vector strings with real numeric base scores + severity bands, optional environmental modifiers (internet-facing vs internal), CISA KEV flagging, and EPSS exploit-probability percentiles from an offline-updatable CVE feed.
45. **A+–F SSL Grading & Compliance Mapping** *(P2 · M)* — SSL Labs-style letter grade (protocol + key exchange + cipher strength + cert validity) plus pass/fail control mapping for PCI DSS 4.0, NIST SP 800-52r2, HIPAA, SOC 2, and Mozilla Modern/Intermediate/Old profiles.
46. **Auto-Generated Server Remediation Configs** *(P2 · M)* — Detect server product (`Server` header, handshake quirks, `--server nginx`) and emit copy-paste hardened configs for Nginx, Apache, HAProxy, Envoy, Tomcat, IIS (PowerShell/registry), Postfix/Dovecot, and AWS ELB security policy names.
47. **Baseline Diffing & Regression Tracking** *(P3 · M)* — Store scans in SQLite/Postgres and run `a2sv diff baseline.json current.json` to surface *new*, *fixed*, *unchanged*, and *expiring-soon* items; power `--baseline` suppression in CI so only regressions fail a build.
48. **Interactive HTML & Executive PDF Reports** *(P2–P3 · M)* — Self-contained HTML report (search/filter by CVE/severity/port, cert chain tree, compliance matrix) and branded PDF executive summary with trend charts and top-risk assets.
49. **Cryptographic Bill of Materials (CBOM)** *(P3 · M)* — Export CycloneDX 1.6 CBOM listing every certificate, key algorithm/size, TLS protocol, and cipher suite per asset for supply-chain and PQC-migration inventories.
50. **Auditor Evidence Bundles** *(P3 · S)* — `--evidence-dir` produces a timestamped, hashed bundle (PEM chain, OCSP staple, negotiated params, redacted probe transcripts, JSON manifest) suitable for compliance audits without leaking Heartbleed memory contents.

### Category F — Platform, API & Continuous Monitoring (6 features)

51. **REST API & OpenAPI Service (`a2sv serve`)** *(P4 · L)* — FastAPI backend with endpoints to submit scans, stream live progress over WebSockets/SSE, query hosts/findings/certificates, manage baselines, and download reports. Auto-generated OpenAPI docs.
52. **Web Dashboard & Asset Inventory** *(P4 · L)* — Browser UI showing fleet risk score, A+–F distribution, expiring certificates calendar, vulnerability heatmap, per-host TLS config history, one-click rescans, and remediation tickets.
53. **Scheduled Continuous Monitoring & Expiry Watchdog** *(P4 · M)* — Cron/interval schedules per target group (`daily`, cert-expiry check every 6h) with idempotent job locking, maintenance windows, and automatic re-verification after remediation.
54. **Multi-Channel Alerting & Webhooks** *(P4 · M)* — Notify Slack, Microsoft Teams, Discord, PagerDuty/Opsgenie, email (SMTP), or signed HMAC generic webhooks on new critical/high findings, grade drops, or cert expiry thresholds — with deduplication and cooldowns.
55. **RBAC, API Tokens, SSO & Audit Log** *(P4 · L)* — Multi-user roles (`admin`, `operator`, `viewer`, `auditor`), scoped API tokens, OIDC/SAML SSO (Keycloak/Okta/Entra ID), and an immutable audit trail of who scanned what scope and when.
56. **Distributed Internal Scan Agents** *(P4 · L)* — Lightweight outbound-only agents (`a2sv agent`) deployed inside segmented VPCs/on-prem networks pull signed scan jobs over mTLS from the central server and stream encrypted results back — no inbound firewall holes required.

### Category G — DevSecOps & Ecosystem Integrations (4 features)

57. **CI/CD Security Gates (GitHub Actions, GitLab CI, Jenkins, Azure DevOps)** *(P3 · S)* — Deterministic exit codes (`0` clean, `1` findings ≥ `--fail-on high`, `2` usage error, `3` scan incomplete), official composite GitHub Action, SARIF upload to GitHub Code Scanning / GitLab SAST, and PR summary comments.
58. **SIEM & Ticketing Integrations** *(P4 · M)* — Push structured CEF/JSON events to Splunk HEC, Elastic/OpenSearch, and Microsoft Sentinel; auto-create/update Jira and ServiceNow tickets with idempotency keys and auto-close on verified fix.
59. **Interactive Terminal UI, Shell Completions & Streaming Progress** *(P2 · S)* — Rich live progress table (hosts done/queued/errored, findings so far), optional Textual TUI for exploring large results, and bash/zsh/fish/PowerShell tab completions.
60. **Python SDK & Scanner Interoperability** *(P2–P3 · S)* — Clean async library API (`async with Scanner(profile="pci") as s: report = await s.scan(targets)`), import Nmap/Masscan XML/JSON, and export findings as Nuclei-compatible JSONL or feed custom Nuclei workflow tags.

### Category H — Safety, Stealth-Free Reliability & Operational Guardrails (4 features)

61. **Authorization Scope Guard & Non-Destructive Defaults** *(P1 · M)* — Safe passive/handshake-only checks by default; DoS-prone or stateful probes (renegotiation flood, CCS/Ticketbleed/OpenSSL edge cases) require `--aggressive`. Batch/CIDR scans require `--scope-file` or `--acknowledge-scope`, honoring denylisted CIDRs (RFC 1918/broadcast/multicast unless explicitly allowed) and `robots.txt`-style `.a2sv-ignore` lists.
62. **Signed Updater, Proxy/mTLS Support & Secret Redaction** *(P1–P2 · M)* — Replace `git reset --hard` with signed release-wheel/signature verification (Sigstore/cosign or minisign) + CVE database update; support HTTP/SOCKS5 proxies, custom DNS resolvers, client certificates for mTLS endpoints (`--client-cert/--client-key`), and encrypted-at-rest local storage with automatic redaction of leaked memory bytes and private keys in logs.

---

## 4. Phased Execution Plan (16-Week Core Roadmap)

Assumes 1–2 engineers. A solo developer can ship P0–P3 in ~10–12 weeks by treating P4 (server/UI) as a separate track.

| Phase | Timeline | Theme | Features | Exit / Acceptance Criteria |
|---|---|---|---|---|
| **P0** | Week 1 | **Triage & Spec** | Audit fixes spec, fixture capture, CLI compatibility map | Golden pcap/transcript fixtures recorded for all 8 legacy CVEs; CI skeleton (`ruff`, `mypy`, `pytest`) green on `main` |
| **P1** | Weeks 2–4 | **Modern Core Engine** | #1–#7, #35, #36, #61, part of #43 (JSON/NDJSON/console), #62 (signed update) | `pipx install .` works; all 8 legacy checks pass against vulnerable & patched Docker lab with **0 false negatives**; 100 hosts scan concurrently with partial-report on Ctrl+C |
| **P2** | Weeks 5–8 | **Deep TLS/PKI & Reporting** | #8–#15, #18, #20, #21, #25–#31, #33, #34, #37, #38, #43–#46, #48 (HTML), #59, #60 (SDK) | 25+ checks live; A+–F grade & PCI/NIST mapping validated against reference configs; HTML/CSV/SARIF exports schema-validated |
| **P3** | Weeks 9–11 | **Scale, Discovery & DevSecOps** | #16, #17, #19, #32, #39–#42, #44 (EPSS/KEV), #47, #48 (PDF), #49, #50, #57, #60 (interop) | CIDR/cloud/Nmap imports work; CI gate fails on regressions only; CBOM + remediation generator produce valid output; 1,000-host benchmark meets target |
| **P4** | Weeks 12–16 | **Platform & Continuous Monitoring** | #22 (DTLS), #51–#56, #58 | Multi-user API + dashboard + scheduler + Slack/webhook alerts running via `docker compose up`; internal agent scans private subnet via mTLS |
| **P5** | Ongoing | **Advanced Research & PQC** | #23 (GmTLS), #24 (PQC), new CVE feeds, community plugins | Quarterly TLS/CVE research updates; PQC hybrid readiness dashboard across fleet |

---

## 5. Accuracy, Testing & Performance Strategy

False positives and false negatives destroy trust in a scanner faster than missing features. Testing is built into every phase:

1. **Isolated Vulnerable TLS Lab (`deploy/lab/`, Docker network only — never exposed publicly):**
   - OpenSSL 1.0.1f → Heartbleed positive; 1.0.1g → negative.
   - OpenSSL 1.0.1 pre-2014-06 → CCS Injection positive; patched → negative.
   - Nginx/OpenSSL with `ssl_protocols SSLv3` → POODLE positive; TLS 1.2/1.3 only → negative.
   - Custom 512-bit EXPORT & 512/1024-bit DH params → FREAK & Logjam positive; `ffdhe2048`+ → negative.
   - SSLv2-enabled legacy container + shared-cert second host → DROWN & key-reuse positive.
   - Postfix/Dovecot/OpenLDAP/FTP containers → STARTTLS positives; expired/self-signed/ROCA/incomplete-chain fixtures → PKI positives.
   - Mock raw-socket TLS servers (Python scripted responses) → deterministic CCS/TLS-POODLE/Ticketbleed/ROBOT oracles without rebuilding ancient OS images.
2. **Offline Golden Transcript Tests:** Every wire parser is fuzzed (Hypothesis property tests + `atheris`) and tested against recorded hex transcripts — malformed lengths must never hang or crash a scan.
3. **Differential Validation:** Compare modern TLS 1.2/1.3/cert results against `testssl.sh` and `sslyze` on a labeled corpus of public test hosts (e.g., badssl.com-style local equivalents) and investigate every disagreement.
4. **Performance SLOs (P3):**
   - Single-host full scan (modern TLS + PKI, non-aggressive): **< 5 seconds** on typical broadband.
   - 1,000 HTTPS hosts (`--concurrency 100`, safe profile): **< 3 minutes** median, bounded memory **< 300 MB** via streaming results.
   - Zero unhandled exceptions across a 10,000-target mixed reachable/unreachable synthetic run.

---

## 6. Backward-Compatible CLI Mapping (v1.6 → v2.0)

Existing muscle memory and scripts keep working via a compatibility shim (with deprecation warnings where behavior changes for safety):

| v1.6 flag | v2.0 equivalent | Notes |
|---|---|---|
| `-t example.com` | `-t example.com` / positional `a2sv scan example.com` | Now accepts URLs, IPv6, `host:port`, CIDR |
| `-tf targets.txt` | `-tf targets.txt` | No longer forces silent mode; streams progress to stderr, results to stdout |
| `-p 8443` | `-p 8443` / `--ports 443,8443` | Comma-separated & ranges supported |
| `-m heart` | `-m heartbleed` (alias `heart` kept) | DROWN result bug fixed |
| `-d n` | `-q` / `--quiet` (`-d n` kept as alias) | Adds `--no-color` and `NO_COLOR` env support |
| `-o result.txt` | `-o result.json --format json` | `.txt`/`.json`/`.sarif` extension auto-infers format |
| `-u` | `a2sv self-update` / `a2sv update-db` | Never runs `git reset --hard`; verifies release signature |
| *(new)* | `--fail-on high --baseline prev.json` | CI gate with diff suppression |
| *(new)* | `--aggressive --acknowledge-scope` | Required for active DoS-class probes & subnet scans |

---

## 7. First Sprint Backlog (Ready to Start Immediately)

If you want to begin implementation right away, this is the exact order of work for Sprint 1:

1. Scaffold `pyproject.toml`, `src/a2sv/` package, `ruff`/`mypy`/`pytest`, and a `python:3.12-slim` non-root `Dockerfile`.
2. Implement `models.py` (`Target`, `Endpoint`, `Finding`, `ScanReport`, `Status`) and `plugins/base.py` + registry.
3. Implement `transport/ciphers.py` (single IANA table) and `transport/records.py` (TLS/SSLv2 record parser & ClientHello builder with dynamic SNI).
4. Port and fix **Heartbleed**, **Anonymous Cipher**, **Logjam**, **CRIME/TLS compression**, and **FREAK** as plugins returning typed `Finding`s with evidence.
5. Implement `engine/resolver.py` + async `engine/scheduler.py` (timeouts, retries, concurrency, Ctrl+C checkpointing) and `cli.py` with v1.6 flag aliases + Rich table + JSON output.
6. Add `deploy/lab/` Docker Compose targets and CI integration tests proving each fixed module detects the vulnerable container and clears the patched one.

Once Sprint 1 merges, every remaining feature in Categories B–H plugs into the same registry, scoring, and reporting pipeline without touching the CLI core.
