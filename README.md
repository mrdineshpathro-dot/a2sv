<div align="center">

# 🔐 A2SV — Auto Scanning to SSL/TLS Vulnerability

### ⚡ Async TLS, PKI, Post-Quantum & Compliance Security Platform — v2.0.0

[![CI](https://github.com/mrdineshpathro-dot/a2sv/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdineshpathro-dot/a2sv/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mrdineshpathro-dot/a2sv?display_name=tag&sort=semver)](https://github.com/mrdineshpathro-dot/a2sv/releases)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![OpenSSL Independent](https://img.shields.io/badge/engine-raw%20TLS%20%2B%20OpenSSL-blueviolet)](#-architecture)

**37 TLS/PKI check plugins** · **13 report formats + CycloneDX CBOM + audit evidence** · **CVSS 3.1/4.0 + EPSS + CISA KEV** ·
**PCI DSS 4.0 / NIST 800-52r2 / HIPAA / SOC 2 / Mozilla** · **FastAPI + RBAC/OIDC + Web Dashboard + Distributed Agents** · **Drop-in v1.6 CLI compatibility**

[![GitHub — @mrdineshpathro](https://img.shields.io/badge/GitHub-%40mrdineshpathro-181717?logo=github&logoColor=white)](https://github.com/mrdineshpathro)
[![Instagram — @mr_dineshpatro](https://img.shields.io/badge/Instagram-%40mr__dineshpatro-E4405F?logo=instagram&logoColor=white)](https://www.instagram.com/mr_dineshpatro)
[![Buy Me a Coffee — mrdineshpathro](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support%20A2SV-FFDD00?logo=buymeacoffee&logoColor=000000)](https://buymeacoffee.com/mrdineshpathro)

</div>

---

> ⚖️ **Authorized use only.** A2SV performs real network handshakes against the targets you supply.
> Only scan systems you own or have explicit written permission to test. Batch/CIDR scans require
> `--acknowledge-scope`, and intrusive/stateful probes are gated behind `--aggressive`. See [🛡️ Safety & Scope Guard](#️-safety--scope-guard).

---

## 📚 Table of Contents

- [🚀 What's New in v2.0](#-whats-new-in-v20)
- [📦 Installation](#-installation)
- [⚡ Quick Start](#-quick-start)
- [🧪 37 Built-in Check Plugins](#-37-built-in-check-plugins)
- [🎯 Scan Profiles & Configuration](#-scan-profiles--configuration)
- [🌐 Targets, Discovery & STARTTLS](#-targets-discovery--starttls)
- [📊 Scoring, Grading & Compliance](#-scoring-grading--compliance)
- [📑 Reports, CBOM & Evidence Bundles](#-reports-cbom--evidence-bundles)
- [🗄️ History Store, Baselines & Regression Diffing](#️-history-store-baselines--regression-diffing)
- [🔔 Alerts, SIEM & Ticketing](#-alerts-siem--ticketing)
- [🖥️ API Server, Web Dashboard & Distributed Agents](#️-api-server-web-dashboard--distributed-agents)
- [🤖 CI/CD Security Gates & GitHub Action](#-cicd-security-gates--github-action)
- [🧰 CLI Reference & v1.6 Compatibility](#-cli-reference--v16-compatibility)
- [🐍 Python SDK & Custom Plugins](#-python-sdk--custom-plugins)
- [🧬 Isolated Vulnerable TLS Lab](#-isolated-vulnerable-tls-lab)
- [🏗️ Architecture](#️-architecture)
- [🛡️ Safety & Scope Guard](#️-safety--scope-guard)
- [✅ Testing & Quality](#-testing--quality)
- [🤝 Contributing & License](#-contributing--license)
- [👤 Maintainer & Support](#-maintainer--support)

---

## 🚀 What's New in v2.0

A2SV v1.6 was a Python 2 script (`a2sv.py` + `module/*.py`) checking 8 classic SSL bugs — with inverted CRIME/Anonymous logic, a `DEH` typo in Logjam, hardcoded SNI, an updater that ran `git reset --hard HEAD`, and an EOL base image. **v2.0 is a ground-up Python 3.10+ rewrite** implementing all **62 roadmap capabilities** across 8 groups (see [`ROADMAP.md`](ROADMAP.md) and [`CHANGELOG.md`](CHANGELOG.md)):

| Group | Highlights |
|---|---|
| 🧱 **A · Modern Core** | Typed Pydantic models, `asyncio` engine (concurrency + global/per-host rate limits + retries/backoff), OpenSSL-independent raw TLS record builder (SSLv2/SSLv3/EXPORT probes work on OpenSSL 3 hosts), SNI multi-tenancy (`sni@ip:port`), YAML/TOML profiles, third-party plugin SDK |
| 💥 **B · Protocol & Crypto Vulns** | All 8 repaired legacy checks + ROBOT, SWEET32, BEAST, Lucky 13, TLS-POODLE, renegotiation (+ aggressive DoS/CCS), Ticketbleed, OpenSSL state CVEs, ALPACA, SLOTH, Raccoon, weak curves, TLS 1.3 downgrade-sentinel & 0-RTT audit, DTLS probing, GmTLS/TLCP, **PQC readiness** (`X25519MLKEM768` / `SecP256r1MLKEM768`) |
| 📜 **C · PKI & HTTPS Hygiene** | Chain building + AIA fetching, expiry/lifetime policy, weak keys/signatures/Debian PRNG/snakeoil defaults, exact mathematical **ROCA** primality-residue detector, SAN/wildcard scope & internal-name leaks, CT/SCT, OCSP stapling/Must-Staple/live revocation, cross-host SPKI/key-reuse blast radius, CAA & DANE/TLSA, HSTS/redirect/mixed-content |
| 🔭 **D · Discovery & Reach** | CIDR/IPv4/IPv6 ranges, URL normalization, Nmap GNMAP/XML/JSON & Masscan import, multi-port auto-classification, **11 STARTTLS protocols** + RDP CredSSP/NLA, ALPN + RFC 7540 §9.2.2 HTTP/2 cipher blacklist + QUIC Initial probe, AWS ELB/CloudFront/API Gateway + Azure + GCP + Kubernetes Ingress/Gateway import, crt.sh & Shodan passive intel |
| 📈 **E · Risk & Reporting** | Real CVSS 3.1 & 4.0 base/environmental scores, EPSS percentiles & CISA KEV flags, SSL Labs-style `A+`–`F` (+`T`/`M`) grading, 6 compliance frameworks, copy-paste hardened configs for **10 server stacks**, 13 export formats, interactive HTML + executive PDF, CycloneDX 1.6 CBOM, SHA-256-hashed redacted evidence bundles |
| 🏢 **F · Platform & Ops** | FastAPI REST + WebSocket live events + OpenAPI, single-file Web Command Center dashboard, cron/interval scheduler with maintenance windows, Slack/Teams/Discord/PagerDuty/Opsgenie/SMTP/HMAC webhooks with cooldowns, RBAC + scoped tokens + OIDC (RS256 JWKS) + audit log, outbound-only HMAC-signed/mTLS distributed agents |
| 🛠️ **G · DevSecOps & SDK** | Deterministic exit codes `0/1/2/3`, composite GitHub Action + SARIF 2.1.0 + JUnit + PR step summary, Splunk HEC / Elastic / Sentinel CEF & Jira / ServiceNow idempotent tickets, Rich streaming progress + shell completions, async Python SDK |
| 🔒 **H · Trust & Hardening** | Non-destructive defaults, CIDR scope acknowledgment + allow/deny lists + `--max-targets` circuit breaker, safe SHA-256-verified self-updater (**never** runs `git reset`), HTTP CONNECT & SOCKS5 proxies, client-cert mTLS, custom DNS, Fernet-encrypted SQLite at rest, automatic secret/leaked-memory redaction |

---

## 📦 Installation

Requires **Python 3.10+** (tested on 3.10, 3.11, 3.12, 3.13). No system OpenSSL legacy providers required.

### Option 1 — `pipx` (recommended for CLI) 🐍

```bash
pipx install "a2sv[server]"          # from PyPI
# or from a git checkout:
git clone https://github.com/mrdineshpathro-dot/a2sv.git && cd a2sv
./install.sh                         # auto-detects pipx / venv / user pip (A2SV_WITH_SERVER=0 for CLI only)
```

### Option 2 — `pip` / virtualenv 📦

```bash
pip install a2sv                     # core CLI + SDK + all 37 plugins + all reporters
pip install "a2sv[server]"           # + FastAPI, Uvicorn dashboard/API & agent CLI
pip install "a2sv[cloud]"            # + boto3 / Azure / GCP read-only inventory connectors
pip install "a2sv[dev,server]"       # + pytest, pytest-asyncio, pytest-cov, ruff, mypy, build, twine
```

### Option 3 — Docker 🐳

```bash
docker build -t a2sv:2.0.0 .
docker run --rm a2sv:2.0.0 --version
docker run --rm -v "$PWD/reports:/data" a2sv:2.0.0 \
  scan https://example.com --no-store -o /data/report.json -o /data/report.html

# Or pull the signed GHCR image published by the release workflow:
docker run --rm ghcr.io/mrdineshpathro-dot/a2sv:v2.0.0 --version
```

> 🐍 **Legacy entry point still works:** `python a2sv.py -t example.com -m heartbleed` now runs a Python 3
> compatibility shim bridging into `a2sv.cli:main`.

---

## ⚡ Quick Start

```bash
# 1️⃣ Scan a single HTTPS endpoint (console + SQLite history in .a2sv/a2sv.db)
a2sv scan example.com

# 2️⃣ Multi-output scan: JSON + SARIF + interactive HTML + PDF + Markdown in one pass
a2sv scan https://example.com:443 \
  -o reports/example.json -o reports/example.sarif \
  -o reports/example.html -o reports/example.pdf -o reports/example.md

# 3️⃣ Stream JSON to stdout (or binary PDF with -o - --format pdf)
a2sv scan example.com --format json -o - | jq '.summary'

# 4️⃣ Scan a multi-port host with STARTTLS auto-classification
a2sv scan mail.example.com --ports 443,25,587,993,995

# 5️⃣ PCI DSS 4.0 compliance gate that fails CI on High/Critical findings
a2sv scan https://pay.example.com --profile pci-dss --fail-on high --no-store

# 6️⃣ Generate copy-paste hardened Nginx config for the scan result
a2sv remediate --report reports/example.json --server nginx
```

Console output shows per-target grade (`A+`–`F`), negotiated TLS versions/ciphers, CVSS + EPSS + KEV-enriched
findings with confidence, compliance pass/fail matrix, and prioritized remediation steps.

---

## 🧪 37 Built-in Check Plugins

List them anytime with `a2sv plugins` (or `a2sv plugins --format json`).

### 💥 Legacy & Protocol Vulnerabilities (20 plugins)

| Plugin ID | Detects | CVE(s) | Default Severity |
|---|---|---|---|
| `heartbleed` (`heart`) | OpenSSL/DTLS Heartbleed memory disclosure (redacted canary proof) | CVE-2014-0160 | 🔴 Critical |
| `ccs` | OpenSSL Early ChangeCipherSpec injection | CVE-2014-0224 | 🟠 High |
| `poodle` | SSLv3 CBC padding oracle | CVE-2014-3566 | 🟠 High |
| `freak` | 512-bit RSA EXPORT cipher suites | CVE-2015-0204 | 🟠 High |
| `logjam` | Weak/export DHE primes (<1024/2048-bit) | CVE-2015-4000 | 🟠 High |
| `drown` | SSLv2 support + cross-host shared-RSA-key blast radius | CVE-2016-0800 | 🔴 Critical |
| `crime` | TLS-level DEFLATE compression | CVE-2012-4929 | 🟡 Medium |
| `anonymous` (`anon`) | Anonymous DH/ECDH (`ADH`/`AECDH`) — no authentication | CVE-2007-4995 / CWE-295 | 🟠 High |
| `robot` | Adaptive RSA PKCS#1 v1.5 Bleichenbacher oracle (strong vs uniform) | CVE-2017-13098 + variants | 🔴 Critical |
| `sweet32` | 64-bit block ciphers (3DES/Blowfish/IDEA) + server preference | CVE-2016-2183 | 🟡 Medium |
| `beast` | TLS 1.0 CBC exposure without TLS 1.1+ mitigation | CVE-2011-3389 | 🟡 Medium |
| `lucky13` | CBC-mode reliance without AEAD alternatives | CVE-2013-0169 | 🟡 Medium |
| `tls_poodle` ⚡ | Non-compliant SSLv3-style CBC padding in TLS 1.0–1.2 | CVE-2014-8730 | 🟠 High |
| `renegotiation` | Missing RFC 5746 Secure Renegotiation extension | CVE-2009-3555 | 🟠 High |
| `reneg_dos` ⚡ | Client-initiated renegotiation / TLS 1.2 reneg-CCS (active) | CVE-2011-1473, CVE-2021-3449 | 🟠 High |
| `ticketbleed` ⚡ | F5 session-ticket memory echo (`leaked_bytes_hex` redacted) | CVE-2016-9244 | 🟠 High |
| `openssl_state` ⚡ | Non-crashing OpenSSL OCSP/ChaCha/SM2 state fingerprints | CVE-2016-6304, CVE-2017-3731, CVE-2021-3711 | 🟠 High |
| `sloth` | MD5 / SHA-1 acceptance in TLS 1.2 `signature_algorithms` | CVE-2015-7575 | 🟡 Medium |
| `raccoon` | Reused static DH public values across handshakes | CVE-2020-1968 | 🟡 Medium |
| `alpaca` | Cross-protocol SAN scope + ALPN confusion surface | ALPACA (2021) | 🟡 Medium |

### 📜 Certificate & PKI (9 plugins)

| Plugin ID | Detects |
|---|---|
| `chain` | Incomplete chains, AIA intermediate fetching (`--fetch-aia`), per-hop RSA/ECDSA/EdDSA/DSA signature verification, EKU `serverAuth`, system/custom `--ca-bundle` trust |
| `expiry` | Expired / not-yet-valid / `<30d` / `<14d` / `<7d` windows & CA/B Forum lifetime policy |
| `weak_keys` | RSA <2048-bit, odd sizes, DSA/weak EC curves, MD5/SHA-1 signatures, Debian PRNG window, known snakeoil/default device keys |
| `roca` | Exact `<65537> mod p` subgroup-mask fingerprint of Infineon TPM keys (CVE-2017-15361, FP ≈ 2⁻³⁰) |
| `hostname` | RFC 6125 DNS/IP SAN matching, CN fallback, wildcard mistakes (`*.example.com`), internal-name leakage |
| `ct` | Embedded SCT / TLS SCT extension presence & CT policy gaps |
| `ocsp` | OCSP stapling, Must-Staple (`TLSFeature`) consistency, optional live OCSP/CRL check (`--check-revocation`) |
| `key_reuse` | Cross-endpoint SPKI & cert SHA-256 correlation across the whole scan |
| `caa` | DNS CAA authorization (`issue`/`issuewild`/`iodef`) & DANE/TLSA matching |

### 🧭 Posture, Modern TLS & Emerging Crypto (8 plugins)

| Plugin ID | Detects |
|---|---|
| `protocols` | SSLv2/SSLv3/TLS 1.0/TLS 1.1 support, cipher strength floor, server cipher ordering |
| `curves` | Deprecated/binary/explicit curves (secp160/192/224, sect*), CurveSwap behavior |
| `tls13` | RFC 8446 `DOWNGRD` sentinel verification, protocol floor, risky 0-RTT early data |
| `https_hygiene` | HTTP→HTTPS redirect, HSTS `max-age`/`includeSubDomains`/`preload`, mixed content |
| `http2_quic` | ALPN `h2` prohibited ciphers (RFC 7540 §9.2.2), HTTP/3 QUIC Initial + version probe |
| `pqc` | Hybrid PQC key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`) & quantum-vulnerable inventory |
| `gmtls` | GmTLS/TLCP 1.1 (`0x0101`), SM2/SM3/SM4 suites & dual-cert posture |
| `rdp_tls` | RDP Negotiation Response: legacy Standard RDP Security vs TLS / CredSSP NLA |

> ⚡ = **`aggressive` only**: skipped unless `--aggressive` (or `--profile aggressive`) is explicitly set.

Select subsets with aliases, IDs, or tags:

```bash
a2sv scan example.com --include heartbleed,robot,roca
a2sv scan example.com --include tag:pki
a2sv scan example.com --exclude https_hygiene,http2_quic
a2sv scan example.com -m heart,ccs,poodle          # v1.6 short names
```

---

## 🎯 Scan Profiles & Configuration

`a2sv profiles` prints all built-in presets:

| Profile | Purpose |
|---|---|
| `quick` | Fast protocol/cert/expiry/legacy-critical triage (CI-friendly default in GitHub Action) |
| `full` | All 33 non-aggressive plugins (default) |
| `passive` | Single-handshake & cached-data checks only (`passive = True` plugins) |
| `pci-dss` | PCI DSS 4.0 control mapping + compliance-focused check set |
| `nist-800-52r2` | NIST SP 800-52 Rev. 2 server configuration mapping |
| `mozilla-modern` | Mozilla Modern TLS 1.3-only posture comparison |
| `aggressive` | All 37 plugins, including active renegotiation / TLS-POODLE / Ticketbleed / OpenSSL state probes |

### Config precedence: CLI flags > environment > config file > defaults

A2SV auto-loads the first match of `$A2SV_CONFIG`, `a2sv.toml`, `a2sv.yaml`, `a2sv.yml`, `.a2sv.toml`, or `[tool.a2sv]` in `pyproject.toml`. Copy [`deploy/a2sv.example.toml`](deploy/a2sv.example.toml) to get started:

```toml
# a2sv.toml — top-level keys (or under [scan])
profile = "full"
concurrency = 50
rate = 25.0                 # global handshakes/sec
per_host_rate = 5.0         # per-host handshakes/sec
timeout = 6.0               # seconds; A2SV_TIMEOUT overrides
retries = 1
max_targets = 4096
allow_private = true
http_probe = true
fail_on = "high"            # critical | high | medium | low | info | none
fail_on_incomplete = true   # exit 3 if interrupted or all targets unreachable
fetch_aia = false
check_revocation = false
compliance = ["PCI DSS 4.0", "NIST SP 800-52r2"]
allow_cidr = ["10.0.0.0/8", "203.0.113.0/24"]
deny_cidr = ["10.99.0.0/16"]
database = ".a2sv/a2sv.db"
webhooks = ["https://hooks.slack.com/services/T000/B000/XXX"]
```

### Environment variables 🌍

| Variable | Purpose |
|---|---|
| `A2SV_CONFIG` | Explicit path to TOML/YAML config |
| `A2SV_CONCURRENCY`, `A2SV_TIMEOUT` | Override concurrency / per-connection timeout |
| `A2SV_PROXY` | Default `http://`, `https://`, `socks5://`, `socks5h://` proxy |
| `A2SV_WEBHOOK`, `A2SV_WEBHOOK_SECRET` | Comma-separated webhook URLs + HMAC-SHA256 signing secret |
| `A2SV_STORE_KEY` | Fernet key (URL-safe base64 32 bytes) for `--encrypt-store` (otherwise `.a2sv/store.key`, mode `0600`) |
| `SHODAN_API_KEY` | Required by `--shodan-query` |
| `NO_COLOR` | Disable ANSI console colors |
| `A2SV_ADMIN_TOKEN` | Server bootstrap admin token (auto-generated & logged once if unset) |
| `A2SV_API_TOKENS` | JSON map of static tokens: `{"tok":{"user":"ci","role":"operator"}}` |
| `A2SV_OIDC_JWKS_URL`, `A2SV_OIDC_ISSUER`, `A2SV_OIDC_AUDIENCE` | Enable OIDC Bearer JWT (RS256) verification (Keycloak / Okta / Entra ID) |
| `A2SV_DEV_NO_AUTH` | Set `1` **only** for local dev to bypass API auth |

---

## 🌐 Targets, Discovery & STARTTLS

### Target syntax 🎯

```text
example.com                       # hostname, default port 443, SNI=example.com
https://example.com:8443/app      # URL normalization -> example.com:8443
example.com:8443                  # explicit port
:8443                             # port applied to -t / file hosts (v1.6 style)
10.20.0.0/28                      # CIDR (requires --acknowledge-scope)
[2001:db8::10]:443                # bracketed IPv6
www.example.com@10.0.0.5:443      # SNI www.example.com sent to IP 10.0.0.5 (vhost testing)
```

Dual-stack hostnames probe reachable A/AAAA addresses (`--ipv4` / `--no-ipv6` to restrict).

### Inventory & passive discovery importers 📥

```bash
a2sv scan --targetfile hosts.txt --ports 443,8443
cat hosts.txt | a2sv scan --targetfile -
a2sv scan --nmap-xml scan.xml                         # Nmap/Masscan XML open TLS & STARTTLS ports
a2sv scan --from-k8s-file ingress.yaml                # K8s Ingress / Gateway API YAML
a2sv scan --from-aws us-east-1 --aws-profile prod     # AWS ELBv2/CloudFront/API GW (boto3)
a2sv scan --ct-enum example.com                       # crt.sh subdomain discovery
a2sv scan --shodan-query 'ssl.cert.subject.cn:example.com'
```

### STARTTLS & non-HTTP services 📮

Automatic port classification covers `25/587` (SMTP), `143` (IMAP), `110` (POP3), `21` (FTP), `389` (LDAP),
`5222` (XMPP), `5432` (PostgreSQL `SSLRequest`), `3306` (MySQL `SSLRequest`), `119` (NNTP), `4190` (Sieve),
and `3389` (RDP CredSSP/NLA). Direct TLS is auto-detected for `465/636/853/989/990/993/995/5061/8883/…`.

```bash
a2sv scan mail.example.com --ports 25,587,143,993,389,5432
a2sv scan db.internal:5432 --starttls postgres --sni db.internal.example.com
a2sv scan vpn.example.com:443 --transport udp --include heartbleed   # DTLS probe
```

Proxies & private PKI are first-class:

```bash
a2sv scan https://internal.corp --proxy http://proxy.corp:8080 \
  --ca-bundle corp-root.pem --client-cert scanner.crt --client-key scanner.key \
  --dns-server 10.0.0.53
```

---

## 📊 Scoring, Grading & Compliance

- 🎯 **CVSS v3.1 & v4.0 numeric base scores** computed from real vectors (22-CVE built-in catalog), replacing v1.6's mislabeled CVSS v2 strings.
- 💣 **CISA KEV** known-exploited flagging + **EPSS** probability/percentile enrichment from an offline-updatable JSON or FIRST.org CSV feed (`a2sv update-db --url https://…/feed.json`, loaded automatically from `.a2sv/cve_feed.json`).
- 🏅 **SSL Labs-style grades** `A+`, `A`, `A-`, `B`, `C`, `D`, `E`, `F`, plus `T` (untrusted/self-signed chain) and `M` (hostname mismatch) — capped automatically by protocol/key/cert weaknesses, with a `0–100` risk score.
- 📋 **Compliance frameworks**: `PCI DSS 4.0`, `NIST SP 800-52r2`, `HIPAA`, `SOC 2`, `Mozilla Modern` / `Intermediate` / `Old` — per-endpoint control pass/fail with failing control IDs.
- 🛠️ **Remediation generator** for **10 stacks**: `nginx`, `apache`, `haproxy`, `envoy`, `tomcat`, `iis` (PowerShell/registry), `postfix`, `dovecot`, `aws_elb`, `openssl`:

```bash
a2sv scan example.com --server-type nginx --compliance "PCI DSS 4.0" --compliance "Mozilla Modern"
a2sv remediate --server haproxy
```

---

## 📑 Reports, CBOM & Evidence Bundles

Write multiple formats in a **single scan** by repeating `-o` (format inferred from extension, or set `--format`):

| Format | Flag / Extension | Best for |
|---|---|---|
| `console` | default (stderr) | Rich live tables, grades & remediation |
| `json` | `.json` | Versioned schema `2.0` full report (baselines, SDK, `diff`) |
| `ndjson` / `jsonl` | `.ndjson`, `.jsonl` | Streaming pipelines & SIEM ingestion |
| `csv` | `.csv` | Spreadsheet finding triage |
| `xml` | `.xml` | Legacy XML consumers |
| `junit` | `--format junit -o junit.xml` | Jenkins / GitLab / Azure DevOps test UI |
| `sarif` | `.sarif` | SARIF 2.1.0 → GitHub Code Scanning / GitLab SAST |
| `md` / `markdown` | `.md` | PR step summaries & tickets |
| `html` | `.html` | Self-contained interactive report (severity/plugin filter, cert chain, compliance matrix; XSS-safe JSON embedding) |
| `pdf` | `.pdf` | Zero-dependency branded executive PDF summary |
| `cbom` | `.cbom.json` / `--format cbom` | CycloneDX 1.6 Cryptographic Bill of Materials (certs, keys, algorithms, protocols, suites) |

### 🗂️ Auditor Evidence Bundles (`--evidence-dir`)

Produces a timestamped directory containing PEM chains, negotiated parameters, OCSP staples, redacted probe
transcripts (Heartbleed/Ticketbleed leaked bytes are **never** written in plaintext), the full JSON report, and a
`manifest.json` with **SHA-256 hashes** for chain-of-custody verification:

```bash
a2sv scan https://example.com --evidence-dir evidence/example-2026-12 -o report.json
```

---

## 🗄️ History Store, Baselines & Regression Diffing

Scans persist automatically to SQLite (`.a2sv/a2sv.db`; override with `--db` or disable with `--no-store`).
Enable **Fernet encryption at rest** (both report blobs and searchable finding/cert/audit/schedule index fields)
with `--encrypt-store` — key from `$A2SV_STORE_KEY` or auto-generated `store.key` (`0600`).

```bash
a2sv history --limit 20
a2sv inventory --expiring-days 30

# Baseline-gated CI: save once on a known-good state, then fail ONLY on NEW or ESCALATED issues
a2sv scan https://example.com --save-baseline baseline.json --no-store
a2sv scan https://example.com --baseline baseline.json --fail-on high --no-store

# Explicit diff between any two JSON reports (or scan IDs via the API)
a2sv diff baseline.json current.json
a2sv diff baseline.json current.json --format json -o diff.json --fail-on high
```

`DiffResult` tracks `new_issues`, `fixed_issues`, `escalated_issues`, downgraded grades, newly reused keys, and
certificates entering expiry windows (`has_regressions`).

---

## 🔔 Alerts, SIEM & Ticketing

### Webhooks & PagerDuty / Opsgenie / Email 📣

Cooldown-deduplicated (default 60 min, persisted in SQLite) alerts fire on new High/Critical issues, grade drops,
and certificate expiry thresholds — payloads are HMAC-SHA256 signed when `--webhook-secret` is set:

```bash
a2sv scan example.com \
  --webhook https://hooks.slack.com/services/T/B/X \
  --webhook https://outlook.office.com/webhook/... \
  --webhook https://events.pagerduty.com/v2/enqueue
```

Generic webhook receivers verify `X-A2SV-Signature: sha256=<hmac>` with `a2sv.integrations.alerts.verify_signature`.

### SIEM & ticketing Python connectors 🔗

```python
from a2sv.integrations.siem import (
    report_to_cef_events, send_splunk_hec, send_elasticsearch,
    upsert_jira_issues, upsert_servicenow,
)

# ArcSight/Sentinel-style CEF with escaped pipes/backslashes/equals:
cef_lines = report_to_cef_events(report)
```

Jira/ServiceNow helpers use deterministic idempotency labels so fixed findings update rather than duplicate tickets.

---

## 🖥️ API Server, Web Dashboard & Distributed Agents

### Start the platform 🚀

```bash
export A2SV_ADMIN_TOKEN="$(openssl rand -hex 24)"   # or omit to log a one-time bootstrap token
a2sv serve --host 0.0.0.0 --port 8080 --db .a2sv/a2sv.db --encrypt-store
# Open http://localhost:8080           -> Web Command Center (dashboard, inventory, schedules, scans, audit)
# Open http://localhost:8080/docs      -> Interactive OpenAPI / Swagger UI
```

Or run the full stack:

```bash
docker compose -f deploy/docker-compose.yml up --build
```

### REST & WebSocket API 🔌

All endpoints (except `/`, `/api/v1/health`, and WS via `?token=`) accept `Authorization: Bearer <token>` (or `?token=` on report downloads for browser links). Roles: `viewer` (1) < `auditor` (2) < `operator`/`agent` (3) < `admin` (4).

| Method & Path | Min Role | Description |
|---|---|---|
| `GET /api/v1/health` | public | Liveness & version |
| `GET /api/v1/plugins`, `GET /api/v1/profiles` | viewer | Plugin metadata & scan profiles |
| `POST /api/v1/scans` | operator | Submit scan (`dispatch: "local"` or `"agent"`); returns `202` + `scan_id` |
| `GET /api/v1/scans`, `GET /api/v1/scans/{id}` | viewer | List scans / fetch report (`?format=json\|html\|pdf\|sarif\|csv\|md\|cbom`) |
| `GET /api/v1/scans/{id}/status` | viewer | Poll job state (`queued`/`running`/`finished`/`failed`) |
| `GET /api/v1/scans/{id}/diff?baseline=<id>` | viewer | Diff against previous or specified baseline scan |
| `WS /api/v1/scans/{id}/events?token=…` | viewer | Live progress events + replay on completed scans (`4401` if unauthenticated) |
| `GET /api/v1/dashboard/summary` | viewer | Fleet risk, grade distribution, expiring certs, top findings |
| `GET /api/v1/inventory/certificates` | viewer | Cross-scan certificate inventory |
| `POST /api/v1/schedules` | operator | Create `interval`/`hourly`/`daily`/cron schedule (honors maintenance windows) |
| `GET /api/v1/audit` | auditor | Immutable who-scanned-what audit trail |
| `POST /api/v1/tokens` | admin | Mint scoped role tokens |
| `POST /api/v1/agents/jobs/claim` | agent | Outbound agent job pull |
| `POST /api/v1/agents/jobs/{id}/result` | agent | HMAC-SHA256 (`X-A2SV-Signature`) signed result submission |

```bash
# Submit from curl
curl -X POST http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer $A2SV_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"targets":["https://example.com"],"profile":"quick"}'
```

### Outbound-only internal agents 🛰️

Deploy agents inside segmented VPCs / on-prem subnets — **no inbound firewall rules needed**. Agents poll over
HTTPS (optional client-cert mTLS via `--client-cert/--client-key`) and sign every submitted report with HMAC-SHA256:

```bash
a2sv agent --server https://a2sv.corp:8080 --token "$A2SV_AGENT_TOKEN" \
  --name vpc-prod-agent-1 --ca-bundle corp-root.pem
# Single job then exit (great for smoke tests / cron):
a2sv agent --server http://localhost:8080 --token "$A2SV_AGENT_TOKEN" --once
```

---

## 🤖 CI/CD Security Gates & GitHub Action

### Exit codes 🚦

| Code | Meaning |
|---:|---|
| `0` | Scan completed; no findings (or no *new/escalated* findings with `--baseline`) ≥ `--fail-on` |
| `1` | Findings (or baseline regressions) at or above `--fail-on` threshold |
| `2` | CLI usage error, invalid config, unknown plugin, or unacknowledged scope/CIDR violation |
| `3` | Scan interrupted (`Ctrl+C` flushes partial reports first) **or all targets unreachable/failed** — **enabled by default** (`fail_on_incomplete = true`); opt out with `--no-fail-on-incomplete` |

### Official composite GitHub Action 🐙

```yaml
name: tls-gate
on: [pull_request]

permissions:
  contents: read
  security-events: write   # required for SARIF upload

jobs:
  a2sv:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run A2SV TLS security gate
        id: a2sv
        uses: mrdineshpathro-dot/a2sv/deploy@v2.0.0   # inside monorepo: ./deploy
        with:
          targets: "example.com,api.example.com:8443"
          profile: quick
          fail-on: high
          baseline: .github/a2sv-baseline.json        # optional: fail only on regressions
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.a2sv.outputs.sarif }}
```

Outputs: `sarif`, `json`, `grade-summary`. Markdown summary is appended automatically to `$GITHUB_STEP_SUMMARY`.

### GitLab CI / Jenkins / Azure DevOps 🦊

```yaml
# .gitlab-ci.yml
tls_scan:
  image: python:3.12-slim
  script:
    - pip install a2sv
    - a2sv scan example.com --profile quick --fail-on high --no-store
        -o gl-sast.sarif --format sarif -o junit.xml --format junit -o report.json
  artifacts:
    when: always
    reports:
      junit: junit.xml
    paths: [gl-sast.sarif, report.json]
```

---

## 🧰 CLI Reference & v1.6 Compatibility

### Subcommands 📟

| Command | Description |
|---|---|
| `a2sv scan [TARGETS]…` | Scan endpoints (also the default when passing legacy flags without a subcommand) |
| `a2sv diff BASELINE CURRENT` | Compare two JSON reports (`--format console\|json`, `-o diff.json`, `--fail-on`) |
| `a2sv plugins [--format table\|json]` | List 37 built-in + loaded third-party plugins |
| `a2sv profiles` | Show built-in scan profiles |
| `a2sv remediate [--report R] [--server nginx]` | Prioritized fix plan from a report + hardened server config (auto-detects stack from `Server` header) |
| `a2sv cbom REPORT.json [-o cbom.json]` | Convert an existing JSON report into CycloneDX 1.6 CBOM |
| `a2sv history [--db PATH] [--limit N]` | List stored scans |
| `a2sv inventory [--expiring-days 30]` | Cross-scan certificate inventory expiring within N days |
| `a2sv schedule NAME -t HOST [--every-minutes 1440]` | Register a recurring monitoring schedule (run by `a2sv serve`) |
| `a2sv serve [--host 0.0.0.0] [--port 8080]` | Run API + Web Command Center |
| `a2sv agent --server URL --token TOK` | Run distributed scan agent |
| `a2sv self-update [--apply] [--sha256 HEX]` | Check/apply SHA-256-verified release wheel (safe; never touches git worktree) |
| `a2sv update-db --url URL [--out .a2sv/cve_feed.json] [--sha256 HEX]` | Refresh offline CVE/EPSS/KEV JSON enrichment feed |
| `a2sv --install-completion` | Install bash/zsh/fish/PowerShell shell completions |

### v1.6 → v2.0 flag mapping 🔁

| v1.6 (Python 2) | v2.0 | Notes |
|---|---|---|
| `python a2sv.py -t example.com` | `a2sv -t example.com` / `a2sv scan example.com` | Auto-forwarded to `scan` |
| `-tf targets.txt` | `--targetfile` / `-tf` | Supports txt/csv/json/Nmap XML or `-` |
| `-p :8443` | `-p 8443` / `--ports 443,8443` | Leading `:` accepted |
| `-m heart` | `-m heart` / `--include heartbleed` | `heart, ccs, poodle, freak, logjam, drown, crime, anonymous` aliases kept |
| `-d y` / `-d n` | `-d y` / `-d n` / `--quiet` | Show/hide console output |
| `-u` | `-u` / `a2sv self-update` | Checks signed/SHA-256 release wheel; **never** runs `git reset --hard` |
| `-v` / `-h` | `-v`, `--version`, `-h`, `--help` | Version & help |
| `anonymous` / `crime` results | `anonymous` / `crime` | v1.6 inverted boolean bugs fixed |
| DROWN hardcoded `www.etisalat.eg` | Dynamic target SNI | Fixed |

---

## 🐍 Python SDK & Custom Plugins

### Async SDK 🐍

```python
import asyncio
from a2sv.config import ScanConfig
from a2sv.engine.scanner import Scanner
from a2sv.models import Target
from a2sv.plugins import select_plugins
from a2sv.reporters import render_report

async def main() -> None:
    cfg = ScanConfig(profile="quick", concurrency=20, timeout=5.0)
    async with Scanner(cfg, plugins=select_plugins(cfg), persist=False) as scanner:
        report = await scanner.scan([
            Target(host="example.com", port=443),
            Target(host="10.0.0.5", port=443, sni="internal.example.com"),
        ])
    print(report.summary.grade_distribution)
    print(render_report(report, "md"))

asyncio.run(main())
```

### Third-party plugin (`--plugin-dir ./my_checks` or `a2sv.plugins` entry point) 🧩

```python
from a2sv.models import Finding, Severity, Status
from a2sv.plugins import CheckPlugin, ScanContext, register

@register
class CorpMinTLS13Policy(CheckPlugin):
    id = "corp_tls13_floor"
    title = "Corp Policy: TLS 1.3 Minimum"
    category = "posture"
    passive = True
    default_severity = Severity.MEDIUM
    tags = ("corp", "compliance")

    async def check(self, ctx: ScanContext) -> list[Finding]:
        if "TLS 1.3" in ctx.result.tls_versions:
            return [ctx.make_finding(self, Status.NOT_VULNERABLE, "TLS 1.3 supported")]
        return [ctx.make_finding(self, Status.VULNERABLE, "TLS 1.3 required by corp policy")]
```

```bash
a2sv scan example.com --plugin-dir ./my_checks --include corp_tls13_floor
```

---

## 🧬 Isolated Vulnerable TLS Lab

`deploy/lab/` runs **19 deterministic TLS/SMTP endpoints** + an HTTP health/catalog service (`:8000`) on an
`internal: true` Docker network with **no published host ports**. Fresh ephemeral certificates (good, expired,
wrong-hostname, RSA-1024) are generated at startup as non-root UID `10002` — no static private keys in Git.

```bash
docker compose -f deploy/docker-compose.yml --profile lab up --build
# Then in the dashboard (http://localhost:8080) or CLI on lab-net, scan:
#   lab:8443 (Heartbleed+)   lab:9443 (Heartbleed-)   lab:8444/9444 (CCS +/-)
#   lab:8445 (POODLE)        lab:8446 (FREAK/Logjam/SWEET32/Anon)  lab:8447 (DROWN + key reuse)
#   lab:8448 (Modern TLS1.3+HSTS)  lab:8449..8451 (expired/wrong-host/RSA-1024)
#   lab:8452/8453 (ROBOT +/-)      lab:8454..8457 (Ticketbleed/Reneg/TLS1.3-sentinel/Raccoon)
#   lab:2525 (SMTP STARTTLS, --starttls smtp)
```

Full port matrix & standalone usage: [`deploy/lab/README.md`](deploy/lab/README.md).

---

## 🏗️ Architecture

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ Entrypoints:  a2sv CLI (Typer) · a2sv.py v1.6 shim · FastAPI · Agent · SDK│
└───────────────────────────────────┬───────────────────────────────────────┘
                                    ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Resolver & Scope Guard                                                    │
│ URL/CIDR/IPv6/Nmap/K8s/AWS/crt.sh/Shodan → allow/deny CIDRs + max_targets │
└───────────────────────────────────┬───────────────────────────────────────┘
                                    ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Async Scanner (semaphore + global/per-host token buckets + retry backoff) │
│  ├─ STARTTLS state machines (11 protocols) + HTTP CONNECT / SOCKS5        │
│  └─ Transport Engine                                                      │
│       ├─ Raw TLS/DTLS wire builder (SSLv2, SSLv3, TLS1.0–1.3, GmTLS, PQC) │
│       ├─ TLS 1.2 full handshake client (ROBOT / RSA / DHE oracles)        │
│       └─ asyncio OpenSSL modern handshake + chain/OCSP/ALPN capture       │
└───────────────────────────────────┬───────────────────────────────────────┘
                                    ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ 37 CheckPlugins → Evidence + Confidence → Cross-host SPKI correlation     │
│  → CVSS 3.1/4.0 + EPSS/KEV → Grade + Compliance + Remediation             │
└──────┬────────────────────┬───────────────────────┬───────────────────────┘
       ▼                    ▼                       ▼
 Fernet SQLite Store   13 Reporters + CBOM     Alerts / SIEM / Tickets / WS
 + Baseline Diff       + Evidence Bundle
```

---

## 🛡️ Safety & Scope Guard

- 🛑 **CIDR/range scans require `--acknowledge-scope`** (exit `2` otherwise) and honor `--allow-cidr` / `--deny-cidr`. `--no-private` blocks RFC1918/loopback/link-local/multicast targets.
- 🚦 **`--max-targets` (default `4096`)** circuit breaker prevents accidental `/8` expansions.
- 🐢 **Rate limits**: `--concurrency` (default `50`), `--rate` (global handshakes/sec), `--per-host-rate`.
- 🧨 **Aggressive probes are opt-in** (`--aggressive`): `tls_poodle`, `reneg_dos`, `ticketbleed`, `openssl_state`.
- 🕵️ **Secret redaction**: Heartbleed/Ticketbleed memory bytes are hashed/truncated in reports and excluded from evidence bundles; private keys are never logged.
- 🔐 **Encrypted store**: Fernet (`AES-128-CBC + HMAC-SHA256`) encrypts both stored report blobs and index-table fields.
- ♻️ **Safe updater**: verifies PyPI/GitHub release SHA-256 digests before installing — never modifies your git checkout.

---

## ✅ Testing & Quality

```bash
pip install -e ".[dev,server]"
ruff check src tests a2sv.py deploy/lab/lab_server.py
mypy src/a2sv/models.py src/a2sv/scoring src/a2sv/transport
pytest --cov=a2sv --cov-report=term-missing
python -m compileall -q src a2sv.py
python -m build && twine check dist/*
```

- **99 automated tests** (77% statement coverage) run in ~12s without internet access.
- Deterministic raw-wire oracle servers for strong **and** uniform/patched responses (0 false negatives across legacy & extended vulns, negative assertions on every patched control).
- End-to-end test booting `deploy/lab/lab_server.py` and validating all 19 TLS/SMTP endpoints in one batch scan.
- Real Uvicorn round-trip for distributed agent claim → scan → HMAC-signed submit → encrypted SQLite → WebSocket replay.
- RS256 OIDC JWT verification, RBAC 401/403 matrices, PDF/HTML/SARIF exports, CLI exit codes `0/1/2/3`, `a2sv.py` subprocess shim, and clean-venv wheel smoke tests in CI across Python 3.10–3.13.

---

## 🤝 Contributing & License

1. Read [`ROADMAP.md`](ROADMAP.md) for design decisions and accuracy SLOs.
2. Create a feature branch, add a plugin or fix **with both positive and negative tests**.
3. Ensure Ruff, mypy, and pytest pass before opening a PR against `main`.

Released under the [MIT License](LICENSE). Originally created by **hahwul**; v2.0 modernization maintained by **Dinesh Pathro** ([@mrdineshpathro](https://github.com/mrdineshpathro)) and the A2SV contributors.

---

## 👤 Maintainer & Support

A2SV v2.0 is built and maintained by **Dinesh Pathro**. Follow development, connect, or fuel future TLS/PQC research & plugins:

<div align="center">

| 🐙 GitHub | 📸 Instagram | ☕ Buy Me a Coffee |
|:---:|:---:|:---:|
| [**@mrdineshpathro**](https://github.com/mrdineshpathro) | [**@mr_dineshpatro**](https://www.instagram.com/mr_dineshpatro) | [**buymeacoffee.com/mrdineshpathro**](https://buymeacoffee.com/mrdineshpathro) |
| Projects, issues & contributions | Updates & behind the scenes | Support ongoing development 💛 |

<a href="https://buymeacoffee.com/mrdineshpathro"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black" alt="Buy Me a Coffee" /></a>
<a href="https://github.com/mrdineshpathro"><img src="https://img.shields.io/badge/Follow%20on%20GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="Follow on GitHub" /></a>
<a href="https://www.instagram.com/mr_dineshpatro"><img src="https://img.shields.io/badge/Follow%20on%20Instagram-E4405F?style=for-the-badge&logo=instagram&logoColor=white" alt="Follow on Instagram" /></a>

**🔐 Stay encrypted. Stay compliant. Stay quantum-ready. 🚀**

</div>
