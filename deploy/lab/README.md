# A2SV Isolated Vulnerable TLS Lab

> **DANGER — INTENTIONALLY VULNERABLE.** These endpoints emulate real TLS/PKI vulnerabilities
> (Heartbleed memory disclosure, SSLv2 DROWN, SSLv3 POODLE, EXPORT FREAK, 512-bit Logjam,
> Bleichenbacher/ROBOT oracles, early CCS injection, insecure renegotiation, weak keys, expired certs).
> **Never publish these ports to a host interface or the internet.**
> `deploy/docker-compose.yml` attaches the lab exclusively to `lab-net` (`internal: true`, no `ports:` mapping).

## Quick start

```bash
# From the repository root — starts API + isolated lab on an internal-only network
docker compose -f deploy/docker-compose.yml --profile lab up --build

# Or build & run standalone (bind nothing to host ports):
docker build -f deploy/lab/Dockerfile -t a2sv-lab:2.0.0 .
docker network create --internal a2sv-lab-net
docker run -d --rm --name a2sv-lab --network a2sv-lab-net a2sv-lab:2.0.0

# Scan from another container on the same internal network:
docker run --rm --network a2sv-lab-net a2sv:2.0.0 scan \
  lab:8443 lab:8444 lab:8445 lab:8446 lab:8447 lab:8448 \
  --no-sni --timeout 4 -o - --format md
```

From the A2SV Web Dashboard (`http://localhost:8080`), submit targets such as
`lab:8443,lab:8444,lab:8445,lab:8446,lab:8447,lab:8448` (check **No SNI** for scripted emulators).

For local development without Docker (`LAB_BIND=127.0.0.1`):

```bash
pip install -e .
python deploy/lab/lab_server.py
```

## Endpoint catalog

Certificates and keys are generated **ephemerally at startup** inside `/tmp/a2sv-lab-certs`
(non-root UID `10002`); no static private keys exist in the repository.

| Port | Endpoint | Expected A2SV result |
|---:|---|---|
| `8000` | HTTP health + JSON catalog | `GET /` → `{"status":"ok","endpoints":{...}}` |
| `8443` | Heartbleed (vulnerable) | `heartbleed` **VULNERABLE** (canary memory leak) |
| `9443` | Heartbleed (patched) | `heartbleed` **NOT_VULNERABLE** (unexpected_message alert) |
| `8444` | Early ChangeCipherSpec (vulnerable) | `ccs` **VULNERABLE** |
| `9444` | Early ChangeCipherSpec (patched) | `ccs` **NOT_VULNERABLE** |
| `8445` | SSLv3 + CBC | `poodle` **VULNERABLE** |
| `8446` | EXPORT-512 / DHE-512 / 3DES / ADH / DEFLATE | `freak`, `logjam`, `sweet32`, `anonymous`, `crime` **VULNERABLE** |
| `8447` | SSLv2 SERVER-HELLO (shares key with 8446) | `drown` **VULNERABLE** + cross-host `key_reuse` |
| `8448` | Real OpenSSL TLS 1.2/1.3 HTTPS + HSTS | Modern control (only lab self-signed `chain` trust) |
| `8449` | Expired certificate (real TLS) | `expiry` **VULNERABLE** |
| `8450` | Wrong-hostname SAN/CN (real TLS) | `hostname` **VULNERABLE** |
| `8451` | RSA-1024 key (real TLS, SECLEVEL=0) | `weak_keys` **VULNERABLE** |
| `8452` | ROBOT strong PKCS#1 v1.5 oracle | `robot` **VULNERABLE** |
| `8453` | ROBOT uniform rejection | `robot` **NOT_VULNERABLE** |
| `8454` | F5 Ticketbleed (16-byte SID → 32 bytes) | `ticketbleed` **VULNERABLE** |
| `8455` | Missing secure-renegotiation ext | `renegotiation` **VULNERABLE** |
| `8456` | TLS 1.3 missing `DOWNGRD` sentinel + 0-RTT | `tls13` **VULNERABLE** |
| `8457` | Static reused DH `Ys` across handshakes | `raccoon` **VULNERABLE** |
| `9445` | Patched scripted TLS 1.2 control | Legacy checks **NOT_VULNERABLE** |
| `2525` | SMTP `STARTTLS` (TLS 1.0+ enabled) | STARTTLS upgrade + `protocols` **VULNERABLE** (TLS 1.0/1.1) |

Scripted wire emulators intentionally complete only the first server handshake flight
(`ServerHello … ServerHelloDone`); scan them with `--no-sni` and treat `chain`/`hostname`
warnings on ephemeral lab certs as expected. Use `8448`–`8451` and `2525` for full
real-OpenSSL handshake, PKI, and STARTTLS validation.

## Automated verification

`pytest tests/test_lab_server.py` boots `lab_server.py` in-process on loopback and asserts
every vulnerable port triggers its expected finding while patched controls stay negative.
