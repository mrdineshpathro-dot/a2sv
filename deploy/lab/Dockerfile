# syntax=docker/dockerfile:1
# Build from the REPOSITORY ROOT:
#   docker build -f deploy/lab/Dockerfile -t a2sv-lab:2.0.0 .
FROM python:3.12-slim

LABEL org.opencontainers.image.title="A2SV Vulnerable TLS Lab" \
      org.opencontainers.image.description="Intentionally vulnerable deterministic TLS/PKI endpoints — ISOLATED NETWORK ONLY" \
      org.opencontainers.image.version="2.0.0"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LAB_BIND=0.0.0.0 \
    LAB_CERT_DIR=/tmp/a2sv-lab-certs

WORKDIR /opt/lab
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --upgrade pip && \
    pip install --no-deps . && \
    pip install "cryptography>=41.0" && \
    groupadd --gid 10002 lab && \
    useradd --uid 10002 --gid lab --no-create-home --shell /usr/sbin/nologin lab && \
    mkdir -p /tmp/a2sv-lab-certs && chown 10002:10002 /tmp/a2sv-lab-certs

COPY deploy/lab/lab_server.py /opt/lab/lab_server.py

USER 10002:10002
EXPOSE 8000 2525 8443 8444 8445 8446 8447 8448 8449 8450 8451 8452 8453 8454 8455 8456 8457 9443 9444 9445

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/')" || exit 1

ENTRYPOINT ["python", "/opt/lab/lab_server.py"]
