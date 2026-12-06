# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
RUN python -m venv /opt/a2sv
ENV PATH="/opt/a2sv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
ARG EXTRAS=server
RUN pip install --upgrade pip hatchling && \
    if [ -n "$EXTRAS" ]; then pip install ".[${EXTRAS}]"; else pip install .; fi

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="A2SV" \
      org.opencontainers.image.description="Auto Scanning to SSL/TLS Vulnerability — async TLS, PKI, PQC & compliance platform" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.source="https://github.com/mrdineshpathro-dot/a2sv" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/a2sv/bin:$PATH" \
    A2SV_DB_DIR=/data

RUN groupadd --gid 10001 a2sv && \
    useradd --uid 10001 --gid a2sv --create-home --shell /usr/sbin/nologin a2sv && \
    mkdir -p /data && chown a2sv:a2sv /data

COPY --from=builder /opt/a2sv /opt/a2sv

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["a2sv"]
CMD ["--help"]
