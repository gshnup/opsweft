# Multi-stage, non-root runtime image for OpsWeft (package: incident_platform)
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml requirements-runtime.lock ./

ENV PIP_DEFAULT_TIMEOUT=180 \
    PIP_RETRIES=15

RUN python -m venv /opt/venv

RUN --mount=type=cache,target=/root/.cache/pip \
    /opt/venv/bin/pip install --upgrade "pip>=26.3" "setuptools>=83.0.0" wheel \
    && /opt/venv/bin/pip install --no-deps -r requirements-runtime.lock

COPY README.md ./
COPY src ./src

RUN /opt/venv/bin/pip install --no-cache-dir --no-build-isolation --no-deps .


FROM python:3.12-slim AS runtime

ARG INSTALL_ANSIBLE=false

ENV PIP_DEFAULT_TIMEOUT=180 \
    PIP_RETRIES=15

RUN --mount=type=cache,target=/root/.cache/pip \
    apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip install --upgrade "pip>=26.3" "setuptools>=83.0.0" \
    && useradd --create-home --uid 10001 appuser

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
RUN if [ "$INSTALL_ANSIBLE" = "true" ]; then \
        /opt/venv/bin/pip install --no-cache-dir "ansible-core>=2.17,<2.19"; \
    fi \
    && /opt/venv/bin/pip uninstall -y pip setuptools wheel \
    && python -m pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python*/ensurepip \
        /usr/local/lib/python*/site-packages/pip* \
        /usr/local/lib/python*/site-packages/setuptools* \
        /usr/local/lib/python*/site-packages/wheel* \
        /opt/venv/lib/python*/site-packages/pip* \
        /opt/venv/lib/python*/site-packages/setuptools* \
        /opt/venv/lib/python*/site-packages/wheel*

COPY --chown=root:root config ./config
COPY --chown=root:root ml/models ./ml/models
COPY --chown=root:root src/incident_platform/remediation/playbooks ./src/incident_platform/remediation/playbooks

RUN mkdir -p /data /backups /home/appuser/.ansible/tmp /home/appuser/.ssh \
    && chown -R appuser:appuser /data /backups /home/appuser/.ansible /home/appuser/.ssh \
    && chmod 0700 /home/appuser/.ssh \
    && chmod 0444 /app/ml/models/*.pt 2>/dev/null || true

ENV PATH="/opt/venv/bin:$PATH" \
    HOME="/home/appuser" \
    ANSIBLE_LOCAL_TEMP="/home/appuser/.ansible/tmp" \
    PYTHONUNBUFFERED=1 \
    SQLITE_DB_PATH="/data/incident_platform.db" \
    BACKUP_DIR="/backups"

LABEL org.opencontainers.image.title="OpsWeft" \
      org.opencontainers.image.description="OpsWeft — Incident Intelligence & Verified Remediation Platform" \
      org.opencontainers.image.source="https://github.com/gshnup/opsweft" \
      org.opencontainers.image.licenses="MIT"

USER appuser
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

CMD ["uvicorn", "incident_platform.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "30"]
