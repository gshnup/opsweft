"""Secure, environment-driven platform configuration."""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from incident_platform.schemas import parse_timestamp_safe
from incident_platform.security import (
    AuthenticatedPrincipal,
    OperatorRole,
    OperatorTokenRecord,
    derive_token_id,
    is_record_expired,
    parse_trusted_networks,
    verify_token_secret,
)


class Settings(BaseSettings):
    """Typed application settings loaded from environment variables and optional `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # Core Server & Storage
    APP_ENV: Literal["development", "test", "production"] = "development"
    APP_HOST: str = "0.0.0.0"  # noqa: S104
    APP_PORT: int = 8000
    LOG_LEVEL: str = "INFO"
    STORAGE_BACKEND: Literal["sqlite", "postgres"] = "sqlite"
    ALLOW_SQLITE_IN_PRODUCTION: bool = False
    SQLITE_DB_PATH: Path = Path("./data/incident_platform.db")
    DATABASE_URL: SecretStr = SecretStr("")
    POSTGRES_POOL_MIN: int = Field(default=2, ge=1, le=50)
    POSTGRES_POOL_MAX: int = Field(default=10, ge=1, le=100)
    POSTGRES_CONNECT_TIMEOUT_SECONDS: int = Field(default=5, ge=1, le=60)
    METRIC_PROFILES_PATH: Path = Path("./config/metric_profiles.yaml")
    BACKUP_DIR: Path = Path("./data/backups")
    RETENTION_SWEEP_INTERVAL_SECONDS: int = Field(default=3600, ge=0, le=86400)

    # Authentication, RBAC, Proxy & Transport Security
    WEBHOOK_AUTH_TOKEN: SecretStr = SecretStr("")
    OPERATOR_TOKENS_JSON: SecretStr = SecretStr("{}")
    TRUSTED_PROXIES: str = "127.0.0.1/32,::1/128"
    CORS_ALLOWED_ORIGINS: str = ""
    ENABLE_HSTS: bool = False
    ENABLE_TEST_ENDPOINT: bool = False
    RATE_LIMIT_PER_MINUTE: int = 60
    MAX_WEBHOOK_BYTES: int = 262_144

    # Observability Endpoints
    PROMETHEUS_URL: str = "http://localhost:9090"
    LOKI_URL: str = "http://localhost:3100"
    PROMETHEUS_TIMEOUT_SECONDS: float = 5.0
    LOKI_TIMEOUT_SECONDS: float = 5.0

    # AI Investigation
    LLM_PROVIDER: Literal["ollama", "mock", "disabled"] = "ollama"
    OLLAMA_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "mistral:7b"
    OLLAMA_TIMEOUT_SECONDS: float = Field(default=60.0, gt=0.0, le=1800.0)

    # Notifications (Slack)
    SLACK_ENABLED: bool = False
    SLACK_WEBHOOK_URL: SecretStr = SecretStr("")
    SLACK_TIMEOUT_SECONDS: float = 10.0

    # Correlation & Retention
    CORRELATION_WINDOW_SECONDS: int = 300
    INCIDENT_RETENTION_DAYS: int = 30
    AUDIT_RETENTION_DAYS: int = 90

    # Durable Worker & Job Queue
    WORKER_POLL_INTERVAL_SECONDS: float = 0.25
    WORKER_LEASE_SECONDS: int = Field(default=180, ge=15, le=3600)
    JOB_MAX_ATTEMPTS: int = 3
    INVESTIGATION_CONCURRENCY: int = 2

    # Safety & Remediation Controls
    DRY_RUN: bool = True
    AUTO_REMEDIATE: bool = False
    COOLDOWN_SECONDS: int = 300
    MAX_RETRIES_PER_WINDOW: int = 2
    RETRY_WINDOW_SECONDS: int = 1800
    CIRCUIT_BREAKER_THRESHOLD: int = 3
    APPROVAL_TTL_SECONDS: int = 900

    # Ansible Execution
    ANSIBLE_INVENTORY_PATH: Path = Path("./infra/vagrant/ansible/inventory.ini")
    ANSIBLE_PLAYBOOK_DIR: Path = Path("./src/incident_platform/remediation/playbooks")
    ANSIBLE_TIMEOUT_SECONDS: int = 90

    # Verification Loop
    VERIFICATION_STABILIZATION_SECONDS: int = 10
    VERIFICATION_POLL_INTERVAL_SECONDS: int = 10
    VERIFICATION_TIMEOUT_SECONDS: int = 60
    VERIFICATION_REQUIRED_CONSECUTIVE_PASSES: int = 2

    # Experimental Shadow DQN
    DQN_MODE: Literal["disabled", "shadow"] = "disabled"
    AIOPS_MODEL_PATH: Path = Path("./ml/models/aiops_dqn_v2.pt")
    AIOPS_TRUSTED_MODEL_SHA256: str = ""

    # Parsed runtime auth & network metadata (excluded from model dumps)
    operator_tokens_map: dict[str, str] = Field(default_factory=dict, exclude=True)
    operator_token_records: list[OperatorTokenRecord] = Field(default_factory=list, exclude=True)
    trusted_proxy_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = Field(
        default_factory=list, exclude=True
    )
    cors_origins_list: list[str] = Field(default_factory=list, exclude=True)

    @field_validator("WEBHOOK_AUTH_TOKEN")
    @classmethod
    def _reject_placeholder_webhook_token(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if raw.startswith("replace-with-"):
            return SecretStr("")
        return SecretStr(raw)

    @model_validator(mode="after")
    def _validate_security_invariants(self) -> Settings:
        raw_ops = self.OPERATOR_TOKENS_JSON.get_secret_value().strip()
        parsed_ops: dict[str, str] = {}
        records: list[OperatorTokenRecord] = []
        if raw_ops:
            try:
                loaded = json.loads(raw_ops)
            except json.JSONDecodeError as exc:
                raise ValueError("OPERATOR_TOKENS_JSON must be valid JSON") from exc
            if not isinstance(loaded, dict):
                raise ValueError("OPERATOR_TOKENS_JSON must map token_or_hash -> principal_or_spec")
            for tok, meta in loaded.items():
                if not isinstance(tok, str):
                    continue
                tok_clean = tok.strip()
                if not tok_clean or tok_clean.startswith("replace-with-"):
                    continue
                if isinstance(meta, str):
                    principal = meta.strip()
                    if not principal:
                        continue
                    role: OperatorRole = "operator"
                    exp_dt = None
                    tok_id = derive_token_id(tok_clean)
                elif isinstance(meta, dict):
                    principal = str(meta.get("principal", "")).strip()
                    if not principal:
                        continue
                    raw_role = str(meta.get("role", "operator")).strip().lower()
                    if raw_role not in ("viewer", "operator", "admin"):
                        raise ValueError(f"Unsupported operator role: {raw_role}")
                    role = raw_role  # type: ignore[assignment]
                    raw_exp = meta.get("expires_at")
                    exp_dt = None
                    if raw_exp:
                        parsed_dt, malformed = parse_timestamp_safe(str(raw_exp))
                        if malformed:
                            raise ValueError(f"Invalid token expires_at timestamp: {raw_exp}")
                        exp_dt = parsed_dt
                    tok_id = str(meta.get("token_id") or derive_token_id(tok_clean)).strip()
                else:
                    continue
                parsed_ops[tok_clean] = principal
                records.append(
                    OperatorTokenRecord(
                        token_id=tok_id,
                        token_spec=tok_clean,
                        principal=principal,
                        role=role,
                        expires_at=exp_dt,
                    )
                )

        self.operator_tokens_map = parsed_ops
        self.operator_token_records = records
        self.trusted_proxy_networks = parse_trusted_networks(self.TRUSTED_PROXIES)
        self.cors_origins_list = [
            o.strip().rstrip("/") for o in self.CORS_ALLOWED_ORIGINS.split(",") if o.strip()
        ]
        if self.POSTGRES_POOL_MIN > self.POSTGRES_POOL_MAX:
            raise ValueError("POSTGRES_POOL_MIN cannot exceed POSTGRES_POOL_MAX")

        if self.STORAGE_BACKEND == "postgres" and not self.DATABASE_URL.get_secret_value().strip():
            raise ValueError("DATABASE_URL is mandatory when STORAGE_BACKEND=postgres")

        if self.APP_ENV == "production" and not self.WEBHOOK_AUTH_TOKEN.get_secret_value():
            raise ValueError("WEBHOOK_AUTH_TOKEN is mandatory when APP_ENV=production")
        if self.APP_ENV == "production" and not self.operator_token_records:
            raise ValueError("OPERATOR_TOKENS_JSON is mandatory when APP_ENV=production")
        if (
            self.APP_ENV == "production"
            and self.STORAGE_BACKEND == "sqlite"
            and not self.ALLOW_SQLITE_IN_PRODUCTION
        ):
            raise ValueError(
                "STORAGE_BACKEND=postgres is mandatory when APP_ENV=production "
                "(set ALLOW_SQLITE_IN_PRODUCTION=true only for single-node demos)"
            )
        if self.APP_ENV == "production" and self.ENABLE_TEST_ENDPOINT:
            raise ValueError("ENABLE_TEST_ENDPOINT must remain false when APP_ENV=production")

        slack_url = self.SLACK_WEBHOOK_URL.get_secret_value().strip()
        if self.SLACK_ENABLED:
            prefix = "https://hooks.slack.com/services/"
            parts = [p for p in slack_url.removeprefix(prefix).split("/") if p]
            if (
                not slack_url
                or "YOUR/WEBHOOK/URL" in slack_url
                or "REPLACE" in slack_url.upper()
                or not slack_url.startswith(prefix)
                or len(parts) < 3
            ):
                raise ValueError(
                    "SLACK_ENABLED=true requires a valid replacement Slack Incoming Webhook URL"
                )

        return self

    @property
    def live_slack_active(self) -> bool:
        """Whether live Slack HTTP delivery is enabled and configured."""
        return bool(self.SLACK_ENABLED and self.SLACK_WEBHOOK_URL.get_secret_value().strip())

    def resolve_operator_identity(self, token: str) -> AuthenticatedPrincipal | None:
        """Constant-time token verification returning principal, role, and token_id if unexpired."""
        candidate = token.strip()
        if not candidate:
            return None
        matched: OperatorTokenRecord | None = None
        for rec in self.operator_token_records:
            if verify_token_secret(candidate, rec.token_spec):
                matched = rec
        if matched is None or is_record_expired(matched):
            return None
        return AuthenticatedPrincipal(
            principal=matched.principal,
            role=matched.role,
            token_id=matched.token_id,
        )

    def resolve_operator_principal(self, token: str) -> str | None:
        """Backward-compatible helper returning principal string or None."""
        ident = self.resolve_operator_identity(token)
        return ident.principal if ident else None

    def verify_webhook_token(self, token: str) -> bool:
        """Verify webhook bearer credential (plaintext, sha256$, or pbkdf2_sha256$)."""
        expected = self.WEBHOOK_AUTH_TOKEN.get_secret_value()
        return verify_token_secret(token, expected)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
