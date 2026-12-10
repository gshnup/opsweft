"""Secure, environment-driven platform configuration."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    SQLITE_DB_PATH: Path = Path("./data/incident_platform.db")
    METRIC_PROFILES_PATH: Path = Path("./config/metric_profiles.yaml")

    # Authentication (scoped bearer tokens)
    WEBHOOK_AUTH_TOKEN: SecretStr = SecretStr("")
    OPERATOR_TOKENS_JSON: SecretStr = SecretStr("{}")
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

    # Trusted Operator Token Map (parsed at load)
    operator_tokens_map: dict[str, str] = Field(default_factory=dict, exclude=True)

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
        if raw_ops:
            try:
                loaded = json.loads(raw_ops)
            except json.JSONDecodeError as exc:
                raise ValueError("OPERATOR_TOKENS_JSON must be valid JSON") from exc
            if not isinstance(loaded, dict):
                raise ValueError("OPERATOR_TOKENS_JSON must map token -> principal")
            for tok, principal in loaded.items():
                if (
                    isinstance(tok, str)
                    and isinstance(principal, str)
                    and tok.strip()
                    and principal.strip()
                    and not tok.startswith("replace-with-")
                ):
                    parsed_ops[tok.strip()] = principal.strip()
        self.operator_tokens_map = parsed_ops

        if self.APP_ENV == "production" and not self.WEBHOOK_AUTH_TOKEN.get_secret_value():
            raise ValueError("WEBHOOK_AUTH_TOKEN is mandatory when APP_ENV=production")
        if self.APP_ENV == "production" and not self.operator_tokens_map:
            raise ValueError("OPERATOR_TOKENS_JSON is mandatory when APP_ENV=production")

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

    def resolve_operator_principal(self, token: str) -> str | None:
        """Constant-time token lookup returning server-side authenticated principal."""
        import hmac

        candidate = token.strip()
        if not candidate:
            return None
        matched_principal: str | None = None
        for expected_tok, principal in self.operator_tokens_map.items():
            if hmac.compare_digest(candidate, expected_tok):
                matched_principal = principal
        return matched_principal


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
