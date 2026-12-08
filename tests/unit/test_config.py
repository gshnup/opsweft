"""Unit tests for Stage 0 configuration and credential safety invariants."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from incident_platform.config import Settings


def test_default_settings_disable_live_slack_and_dqn_and_force_dry_run() -> None:
    settings = Settings(_env_file=None)
    assert settings.DRY_RUN is True
    assert settings.AUTO_REMEDIATE is False
    assert settings.SLACK_ENABLED is False
    assert settings.live_slack_active is False
    assert settings.DQN_MODE == "disabled"


def test_placeholder_tokens_are_stripped() -> None:
    settings = Settings(
        _env_file=None,
        WEBHOOK_AUTH_TOKEN="replace-with-secure-webhook-bearer-token",
        OPERATOR_TOKENS_JSON='{"replace-with-operator-token":"local-operator"}',
    )
    assert settings.WEBHOOK_AUTH_TOKEN.get_secret_value() == ""
    assert settings.operator_tokens_map == {}


def test_production_requires_webhook_auth_token() -> None:
    with pytest.raises(ValidationError, match="WEBHOOK_AUTH_TOKEN"):
        Settings(_env_file=None, APP_ENV="production", WEBHOOK_AUTH_TOKEN="")


def test_slack_enabled_requires_valid_webhook_url() -> None:
    with pytest.raises(ValidationError, match="SLACK_ENABLED=true"):
        Settings(_env_file=None, SLACK_ENABLED=True, SLACK_WEBHOOK_URL="")
    with pytest.raises(ValidationError, match="SLACK_ENABLED=true"):
        Settings(
            _env_file=None,
            SLACK_ENABLED=True,
            SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T000/B000/REPLACE_ME",
        )
    with pytest.raises(ValidationError, match="SLACK_ENABLED=true"):
        Settings(
            _env_file=None,
            SLACK_ENABLED=True,
            SLACK_WEBHOOK_URL="https://hooks.slack.com/services/only-one-part",
        )
    valid = Settings(
        _env_file=None,
        SLACK_ENABLED=True,
        SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T999/B888/AuthorizedLocalTestOnly",
    )
    assert valid.live_slack_active is True


def test_operator_principal_resolution_uses_server_mapping() -> None:
    settings = Settings(
        _env_file=None,
        OPERATOR_TOKENS_JSON='{"op-secret-1":"alice","op-secret-2":"bob"}',
    )
    assert settings.resolve_operator_principal("op-secret-1") == "alice"
    assert settings.resolve_operator_principal("wrong") is None
