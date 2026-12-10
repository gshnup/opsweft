"""Store backend factory selecting SQLite (local/demo) or PostgreSQL (production)."""

from __future__ import annotations

from incident_platform.config import Settings
from incident_platform.storage.base import IncidentStore
from incident_platform.storage.postgres import PostgresStore
from incident_platform.storage.sqlite import SQLiteStore


def create_store(settings: Settings) -> IncidentStore:
    """Instantiate configured durable storage backend."""
    if settings.STORAGE_BACKEND == "postgres":
        return PostgresStore(
            dsn=settings.DATABASE_URL.get_secret_value(),
            max_attempts=settings.JOB_MAX_ATTEMPTS,
            min_size=settings.POSTGRES_POOL_MIN,
            max_size=settings.POSTGRES_POOL_MAX,
            connect_timeout=settings.POSTGRES_CONNECT_TIMEOUT_SECONDS,
        )
    return SQLiteStore(settings.SQLITE_DB_PATH, max_attempts=settings.JOB_MAX_ATTEMPTS)
