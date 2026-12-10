"""Versioned forward/rollback schema migration engine for SQLite and PostgreSQL."""

from __future__ import annotations

import argparse
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from incident_platform.config import get_settings
from incident_platform.storage.base import to_iso, utc_now


@dataclass(frozen=True)
class MigrationSpec:
    version: str
    description: str
    sqlite_up: tuple[str, ...]
    sqlite_down: tuple[str, ...]
    postgres_up: tuple[str, ...]
    postgres_down: tuple[str, ...]


MIGRATIONS: tuple[MigrationSpec, ...] = (
    MigrationSpec(
        version="001",
        description="Initial core incident, telemetry, approval, queue, and audit schema",
        sqlite_up=(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                dedup_key TEXT NOT NULL,
                alertname TEXT NOT NULL,
                service TEXT NOT NULL,
                instance TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                opened_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT
            )
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_active_dedup
            ON incidents(dedup_key)
            WHERE status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_service_instance
            ON incidents(service, instance, status)
            """,
            """
            CREATE TABLE IF NOT EXISTS alert_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                labels_json TEXT NOT NULL,
                annotations_json TEXT NOT NULL,
                starts_at TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS telemetry_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                prom_status TEXT NOT NULL,
                loki_status TEXT NOT NULL,
                metrics_json TEXT NOT NULL,
                logs_json TEXT NOT NULL,
                peak_error_rate REAL,
                error_log_count INTEGER NOT NULL,
                collected_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS diagnoses (
                diagnosis_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                provider_status TEXT NOT NULL,
                model_name TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                confidence TEXT NOT NULL,
                evidence_grounded INTEGER NOT NULL,
                confirmed_evidence_json TEXT NOT NULL,
                unavailable_signals_json TEXT NOT NULL,
                suggested_fix TEXT NOT NULL,
                latency_seconds REAL NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS remediation_decisions (
                decision_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                policy_action TEXT NOT NULL,
                execution_mode TEXT NOT NULL,
                target_host TEXT,
                playbook TEXT,
                dqn_shadow_json TEXT,
                reason TEXT NOT NULL,
                blocked_by_safety INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL
                    REFERENCES remediation_decisions(decision_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                requested_action TEXT NOT NULL,
                target_host TEXT NOT NULL,
                approval_nonce TEXT NOT NULL,
                decided_by_principal TEXT,
                client_ip TEXT,
                comment TEXT,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decided_at TEXT
            )
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_active_approval_per_decision
            ON approvals(decision_id)
            WHERE status = 'PENDING_APPROVAL'
            """,
            """
            CREATE TABLE IF NOT EXISTS remediation_executions (
                execution_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                decision_id TEXT NOT NULL
                    REFERENCES remediation_decisions(decision_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                adapter TEXT NOT NULL,
                playbook TEXT NOT NULL,
                target_host TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                return_code INTEGER,
                status TEXT NOT NULL,
                duration_seconds REAL NOT NULL,
                output_excerpt TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS verification_results (
                verification_id TEXT PRIMARY KEY,
                execution_id TEXT NOT NULL
                    REFERENCES remediation_executions(execution_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                outcome TEXT NOT NULL,
                consecutive_passes INTEGER NOT NULL,
                final_probe_state_json TEXT NOT NULL,
                reason TEXT NOT NULL,
                verified_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT,
                prev_event_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS job_queue (
                job_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                job_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                last_error TEXT,
                worker_lease_id TEXT,
                lease_expires_at TEXT,
                available_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_job_queue_status_avail
            ON job_queue(status, available_at)
            """,
            """
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
        ),
        sqlite_down=(
            "DROP TABLE IF EXISTS job_queue",
            "DROP TABLE IF EXISTS audit_events",
            "DROP TABLE IF EXISTS verification_results",
            "DROP TABLE IF EXISTS remediation_executions",
            "DROP TABLE IF EXISTS approvals",
            "DROP TABLE IF EXISTS remediation_decisions",
            "DROP TABLE IF EXISTS diagnoses",
            "DROP TABLE IF EXISTS telemetry_snapshots",
            "DROP TABLE IF EXISTS alert_events",
            "DROP TABLE IF EXISTS incidents",
            "DROP TABLE IF EXISTS system_state",
        ),
        postgres_up=(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                dedup_key TEXT NOT NULL,
                alertname TEXT NOT NULL,
                service TEXT NOT NULL,
                instance TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                opened_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT
            )
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_active_dedup
            ON incidents(dedup_key)
            WHERE status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_service_instance
            ON incidents(service, instance, status)
            """,
            """
            CREATE TABLE IF NOT EXISTS alert_events (
                id BIGSERIAL PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                labels_json TEXT NOT NULL,
                annotations_json TEXT NOT NULL,
                starts_at TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS telemetry_snapshots (
                id BIGSERIAL PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                prom_status TEXT NOT NULL,
                loki_status TEXT NOT NULL,
                metrics_json TEXT NOT NULL,
                logs_json TEXT NOT NULL,
                peak_error_rate DOUBLE PRECISION,
                error_log_count INTEGER NOT NULL,
                collected_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS diagnoses (
                diagnosis_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                provider_status TEXT NOT NULL,
                model_name TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                confidence TEXT NOT NULL,
                evidence_grounded INTEGER NOT NULL,
                confirmed_evidence_json TEXT NOT NULL,
                unavailable_signals_json TEXT NOT NULL,
                suggested_fix TEXT NOT NULL,
                latency_seconds DOUBLE PRECISION NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS remediation_decisions (
                decision_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                policy_action TEXT NOT NULL,
                execution_mode TEXT NOT NULL,
                target_host TEXT,
                playbook TEXT,
                dqn_shadow_json TEXT,
                reason TEXT NOT NULL,
                blocked_by_safety INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL
                    REFERENCES remediation_decisions(decision_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                requested_action TEXT NOT NULL,
                target_host TEXT NOT NULL,
                approval_nonce TEXT NOT NULL,
                decided_by_principal TEXT,
                client_ip TEXT,
                comment TEXT,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decided_at TEXT
            )
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_active_approval_per_decision
            ON approvals(decision_id)
            WHERE status = 'PENDING_APPROVAL'
            """,
            """
            CREATE TABLE IF NOT EXISTS remediation_executions (
                execution_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                decision_id TEXT NOT NULL
                    REFERENCES remediation_decisions(decision_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                adapter TEXT NOT NULL,
                playbook TEXT NOT NULL,
                target_host TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                return_code INTEGER,
                status TEXT NOT NULL,
                duration_seconds DOUBLE PRECISION NOT NULL,
                output_excerpt TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS verification_results (
                verification_id TEXT PRIMARY KEY,
                execution_id TEXT NOT NULL
                    REFERENCES remediation_executions(execution_id) ON DELETE CASCADE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                outcome TEXT NOT NULL,
                consecutive_passes INTEGER NOT NULL,
                final_probe_state_json TEXT NOT NULL,
                reason TEXT NOT NULL,
                verified_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id BIGSERIAL PRIMARY KEY,
                incident_id TEXT,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT,
                prev_event_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS job_queue (
                job_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                job_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                last_error TEXT,
                worker_lease_id TEXT,
                lease_expires_at TEXT,
                available_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_job_queue_status_avail
            ON job_queue(status, available_at)
            """,
            """
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
        ),
        postgres_down=(
            "DROP TABLE IF EXISTS job_queue CASCADE",
            "DROP TABLE IF EXISTS audit_events CASCADE",
            "DROP TABLE IF EXISTS verification_results CASCADE",
            "DROP TABLE IF EXISTS remediation_executions CASCADE",
            "DROP TABLE IF EXISTS approvals CASCADE",
            "DROP TABLE IF EXISTS remediation_decisions CASCADE",
            "DROP TABLE IF EXISTS diagnoses CASCADE",
            "DROP TABLE IF EXISTS telemetry_snapshots CASCADE",
            "DROP TABLE IF EXISTS alert_events CASCADE",
            "DROP TABLE IF EXISTS incidents CASCADE",
            "DROP TABLE IF EXISTS system_state CASCADE",
        ),
    ),
    MigrationSpec(
        version="002",
        description="Add approval context hash, token revocation table, and pruning indexes",
        sqlite_up=(
            "ALTER TABLE approvals ADD COLUMN context_hash TEXT",
            """
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                token_id TEXT PRIMARY KEY,
                principal TEXT NOT NULL,
                revoked_by TEXT NOT NULL,
                reason TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
            ON audit_events(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen
            ON incidents(status, last_seen_at)
            """,
        ),
        sqlite_down=(
            "DROP INDEX IF EXISTS idx_incidents_status_last_seen",
            "DROP INDEX IF EXISTS idx_audit_events_created_at",
            "DROP TABLE IF EXISTS revoked_tokens",
            "ALTER TABLE approvals DROP COLUMN context_hash",
        ),
        postgres_up=(
            "ALTER TABLE approvals ADD COLUMN IF NOT EXISTS context_hash TEXT",
            """
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                token_id TEXT PRIMARY KEY,
                principal TEXT NOT NULL,
                revoked_by TEXT NOT NULL,
                reason TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
            ON audit_events(created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen
            ON incidents(status, last_seen_at)
            """,
        ),
        postgres_down=(
            "DROP INDEX IF EXISTS idx_incidents_status_last_seen",
            "DROP INDEX IF EXISTS idx_audit_events_created_at",
            "DROP TABLE IF EXISTS revoked_tokens",
            "ALTER TABLE approvals DROP COLUMN IF EXISTS context_hash",
        ),
    ),
)

MIGRATION_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
"""


def _sqlite_column_exists(conn: sqlite3.Connection, table: str, col: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(str(r[1]) == col for r in rows)


def apply_sqlite_migrations(conn: sqlite3.Connection) -> list[str]:
    """Apply pending schema migrations idempotently to an open SQLite connection."""
    conn.execute(MIGRATION_TABLE_SQL)
    applied = {
        str(r[0])
        for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    }
    newly_applied: list[str] = []
    now_iso = to_iso(utc_now())
    for spec in MIGRATIONS:
        if spec.version in applied:
            continue
        for stmt in spec.sqlite_up:
            clean = stmt.strip()
            if (
                spec.version == "002"
                and clean.startswith("ALTER TABLE approvals ADD COLUMN context_hash")
                and _sqlite_column_exists(conn, "approvals", "context_hash")
            ):
                continue
            conn.execute(clean)
        conn.execute(
            "INSERT INTO schema_migrations(version, description, applied_at) VALUES (?, ?, ?)",
            (spec.version, spec.description, now_iso),
        )
        newly_applied.append(spec.version)
    return newly_applied


def rollback_sqlite_migration(conn: sqlite3.Connection, target_version: str) -> list[str]:
    """Roll back SQLite migrations down to `target_version` (exclusive)."""
    conn.execute(MIGRATION_TABLE_SQL)
    applied = {
        str(r[0])
        for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    }
    rolled_back: list[str] = []
    for spec in reversed(MIGRATIONS):
        if spec.version <= target_version or spec.version not in applied:
            continue
        for stmt in spec.sqlite_down:
            clean = stmt.strip()
            if (
                spec.version == "002"
                and clean.startswith("ALTER TABLE approvals DROP COLUMN context_hash")
                and not _sqlite_column_exists(conn, "approvals", "context_hash")
            ):
                continue
            conn.execute(clean)
        conn.execute("DELETE FROM schema_migrations WHERE version = ?", (spec.version,))
        rolled_back.append(spec.version)
    return rolled_back


def _row_version(row: Any) -> str:
    return str(row["version"]) if isinstance(row, dict) else str(row[0])


def apply_postgres_migrations(conn: Any) -> list[str]:
    """Apply pending schema migrations idempotently to a psycopg connection."""
    with conn.cursor() as cur:
        cur.execute(MIGRATION_TABLE_SQL)
        cur.execute("SELECT version FROM schema_migrations ORDER BY version")
        applied = {_row_version(r) for r in cur.fetchall()}
        newly_applied: list[str] = []
        now_iso = to_iso(utc_now())
        for spec in MIGRATIONS:
            if spec.version in applied:
                continue
            for stmt in spec.postgres_up:
                cur.execute(stmt.strip())
            cur.execute(
                "INSERT INTO schema_migrations(version, description, applied_at) "
                "VALUES (%s, %s, %s)",
                (spec.version, spec.description, now_iso),
            )
            newly_applied.append(spec.version)
    return newly_applied


def rollback_postgres_migration(conn: Any, target_version: str) -> list[str]:
    """Roll back PostgreSQL migrations down to `target_version` (exclusive)."""
    with conn.cursor() as cur:
        cur.execute(MIGRATION_TABLE_SQL)
        cur.execute("SELECT version FROM schema_migrations ORDER BY version")
        applied = {_row_version(r) for r in cur.fetchall()}
        rolled_back: list[str] = []
        for spec in reversed(MIGRATIONS):
            if spec.version <= target_version or spec.version not in applied:
                continue
            for stmt in spec.postgres_down:
                cur.execute(stmt.strip())
            cur.execute("DELETE FROM schema_migrations WHERE version = %s", (spec.version,))
            rolled_back.append(spec.version)
    return rolled_back


def get_sqlite_applied_migrations(conn: sqlite3.Connection) -> list[str]:
    conn.execute(MIGRATION_TABLE_SQL)
    return [
        str(r[0])
        for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    ]


def get_postgres_applied_migrations(conn: Any) -> list[str]:
    with conn.cursor() as cur:
        cur.execute(MIGRATION_TABLE_SQL)
        cur.execute("SELECT version FROM schema_migrations ORDER BY version")
        return [_row_version(r) for r in cur.fetchall()]


def _cli() -> int:
    parser = argparse.ArgumentParser(description="OpsWeft schema migration manager")
    parser.add_argument("action", choices=["status", "migrate", "rollback"])
    parser.add_argument("--backend", choices=["sqlite", "postgres"], default=None)
    parser.add_argument("--sqlite-path", type=Path, default=None)
    parser.add_argument("--database-url", type=str, default=None)
    parser.add_argument("--target", type=str, default="001")
    args = parser.parse_args()

    cfg = get_settings()
    backend = args.backend or cfg.STORAGE_BACKEND
    if backend == "sqlite":
        db_path = args.sqlite_path or cfg.SQLITE_DB_PATH
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
        try:
            if args.action == "status":
                print(
                    json.dumps(
                        {"backend": "sqlite", "applied": get_sqlite_applied_migrations(conn)}
                    )
                )
            elif args.action == "migrate":
                conn.execute("BEGIN IMMEDIATE;")
                applied = apply_sqlite_migrations(conn)
                conn.execute("COMMIT;")
                print(json.dumps({"backend": "sqlite", "applied_now": applied}))
            else:
                conn.execute("BEGIN IMMEDIATE;")
                rolled = rollback_sqlite_migration(conn, args.target)
                conn.execute("COMMIT;")
                print(json.dumps({"backend": "sqlite", "rolled_back": rolled}))
        finally:
            conn.close()
        return 0

    import psycopg

    dsn = args.database_url or cfg.DATABASE_URL.get_secret_value()
    with psycopg.connect(dsn) as pg_conn:
        if args.action == "status":
            print(
                json.dumps(
                    {"backend": "postgres", "applied": get_postgres_applied_migrations(pg_conn)}
                )
            )
        elif args.action == "migrate":
            with pg_conn.transaction():
                applied = apply_postgres_migrations(pg_conn)
            print(json.dumps({"backend": "postgres", "applied_now": applied}))
        else:
            with pg_conn.transaction():
                rolled = rollback_postgres_migration(pg_conn, args.target)
            print(json.dumps({"backend": "postgres", "rolled_back": rolled}))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
