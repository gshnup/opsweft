"""Consistent online backup, SHA-256 verification, and tested restore helpers."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from incident_platform.config import Settings, get_settings
from incident_platform.storage.base import (
    IncidentStore,
    compute_audit_hash,
    to_iso,
    utc_now,
)
from incident_platform.storage.factory import create_store
from incident_platform.storage.migrations import MIGRATIONS, apply_postgres_migrations
from incident_platform.storage.postgres import PostgresStore
from incident_platform.storage.sqlite import SQLiteStore

# Insertion/restoration order respecting foreign-key parent -> child dependencies
_BACKUP_TABLES: tuple[str, ...] = (
    "system_state",
    "revoked_tokens",
    "incidents",
    "alert_events",
    "telemetry_snapshots",
    "diagnoses",
    "remediation_decisions",
    "approvals",
    "remediation_executions",
    "verification_results",
    "audit_events",
    "job_queue",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class BackupArtifact:
    backend: str
    artifact_path: Path
    manifest_path: Path
    sha256: str
    size_bytes: int
    audit_chain_valid: bool


def create_sqlite_backup(
    store: SQLiteStore, dest_path: Path, actor: str = "backup_cli"
) -> BackupArtifact:
    """Create an online consistent SQLite backup with SHA-256 manifest."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if not store.check_health() or not store.verify_audit_chain():
        store.record_backup_status(False, str(dest_path), actor, {"reason": "precheck_failed"})
        raise RuntimeError("Source SQLite health or audit-chain check failed before backup")

    store.backup_to(dest_path)
    verify_store = SQLiteStore(dest_path, max_attempts=store.max_attempts)
    verify_store.initialize()
    try:
        healthy = verify_store.check_health()
        chain_ok = verify_store.verify_audit_chain()
    finally:
        verify_store.close()

    if not healthy or not chain_ok:
        store.record_backup_status(
            False, str(dest_path), actor, {"reason": "snapshot_verify_failed"}
        )
        raise RuntimeError("SQLite backup verification failed after snapshot")

    digest = _sha256_file(dest_path)
    size_bytes = dest_path.stat().st_size
    manifest_path = dest_path.with_suffix(dest_path.suffix + ".manifest.json")
    manifest = {
        "product": "OpsWeft",
        "backend": "sqlite",
        "created_at": to_iso(utc_now()),
        "artifact": dest_path.name,
        "sha256": digest,
        "size_bytes": size_bytes,
        "schema_version": MIGRATIONS[-1].version,
        "audit_chain_valid": True,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    store.record_backup_status(
        True,
        str(dest_path),
        actor,
        {"sha256": digest, "size_bytes": size_bytes, "manifest": str(manifest_path)},
    )
    return BackupArtifact(
        backend="sqlite",
        artifact_path=dest_path,
        manifest_path=manifest_path,
        sha256=digest,
        size_bytes=size_bytes,
        audit_chain_valid=True,
    )


def _resolve_expected_digest(backup_path: Path, expected_sha256: str | None) -> str | None:
    manifest_path = backup_path.with_suffix(backup_path.suffix + ".manifest.json")
    if expected_sha256 is not None:
        clean = expected_sha256.strip().lower()
        if not clean:
            raise ValueError("Expected SHA-256 checksum must not be empty")
        return clean
    if manifest_path.exists():
        digest = (
            str(json.loads(manifest_path.read_text(encoding="utf-8")).get("sha256", ""))
            .strip()
            .lower()
        )
        if not digest:
            raise ValueError(f"Backup manifest missing valid sha256 checksum: {manifest_path}")
        return digest
    return None


def _verify_snapshot_audit_chain(tables: dict[str, list[dict[str, Any]]]) -> bool:
    anchor_val = "0" * 64
    for row in tables.get("system_state", []):
        if row.get("key") == "audit_chain_anchor":
            anchor_val = str(json.loads(str(row.get("value_json", "{}"))).get("hash", "0" * 64))
            break
    expected_prev = anchor_val
    audit_rows = sorted(tables.get("audit_events", []), key=lambda r: int(r.get("id", 0)))
    for row in audit_rows:
        if str(row.get("prev_event_hash")) != expected_prev:
            return False
        details = json.loads(str(row.get("details_json", "{}")))
        computed = compute_audit_hash(
            row.get("incident_id"),
            str(row.get("event_type", "")),
            str(row.get("actor", "")),
            row.get("from_state"),
            row.get("to_state"),
            details,
            str(row.get("created_at", "")),
            expected_prev,
        )
        if computed != str(row.get("event_hash")):
            return False
        expected_prev = str(row.get("event_hash"))
    return True


def restore_sqlite_backup(
    backup_path: Path,
    target_db_path: Path,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify SHA-256 and audit chain on staging copy before atomically replacing target DB."""
    if not backup_path.exists():
        raise FileNotFoundError(f"SQLite backup file not found: {backup_path}")
    resolved_sha = _resolve_expected_digest(backup_path, expected_sha256)
    actual_sha = _sha256_file(backup_path)
    if resolved_sha and actual_sha != resolved_sha:
        raise ValueError(f"Backup SHA-256 mismatch: expected={resolved_sha} actual={actual_sha}")

    import sqlite3

    target_db_path.parent.mkdir(parents=True, exist_ok=True)
    staging_path = target_db_path.with_name(f"{target_db_path.name}.restoring")
    for p in (staging_path, Path(f"{staging_path}-wal"), Path(f"{staging_path}-shm")):
        if p.exists():
            p.unlink()

    try:
        src_conn = sqlite3.connect(str(backup_path), timeout=5.0)
        dest_conn = sqlite3.connect(str(staging_path), timeout=5.0)
        try:
            src_conn.backup(dest_conn)
        finally:
            dest_conn.close()
            src_conn.close()

        restored = SQLiteStore(staging_path)
        restored.initialize()
        try:
            ok = restored.check_health()
            chain_ok = restored.verify_audit_chain()
            counts = restored.get_incident_status_counts()
        finally:
            restored.close()
        if not ok or not chain_ok:
            raise RuntimeError("Restored SQLite backup failed health or audit-chain verification")

        # Clean staging & target WAL/SHM sidecars before atomic replacement
        for sidecar in (
            Path(f"{staging_path}-wal"),
            Path(f"{staging_path}-shm"),
            Path(f"{target_db_path}-wal"),
            Path(f"{target_db_path}-shm"),
        ):
            if sidecar.exists():
                sidecar.unlink()
        os.replace(staging_path, target_db_path)
    except Exception:
        for p in (staging_path, Path(f"{staging_path}-wal"), Path(f"{staging_path}-shm")):
            if p.exists():
                p.unlink()
        raise

    return {
        "healthy": ok,
        "audit_chain_valid": chain_ok,
        "sha256": actual_sha,
        "incident_counts": counts,
    }


def create_postgres_backup(
    store: PostgresStore,
    dest_path: Path,
    actor: str = "backup_cli",
) -> BackupArtifact:
    """Export a consistent REPEATABLE READ PostgreSQL snapshot as gzip JSON + SHA-256 manifest."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if not store.check_health() or not store.verify_audit_chain():
        store.record_backup_status(False, str(dest_path), actor, {"reason": "precheck_failed"})
        raise RuntimeError("Source PostgreSQL health or audit-chain check failed before backup")

    snapshot: dict[str, Any] = {
        "product": "OpsWeft",
        "backend": "postgres",
        "schema_version": MIGRATIONS[-1].version,
        "exported_at": to_iso(utc_now()),
        "tables": {},
    }
    import psycopg
    from psycopg import sql as pg_sql

    with store.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
        # Use explicit transaction at REPEATABLE READ so all tables reflect one atomic point in time
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        for table in _BACKUP_TABLES:
            if table in ("alert_events", "telemetry_snapshots", "audit_events"):
                q = pg_sql.SQL("SELECT * FROM {} ORDER BY id ASC").format(pg_sql.Identifier(table))
            else:
                q = pg_sql.SQL("SELECT * FROM {}").format(pg_sql.Identifier(table))
            cur.execute(q)
            snapshot["tables"][table] = [dict(r) for r in cur.fetchall()]

    raw_bytes = json.dumps(snapshot, sort_keys=True, default=str).encode("utf-8")
    with gzip.open(dest_path, "wb") as gz:
        gz.write(raw_bytes)

    digest = _sha256_file(dest_path)
    size_bytes = dest_path.stat().st_size
    manifest_path = dest_path.with_suffix(dest_path.suffix + ".manifest.json")
    manifest = {
        "product": "OpsWeft",
        "backend": "postgres",
        "created_at": snapshot["exported_at"],
        "artifact": dest_path.name,
        "sha256": digest,
        "size_bytes": size_bytes,
        "schema_version": MIGRATIONS[-1].version,
        "row_counts": {k: len(v) for k, v in snapshot["tables"].items()},
        "audit_chain_valid": True,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    try:
        store.record_backup_status(
            True,
            str(dest_path),
            actor,
            {"sha256": digest, "size_bytes": size_bytes, "manifest": str(manifest_path)},
        )
    except psycopg.Error:
        raise
    return BackupArtifact(
        backend="postgres",
        artifact_path=dest_path,
        manifest_path=manifest_path,
        sha256=digest,
        size_bytes=size_bytes,
        audit_chain_valid=True,
    )


def restore_postgres_backup(
    backup_path: Path,
    target_dsn: str,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify SHA-256 and audit chain BEFORE truncating/restoring PostgreSQL snapshot."""
    if not backup_path.exists():
        raise FileNotFoundError(f"PostgreSQL backup file not found: {backup_path}")
    resolved_sha = _resolve_expected_digest(backup_path, expected_sha256)
    actual_sha = _sha256_file(backup_path)
    if resolved_sha and actual_sha != resolved_sha:
        raise ValueError(f"Backup SHA-256 mismatch: expected={resolved_sha} actual={actual_sha}")

    with gzip.open(backup_path, "rb") as gz:
        snapshot = json.loads(gz.read().decode("utf-8"))
    tables: dict[str, list[dict[str, Any]]] = snapshot.get("tables", {})
    if not _verify_snapshot_audit_chain(tables):
        raise ValueError("Backup snapshot failed pre-restore SHA-256 audit hash-chain validation")

    import psycopg
    from psycopg import sql as pg_sql

    with psycopg.connect(target_dsn, autocommit=True) as conn, conn.transaction():
        apply_postgres_migrations(conn)
        with conn.cursor() as cur:
            trunc_targets = pg_sql.SQL(", ").join(
                pg_sql.Identifier(t) for t in reversed(_BACKUP_TABLES)
            )
            cur.execute(pg_sql.SQL("TRUNCATE {} RESTART IDENTITY CASCADE").format(trunc_targets))
            for table in _BACKUP_TABLES:
                rows = tables.get(table, [])
                if not rows:
                    continue
                cols = list(rows[0].keys())
                insert_q = pg_sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    pg_sql.Identifier(table),
                    pg_sql.SQL(", ").join(pg_sql.Identifier(c) for c in cols),
                    pg_sql.SQL(", ").join(pg_sql.Placeholder() * len(cols)),
                )
                cur.executemany(insert_q, [tuple(r.get(c) for c in cols) for r in rows])
                if table in ("alert_events", "telemetry_snapshots", "audit_events"):
                    cur.execute(
                        pg_sql.SQL(
                            "SELECT setval(pg_get_serial_sequence({}, 'id'), "
                            "COALESCE((SELECT MAX(id) FROM {}), 1), "
                            "EXISTS(SELECT 1 FROM {}))"
                        ).format(
                            pg_sql.Literal(table),
                            pg_sql.Identifier(table),
                            pg_sql.Identifier(table),
                        )
                    )

    restored = PostgresStore(target_dsn)
    restored.initialize()
    try:
        ok = restored.check_health()
        chain_ok = restored.verify_audit_chain()
        counts = restored.get_incident_status_counts()
    finally:
        restored.close()
    if not ok or not chain_ok:
        raise RuntimeError("Restored PostgreSQL database failed health or audit-chain verification")
    return {
        "healthy": ok,
        "audit_chain_valid": chain_ok,
        "sha256": actual_sha,
        "incident_counts": counts,
    }


def create_backup_for_store(
    settings: Settings, store: IncidentStore, actor: str = "backup_cli"
) -> BackupArtifact:
    """Create a timestamped verified backup matching the configured store backend."""
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    if isinstance(store, PostgresStore):
        dest = settings.BACKUP_DIR / f"opsweft_postgres_{stamp}.json.gz"
        return create_postgres_backup(store, dest, actor=actor)
    if isinstance(store, SQLiteStore):
        dest = settings.BACKUP_DIR / f"opsweft_sqlite_{stamp}.db"
        return create_sqlite_backup(store, dest, actor=actor)
    raise TypeError(f"Unsupported store backend for backup: {type(store).__name__}")


def _cli() -> int:
    parser = argparse.ArgumentParser(description="OpsWeft backup & restore CLI")
    parser.add_argument("action", choices=["backup", "restore"])
    parser.add_argument("--backend", choices=["sqlite", "postgres"], default=None)
    parser.add_argument("--sqlite-path", type=Path, default=None)
    parser.add_argument("--database-url", type=str, default=None)
    parser.add_argument("--backup-file", type=Path, default=None)
    parser.add_argument("--backup-dir", type=Path, default=None)
    parser.add_argument("--expected-sha256", type=str, default=None)
    args = parser.parse_args()

    cfg = get_settings()
    if args.backend:
        cfg = cfg.model_copy(update={"STORAGE_BACKEND": args.backend})
    if args.sqlite_path:
        cfg = cfg.model_copy(update={"SQLITE_DB_PATH": args.sqlite_path})
    if args.database_url:
        cfg = cfg.model_copy(update={"DATABASE_URL": SecretStr(args.database_url)})
    if args.backup_dir:
        cfg = cfg.model_copy(update={"BACKUP_DIR": args.backup_dir})

    if args.action == "backup":
        store = create_store(cfg)
        store.initialize()
        try:
            art = create_backup_for_store(cfg, store, actor="cli")
            print(
                json.dumps(
                    {
                        "backend": art.backend,
                        "artifact_path": str(art.artifact_path),
                        "manifest_path": str(art.manifest_path),
                        "sha256": art.sha256,
                        "size_bytes": art.size_bytes,
                        "audit_chain_valid": art.audit_chain_valid,
                    }
                )
            )
        finally:
            store.close()
        return 0

    if not args.backup_file:
        raise SystemExit("--backup-file is required for restore")
    backend = args.backend or cfg.STORAGE_BACKEND
    if backend == "sqlite":
        res = restore_sqlite_backup(
            args.backup_file, args.sqlite_path or cfg.SQLITE_DB_PATH, args.expected_sha256
        )
    else:
        dsn = args.database_url or cfg.DATABASE_URL.get_secret_value()
        res = restore_postgres_backup(args.backup_file, dsn, args.expected_sha256)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
