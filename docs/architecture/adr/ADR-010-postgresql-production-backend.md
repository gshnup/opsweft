# ADR-010: PostgreSQL Production Persistence Backend Alongside SQLite Local Demo

- **Status:** Accepted (`2026-12-10`)
- **Context:** OpsWeft previously relied exclusively on SQLite in `WAL` mode (`SQLiteStore`). While SQLite `WAL` with `BEGIN IMMEDIATE` provides solid local durability and single-container simplicity for the Docker Compose demo (`Recreate` rollout strategy over a `ReadWriteOnce` PVC), it restricts deployment to a single writer pod and blocks horizontal multi-replica API/worker scaling in Kubernetes.
- **Decision:** Introduce a backend-agnostic `IncidentStore` protocol (`src/incident_platform/storage/base.py`), preserve `SQLiteStore` for local development and the zero-dependency Docker Compose demo (`STORAGE_BACKEND=sqlite`), and implement `PostgresStore` (`src/incident_platform/storage/postgres.py`) backed by `psycopg` v3 and `psycopg-pool` (`STORAGE_BACKEND=postgres`, `DATABASE_URL`) as the mandatory default for `APP_ENV=production` (unless explicitly overridden via `ALLOW_SQLITE_IN_PRODUCTION=true` for single-node appliance deployments).
- **Concurrency & Correctness Design:**
  - Multi-instance job claiming uses `UPDATE job_queue ... WHERE job_id = (SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING *`.
  - Linearizable hash-chained `audit_events` appends across concurrent pods serialize cleanly via `SELECT ... FROM system_state WHERE key = 'audit_chain_anchor' FOR UPDATE` inside the write transaction without blocking unrelated reads.
  - Incident deduplication races across concurrent ingress pods are handled by partial unique index `idx_active_dedup` plus nested `SAVEPOINT` `UniqueViolation` fallback to deduplication.
- **Honest Limits & Trade-offs:** HA in production requires a managed/clustered PostgreSQL service (`RDS`, `CloudNativePG`, etc.); running multiple stateless OpsWeft replicas against a single un-replicated Postgres pod improves app availability only, not database HA. Requires PostgreSQL schema compatibility (`migrations.py`).
