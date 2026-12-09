# OpsWeft Backup, Recovery & Circuit Breaker Runbook

*(See [docs/operations/runbook.md](../operations/runbook.md) for the consolidated operational command reference.)*

## 1. Consistent Online SQLite Backup

Because SQLite runs in `WAL` mode, copying raw `.db` files without checkpointing `.db-wal` can lose committed state. Use `SQLiteStore.backup_to(dest_path)` (which invokes `sqlite3.Connection.backup()` online cleanly) or run:

```bash
python -c "from pathlib import Path; from incident_platform.storage.sqlite import SQLiteStore; s=SQLiteStore(Path('./data/incident_platform.db')); s.initialize(); s.backup_to(Path('./data/backup_incident_platform.db')); s.close()"
```

Validate integrity of the snapshot + audit chain:

```bash
python -c "from pathlib import Path; from incident_platform.storage.sqlite import SQLiteStore; s=SQLiteStore(Path('./data/backup_incident_platform.db')); s.initialize(); assert s.check_health(); assert s.verify_audit_chain(); print('Backup healthy & audit hash-chain verified'); s.close()"
```

## 2. Worker Crash & Abandoned Lease Behavior

- **Read/Analysis Jobs (`INVESTIGATE`, `VERIFY`):** When a worker dies past `lease_expires_at`, the survivor pool resets expired leases up to `JOB_MAX_ATTEMPTS` with exponential backoff, then transitions exhausted jobs to `DEAD_LETTER`.
- **Side-Effecting Remediation (`EXECUTE`):** Enforced with `max_attempts=1`. If an `EXECUTE` lease expires before completion, recovery marks the job `DEAD_LETTER` and escalates the incident rather than retrying an unknown host restart automatically. Inspect the target host state manually before triggering any replacement approval.

## 3. Resetting the Global Circuit Breaker

After `CIRCUIT_BREAKER_THRESHOLD` consecutive execution/verification failures, `incident_circuit_breaker_open` becomes `1` (`GET /readyz` reports `"circuit_breaker_open": true`). All new automated or approval-driven executions remain blocked until an authenticated operator inspects the failure root causes and resets the breaker:

```bash
curl -X POST \
  -H "Authorization: Bearer <YOUR_OPERATOR_TOKEN>" \
  http://localhost:8000/api/v1/system/circuit-breaker/reset
```

The reset principal and timestamp are permanently recorded in the SHA-256 hash-chained `audit_events` table.
