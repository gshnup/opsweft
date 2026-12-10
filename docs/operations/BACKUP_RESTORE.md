# OpsWeft Backup, Restore & Disaster Recovery Guide

*(See [docs/guides/backup-and-recovery.md](../guides/backup-and-recovery.md) for quick local Compose SQLite snippet reference.)*

---

## 1. Recovery Objectives (RPO / RTO)

| Deployment Profile | Target RPO | Target RTO | Mechanism |
|---|---|---|---|
| **Production PostgreSQL** (`STORAGE_BACKEND=postgres`) | `<= 24h` scheduled snapshot (or `< 5m` with managed RDS PITR) | `<= 15m` | Transactional `REPEATABLE READ` JSON.GZ snapshot + SHA-256 manifest + `incident_platform.storage.backup` restore CLI |
| **Local Compose SQLite** (`STORAGE_BACKEND=sqlite`) | On-demand / pre-upgrade snapshot | `<= 2m` | Online `sqlite3.Connection.backup()` API + SHA-256 manifest + `incident_platform.storage.backup` restore CLI |

All backups emit an adjacent `.manifest.json` storing SHA-256 digest, byte size, UTC timestamp, actor, schema migration versions, and audit hash-chain verification result, updating Prometheus gauges `incident_last_backup_timestamp_seconds` and `incident_last_backup_success`.

---

## 2. Creating Verified Backups

### PostgreSQL Production Backup
```bash
python -m incident_platform.storage.backup backup \
  --backend postgres \
  --database-url "$DATABASE_URL" \
  --backup-dir /backups
```

### SQLite Local Backup
```bash
python -m incident_platform.storage.backup backup \
  --backend sqlite \
  --sqlite-path ./data/incident_platform.db \
  --backup-dir ./backups
```

### On-Demand Admin API Backup
```bash
curl -sS -X POST https://<opsweft-host>/api/v1/system/backup \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Every backup validates `verify_audit_chain()` **before** finishing and records a `BACKUP_COMPLETED` event inside `system_state` and `audit_events`.

---

## 3. Restoring & Verifying After Failure

**Always pause worker Pods or stop the application writers before executing a destructive database restore** so in-flight writes do not interleave with restoration.

```bash
# 1. Scale down OpsWeft Deployment during restore (Kubernetes production)
kubectl -n incident-platform scale deployment/opsweft-incident-platform --replicas=0

# 2. Restore PostgreSQL snapshot with strict SHA-256 digest verification
python -m incident_platform.storage.backup restore \
  --backend postgres \
  --database-url "$DATABASE_URL" \
  --backup-file /backups/opsweft_postgres_<STAMP>.json.gz \
  --expected-sha256 "<SHA256_FROM_MANIFEST>"

# 3. Or restore SQLite WAL database cleanly
python -m incident_platform.storage.backup restore \
  --backend sqlite \
  --sqlite-path ./data/incident_platform.db \
  --backup-file ./backups/opsweft_sqlite_<STAMP>.db \
  --expected-sha256 "<SHA256_FROM_MANIFEST>"

# 4. Scale application back up and verify health + cryptographic chain
kubectl -n incident-platform scale deployment/opsweft-incident-platform --replicas=2
curl -fsS https://<opsweft-host>/readyz
```

The restore tool automatically:
1. Recomputes SHA-256 of the backup artifact and aborts before touching the target DB if `--expected-sha256` (or the `.manifest.json` hash) fails to match.
2. Applies ordered schema migrations (`001`..`002`), truncates/replaces tables in parent-to-child FK order inside a single transaction, and resets PostgreSQL `BIGSERIAL`/`SERIAL` sequences (`setval()`).
3. Verifies `check_health() == True` and `verify_audit_chain() == True` post-restore, failing closed if the restored SHA-256 audit hash-chain has any break.

---

## 4. Exercised Drill Evidence

Full CLI backup-to-restore drills (create incident + backup -> verify SHA-256 manifest -> `TRUNCATE` / delete DB -> restore -> validate `healthy=true` & `audit_chain_valid=true`) and pytest regression coverage (`tests/unit/test_production_security_and_durability.py` and `tests/integration/test_postgres_and_migrations.py`) were executed against both live SQLite and live `postgres:16-alpine` containers during verification.
