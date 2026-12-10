# OpsWeft Production Operations Runbook & SLOs

*(For local developer Compose commands see [runbook.md](./runbook.md). For database backup/restore drills see [BACKUP_RESTORE.md](./BACKUP_RESTORE.md).)*

---

## 1. Service Level Objectives (SLOs) & Error Budget Policy

| Indicator (SLI) | Target Objective (SLO) | Measurement Query (PromQL) | Alert Trigger |
|---|---|---|---|
| **API Availability / Readiness** | `>= 99.9%` healthy `/readyz` checks (<= 43.2m downtime / 30d) | `avg_over_time(incident_db_up[30d])` | `OpsWeftDatabaseDown` (`incident_db_up == 0` for 30s) |
| **Webhook Ingestion Latency** | `p95 < 250ms` durable ACK | `histogram_quantile(0.95, sum by (le) (rate(incident_webhook_ack_latency_seconds_bucket[5m])))` | Investigate DB pool saturation / lock wait if `> 0.5s` |
| **Queue Processing Freshness** | Pending job wait age `< 120s` under steady load | `incident_job_queue_oldest_pending_age_seconds` | `OpsWeftQueueBacklogHigh` (`> 120s` for 2m) |
| **Audit Chain Integrity** | `100%` verified hash-chain continuity | `incident_audit_chain_valid` | `OpsWeftAuditChainInvalid` (`== 0` immediately) |
| **Backup RPO Freshness** | Latest successful verified backup `<= 24h` old | `time() - incident_last_backup_timestamp_seconds` | `OpsWeftBackupStaleOrFailed` |

**Error Budget Policy:** When remaining monthly availability budget drops below `25%` or `OpsWeftCircuitBreakerOpen` triggers, keep `DRY_RUN=true` / `AUTO_REMEDIATE=false`, halt Ansible execution changes, and prioritize reliability fixes before enabling new playbooks.

---

## 2. Alert Response Playbooks

### Database Unavailable
- **Alert:** `OpsWeftDatabaseDown` (`incident_db_up == 0`) — `severity: page`
- **Impact:** `/readyz` returns HTTP `503`; incoming Alertmanager webhooks fail closed with `503` (triggering Alertmanager retry); worker claims pause cleanly.
- **Triage & Mitigation:**
  1. Inspect API pod logs for connection pool errors (`psycopg.OperationalError`) or SQLite filesystem mount errors.
  2. Check PostgreSQL StatefulSet / RDS availability and disk capacity (`kubectl -n incident-platform get pods,pvc` or RDS console).
  3. Confirm NetworkPolicy egress permits TCP `5432` between API pods and PostgreSQL.
  4. Verify recovery when `GET /readyz` returns `200` and `"db_ok": true`.

### Audit Chain Integrity
- **Alert:** `OpsWeftAuditChainInvalid` (`incident_audit_chain_valid == 0`) — `severity: page`
- **Impact:** Tamper-evident hash chain mismatch detected in `audit_events`. Possible unauthorized direct SQL modification, interrupted manual restore, or corruption.
- **Triage & Mitigation:**
  1. Preserve database read-only forensic snapshot immediately (`python -m incident_platform.storage.backup backup ...`).
  2. Run `GET /api/v1/system/audit-verify` (with `viewer`/`operator`/`admin` token) and inspect database access audit logs.
  3. Do not reset or truncate `audit_events`; escalate to Security/Platform Engineering. If corrupted by a partial disk restore, re-restore from a SHA-256 verified backup archive ([BACKUP_RESTORE.md](./BACKUP_RESTORE.md)).

### Circuit Breaker Open
- **Alert:** `OpsWeftCircuitBreakerOpen` (`incident_circuit_breaker_open == 1`) — `severity: critical`
- **Impact:** Deterministic safety policy blocks all new remediation executions (`BLOCK_CIRCUIT_BREAKER_OPEN`) until reset by an authorized `operator`/`admin`.
- **Triage & Mitigation:**
  1. List recent escalated/failed incidents (`GET /api/v1/incidents?limit=20`).
  2. Verify target host/service health manually (SSH connectivity, nginx/systemd status, Prometheus/Blackbox probe state).
  3. After confirming target root cause is fixed, reset breaker using an authenticated `operator` or `admin` Bearer token:
     ```bash
     curl -sS -X POST -H "Authorization: Bearer $OP_TOKEN" \
       https://<opsweft-host>/api/v1/system/circuit-breaker/reset
     ```

### Worker Queue Backlog
- **Alert:** `OpsWeftQueueBacklogHigh` (`incident_job_queue_oldest_pending_age_seconds > 120`) — `severity: warning`
- **Impact:** Incident investigations or verifications delayed behind queue backlog or slow upstream Ollama inference.
- **Triage & Mitigation:**
  1. Check Prometheus metric `incident_job_queue_depth` by `status` and `incident_worker_heartbeat_timestamp_seconds`.
  2. Check `incident_dependency_up{dependency="ollama"}` and `incident_dependency_latency_seconds` — on CPU hosts Ollama inference (`mistral:7b`) can occupy workers; confirm `OLLAMA_TIMEOUT_SECONDS` is appropriately bounded (`<= 60s` or scaled API/worker replicas backed by external Multi-AZ PostgreSQL).
  3. Scale Deployment replicas (`kubectl -n incident-platform scale deployment/opsweft-incident-platform --replicas=3`) when using PostgreSQL (`FOR UPDATE SKIP LOCKED` distributes queue items lock-free).

### Dead-Letter Queue
- **Alert:** `OpsWeftDeadLetterJobs` (`incident_job_queue_depth{status="DEAD_LETTER"} > 0`) — `severity: warning`
- **Impact:** An `INVESTIGATE`/`VERIFY` job exhausted `JOB_MAX_ATTEMPTS`, or an in-flight `EXECUTE` worker crashed/released its lease (never retried automatically for safety). Associated incident is `ESCALATED`.
- **Triage & Mitigation:**
  1. Inspect escalated incidents and `executions` history (`GET /api/v1/incidents/<id>`).
  2. Never manually re-queue an `EXECUTE` job without first confirming live target host state via SSH/Prometheus.
  3. Trigger manual remediation or fresh alert re-evaluation once host state is confirmed clean.

### Dependency Outage
- **Alert:** `OpsWeftDependencyUnavailable` (`incident_dependency_up{dependency=~"prometheus|database"} == 0`) — `severity: warning`
- **Impact:** If Prometheus/Blackbox telemetry is unreachable (`CollectionStatus.UNAVAILABLE`), deterministic policy fails closed (`BLOCK_UNKNOWN_TELEMETRY_*`) and suppresses all automated remediation.
- **Triage & Mitigation:**
  1. Verify Prometheus (`/api/v1/status/runtimeinfo`) and Loki (`/ready`) reachability and DNS resolution (`kube-dns`) from inside the OpsWeft namespace.
  2. Confirm `NetworkPolicy` egress allows TCP `9090` (Prometheus) and `3100` (Loki) to the monitoring namespace.

---

## 3. Token Revocation, Retention Pruning & Operational Endpoints

All administrative actions are logged in `audit_events` with the server-resolved actor identity:

```bash
# Revoke a compromised operator/admin token immediately (admin role required)
curl -sS -X POST https://<opsweft-host>/api/v1/system/tokens/revoke \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"raw_token": "<COMPROMISED_RAW_TOKEN>", "reason": "Suspected operator workstation compromise"}'

# Trigger immediate retention pruning (removes completed/dead-letter jobs, revoked expired tokens, resolved non-audit telemetry past retention window)
curl -sS -X POST https://<opsweft-host>/api/v1/system/retention/prune \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Trigger on-demand verified online database backup & verify chain integrity
curl -sS -X POST https://<opsweft-host>/api/v1/system/backup \
  -H "Authorization: Bearer $ADMIN_TOKEN"
curl -sS https://<opsweft-host>/api/v1/system/audit-verify \
  -H "Authorization: Bearer $VIEWER_OR_OP_TOKEN"
```

---

## 4. Log & Metric Cardinality Guardrails

- **Bounded Prometheus Labels:** Every OpsWeft metric uses strictly bounded enums/low-cardinality labels (`status`, `severity`, `service`, `action`, `mode`, `outcome`, `dependency`). Dynamic `incident_id`, host IPs, or arbitrary alert labels are **excluded** from Prometheus time-series labels (they live in PostgreSQL/SQLite and structured JSON logs).
- **Loki Log Retention:** `infra/loki/loki-config.yaml` configures `limits_config.retention_period: 168h` (7 days) with `compactor.retention_enabled: true`.
- **Sensitive Data Redaction:** `SecretRedactionFilter` redacts Bearer headers, `sha256$`/`pbkdf2_sha256$` hashes, Slack webhook URLs, and Postgres credentials (`postgresql://...`) across structured JSON logs before emission.
