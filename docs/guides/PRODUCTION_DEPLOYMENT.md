# OpsWeft Production Deployment Guide

This document defines the production deployment architecture, configuration contract, secret management, Kubernetes Helm deployment profile, and upgrade steps for **OpsWeft** (`incident_platform`).

> **Scope Distinction:** Local development and single-node Docker Compose demos use SQLite WAL (`infra/docker-compose.yml`). Production multi-replica Kubernetes deployments use PostgreSQL (`STORAGE_BACKEND=postgres`) and the hardened Helm profile (`infra/k8s/charts/incident-platform/values-prod.yaml`).

---

## 1. Prerequisites & Infrastructure Topology

| Component | Local Demo (`Compose`) | Production Profile (`Kubernetes / EKS`) |
|---|---|---|
| **Persistence** | SQLite WAL on bind/PV volume (`replicaCount: 1`, `Recreate`) | PostgreSQL 16+ (RDS or hardened StatefulSet) with `FOR UPDATE SKIP LOCKED` (`replicaCount >= 2`, `RollingUpdate`) |
| **Ingress / TLS** | Plain HTTP localhost (`127.0.0.1:8000`) | Ingress controller (TLS 1.2+/1.3 termination, `ENABLE_HSTS=true`, `TRUSTED_PROXIES`) |
| **Secrets** | `.env` / `.secrets/` (gitignored) | External Kubernetes Secret (`incident-platform-secrets`) encrypted via KMS envelope encryption |
| **Telemetry** | Compose Prometheus, Loki, Alloy, Blackbox, Grafana | Cluster `kube-prometheus-stack` + Loki + Grafana Alloy |
| **Remediation** | `DRY_RUN=true` default | `DRY_RUN=true` until target inventory, SSH key secret, and least-privilege `sudoers` are verified |

See architectural decisions in:
- [ADR-010: PostgreSQL Production Persistence](../architecture/adr/ADR-010-postgresql-production-backend.md)
- [ADR-011: RBAC and Hashed Token Identity](../architecture/adr/ADR-011-rbac-and-hashed-token-identity.md)
- [ADR-012: Approval Context Binding](../architecture/adr/ADR-012-approval-context-binding.md)
- [ADR-013: Kubernetes Deployment Profiles](../architecture/adr/ADR-013-kubernetes-deployment-profiles.md)

---

## 2. Fail-Closed Production Configuration Contract

When `APP_ENV=production`, `incident_platform.config.Settings` enforces strict startup validation and refuses to boot if any unsafe default is present:

- **`STORAGE_BACKEND=postgres`** is required unless `ALLOW_SQLITE_IN_PRODUCTION=true` is explicitly set (single-node overrides only).
- **`DATABASE_URL`** must be non-empty when `STORAGE_BACKEND=postgres` (recommend `?sslmode=require` or `verify-full` for managed PostgreSQL).
- **`ENABLE_TEST_ENDPOINT=false`** is enforced.
- **`WEBHOOK_AUTH_TOKEN`** and **`OPERATOR_TOKENS_JSON`** must be non-empty and free of `replace-with-*` placeholder values.
- **`TRUSTED_PROXIES`**: Comma-separated CIDRs/IPs (e.g., `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`) so `X-Forwarded-For` and `X-Forwarded-Proto` are parsed using rightmost-untrusted proxy validation. Leave empty when directly exposed to untrusted clients.
- **`CORS_ALLOWED_ORIGINS`**: Explicit JSON origin allowlist (default `[]`, deny cross-origin). Never combine wildcard origins with authenticated API endpoints.
- **`ENABLE_HSTS=true`**: Sends `Strict-Transport-Security: max-age=31536000; includeSubDomains` over TLS / verified HTTPS proxy requests.

---

## 3. Generating Hashed Credentials & RBAC Operator Identities

Never store raw static bearer tokens in production Kubernetes Secrets or environment files. Generate random tokens (`>= 32` bytes) and hash them before loading into `incident-platform-secrets`:

```bash
# 1. Generate raw tokens locally (store raw secret only in client caller / operator vault)
python -c "import secrets; print('WEBHOOK:', secrets.token_urlsafe(32))"
python -c "import secrets; print('ADMIN:', secrets.token_urlsafe(32))"

# 2. Hash webhook token with SHA-256 and operator token with salted PBKDF2-HMAC-SHA256
python -c "from incident_platform.security import hash_token_sha256, hash_token_pbkdf2; \
  print('WEBHOOK_HASH=', hash_token_sha256('<RAW_WEBHOOK>')); \
  print('ADMIN_HASH=', hash_token_pbkdf2('<RAW_ADMIN>'))"
```

Configure `OPERATOR_TOKENS_JSON` with scoped RBAC roles (`viewer`, `operator`, `admin`) and optional ISO-8601 UTC `expires_at` timestamps:

```json
{
  "pbkdf2_sha256$600000$<salt>$<hash>": {
    "principal": "secops-admin",
    "role": "admin",
    "expires_at": "2027-01-01T00:00:00+00:00"
  },
  "sha256$<hex>": {
    "principal": "oncall-operator",
    "role": "operator",
    "expires_at": "2027-01-01T00:00:00+00:00"
  },
  "sha256$<hex>": {
    "principal": "audit-viewer",
    "role": "viewer"
  }
}
```

---

## 4. Schema Migration Procedure (Before Pod Rollout)

Migrations run automatically on `PostgresStore.initialize()` (serialized via DDL / migration table), or cleanly as a pre-upgrade step before launching new replicas:

```bash
python -m incident_platform.storage.migrations status --backend postgres --database-url "$DATABASE_URL"
python -m incident_platform.storage.migrations migrate --backend postgres --database-url "$DATABASE_URL"
```

---

## 5. Kubernetes Helm Production Deployment

1. **Provision Cluster & Network Boundary (Optional AWS EKS Blueprint):**
   Inspect `infra/terraform/` (`backend.tf.example`, `terraform.tfvars.example`, `main.tf`). Ensure KMS secret envelope encryption, private worker subnets, VPC Flow Logs, and restricted Kubernetes API CIDR allowlists are applied via Terraform (`terraform apply` requires explicit owner authorization).

2. **Create External Kubernetes Secrets (`incident-platform-secrets` & `opsweft-tls`):**
   ```bash
   kubectl create namespace incident-platform --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n incident-platform create secret generic incident-platform-secrets \
     --from-literal=WEBHOOK_AUTH_TOKEN="sha256$<webhook_hash>" \
     --from-literal=OPERATOR_TOKENS_JSON="$(cat operator_tokens_hashed.json)" \
     --from-literal=DATABASE_URL="postgresql://opsweft:<password>@<rds-endpoint>:5432/opsweft?sslmode=require" \
     --from-literal=SLACK_WEBHOOK_URL=""
   ```

3. **Lint, Inspect, and Deploy with Production Profile (`values-prod.yaml`):**
   ```bash
   helm lint infra/k8s/charts/incident-platform -f infra/k8s/charts/incident-platform/values-prod.yaml
   helm upgrade --install opsweft infra/k8s/charts/incident-platform \
     -n incident-platform \
     -f infra/k8s/charts/incident-platform/values-prod.yaml \
     --set image.repository=<registry>/opsweft \
     --set image.tag=<release-tag>
   kubectl -n incident-platform rollout status deployment/opsweft-incident-platform --timeout=180s
   ```

4. **Verify Health, Metrics & Security Posture:**
   - Check `/readyz` returns `"status": "ready"`, `"storage_backend": "postgres"`, `"db_ok": true`.
   - Confirm `PodDisruptionBudget` (`minAvailable: 1`) and `NetworkPolicy` (ingress allowed only from ingress/monitoring namespaces; egress allowed strictly to DNS UDP/TCP 53, monitoring namespace, and PostgreSQL CIDR TCP 5432).
   - Verify container security context: non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped `ALL` capabilities, and `automountServiceAccountToken: false`.

---

## 6. Safe Upgrades & Rollbacks

- **Rolling Upgrades:** Because production Pods run statelessly over PostgreSQL (`persistence.enabled=false`), `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`) replaces Pods cleanly. On `SIGTERM`, `uvicorn --timeout-graceful-shutdown 30` allows `DurableWorkerPool.stop()` to release non-executing `INVESTIGATE`/`VERIFY` leases immediately (`PENDING`) and escalate any interrupted in-flight `EXECUTE` jobs safely (`DEAD_LETTER` + `ESCALATED`).
- **Rollback Procedure:**
  1. Restore previous application image tag (`helm rollback opsweft <revision> -n incident-platform`).
  2. If a schema rollback is required, first restore backup snapshot ([BACKUP_RESTORE.md](../operations/BACKUP_RESTORE.md)) or apply explicit down migration (`python -m incident_platform.storage.migrations rollback --backend postgres --target <version>`).
