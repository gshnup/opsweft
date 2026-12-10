# ADR-013: Kubernetes Deployment Strategy Across Single-Node SQLite and Multi-Replica PostgreSQL

- **Status:** Accepted (`2026-12-10`)
- **Context:** Single-writer SQLite requires `Recreate` deployment updates with `replicaCount: 1` over a `ReadWriteOnce` PVC, resulting in brief downtime on upgrades and precluding zero-downtime `PodDisruptionBudget` drains.
- **Decision:** Parameterize the Helm chart (`infra/k8s/charts/incident-platform`) cleanly for both modes:
  - `STORAGE_BACKEND=sqlite` (local/kind demo): `replicaCount: 1`, `Recreate` rollout strategy, RWO PVC mounted at `/data`.
  - `STORAGE_BACKEND=postgres` (`values-prod.yaml`): `replicaCount >= 2`, `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`), `PodDisruptionBudget` (`minAvailable: 1`), `startupProbe`, `livenessProbe`, `readinessProbe`, dedicated `ServiceAccount`, conditional `NetworkPolicy` PostgreSQL egress (`5432`), and graceful `SIGTERM` release of active non-`EXECUTE` worker leases (`release_worker_leases`).
- **Honest Limits:** Real cloud multi-AZ availability requires external managed Multi-AZ PostgreSQL (`infra/terraform/rds.tf` `multi_az = true`), cluster `kube-prometheus-stack`/Alertmanager setup, TLS ingress secrets, and Ansible inventory SSH reachability; local `kind` validates multi-replica scheduling, probes, NetworkPolicies, and PersistentVolume restart recovery over single-instance PostgreSQL only (not database replication/failover).
