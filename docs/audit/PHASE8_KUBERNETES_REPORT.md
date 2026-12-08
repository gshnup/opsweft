# Phase 8 — Integration B: Kubernetes + Kind + Helm Validation Report

**Assessment Date:** 2026-12-08
**Classification:** **VERIFIED LIVE**
**Target Repository:** `C:\devops-flagship-audit\incident-platform`

---

## 1. Local Tooling & Cluster Isolation

Official binaries were installed into the gitignored project-local `.tools/` directory and verified against upstream SHA-256 digests (no system-wide installation required):
- `kind` `v0.25.0` (`sha256: 5fe4acad495dacc21efb5e2362b3b567e19b7d845acbc07f96c9a5170aaf2d7f`)
- `helm` `v3.20.2` (`sha256: 24e8e5b71bab4ee17e6f989931ecf4fb144f9916cbe9990c0b6b2ec7b925c454`)
- `kubectl` (`C:\Program Files\Docker\Docker\resources\bin\kubectl.exe`)

Created an isolated 2-node cluster `incident-platform` (`kindest/node:v1.31.2`) using `--kubeconfig ./kubeconfig` (gitignored), leaving `~/.kube/config` and the existing WSL2 `korrelate-dev` cluster completely untouched.

---

## 2. Helm Chart & Observability Updates

- Created genuine Helm chart under `infra/k8s/charts/incident-platform/`:
  - `Chart.yaml`, `values.yaml`, `values-kind.yaml`, `templates/_helpers.tpl`, `namespace.yaml`, `configmap.yaml`, `secret.yaml`, `pvc.yaml`, `deployment.yaml` (`strategy: Recreate` over `ReadWriteOnce` PVC, `runAsNonRoot: true`, `runAsUser: 10001`, `drop: ["ALL"]`, `RuntimeDefault` seccomp, `/healthz` & `/readyz` probes), `service.yaml`, `networkpolicy.yaml`, `servicemonitor.yaml`, `paymentservice.yaml`, and `NOTES.txt`.
- Updated `infra/k8s/observability/prometheus-values.yaml`:
  - Exposed Prometheus via `NodePort 30090` matching `kind-config.yaml` and set `alertmanagerConfigMatcherStrategy: {type: None}` so `AlertmanagerConfig` routes cross-namespace alerts from `paymentservice` cleanly.
- Updated `infra/k8s/observability/loki-values.yaml`:
  - Disabled Memcached `chunksCache`/`resultsCache`, `gateway`, `lokiCanary`, and Helm `test` hook for lightweight single-binary local execution within the 7.6 GiB WSL2 RAM ceiling.
- Updated `.yamllint.yml` and `tests/unit/test_infra_configs.py` to skip Go-templated `charts/*/templates/` raw YAML parsing while validating `Chart.yaml` and `values*.yaml`.

---

## 3. Live Deployment & E2E Execution Evidence

| Verification Gate | Observed Output | Classification |
|---|---|---|
| `helm lint` (default + `values-kind.yaml`) | `1 chart(s) linted, 0 chart(s) failed` (`helm template` exit `0`) | **VERIFIED LIVE** |
| Kind cluster nodes (`kubectl get nodes`) | `incident-platform-control-plane` (`Ready`), `incident-platform-worker` (`Ready`), `v1.31.2` | **VERIFIED LIVE** |
| Helm releases deployed (`helm list -A`) | `kube-prometheus-stack-94.5.0`, `loki-7.7.0`, `alloy-1.16.0`, `incident-platform-0.1.0` (`STATUS: deployed`) | **VERIFIED LIVE** |
| Pods & Restricted PSS (`kubectl get pods -A`) | All pods `Running` & `Ready` with `0` restarts (`incident-platform` `1/1`, `paymentservice` `1/1`, `prometheus` `2/2`, `alertmanager` `2/2`, `grafana` `3/3`, `loki-0` `2/2`, `alloy` `2/2`) | **VERIFIED LIVE** |
| Persistent storage (`kubectl get pvc -A`) | `incident-platform-data` (`Bound`, `1Gi RWO`), `storage-loki-0` (`Bound`, `2Gi RWO`) | **VERIFIED LIVE** |
| NetworkPolicy & ServiceMonitor | `networkpolicy/incident-platform-netpol` & `servicemonitor/incident-platform` created; Prometheus targets `incident-platform` (`up`) & `paymentservice` (`up`) | **VERIFIED LIVE** |
| Health & Grafana (`localhost:8000`, `:3000`, `:9090`) | `/readyz` returned `200 OK` (`sqlite_ok=true`); Grafana `/api/health` returned `database: ok` (`13.3.2`) | **VERIFIED LIVE** |
| Grafana Alloy -> Loki pod logs | `loki.source.kubernetes.cluster_logs` shipped `paymentservice` logs with `{service="paymentservice", namespace="incident-platform", pod="paymentservice-6744d97f5b-2xsrv"}` | **VERIFIED LIVE** |
| Live synthetic incident (`inc-d40559883bae`) | `80` `/crash` HTTP 500s -> Prometheus `PaymentServiceHighErrorRate` -> `AlertmanagerConfig` webhook -> `prom_status="OK"` (`peak_error_rate=0.5936`) + `loki_status="OK"` (`error_log_count=50`) -> `MockInvestigator` (`evidence_grounded=1`) -> `ESCALATE_HUMAN` (`RULE_APP_INVESTIGATION_ONLY`) -> `ESCALATED` | **VERIFIED LIVE** |
| PVC persistence across Pod recreate | Deleted Pod `incident-platform-b94c68fb5-6jr75`; replacement Pod `incident-platform-b94c68fb5-hpjmw` became `Ready` and served `inc-d40559883bae` (`status=ESCALATED`, `diagnoses=1`, `COMPLETED=3`) | **VERIFIED LIVE** |

---

## 4. Resource Teardown

After verification completed, the temporary `incident-platform` kind cluster was torn down (`kind delete cluster --name incident-platform`) to reclaim WSL2 memory for subsequent Vagrant and `act` validation, while confirming the existing WSL2 `korrelate-dev` cluster remained intact.
