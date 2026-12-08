# Optional Targets: Kubernetes (Kind), Vagrant/Ansible & AWS EKS

None of these targets are required for standard local evaluation or CI testing. Use them when validating cluster scheduling, multi-VM SSH remediation, or production cloud hardening.

## 1. Local Kubernetes (`infra/k8s/` with Kind + Helm)

Requires `docker`, `kind`, `kubectl`, and `helm`.

- Cluster topology: `infra/k8s/kind-config.yaml` (`kindest/node:v1.31.2`, exposing NodePorts `8000`, `9090`, `3000`).
- Platform manifests (`infra/k8s/platform/`):
  - `namespace.yaml`: Restricted Pod Security Standard enforcement.
  - `pvc.yaml` + `deployment.yaml`: Uses single-replica `strategy: Recreate` over `ReadWriteOnce` PVC because SQLite WAL requires single-writer filesystem ownership.
  - `networkpolicy.yaml`: Restricts ingress on port `8000` to `monitoring` namespace and egress to DNS + Prometheus (`9090`) + Loki (`3100`).
  - `secret.example.yaml`: Template only — populate via local secret creation, never commit populated secrets.
- Observability Helm values (`infra/k8s/observability/`):
  - `prometheus-values.yaml`: `kube-prometheus-stack` with external `grafana-admin-credentials` secret reference.
  - `loki-values.yaml`: `SingleBinary` filesystem Loki chart values.
  - `alloy-values.yaml`: **`grafana/alloy` Kubernetes pod log collector** replacing EOL Promtail.
  - `alertmanager-config.yaml`: `AlertmanagerConfig` CRD referencing `incident-platform-webhook-secret`.

## 2. Multi-VM Linux SSH Remediation (`infra/vagrant/`)

Requires `vagrant` and `virtualbox`.

- Defines 3 isolated Ubuntu 22.04 VMs (`control`: `192.168.56.10`, `web`: `192.168.56.11`, `data`: `192.168.56.12`).
- `infra/vagrant/ansible/setup.yml` provisions dedicated service user `remediator`, disables root SSH login (`PermitRootLogin no`), and configures scoped `/etc/sudoers.d/remediator` permitting ONLY `systemctl restart/status` on `nginx` and `prometheus-node-exporter`.
- `infra/vagrant/systemd/incident-platform.service` provides a hardened systemd unit (`NoNewPrivileges=yes`, `ProtectSystem=strict`, bounded `ReadWritePaths`).

## 3. Optional AWS EKS Hardened Infrastructure (`infra/terraform/`)

Requires `terraform >= 1.7` and explicit AWS credentials (paid cloud resources apply if provisioned).

- `main.tf` & `variables.tf` harden the baseline network/cluster posture:
  - Worker nodes reside strictly inside private subnets (`map_public_ip_on_launch = false`) behind NAT.
  - Kubernetes Secrets use KMS envelope encryption (`aws_kms_key.eks_secrets`) with key rotation enabled.
  - `enable_public_eks_endpoint` defaults to `false`; enabling it triggers validation forbidding `0.0.0.0/0` in `allowed_eks_cidr_blocks`.
- See `backend.tf.example` and `terraform.tfvars.example` before initializing state. Always run `terraform destroy` when cloud experiments finish.
