# Optional Targets: Kubernetes (Kind), Vagrant/Ansible & AWS EKS

None of these targets are required for standard local evaluation or CI testing. Use them when validating cluster scheduling, multi-VM SSH remediation, or production cloud hardening.

## 1. Local Kubernetes (`infra/k8s/` with Kind + Helm)

Requires `docker`, `kind`, `kubectl`, and `helm`.

- Cluster topology: `infra/k8s/kind-config.yaml` (`kindest/node:v1.31.2`, exposing NodePorts `8000` (`30080`), `9090` (`30090`), `3000` (`30300`)).
- Helm chart: `infra/k8s/charts/incident-platform/` (`Chart.yaml`, `values.yaml`, `values-kind.yaml`) templating Namespace/ConfigMap/Profiles/PVC/Deployment (`Recreate` over RWO PVC)/Service/NetworkPolicy/ServiceMonitor/optional `paymentservice` workload:
  ```bash
  kind create cluster --config infra/k8s/kind-config.yaml --kubeconfig ./kubeconfig --wait 120s
  docker build -t incident-platform:kind-local .
  docker build -t paymentservice:kind-local workloads/paymentservice
  kind load docker-image incident-platform:kind-local --name incident-platform
  kind load docker-image paymentservice:kind-local --name incident-platform
  helm upgrade --install incident-platform infra/k8s/charts/incident-platform -n incident-platform -f infra/k8s/charts/incident-platform/values-kind.yaml --kubeconfig ./kubeconfig --wait
  ```
- Platform raw reference manifests (`infra/k8s/platform/`):
  - `namespace.yaml`: Restricted Pod Security Standard enforcement.
  - `pvc.yaml` + `deployment.yaml`: Uses single-replica `strategy: Recreate` over `ReadWriteOnce` PVC because SQLite WAL requires single-writer filesystem ownership.
  - `networkpolicy.yaml`: Restricts ingress on port `8000` to `monitoring` namespace and egress to DNS + Prometheus (`9090`) + Loki (`3100`).
  - `secret.example.yaml`: Template only — populate via local secret creation, never commit populated secrets.
- Observability Helm values (`infra/k8s/observability/`):
  - `prometheus-values.yaml`: `kube-prometheus-stack` (`NodePort 30090` for Prometheus, `30300` for Grafana with external `grafana-admin-credentials` secret reference, `alertmanagerConfigMatcherStrategy: None`).
  - `loki-values.yaml`: `SingleBinary` filesystem Loki chart values (`chunksCache`/`resultsCache`/`gateway`/`lokiCanary`/`test` disabled for lightweight local kind runs).
  - `alloy-values.yaml`: **`grafana/alloy` Kubernetes pod log collector** replacing EOL Promtail (`loki.source.kubernetes` relabeling pod label `app` -> `service`).
  - `alertmanager-config.yaml`: `AlertmanagerConfig` CRD referencing `incident-platform-webhook-secret`.

## 2. Multi-VM Linux SSH Remediation (`infra/vagrant/`)

Requires Windows `vagrant` (`.msi` requiring Admin installation) and `virtualbox` (`VBoxManage`). On Ubuntu 22.04 WSL2 with systemd active, `/proc/sys/fs/binfmt_misc/WSLInterop` is absent (`Exec format error` launching `VBoxManage.exe` from Vagrant Ruby).

- Defines 3 isolated Ubuntu 22.04 VMs (`control`: `192.168.56.10`, `web`: `192.168.56.11`, `data`: `192.168.56.12`).
- `infra/vagrant/Vagrantfile` disables `/vagrant` synced folders on `web`/`data`, mounts the repository at `/opt/incident-platform` on `control`, generates an ephemeral gitignored SSH keypair in `.vagrant/remediator_ssh/`, distributes `authorized_keys` to `web`/`data`, pins `known_hosts`, and runs `ansible-playbook -i provision_inventory.ini setup.yml`.
- `infra/vagrant/ansible/setup.yml` provisions `prometheus-node-exporter` + `nginx` + `remediator` scoped `/etc/sudoers.d/remediator` + `PermitRootLogin no` on targets, and installs `prometheus`, `prometheus-alertmanager`, `prometheus-blackbox-exporter`, `incident` service user, `/etc/incident-platform/env` + `/etc/incident-platform/ssh/remediator_id_ed25519` (`0400`), and `incident-platform.service` on `control`.
- `infra/vagrant/ansible/inventory.ini` restricts runtime `AnsibleExecutor` strictly to `web` and `data` (`control` is excluded from remediation targets and placed only in `provision_inventory.ini`).
- `infra/vagrant/systemd/incident-platform.service` runs hardened systemd isolation (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, bounded `ReadWritePaths=/var/lib/incident-platform`).

## 3. Optional AWS EKS Hardened Infrastructure (`infra/terraform/`)

Requires `terraform >= 1.7` and explicit AWS credentials (paid cloud resources apply if provisioned; **never** apply without budget approval).

- `main.tf`, `rds.tf`, `variables.tf`, & `outputs.tf` harden the baseline network/cluster/database posture (`hashicorp/aws ~> 5.75`):
  - **Private Worker Networking & Multi-AZ Database Subnets:** EKS worker nodes and the managed RDS PostgreSQL instance (`aws_db_subnet_group.postgres`) reside strictly inside 2-AZ private subnets (`map_public_ip_on_launch = false`) behind a NAT Gateway (`aws_nat_gateway.single`) with VPC Flow Logs (`aws_flow_log.main`) exported to a KMS-encrypted CloudWatch Log Group.
  - **Managed Multi-AZ RDS PostgreSQL (`rds.tf`):** Provisioned with `multi_az = true` (synchronous standby replication and automatic failover), `publicly_accessible = false`, KMS storage/Performance Insights encryption, AWS Secrets Manager KMS credential management (`manage_master_user_password = true`), `rds.force_ssl = 1` TLS enforcement, IAM database auth, 7-day automated backups, deletion protection, and security group ingress limited to private worker subnet CIDRs on TCP `5432`.
  - **Security Groups & API Endpoint:** `aws_security_group.eks_control_plane` restricts HTTPS (`443`) to `var.vpc_cidr`; `enable_public_eks_endpoint` defaults to `false`, and variable validation prohibits `0.0.0.0/0` in `allowed_eks_cidr_blocks`.
  - **Encryption & Audit Logging:** Kubernetes Secrets use KMS envelope encryption (`aws_kms_key.eks_secrets`) with key rotation enabled; EKS enables all control-plane log streams (`api`, `audit`, `authenticator`, `controllerManager`, `scheduler`) with 30-day KMS-encrypted retention.
- **Offline Mock-Provider Validation (`tests/eks_hardening.tftest.hcl`):**
  ```bash
  cd infra/terraform
  terraform fmt -check -recursive
  terraform init -backend=false
  terraform validate
  terraform test
  ```
- **Estimated Baseline AWS Monthly Cost (`us-east-1`, if applied):**
  - EKS Control Plane: `~$73/mo` (`$0.10/hr`)
  - Single NAT Gateway (dev/staging cost-conscious vs 2-AZ HA): `~$32/mo` + data transfer (`$0.045/GB`; add S3/ECR Gateway/Interface VPC endpoints for high-volume pulls)
  - `2x t3.small` worker nodes (`desired=2`): `~$30/mo`
  - KMS CMK + CloudWatch/Flow Logs storage: `~$1–5/mo`
  - **Estimated non-production total:** `~$136–140/mo` while running.
- See `backend.tf.example` (S3 encrypted state + native lockfile) and `terraform.tfvars.example` before initializing remote state. Always run `terraform destroy` when cloud experiments finish.
