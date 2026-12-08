# Phase 8 — Integration D: Vagrant Three-Node Environment Report

**Assessment Date:** 2026-12-08
**Classification:** **BLOCKED** *(Live 3-VM VirtualBox boot blocked on host permissions/interop; Vagrant/Ansible/Prometheus/Alertmanager/systemd configuration defects fixed and **VALIDATED LOCALLY**)*
**Target Repository:** `C:\devops-flagship-audit\incident-platform`

---

## 1. Host Tooling & Capability Assessment

| Component | Observed State | Notes |
|---|---|---|
| Oracle VirtualBox (`VBoxManage.exe`) | Installed (`7.2.6r172322`) at `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` | Host-Only Adapter #2 (`192.168.56.1/24`) exists; `6` pre-existing `<inaccessible>` VM registrations untouched |
| Vagrant on Windows | **MISSING** | Official HashiCorp Windows 2.4.9 release provides `.msi` installers only (`vagrant_2.4.9_windows_amd64.msi`); no non-admin portable ZIP exists |
| Vagrant in WSL2 (`Ubuntu-22.04`) | Installed (`Vagrant 2.4.9`) | `VAGRANT_WSL_ENABLE_WINDOWS_ACCESS=1` fails because `/proc/sys/fs/binfmt_misc` lacks `WSLInterop` (`Exec format error` executing `VBoxManage.exe`) |
| Vagrant Box Cache | Present (`ubuntu/jammy64` `20241002.0.0` virtualbox) | Located under `C:\Users\jishn\.vagrant.d\boxes\ubuntu-VAGRANTSLASH-jammy64` |
| Host Virtualization & RAM | `16,085 MB` RAM (`~4.69 GiB` free), VBS + Hyper-V active (`HypervisorPresent: True`) | Three VMs require `2.5 GiB` (`1536 + 512 + 512 MB`) alongside Docker Desktop WSL2 VM |

### Exact Blocker & Owner Action Required
Live `vagrant up` across `control`, `web`, and `data` cannot run without bypassing UAC or modifying system-wide WSL/Hyper-V settings. To enable live 3-VM Vagrant testing on this workstation, the owner would need to:
1. Approve installing official Windows `vagrant_2.4.9_windows_amd64.msi` (Admin/UAC) — or enable `[interop]` in WSL2 `/etc/wsl.conf` and restart WSL.
2. Temporarily stop Docker Desktop while booting the 3 VirtualBox VMs (`2.5 GiB` RAM) and verify VirtualBox 7.2.6 compatibility under Windows VBS/Hyper-V.

*Per mission rules, no UAC bypass was attempted, no Docker simulation was substituted for Vagrant, and pre-existing `<inaccessible>` user VMs were left untouched.*

---

## 2. Provisioning, Synced Folder & Security Defects Fixed (`infra/vagrant/`)

Inspected the original `C:\aiops-remediation-engine` architecture alongside `infra/vagrant/` and corrected all structural gaps:

1. **Synced Folders & Least-Privilege Separation (`infra/vagrant/Vagrantfile`):**
   - Disabled `/vagrant` shared mount globally for managed targets (`web`, `data`) so remediation targets cannot access control-plane code or secrets.
   - Mounted repository root on `control` at `/opt/incident-platform` matching `WorkingDirectory=/opt/incident-platform` in `incident-platform.service`.
2. **Ephemeral SSH Key Distribution & Host Key Pinning (`Vagrantfile`, `ansible/inventory.ini`):**
   - `Vagrantfile` now generates an ephemeral gitignored `ed25519` keypair under `.vagrant/remediator_ssh/`, installs the public key into `/home/remediator/.ssh/authorized_keys` (`0600`) on `web` (`192.168.56.11`) and `data` (`192.168.56.12`), and installs the private key onto `control` at `/etc/incident-platform/ssh/remediator_id_ed25519` (`0400`, owned by `incident:incident`) with `ssh-keyscan` pinned `known_hosts`.
   - Fixed a critical systemd sandboxing conflict: `incident-platform.service` sets `ProtectHome=yes` (`User=incident`), which previously blocked reading `/home/remediator/.ssh/id_ed25519`; placing the runtime key under `/etc/incident-platform/ssh/` preserves `ProtectHome=yes` and `StrictHostKeyChecking=yes`.
3. **Allowlist Isolation (`ansible/inventory.ini` vs `ansible/provision_inventory.ini`):**
   - Kept `infra/vagrant/ansible/inventory.ini` strictly scoped to `web` and `data` for runtime `AnsibleExecutor` allowlisting.
   - Added `infra/vagrant/ansible/provision_inventory.ini` for initial `setup.yml` bootstrap across `control`, `web`, and `data`.
4. **Full Control-Node Monitoring & Platform Provisioning (`ansible/setup.yml`, `prometheus/`, `alertmanager/`, `blackbox/`, `systemd/`):**
   - Extended `setup.yml` to install and enable `prometheus-node-exporter` and `nginx` on targets, and on `control` to install `prometheus`, `prometheus-alertmanager`, `prometheus-blackbox-exporter`, Python `.venv`, `incident` system user, generated Bearer tokens (`/etc/incident-platform/webhook_token`, `/etc/incident-platform/env`), and `incident-platform.service`.
   - Added `infra/vagrant/prometheus/prometheus.yml`, `infra/vagrant/prometheus/alert.rules.yml`, `infra/vagrant/alertmanager/alertmanager.yml` (Bearer-authenticated webhook), and `infra/vagrant/blackbox/blackbox.yml`.

---

## 3. Local Validation Evidence

| Check | Command | Exit Code | Result | Classification |
|---|---|---|---|---|
| Vagrantfile Ruby Syntax | `wsl -d Ubuntu-22.04 -- ruby -c .../infra/vagrant/Vagrantfile` | `0` | `Syntax OK` | **VALIDATED LOCALLY** |
| Ansible Provision Syntax | `ansible-playbook --syntax-check -i provision_inventory.ini setup.yml` | `0` | Playbook valid | **VALIDATED LOCALLY** |
| Ansible Remediation Syntax | `ansible-playbook --syntax-check -i inventory.ini restart_nginx.yml` | `0` | Playbook valid | **VALIDATED LOCALLY** |
| Vagrant Prometheus Config | `promtool check config /etc/prometheus/prometheus.yml` | `0` | `SUCCESS` (`1` rule file) | **VALIDATED LOCALLY** |
| Vagrant Alert Rules | `promtool check rules /etc/prometheus/alert.rules.yml` | `0` | `SUCCESS` (`2` rules) | **VALIDATED LOCALLY** |
| Vagrant Alertmanager Config | `amtool check-config /etc/alertmanager/alertmanager.yml` | `0` | `SUCCESS` (`1` receiver) | **VALIDATED LOCALLY** |
| YAML & Repo Config Tests | `yamllint` + `pytest tests/unit/test_infra_configs.py` | `0` | `0` errors, `4 passed` | **VALIDATED LOCALLY** |
| Live 3-VM Boot & Remediation | `vagrant up` (`control`, `web`, `data`) | N/A | Blocked on Windows MSI Admin install / disabled WSLInterop | **BLOCKED** |
