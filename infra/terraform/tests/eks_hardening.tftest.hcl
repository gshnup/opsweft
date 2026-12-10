mock_provider "aws" {}

override_data {
  target = data.aws_availability_zones.available
  values = {
    names = ["us-east-1a", "us-east-1b"]
  }
}

override_data {
  target = data.aws_caller_identity.current
  values = {
    account_id = "123456789012"
  }
}

run "default_hardened_eks_plan_invariants" {
  command = plan

  assert {
    condition     = aws_eks_cluster.main.vpc_config[0].endpoint_private_access == true
    error_message = "EKS private endpoint access must be enabled."
  }

  assert {
    condition     = aws_eks_cluster.main.vpc_config[0].endpoint_public_access == false
    error_message = "EKS public endpoint must default to disabled."
  }

  assert {
    condition     = length(aws_eks_cluster.main.vpc_config[0].public_access_cidrs) == 0
    error_message = "Public access CIDRs must be empty when public endpoint is disabled."
  }

  assert {
    condition     = aws_kms_key.eks_secrets.enable_key_rotation == true
    error_message = "KMS key rotation must be enabled."
  }

  assert {
    condition     = contains(aws_eks_cluster.main.enabled_cluster_log_types, "audit") && contains(aws_eks_cluster.main.enabled_cluster_log_types, "api")
    error_message = "EKS control plane api and audit logging must be enabled."
  }

  assert {
    condition     = alltrue([for s in aws_subnet.private : s.map_public_ip_on_launch == false])
    error_message = "Worker subnets must never auto-assign public IP addresses."
  }

  assert {
    condition     = alltrue([for s in aws_subnet.public : s.map_public_ip_on_launch == false])
    error_message = "Public subnets must not auto-assign public IPs by default."
  }

  assert {
    condition     = length(aws_subnet.private) == 2 && length(aws_subnet.public) == 2
    error_message = "VPC must provision 2 private and 2 public subnets across 2 AZs."
  }

  assert {
    condition     = contains(aws_eks_cluster.main.encryption_config[0].resources, "secrets")
    error_message = "EKS must enable KMS envelope encryption for Kubernetes secrets."
  }

  assert {
    condition     = aws_eks_node_group.workers.instance_types == tolist(["t3.small"])
    error_message = "EKS worker group should default to cost-conscious t3.small instances."
  }

  assert {
    condition     = aws_cloudwatch_log_group.eks_cluster.retention_in_days >= 30
    error_message = "Control plane log retention must be at least 30 days."
  }

  assert {
    condition     = aws_flow_log.main.traffic_type == "ALL"
    error_message = "VPC Flow Logs must capture ALL traffic."
  }

  assert {
    condition     = !contains(tolist(aws_security_group.eks_control_plane.ingress)[0].cidr_blocks, "0.0.0.0/0")
    error_message = "Control-plane security group must never permit 0.0.0.0/0 ingress."
  }

  assert {
    condition     = aws_db_instance.postgres.multi_az == true
    error_message = "Production PostgreSQL must enable Multi-AZ standby replication and failover."
  }

  assert {
    condition     = aws_db_instance.postgres.publicly_accessible == false
    error_message = "Managed RDS PostgreSQL must never be publicly accessible."
  }

  assert {
    condition     = aws_db_instance.postgres.storage_encrypted == true && aws_db_instance.postgres.deletion_protection == true
    error_message = "Managed RDS PostgreSQL must enforce KMS storage encryption and deletion protection."
  }

  assert {
    condition     = aws_db_instance.postgres.backup_retention_period >= 7
    error_message = "Managed RDS PostgreSQL must retain automated backups for at least 7 days."
  }

  assert {
    condition     = aws_db_instance.postgres.manage_master_user_password == true
    error_message = "RDS credentials must be managed via AWS Secrets Manager KMS rather than static Terraform variables."
  }

  assert {
    condition     = one([for p in aws_db_parameter_group.postgres16.parameter : p.value if p.name == "rds.force_ssl"]) == "1"
    error_message = "Managed RDS PostgreSQL must enforce TLS in transit (rds.force_ssl = 1)."
  }

  assert {
    condition     = !contains(tolist(aws_security_group.postgres.ingress)[0].cidr_blocks, "0.0.0.0/0")
    error_message = "RDS security group must never allow 0.0.0.0/0 ingress."
  }
}

run "reject_wildcard_public_eks_cidr" {
  command = plan

  variables {
    enable_public_eks_endpoint = true
    allowed_eks_cidr_blocks    = ["0.0.0.0/0"]
  }

  expect_failures = [
    var.allowed_eks_cidr_blocks,
  ]
}

run "allow_explicit_operator_cidr_when_public_enabled" {
  command = plan

  variables {
    enable_public_eks_endpoint = true
    allowed_eks_cidr_blocks    = ["203.0.113.10/32"]
  }

  assert {
    condition     = aws_eks_cluster.main.vpc_config[0].endpoint_public_access == true
    error_message = "Public endpoint should be enabled when explicitly requested."
  }

  assert {
    condition     = contains(aws_eks_cluster.main.vpc_config[0].public_access_cidrs, "203.0.113.10/32")
    error_message = "Explicit operator CIDR should propagate to EKS public_access_cidrs."
  }
}
