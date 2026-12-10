output "cluster_name" {
  description = "Provisioned EKS cluster name."
  value       = aws_eks_cluster.main.name
}

output "cluster_endpoint" {
  description = "EKS Kubernetes API endpoint URL."
  value       = aws_eks_cluster.main.endpoint
}

output "vpc_id" {
  description = "Provisioned VPC ID."
  value       = aws_vpc.main.id
}

output "private_subnet_ids" {
  description = "Private subnet IDs running EKS worker nodes."
  value       = aws_subnet.private[*].id
}

output "kms_key_arn" {
  description = "KMS key ARN used for Kubernetes secret envelope encryption."
  value       = aws_kms_key.eks_secrets.arn
}

output "control_plane_security_group_id" {
  description = "Restricted security group ID attached to the EKS control plane."
  value       = aws_security_group.eks_control_plane.id
}

output "rds_endpoint" {
  description = "Managed Multi-AZ RDS PostgreSQL endpoint (TLS enforced via rds.force_ssl=1)."
  value       = aws_db_instance.postgres.endpoint
}

output "rds_master_secret_arn" {
  description = "AWS Secrets Manager ARN holding RDS-managed database credentials."
  value       = try(aws_db_instance.postgres.master_user_secret[0].secret_arn, null)
}
