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
