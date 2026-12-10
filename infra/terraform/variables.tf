variable "aws_region" {
  type        = string
  description = "AWS region for optional EKS production deployment."
  default     = "us-east-1"
}

variable "environment" {
  type        = string
  description = "Deployment environment tag."
  default     = "sandbox"
}

variable "cluster_name" {
  type        = string
  description = "Name of the EKS cluster."
  default     = "incident-platform-eks"
}

variable "kubernetes_version" {
  type        = string
  description = "Pinned EKS Kubernetes version."
  default     = "1.31"
}

variable "vpc_cidr" {
  type        = string
  description = "VPC CIDR block."
  default     = "10.20.0.0/16"
}

variable "enable_public_eks_endpoint" {
  type        = bool
  description = "Whether the EKS API endpoint is reachable from allowed_eks_cidr_blocks."
  default     = false
}

variable "allowed_eks_cidr_blocks" {
  type        = list(string)
  description = "Explicit operator CIDR allowlist when public EKS endpoint access is enabled (never 0.0.0.0/0)."
  default     = []

  validation {
    condition     = !contains(var.allowed_eks_cidr_blocks, "0.0.0.0/0")
    error_message = "0.0.0.0/0 is prohibited for the EKS Kubernetes API server public allowlist."
  }
}

variable "node_instance_types" {
  type        = list(string)
  description = "Cost-conscious EC2 instance types for EKS worker nodes."
  default     = ["t3.small"]
}

variable "node_desired_size" {
  type    = number
  default = 2
}

variable "node_min_size" {
  type    = number
  default = 1
}

variable "node_max_size" {
  type    = number
  default = 3
}

variable "cluster_log_retention_days" {
  type        = number
  description = "CloudWatch log retention in days for EKS control-plane audit logs."
  default     = 30
}

variable "rds_engine_version" {
  type        = string
  description = "Managed RDS PostgreSQL engine version."
  default     = "16.6"
}

variable "rds_instance_class" {
  type        = string
  description = "RDS instance size for OpsWeft durable metadata & job queues."
  default     = "db.t4g.small"
}

variable "rds_allocated_storage_gb" {
  type        = number
  description = "Initial encrypted gp3 storage allocation in GiB."
  default     = 20
}

variable "rds_max_allocated_storage_gb" {
  type        = number
  description = "Storage autoscaling ceiling in GiB."
  default     = 100
}

variable "rds_multi_az" {
  type        = bool
  description = "Enable synchronous Multi-AZ standby replication and automatic failover for production PostgreSQL."
  default     = true
}

variable "rds_backup_retention_days" {
  type        = number
  description = "Automated RDS snapshot & PITR retention window in days."
  default     = 7

  validation {
    condition     = var.rds_backup_retention_days >= 7
    error_message = "Production RDS backup retention must be at least 7 days."
  }
}

variable "rds_deletion_protection" {
  type        = bool
  description = "Protect the production RDS PostgreSQL database against accidental deletion."
  default     = true
}
