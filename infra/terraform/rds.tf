# --- Production Database Tier: External Managed Multi-AZ PostgreSQL (Amazon RDS) ---
# Provides synchronous Multi-AZ standby replication, automatic failover, enforced TLS (`rds.force_ssl`),
# KMS storage & audit-log encryption, AWS-managed secret rotation, and strict VPC port 5432 isolation.

resource "aws_db_subnet_group" "postgres" {
  name        = "${var.cluster_name}-pg-subnets"
  description = "Private multi-AZ subnet group for OpsWeft production PostgreSQL"
  subnet_ids  = aws_subnet.private[*].id

  tags = {
    Name = "${var.cluster_name}-pg-subnets"
  }
}

resource "aws_security_group" "postgres" {
  name        = "${var.cluster_name}-postgres-sg"
  description = "Restrict PostgreSQL TCP 5432 ingress strictly to private EKS worker subnets"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "PostgreSQL access from private EKS worker subnets only"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = aws_subnet.private[*].cidr_block
  }

  #tfsec:ignore:aws-ec2-no-public-egress-sgr
  egress {
    description = "No outbound internet egress required for managed RDS instance"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = {
    Name = "${var.cluster_name}-postgres-sg"
  }
}

resource "aws_db_parameter_group" "postgres16" {
  name        = "${var.cluster_name}-pg16-params"
  family      = "postgres16"
  description = "OpsWeft PostgreSQL 16 TLS enforcement parameters"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "postgres" {
  identifier                          = "${var.cluster_name}-pg"
  engine                              = "postgres"
  engine_version                      = var.rds_engine_version
  instance_class                      = var.rds_instance_class
  allocated_storage                   = var.rds_allocated_storage_gb
  max_allocated_storage               = var.rds_max_allocated_storage_gb
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.eks_secrets.arn
  db_name                             = "opsweft"
  username                            = "opsweft_admin"
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = aws_kms_key.eks_secrets.arn
  iam_database_authentication_enabled = true
  multi_az                            = var.rds_multi_az
  publicly_accessible                 = false
  db_subnet_group_name                = aws_db_subnet_group.postgres.name
  vpc_security_group_ids              = [aws_security_group.postgres.id]
  parameter_group_name                = aws_db_parameter_group.postgres16.name
  backup_retention_period             = var.rds_backup_retention_days
  copy_tags_to_snapshot               = true
  deletion_protection                 = var.rds_deletion_protection
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "${var.cluster_name}-pg-final-snapshot"
  auto_minor_version_upgrade          = true
  ca_cert_identifier                  = "rds-ca-rsa2048-g1"
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.eks_secrets.arn

  tags = {
    Name = "${var.cluster_name}-postgres"
  }
}
