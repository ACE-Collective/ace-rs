resource "aws_db_subnet_group" "aurora" {
  name        = "${var.name_prefix}-aurora-subnets"
  description = "Private subnets for ace-rs Aurora PostgreSQL 18 cluster"
  subnet_ids  = aws_subnet.private[*].id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-aurora-subnets"
  })
}

resource "aws_rds_cluster_parameter_group" "aurora" {
  name        = "${var.name_prefix}-aurora-pg18"
  family      = var.aurora_parameter_group_family
  description = "Aurora PostgreSQL 18 cluster parameters for ace-rs"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-aurora-pg18"
  })
}

resource "aws_rds_cluster" "aurora" {
  cluster_identifier              = "${var.name_prefix}-aurora"
  engine                          = "aurora-postgresql"
  engine_mode                     = "provisioned"
  engine_version                  = var.aurora_engine_version
  database_name                   = var.database_name
  master_username                 = var.database_master_username
  manage_master_user_password     = true
  master_user_secret_kms_key_id   = var.kms_key_arn
  db_subnet_group_name            = aws_db_subnet_group.aurora.name
  vpc_security_group_ids          = [aws_security_group.aurora.id]
  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.aurora.name
  storage_encrypted               = true
  kms_key_id                      = var.kms_key_arn
  backup_retention_period         = var.aurora_backup_retention_days
  deletion_protection             = var.deletion_protection
  skip_final_snapshot             = var.skip_final_snapshot
  final_snapshot_identifier       = var.skip_final_snapshot ? null : "${var.name_prefix}-aurora-final"
  enabled_cloudwatch_logs_exports = ["postgresql"]
  copy_tags_to_snapshot           = true

  dynamic "serverlessv2_scaling_configuration" {
    for_each = var.aurora_serverless_v2 != null ? [var.aurora_serverless_v2] : []
    content {
      min_capacity = serverlessv2_scaling_configuration.value.min_capacity
      max_capacity = serverlessv2_scaling_configuration.value.max_capacity
    }
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-aurora"
  })
}

resource "aws_rds_cluster_instance" "aurora" {
  count = var.aurora_instance_count

  identifier            = "${var.name_prefix}-aurora-${count.index + 1}"
  cluster_identifier    = aws_rds_cluster.aurora.id
  instance_class        = var.aurora_instance_class
  engine                = aws_rds_cluster.aurora.engine
  engine_version        = aws_rds_cluster.aurora.engine_version
  publicly_accessible   = false
  copy_tags_to_snapshot = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-aurora-${count.index + 1}"
  })
}
