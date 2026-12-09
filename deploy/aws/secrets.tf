# -----------------------------------------------------------------------------
# Secrets Manager bindings (secret shells; values are populated out of band so
# no credentials ever live in Terraform state).
# -----------------------------------------------------------------------------

locals {
  # Scoped PostgreSQL credential secrets (PLAN.md 8.10 / 0007 Q31):
  # core, web, scheduler, plus one per site-defined collector and hunt.
  db_secret_keys = setunion(
    toset(["core", "web", "scheduler"]),
    toset([for k in keys(var.collectors) : "collector-${k}"]),
    toset([for k in keys(var.hunts) : "hunt-${k}"]),
  )

  # Pool tokens registered by core's ApiConfig::from_env (ACE_RS_POOL_TOKEN_<POOL>).
  # Note: parsers, yara and sandbox Lambdas NEVER read these secrets; they
  # authenticate per task via core's HMAC task tokens (ACE_RS_TASK_TOKEN_KEY).
  core_pool_token_keys = setunion(
    toset(["parsers", "sandbox", "lookups", "scanners"]),
    toset(keys(var.extra_pools)),
  )
}

resource "aws_secretsmanager_secret" "db" {
  for_each = local.db_secret_keys

  name                    = "${var.name_prefix}/db/${each.value}"
  description             = "Scoped PostgreSQL URL or RDS JSON credentials for ace-rs ${each.value}"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}/db/${each.value}"
    "app.kubernetes.io/component" = each.value
  })
}

resource "aws_secretsmanager_secret" "task_token_key" {
  name                    = "${var.name_prefix}/task-token-key"
  description             = "64-hex-char signing key for per-task SQS dispatch tokens (ACE_RS_TASK_TOKEN_KEY)"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}/task-token-key"
  })
}

resource "aws_secretsmanager_secret" "admin_token" {
  name                    = "${var.name_prefix}/admin-token"
  description             = "Internal admin token shared by core and web (ACE_RS_ADMIN_TOKEN)"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}/admin-token"
  })
}

resource "aws_secretsmanager_secret" "encryption_key" {
  count = var.enable_encryption_key_secret ? 1 : 0

  name                    = "${var.name_prefix}/encryption-key"
  description             = "64-hex-char email archive encryption key (ACE_RS_ENCRYPTION_KEY)"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}/encryption-key"
  })
}

resource "aws_secretsmanager_secret" "pool_token" {
  for_each = local.core_pool_token_keys

  name                    = "${var.name_prefix}/pool-token/${each.value}"
  description             = "Lease API bearer token for the ${each.value} pool registration"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}/pool-token/${each.value}"
    Pool = each.value
  })
}
