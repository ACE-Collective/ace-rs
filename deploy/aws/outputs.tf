# -----------------------------------------------------------------------------
# Networking outputs
# -----------------------------------------------------------------------------

output "main_vpc_id" {
  value       = aws_vpc.main.id
  description = "ID of the main VPC hosting core, web/API, Aurora, lookups, phishkit, actions, collectors and hunts."
}

output "isolated_vpc_id" {
  value       = aws_vpc.isolated.id
  description = "ID of the isolated VPC hosting hostile-file parser, YARA and sandbox Lambdas."
}

output "public_subnet_ids" {
  value       = aws_subnet.public[*].id
  description = "Public subnet IDs in the main VPC."
}

output "private_subnet_ids" {
  value       = aws_subnet.private[*].id
  description = "Private subnet IDs in the main VPC (core, web, Aurora, scheduler, commands, VPC endpoints)."
}

output "egress_subnet_ids" {
  value       = aws_subnet.egress[*].id
  description = "NAT-routed egress subnet IDs in the main VPC (lookups, phishkit, actions, collectors, hunts)."
}

output "isolated_subnet_ids" {
  value       = aws_subnet.isolated[*].id
  description = "Isolated subnet IDs in the isolated VPC (parsers, YARA, sandbox)."
}

output "isolated_dns_firewall_rule_group_id" {
  value       = aws_route53_resolver_firewall_rule_group.isolated.id
  description = "Route 53 Resolver DNS Firewall rule group ID enforcing allowlist-only DNS on the isolated VPC."
}

output "security_group_ids" {
  value = {
    web_alb            = aws_security_group.web_alb.id
    web_ecs            = aws_security_group.web_ecs.id
    core_alb           = aws_security_group.core_alb.id
    core_ecs           = aws_security_group.core_ecs.id
    aurora             = aws_security_group.aurora.id
    isolated_lambdas   = aws_security_group.isolated_lambdas.id
    private_lambdas    = aws_security_group.private_lambdas.id
    egress_lambdas     = aws_security_group.egress_lambdas.id
    db_private_lambdas = aws_security_group.db_private_lambdas.id
    db_egress_lambdas  = aws_security_group.db_egress_lambdas.id
  }
  description = "Security group IDs by tier."
}

# -----------------------------------------------------------------------------
# Data & registry outputs
# -----------------------------------------------------------------------------

output "aurora_cluster_endpoint" {
  value       = aws_rds_cluster.aurora.endpoint
  description = "Aurora PostgreSQL 18 writer endpoint."
}

output "aurora_cluster_reader_endpoint" {
  value       = aws_rds_cluster.aurora.reader_endpoint
  description = "Aurora PostgreSQL 18 reader endpoint."
}

output "aurora_cluster_port" {
  value       = aws_rds_cluster.aurora.port
  description = "Aurora PostgreSQL port."
}

output "aurora_database_name" {
  value       = aws_rds_cluster.aurora.database_name
  description = "Initial Aurora PostgreSQL database name."
}

output "aurora_master_user_secret_arn" {
  value       = try(aws_rds_cluster.aurora.master_user_secret[0].secret_arn, null)
  description = "ARN of the AWS-managed Secrets Manager secret holding Aurora's master admin credentials."
}

output "s3_buckets" {
  value = {
    files = {
      name = aws_s3_bucket.files.bucket
      arn  = aws_s3_bucket.files.arn
    }
    config = {
      name = aws_s3_bucket.config.bucket
      arn  = aws_s3_bucket.config.arn
    }
  }
  description = "Names and ARNs of the files and versioned config S3 buckets."
}

output "ecr_repository_urls" {
  value       = { for k, r in aws_ecr_repository.this : k => r.repository_url }
  description = "Map of component name to ECR repository URL."
}

# -----------------------------------------------------------------------------
# Queues & secrets outputs
# -----------------------------------------------------------------------------

output "sqs_queues" {
  value = {
    for k, q in aws_sqs_queue.main : k => {
      url     = q.url
      arn     = q.arn
      dlq_url = aws_sqs_queue.dlq[k].url
      dlq_arn = aws_sqs_queue.dlq[k].arn
    }
  }
  description = "Main SQS queues and per-queue DLQs."
}

output "secret_arns" {
  value = {
    db             = { for k, s in aws_secretsmanager_secret.db : k => s.arn }
    pool_tokens    = { for k, s in aws_secretsmanager_secret.pool_token : k => s.arn }
    task_token_key = aws_secretsmanager_secret.task_token_key.arn
    admin_token    = aws_secretsmanager_secret.admin_token.arn
    encryption_key = var.enable_encryption_key_secret ? aws_secretsmanager_secret.encryption_key[0].arn : null
  }
  description = "Secrets Manager ARNs created by this module."
}

# -----------------------------------------------------------------------------
# Compute & observability outputs
# -----------------------------------------------------------------------------

output "ecs_cluster_arn" {
  value       = aws_ecs_cluster.main.arn
  description = "ARN of the ECS Fargate cluster."
}

output "ecs_service_names" {
  value = {
    core = aws_ecs_service.core.name
    web  = aws_ecs_service.web.name
  }
  description = "ECS Fargate service names."
}

output "web_alb_dns_name" {
  value       = aws_lb.web.dns_name
  description = "DNS name of the web/API Application Load Balancer."
}

output "web_alb_zone_id" {
  value       = aws_lb.web.zone_id
  description = "Route 53 hosted zone ID of the web/API Application Load Balancer (for ALIAS records)."
}

output "web_alb_arn" {
  value       = aws_lb.web.arn
  description = "ARN of the web/API Application Load Balancer."
}

output "core_internal_alb_dns_name" {
  value       = aws_lb.core_internal.dns_name
  description = "DNS name of the internal core Application Load Balancer."
}

output "lambda_function_arns" {
  value = merge(
    { for k, f in aws_lambda_function.pool : k => f.arn },
    { for k, f in aws_lambda_function.extra_pool : k => f.arn },
    { scheduler = aws_lambda_function.scheduler.arn },
    { for k, f in aws_lambda_function.collector : "collector-${k}" => f.arn },
    { for k, f in aws_lambda_function.hunt : "hunt-${k}" => f.arn },
  )
  description = "ARNs of all Lambda functions managed by this module."
}

output "lambda_role_arns" {
  value = merge(
    { for k, r in aws_iam_role.lambda_pool : k => r.arn },
    { for k, r in aws_iam_role.lambda_extra_pool : k => r.arn },
    { scheduler = aws_iam_role.lambda_scheduler.arn },
    { for k, r in aws_iam_role.lambda_collector : "collector-${k}" => r.arn },
    { for k, r in aws_iam_role.lambda_hunt : "hunt-${k}" => r.arn },
  )
  description = "IAM execution role ARNs of all Lambda functions managed by this module."
}

output "log_group_names" {
  value       = { for k, lg in aws_cloudwatch_log_group.this : k => lg.name }
  description = "CloudWatch log group names for ECS services and Lambda functions."
}

output "alarm_arns" {
  value = {
    lambda_errors    = { for k, a in aws_cloudwatch_metric_alarm.lambda_errors : k => a.arn }
    lambda_throttles = { for k, a in aws_cloudwatch_metric_alarm.lambda_throttles : k => a.arn }
    sqs_dlq_depth    = { for k, a in aws_cloudwatch_metric_alarm.sqs_dlq_depth : k => a.arn }
  }
  description = "ARNs of all CloudWatch alarms created by this module."
}

# -----------------------------------------------------------------------------
# Release targets
# -----------------------------------------------------------------------------

locals {
  # Every Lambda function with its kind and expected trigger, keyed as lambda_function_arns is.
  lambda_release_targets = merge(
    {
      for k, f in aws_lambda_function.pool : k => {
        function = f
        kind     = "pool"
        # The mapping leaves enabled unset, which AWS takes as enabled.
        trigger = { type = "sqs", enabled = true }
      }
    },
    {
      for k, f in aws_lambda_function.extra_pool : k => {
        function = f
        kind     = "extra_pool"
        # The mapping leaves enabled unset, which AWS takes as enabled.
        trigger = { type = "sqs", enabled = true }
      }
    },
    {
      scheduler = {
        function = aws_lambda_function.scheduler
        kind     = "scheduler"
        # The scheduler's rule leaves state unset, which AWS takes as ENABLED.
        trigger = { type = "schedule", enabled = true }
      }
    },
    {
      for k, f in aws_lambda_function.collector : "collector-${k}" => {
        function = f
        kind     = "collector"
        trigger = (
          contains(keys(local.sqs_collectors), k)
          ? { type = "sqs", enabled = aws_lambda_event_source_mapping.collector_sqs[k].enabled }
          : { type = "schedule", enabled = aws_cloudwatch_event_rule.collector[k].state == "ENABLED" }
        )
      }
    },
    {
      for k, f in aws_lambda_function.hunt : "hunt-${k}" => {
        function = f
        kind     = "hunt"
        trigger  = { type = "schedule", enabled = aws_cloudwatch_event_rule.hunt[k].state == "ENABLED" }
      }
    },
  )

  # An image a site pinned through image_uris is Terraform's to change, not a release tool's.
  externally_managed_images = toset([for k in local.ecr_repositories : k if lookup(var.image_uris, k, null) != null])

  # Each field is listed by hand so that no environment, secret or tag reaches the output.
  application_targets = {
    schema_version  = 1
    account_id      = local.account_id
    region          = local.region
    name_prefix     = var.name_prefix
    ecs_cluster_arn = aws_ecs_cluster.main.arn
    config_bucket   = aws_s3_bucket.config.bucket
    images = {
      for k, r in aws_ecr_repository.this : k => {
        repository_url     = r.repository_url
        externally_managed = contains(local.externally_managed_images, k)
      }
    }
    ecs_services = {
      for k, s in { core   = aws_ecs_service.core, web = aws_ecs_service.web } : k => {
        service_name       = s.name
        task_family        = k == "core" ? aws_ecs_task_definition.core.family : aws_ecs_task_definition.web.family
        container_name     = k == "core" ? local.core_container_definitions[0].name : local.web_container_definitions[0].name
        image_key          = "ace"
        externally_managed = contains(local.externally_managed_images, "ace")
      }
    }
    lambda_functions = {
      for k, t in local.lambda_release_targets : k => {
        function_name      = t.function.function_name
        function_arn       = t.function.arn
        kind               = t.kind
        architecture       = one(t.function.architectures)
        image_key          = local.lambda_images[k].image_key
        externally_managed = local.lambda_images[k].image_key == null ? true : contains(local.externally_managed_images, local.lambda_images[k].image_key)
        # The scanner keys its cache on this variable, so a release sets it to the new image URI.
        image_id_environment_variable = (
          k == "scanners" && !contains(keys(var.lambda_pools["scanners"].extra_env), "ACE_RS_SCANNER_IMAGE_ID")
          ? "ACE_RS_SCANNER_IMAGE_ID"
          : null
        )
        trigger = t.trigger
      }
    }
  }
}

output "application_targets" {
  value       = local.application_targets
  description = "Version 1 of the release targets: every ECS service and Lambda function a release updates, with the image key each runs. README.md, Release targets, documents the shape."
}
