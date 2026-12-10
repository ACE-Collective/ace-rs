mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
      arn        = "arn:aws:iam::123456789012:root"
      user_id    = "123456789012"
    }
  }

  mock_data "aws_region" {
    defaults = {
      id     = "us-east-2"
      name   = "us-east-2"
      region = "us-east-2"
    }
  }

  mock_data "aws_partition" {
    defaults = {
      id        = "aws"
      partition = "aws"
    }
  }

  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-2a", "us-east-2b", "us-east-2c"]
    }
  }

  mock_data "aws_prefix_list" {
    defaults = {
      id   = "pl-68a54001"
      name = "com.amazonaws.us-east-2.s3"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

run "defaults_enforce_containment_and_0007_invariants" {
  command = plan

  variables {
    name_prefix = "ace-rs-test"
  }

  # Network isolation: separate isolated VPC with DNS Firewall + S3 gateway policy.
  assert {
    condition     = aws_vpc.main.cidr_block == "10.100.0.0/16" && aws_vpc.isolated.cidr_block == "10.101.0.0/16"
    error_message = "Expected main and isolated VPCs with distinct CIDRs"
  }

  assert {
    condition     = aws_route53_resolver_firewall_rule.isolated_block_all.action == "BLOCK" && aws_route53_resolver_firewall_rule.isolated_block_all.block_response == "NXDOMAIN"
    error_message = "Isolated VPC DNS Firewall must default-block unknown domains with NXDOMAIN"
  }

  assert {
    condition     = aws_vpc_endpoint.s3_isolated.vpc_endpoint_type == "Gateway"
    error_message = "Isolated VPC must attach an S3 Gateway VPC endpoint"
  }

  # Aurora PostgreSQL 18 with forced SSL and AWS-managed master secret.
  assert {
    condition     = aws_rds_cluster.aurora.engine == "aurora-postgresql" && startswith(aws_rds_cluster.aurora.engine_version, "18.")
    error_message = "Aurora must run PostgreSQL 18.x"
  }

  assert {
    condition     = aws_rds_cluster.aurora.manage_master_user_password == true
    error_message = "Aurora master password must be managed in Secrets Manager"
  }

  # Versioned config S3 bucket.
  assert {
    condition     = aws_s3_bucket_versioning.config.versioning_configuration[0].status == "Enabled"
    error_message = "Config S3 bucket must have versioning enabled"
  }

  # Containment: parsers, yara and sandbox are arm64, in isolated subnets, and carry NO pool token.
  assert {
    condition = alltrue([
      for k in ["parsers", "yara", "sandbox"] :
      contains(aws_lambda_function.pool[k].architectures, "arm64") &&
      !contains(keys(aws_lambda_function.pool[k].environment[0].variables), "ACE_RS_POOL_TOKEN") &&
      !contains(keys(aws_lambda_function.pool[k].environment[0].variables), "ACE_RS_POOL_TOKEN_SECRET")
    ])
    error_message = "parsers, yara and sandbox must be arm64 and hold no shared pool token"
  }

  # Least-privilege IAM: parsers and sandbox have NO S3 or Secrets Manager statements.
  assert {
    condition = alltrue([
      for k in ["parsers", "sandbox"] :
      length([
        for s in data.aws_iam_policy_document.lambda_pool[k].statement : s
        if anytrue([for a in s.actions : startswith(a, "s3:") || startswith(a, "secretsmanager:")])
      ]) == 0
    ])
    error_message = "parsers and sandbox IAM roles must not grant any S3 or Secrets Manager permissions by default"
  }

  # Least-privilege IAM: yara reads only the compiled ruleset from S3 and holds no Secrets Manager permissions.
  assert {
    condition = (
      length([
        for s in data.aws_iam_policy_document.lambda_pool["yara"].statement : s
        if anytrue([for a in s.actions : startswith(a, "secretsmanager:")])
      ]) == 0 &&
      length([
        for s in data.aws_iam_policy_document.lambda_pool["yara"].statement : s
        if s.sid == "ReadCompiledYaraRuleset"
      ]) == 1
    )
    error_message = "yara IAM role must read only the compiled YARA ruleset from S3 and no secrets"
  }

  # Every SQS event source mapping reports partial batch item failures with zero batching window.
  assert {
    condition = alltrue([
      for k, esm in aws_lambda_event_source_mapping.pool_sqs :
      contains(esm.function_response_types, "ReportBatchItemFailures") &&
      esm.maximum_batching_window_in_seconds == 0
    ])
    error_message = "Every SQS pool mapping must use ReportBatchItemFailures and batching window 0"
  }

  # Web ALB raises idle timeout for GUI SSE streams.
  assert {
    condition     = aws_lb.web.idle_timeout == 300
    error_message = "Web ALB idle timeout must default to 300s for SSE streams"
  }

  # CloudWatch Logs default to 30-day Standard class with no Firehose filter when unset.
  assert {
    condition = alltrue([
      for k, lg in aws_cloudwatch_log_group.this :
      lg.log_group_class == "STANDARD" && lg.retention_in_days == 30
    ])
    error_message = "All CloudWatch log groups must default to 30-day STANDARD class"
  }

  assert {
    condition     = length(aws_cloudwatch_log_subscription_filter.firehose) == 0
    error_message = "Firehose subscription filters should not be created when destination ARN is null"
  }

  # Alarms cover every built-in Lambda (7 pools + scheduler = 8) and every DLQ (7).
  assert {
    condition     = length(aws_cloudwatch_metric_alarm.lambda_errors) == 8 && length(aws_cloudwatch_metric_alarm.lambda_throttles) == 8
    error_message = "Expected Errors and Throttles alarms for all 8 built-in Lambdas"
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.sqs_dlq_depth) == 7
    error_message = "Expected DLQ depth alarms for all 7 built-in SQS queues"
  }

  assert {
    condition = (
      length(data.aws_iam_policy_document.config_bucket_tls.statement) == 1 &&
      length(data.aws_iam_policy_document.files_bucket_tls.statement) == 1
    )
    error_message = "By default S3 bucket policies must contain only the DenyInsecureTransport statement"
  }

  assert {
    condition     = aws_route53_resolver_firewall_rule.isolated_allow.firewall_domain_redirection_action == "TRUST_REDIRECTION_DOMAIN"
    error_message = "Isolated DNS Firewall allow rule must trust S3 CNAME redirection chains (e.g. s3-r-w.<region>.amazonaws.com)"
  }

  # Core disables its in-process scheduler (the EventBridge scheduler Lambda runs in egress
  # subnets for outbound feed refreshes) and scanners receive their image ID and scratch dir.
  assert {
    condition = (
      local.core_base_env["ACE_RS_SCHEDULER"] == "false" &&
      contains(keys(aws_lambda_function.pool["scanners"].environment[0].variables), "ACE_RS_SCANNER_IMAGE_ID") &&
      aws_lambda_function.pool["scanners"].environment[0].variables["ACE_RS_SCANNER_TMP_DIR"] == "/tmp/ace-rs-scanner-tmp"
    )
    error_message = "Expected core ACE_RS_SCHEDULER=false and scanners image ID / tmp dir environment variables"
  }

  # ECS stopTimeout must cover each service's full shutdown budget (HTTP drain + concurrent worker
  # join + runtime shutdown + telemetry flush headroom).
  assert {
    condition = (
      try(local.core_container_definitions[0].stopTimeout, null) == 60 &&
      try(local.web_container_definitions[0].stopTimeout, null) == 30
    )
    error_message = "Expected core stopTimeout=60 and web stopTimeout=30 in ECS container definitions"
  }
}

run "collectors_hunts_firehose_and_provisioned_aurora" {
  command = plan

  variables {
    name_prefix                  = "ace-rs-prod"
    single_nat_gateway           = false
    aurora_instance_class        = "db.r8g.large"
    aurora_serverless_v2         = null
    web_alb_certificate_arn      = "arn:aws:acm:us-east-2:123456789012:certificate/11111111-2222-3333-4444-555555555555"
    web_alb_trust_store_arn      = "arn:aws:elasticloadbalancing:us-east-2:123456789012:truststore/ace-rs-mtls/1111111111111111"
    enable_ecs_exec              = true
    config_write_principal_arns  = ["arn:aws:iam::123456789012:role/ci-config-sync"]
    files_write_principal_arns   = ["arn:aws:iam::123456789012:role/ci-ruleset-publish"]
    log_firehose_destination_arn = "arn:aws:firehose:us-east-2:123456789012:deliverystream/ace-rs-logs"
    alarm_sns_topic_arns         = ["arn:aws:sns:us-east-2:123456789012:ace-rs-alerts"]

    collectors = {
      email = {
        sqs_triggered = true
        secret_arns   = ["arn:aws:secretsmanager:us-east-2:123456789012:secret:mail-api-AbCdEf"]
      }
      feed = {
        enabled             = false
        sqs_triggered       = false
        schedule_expression = "rate(5 minutes)"
      }
    }

    hunts = {
      default = {
        enabled             = false
        schedule_expression = "rate(1 minute)"
        hunter_s3_key       = "hunter.json"
      }
    }

    binary_names = {
      ace     = "site-ace"
      parsers = "site-ace-parsers"
    }

    extra_pools = {
      remediators = {
        lambda_mode = "actions"
        secret_arns = ["arn:aws:secretsmanager:us-east-2:123456789012:secret:rem-token-AbCdEf"]
      }
    }
  }

  assert {
    condition     = length(aws_sqs_queue.main) == 9 && length(aws_sqs_queue.dlq) == 9
    error_message = "SQS-triggered collector plus extra_pool should add 2 queues and DLQs (9 total)"
  }

  assert {
    condition     = length(aws_cloudwatch_log_subscription_filter.firehose) == length(aws_cloudwatch_log_group.this)
    error_message = "Setting log_firehose_destination_arn must attach a subscription filter to every log group"
  }

  assert {
    condition = (
      length(aws_lb_listener.web_https) == 1 &&
      aws_lb_listener.web_https[0].mutual_authentication[0].mode == "verify"
    )
    error_message = "Setting web_alb_certificate_arn and web_alb_trust_store_arn must create the HTTPS 443 listener with mTLS verify mode"
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.lambda_errors) == 12
    error_message = "Expected 12 Lambda error alarms (7 pools + 1 extra_pool + scheduler + 2 collectors + 1 hunt)"
  }

  assert {
    condition     = contains(keys(aws_secretsmanager_secret.pool_token), "remediators") && contains(keys(aws_secretsmanager_secret.db), "collector-email") && contains(keys(aws_secretsmanager_secret.db), "hunt-default")
    error_message = "Extra pools must receive a pool token secret and collectors/hunts must receive scoped DB secrets"
  }

  assert {
    condition = (
      aws_lambda_event_source_mapping.collector_sqs["email"].enabled == true &&
      aws_cloudwatch_event_rule.collector["feed"].state == "DISABLED" &&
      aws_cloudwatch_event_rule.hunt["default"].state == "DISABLED"
    )
    error_message = "enabled = false must disable EventBridge rules while enabled = true keeps triggers active"
  }

  assert {
    condition = (
      aws_ecs_service.core.enable_execute_command == true &&
      contains(keys(aws_vpc_endpoint.interface), "ssmmessages")
    )
    error_message = "enable_ecs_exec = true must enable execute command on core and create the ssmmessages VPC endpoint"
  }

  assert {
    condition = (
      length(data.aws_iam_policy_document.config_bucket_tls.statement) == 2 &&
      length(data.aws_iam_policy_document.files_bucket_tls.statement) == 2 &&
      data.aws_iam_policy_document.config_bucket_tls.statement[1].sid == "AllowConfigWriters" &&
      data.aws_iam_policy_document.files_bucket_tls.statement[1].sid == "AllowFilesWriters"
    )
    error_message = "config_write_principal_arns and files_write_principal_arns must add Allow statements to the S3 bucket policies"
  }
}
