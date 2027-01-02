mock_provider "aws" {
  source = "./tests"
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
    condition     = alltrue([for lg in aws_cloudwatch_log_group.this : lg.kms_key_id == null])
    error_message = "CloudWatch log groups must have no KMS key when neither kms_key_arn nor log_kms_key_arn is set"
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

  # application_targets lists exactly the module's ECR repositories, ECS services and Lambda
  # functions, each with only the documented fields.
  assert {
    condition = (
      toset(keys(output.application_targets.images)) == toset(keys(aws_ecr_repository.this)) &&
      toset(keys(output.application_targets.lambda_functions)) == toset(concat(
        keys(aws_lambda_function.pool),
        keys(aws_lambda_function.extra_pool),
        ["scheduler"],
        [for k in keys(aws_lambda_function.collector) : "collector-${k}"],
        [for k in keys(aws_lambda_function.hunt) : "hunt-${k}"],
      )) &&
      toset(keys(output.application_targets.ecs_services)) == toset(["core", "web"])
    )
    error_message = "application_targets must list exactly the module's repositories, services and functions"
  }

  assert {
    condition = (
      toset(keys(output.application_targets)) == toset(["schema_version", "account_id", "region", "name_prefix", "ecs_cluster_arn", "config_bucket", "images", "ecs_services", "lambda_functions"]) &&
      output.application_targets.schema_version == 1 &&
      alltrue([for i in values(output.application_targets.images) : toset(keys(i)) == toset(["repository_url", "externally_managed"])]) &&
      alltrue([for s in values(output.application_targets.ecs_services) : toset(keys(s)) == toset(["service_name", "task_family", "container_name", "image_key", "externally_managed"])]) &&
      alltrue([
        for f in values(output.application_targets.lambda_functions) :
        toset(keys(f)) == toset(["function_name", "function_arn", "kind", "architecture", "image_key", "externally_managed", "image_id_environment_variable", "trigger"]) &&
        toset(keys(f.trigger)) == toset(["type", "enabled"])
      ])
    )
    error_message = "application_targets must carry only the fields README.md documents"
  }

  # yara and commands share the parsers image and actions shares lookups'; only the scanner names
  # its image ID variable; nothing is externally managed without an override.
  assert {
    condition = (
      output.application_targets.lambda_functions["yara"].image_key == "parsers" &&
      output.application_targets.lambda_functions["commands"].image_key == "parsers" &&
      output.application_targets.lambda_functions["actions"].image_key == "lookups" &&
      output.application_targets.lambda_functions["scheduler"].image_key == "ace" &&
      output.application_targets.lambda_functions["scanners"].image_id_environment_variable == "ACE_RS_SCANNER_IMAGE_ID" &&
      length([for k, f in output.application_targets.lambda_functions : k if f.image_id_environment_variable != null]) == 1 &&
      !anytrue([for f in values(output.application_targets.lambda_functions) : f.externally_managed]) &&
      !anytrue([for i in values(output.application_targets.images) : i.externally_managed]) &&
      alltrue([for f in values(output.application_targets.lambda_functions) : f.architecture == "arm64" && f.trigger.enabled]) &&
      output.application_targets.ecs_services["core"].container_name == "core" &&
      output.application_targets.ecs_services["web"].task_family == "ace-rs-test-web"
    )
    error_message = "application_targets must map shared images, the scanner image ID and enabled triggers"
  }
}

run "kms_key_arn_alone_encrypts_log_groups" {
  command = plan

  variables {
    name_prefix = "ace-rs-test"
    kms_key_arn = "arn:aws:kms:us-east-2:123456789012:key/11111111-1111-1111-1111-111111111111"
  }

  assert {
    condition     = toset([for lg in aws_cloudwatch_log_group.this : lg.kms_key_id]) == toset([var.kms_key_arn])
    error_message = "Every CloudWatch log group must use kms_key_arn when log_kms_key_arn is null"
  }
}

# Apply, because a plan leaves the keys AWS picks for Aurora unknown. The mock provider fills them in.
# Its own state keeps the applied resources out of the runs below.
run "log_kms_key_arn_alone_encrypts_only_log_groups" {
  command   = apply
  state_key = "log_kms_key_arn_alone"

  variables {
    name_prefix                  = "ace-rs-test"
    enable_encryption_key_secret = true
    log_kms_key_arn              = "arn:aws:kms:us-east-2:123456789012:key/22222222-2222-2222-2222-222222222222"

    # One of each, so that the IAM policy of every kind of function exists in this run.
    collectors  = { email = { sqs_triggered = true } }
    hunts       = { default = { schedule_expression = "rate(1 minute)", hunter_s3_key = "hunter.json" } }
    extra_pools = { remediators = { lambda_mode = "actions" } }
  }

  assert {
    condition     = toset([for lg in aws_cloudwatch_log_group.this : lg.kms_key_id]) == toset([var.log_kms_key_arn])
    error_message = "Every CloudWatch log group must use log_kms_key_arn when it is set"
  }

  assert {
    condition = (
      aws_rds_cluster.aurora.kms_key_id != var.log_kms_key_arn &&
      aws_rds_cluster.aurora.master_user_secret_kms_key_id != var.log_kms_key_arn
    )
    error_message = "log_kms_key_arn must not reach Aurora, whose cluster AWS replaces on a key change"
  }

  assert {
    condition = alltrue([
      for e in [for r in aws_ecr_repository.this : r.encryption_configuration[0]] :
      e.encryption_type == "AES256" && e.kms_key != var.log_kms_key_arn
    ])
    error_message = "log_kms_key_arn must not reach ECR, whose repositories AWS replaces on a key change"
  }

  assert {
    condition = alltrue([
      for e in [
        for c in [aws_s3_bucket_server_side_encryption_configuration.files, aws_s3_bucket_server_side_encryption_configuration.config] :
        one(one(c.rule).apply_server_side_encryption_by_default)
      ] : e.sse_algorithm == "AES256" && e.kms_master_key_id != var.log_kms_key_arn
    ])
    error_message = "log_kms_key_arn must not reach the S3 buckets"
  }

  assert {
    condition = alltrue([
      for q in concat(values(aws_sqs_queue.main), values(aws_sqs_queue.dlq)) :
      q.sqs_managed_sse_enabled && q.kms_master_key_id == null
    ])
    error_message = "log_kms_key_arn must not reach the SQS queues"
  }

  assert {
    condition = alltrue([
      for s in concat(
        values(aws_secretsmanager_secret.db),
        values(aws_secretsmanager_secret.pool_token),
        aws_secretsmanager_secret.encryption_key,
        [aws_secretsmanager_secret.task_token_key, aws_secretsmanager_secret.admin_token],
      ) : s.kms_key_id == null
    ])
    error_message = "log_kms_key_arn must not reach the Secrets Manager secrets"
  }

  assert {
    condition = alltrue([
      for s in flatten([
        for d in concat(
          [
            data.aws_iam_policy_document.ecs_execution,
            data.aws_iam_policy_document.ecs_core,
            data.aws_iam_policy_document.ecs_web,
            data.aws_iam_policy_document.lambda_scheduler,
          ],
          values(data.aws_iam_policy_document.lambda_pool),
          values(data.aws_iam_policy_document.lambda_collector),
          values(data.aws_iam_policy_document.lambda_hunt),
          values(data.aws_iam_policy_document.lambda_extra_pool),
        ) : d.statement
      ]) : !contains(s.resources, var.log_kms_key_arn)
    ])
    error_message = "log_kms_key_arn must not reach the IAM policies of the tasks and functions"
  }
}

run "log_kms_key_arn_overrides_kms_key_arn_for_log_groups" {
  command = plan

  variables {
    name_prefix     = "ace-rs-test"
    kms_key_arn     = "arn:aws:kms:us-east-2:123456789012:key/11111111-1111-1111-1111-111111111111"
    log_kms_key_arn = "arn:aws:kms:us-east-2:123456789012:key/22222222-2222-2222-2222-222222222222"
  }

  assert {
    condition     = toset([for lg in aws_cloudwatch_log_group.this : lg.kms_key_id]) == toset([var.log_kms_key_arn])
    error_message = "Every CloudWatch log group must use log_kms_key_arn when both keys are set"
  }

  assert {
    condition     = aws_rds_cluster.aurora.kms_key_id == var.kms_key_arn
    error_message = "Aurora must keep kms_key_arn when log_kms_key_arn is also set"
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

  assert {
    condition = (
      toset(keys(output.application_targets.lambda_functions)) == toset(concat(
        keys(aws_lambda_function.pool),
        keys(aws_lambda_function.extra_pool),
        ["scheduler"],
        [for k in keys(aws_lambda_function.collector) : "collector-${k}"],
        [for k in keys(aws_lambda_function.hunt) : "hunt-${k}"],
      )) &&
      length(output.application_targets.lambda_functions) == 12 &&
      output.application_targets.lambda_functions["remediators"].kind == "extra_pool" &&
      output.application_targets.lambda_functions["collector-email"].trigger == { type = "sqs", enabled = true } &&
      output.application_targets.lambda_functions["collector-feed"].trigger == { type = "schedule", enabled = false } &&
      output.application_targets.lambda_functions["hunt-default"].trigger == { type = "schedule", enabled = false }
    )
    error_message = "application_targets must list every optional pool, collector and hunt with its trigger state"
  }
}

# Apply against the mock provider, so computed values (ARNs, repository URLs) are known, with the
# inputs behind examples/application-targets.v1.json and a sentinel in every free-form input.
run "application_targets_match_the_example_and_carry_no_configuration" {
  command = apply

  variables {
    name_prefix            = "ace-rs-example"
    image_tag              = "release-1"
    extra_ecr_repositories = ["site-collectors"]
    image_uris = {
      sandbox = "123456789012.dkr.ecr.us-east-2.amazonaws.com/pinned-sandbox@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    }
    tags                = { sentinel = "SENTINEL-tag" }
    core_extra_env      = { SENTINEL_CORE = "SENTINEL-core-env" }
    web_extra_env       = { SENTINEL_WEB = "SENTINEL-web-env" }
    scheduler_extra_env = { SENTINEL_SCHEDULER = "SENTINEL-scheduler-env" }

    extra_pools = {
      remediators = {
        extra_env   = { SENTINEL_POOL = "SENTINEL-pool-env" }
        secret_arns = ["arn:aws:secretsmanager:us-east-2:123456789012:secret:SENTINEL-pool-secret"]
      }
      enrichers = {
        image_uri = "123456789012.dkr.ecr.us-east-2.amazonaws.com/site-enricher:SENTINEL-pool-image"
      }
    }

    collectors = {
      email = {
        sqs_triggered = true
        image_key     = "site-collectors"
        env           = { SENTINEL_COLLECTOR = "SENTINEL-collector-env" }
        secret_arns   = ["arn:aws:secretsmanager:us-east-2:123456789012:secret:SENTINEL-collector-secret"]
      }
      feed = {
        enabled = false
      }
      archive = {
        image_uri = "123456789012.dkr.ecr.us-east-2.amazonaws.com/site-archiver:SENTINEL-collector-image"
      }
    }

    hunts = {
      default = {
        image_uri = "123456789012.dkr.ecr.us-east-2.amazonaws.com/site-hunter:SENTINEL-external-tag"
        env       = { SENTINEL_HUNT = "SENTINEL-hunt-env" }
      }
    }
  }

  # Functions run the image their image key names: shared parser image, custom image key, external
  # override, and a pinned component image.
  assert {
    condition = (
      aws_lambda_function.pool["yara"].image_uri == "${aws_ecr_repository.this["parsers"].repository_url}:release-1" &&
      aws_lambda_function.pool["commands"].image_uri == aws_lambda_function.pool["parsers"].image_uri &&
      aws_lambda_function.collector["email"].image_uri == "${aws_ecr_repository.this["site-collectors"].repository_url}:release-1" &&
      aws_lambda_function.collector["feed"].image_uri == "${aws_ecr_repository.this["ace"].repository_url}:release-1" &&
      aws_lambda_function.hunt["default"].image_uri == var.hunts["default"].image_uri &&
      aws_lambda_function.extra_pool["enrichers"].image_uri == var.extra_pools["enrichers"].image_uri &&
      aws_lambda_function.extra_pool["remediators"].image_uri == "${aws_ecr_repository.this["lookups"].repository_url}:release-1" &&
      aws_lambda_function.collector["archive"].image_uri == var.collectors["archive"].image_uri &&
      aws_lambda_function.pool["sandbox"].image_uri == var.image_uris.sandbox &&
      aws_lambda_function.pool["scanners"].environment[0].variables["ACE_RS_SCANNER_IMAGE_ID"] == aws_lambda_function.pool["scanners"].image_uri
    )
    error_message = "Each function must run the image its image key or override names"
  }

  # Every function the output gives an image key runs that repository's image, and every ARN and
  # repository URL is the resource's own.
  assert {
    condition = alltrue(concat(
      [
        for k, f in output.application_targets.lambda_functions :
        f.image_key == null || startswith(
          one([for n, fn in merge(aws_lambda_function.pool, aws_lambda_function.extra_pool, { scheduler = aws_lambda_function.scheduler }, { for c, x in aws_lambda_function.collector : "collector-${c}" => x }, { for h, x in aws_lambda_function.hunt : "hunt-${h}" => x }) : fn.image_uri if n == k]),
          "${output.application_targets.images[f.image_key].repository_url}:",
        ) || f.externally_managed
      ],
      [for k, f in aws_lambda_function.pool : output.application_targets.lambda_functions[k].function_arn == f.arn],
      [for k, f in aws_lambda_function.collector : output.application_targets.lambda_functions["collector-${k}"].function_arn == f.arn],
      [for k, r in aws_ecr_repository.this : output.application_targets.images[k].repository_url == r.repository_url],
      [output.application_targets.ecs_cluster_arn == aws_ecs_cluster.main.arn],
    ))
    error_message = "application_targets must name each function's own ARN and the repository of the image it runs"
  }

  # Everything but the values the mock provider invents (ARNs, repository URLs) matches the
  # checked-in example, compared as JSON so that types do not matter.
  assert {
    condition = (
      jsonencode({ for k, v in output.application_targets : k => v if !contains(["ecs_cluster_arn", "images", "lambda_functions"], k) }) ==
      jsonencode({ for k, v in jsondecode(file("examples/application-targets.v1.json")) : k => v if !contains(["ecs_cluster_arn", "images", "lambda_functions"], k) }) &&
      jsonencode({ for k, i in output.application_targets.images : k => i.externally_managed }) ==
      jsonencode({ for k, i in jsondecode(file("examples/application-targets.v1.json")).images : k => i.externally_managed }) &&
      jsonencode({ for k, f in output.application_targets.lambda_functions : k => { for field, v in f : field => v if field != "function_arn" } }) ==
      jsonencode({ for k, f in jsondecode(file("examples/application-targets.v1.json")).lambda_functions : k => { for field, v in f : field => v if field != "function_arn" } })
    )
    error_message = "examples/application-targets.v1.json must match the output for its inputs"
  }

  # An external override on a hunt, an extra pool or a collector is externally managed and has no
  # image key; a pinned component image marks its repository and every target that runs it.
  assert {
    condition = (
      alltrue([
        for k in ["hunt-default", "enrichers", "collector-archive"] :
        output.application_targets.lambda_functions[k].image_key == null &&
        output.application_targets.lambda_functions[k].externally_managed
      ]) &&
      output.application_targets.lambda_functions["remediators"].image_key == "lookups" &&
      !output.application_targets.lambda_functions["remediators"].externally_managed &&
      output.application_targets.lambda_functions["collector-email"].image_key == "site-collectors" &&
      !output.application_targets.lambda_functions["collector-email"].externally_managed &&
      output.application_targets.images["sandbox"].externally_managed &&
      output.application_targets.lambda_functions["sandbox"].externally_managed &&
      !output.application_targets.images["parsers"].externally_managed
    )
    error_message = "External overrides must be externally managed, and custom image keys mapped"
  }

  assert {
    condition     = !strcontains(jsonencode(output.application_targets), "SENTINEL")
    error_message = "application_targets must carry no environment, secret, tag or external image value"
  }
}

# The other side of three application_targets branches: a site that sets the scanner's image ID
# variable itself, a disabled SQS collector, and a pinned ace image that the ECS services run.
run "application_targets_leave_site_overrides_to_terraform" {
  command = plan

  variables {
    name_prefix = "ace-rs-test"
    image_uris = {
      ace = "123456789012.dkr.ecr.us-east-2.amazonaws.com/pinned-ace:1"
    }

    lambda_pools = {
      parsers  = { memory_mb = 1769, timeout_seconds = 300, batch_size = 10, maximum_concurrency = 50 }
      yara     = { memory_mb = 2048, timeout_seconds = 300, batch_size = 10, maximum_concurrency = 30 }
      sandbox  = { memory_mb = 3008, timeout_seconds = 600, batch_size = 1, maximum_concurrency = 20 }
      lookups  = { memory_mb = 1024, timeout_seconds = 120, batch_size = 10, maximum_concurrency = 40 }
      actions  = { memory_mb = 1024, timeout_seconds = 120, batch_size = 1, maximum_concurrency = 10 }
      commands = { memory_mb = 512, timeout_seconds = 120, batch_size = 1, maximum_concurrency = 5 }
      scanners = {
        memory_mb           = 3008
        timeout_seconds     = 900
        batch_size          = 1
        maximum_concurrency = 10
        extra_env           = { ACE_RS_SCANNER_IMAGE_ID = "site-scanner-id" }
      }
    }

    collectors = {
      queued = {
        enabled       = false
        sqs_triggered = true
      }
    }
  }

  assert {
    condition = (
      output.application_targets.lambda_functions["scanners"].image_id_environment_variable == null &&
      length([for k, f in output.application_targets.lambda_functions : k if f.image_id_environment_variable != null]) == 0
    )
    error_message = "A scanner whose extra_env sets ACE_RS_SCANNER_IMAGE_ID must name no image ID variable"
  }

  assert {
    condition     = output.application_targets.lambda_functions["collector-queued"].trigger == { type = "sqs", enabled = false }
    error_message = "A disabled SQS collector must report its trigger disabled"
  }

  assert {
    condition = (
      alltrue([for s in values(output.application_targets.ecs_services) : s.externally_managed]) &&
      output.application_targets.images["ace"].externally_managed &&
      output.application_targets.lambda_functions["scheduler"].externally_managed &&
      !output.application_targets.lambda_functions["parsers"].externally_managed
    )
    error_message = "A pinned ace image must mark the ECS services and the functions that run it externally managed"
  }
}
