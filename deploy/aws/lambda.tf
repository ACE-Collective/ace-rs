# -----------------------------------------------------------------------------
# Built-in pool & action Lambda functions (arm64 container images, SQS ESM
# with ReportBatchItemFailures and concurrency caps).
# -----------------------------------------------------------------------------

locals {
  lambda_pool_subnets = {
    isolated = aws_subnet.isolated[*].id
    private  = aws_subnet.private[*].id
    egress   = aws_subnet.egress[*].id
  }

  lambda_pool_security_groups = {
    isolated = [aws_security_group.isolated_lambdas.id]
    private  = [aws_security_group.private_lambdas.id]
    egress   = [aws_security_group.egress_lambdas.id]
  }

  lambda_pool_env = {
    for k, spec in local.builtin_pool_specs : k => merge(
      {
        ACE_RS_LOG         = var.log_level
        ACE_RS_LOG_FORMAT  = "json"
        ACE_RS_API_URL     = local.core_api_url
        ACE_RS_LAMBDA_MODE = spec.lambda_mode
      },
      spec.network_tier == "isolated" ? {
        ACE_RS_TASK_TMP_DIR = "/tmp/ace-rs-task-tmp"
        ACE_RS_OVERLAY      = spec.s3_config_read ? local.overlay_s3_uri : var.parsers_overlay_path
      } : {},
      spec.s3_ruleset_read ? {
        ACE_RS_RULESET_S3  = local.ruleset_s3_uri
        ACE_RS_RULESET_DIR = "/tmp/ace-rs-rulesets"
      } : {},
      spec.network_tier == "egress" ? {
        ACE_RS_OVERLAY       = local.overlay_s3_uri
        ACE_RS_BUCKET_REGION = local.region
      } : {},
      k == "lookups" ? {
        ACE_RS_CONCURRENCY = tostring(var.lambda_pools[k].batch_size)
      } : {},
      k == "scanners" ? {
        ACE_RS_SCANNER_IMAGE_ID = local.image_uris[spec.image_key]
        ACE_RS_SCANNER_TMP_DIR  = "/tmp/ace-rs-scanner-tmp"
      } : {},
      spec.needs_token ? {
        ACE_RS_POOL_TOKEN_SECRET = "aws-secret:${aws_secretsmanager_secret.pool_token[local.lambda_pool_token_secret_key[k]].name}"
      } : {},
      local.observable_types_s3_uri != null && spec.s3_config_read ? {
        ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri
      } : {},
      var.otlp_endpoint != null ? {
        ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint
      } : {},
      var.lambda_pools[k].extra_env,
    )
  }
}

resource "aws_lambda_function" "pool" {
  for_each = local.builtin_pool_specs

  function_name                  = "${var.name_prefix}-${each.key}"
  role                           = aws_iam_role.lambda_pool[each.key].arn
  package_type                   = "Image"
  image_uri                      = local.image_uris[each.value.image_key]
  architectures                  = ["arm64"]
  memory_size                    = var.lambda_pools[each.key].memory_mb
  timeout                        = var.lambda_pools[each.key].timeout_seconds
  reserved_concurrent_executions = var.lambda_pools[each.key].reserved_concurrency

  ephemeral_storage {
    size = var.lambda_pools[each.key].ephemeral_storage_mb
  }

  dynamic "image_config" {
    for_each = each.value.command != null ? [each.value.command] : []
    content {
      command = image_config.value
    }
  }

  vpc_config {
    subnet_ids         = local.lambda_pool_subnets[each.value.network_tier]
    security_group_ids = local.lambda_pool_security_groups[each.value.network_tier]
  }

  environment {
    variables = local.lambda_pool_env[each.key]
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this["lambda-${each.key}"].name
  }

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  depends_on = [
    aws_iam_role_policy.lambda_pool,
    aws_cloudwatch_log_group.this,
  ]

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}-${each.key}"
    "app.kubernetes.io/component" = each.key
  })
}

resource "aws_lambda_event_source_mapping" "pool_sqs" {
  for_each = local.builtin_pool_specs

  event_source_arn                   = aws_sqs_queue.main[each.key].arn
  function_name                      = aws_lambda_function.pool[each.key].arn
  batch_size                         = var.lambda_pools[each.key].batch_size
  maximum_batching_window_in_seconds = 0
  function_response_types            = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = var.lambda_pools[each.key].maximum_concurrency
  }

  depends_on = [aws_iam_role_policy.lambda_pool]
}

# -----------------------------------------------------------------------------
# EventBridge-triggered scheduler tick Lambda (`ace lambda scheduler`)
# -----------------------------------------------------------------------------

locals {
  scheduler_env = merge(
    {
      ACE_RS_LOG                 = var.log_level
      ACE_RS_LOG_FORMAT          = "json"
      ACE_RS_DATABASE_URL_SECRET = "aws-secret:${aws_secretsmanager_secret.db["scheduler"].name}"
      ACE_RS_BUCKET_NAME         = aws_s3_bucket.files.bucket
      ACE_RS_BUCKET_REGION       = local.region
      ACE_RS_OVERLAY             = local.overlay_s3_uri
    },
    local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
    var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
    var.scheduler_extra_env,
  )
}

resource "aws_lambda_function" "scheduler" {
  function_name                  = "${var.name_prefix}-scheduler"
  role                           = aws_iam_role.lambda_scheduler.arn
  package_type                   = "Image"
  image_uri                      = local.image_uris.ace
  architectures                  = ["arm64"]
  memory_size                    = var.scheduler_memory_mb
  timeout                        = var.scheduler_timeout_seconds
  reserved_concurrent_executions = var.scheduler_reserved_concurrency

  image_config {
    command = [var.binary_names.ace, "lambda", "scheduler"]
  }

  # Egress subnets give scheduled tasks (such as NRD list refreshes) outbound internet access via
  # the NAT Gateway while retaining Aurora access via `db_egress_lambdas`.
  vpc_config {
    subnet_ids         = aws_subnet.egress[*].id
    security_group_ids = [aws_security_group.db_egress_lambdas.id]
  }

  environment {
    variables = local.scheduler_env
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this["lambda-scheduler"].name
  }

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  depends_on = [
    aws_iam_role_policy.lambda_scheduler,
    aws_cloudwatch_log_group.this,
  ]

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}-scheduler"
    "app.kubernetes.io/component" = "scheduler"
  })
}

resource "aws_cloudwatch_event_rule" "scheduler" {
  name                = "${var.name_prefix}-scheduler-tick"
  description         = "Invokes the ace-rs scheduler tick Lambda on schedule"
  schedule_expression = var.scheduler_schedule_expression

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "scheduler" {
  rule = aws_cloudwatch_event_rule.scheduler.name
  arn  = aws_lambda_function.scheduler.arn
}

resource "aws_lambda_permission" "scheduler_eventbridge" {
  statement_id  = "AllowEventBridgeSchedulerTick"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scheduler.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.scheduler.arn
}

# -----------------------------------------------------------------------------
# Site-defined collector Lambdas (EventBridge scheduled or SQS-triggered)
# -----------------------------------------------------------------------------

resource "aws_lambda_function" "collector" {
  for_each = var.collectors

  function_name                  = "${var.name_prefix}-collector-${each.key}"
  role                           = aws_iam_role.lambda_collector[each.key].arn
  package_type                   = "Image"
  image_uri                      = coalesce(each.value.image_uri, local.image_uris.ace)
  architectures                  = ["arm64"]
  memory_size                    = each.value.memory_mb
  timeout                        = each.value.timeout_seconds
  reserved_concurrent_executions = each.value.reserved_concurrency

  ephemeral_storage {
    size = each.value.ephemeral_storage_mb
  }

  image_config {
    command = coalesce(each.value.command, [var.binary_names.ace, "lambda", "collect", each.key])
  }

  vpc_config {
    subnet_ids         = aws_subnet.egress[*].id
    security_group_ids = [aws_security_group.db_egress_lambdas.id]
  }

  environment {
    variables = merge(
      {
        ACE_RS_LOG                 = var.log_level
        ACE_RS_LOG_FORMAT          = "json"
        ACE_RS_DATABASE_URL_SECRET = "aws-secret:${aws_secretsmanager_secret.db["collector-${each.key}"].name}"
        ACE_RS_BUCKET_NAME         = aws_s3_bucket.files.bucket
        ACE_RS_BUCKET_REGION       = local.region
        ACE_RS_OVERLAY             = local.overlay_s3_uri
      },
      local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
      var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
      each.value.env,
    )
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this["lambda-collector-${each.key}"].name
  }

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  depends_on = [
    aws_iam_role_policy.lambda_collector,
    aws_cloudwatch_log_group.this,
  ]

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}-collector-${each.key}"
    "app.kubernetes.io/component" = "collector-${each.key}"
  })
}

resource "aws_lambda_event_source_mapping" "collector_sqs" {
  for_each = local.sqs_collectors

  enabled                            = each.value.enabled
  event_source_arn                   = aws_sqs_queue.main["collector-${each.key}"].arn
  function_name                      = aws_lambda_function.collector[each.key].arn
  batch_size                         = each.value.sqs_batch_size
  maximum_batching_window_in_seconds = 0
  function_response_types            = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = each.value.sqs_max_concurrency
  }

  depends_on = [aws_iam_role_policy.lambda_collector]
}

resource "aws_cloudwatch_event_rule" "collector" {
  for_each = local.scheduled_collectors

  name                = "${var.name_prefix}-collector-${each.key}"
  description         = "Invokes ace-rs collector ${each.key} on schedule"
  schedule_expression = each.value.schedule_expression
  state               = each.value.enabled ? "ENABLED" : "DISABLED"

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "collector" {
  for_each = local.scheduled_collectors

  rule = aws_cloudwatch_event_rule.collector[each.key].name
  arn  = aws_lambda_function.collector[each.key].arn
}

resource "aws_lambda_permission" "collector_eventbridge" {
  for_each = local.scheduled_collectors

  statement_id  = "AllowEventBridgeCollector"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector[each.key].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.collector[each.key].arn
}

# -----------------------------------------------------------------------------
# Site-defined hunt Lambdas (EventBridge scheduled)
# -----------------------------------------------------------------------------

resource "aws_lambda_function" "hunt" {
  for_each = var.hunts

  function_name                  = "${var.name_prefix}-hunt-${each.key}"
  role                           = aws_iam_role.lambda_hunt[each.key].arn
  package_type                   = "Image"
  image_uri                      = coalesce(each.value.image_uri, local.image_uris.ace)
  architectures                  = ["arm64"]
  memory_size                    = each.value.memory_mb
  timeout                        = each.value.timeout_seconds
  reserved_concurrent_executions = each.value.reserved_concurrency

  ephemeral_storage {
    size = each.value.ephemeral_storage_mb
  }

  image_config {
    command = coalesce(each.value.command, [var.binary_names.ace, "lambda", "hunter"])
  }

  vpc_config {
    subnet_ids         = aws_subnet.egress[*].id
    security_group_ids = [aws_security_group.db_egress_lambdas.id]
  }

  environment {
    variables = merge(
      {
        ACE_RS_LOG                 = var.log_level
        ACE_RS_LOG_FORMAT          = "json"
        ACE_RS_DATABASE_URL_SECRET = "aws-secret:${aws_secretsmanager_secret.db["hunt-${each.key}"].name}"
        ACE_RS_BUCKET_NAME         = aws_s3_bucket.files.bucket
        ACE_RS_BUCKET_REGION       = local.region
        ACE_RS_OVERLAY             = local.overlay_s3_uri
        ACE_RS_HUNTER              = "s3://${aws_s3_bucket.config.bucket}/${each.value.hunter_s3_key}"
      },
      local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
      local.signatures_s3_uri != null ? { ACE_RS_SIGNATURES_S3 = local.signatures_s3_uri } : {},
      var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
      each.value.env,
    )
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this["lambda-hunt-${each.key}"].name
  }

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  depends_on = [
    aws_iam_role_policy.lambda_hunt,
    aws_cloudwatch_log_group.this,
  ]

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}-hunt-${each.key}"
    "app.kubernetes.io/component" = "hunt-${each.key}"
  })
}

resource "aws_cloudwatch_event_rule" "hunt" {
  for_each = var.hunts

  name                = "${var.name_prefix}-hunt-${each.key}"
  description         = "Invokes ace-rs hunt runner ${each.key} on schedule"
  schedule_expression = each.value.schedule_expression
  state               = each.value.enabled ? "ENABLED" : "DISABLED"

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "hunt" {
  for_each = var.hunts

  rule = aws_cloudwatch_event_rule.hunt[each.key].name
  arn  = aws_lambda_function.hunt[each.key].arn
}

resource "aws_lambda_permission" "hunt_eventbridge" {
  for_each = var.hunts

  statement_id  = "AllowEventBridgeHunt"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.hunt[each.key].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.hunt[each.key].arn
}

# -----------------------------------------------------------------------------
# Site-defined extra SQS-backed Lambda pools (isolated credentials per pool)
# -----------------------------------------------------------------------------

resource "aws_lambda_function" "extra_pool" {
  for_each = var.extra_pools

  function_name                  = "${var.name_prefix}-${each.key}"
  role                           = aws_iam_role.lambda_extra_pool[each.key].arn
  package_type                   = "Image"
  image_uri                      = coalesce(each.value.image_uri, local.image_uris[each.value.image_key])
  architectures                  = ["arm64"]
  memory_size                    = each.value.memory_mb
  timeout                        = each.value.timeout_seconds
  reserved_concurrent_executions = each.value.reserved_concurrency

  ephemeral_storage {
    size = each.value.ephemeral_storage_mb
  }

  dynamic "image_config" {
    for_each = each.value.command != null ? [each.value.command] : []
    content {
      command = image_config.value
    }
  }

  vpc_config {
    subnet_ids         = aws_subnet.egress[*].id
    security_group_ids = [aws_security_group.egress_lambdas.id]
  }

  environment {
    variables = merge(
      {
        ACE_RS_LOG               = var.log_level
        ACE_RS_LOG_FORMAT        = "json"
        ACE_RS_API_URL           = local.core_api_url
        ACE_RS_LAMBDA_MODE       = each.value.lambda_mode
        ACE_RS_OVERLAY           = local.overlay_s3_uri
        ACE_RS_BUCKET_REGION     = local.region
        ACE_RS_POOL_TOKEN_SECRET = "aws-secret:${aws_secretsmanager_secret.pool_token[each.key].name}"
      },
      local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
      var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
      each.value.extra_env,
    )
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this["lambda-${each.key}"].name
  }

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  depends_on = [
    aws_iam_role_policy.lambda_extra_pool,
    aws_cloudwatch_log_group.this,
  ]

  tags = merge(local.common_tags, {
    Name                          = "${var.name_prefix}-${each.key}"
    "app.kubernetes.io/component" = each.key
  })
}

resource "aws_lambda_event_source_mapping" "extra_pool_sqs" {
  for_each = var.extra_pools

  event_source_arn                   = aws_sqs_queue.main[each.key].arn
  function_name                      = aws_lambda_function.extra_pool[each.key].arn
  batch_size                         = each.value.batch_size
  maximum_batching_window_in_seconds = 0
  function_response_types            = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = each.value.maximum_concurrency
  }

  depends_on = [aws_iam_role_policy.lambda_extra_pool]
}
