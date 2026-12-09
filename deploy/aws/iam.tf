# -----------------------------------------------------------------------------
# Trust policies
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# -----------------------------------------------------------------------------
# ECS Task Execution Role (image pull, awslogs shipping, container secret injection)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "ecs_execution" {
  name               = "${var.name_prefix}-ecs-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = local.common_tags
}

locals {
  ecs_execution_secret_arns = compact(concat(
    [
      aws_secretsmanager_secret.task_token_key.arn,
      aws_secretsmanager_secret.admin_token.arn,
    ],
    var.enable_encryption_key_secret ? [aws_secretsmanager_secret.encryption_key[0].arn] : [],
    [for s in aws_secretsmanager_secret.pool_token : s.arn],
  ))
}

data "aws_iam_policy_document" "ecs_execution" {
  statement {
    sid       = "EcrAuthToken"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "EcrPullAceRsImages"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
    ]
    resources = [for r in aws_ecr_repository.this : r.arn]
  }

  statement {
    sid    = "WriteEcsLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "${aws_cloudwatch_log_group.this["ecs-core"].arn}:*",
      "${aws_cloudwatch_log_group.this["ecs-web"].arn}:*",
    ]
  }

  statement {
    sid       = "ReadInjectedSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = local.ecs_execution_secret_arns
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid       = "DecryptKmsSecrets"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "ecs_execution" {
  name   = "${var.name_prefix}-ecs-execution-policy"
  role   = aws_iam_role.ecs_execution.id
  policy = data.aws_iam_policy_document.ecs_execution.json
}

# -----------------------------------------------------------------------------
# ECS Task Role: core (`ace serve --mode core`)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "ecs_core" {
  name               = "${var.name_prefix}-core-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = local.common_tags
}

data "aws_iam_policy_document" "ecs_core" {
  statement {
    sid    = "FilesBucketReadWrite"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.files.arn,
      "${aws_s3_bucket.files.arn}/*",
    ]
  }

  statement {
    sid    = "ConfigBucketRead"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid    = "SqsDispatchToQueues"
    effect = "Allow"
    actions = [
      "sqs:SendMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [for q in aws_sqs_queue.main : q.arn]
  }

  statement {
    sid       = "ReadCoreSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = concat([aws_secretsmanager_secret.db["core"].arn], var.core_extra_secret_arns)
  }

  dynamic "statement" {
    for_each = var.enable_ecs_exec ? [1] : []
    content {
      sid    = "SsmExecChannels"
      effect = "Allow"
      actions = [
        "ssmmessages:CreateControlChannel",
        "ssmmessages:CreateDataChannel",
        "ssmmessages:OpenControlChannel",
        "ssmmessages:OpenDataChannel",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid    = "KmsForS3SqsSecrets"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "ecs_core" {
  name   = "${var.name_prefix}-core-task-policy"
  role   = aws_iam_role.ecs_core.id
  policy = data.aws_iam_policy_document.ecs_core.json
}

# -----------------------------------------------------------------------------
# ECS Task Role: web (`ace serve --mode web`)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "ecs_web" {
  name               = "${var.name_prefix}-web-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = local.common_tags
}

data "aws_iam_policy_document" "ecs_web" {
  statement {
    sid    = "FilesBucketReadWrite"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.files.arn,
      "${aws_s3_bucket.files.arn}/*",
    ]
  }

  statement {
    sid    = "ConfigBucketRead"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid       = "ReadWebSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = concat([aws_secretsmanager_secret.db["web"].arn], var.web_extra_secret_arns)
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid    = "KmsForS3Secrets"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "ecs_web" {
  name   = "${var.name_prefix}-web-task-policy"
  role   = aws_iam_role.ecs_web.id
  policy = data.aws_iam_policy_document.ecs_web.json
}

# -----------------------------------------------------------------------------
# Lambda IAM Roles: built-in pool/action functions
#
# Containment note (docs/decisions/0007-aws-deployment.md):
# - parsers and sandbox hold NO S3, NO Secrets Manager and NO DB permissions.
#   They get only their own log group, Lambda VPC ENI lifecycle actions, and
#   SQS Receive/Delete/GetQueueAttributes on their own single queue (required
#   by AWS Lambda's Event Source Mapping poller; inside the isolated VPC there
#   is no SQS endpoint, no internet route and DNS Firewall blocks sqs.*).
# - yara adds read-only S3 access scoped strictly to the compiled ruleset key.
# - lookups, scanners, actions and commands read only their own pool token
#   secret plus any function-specific extra_secret_arns.
# -----------------------------------------------------------------------------

locals {
  # Map each token-bearing Lambda function to the pool token secret it reads.
  lambda_pool_token_secret_key = {
    lookups  = "lookups"
    scanners = "scanners"
    actions  = "lookups"
    commands = "parsers"
  }
}

resource "aws_iam_role" "lambda_pool" {
  for_each = local.builtin_pool_specs

  name               = "${var.name_prefix}-lambda-${each.key}-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = merge(local.common_tags, {
    "app.kubernetes.io/component" = each.key
  })
}

data "aws_iam_policy_document" "lambda_pool" {
  for_each = local.builtin_pool_specs

  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.this["lambda-${each.key}"].arn}:*"]
  }

  statement {
    sid    = "VpcEniLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "PollOwnSqsQueue"
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.main[each.key].arn]
  }

  dynamic "statement" {
    for_each = each.value.s3_ruleset_read ? [1] : []
    content {
      sid       = "ReadCompiledYaraRuleset"
      effect    = "Allow"
      actions   = ["s3:GetObject"]
      resources = ["${aws_s3_bucket.files.arn}/${var.ruleset_s3_key}"]
    }
  }

  dynamic "statement" {
    for_each = each.value.s3_config_read ? [1] : []
    content {
      sid    = "ReadConfigBucket"
      effect = "Allow"
      actions = [
        "s3:GetObject",
        "s3:ListBucket",
      ]
      resources = [
        aws_s3_bucket.config.arn,
        "${aws_s3_bucket.config.arn}/*",
      ]
    }
  }

  dynamic "statement" {
    for_each = each.value.needs_token || length(var.lambda_pools[each.key].extra_secret_arns) > 0 ? [1] : []
    content {
      sid     = "ReadOwnSecrets"
      effect  = "Allow"
      actions = ["secretsmanager:GetSecretValue"]
      resources = concat(
        each.value.needs_token ? [aws_secretsmanager_secret.pool_token[local.lambda_pool_token_secret_key[each.key]].arn] : [],
        var.lambda_pools[each.key].extra_secret_arns,
      )
    }
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid       = "KmsDecryptOwnResources"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "lambda_pool" {
  for_each = local.builtin_pool_specs

  name   = "${var.name_prefix}-lambda-${each.key}-policy"
  role   = aws_iam_role.lambda_pool[each.key].id
  policy = data.aws_iam_policy_document.lambda_pool[each.key].json
}

# -----------------------------------------------------------------------------
# Lambda IAM Role: scheduler tick (EventBridge, scoped DB secret + bucket GC)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "lambda_scheduler" {
  name               = "${var.name_prefix}-lambda-scheduler-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = merge(local.common_tags, {
    "app.kubernetes.io/component" = "scheduler"
  })
}

data "aws_iam_policy_document" "lambda_scheduler" {
  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.this["lambda-scheduler"].arn}:*"]
  }

  statement {
    sid    = "VpcEniLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadConfigBucket"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid    = "FilesBucketMaintenance"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:DeleteObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.files.arn,
      "${aws_s3_bucket.files.arn}/*",
    ]
  }

  statement {
    sid       = "ReadSchedulerSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = concat([aws_secretsmanager_secret.db["scheduler"].arn], var.scheduler_extra_secret_arns)
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid       = "KmsDecryptOwnResources"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "lambda_scheduler" {
  name   = "${var.name_prefix}-lambda-scheduler-policy"
  role   = aws_iam_role.lambda_scheduler.id
  policy = data.aws_iam_policy_document.lambda_scheduler.json
}

# -----------------------------------------------------------------------------
# Lambda IAM Roles: site-defined collectors (one isolated role per collector)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "lambda_collector" {
  for_each = var.collectors

  name               = "${var.name_prefix}-lambda-collector-${each.key}-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = merge(local.common_tags, {
    "app.kubernetes.io/component" = "collector-${each.key}"
  })
}

data "aws_iam_policy_document" "lambda_collector" {
  for_each = var.collectors

  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.this["lambda-collector-${each.key}"].arn}:*"]
  }

  statement {
    sid    = "VpcEniLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
    ]
    resources = ["*"]
  }

  dynamic "statement" {
    for_each = each.value.sqs_triggered ? [1] : []
    content {
      sid    = "PollOwnSqsQueue"
      effect = "Allow"
      actions = [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes",
      ]
      resources = [aws_sqs_queue.main["collector-${each.key}"].arn]
    }
  }

  statement {
    sid    = "ReadConfigBucket"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid    = "FilesBucketWriteSubmissions"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.files.arn,
      "${aws_s3_bucket.files.arn}/*",
    ]
  }

  statement {
    sid     = "ReadOwnSecrets"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat(
      [aws_secretsmanager_secret.db["collector-${each.key}"].arn],
      each.value.secret_arns,
    )
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid    = "KmsForS3SqsSecrets"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "lambda_collector" {
  for_each = var.collectors

  name   = "${var.name_prefix}-lambda-collector-${each.key}-policy"
  role   = aws_iam_role.lambda_collector[each.key].id
  policy = data.aws_iam_policy_document.lambda_collector[each.key].json
}

# -----------------------------------------------------------------------------
# Lambda IAM Roles: site-defined hunts (one isolated role per hunt runner)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "lambda_hunt" {
  for_each = var.hunts

  name               = "${var.name_prefix}-lambda-hunt-${each.key}-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = merge(local.common_tags, {
    "app.kubernetes.io/component" = "hunt-${each.key}"
  })
}

data "aws_iam_policy_document" "lambda_hunt" {
  for_each = var.hunts

  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.this["lambda-hunt-${each.key}"].arn}:*"]
  }

  statement {
    sid    = "VpcEniLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadConfigBucket"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid    = "FilesBucketWriteSubmissions"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.files.arn,
      "${aws_s3_bucket.files.arn}/*",
    ]
  }

  statement {
    sid     = "ReadOwnSecrets"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat(
      [aws_secretsmanager_secret.db["hunt-${each.key}"].arn],
      each.value.secret_arns,
    )
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid    = "KmsForS3Secrets"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "lambda_hunt" {
  name     = "${var.name_prefix}-lambda-hunt-${each.key}-policy"
  for_each = var.hunts
  role     = aws_iam_role.lambda_hunt[each.key].id
  policy   = data.aws_iam_policy_document.lambda_hunt[each.key].json
}

# -----------------------------------------------------------------------------
# Lambda IAM Roles: site-defined extra pools (isolated credentials per pool)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "lambda_extra_pool" {
  for_each = var.extra_pools

  name               = "${var.name_prefix}-lambda-${each.key}-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json

  tags = merge(local.common_tags, {
    "app.kubernetes.io/component" = each.key
  })
}

data "aws_iam_policy_document" "lambda_extra_pool" {
  for_each = var.extra_pools

  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.this["lambda-${each.key}"].arn}:*"]
  }

  statement {
    sid    = "VpcEniLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "PollOwnSqsQueue"
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.main[each.key].arn]
  }

  statement {
    sid    = "ReadConfigBucket"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.config.arn,
      "${aws_s3_bucket.config.arn}/*",
    ]
  }

  statement {
    sid     = "ReadOwnSecrets"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat(
      [aws_secretsmanager_secret.pool_token[each.key].arn],
      each.value.secret_arns,
    )
  }

  dynamic "statement" {
    for_each = var.enable_xray ? [1] : []
    content {
      sid    = "XRayTraces"
      effect = "Allow"
      actions = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != null ? [var.kms_key_arn] : []
    content {
      sid       = "KmsDecryptOwnResources"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "lambda_extra_pool" {
  for_each = var.extra_pools

  name   = "${var.name_prefix}-lambda-${each.key}-policy"
  role   = aws_iam_role.lambda_extra_pool[each.key].id
  policy = data.aws_iam_policy_document.lambda_extra_pool[each.key].json
}
