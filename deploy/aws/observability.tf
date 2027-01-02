# -----------------------------------------------------------------------------
# CloudWatch Log Groups (30-day Standard class by default, per 0007)
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "this" {
  for_each = local.all_log_group_names

  name              = each.value
  log_group_class   = "STANDARD"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_arn != null ? var.log_kms_key_arn : var.kms_key_arn

  tags = merge(local.common_tags, {
    Name = each.value
  })
}

# -----------------------------------------------------------------------------
# Optional Kinesis Data Firehose subscription filter on every log group
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "logs_firehose_assume" {
  count = var.log_firehose_destination_arn != null ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    condition {
      test     = "StringLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "logs_to_firehose" {
  count = var.log_firehose_destination_arn != null ? 1 : 0

  name               = "${var.name_prefix}-logs-to-firehose-role"
  assume_role_policy = data.aws_iam_policy_document.logs_firehose_assume[0].json

  tags = local.common_tags
}

data "aws_iam_policy_document" "logs_to_firehose" {
  count = var.log_firehose_destination_arn != null ? 1 : 0

  statement {
    sid    = "PutLogsToFirehose"
    effect = "Allow"
    actions = [
      "firehose:PutRecord",
      "firehose:PutRecordBatch",
    ]
    resources = [var.log_firehose_destination_arn]
  }
}

resource "aws_iam_role_policy" "logs_to_firehose" {
  count = var.log_firehose_destination_arn != null ? 1 : 0

  name   = "${var.name_prefix}-logs-to-firehose-policy"
  role   = aws_iam_role.logs_to_firehose[0].id
  policy = data.aws_iam_policy_document.logs_to_firehose[0].json
}

resource "aws_cloudwatch_log_subscription_filter" "firehose" {
  for_each = var.log_firehose_destination_arn != null ? aws_cloudwatch_log_group.this : {}

  name            = "${var.name_prefix}-${each.key}-firehose"
  log_group_name  = each.value.name
  filter_pattern  = var.log_firehose_filter_pattern
  destination_arn = var.log_firehose_destination_arn
  role_arn        = aws_iam_role.logs_to_firehose[0].arn

  depends_on = [aws_iam_role_policy.logs_to_firehose]
}

# -----------------------------------------------------------------------------
# CloudWatch Alarms: Lambda Errors, Lambda Throttles and SQS DLQ Depth
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  for_each = local.all_lambda_names

  alarm_name          = "${each.value}-errors"
  alarm_description   = "Lambda invocation errors (including timeout or OOM kills) on ${each.value}"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = var.alarm_period_seconds
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_sns_topic_arns
  ok_actions          = var.alarm_sns_topic_arns

  dimensions = {
    FunctionName = each.value
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "lambda_throttles" {
  for_each = local.all_lambda_names

  alarm_name          = "${each.value}-throttles"
  alarm_description   = "Lambda invocation throttles on ${each.value}"
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  statistic           = "Sum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = var.alarm_period_seconds
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_sns_topic_arns
  ok_actions          = var.alarm_sns_topic_arns

  dimensions = {
    FunctionName = each.value
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "sqs_dlq_depth" {
  for_each = aws_sqs_queue.dlq

  alarm_name          = "${each.value.name}-depth"
  alarm_description   = "Messages visible in dead-letter queue ${each.value.name}"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = var.alarm_period_seconds
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_sns_topic_arns
  ok_actions          = var.alarm_sns_topic_arns

  dimensions = {
    QueueName = each.value.name
  }

  tags = local.common_tags
}
