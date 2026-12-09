# One standard SQS queue and one dedicated DLQ per SQS-driven Lambda function
# (parsers, yara, sandbox, lookups, scanners, actions, commands, plus any
# SQS-triggered site collectors).

resource "aws_sqs_queue" "dlq" {
  for_each = local.sqs_queue_configs

  name                      = "${var.name_prefix}-${each.key}-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = var.kms_key_arn == null ? true : null
  kms_master_key_id         = var.kms_key_arn

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-${each.key}-dlq"
    Role = "dlq"
  })
}

resource "aws_sqs_queue" "main" {
  for_each = local.sqs_queue_configs

  name                       = "${var.name_prefix}-${each.key}"
  visibility_timeout_seconds = each.value.visibility_timeout_seconds
  receive_wait_time_seconds  = 20
  message_retention_seconds  = 345600
  sqs_managed_sse_enabled    = var.kms_key_arn == null ? true : null
  kms_master_key_id          = var.kms_key_arn

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq[each.key].arn
    maxReceiveCount     = var.sqs_max_receive_count
  })

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-${each.key}"
    Role = "queue"
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "dlq" {
  for_each = local.sqs_queue_configs

  queue_url = aws_sqs_queue.dlq[each.key].id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.main[each.key].arn]
  })
}
