# -----------------------------------------------------------------------------
# ECS Cluster (Fargate ARM64)
# -----------------------------------------------------------------------------

resource "aws_ecs_cluster" "main" {
  name = "${var.name_prefix}-cluster"

  setting {
    name  = "containerInsights"
    value = var.ecs_container_insights
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-cluster"
  })
}

resource "aws_ecs_cluster_capacity_providers" "main" {
  cluster_name       = aws_ecs_cluster.main.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
  }
}

# -----------------------------------------------------------------------------
# Internal ALB for core (`ace serve --mode core`, port 8080)
# -----------------------------------------------------------------------------

resource "aws_lb" "core_internal" {
  name                       = "${var.name_prefix}-core-alb"
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.core_alb.id]
  subnets                    = aws_subnet.private[*].id
  enable_deletion_protection = var.deletion_protection
  drop_invalid_header_fields = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core-alb"
  })
}

resource "aws_lb_target_group" "core" {
  name        = "${var.name_prefix}-core-tg"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.main.id

  health_check {
    path                = "/healthz"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core-tg"
  })
}

resource "aws_lb_listener" "core" {
  load_balancer_arn = aws_lb.core_internal.arn
  port              = local.core_alb_port
  protocol          = var.core_alb_certificate_arn != null ? "HTTPS" : "HTTP"
  ssl_policy        = var.core_alb_certificate_arn != null ? "ELBSecurityPolicy-TLS13-1-2-2021-06" : null
  certificate_arn   = var.core_alb_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.core.arn
  }

  tags = local.common_tags
}

# -----------------------------------------------------------------------------
# Web / API ALB (`ace serve --mode web`, port 8000, SSE-friendly idle timeout)
# -----------------------------------------------------------------------------

resource "aws_lb" "web" {
  name                       = "${var.name_prefix}-web-alb"
  internal                   = var.web_alb_internal
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.web_alb.id]
  subnets                    = var.web_alb_internal ? aws_subnet.private[*].id : aws_subnet.public[*].id
  idle_timeout               = var.web_alb_idle_timeout
  enable_deletion_protection = var.deletion_protection
  drop_invalid_header_fields = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web-alb"
  })
}

resource "aws_lb_target_group" "web" {
  name        = "${var.name_prefix}-web-tg"
  port        = 8000
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.main.id

  health_check {
    path                = "/api/health/v1/ping"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web-tg"
  })
}

resource "aws_lb_listener" "web_https" {
  count = var.web_alb_certificate_arn != null ? 1 : 0

  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.web_alb_certificate_arn

  dynamic "mutual_authentication" {
    for_each = var.web_alb_trust_store_arn != null ? [1] : []
    content {
      mode                             = "verify"
      trust_store_arn                  = var.web_alb_trust_store_arn
      ignore_client_certificate_expiry = false
    }
  }

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }

  tags = local.common_tags
}

resource "aws_lb_listener" "web_http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  dynamic "default_action" {
    for_each = var.web_alb_certificate_arn != null ? [1] : []
    content {
      type = "redirect"
      redirect {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
  }

  dynamic "default_action" {
    for_each = var.web_alb_certificate_arn == null ? [1] : []
    content {
      type             = "forward"
      target_group_arn = aws_lb_target_group.web.arn
    }
  }

  tags = local.common_tags
}

# -----------------------------------------------------------------------------
# ECS Task Definition & Service: core (`ace serve --mode core`)
# -----------------------------------------------------------------------------

locals {
  core_base_env = merge(
    {
      ACE_RS_LOG                 = var.log_level
      ACE_RS_LOG_FORMAT          = "json"
      ACE_RS_API_LISTEN          = "0.0.0.0:8080"
      ACE_RS_DATABASE_URL_SECRET = "aws-secret:${aws_secretsmanager_secret.db["core"].name}"
      ACE_RS_BUCKET_NAME         = aws_s3_bucket.files.bucket
      ACE_RS_BUCKET_REGION       = local.region
      ACE_RS_SQS_REGION          = local.region
      ACE_RS_SQS_RESEND_SECONDS  = tostring(var.sqs_resend_seconds)
      ACE_RS_SQS_QUEUE_PARSERS   = aws_sqs_queue.main["parsers"].url
      ACE_RS_SQS_QUEUE_YARA      = aws_sqs_queue.main["yara"].url
      ACE_RS_SQS_QUEUE_SANDBOX   = aws_sqs_queue.main["sandbox"].url
      ACE_RS_SQS_QUEUE_LOOKUPS   = aws_sqs_queue.main["lookups"].url
      ACE_RS_SQS_QUEUE_SCANNERS  = aws_sqs_queue.main["scanners"].url
      ACE_RS_SQS_QUEUE_ACTIONS   = aws_sqs_queue.main["actions"].url
      ACE_RS_SQS_QUEUE_COMMANDS  = aws_sqs_queue.main["commands"].url
      ACE_RS_OVERLAY             = local.overlay_s3_uri
      ACE_RS_CONFIG_POLL_SECONDS = tostring(var.config_poll_seconds)
      # Scheduled ticks run in the dedicated EventBridge scheduler Lambda (`lambda.tf`), which sits
      # in egress subnets with NAT access for feed refreshes (e.g. NRD); disable the duplicate
      # in-process scheduler in `core`.
      ACE_RS_SCHEDULER = "false"
    },
    {
      for k in keys(var.extra_pools) :
      "ACE_RS_SQS_QUEUE_${upper(replace(k, "-", "_"))}" => aws_sqs_queue.main[k].url
    },
    local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
    local.signatures_s3_uri != null ? { ACE_RS_SIGNATURES_S3 = local.signatures_s3_uri } : {},
    var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
    var.core_extra_env,
  )

  core_container_secrets = concat(
    [
      {
        name      = "ACE_RS_TASK_TOKEN_KEY"
        valueFrom = aws_secretsmanager_secret.task_token_key.arn
      },
      {
        name      = "ACE_RS_ADMIN_TOKEN"
        valueFrom = aws_secretsmanager_secret.admin_token.arn
      },
      {
        name      = "ACE_RS_POOL_TOKEN_PARSERS"
        valueFrom = aws_secretsmanager_secret.pool_token["parsers"].arn
      },
      {
        name      = "ACE_RS_POOL_TOKEN_SANDBOX"
        valueFrom = aws_secretsmanager_secret.pool_token["sandbox"].arn
      },
      {
        name      = "ACE_RS_POOL_TOKEN_LOOKUPS"
        valueFrom = aws_secretsmanager_secret.pool_token["lookups"].arn
      },
      {
        name      = "ACE_RS_POOL_TOKEN_SCANNERS"
        valueFrom = aws_secretsmanager_secret.pool_token["scanners"].arn
      },
    ],
    [
      for k in sort(keys(var.extra_pools)) : {
        name      = "ACE_RS_POOL_TOKEN_${upper(replace(k, "-", "_"))}"
        valueFrom = aws_secretsmanager_secret.pool_token[k].arn
      }
    ],
    var.enable_encryption_key_secret ? [
      {
        name      = "ACE_RS_ENCRYPTION_KEY"
        valueFrom = aws_secretsmanager_secret.encryption_key[0].arn
      }
    ] : [],
  )

  web_base_env = merge(
    {
      ACE_RS_LOG                   = var.log_level
      ACE_RS_LOG_FORMAT            = "json"
      ACE_RS_WEB_LISTEN            = "0.0.0.0:8000"
      ACE_RS_WEB_TLS               = var.web_alb_certificate_arn != null ? "true" : "false"
      ACE_RS_SSE_KEEPALIVE_SECONDS = tostring(var.sse_keepalive_seconds)
      ACE_RS_DATABASE_URL_SECRET   = "aws-secret:${aws_secretsmanager_secret.db["web"].name}"
      ACE_RS_BUCKET_NAME           = aws_s3_bucket.files.bucket
      ACE_RS_BUCKET_REGION         = local.region
      ACE_RS_OVERLAY               = local.overlay_s3_uri
      ACE_RS_CONFIG_POLL_SECONDS   = tostring(var.config_poll_seconds)
    },
    local.observable_types_s3_uri != null ? { ACE_RS_OBSERVABLE_TYPES = local.observable_types_s3_uri } : {},
    var.otlp_endpoint != null ? { ACE_RS_OTLP_ENDPOINT = var.otlp_endpoint } : {},
    var.web_extra_env,
  )

  web_container_secrets = concat(
    [
      {
        name      = "ACE_RS_ADMIN_TOKEN"
        valueFrom = aws_secretsmanager_secret.admin_token.arn
      },
    ],
    var.enable_encryption_key_secret ? [
      {
        name      = "ACE_RS_ENCRYPTION_KEY"
        valueFrom = aws_secretsmanager_secret.encryption_key[0].arn
      }
    ] : [],
  )

  core_container_definitions = [
    {
      name      = "core"
      image     = local.image_uris.ace
      essential = true
      command   = [var.binary_names.ace, "serve", "--mode", "core"]
      # 25s lease API drain + 15s concurrent worker join + 5s Tokio runtime shutdown + 15s margin
      # for OTLP flush and signal handling (Fargate allows up to 120s).
      stopTimeout = 60
      portMappings = [
        {
          containerPort = 8080
          protocol      = "tcp"
        }
      ]
      environment = [for k in sort(keys(local.core_base_env)) : { name = k, value = local.core_base_env[k] }]
      secrets     = local.core_container_secrets
      linuxParameters = {
        initProcessEnabled = true
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.this["ecs-core"].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "core"
        }
      }
    }
  ]

  web_container_definitions = [
    {
      name      = "web"
      image     = local.image_uris.ace
      essential = true
      command   = [var.binary_names.ace, "serve", "--mode", "web"]
      # 5s web server drain + 5s concurrent config watcher join + 5s Tokio runtime shutdown + 15s
      # margin for OTLP flush and signal handling.
      stopTimeout = 30
      portMappings = [
        {
          containerPort = 8000
          protocol      = "tcp"
        }
      ]
      environment = [for k in sort(keys(local.web_base_env)) : { name = k, value = local.web_base_env[k] }]
      secrets     = local.web_container_secrets
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.this["ecs-web"].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "web"
        }
      }
    }
  ]
}

resource "aws_ecs_task_definition" "core" {
  family                   = "${var.name_prefix}-core"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = tostring(var.core_cpu)
  memory                   = tostring(var.core_memory)
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_core.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  container_definitions = jsonencode(local.core_container_definitions)
  skip_destroy          = contains(local.release_services, "core")

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core"
  })
}

resource "aws_ecs_service" "core" {
  name                               = "${var.name_prefix}-core"
  cluster                            = aws_ecs_cluster.main.id
  task_definition                    = local.selected_task_definitions.core
  desired_count                      = var.core_desired_count
  launch_type                        = "FARGATE"
  enable_execute_command             = var.enable_ecs_exec
  deployment_minimum_healthy_percent = 50
  deployment_maximum_percent         = 200
  health_check_grace_period_seconds  = 60

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.core_ecs.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.core.arn
    container_name   = "core"
    container_port   = 8080
  }

  depends_on = [aws_lb_listener.core]

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core"
  })
}

# -----------------------------------------------------------------------------
# ECS Task Definition & Service: web/API (`ace serve --mode web`)
# -----------------------------------------------------------------------------

resource "aws_ecs_task_definition" "web" {
  family                   = "${var.name_prefix}-web"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = tostring(var.web_cpu)
  memory                   = tostring(var.web_memory)
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_web.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  container_definitions = jsonencode(local.web_container_definitions)
  skip_destroy          = contains(local.release_services, "web")

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web"
  })
}

resource "aws_ecs_service" "web" {
  name                               = "${var.name_prefix}-web"
  cluster                            = aws_ecs_cluster.main.id
  task_definition                    = local.selected_task_definitions.web
  desired_count                      = var.web_desired_count
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 50
  deployment_maximum_percent         = 200
  health_check_grace_period_seconds  = 60

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.web_ecs.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.web.arn
    container_name   = "web"
    container_port   = 8000
  }

  depends_on = [aws_lb_listener.web_http, aws_lb_listener.web_https]

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web"
  })
}
