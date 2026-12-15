data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

data "aws_partition" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_prefix_list" "s3" {
  name = "com.amazonaws.${data.aws_region.current.region}.s3"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition
  azs        = slice(data.aws_availability_zones.available.names, 0, var.az_count)

  common_tags = merge(
    {
      "app.kubernetes.io/part-of" = "ace-rs"
      "managed-by"                = "terraform"
    },
    var.tags,
  )

  # Subnet tiers inside the main VPC (4-bit newbits -> up to 16 subnets, e.g. /20 in a /16):
  #   0..2  public   (NAT Gateways, optional internet-facing web ALB)
  #   4..6  private  (core ECS, web ECS, internal ALB, Aurora, scheduler, commands, VPC endpoints)
  #   8..10 egress   (lookups, phishkit, actions, collectors, hunts -> NAT Gateway)
  public_subnet_cidrs   = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, 4, i)]
  private_subnet_cidrs  = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, 4, i + 4)]
  egress_subnet_cidrs   = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, 4, i + 8)]
  isolated_subnet_cidrs = [for i in range(var.az_count) : cidrsubnet(var.isolated_vpc_cidr, 2, i)]

  nat_gateway_count = var.single_nat_gateway ? 1 : var.az_count

  bucket_suffix      = coalesce(var.s3_bucket_suffix, "${local.account_id}-${local.region}")
  files_bucket_name  = "${var.name_prefix}-files-${local.bucket_suffix}"
  config_bucket_name = "${var.name_prefix}-config-${local.bucket_suffix}"

  overlay_s3_uri          = "s3://${aws_s3_bucket.config.bucket}/${var.overlay_s3_key}"
  observable_types_s3_uri = var.observable_types_s3_key != null ? "s3://${aws_s3_bucket.config.bucket}/${var.observable_types_s3_key}" : null
  signatures_s3_uri       = var.signatures_s3_prefix != null ? "s3://${aws_s3_bucket.config.bucket}/${trimsuffix(var.signatures_s3_prefix, "/")}" : null
  ruleset_s3_uri          = "s3://${aws_s3_bucket.files.bucket}/${var.ruleset_s3_key}"

  # ECR repositories managed by this module.
  default_ecr_repositories = toset(["ace", "parsers", "sandbox", "lookups", "scanners"])
  ecr_repositories         = setunion(local.default_ecr_repositories, var.extra_ecr_repositories)

  image_uris = merge(
    { for k, r in aws_ecr_repository.this : k => "${r.repository_url}:${var.image_tag}" },
    {
      ace      = coalesce(var.image_uris.ace, "${aws_ecr_repository.this["ace"].repository_url}:${var.image_tag}")
      parsers  = coalesce(var.image_uris.parsers, "${aws_ecr_repository.this["parsers"].repository_url}:${var.image_tag}")
      sandbox  = coalesce(var.image_uris.sandbox, "${aws_ecr_repository.this["sandbox"].repository_url}:${var.image_tag}")
      lookups  = coalesce(var.image_uris.lookups, "${aws_ecr_repository.this["lookups"].repository_url}:${var.image_tag}")
      scanners = coalesce(var.image_uris.scanners, "${aws_ecr_repository.this["scanners"].repository_url}:${var.image_tag}")
    },
  )

  # Image of every Lambda function, keyed as lambda_function_arns is. image_key names the module ECR
  # repository whose image a function runs, or is null when the site gave the function an image_uri of
  # its own. The functions and the application_targets output both read this, so the output cannot
  # name an image a function does not run.
  lambda_images = merge(
    { for k, spec in local.builtin_pool_specs : k => { image_key = spec.image_key, image_uri = null } },
    { for k, v in var.extra_pools : k => { image_key = v.image_uri == null ? v.image_key : null, image_uri = v.image_uri } },
    { scheduler = { image_key = "ace", image_uri = null } },
    { for k, v in var.collectors : "collector-${k}" => { image_key = v.image_uri == null ? v.image_key : null, image_uri = v.image_uri } },
    { for k, v in var.hunts : "hunt-${k}" => { image_key = v.image_uri == null ? v.image_key : null, image_uri = v.image_uri } },
  )
  lambda_image_uris = {
    for k, v in local.lambda_images : k => v.image_key != null ? local.image_uris[v.image_key] : v.image_uri
  }

  core_alb_port     = var.core_alb_certificate_arn != null ? 443 : 8080
  core_alb_protocol = var.core_alb_certificate_arn != null ? "https" : "http"
  core_api_url      = "${local.core_alb_protocol}://${aws_lb.core_internal.dns_name}:${local.core_alb_port}"

  # Built-in pool/action Lambda metadata: image repository, mode/command, network tier, token need.
  builtin_pool_specs = {
    parsers = {
      image_key       = "parsers"
      lambda_mode     = "parsers"
      command         = null
      network_tier    = "isolated"
      needs_token     = false
      s3_ruleset_read = false
      s3_config_read  = var.parsers_s3_config_read
    }
    yara = {
      image_key       = "parsers"
      lambda_mode     = "yara"
      command         = null
      network_tier    = "isolated"
      needs_token     = false
      s3_ruleset_read = true
      s3_config_read  = var.parsers_s3_config_read
    }
    sandbox = {
      image_key       = "sandbox"
      lambda_mode     = "sandbox"
      command         = null
      network_tier    = "isolated"
      needs_token     = false
      s3_ruleset_read = false
      s3_config_read  = var.parsers_s3_config_read
    }
    lookups = {
      image_key       = "lookups"
      lambda_mode     = "lookups"
      command         = null
      network_tier    = "egress"
      needs_token     = true
      s3_ruleset_read = false
      s3_config_read  = true
    }
    scanners = {
      image_key       = "scanners"
      lambda_mode     = "phishkit"
      command         = null
      network_tier    = "egress"
      needs_token     = true
      s3_ruleset_read = false
      s3_config_read  = true
    }
    actions = {
      image_key       = "lookups"
      lambda_mode     = "actions"
      command         = null
      network_tier    = "egress"
      needs_token     = true
      s3_ruleset_read = false
      s3_config_read  = true
    }
    commands = {
      image_key       = "parsers"
      lambda_mode     = "commands"
      command         = [var.binary_names.parsers, "lambda", "commands"]
      network_tier    = "private"
      needs_token     = true
      s3_ruleset_read = false
      s3_config_read  = false
    }
  }

  # Pools that hold a shared pool token secret (parsers, yara and sandbox never hold one).
  token_pool_keys = toset([for k, v in local.builtin_pool_specs : k if v.needs_token])

  # SQS-triggered site collectors get a dedicated queue + DLQ + alarm alongside the 7 built-in queues.
  sqs_collectors = { for k, v in var.collectors : k => v if v.sqs_triggered }
  scheduled_collectors = {
    for k, v in var.collectors : k => v if !v.sqs_triggered
  }

  sqs_queue_configs = merge(
    {
      for k, cfg in var.lambda_pools : k => {
        visibility_timeout_seconds = coalesce(cfg.sqs_visibility_timeout, max(cfg.timeout_seconds + 60, 120))
      }
    },
    {
      for k, cfg in var.extra_pools : k => {
        visibility_timeout_seconds = coalesce(cfg.sqs_visibility_timeout, max(cfg.timeout_seconds + 60, 120))
      }
    },
    {
      for k, cfg in local.sqs_collectors : "collector-${k}" => {
        visibility_timeout_seconds = max(cfg.timeout_seconds + 60, 120)
      }
    },
  )

  # Every Lambda function key and full name (for uniform log groups and CloudWatch alarms).
  all_lambda_names = merge(
    { for k in keys(local.builtin_pool_specs) : k => "${var.name_prefix}-${k}" },
    { for k in keys(var.extra_pools) : k => "${var.name_prefix}-${k}" },
    { scheduler = "${var.name_prefix}-scheduler" },
    { for k in keys(var.collectors) : "collector-${k}" => "${var.name_prefix}-collector-${k}" },
    { for k in keys(var.hunts) : "hunt-${k}" => "${var.name_prefix}-hunt-${k}" },
  )

  # Every CloudWatch log group managed by this module (ECS services + all Lambdas).
  all_log_group_names = merge(
    {
      "ecs-core" = "/ecs/${var.name_prefix}/core"
      "ecs-web"  = "/ecs/${var.name_prefix}/web"
    },
    {
      for k, fn_name in local.all_lambda_names : "lambda-${k}" => "/aws/lambda/${fn_name}"
    },
  )

  # Isolated VPC DNS Firewall allowlist: core internal ALB + regional/global S3 + site additions.
  isolated_dns_allowlist = distinct(concat(
    [
      "${aws_lb.core_internal.dns_name}.",
      "s3.${local.region}.amazonaws.com.",
      "*.s3.${local.region}.amazonaws.com.",
      "s3.amazonaws.com.",
      "*.s3.amazonaws.com.",
    ],
    var.isolated_dns_allowlist_domains,
  ))

  isolated_s3_bucket_arns = distinct(concat(
    [
      aws_s3_bucket.files.arn,
      aws_s3_bucket.config.arn,
    ],
    var.isolated_allowed_s3_bucket_arns,
  ))

  isolated_s3_object_arns = [for arn in local.isolated_s3_bucket_arns : "${arn}/*"]

  # Private-DNS AWS VPC interface endpoints to create in the main VPC.
  # Add xray automatically when enable_xray is true, and ssmmessages when ECS Exec is enabled on
  # private subnets without NAT egress.
  interface_endpoints = setunion(
    var.interface_endpoints,
    var.enable_xray ? toset(["xray"]) : toset([]),
    var.enable_ecs_exec && !var.private_subnets_nat_egress ? toset(["ssmmessages"]) : toset([]),
  )
}
