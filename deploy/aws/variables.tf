# -----------------------------------------------------------------------------
# Core naming, tagging and shared encryption
# -----------------------------------------------------------------------------

variable "name_prefix" {
  type        = string
  description = "Short lowercase prefix applied to all resources created by this module (for example 'ace-rs' or 'ace-rs-staging')."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-22 lowercase alphanumeric characters or hyphens (starting with a letter and ending with an alphanumeric character) so derived ALB, target group and S3 bucket names stay within AWS length limits."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to every taggable resource."
}

variable "kms_key_arn" {
  type        = string
  default     = null
  description = "Optional customer-managed KMS key ARN used to encrypt Aurora, S3 buckets, ECR, SQS queues, Secrets Manager secrets and, unless log_kms_key_arn is set, the CloudWatch log groups this module manages. Uses AWS-managed encryption when null. Changing it on a running stack replaces the Aurora cluster and the ECR repositories."
}

variable "deletion_protection" {
  type        = bool
  default     = true
  description = "Enable deletion protection on Aurora and ALBs. Set to false for disposable development stacks."
}

variable "skip_final_snapshot" {
  type        = bool
  default     = false
  description = "Skip the Aurora final snapshot on destroy. Set to true only for disposable development stacks."
}

variable "secret_recovery_window_in_days" {
  type        = number
  default     = 30
  description = "Secrets Manager recovery window in days (0 for immediate deletion in dev, 7-30 in staging/production)."

  validation {
    condition     = var.secret_recovery_window_in_days == 0 || (var.secret_recovery_window_in_days >= 7 && var.secret_recovery_window_in_days <= 30)
    error_message = "secret_recovery_window_in_days must be 0 or between 7 and 30."
  }
}

# -----------------------------------------------------------------------------
# Networking (main VPC + isolated parser/sandbox VPC with DNS Firewall)
# -----------------------------------------------------------------------------

variable "vpc_cidr" {
  type        = string
  default     = "10.100.0.0/16"
  description = "CIDR block for the main VPC hosting core, web/API, Aurora, lookups, phishkit, actions, collectors, hunts and NAT gateways."

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && tonumber(split("/", var.vpc_cidr)[1]) <= 20
    error_message = "vpc_cidr must be a valid IPv4 CIDR block of /20 or larger."
  }
}

variable "isolated_vpc_cidr" {
  type        = string
  default     = "10.101.0.0/16"
  description = "CIDR block for the isolated VPC hosting hostile-file parser, YARA and sandbox Lambdas. Uses a dedicated VPC peered to the main VPC because Route 53 Resolver DNS Firewall associates at the VPC level."

  validation {
    condition     = can(cidrnetmask(var.isolated_vpc_cidr)) && tonumber(split("/", var.isolated_vpc_cidr)[1]) <= 22
    error_message = "isolated_vpc_cidr must be a valid IPv4 CIDR block of /22 or larger."
  }
}

variable "az_count" {
  type        = number
  default     = 2
  description = "Number of Availability Zones to span across subnets (2 or 3)."

  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "az_count must be 2 or 3."
  }
}

variable "single_nat_gateway" {
  type        = bool
  default     = false
  description = "Provision a single NAT Gateway shared across AZs to save cost in non-production environments. Leave false for HA."
}

variable "private_subnets_nat_egress" {
  type        = bool
  default     = false
  description = "Allow private subnets (core, web, scheduler, commands) to reach the internet through NAT. Leave false so private subnets rely on VPC interface endpoints and S3 gateway endpoint."
}

variable "interface_endpoints" {
  type        = set(string)
  default     = ["sqs", "secretsmanager", "ecr.api", "ecr.dkr", "logs", "sts"]
  description = "AWS PrivateLink interface endpoints created in the main VPC's private subnets (for example sqs, secretsmanager, ecr.api, ecr.dkr, logs, sts, xray)."
}

variable "isolated_allowed_s3_bucket_arns" {
  type        = list(string)
  default     = []
  description = "Additional S3 bucket ARNs (beyond ace-rs's own files and config buckets) permitted by the isolated VPC's S3 gateway endpoint policy."
}

variable "isolated_dns_allowlist_domains" {
  type        = list(string)
  default     = []
  description = "Additional fully-qualified domain patterns (with trailing dot, e.g. 'core.internal.example.') allowed by the isolated VPC's Route 53 Resolver DNS Firewall."
}

variable "dns_firewall_mutation_protection" {
  type        = string
  default     = "DISABLED"
  description = "Set to ENABLED to prevent accidental deletion or modification of the isolated VPC's DNS Firewall association."

  validation {
    condition     = contains(["ENABLED", "DISABLED"], var.dns_firewall_mutation_protection)
    error_message = "dns_firewall_mutation_protection must be ENABLED or DISABLED."
  }
}

# -----------------------------------------------------------------------------
# S3 buckets and configuration keys
# -----------------------------------------------------------------------------

variable "s3_bucket_suffix" {
  type        = string
  default     = null
  description = "Optional globally unique suffix for S3 bucket names. Defaults to '<account-id>-<region>'."
}

variable "s3_force_destroy" {
  type        = bool
  default     = false
  description = "Allow destroying non-empty S3 buckets. Set to true only for disposable development stacks."
}

variable "config_noncurrent_expiration_days" {
  type        = number
  default     = 90
  description = "Days to retain noncurrent versions in the versioned configuration S3 bucket."
}

variable "overlay_s3_key" {
  type        = string
  default     = "overlay.yaml"
  description = "Key in the config S3 bucket for ACE_RS_OVERLAY."
}

variable "observable_types_s3_key" {
  type        = string
  default     = null
  description = "Optional key in the config S3 bucket for ACE_RS_OBSERVABLE_TYPES."
}

variable "signatures_s3_prefix" {
  type        = string
  default     = null
  description = "Optional prefix in the config S3 bucket for ACE_RS_SIGNATURES_S3 (trailing slash omitted or included)."
}

variable "ruleset_s3_key" {
  type        = string
  default     = "rulesets/current.yara-x"
  description = "Key in the files S3 bucket holding the compiled YARA ruleset loaded by the yara Lambda at cold start."
}

variable "config_poll_seconds" {
  type        = number
  default     = 60
  description = "How often long-running processes poll versioned S3 configuration (ACE_RS_CONFIG_POLL_SECONDS)."
}

variable "parsers_s3_config_read" {
  type        = bool
  default     = false
  description = "Grant the parsers and sandbox Lambda roles read-only S3 access to the config bucket. Leave false when non-secret overlay config is baked into the image so parser and sandbox roles stay log-only."
}

variable "config_write_principal_arns" {
  type        = list(string)
  default     = []
  description = "Optional IAM principal ARNs granted read/write access to the config S3 bucket via its bucket policy (e.g. CI or operator roles syncing overlay.yaml and signatures)."
}

variable "files_write_principal_arns" {
  type        = list(string)
  default     = []
  description = "Optional IAM principal ARNs granted read/write access to the files S3 bucket via its bucket policy (e.g. CI or operator roles publishing compiled YARA rulesets)."
}

variable "parsers_overlay_path" {
  type        = string
  default     = ""
  description = "Path or s3:// URI passed as ACE_RS_OVERLAY to parsers, yara and sandbox Lambdas when parsers_s3_config_read is false. Empty string uses built-in defaults."
}

# -----------------------------------------------------------------------------
# Aurora PostgreSQL 18
# -----------------------------------------------------------------------------

variable "aurora_engine_version" {
  type        = string
  default     = "18.3"
  description = "Aurora PostgreSQL 18 engine version."

  validation {
    condition     = startswith(var.aurora_engine_version, "18.")
    error_message = "aurora_engine_version must be an Aurora PostgreSQL 18.x release (docs/decisions/0007-aws-deployment.md)."
  }
}

variable "aurora_parameter_group_family" {
  type        = string
  default     = "aurora-postgresql18"
  description = "Aurora cluster parameter group family."
}

variable "database_name" {
  type        = string
  default     = "ace_rs"
  description = "Initial PostgreSQL database name."
}

variable "database_master_username" {
  type        = string
  default     = "ace_rs_admin"
  description = "Master username for the Aurora cluster (password managed automatically in Secrets Manager)."
}

variable "aurora_instance_class" {
  type        = string
  default     = "db.serverless"
  description = "Aurora instance class ('db.serverless' for Serverless v2, or a Graviton provisioned class such as 'db.r8g.large')."
}

variable "aurora_instance_count" {
  type        = number
  default     = 2
  description = "Number of Aurora cluster instances (1 writer, plus N-1 readers)."

  validation {
    condition     = var.aurora_instance_count >= 1 && var.aurora_instance_count <= 15
    error_message = "aurora_instance_count must be between 1 and 15."
  }
}

variable "aurora_serverless_v2" {
  type = object({
    min_capacity = number
    max_capacity = number
  })
  default = {
    min_capacity = 0.5
    max_capacity = 4.0
  }
  description = "Serverless v2 ACU scaling bounds. Set to null when using provisioned instances."
}

variable "aurora_backup_retention_days" {
  type        = number
  default     = 7
  description = "Aurora automated backup retention period in days."
}

variable "aurora_extra_ingress_security_group_ids" {
  type        = list(string)
  default     = []
  description = "Optional extra security group IDs allowed to connect to Aurora on TCP 5432 (for example an admin bastion)."
}

# -----------------------------------------------------------------------------
# ECR repositories and container images
# -----------------------------------------------------------------------------

variable "ecr_image_tag_mutability" {
  type        = string
  default     = "IMMUTABLE"
  description = "ECR image tag mutability ('IMMUTABLE' or 'MUTABLE')."

  validation {
    condition     = contains(["IMMUTABLE", "MUTABLE"], var.ecr_image_tag_mutability)
    error_message = "ecr_image_tag_mutability must be IMMUTABLE or MUTABLE."
  }
}

variable "ecr_keep_image_count" {
  type        = number
  default     = 20
  description = "Number of tagged images to retain in each ECR repository."
}

variable "ecr_force_delete" {
  type        = bool
  default     = false
  description = "Allow deleting non-empty ECR repositories. Set to true only for disposable development stacks."
}

variable "extra_ecr_repositories" {
  type        = set(string)
  default     = []
  description = "Optional additional ECR repository suffixes created beside ace, parsers, sandbox, lookups and scanners."
}

variable "image_tag" {
  type        = string
  default     = "latest"
  description = "Default image tag used for module-managed ECR repositories when image_uris does not override a component."
}

variable "image_uris" {
  type = object({
    ace      = optional(string)
    parsers  = optional(string)
    sandbox  = optional(string)
    lookups  = optional(string)
    scanners = optional(string)
  })
  default     = {}
  description = "Optional explicit full ECR image URIs (with tag or @sha256 digest) overriding the module's ECR repositories."
}

variable "binary_names" {
  type = object({
    ace     = optional(string, "ace")
    parsers = optional(string, "ace-parsers")
  })
  default     = {}
  description = "Binary names inside the ace and parsers container images (override when a site builds its own binary names through ace-app)."
}

# -----------------------------------------------------------------------------
# ECS Fargate (core + web/API behind ALB)
# -----------------------------------------------------------------------------

variable "ecs_container_insights" {
  type        = string
  default     = "enabled"
  description = "ECS Cluster Container Insights setting ('enabled', 'enhanced' or 'disabled')."

  validation {
    condition     = contains(["enabled", "enhanced", "disabled"], var.ecs_container_insights)
    error_message = "ecs_container_insights must be enabled, enhanced or disabled."
  }
}

variable "core_cpu" {
  type        = number
  default     = 1024
  description = "Fargate CPU units for the core service (256, 512, 1024, 2048, 4096)."
}

variable "core_memory" {
  type        = number
  default     = 2048
  description = "Fargate memory (MiB) for the core service."
}

variable "core_desired_count" {
  type        = number
  default     = 1
  description = "Desired Fargate task count for the core service (keep at 1 until multi-core root cleanup locking is verified)."
}

variable "core_alb_certificate_arn" {
  type        = string
  default     = null
  description = "Optional ACM certificate ARN for HTTPS on the internal core ALB. Uses HTTP on port 8080 inside the VPC/peered VPC when null."
}

variable "core_extra_env" {
  type        = map(string)
  default     = {}
  description = "Optional extra non-secret environment variables for the core ECS container."
}

variable "core_extra_secret_arns" {
  type        = list(string)
  default     = []
  description = "Optional additional Secrets Manager ARNs the core ECS task role may read."
}

variable "enable_ecs_exec" {
  type        = bool
  default     = false
  description = "Enable AWS ECS Exec (SSM Session Manager) on the core Fargate service for audited operator commands such as `user create-first` and `user create-key`. Adds ssmmessages permissions on the core task role and a VPC interface endpoint when private subnets have no NAT egress."
}

variable "web_cpu" {
  type        = number
  default     = 1024
  description = "Fargate CPU units for the web/API service."
}

variable "web_memory" {
  type        = number
  default     = 2048
  description = "Fargate memory (MiB) for the web/API service."
}

variable "web_desired_count" {
  type        = number
  default     = 2
  description = "Desired Fargate task count for the web/API service."
}

variable "web_alb_internal" {
  type        = bool
  default     = true
  description = "Deploy the web/API ALB as internal (in private subnets). Set to false to deploy in public subnets."
}

variable "web_alb_ingress_cidrs" {
  type        = list(string)
  default     = ["10.0.0.0/8"]
  description = "IPv4 CIDR blocks permitted to reach the web/API ALB."
}

variable "web_alb_certificate_arn" {
  type        = string
  default     = null
  description = "Optional ACM certificate ARN for HTTPS (443) on the web/API ALB. Serves HTTP (80) when null."
}

variable "web_alb_trust_store_arn" {
  type        = string
  default     = null
  description = "Optional ALB trust store ARN to enforce mutual TLS (mode = verify) on the HTTPS (443) web/API listener."
}

variable "web_alb_idle_timeout" {
  type        = number
  default     = 300
  description = "Web/API ALB idle timeout in seconds, raised above GUI SSE keepalive quiet time (docs/decisions/0007-aws-deployment.md)."

  validation {
    condition     = var.web_alb_idle_timeout >= 60 && var.web_alb_idle_timeout <= 4000
    error_message = "web_alb_idle_timeout must be between 60 and 4000 seconds."
  }
}

variable "sse_keepalive_seconds" {
  type        = number
  default     = 30
  description = "GUI SSE keepalive comment interval (ACE_RS_SSE_KEEPALIVE_SECONDS)."
}

variable "web_extra_env" {
  type        = map(string)
  default     = {}
  description = "Optional extra non-secret environment variables for the web/API ECS container."
}

variable "web_extra_secret_arns" {
  type        = list(string)
  default     = []
  description = "Optional additional Secrets Manager ARNs the web/API ECS task role may read."
}

variable "enable_encryption_key_secret" {
  type        = bool
  default     = true
  description = "Create and wire the email archive encryption key secret (ACE_RS_ENCRYPTION_KEY) into core and web."
}

# -----------------------------------------------------------------------------
# SQS and Lambda pool functions (arm64 container images)
# -----------------------------------------------------------------------------

variable "sqs_max_receive_count" {
  type        = number
  default     = 3
  description = "Maximum SQS receives before a message redrives to the function's dead-letter queue."

  validation {
    condition     = var.sqs_max_receive_count >= 1 && var.sqs_max_receive_count <= 100
    error_message = "sqs_max_receive_count must be between 1 and 100."
  }
}

variable "sqs_resend_seconds" {
  type        = number
  default     = 60
  description = "Seconds before core's SQS sweep resends an unclaimed task (ACE_RS_SQS_RESEND_SECONDS)."
}

variable "lambda_pools" {
  type = map(object({
    memory_mb              = number
    timeout_seconds        = number
    ephemeral_storage_mb   = optional(number, 1024)
    batch_size             = number
    maximum_concurrency    = number
    reserved_concurrency   = optional(number)
    sqs_visibility_timeout = optional(number)
    extra_env              = optional(map(string), {})
    extra_secret_arns      = optional(list(string), [])
  }))
  default = {
    parsers = {
      memory_mb            = 1769
      timeout_seconds      = 300
      ephemeral_storage_mb = 2048
      batch_size           = 10
      maximum_concurrency  = 50
    }
    yara = {
      memory_mb            = 2048
      timeout_seconds      = 300
      ephemeral_storage_mb = 2048
      batch_size           = 10
      maximum_concurrency  = 30
    }
    sandbox = {
      memory_mb            = 3008
      timeout_seconds      = 600
      ephemeral_storage_mb = 4096
      batch_size           = 1
      maximum_concurrency  = 20
    }
    lookups = {
      memory_mb            = 1024
      timeout_seconds      = 120
      ephemeral_storage_mb = 1024
      batch_size           = 10
      maximum_concurrency  = 40
    }
    scanners = {
      memory_mb            = 3008
      timeout_seconds      = 900
      ephemeral_storage_mb = 4096
      batch_size           = 1
      maximum_concurrency  = 10
    }
    actions = {
      memory_mb            = 1024
      timeout_seconds      = 120
      ephemeral_storage_mb = 1024
      batch_size           = 1
      maximum_concurrency  = 10
    }
    commands = {
      memory_mb            = 512
      timeout_seconds      = 120
      ephemeral_storage_mb = 1024
      batch_size           = 1
      maximum_concurrency  = 5
    }
  }
  description = "Sizing, SQS batching, concurrency caps and extra secret ARNs for the seven built-in pool/action Lambda functions (parsers, yara, sandbox, lookups, scanners, actions, commands)."

  validation {
    condition     = toset(keys(var.lambda_pools)) == toset(["parsers", "yara", "sandbox", "lookups", "scanners", "actions", "commands"])
    error_message = "lambda_pools must contain exactly the keys: parsers, yara, sandbox, lookups, scanners, actions, commands."
  }

  validation {
    condition     = alltrue([for k, v in var.lambda_pools : v.maximum_concurrency >= 2 && v.maximum_concurrency <= 1000])
    error_message = "AWS SQS event source mapping maximum_concurrency must be between 2 and 1000."
  }
}

variable "scheduler_schedule_expression" {
  type        = string
  default     = "rate(1 minute)"
  description = "EventBridge schedule expression for the scheduler tick Lambda."
}

variable "scheduler_memory_mb" {
  type        = number
  default     = 1024
  description = "Memory (MiB) for the scheduler tick Lambda (1024 MiB gives NRD list refreshes RAM and CPU headroom)."
}

variable "scheduler_timeout_seconds" {
  type        = number
  default     = 900
  description = "Timeout (seconds) for the scheduler tick Lambda (up to 900s for initial cold bulk loads such as NRD)."
}

variable "scheduler_reserved_concurrency" {
  type        = number
  default     = 3
  description = "Reserved concurrency cap for the scheduler tick Lambda (allows fast 1-minute ticks to run alongside long tasks; Postgres row locks prevent duplicate runs)."
}

variable "scheduler_extra_env" {
  type        = map(string)
  default     = {}
  description = "Optional extra non-secret environment variables for the scheduler Lambda."
}

variable "scheduler_extra_secret_arns" {
  type        = list(string)
  default     = []
  description = "Optional extra Secrets Manager ARNs the scheduler Lambda role may read."
}

# -----------------------------------------------------------------------------
# Site-defined collector and hunt Lambdas (generic extension points)
# -----------------------------------------------------------------------------

variable "collectors" {
  type = map(object({
    enabled              = optional(bool, true)
    command              = optional(list(string))
    image_key            = optional(string, "ace")
    image_uri            = optional(string)
    memory_mb            = optional(number, 1024)
    timeout_seconds      = optional(number, 360)
    ephemeral_storage_mb = optional(number, 1024)
    reserved_concurrency = optional(number, 1)
    sqs_triggered        = optional(bool, false)
    sqs_batch_size       = optional(number, 10)
    sqs_max_concurrency  = optional(number, 10)
    schedule_expression  = optional(string, "rate(1 minute)")
    env                  = optional(map(string), {})
    secret_arns          = optional(list(string), [])
  }))
  default     = {}
  description = "Site-defined collector Lambdas. Each collector gets its own IAM role, scoped DB secret, log group, alarms and either an SQS queue + DLQ (when sqs_triggered = true) or an EventBridge schedule. Set enabled = false to deploy the function for manual testing with its schedule/SQS trigger disabled. image_key names a module ECR repository (ace by default, or one of extra_ecr_repositories) whose image_tag image it runs; image_uri runs that image instead, and application_targets then marks the function externally managed."
}

variable "hunts" {
  type = map(object({
    enabled              = optional(bool, true)
    command              = optional(list(string))
    image_key            = optional(string, "ace")
    image_uri            = optional(string)
    memory_mb            = optional(number, 1024)
    timeout_seconds      = optional(number, 1800)
    ephemeral_storage_mb = optional(number, 1024)
    reserved_concurrency = optional(number, 1)
    schedule_expression  = optional(string, "rate(1 minute)")
    hunter_s3_key        = optional(string, "hunter.json")
    env                  = optional(map(string), {})
    secret_arns          = optional(list(string), [])
  }))
  default     = {}
  description = "Site-defined hunt runner Lambdas. Each gets its own IAM role, scoped DB secret, log group, EventBridge schedule and CloudWatch alarms. Set enabled = false to deploy the function for manual testing with its EventBridge schedule disabled. image_key names a module ECR repository (ace by default, or one of extra_ecr_repositories) whose image_tag image it runs; image_uri runs that image instead, and application_targets then marks the function externally managed."
}

variable "extra_pools" {
  type = map(object({
    image_key              = optional(string, "lookups")
    image_uri              = optional(string)
    command                = optional(list(string))
    lambda_mode            = optional(string, "actions")
    memory_mb              = optional(number, 1024)
    timeout_seconds        = optional(number, 120)
    ephemeral_storage_mb   = optional(number, 1024)
    batch_size             = optional(number, 1)
    maximum_concurrency    = optional(number, 10)
    reserved_concurrency   = optional(number)
    sqs_visibility_timeout = optional(number)
    extra_env              = optional(map(string), {})
    secret_arns            = optional(list(string), [])
  }))
  default     = {}
  description = "Optional site-defined extra SQS-backed Lambda pools (for example a dedicated remediation or file-collection pool whose credentials stay isolated in its own IAM role). Each gets its own SQS queue, DLQ, pool token secret wired into core, IAM role, log group and CloudWatch alarms. image_key and image_uri choose its image as for collectors."

  validation {
    condition     = alltrue([for k, v in var.extra_pools : can(regex("^[a-z][a-z0-9_-]{1,24}$", k)) && !contains(["parsers", "yara", "sandbox", "lookups", "scanners", "actions", "commands"], k)])
    error_message = "extra_pools keys must be lowercase identifiers (2-25 chars) distinct from the built-in pool names."
  }

  validation {
    condition     = alltrue([for k, v in var.extra_pools : v.maximum_concurrency >= 2 && v.maximum_concurrency <= 1000])
    error_message = "AWS SQS event source mapping maximum_concurrency must be between 2 and 1000."
  }
}

# -----------------------------------------------------------------------------
# Observability: CloudWatch Logs, X-Ray, Alarms and optional Firehose export
# -----------------------------------------------------------------------------

variable "log_level" {
  type        = string
  default     = "info"
  description = "Default ACE_RS_LOG tracing filter level for ECS services and Lambda functions."
}

variable "log_retention_days" {
  type        = number
  default     = 30
  description = "CloudWatch Logs retention period in days (docs/decisions/0007-aws-deployment.md defaults to 30 days in Standard class)."
}

variable "log_kms_key_arn" {
  type        = string
  default     = null
  description = "Optional customer-managed KMS key ARN for the CloudWatch log groups this module manages (the log_group_names output), and nothing else. Uses kms_key_arn when null. This key and log_retention_days do not reach the two log groups AWS creates for the stack, the Aurora PostgreSQL log and ECS Container Insights: set theirs yourself. The key's policy must let the region's CloudWatch Logs service use the key (README.md, CloudWatch log group encryption and retention). If account automation sets a key or a retention on log groups, pass the same values here and in log_retention_days, or each apply undoes them."
}

variable "enable_xray" {
  type        = bool
  default     = true
  description = "Enable AWS X-Ray active tracing on Lambda functions and X-Ray permissions on IAM roles."
}

variable "otlp_endpoint" {
  type        = string
  default     = null
  description = "Optional ACE_RS_OTLP_ENDPOINT passed to ECS services and Lambda functions for OpenTelemetry trace export."
}

variable "log_firehose_destination_arn" {
  type        = string
  default     = null
  description = "Optional Kinesis Data Firehose delivery stream ARN. When set, attaches a CloudWatch Logs subscription filter to every ace-rs log group."
}

variable "log_firehose_filter_pattern" {
  type        = string
  default     = ""
  description = "CloudWatch Logs subscription filter pattern used when log_firehose_destination_arn is set."
}

variable "alarm_sns_topic_arns" {
  type        = list(string)
  default     = []
  description = "SNS topic ARNs notified by CloudWatch alarms (Lambda errors, Lambda throttles and SQS DLQ depth)."
}

variable "alarm_period_seconds" {
  type        = number
  default     = 300
  description = "Evaluation period in seconds for CloudWatch alarms."
}
