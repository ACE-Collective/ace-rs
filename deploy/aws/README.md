# ace-rs AWS Terraform Module (`deploy/aws`)

Generic Terraform module deploying `ace-rs` on AWS following
[docs/decisions/0007-aws-deployment.md](../../docs/decisions/0007-aws-deployment.md) (PLAN.md 8.12).
It contains no site names, account IDs, or vendor-specific settings; a site's private repository
instantiates it with its own images, overlay S3 paths, secrets, collectors, hunts and alarms.

## Architecture

### Network isolation (two peered VPCs)

- **Main VPC (`vpc_cidr`, default `10.100.0.0/16`):**
  - **Public subnets:** NAT Gateways (`single_nat_gateway` optional for non-production) and the
    web/API ALB when `web_alb_internal = false`.
  - **Private subnets:** `core` ECS Fargate (`ace serve --mode core`), `web` ECS Fargate
    (`ace serve --mode web`), internal core ALB, Aurora PostgreSQL 18, `scheduler` Lambda,
    `commands` Lambda, and PrivateLink interface endpoints (`sqs`, `secretsmanager`, `ecr.api`,
    `ecr.dkr`, `logs`, `sts`, `xray`). No internet route by default.
  - **Egress subnets:** `lookups`, `scanners` (phishkit), `actions`, `collectors` and `hunts`
    Lambdas with outbound internet access through NAT Gateways.
- **Isolated VPC (`isolated_vpc_cidr`, default `10.101.0.0/16`):**
  - Hosts hostile-file `parsers`, `yara` and `sandbox` Lambdas.
  - **No IGW, no NAT Gateway, no interface endpoints.**
  - Peered to the main VPC solely to reach the internal core ALB (`core_alb`).
  - **S3 Gateway VPC Endpoint** restricted by endpoint policy to ace-rs's own S3 buckets (plus any
    explicit `isolated_allowed_s3_bucket_arns`).
  - **Route 53 Resolver DNS Firewall** attached to the isolated VPC (`ALLOW` internal core ALB +
    S3 endpoints + `isolated_dns_allowlist_domains`; `BLOCK *` with `NXDOMAIN`). Using a peered
    isolated VPC enforces allowlist-only DNS on hostile-file functions without blocking arbitrary
    external DNS resolution required by `lookups` and `scanners` (AWS associates DNS Firewall rule
    groups per VPC, not per subnet).

### Compute, data and least-privilege IAM

- **Aurora PostgreSQL 18:** `aurora-postgresql` (18.x, `rds.force_ssl = 1`), supporting both
  Serverless v2 (`db.serverless`, default) and Graviton provisioned instances (`db.r8g.*`). Master
  credentials are managed automatically by Aurora in Secrets Manager; only `core`, `web`,
  `scheduler`, `collectors` and `hunts` can reach TCP 5432.
- **S3 buckets:** encrypted, public-access-blocked, TLS-only `files` bucket (content-addressed
  bytes and compiled YARA rulesets) and versioned `config` bucket (`overlay.yaml`,
  `observable_types.yaml`, `settings_file`s, signatures data).
- **ECR repositories:** `ace`, `parsers`, `sandbox`, `lookups`, `scanners` (plus
  `extra_ecr_repositories`), scan-on-push and lifecycle policies.
- **SQS queues + per-queue DLQs:** standard queues with `ReportBatchItemFailures` event source
  mappings (`maximum_batching_window_in_seconds = 0`, `scaling_config.maximum_concurrency`) for
  `parsers`, `yara`, `sandbox`, `lookups`, `scanners`, `actions`, `commands` and any
  `sqs_triggered` site collectors.
- **Least-privilege IAM:**
  - `parsers` and `sandbox` hold no `ACE_RS_POOL_TOKEN`, no Secrets Manager permissions, no S3 IAM
    permissions (presigned URLs only, unless `parsers_s3_config_read = true`) and no Aurora network
    path.
  - `yara` adds read-only `s3:GetObject` scoped strictly to `ruleset_s3_key`.
  - Every other function, collector and hunt gets its own role scoped to its own log group, its own
    Secrets Manager secrets and its own SQS queue or EventBridge trigger.
- **Observability:** 30-day `STANDARD` CloudWatch log groups, JSON logging, optional Kinesis Data
  Firehose subscription filters (`log_firehose_destination_arn`), optional X-Ray tracing, and
  CloudWatch alarms for Lambda `Errors`, Lambda `Throttles` and SQS DLQ depth.

## Populating Secrets Manager secrets

The module creates empty Secrets Manager secret shells so no credentials ever enter Terraform state.
Before starting tasks/Lambdas, populate each secret out of band:

- `<name_prefix>/db/<component>`: PostgreSQL URL (`postgres://user:pass@<aurora_endpoint>:5432/<db>?sslmode=require`)
  or JSON (`{"host":"...","port":5432,"username":"...","password":"...","dbname":"ace_rs","sslmode":"require"}`)
  for each scoped role (`core`, `web`, `scheduler`, `collector-*`, `hunt-*`).
- `<name_prefix>/task-token-key`: 64 lowercase hex characters (32 random bytes) for
  `ACE_RS_TASK_TOKEN_KEY`.
- `<name_prefix>/admin-token`: random bearer token for `ACE_RS_ADMIN_TOKEN`.
- `<name_prefix>/encryption-key`: 64 lowercase hex characters for `ACE_RS_ENCRYPTION_KEY` (when
  `enable_encryption_key_secret = true`).
- `<name_prefix>/pool-token/<pool>`: random bearer tokens for `parsers`, `sandbox`, `lookups`,
  `scanners`.

### Initial admin user & mutual TLS

- **First admin user:** set `enable_ecs_exec = true` to run `ace user create-first <username>` over
  ECS Exec on `core`, or pass `ACE_RS_BOOTSTRAP_ADMIN_SECRET = "aws-secret:<arn>"` in
  `core_extra_env` (with `<arn>` in `core_extra_secret_arns`) pointing to JSON
  `{"username":"...","password":"..."}`. `core` creates that superuser once when `service.users` is
  empty and skips it on subsequent boots once any user exists.
- **Mutual TLS on the web/API ALB:** set `web_alb_certificate_arn` and `web_alb_trust_store_arn`
  (referencing an `aws_lb_trust_store` backed by your CA chain PEM in S3) to enforce ALB-native
  mTLS (`mode = "verify"`) on HTTPS port 443.

## Developer and operator workflow

### Retrieve or set the initial admin password

When using `ACE_RS_BOOTSTRAP_ADMIN_SECRET`:

```sh
# Read a Terraform-generated or pre-populated bootstrap admin secret:
aws secretsmanager get-secret-value \
  --region <region> \
  --secret-id <name_prefix>/bootstrap-admin \
  --query SecretString --output text

# Or populate it out of band before first boot (for production):
aws secretsmanager put-secret-value \
  --region <region> \
  --secret-id <name_prefix>/bootstrap-admin \
  --secret-string '{"username":"admin","password":"<strong-password>"}'
```

Once you log in and create permanent accounts (or change the admin password), clear the bootstrap
secret value or remove `ACE_RS_BOOTSTRAP_ADMIN_SECRET`.

### Upload the mTLS CA bundle and compiled YARA ruleset

```sh
# Concatenate intermediate + root public CA certs (never upload private .p12 client certs):
cat intermediate.crt ca.crt \
  | aws s3 cp - s3://<config-bucket>/mtls/ca-bundle.pem --region <region>

# Publish a compiled yara-x ruleset for the yara Lambda:
aws s3 cp ruleset.data s3://<files-bucket>/rulesets/current.yara-x --region <region>
```

### Check ECS services, Lambda logs, and SQS DLQs

```sh
# Service rollout and running task counts:
aws ecs describe-services --region <region> \
  --cluster <name_prefix>-cluster \
  --services <name_prefix>-core <name_prefix>-web \
  --query 'services[].{name:serviceName,running:runningCount,rollout:deployments[0].rolloutState}'

# Tail core, web, or any pool Lambda (parsers, yara, sandbox, lookups, scanners, scheduler):
aws logs tail /ecs/<name_prefix>/core --region <region> --since 10m --follow
aws logs tail /aws/lambda/<name_prefix>-parsers --region <region> --since 10m --follow

# Check every DLQ for failed messages:
for q in parsers yara sandbox lookups scanners actions commands; do
  url=$(aws sqs get-queue-url --region <region> --queue-name "<name_prefix>-${q}-dlq" --query QueueUrl --output text)
  depth=$(aws sqs get-queue-attributes --region <region> --queue-url "$url" \
    --attribute-names ApproximateNumberOfMessages --query 'Attributes.ApproximateNumberOfMessages' --output text)
  echo "${q}-dlq: ${depth}"
done
```

## Release targets (`application_targets`)

The `application_targets` output says which ECS containers and Lambda functions run which image, so
that a release tool can update them without rebuilding the list from resource names. It is built
from the same locals as the resources, and each field is listed by hand: it carries no environment,
secret, tag or external image URI. `examples/application-targets.v1.json` is a synthetic copy for
writing and testing a release tool offline; `tests/module.tftest.hcl` checks it against the module.

Version 1:

| Field | Meaning |
| --- | --- |
| `schema_version` | `1`. A field removed or changed in meaning raises it; a field added does not. |
| `account_id`, `region`, `name_prefix` | Where the module deployed. |
| `ecs_cluster_arn`, `config_bucket` | The ECS cluster and the config bucket's name. |
| `images.<image key>` | Each module ECR repository: `repository_url`, and `externally_managed`, true when `image_uris` pins that image. |
| `ecs_services.core`, `ecs_services.web` | `service_name`, `task_family`, `container_name`, `image_key` and `externally_managed`. |
| `lambda_functions.<key>` | Keyed as `lambda_function_arns` is: `function_name`, `function_arn`, `kind` (`pool`, `extra_pool`, `scheduler`, `collector` or `hunt`), `architecture`, `image_key`, `externally_managed`, `image_id_environment_variable` and `trigger`. |
| `lambda_functions.<key>.image_key` | The `images` key whose image the function runs. Functions with the same key share an image (`yara` and `commands` run `parsers`). `null` when the function has an `image_uri` of its own. |
| `lambda_functions.<key>.externally_managed` | True when the function has its own `image_uri` or runs an image `image_uris` pins. A release tool leaves it alone. To bring a collector or hunt into releases, give it an `image_key` (a repository from `extra_ecr_repositories`, say) instead of an `image_uri`. |
| `lambda_functions.<key>.image_id_environment_variable` | The variable a release sets to the new image URI with the image, or `null`. The scanner keys its cache on `ACE_RS_SCANNER_IMAGE_ID`. |
| `lambda_functions.<key>.trigger` | `type` (`sqs` or `schedule`) and `enabled`, the state the module gives the trigger (`enabled = false` on a collector or hunt disables it). |

### Publishing it to a release tool

A release tool that cannot read Terraform state reads a copy that the infrastructure run publishes
after each apply, for example to the config bucket:

```sh
terraform output -json application_targets \
  | aws s3 cp - s3://<config-bucket>/release/application-targets.json --region <region>
```

or from the site's root module, with
`content = jsonencode(module.ace_rs.application_targets)` in an `aws_s3_object` or
`aws_ssm_parameter`. The copy lists targets only. It holds no credentials, no environment and no
release (which images to deploy); the release tool brings that. Before changing anything, the tool
checks that its credentials are in `account_id` and `region` and that each function and service it
will update exists with the name the copy gives. It skips externally managed targets.

The next `terraform apply` puts back the images `image_tag` and `image_uris` name, so a site that
releases outside Terraform moves `image_tag` to each release as well.

## Example site instantiation

```hcl
module "ace_rs" {
  source = "git::https://github.com/ACE-Collective/ace-rs.git//deploy/aws?ref=<tag-or-commit>"

  name_prefix        = "ace-rs-staging"
  vpc_cidr           = "10.100.0.0/16"
  isolated_vpc_cidr  = "10.101.0.0/16"
  single_nat_gateway = true

  observable_types_s3_key = "observable_types.yaml"
  signatures_s3_prefix    = "signatures"

  collectors = {
    email = {
      sqs_triggered = true
      secret_arns   = []
    }
  }

  hunts = {
    default = {
      schedule_expression = "rate(1 minute)"
      hunter_s3_key       = "hunter.json"
      secret_arns         = []
    }
  }

  alarm_sns_topic_arns = []
}
```
