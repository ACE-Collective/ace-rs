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
- **Observability:** 30-day `STANDARD` CloudWatch log groups
  ([encryption and retention](#cloudwatch-log-group-encryption-and-retention)), JSON logging,
  optional Kinesis Data Firehose subscription filters (`log_firehose_destination_arn`), optional X-Ray tracing, and
  CloudWatch alarms for Lambda `Errors`, Lambda `Throttles` and SQS DLQ depth.

## CloudWatch log group encryption and retention

Two variables set the KMS key of the log groups this module manages, one for each ECS service and
Lambda function. The `log_group_names` output lists them.

| `kms_key_arn` | `log_kms_key_arn` | Key on the module's log groups |
| --- | --- | --- |
| null | null | None. CloudWatch Logs encrypts with its own keys. |
| set | null | `kms_key_arn` |
| null or set | set | `log_kms_key_arn` |

To encrypt these log groups on a running stack, set `log_kms_key_arn`. Terraform changes them in
place. Setting or changing `kms_key_arn` on a running stack replaces the Aurora cluster and the ECR
repositories.

If account automation sets a key or a retention on new log groups, pass the same values in
`log_kms_key_arn` and `log_retention_days`. Otherwise each apply puts the module's values back.

AWS creates two more log groups for the stack. The module's key and retention do not reach them, and
a plan does not show them. Set their key and retention yourself:

- `/aws/rds/cluster/<name_prefix>-aurora/postgresql` holds the PostgreSQL log, which can include
  statement text. By default its events
  [never expire](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraPostgreSQL.CloudWatch.Monitor.html).
- `/aws/ecs/containerinsights/<name_prefix>-cluster/performance` holds the
  [Container Insights](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/deploy-container-insights-ECS-cluster.html)
  data, unless `ecs_container_insights` is `disabled`.

Before you set either key, check its policy. Terraform cannot check it in a plan.

- The key must be symmetric and in the stack's region. Its policy must let
  `logs.<region>.amazonaws.com` use it, or the apply fails on the log groups.
- AWS also [lists KMS permissions](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html)
  for the role that runs the apply (`kms:DescribeKey`) and for the roles that write or read the
  logs. The module grants its tasks and functions nothing on `log_kms_key_arn`, and on `kms_key_arn`
  not all that AWS lists for writing logs. Grant these in the policy of whichever key the log groups
  use, limited to your account and to calls through CloudWatch Logs with the `kms:CallerAccount` and
  `kms:ViaService` conditions.

A new key can take five minutes to take effect. After that, check that new events still arrive in
the `core` log group and in one Lambda log group.

Keep the key enabled for as long as you need the logs. CloudWatch Logs cannot read events encrypted
with a disabled or deleted key, even after the log group has moved to another key or to none.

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

## Application releases outside Terraform

By default `application_release` is null. Terraform selects both service revisions and all function
images from `image_tag` and the configured overrides. This can roll back a direct AWS deployment on
the next apply. To release through AWS, pass the last verified release to each infrastructure run.
A routine release only needs AWS access, the published targets and the release record. It needs no
Terraform plan, apply, state or workspace API.

### Version 1 of `application_release`

Keep one durable record per environment. The infrastructure caller must reject a missing, unreadable
or null record. For example, use a required root variable with `nullable = false`, set
`application_release = var.application_release` in the module call and supply a JSON variable file
with the record under `application_release`. Never fall back to null on a read error.

| Field | Required value |
| --- | --- |
| `schema_version`, `release_id`, `status` | Number `1`, a nonempty build identifier and `"verified"`. Any other status blocks the run. |
| `account_id`, `region`, `name_prefix` | Strings from the target inventory, checked against the provider and module. |
| `images` | Map each distinct image key used by a managed target to its inventory `repository_url` followed by `@sha256:` and 64 lowercase hex digits. Omit unused repositories and external overrides. |
| `task_definitions` | Map `core` and `web` to the exact task definition ARNs their services use, including the revision numbers. |
| `template_sha256` | Map the same services to the last verified `application_task_template_sha256` output values. Each hash covers the configured task settings except the image and tags. |

Use the same digest for every target sharing an image key, including collectors, hunts and extra
pools. Set `ACE_RS_SCANNER_IMAGE_ID` to the full scanner digest URI. Remove any separate value in
`lambda_pools.scanners.extra_env` before handing the scanner to a release tool.
An explicit `image_uris` pin or per-function `image_uri` stays under Terraform control. With
`image_uris.ace` pinned, both task maps must be empty objects.

### Bootstrap and routine releases

1. Serialize releases and infrastructure runs with a single lock per environment. Hold it through
   verification and publication. Set a deadline for each call and wait. Terraform's state lock
   alone cannot exclude a direct AWS update.
2. Bootstrap with the running build. Read the actual task ARNs with `DescribeServices`, their
   definitions with `DescribeTaskDefinition`, running task digests with `DescribeTasks` and each
   function's `Code.ResolvedImageUri` with `GetFunction`. Check all targets against the inventory,
   including the scanner ID. For a new environment, deploy once in default mode first. For an
   existing deployment, inspect the plan for the new outputs without applying any old image pins.
   Verify the non-image settings of each live definition against the planned Terraform template
   before recording its hash. If they differ, reconcile the settings first.
3. Before changing AWS, mark the record in progress so even a crashed release blocks applies.
   If you need a rollback target, preserve a separate revision for each service before the first
   release apply. Register a copy with a database-compatible image pinned by digest, verify its
   settings, digest and `ACTIVE` status, and save the full ARN. The first apply can deregister the
   original Terraform revisions.
4. Replace any tag references with the running digests. For each service, copy its active task
   definition, change only the image and select the new revision by full ARN. Never select the
   latest family revision. For the scanner, follow [Updating the scanner](#updating-the-scanner)
   below. For other managed functions, send the digest URI to `UpdateFunctionCode`. Once all
   updates succeed and services stabilize, verify every target again, then atomically publish
   the verified record.
   For each later release, follow this procedure with the new digests and carry the hashes forward.
   If any step fails, leave the record incomplete until an operator reconciles all targets.
5. Before every plan and immediately before applying, check the record version and inventory,
   compare every live target with the verified record and confirm the lock is still yours. Discard
   saved plans on any change or lock loss. The module checks active service ARNs and task images
   during refresh. It cannot tell whether a saved plan or a Lambda digest became stale afterward.

### Updating the scanner

Lambda can [invoke a function between code and configuration updates](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html).
A job in that gap can cache a result under the wrong scanner ID. At bootstrap and on each
release, hold the environment lock and keep the record in progress through these steps.

1. Find the scanner's SQS mapping with `ListEventSourceMappings`. Save its UUID and original
   state (`Enabled` or `Disabled`) in the durable in-progress record. If enabled, call
   `UpdateEventSourceMapping` with `Enabled=false`. Wait for `GetEventSourceMapping` to report
   `Disabled` before either function update. Prevent any other callers from invoking the scanner.
2. Send the digest URI to `UpdateFunctionCode`. Wait for `LastUpdateStatus=Successful`. Then call
   `UpdateFunctionConfiguration` with `ACE_RS_SCANNER_IMAGE_ID` set to that URI and all other
   environment variables preserved. Wait again for `LastUpdateStatus=Successful`.
3. Read `GetFunction` and check that both `Code.ResolvedImageUri` and the scanner ID equal the
   intended digest URI. Only then restore the saved mapping state. Leave a previously disabled
   mapping off. Wait for `GetEventSourceMapping` to confirm that state before publishing.

On error, timeout or interruption, keep the record incomplete and alert an operator. Jobs can
stay queued while the mapping is off. Under the lock, read the saved state and check AWS again.
If the update is incomplete, confirm the mapping is disabled before finishing the update or
restoring the previous verified build and ID. Repeat step 3 and verify all targets before
publishing.

### Infrastructure changes and return to managed mode

Terraform continues to manage IAM, networking, sizing, secret references, environment and triggers.
After a direct release it can register new task templates with the active digest without moving
either service. The [AWS provider](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/ecs/task_definition.go#L723-L735)
retains a replaced revision only if its prior state already has `skip_destroy = true`. The first
release apply sets that flag on the new templates. Later replacements retain those revisions.
Deregister obsolete revisions only after checking running services and rollback needs.

A change to a task template, such as `core_cpu`, fails validation and names the services that
need new revisions. Review the change and set `apply_task_templates = ["core"]` in the module
call for that apply if only core changed. The list must match exactly. Terraform selects the new
template with the verified digest for those services. Under the same lock, block further runs
until the rollout stabilizes, verify the settings and digest, replace the recorded ARNs and hashes,
publish the refreshed targets and clear `apply_task_templates`. Review a fresh plan before
unlocking. Do the same reconciliation after a partial apply.

To return to Terraform control, freeze direct releases under the lock. Pin every built-in image
in `image_uris` to its verified digest and each custom image in the corresponding `image_uri`.
Keep existing overrides. Set `application_release = null` and clear `apply_task_templates`.
Check that the plan selects the same build everywhere, including the scanner ID. Apply and wait
for the services to stabilize before retiring the release record. Never redeploy an older build
against an incompatible database schema.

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
