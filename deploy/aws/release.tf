variable "application_release" {
  description = "Last verified application release, as described in README.md. Null leaves image and revision selection with Terraform."
  type = object({
    schema_version   = number
    release_id       = string
    status           = string
    account_id       = string
    region           = string
    name_prefix      = string
    images           = map(string)
    task_definitions = map(string)
    template_sha256  = map(string)
  })
  default = null

  validation {
    condition = var.application_release == null ? true : try(
      var.application_release.schema_version == 1 &&
      trimspace(var.application_release.release_id) != "" &&
      var.application_release.status == "verified" &&
      var.application_release.account_id == local.account_id &&
      var.application_release.region == local.region &&
      var.application_release.name_prefix == var.name_prefix, false
    )
    error_message = "Supply a verified version 1 release for this account, region and name prefix."
  }

  validation {
    condition = var.application_release == null ? true : try(
      toset(keys(var.application_release.images)) == local.release_image_keys &&
      alltrue([for k, uri in var.application_release.images :
        split("@", uri)[0] == aws_ecr_repository.this[k].repository_url &&
        can(regex("^[^@]+@sha256:[0-9a-f]{64}$", uri))
      ]), false
    )
    error_message = "Supply one repository_url@sha256 digest for every image in use except external overrides."
  }

  validation {
    condition = var.application_release == null ? true : try(
      toset(keys(var.application_release.task_definitions)) == local.managed_services &&
      toset(keys(var.application_release.template_sha256)) == local.managed_services &&
      alltrue([for hash in values(var.application_release.template_sha256) : can(regex("^[0-9a-f]{64}$", hash))]) &&
      alltrue([for k, arn in var.application_release.task_definitions :
        can(regex("^arn:${local.partition}:ecs:${local.region}:${local.account_id}:task-definition/${var.name_prefix}-${k}:[1-9][0-9]*$", arn))
      ]), false
    )
    error_message = "Supply the template hash and full active revision ARN for each release-managed ECS service in this environment."
  }

  validation {
    condition = var.application_release == null ? true : (
      !contains(local.release_image_keys, "scanners") ||
      !contains(keys(var.lambda_pools["scanners"].extra_env), "ACE_RS_SCANNER_IMAGE_ID")
    )
    error_message = "Remove the scanner image ID override so the scanner can use the release digest."
  }
}

locals {
  release_image_keys = setsubtract(
    toset(concat(["ace"], [for target in values(local.lambda_images) : target.image_key if target.image_key != null])),
    local.externally_managed_images,
  )
  managed_services = contains(local.release_image_keys, "ace") ? toset(["core", "web"]) : toset([])
  release_services = var.application_release == null ? toset([]) : local.managed_services
  task_templates   = { core = aws_ecs_task_definition.core, web = aws_ecs_task_definition.web }
  selected_task_definitions = {
    for k, task in local.task_templates : k => (
      contains(local.release_services, k) && !contains(var.apply_task_templates, k) ? data.aws_ecs_task_definition.active[k].arn : task.arn
    )
  }
}

variable "apply_task_templates" {
  description = "Release-managed services to move to the new Terraform task template in this apply."
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = sort(tolist(var.apply_task_templates)) == sort(local.changed_task_templates)
    error_message = "The following ECS services need new task revisions: ${jsonencode(local.changed_task_templates)}. Review the plan and set apply_task_templates to exactly that list."
  }
}

locals {
  changed_task_templates = var.application_release == null ? [] : [
    for k in local.managed_services : k if var.application_release.template_sha256[k] != local.task_template_sha256[k]
  ]

  # Hash the configured containers before ECS adds defaults and reorders secrets.
  task_template_sha256 = {
    for k, task in local.task_templates : k => sha256(jsonencode({
      cpu                      = task.cpu
      memory                   = task.memory
      network_mode             = task.network_mode
      requires_compatibilities = task.requires_compatibilities
      runtime_platform         = task.runtime_platform
      execution_role_arn       = task.execution_role_arn
      task_role_arn            = task.task_role_arn
      container = merge({
        core = one(local.core_container_definitions)
        web  = one(local.web_container_definitions)
      }[k], { image = null })
    }))
  }
}

output "application_task_template_sha256" {
  description = "SHA-256 of each ECS task template excluding its image. Record these values after verifying the running tasks."
  value       = local.task_template_sha256
}

data "aws_ecs_service" "active" {
  for_each = local.release_services

  cluster_arn  = aws_ecs_cluster.main.arn
  service_name = "${var.name_prefix}-${each.key}"

  lifecycle {
    postcondition {
      condition     = self.task_definition == var.application_release.task_definitions[each.key]
      error_message = "The ${each.key} service no longer uses the recorded revision. Reconcile the release before applying."
    }
  }
}

data "aws_ecs_task_definition" "active" {
  for_each = data.aws_ecs_service.active

  task_definition = each.value.task_definition

  lifecycle {
    postcondition {
      condition = try(
        self.arn == each.value.task_definition && self.status == "ACTIVE" &&
        one(jsondecode(self.container_definitions)).name == each.key &&
        one(jsondecode(self.container_definitions)).image == var.application_release.images.ace, false
      )
      error_message = "The selected ${each.key} revision must be active and run the verified ace digest."
    }
  }
}
