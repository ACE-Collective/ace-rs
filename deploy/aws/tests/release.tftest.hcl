mock_provider "aws" {
  source = "./tests"
}

override_resource {
  target = aws_ecr_repository.this["ace"]
  values = { repository_url = "example.com/ace" }
}

override_resource {
  target = aws_ecr_repository.this["parsers"]
  values = { repository_url = "example.com/parsers" }
}

override_resource {
  target = aws_ecr_repository.this["lookups"]
  values = { repository_url = "example.com/lookups" }
}

override_resource {
  target = aws_ecr_repository.this["scanners"]
  values = { repository_url = "example.com/scanners" }
}

override_resource {
  target = aws_ecr_repository.this["workers"]
  values = { repository_url = "example.com/workers" }
}

override_data {
  target = data.aws_ecs_service.active["core"]
  values = { task_definition = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-core:11" }
}

override_data {
  target = data.aws_ecs_task_definition.active["core"]
  values = {
    status                = "ACTIVE"
    arn                   = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-core:11"
    container_definitions = <<-JSON
      [{"name":"core","image":"example.com/ace@sha256:2a0b6287a0e65cff2844cf0887b1c19d960385071c4a0da3d90cfea2c3824e3f"}]
    JSON
  }
}

override_data {
  target = data.aws_ecs_service.active["web"]
  values = { task_definition = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-web:12" }
}

override_data {
  target = data.aws_ecs_task_definition.active["web"]
  values = {
    status                = "ACTIVE"
    arn                   = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-web:12"
    container_definitions = <<-JSON
      [{"name":"web","image":"example.com/ace@sha256:2a0b6287a0e65cff2844cf0887b1c19d960385071c4a0da3d90cfea2c3824e3f"}]
    JSON
  }
}

variables {
  name_prefix            = "ace-rs-test"
  image_tag              = "A"
  image_uris             = { sandbox = "example.com/sandbox:pinned" }
  extra_ecr_repositories = ["workers", "unused"]
  extra_pools            = { workers = { image_key = "workers" } }
  collectors             = { feed = {}, external = { image_uri = "example.com/feed:pinned" } }
  hunts                  = { default = { image_key = "workers" } }

  release = {
    schema_version = 1
    release_id     = "B"
    status         = "verified"
    account_id     = "123456789012"
    region         = "us-east-2"
    name_prefix    = "ace-rs-test"
    images = {
      for k in ["ace", "parsers", "lookups", "scanners", "workers"] :
      k => "example.com/${k}@sha256:${sha256(k)}"
    }
    task_definitions = {
      core = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-core:11"
      web  = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-web:12"
    }
  }
}

run "bootstrap" {
  command = apply

  assert {
    condition = (
      aws_ecs_service.core.task_definition == aws_ecs_task_definition.core.arn &&
      aws_ecs_service.web.task_definition == aws_ecs_task_definition.web.arn &&
      aws_lambda_function.scheduler.image_uri == "${aws_ecr_repository.this["ace"].repository_url}:A"
    )
    error_message = "With no release, Terraform selects both revisions and the configured tag."
  }

  assert {
    condition     = aws_ecs_task_definition.core.skip_destroy != true && aws_ecs_task_definition.web.skip_destroy != true
    error_message = "Bootstrap must let Terraform deregister replaced revisions."
  }
}

run "direct_release_keeps_b" {
  command = apply

  variables {
    application_release = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
  }

  assert {
    condition = (
      aws_lambda_function.pool["yara"].image_uri == var.application_release.images.parsers &&
      aws_lambda_function.pool["commands"].image_uri == var.application_release.images.parsers &&
      aws_lambda_function.pool["actions"].image_uri == var.application_release.images.lookups &&
      aws_lambda_function.pool["scanners"].image_uri == var.application_release.images.scanners &&
      aws_lambda_function.pool["scanners"].environment[0].variables["ACE_RS_SCANNER_IMAGE_ID"] == var.application_release.images.scanners &&
      aws_lambda_function.pool["sandbox"].image_uri == "example.com/sandbox:pinned" &&
      aws_lambda_function.scheduler.image_uri == var.application_release.images.ace &&
      aws_lambda_function.collector["feed"].image_uri == var.application_release.images.ace &&
      aws_lambda_function.collector["external"].image_uri == "example.com/feed:pinned" &&
      aws_lambda_function.hunt["default"].image_uri == var.application_release.images.workers &&
      aws_lambda_function.extra_pool["workers"].image_uri == var.application_release.images.workers
    )
    error_message = "Release B must reach every managed function and the scanner ID while overrides stay pinned."
  }

  assert {
    condition = (
      aws_ecs_service.core.task_definition == var.application_release.task_definitions.core &&
      aws_ecs_service.web.task_definition == var.application_release.task_definitions.web &&
      jsondecode(aws_ecs_task_definition.core.container_definitions)[0].image == var.application_release.images.ace &&
      jsondecode(aws_ecs_task_definition.web.container_definitions)[0].image == var.application_release.images.ace
    )
    error_message = "Keep the active service revisions and build both task templates with B."
  }

  assert {
    condition     = aws_ecs_task_definition.core.skip_destroy && aws_ecs_task_definition.web.skip_destroy
    error_message = "Both release-managed templates must survive replacement for rollback."
  }
}

run "wrong_account" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      account_id      = "111111111111"
    })
  }
  expect_failures = [var.application_release]
}

run "partial_release" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      status          = "deploying"
    })
  }
  expect_failures = [var.application_release]
}

run "missing_extra_pool_image" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      images          = { for k, v in var.release.images : k => v if k != "workers" }
    })
  }
  expect_failures = [var.application_release]
}

run "wrong_repository" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      images          = merge(var.release.images, { parsers = var.release.images.workers })
    })
  }
  expect_failures = [var.application_release]
}

run "mutable_tag" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      images          = merge(var.release.images, { scanners = "example.com/scanners:latest" })
    })
  }
  expect_failures = [var.application_release]
}

run "truncated_digest" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      images          = merge(var.release.images, { scanners = "example.com/scanners@sha256:abc" })
    })
  }
  expect_failures = [var.application_release]
}

run "wrong_task_family" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256  = run.bootstrap.application_task_template_sha256
      task_definitions = merge(var.release.task_definitions, { web = var.release.task_definitions.core })
    })
  }
  expect_failures = [var.application_release]
}

run "missing_web_revision" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256  = run.bootstrap.application_task_template_sha256
      task_definitions = { core = var.release.task_definitions.core }
    })
  }
  expect_failures = [var.application_release]
}

run "scanner_identity_cannot_override_a_release" {
  command = plan
  variables {
    application_release = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
    lambda_pools = {
      for k in ["parsers", "sandbox", "yara", "scanners", "actions", "lookups", "commands"] : k => {
        memory_mb           = 2048
        timeout_seconds     = 300
        batch_size          = 1
        maximum_concurrency = 5
        extra_env           = k == "scanners" ? { ACE_RS_SCANNER_IMAGE_ID = "A" } : {}
      }
    }
  }
  expect_failures = [var.application_release]
}

run "stale_revision" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256  = run.bootstrap.application_task_template_sha256
      task_definitions = merge(var.release.task_definitions, { web = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-web:8" })
    })
  }
  expect_failures = [data.aws_ecs_service.active["web"]]
}

run "inactive_revision" {
  command = plan
  variables {
    application_release = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
  }

  override_data {
    target = data.aws_ecs_task_definition.active["core"]
    values = {
      status                = "INACTIVE"
      arn                   = "arn:aws:ecs:us-east-2:123456789012:task-definition/ace-rs-test-core:11"
      container_definitions = <<-JSON
        [{"name":"core","image":"example.com/ace@sha256:2a0b6287a0e65cff2844cf0887b1c19d960385071c4a0da3d90cfea2c3824e3f"}]
      JSON
    }
  }

  expect_failures = [data.aws_ecs_task_definition.active["core"]]
}

run "wrong_active_image" {
  command = plan
  variables {
    application_release = merge(var.release, {
      template_sha256 = run.bootstrap.application_task_template_sha256
      images          = merge(var.release.images, { ace = "example.com/ace@sha256:${sha256("A")}" })
    })
  }
  expect_failures = [data.aws_ecs_task_definition.active["core"], data.aws_ecs_task_definition.active["web"]]
}

run "unacknowledged_template_change" {
  command = plan
  variables {
    application_release = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
    core_cpu            = 512
  }
  expect_failures = [var.apply_task_templates]
}

run "approval_includes_unchanged_web" {
  command = plan
  variables {
    application_release  = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
    core_cpu             = 512
    apply_task_templates = ["core", "web"]
  }
  expect_failures = [var.apply_task_templates]
}

run "stale_web_environment" {
  command = plan
  variables {
    application_release = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
    web_extra_env       = { CUSTOM_VALUE = "new" }
  }
  expect_failures = [var.apply_task_templates]
}

run "apply_changed_core_template" {
  command = apply
  variables {
    application_release  = merge(var.release, { template_sha256 = run.bootstrap.application_task_template_sha256 })
    core_cpu             = 512
    apply_task_templates = ["core"]
  }

  assert {
    condition = (
      aws_ecs_service.core.task_definition == aws_ecs_task_definition.core.arn &&
      aws_ecs_task_definition.core.cpu == "512" &&
      jsondecode(aws_ecs_task_definition.core.container_definitions)[0].image == var.application_release.images.ace &&
      output.application_task_template_sha256.core != var.application_release.template_sha256.core &&
      aws_ecs_service.web.task_definition == var.application_release.task_definitions.web &&
      output.application_task_template_sha256.web == var.application_release.template_sha256.web
    )
    error_message = "A CPU change must roll only core with the release image."
  }
}

run "external_ace_stays_with_terraform" {
  command = apply
  variables {
    image_uris = { ace = "example.com/ace:pinned", sandbox = "example.com/sandbox:pinned" }
    application_release = merge(var.release, {
      images           = { for k, uri in var.release.images : k => uri if k != "ace" }
      template_sha256  = {}
      task_definitions = {}
    })
  }

  assert {
    condition = (
      aws_ecs_service.core.task_definition == aws_ecs_task_definition.core.arn &&
      aws_ecs_service.web.task_definition == aws_ecs_task_definition.web.arn &&
      aws_lambda_function.scheduler.image_uri == "example.com/ace:pinned" &&
      aws_lambda_function.pool["parsers"].image_uri == var.application_release.images.parsers
    )
    error_message = "The ace override leaves service revisions and scheduler with Terraform."
  }

  assert {
    condition     = aws_ecs_task_definition.core.skip_destroy != true && aws_ecs_task_definition.web.skip_destroy != true
    error_message = "An external ace image must let Terraform deregister replaced revisions."
  }
}
