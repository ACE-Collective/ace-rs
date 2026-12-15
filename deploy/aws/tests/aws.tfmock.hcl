mock_data "aws_caller_identity" {
  defaults = {
    account_id = "123456789012"
    arn        = "arn:aws:iam::123456789012:root"
    user_id    = "123456789012"
  }
}

mock_data "aws_region" {
  defaults = {
    id     = "us-east-2"
    name   = "us-east-2"
    region = "us-east-2"
  }
}

mock_data "aws_partition" {
  defaults = {
    id        = "aws"
    partition = "aws"
  }
}

mock_data "aws_availability_zones" {
  defaults = {
    names = ["us-east-2a", "us-east-2b", "us-east-2c"]
  }
}

mock_data "aws_prefix_list" {
  defaults = {
    id   = "pl-68a54001"
    name = "com.amazonaws.us-east-2.s3"
  }
}

mock_data "aws_iam_policy_document" {
  defaults = {
    json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
  }
}

# Well-formed ARNs for the apply run, whose resources pass one another's ARNs to the provider's
# validation. Plan runs leave these attributes unknown.
mock_resource "aws_iam_role" {
  defaults = {
    arn = "arn:aws:iam::123456789012:role/mock"
  }
}

mock_resource "aws_lambda_function" {
  defaults = {
    arn = "arn:aws:lambda:us-east-2:123456789012:function:mock"
  }
}

mock_resource "aws_cloudwatch_event_rule" {
  defaults = {
    arn = "arn:aws:events:us-east-2:123456789012:rule/mock"
  }
}

mock_resource "aws_lb" {
  defaults = {
    arn = "arn:aws:elasticloadbalancing:us-east-2:123456789012:loadbalancer/app/mock/0000000000000000"
  }
}

mock_resource "aws_lb_target_group" {
  defaults = {
    arn = "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/mock/0000000000000000"
  }
}
