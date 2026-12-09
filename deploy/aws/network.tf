# -----------------------------------------------------------------------------
# Main VPC: public (NAT / optional external ALB), private (core, web, Aurora,
# scheduler, commands, VPC endpoints), egress (lookups, phishkit, actions,
# collectors, hunts).
# -----------------------------------------------------------------------------

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-vpc"
  })
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-igw"
  })
}

resource "aws_subnet" "public" {
  count = var.az_count

  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.public_subnet_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-public-${local.azs[count.index]}"
    Tier = "public"
  })
}

resource "aws_subnet" "private" {
  count = var.az_count

  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.private_subnet_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private-${local.azs[count.index]}"
    Tier = "private"
  })
}

resource "aws_subnet" "egress" {
  count = var.az_count

  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.egress_subnet_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-egress-${local.azs[count.index]}"
    Tier = "egress"
  })
}

resource "aws_eip" "nat" {
  count  = local.nat_gateway_count
  domain = "vpc"

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-nat-eip-${count.index + 1}"
  })

  depends_on = [aws_internet_gateway.main]
}

resource "aws_nat_gateway" "main" {
  count = local.nat_gateway_count

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-nat-${count.index + 1}"
  })

  depends_on = [aws_internet_gateway.main]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-public-rt"
  })
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "public" {
  count = var.az_count

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  count  = var.az_count
  vpc_id = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private-rt-${local.azs[count.index]}"
  })
}

resource "aws_route" "private_nat" {
  count = var.private_subnets_nat_egress ? var.az_count : 0

  route_table_id         = aws_route_table.private[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.main[count.index % local.nat_gateway_count].id
}

resource "aws_route_table_association" "private" {
  count = var.az_count

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

resource "aws_route_table" "egress" {
  count  = var.az_count
  vpc_id = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-egress-rt-${local.azs[count.index]}"
  })
}

resource "aws_route" "egress_nat" {
  count = var.az_count

  route_table_id         = aws_route_table.egress[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.main[count.index % local.nat_gateway_count].id
}

resource "aws_route_table_association" "egress" {
  count = var.az_count

  subnet_id      = aws_subnet.egress[count.index].id
  route_table_id = aws_route_table.egress[count.index].id
}

# -----------------------------------------------------------------------------
# Isolated VPC for hostile-file parser, YARA and sandbox Lambdas.
#
# AWS Route 53 Resolver DNS Firewall associates at the VPC level, not per
# subnet. Placing hostile-file Lambdas in a dedicated peered VPC with no IGW
# and no NAT allows a strict allowlist-only DNS Firewall (blocking DNS
# tunneling with NXDOMAIN) without blocking arbitrary external DNS queries
# needed by lookups and phishkit in the main VPC.
# -----------------------------------------------------------------------------

resource "aws_vpc" "isolated" {
  cidr_block           = var.isolated_vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-isolated-vpc"
  })
}

resource "aws_subnet" "isolated" {
  count = var.az_count

  vpc_id                  = aws_vpc.isolated.id
  cidr_block              = local.isolated_subnet_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-isolated-${local.azs[count.index]}"
    Tier = "isolated"
  })
}

resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.isolated.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-isolated-rt"
  })
}

resource "aws_route_table_association" "isolated" {
  count = var.az_count

  subnet_id      = aws_subnet.isolated[count.index].id
  route_table_id = aws_route_table.isolated.id
}

resource "aws_vpc_peering_connection" "isolated_to_main" {
  vpc_id      = aws_vpc.isolated.id
  peer_vpc_id = aws_vpc.main.id
  auto_accept = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-isolated-to-main"
  })
}

resource "aws_vpc_peering_connection_options" "isolated_to_main" {
  vpc_peering_connection_id = aws_vpc_peering_connection.isolated_to_main.id

  accepter {
    allow_remote_vpc_dns_resolution = true
  }

  requester {
    allow_remote_vpc_dns_resolution = true
  }
}

resource "aws_route" "isolated_to_main" {
  route_table_id            = aws_route_table.isolated.id
  destination_cidr_block    = aws_vpc.main.cidr_block
  vpc_peering_connection_id = aws_vpc_peering_connection.isolated_to_main.id
}

resource "aws_route" "private_to_isolated" {
  count = var.az_count

  route_table_id            = aws_route_table.private[count.index].id
  destination_cidr_block    = aws_vpc.isolated.cidr_block
  vpc_peering_connection_id = aws_vpc_peering_connection.isolated_to_main.id
}

# -----------------------------------------------------------------------------
# VPC Endpoints: S3 Gateway (main + bucket-locked isolated) & Interface endpoints
# -----------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3_main" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = concat(aws_route_table.private[*].id, aws_route_table.egress[*].id)

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-s3-main-endpoint"
  })
}

data "aws_iam_policy_document" "s3_isolated_endpoint" {
  statement {
    sid    = "AllowOnlyAceRsBuckets"
    effect = "Allow"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
      "s3:ListBucket",
    ]

    resources = concat(local.isolated_s3_bucket_arns, local.isolated_s3_object_arns)
  }
}

resource "aws_vpc_endpoint" "s3_isolated" {
  vpc_id            = aws_vpc.isolated.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.isolated.id]
  policy            = data.aws_iam_policy_document.s3_isolated_endpoint.json

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-s3-isolated-endpoint"
  })
}

resource "aws_security_group" "vpc_endpoints" {
  name        = "${var.name_prefix}-vpc-endpoints-sg"
  description = "HTTPS access to AWS PrivateLink interface endpoints from main VPC"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-vpc-endpoints-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "vpc_endpoints_https" {
  security_group_id = aws_security_group.vpc_endpoints.id
  description       = "HTTPS from main VPC"
  cidr_ipv4         = aws_vpc.main.cidr_block
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_endpoints

  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-vpce-${replace(each.value, ".", "-")}"
  })
}

# -----------------------------------------------------------------------------
# Route 53 Resolver DNS Firewall on the isolated VPC (parsers, yara, sandbox)
# -----------------------------------------------------------------------------

resource "aws_route53_resolver_firewall_domain_list" "isolated_allow" {
  name    = "${var.name_prefix}-isolated-allow"
  domains = local.isolated_dns_allowlist

  tags = local.common_tags
}

resource "aws_route53_resolver_firewall_domain_list" "isolated_block_all" {
  name    = "${var.name_prefix}-isolated-block-all"
  domains = ["*"]

  tags = local.common_tags
}

resource "aws_route53_resolver_firewall_rule_group" "isolated" {
  name = "${var.name_prefix}-isolated-dns-fw"

  tags = local.common_tags
}

resource "aws_route53_resolver_firewall_rule" "isolated_allow" {
  name                               = "allow-core-and-s3"
  action                             = "ALLOW"
  firewall_domain_list_id            = aws_route53_resolver_firewall_domain_list.isolated_allow.id
  firewall_rule_group_id             = aws_route53_resolver_firewall_rule_group.isolated.id
  priority                           = 100
  firewall_domain_redirection_action = "TRUST_REDIRECTION_DOMAIN"
}

resource "aws_route53_resolver_firewall_rule" "isolated_block_all" {
  name                    = "block-all-other-dns"
  action                  = "BLOCK"
  block_response          = "NXDOMAIN"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.isolated_block_all.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.isolated.id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "isolated" {
  name                   = "${var.name_prefix}-isolated-dns-fw-assoc"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.isolated.id
  vpc_id                 = aws_vpc.isolated.id
  priority               = 101
  mutation_protection    = var.dns_firewall_mutation_protection

  tags = local.common_tags
}

# -----------------------------------------------------------------------------
# Security Groups (strict least-privilege ingress/egress between tiers)
# -----------------------------------------------------------------------------

# --- Web / API ALB & ECS ---

resource "aws_security_group" "web_alb" {
  name        = "${var.name_prefix}-web-alb-sg"
  description = "Ingress to the ace-rs web/API ALB"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web-alb-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "web_alb_https" {
  for_each = var.web_alb_certificate_arn != null ? toset(var.web_alb_ingress_cidrs) : toset([])

  security_group_id = aws_security_group.web_alb.id
  description       = "HTTPS from allowed CIDRs"
  cidr_ipv4         = each.value
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "web_alb_http" {
  for_each = toset(var.web_alb_ingress_cidrs)

  security_group_id = aws_security_group.web_alb.id
  description       = var.web_alb_certificate_arn != null ? "HTTP redirect to HTTPS" : "HTTP from allowed CIDRs"
  cidr_ipv4         = each.value
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_security_group" "web_ecs" {
  name        = "${var.name_prefix}-web-ecs-sg"
  description = "ace-rs web/API Fargate service"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-web-ecs-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "web_alb_to_ecs" {
  security_group_id            = aws_security_group.web_alb.id
  description                  = "Forward to web ECS service on 8000"
  referenced_security_group_id = aws_security_group.web_ecs.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "web_ecs_from_alb" {
  security_group_id            = aws_security_group.web_ecs.id
  description                  = "HTTP from web ALB"
  referenced_security_group_id = aws_security_group.web_alb.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "web_ecs_to_aurora" {
  security_group_id            = aws_security_group.web_ecs.id
  description                  = "PostgreSQL to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "web_ecs_to_vpce" {
  security_group_id            = aws_security_group.web_ecs.id
  description                  = "HTTPS to AWS interface endpoints"
  referenced_security_group_id = aws_security_group.vpc_endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "web_ecs_to_s3" {
  security_group_id = aws_security_group.web_ecs.id
  description       = "HTTPS to S3 gateway endpoint"
  prefix_list_id    = data.aws_prefix_list.s3.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "web_ecs_nat" {
  count = var.private_subnets_nat_egress ? 1 : 0

  security_group_id = aws_security_group.web_ecs.id
  description       = "Optional HTTPS egress via NAT"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# --- Internal Core ALB & ECS ---

resource "aws_security_group" "core_alb" {
  name        = "${var.name_prefix}-core-alb-sg"
  description = "Internal ALB for core lease/claim/report API"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core-alb-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "core_alb_from_main" {
  security_group_id = aws_security_group.core_alb.id
  description       = "Core internal API from main VPC pools"
  cidr_ipv4         = aws_vpc.main.cidr_block
  from_port         = local.core_alb_port
  to_port           = local.core_alb_port
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "core_alb_from_isolated" {
  security_group_id = aws_security_group.core_alb.id
  description       = "Core internal API from peered isolated parser/sandbox VPC"
  cidr_ipv4         = aws_vpc.isolated.cidr_block
  from_port         = local.core_alb_port
  to_port           = local.core_alb_port
  ip_protocol       = "tcp"
}

resource "aws_security_group" "core_ecs" {
  name        = "${var.name_prefix}-core-ecs-sg"
  description = "ace-rs core Fargate service"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-core-ecs-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "core_alb_to_ecs" {
  security_group_id            = aws_security_group.core_alb.id
  description                  = "Forward to core ECS service on 8080"
  referenced_security_group_id = aws_security_group.core_ecs.id
  from_port                    = 8080
  to_port                      = 8080
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "core_ecs_from_alb" {
  security_group_id            = aws_security_group.core_ecs.id
  description                  = "HTTP from internal core ALB"
  referenced_security_group_id = aws_security_group.core_alb.id
  from_port                    = 8080
  to_port                      = 8080
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "core_ecs_to_aurora" {
  security_group_id            = aws_security_group.core_ecs.id
  description                  = "PostgreSQL to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "core_ecs_to_vpce" {
  security_group_id            = aws_security_group.core_ecs.id
  description                  = "HTTPS to AWS interface endpoints (SQS, Secrets Manager, ECR, Logs, X-Ray)"
  referenced_security_group_id = aws_security_group.vpc_endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "core_ecs_to_s3" {
  security_group_id = aws_security_group.core_ecs.id
  description       = "HTTPS to S3 gateway endpoint"
  prefix_list_id    = data.aws_prefix_list.s3.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "core_ecs_nat" {
  count = var.private_subnets_nat_egress ? 1 : 0

  security_group_id = aws_security_group.core_ecs.id
  description       = "Optional HTTPS egress via NAT"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# --- Aurora PostgreSQL 18 (DB-connecting components ONLY; never pools) ---

resource "aws_security_group" "aurora" {
  name        = "${var.name_prefix}-aurora-sg"
  description = "Aurora PostgreSQL 18 access restricted to core, web, scheduler, collectors and hunts"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-aurora-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_core" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from core ECS"
  referenced_security_group_id = aws_security_group.core_ecs.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_web" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from web ECS"
  referenced_security_group_id = aws_security_group.web_ecs.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_db_private_lambdas" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from scheduler Lambda"
  referenced_security_group_id = aws_security_group.db_private_lambdas.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_db_egress_lambdas" {
  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from collector and hunt Lambdas"
  referenced_security_group_id = aws_security_group.db_egress_lambdas.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "aurora_from_extra_sgs" {
  for_each = toset(var.aurora_extra_ingress_security_group_ids)

  security_group_id            = aws_security_group.aurora.id
  description                  = "PostgreSQL from operator-configured security group"
  referenced_security_group_id = each.value
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

# --- Isolated Lambdas (parsers, yara, sandbox): ONLY core ALB, S3 and VPC DNS ---

resource "aws_security_group" "isolated_lambdas" {
  name        = "${var.name_prefix}-isolated-lambdas-sg"
  description = "Hostile-file parser, YARA and sandbox Lambdas: egress restricted to core internal ALB, S3 gateway and VPC DNS"
  vpc_id      = aws_vpc.isolated.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-isolated-lambdas-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "isolated_lambdas_to_core_alb" {
  security_group_id = aws_security_group.isolated_lambdas.id
  description       = "Core internal API over VPC peering"
  cidr_ipv4         = aws_vpc.main.cidr_block
  from_port         = local.core_alb_port
  to_port           = local.core_alb_port
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "isolated_lambdas_to_s3" {
  security_group_id = aws_security_group.isolated_lambdas.id
  description       = "HTTPS to S3 gateway endpoint (policy-locked to ace-rs buckets)"
  prefix_list_id    = data.aws_prefix_list.s3.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "isolated_lambdas_dns_udp" {
  security_group_id = aws_security_group.isolated_lambdas.id
  description       = "DNS UDP to isolated VPC resolver (protected by Route 53 DNS Firewall)"
  cidr_ipv4         = "${cidrhost(var.isolated_vpc_cidr, 2)}/32"
  from_port         = 53
  to_port           = 53
  ip_protocol       = "udp"
}

resource "aws_vpc_security_group_egress_rule" "isolated_lambdas_dns_tcp" {
  security_group_id = aws_security_group.isolated_lambdas.id
  description       = "DNS TCP to isolated VPC resolver (protected by Route 53 DNS Firewall)"
  cidr_ipv4         = "${cidrhost(var.isolated_vpc_cidr, 2)}/32"
  from_port         = 53
  to_port           = 53
  ip_protocol       = "tcp"
}

# --- Private no-DB Lambdas (commands): core ALB + VPC endpoints ---

resource "aws_security_group" "private_lambdas" {
  name        = "${var.name_prefix}-private-lambdas-sg"
  description = "Private Lambdas with no DB or internet access (commands)"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private-lambdas-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "private_lambdas_to_core_alb" {
  security_group_id            = aws_security_group.private_lambdas.id
  description                  = "Core internal API"
  referenced_security_group_id = aws_security_group.core_alb.id
  from_port                    = local.core_alb_port
  to_port                      = local.core_alb_port
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "private_lambdas_to_vpce" {
  security_group_id            = aws_security_group.private_lambdas.id
  description                  = "HTTPS to AWS interface endpoints (Secrets Manager)"
  referenced_security_group_id = aws_security_group.vpc_endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

# --- Egress no-DB Lambdas (lookups, scanners/phishkit, actions): core ALB + NAT internet ---

resource "aws_security_group" "egress_lambdas" {
  name        = "${var.name_prefix}-egress-lambdas-sg"
  description = "Lookups, phishkit scanners and action Lambdas (internet via NAT, no Aurora access)"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-egress-lambdas-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "egress_lambdas_to_core_alb" {
  security_group_id            = aws_security_group.egress_lambdas.id
  description                  = "Core internal API"
  referenced_security_group_id = aws_security_group.core_alb.id
  from_port                    = local.core_alb_port
  to_port                      = local.core_alb_port
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "egress_lambdas_all_outbound" {
  security_group_id = aws_security_group.egress_lambdas.id
  description       = "Outbound via NAT Gateway (vendor APIs, RDAP/WHOIS, web crawling) and S3/VPC endpoints"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# --- DB-connecting Lambdas (scheduler in private subnets; collectors & hunts in egress subnets) ---

resource "aws_security_group" "db_private_lambdas" {
  name        = "${var.name_prefix}-scheduler-lambda-sg"
  description = "Scheduler tick Lambda (Aurora, S3 and AWS interface endpoints)"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-scheduler-lambda-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "db_private_lambdas_to_aurora" {
  security_group_id            = aws_security_group.db_private_lambdas.id
  description                  = "PostgreSQL to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "db_private_lambdas_to_vpce" {
  security_group_id            = aws_security_group.db_private_lambdas.id
  description                  = "HTTPS to AWS interface endpoints"
  referenced_security_group_id = aws_security_group.vpc_endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "db_private_lambdas_to_s3" {
  security_group_id = aws_security_group.db_private_lambdas.id
  description       = "HTTPS to S3 gateway endpoint"
  prefix_list_id    = data.aws_prefix_list.s3.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_security_group" "db_egress_lambdas" {
  name        = "${var.name_prefix}-collectors-hunts-sg"
  description = "Collector and hunt Lambdas (Aurora, S3, Secrets Manager and external APIs via NAT)"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-collectors-hunts-sg"
  })
}

resource "aws_vpc_security_group_egress_rule" "db_egress_lambdas_to_aurora" {
  security_group_id            = aws_security_group.db_egress_lambdas.id
  description                  = "PostgreSQL to Aurora"
  referenced_security_group_id = aws_security_group.aurora.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "db_egress_lambdas_all_outbound" {
  security_group_id = aws_security_group.db_egress_lambdas.id
  description       = "Outbound via NAT Gateway and VPC endpoints"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
