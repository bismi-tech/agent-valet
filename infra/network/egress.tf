# Egress allowlist — the agent may reach the model provider API and nothing
# else. Two implementations are scaffolded so the cost trade-off is explicit;
# egress_mode picks one (default "proxy").
#
#   proxy    : a single Squid forward proxy on a t3.micro. The workload sets
#              HTTPS_PROXY to it; Squid allows only allowed_egress_domains.
#              ~$0.0104/hr (t3.micro, us-east-1 list) + data. No NAT needed.
#   firewall : AWS Network Firewall with a stateful domain allowlist on the NAT
#              path. ~$0.395/hr per firewall endpoint PER AZ + $0.065/GB + the
#              NAT it sits in front of. ~40x the proxy for a 1-AZ lab.
#
# See README.md "Egress: proxy vs firewall" for the full comparison. Prices are
# us-east-1 list prices to verify at plan time (AWS cut Network Firewall prices
# on 2026-02-06 — re-check the pricing page).

# ===========================================================================
# proxy mode — Squid forward proxy
# ===========================================================================

data "aws_ssm_parameter" "al2023" {
  count = var.egress_mode == "proxy" ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

locals {
  # One `acl` line per allowed domain. Exact host match (no leading dot).
  squid_acls = join("\n", [for d in var.allowed_egress_domains : "acl allowed_dstdomain dstdomain ${d}"])

  squid_conf = <<-CONF
    acl SSL_ports port 443
    acl Safe_ports port 80
    acl Safe_ports port 443
    acl CONNECT method CONNECT

    ${local.squid_acls}

    # Deny anything not on the allowlist, then allow the allowlist.
    http_access deny CONNECT !SSL_ports
    http_access deny !allowed_dstdomain
    http_access allow allowed_dstdomain
    http_access deny all

    http_port 3128
    # Do not leak the client address or advertise a cache.
    forwarded_for delete
    via off
    access_log stdio:/var/log/squid/access.log
  CONF

  squid_user_data = <<-EOT
    #!/bin/bash
    set -euxo pipefail
    dnf install -y squid
    cat > /etc/squid/squid.conf <<'SQUIDCONF'
    ${local.squid_conf}
    SQUIDCONF
    systemctl enable --now squid
  EOT
}

resource "aws_iam_role" "proxy" {
  count = var.egress_mode == "proxy" ? 1 : 0
  name  = "${local.prefix}-egress-proxy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Session Manager only — no SSH key, no inbound management port.
resource "aws_iam_role_policy_attachment" "proxy_ssm" {
  count      = var.egress_mode == "proxy" ? 1 : 0
  role       = aws_iam_role.proxy[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "proxy" {
  count = var.egress_mode == "proxy" ? 1 : 0
  name  = "${local.prefix}-egress-proxy"
  role  = aws_iam_role.proxy[0].name
}

resource "aws_instance" "proxy" {
  count                       = var.egress_mode == "proxy" ? 1 : 0
  ami                         = data.aws_ssm_parameter.al2023[0].value
  instance_type               = var.proxy_instance_type
  subnet_id                   = aws_subnet.public[0].id
  vpc_security_group_ids      = [aws_security_group.proxy[0].id]
  iam_instance_profile        = aws_iam_instance_profile.proxy[0].name
  associate_public_ip_address = true
  user_data                   = local.squid_user_data

  metadata_options {
    http_tokens   = "required" # IMDSv2 only
    http_endpoint = "enabled"
  }

  root_block_device {
    encrypted = true
  }

  tags = { Name = "${local.prefix}-egress-proxy" }
}

# ===========================================================================
# firewall mode — AWS Network Firewall (the pricey alternative)
# ===========================================================================

# Stateful domain allowlist: TLS SNI + HTTP Host must match an allowed domain,
# else the flow is dropped.
resource "aws_networkfirewall_rule_group" "allowlist" {
  count    = var.egress_mode == "firewall" ? 1 : 0
  name     = "${local.prefix}-egress-allowlist"
  type     = "STATEFUL"
  capacity = 100

  rule_group {
    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["TLS_SNI", "HTTP_HOST"]
        targets              = var.allowed_egress_domains
      }
    }
  }
}

resource "aws_networkfirewall_firewall_policy" "egress" {
  count = var.egress_mode == "firewall" ? 1 : 0
  name  = "${local.prefix}-egress"

  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:forward_to_sfe"]

    # Deny by default; the allowlist rule group permits the model provider.
    stateful_default_actions = ["aws:drop_established"]
    stateful_engine_options {
      rule_order = "STRICT_ORDER"
    }
    stateful_rule_group_reference {
      resource_arn = aws_networkfirewall_rule_group.allowlist[0].arn
      priority     = 1
    }
  }
}

# Dedicated /28 firewall subnets (one per AZ), carved high out of the VPC CIDR
# so they never collide with the public/private /24s.
resource "aws_subnet" "firewall" {
  count             = var.egress_mode == "firewall" ? var.az_count : 0
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 12, 4080 + count.index)
  availability_zone = local.azs[count.index]
  tags = {
    Name = "${local.prefix}-firewall-${local.azs[count.index]}"
    Tier = "firewall"
  }
}

resource "aws_networkfirewall_firewall" "this" {
  count               = var.egress_mode == "firewall" ? 1 : 0
  name                = "${local.prefix}-egress"
  firewall_policy_arn = aws_networkfirewall_firewall_policy.egress[0].arn
  vpc_id              = aws_vpc.this.id

  dynamic "subnet_mapping" {
    for_each = aws_subnet.firewall
    content {
      subnet_id = subnet_mapping.value.id
    }
  }

  # NOTE: firewall mode also requires NAT (enable_nat_gateway = true). The edge
  # routing that forces private -> firewall endpoint -> NAT -> IGW is finalized
  # during the live apply: Network Firewall returns one endpoint ID per AZ in
  # its sync state, and those IDs are mapped to the per-AZ route tables then.
  # The default proxy mode needs none of this.
}
