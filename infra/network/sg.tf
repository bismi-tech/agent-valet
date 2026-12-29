# Security groups. INVARIANT: no security group allows 0.0.0.0/0 (or ::/0)
# ingress. tests/infra/test_network_plan.py asserts this against the plan JSON.
# Ingress is always scoped to the VPC CIDR or to a specific security group.

# ---------------------------------------------------------------------------
# Workload SG — the agent's instances/pods/tasks live here. No ingress at all
# (nothing should connect *to* the agent); egress to AWS endpoints and, in
# proxy mode, to the Squid proxy.
# ---------------------------------------------------------------------------

resource "aws_security_group" "agent" {
  name        = "${local.prefix}-agent"
  description = "Agent workload: no inbound; outbound to VPC endpoints and the egress proxy only"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${local.prefix}-agent" }
}

# Reach the interface endpoints (HTTPS) inside the VPC.
resource "aws_vpc_security_group_egress_rule" "agent_to_endpoints" {
  security_group_id            = aws_security_group.agent.id
  description                  = "HTTPS to VPC interface endpoints"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.endpoints.id
}

# Reach the Squid proxy (proxy mode only).
resource "aws_vpc_security_group_egress_rule" "agent_to_proxy" {
  count                        = var.egress_mode == "proxy" ? 1 : 0
  security_group_id            = aws_security_group.agent.id
  description                  = "Squid proxy port"
  ip_protocol                  = "tcp"
  from_port                    = 3128
  to_port                      = 3128
  referenced_security_group_id = aws_security_group.proxy[0].id
}

# S3 gateway endpoint is reached via a prefix list (no ENI/SG), so allow HTTPS
# to the S3 prefix list for the region.
resource "aws_vpc_security_group_egress_rule" "agent_to_s3" {
  security_group_id = aws_security_group.agent.id
  description       = "HTTPS to the S3 gateway endpoint (prefix list)"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
}

# ---------------------------------------------------------------------------
# Endpoints SG — attached to every interface endpoint. HTTPS in from the VPC
# only (so the workload can call AWS APIs privately).
# ---------------------------------------------------------------------------

resource "aws_security_group" "endpoints" {
  name        = "${local.prefix}-endpoints"
  description = "Interface endpoints: HTTPS in from inside the VPC only"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${local.prefix}-endpoints" }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_https" {
  security_group_id = aws_security_group.endpoints.id
  description       = "HTTPS from inside the VPC"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = var.vpc_cidr
}

# ---------------------------------------------------------------------------
# Proxy SG (proxy mode only) — Squid listens on 3128 for the private subnets;
# egress to the internet on 80/443 so it can forward to allowed domains.
# ---------------------------------------------------------------------------

resource "aws_security_group" "proxy" {
  count       = var.egress_mode == "proxy" ? 1 : 0
  name        = "${local.prefix}-egress-proxy"
  description = "Squid egress proxy: 3128 in from private subnets; 80/443 out to allowed domains"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${local.prefix}-egress-proxy" }
}

resource "aws_vpc_security_group_ingress_rule" "proxy_in" {
  for_each          = var.egress_mode == "proxy" ? toset(local.private_cidrs) : []
  security_group_id = aws_security_group.proxy[0].id
  description       = "Squid proxy port from a private subnet"
  ip_protocol       = "tcp"
  from_port         = 3128
  to_port           = 3128
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "proxy_out_https" {
  count             = var.egress_mode == "proxy" ? 1 : 0
  security_group_id = aws_security_group.proxy[0].id
  description       = "HTTPS to allowed domains (Squid enforces the domain allowlist)"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "proxy_out_http" {
  count             = var.egress_mode == "proxy" ? 1 : 0
  security_group_id = aws_security_group.proxy[0].id
  description       = "HTTP to allowed domains (Squid enforces the domain allowlist)"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}
