# VPC endpoints keep AWS API traffic private (off the internet) so the agent
# in a private subnet can call AWS even with no NAT. S3 is a free gateway
# endpoint; the rest are interface endpoints (ENIs in each private subnet,
# billed per hour per AZ).

# ---------------------------------------------------------------------------
# S3 — gateway endpoint (free). Associated with the private route tables.
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = aws_route_table.private[*].id
  tags              = { Name = "${local.prefix}-s3" }
}

# ---------------------------------------------------------------------------
# Interface endpoints: STS, Secrets Manager, SSM (+ ssmmessages/ec2messages so
# Session Manager works without SSH), CloudWatch Logs, and Bedrock. Private DNS
# on, so SDK calls to the public service name resolve to the endpoint ENI.
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(var.interface_endpoints)
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = { Name = "${local.prefix}-${each.value}" }
}
