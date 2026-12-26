# Private hosted zone for internal service discovery inside the VPC (e.g. the
# Wazuh manager in Chat 23, in-cluster services in Chat 29). Only resolvable
# from within the associated VPC.
#
# AWS service calls resolve through the interface endpoints' own private DNS
# (private_dns_enabled on each endpoint), not through this zone.

resource "aws_route53_zone" "private" {
  name    = var.private_zone_name
  comment = "agent-valet internal service discovery"

  vpc {
    vpc_id = aws_vpc.this.id
  }
}
