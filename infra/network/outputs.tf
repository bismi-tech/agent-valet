# Outputs consumed by the chats that run inside this VPC (23 Wazuh, 29 EKS, 41).

output "vpc_id" { value = aws_vpc.this.id }
output "vpc_cidr" { value = aws_vpc.this.cidr_block }

output "private_subnet_ids" { value = aws_subnet.private[*].id }
output "public_subnet_ids" { value = aws_subnet.public[*].id }

output "agent_security_group_id" {
  description = "Attach the agent workload to this SG (no inbound; egress to endpoints and proxy)"
  value       = aws_security_group.agent.id
}

output "endpoints_security_group_id" { value = aws_security_group.endpoints.id }

output "nat_gateway_ids" {
  description = "Empty when NAT is disabled (the default cheap mode)"
  value       = aws_nat_gateway.this[*].id
}

output "s3_endpoint_prefix_list_id" { value = aws_vpc_endpoint.s3.prefix_list_id }

output "interface_endpoint_ids" {
  value = { for k, e in aws_vpc_endpoint.interface : k => e.id }
}

output "flow_log_group" {
  description = "CloudWatch Logs group for VPC flow logs (null when flow logs are off)"
  value       = var.enable_flow_logs ? aws_cloudwatch_log_group.flow[0].name : null
}

output "private_zone_id" { value = aws_route53_zone.private.zone_id }

output "egress_mode" { value = var.egress_mode }

output "egress_proxy_private_ip" {
  description = "Set HTTPS_PROXY=http://<this>:3128 on the workload (proxy mode only; null otherwise)"
  value       = var.egress_mode == "proxy" ? aws_instance.proxy[0].private_ip : null
}
