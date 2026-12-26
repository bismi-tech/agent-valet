# ---------------------------------------------------------------------------
# Account / provider (same shape as the other infra stacks)
# ---------------------------------------------------------------------------

variable "region" { default = "us-east-1" }
variable "profile" { default = "cs6727-lab" }
variable "lab_account_id" { description = "12-digit lab account ID; guards against wrong-account runs" }

# ---------------------------------------------------------------------------
# VPC shape
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR for the VPC. /16 leaves room for /24 subnets per tier per AZ."
  default     = "10.20.0.0/16"
}

variable "az_count" {
  description = "Number of AZs to spread the public and private tiers across."
  type        = number
  default     = 2
}

# ---------------------------------------------------------------------------
# NAT gateway — the main recurring cost. OFF by default: in the default proxy
# egress mode the workload reaches AWS APIs through VPC endpoints and the model
# provider through the Squid allowlist, so it needs no NAT. Turn it on only for
# workloads that need general outbound internet, or for the firewall egress
# mode (which filters the NAT path). See README "cheap mode".
# ---------------------------------------------------------------------------

variable "enable_nat_gateway" {
  description = "Create a NAT gateway and a default route for the private subnets. OFF by default to avoid its ~$0.045/hr + $0.045/GB cost."
  type        = bool
  default     = false
}

variable "single_nat_gateway" {
  description = "When NAT is on: one shared NAT gateway (cheapest) vs one per AZ (highly available)."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------------------
# VPC endpoints — keep AWS API traffic on the AWS network, off the internet.
# S3 is a free gateway endpoint; the rest are interface endpoints billed per
# hour per AZ (~$0.01/hr each). Trim this list (or az_count) to cut cost — e.g.
# drop the bedrock endpoints if the model provider is reached over the proxy
# instead of Bedrock.
# ---------------------------------------------------------------------------

variable "interface_endpoints" {
  description = "Service short-names for interface (PrivateLink) endpoints. com.amazonaws.<region>.<name> is built from each."
  type        = list(string)
  default = [
    "sts",
    "secretsmanager",
    "ssm",
    "ssmmessages",
    "ec2messages",
    "logs",
    "bedrock",
    "bedrock-runtime",
  ]
}

# ---------------------------------------------------------------------------
# Egress allowlist. "proxy" (default, cheapest) runs a Squid forward proxy that
# only allows the domains below; "firewall" uses AWS Network Firewall with a
# stateful domain allowlist on the NAT path (far pricier — see README).
# ---------------------------------------------------------------------------

variable "egress_mode" {
  description = "How outbound internet is allowlisted: \"proxy\" (Squid, cheap) or \"firewall\" (AWS Network Firewall, pricey)."
  type        = string
  default     = "proxy"
  validation {
    condition     = contains(["proxy", "firewall"], var.egress_mode)
    error_message = "egress_mode must be \"proxy\" or \"firewall\"."
  }
}

variable "allowed_egress_domains" {
  description = "Exact domains the agent may reach outbound. Model provider API only by default; everything else is denied."
  type        = list(string)
  default = [
    "api.anthropic.com",
  ]
}

variable "proxy_instance_type" {
  description = "Instance type for the Squid egress proxy (proxy mode only). t3.micro is plenty for a lab."
  default     = "t3.micro"
}

# ---------------------------------------------------------------------------
# Flow logs
# ---------------------------------------------------------------------------

variable "enable_flow_logs" {
  description = "Capture VPC Flow Logs. On by default; the plan test asserts this stays on."
  type        = bool
  default     = true
}

variable "flow_log_retention_days" {
  description = "CloudWatch Logs retention for flow logs."
  type        = number
  default     = 14
}

variable "flow_logs_to_s3" {
  description = "Also deliver flow logs to an S3 bucket (with a matching lifecycle expiry) in addition to CloudWatch Logs."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Private DNS
# ---------------------------------------------------------------------------

variable "private_zone_name" {
  description = "Private hosted zone for internal service discovery inside the VPC."
  default     = "agent-valet.internal"
}
