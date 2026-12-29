# infra/network — two-tier VPC for Agent Valet

The VPC everything in Season 2 runs inside: public + private subnets across 2
AZs, VPC endpoints for AWS APIs, an egress allowlist for the model provider,
NACLs, security groups, VPC Flow Logs and a private DNS zone.

This is a **self-contained Terraform root** (its own `network/terraform.tfstate`
state key, its own variables). It does not import `infra/` or `infra/posture/`.
Consolidating the budget variable / a shared VPC module with Chat 03 is a
merge-time cleanup, not done here to avoid conflicting with the parallel stacks.

> **This stack costs money while applied** (mainly VPC endpoints, and NAT /
> Network Firewall if you turn them on). `plan` and review the cost, apply only
> for filming, and `terraform destroy` right after. No live AWS commands are run
> from the PR — see "Live steps" below.

## Design

1. The agent workload runs **only in the private subnets**. It reaches AWS APIs
   through **VPC endpoints** (no internet needed) and the **model provider API**
   through the **egress allowlist** — and nothing else.
2. No security group allows `0.0.0.0/0` ingress (enforced by
   `tests/infra/test_network_plan.py`). Flow logs are on.
3. In the default cheap mode there is **no NAT gateway**: the proxy provides the
   only, allowlisted, outbound path.

## Egress: proxy vs firewall (and why proxy is the default)

`egress_mode` picks how outbound is allowlisted. Both deny by default and allow
only `allowed_egress_domains` (just `api.anthropic.com` out of the box).

| | `proxy` (default) | `firewall` |
|---|---|---|
| Mechanism | Squid forward proxy on one `t3.micro`; workload sets `HTTPS_PROXY` | AWS Network Firewall, stateful TLS-SNI/HTTP-Host allowlist on the NAT path |
| Needs NAT? | No | Yes |
| Appliance $/hr | ~**$0.0104** (t3.micro) | ~**$0.553** (1 primary @ $0.395 + 1 secondary @ $0.158, 2 AZs) |
| Data processing | none (proxy) | ~$0.065/GB |
| Plus | 1 public IPv4 (~$0.005/hr) | NAT ~$0.045/hr + $0.045/GB + its IPv4 |

So for a 2-AZ lab the firewall path is roughly **$0.60/hr** of fixed cost vs the
proxy's **~$0.015/hr** — about **40×**. The proxy is the default. Network
Firewall gives you managed, horizontally-scaled L7 filtering and central logging
that a single proxy does not; it is scaffolded (`egress_mode = "firewall"`) for
when that matters, but it is not what gets applied for the episode.

> Prices are **us-east-1 list prices, to confirm at `plan` time**. AWS cut
> Network Firewall prices on **2026-02-06**; re-check
> <https://aws.amazon.com/network-firewall/pricing/> before you quote a number.

## Cost per hour (default cheap mode, us-east-1 list)

| Item | Qty | $/hr |
|---|---|---|
| Interface endpoints | 8 svc × 2 AZ × $0.01 | ~$0.16 |
| S3 gateway endpoint | 1 | $0.00 |
| Squid proxy (`t3.micro`) | 1 | ~$0.0104 |
| Public IPv4 (proxy) | 1 × $0.005 | ~$0.005 |
| **Fixed total** | | **~$0.18/hr** |
| NAT gateway (**off** by default) | 1 × $0.045 | $0 unless enabled |
| Network Firewall (**off**) | — | $0 unless `firewall` |
| Flow logs | usage | ~$0.50/GB ingested (CloudWatch) |

The **interface endpoints dominate** the fixed cost here, not NAT. Trim
`interface_endpoints` (e.g. drop `bedrock`/`bedrock-runtime` if you reach the
model over the proxy, or the `ssmmessages`/`ec2messages` companions if you don't
use Session Manager) or set `az_count = 1` to roughly halve it.

## Turning NAT and the firewall on / off

Everything is a variable — no code edits.

```bash
# Cheap mode is the default: NAT off, proxy egress.
terraform apply

# Turn the NAT gateway ON (adds ~$0.045/hr + $0.045/GB):
terraform apply -var='enable_nat_gateway=true'
#   single_nat_gateway=true (default) = one shared NAT; =false = one per AZ.

# Switch to Network Firewall egress (also needs NAT):
terraform apply -var='egress_mode=firewall' -var='enable_nat_gateway=true'

# Turn NAT / firewall back OFF — just drop the vars (or set the defaults) and apply.
```

## Apply

```bash
cp terraform.tfvars.example terraform.tfvars    # fill lab_account_id
terraform init \
  -backend-config="bucket=agent-valet-tfstate-<ACCOUNT_ID>" \
  -backend-config="dynamodb_table=agent-valet-tfstate-lock"
terraform plan        # review the cost here
terraform apply       # film, then destroy
```

Offline (no AWS): `terraform init -backend=false && terraform validate`.

## Teardown

```bash
terraform destroy
```

Destroy stops all recurring charges. There is no data to preserve; flow-log
groups/buckets are removed with the stack (`force_destroy` on the S3 sink).

## Live steps still owed (cloud/paid — not doable from the PR)

1. `terraform plan`, confirm the $/hr, `apply`.
2. **Live egress check:** from an instance on `agent_security_group_id` in a
   private subnet, confirm an AWS API call succeeds via the endpoints and a
   request to `api.anthropic.com` succeeds via the proxy, while any other
   domain is refused.
3. Confirm **flow logs arrive** in `/agent-valet/vpc/flow-logs`.
4. In `firewall` mode, finish the edge routing (private → firewall endpoint →
   NAT → IGW) using the per-AZ endpoint IDs the firewall reports, then re-run
   the egress check.
5. `terraform destroy` after filming.

## Outputs (for Chats 23 / 29 / 41)

`vpc_id`, `vpc_cidr`, `private_subnet_ids`, `public_subnet_ids`,
`agent_security_group_id`, `endpoints_security_group_id`, `nat_gateway_ids`,
`s3_endpoint_prefix_list_id`, `interface_endpoint_ids`, `flow_log_group`,
`private_zone_id`, `egress_mode`, `egress_proxy_private_ip`.
