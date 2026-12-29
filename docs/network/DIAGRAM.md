# Agent Valet network (Chat 22)

Two-tier VPC (`10.20.0.0/16`) across 2 AZs. The agent workload runs only in the
private subnets. It reaches AWS APIs over VPC endpoints and the model provider
over the egress allowlist — nothing else. Rendered from `infra/network/`.

## Default mode: proxy egress, no NAT

```mermaid
flowchart TB
    internet(("Internet"))
    anthropic["api.anthropic.com<br/>(model provider API)"]

    subgraph vpc["VPC 10.20.0.0/16"]
        direction TB

        subgraph public["Public subnets (2 AZ)"]
            igw["Internet Gateway"]
            proxy["Squid egress proxy<br/>t3.micro · :3128<br/>domain allowlist"]
        end

        subgraph private["Private subnets (2 AZ) — no default route"]
            agent["Agent workload<br/>SG: no inbound"]
            subgraph eps["VPC endpoints"]
                s3ep["S3 (gateway, free)"]
                ifep["STS · Secrets Mgr · SSM<br/>Logs · Bedrock (interface)"]
            end
        end

        flow["VPC Flow Logs → CloudWatch Logs<br/>(retention)"]
        zone["Route 53 private zone<br/>agent-valet.internal"]
    end

    agent -->|HTTPS| ifep
    agent -->|S3 prefix list| s3ep
    agent -->|HTTPS_PROXY :3128| proxy
    proxy -->|allowed domains only| igw
    igw --> internet --> anthropic
    vpc -. all traffic .-> flow

    classDef deny fill:#fde,stroke:#c33;
    classDef ok fill:#efe,stroke:#3a3;
    class agent,ifep,s3ep ok;
    class proxy ok;
```

Everything the agent sends to the internet goes through the proxy, which allows
only `api.anthropic.com`. AWS API calls never leave the VPC (endpoints). There
is **no NAT gateway** in this mode.

## Firewall mode: `egress_mode = "firewall"` (requires NAT)

```mermaid
flowchart TB
    internet(("Internet"))

    subgraph vpc["VPC 10.20.0.0/16"]
        direction TB

        subgraph private["Private subnets (2 AZ)"]
            agent["Agent workload"]
            eps["VPC endpoints<br/>(AWS APIs, unchanged)"]
        end

        subgraph fw["Firewall subnets (2 AZ, /28)"]
            nfw["AWS Network Firewall<br/>stateful TLS-SNI / HTTP-Host allowlist"]
        end

        subgraph public["Public subnets (2 AZ)"]
            nat["NAT gateway"]
            igw["Internet Gateway"]
        end
    end

    agent -->|AWS APIs| eps
    agent -->|other egress| nfw
    nfw -->|allowed domains only| nat --> igw --> internet

    classDef pricey fill:#fee,stroke:#c33;
    class nfw,nat pricey;
```

The same allowlist, enforced at the network layer instead of a proxy. It adds a
NAT gateway and per-AZ firewall endpoints — about 40× the proxy's hourly cost
for a 2-AZ lab (see `infra/network/README.md`). Scaffolded for completeness; the
proxy mode is what gets applied for the episode.

## Security invariants

- **No security group allows `0.0.0.0/0` ingress.** The workload SG has no
  inbound at all; endpoint and proxy SGs scope inbound to the VPC CIDR or a
  specific subnet. Asserted offline by `tests/infra/test_network_plan.py`.
- **VPC Flow Logs are on** (`traffic_type = ALL`) with a retention window.
- NACLs add a stateless subnet-level layer: the private tier takes nothing
  inbound from the internet.
