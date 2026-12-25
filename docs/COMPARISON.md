# How Agent Valet compares

A short, factual comparison of Agent Valet with four nearby systems:
**AgentCore Policy** (AWS), **OpenFirma**, **agentgateway**, and **AIP**
(the Agent Identity Protocol Internet-Draft).

Every claim below is taken from each project's **own documentation** (or, for AIP, the
draft text itself) as of December 2026, and links to it. This is a description of what
each project says it does, not an endorsement or a benchmark. Where a project's docs do
not state something, the cell says "not stated" rather than guessing. Dates and status
change; check the source before relying on a row.

## The one-line difference

Most of these systems enforce at the **tool-call boundary** — a gateway, proxy, or
sidecar in front of the agent's tools. Agent Valet instead constrains the **AWS
credential itself** (an STS session policy), so AWS refuses an out-of-scope call even
when the agent calls the AWS SDK directly, bypassing any gateway. The approaches are
largely **composable**, not mutually exclusive.

## Matrix

| | **Agent Valet** | **AgentCore Policy** | **OpenFirma** | **agentgateway** | **AIP (draft-00)** |
|---|---|---|---|---|---|
| What it is | Task-scoped authorization for an AI agent holding cloud credentials | Cedar policy engine at the AgentCore Gateway | Local runtime enforcement sidecar ("Authority Layer") | Open-source gateway with tool-level RBAC | Internet-Draft: agent identity + an enforcement proxy |
| Where enforcement happens | **AWS IAM/STS** (the credential) + SCP/Object Lock + local watchdog | AgentCore **Gateway** (every MCP tool call) | Local **sidecar** (every outbound call) | **Gateway** (MCP tool calls) | **Proxy** before every tool server |
| Scope comes from | The task (hand-written in headline runs; compiler is future work) | Policy author; session boundary chosen by the app | Operator-authored capabilities + Cedar policy | Policy author | Per-agent tool allowlist + argument rules (policy author) |
| Per-task credential | **Yes** (STS session policy, `role ∩ slip`) | No (gateway signs with a shared execution role) | Session-level capability tokens; agent gets no raw credentials | No | No (per-agent identity + key pair) |
| LLM in the enforcement path | **No** (hard rule) | No (Cedar is deterministic; NL→Cedar is at authoring time) | No (Cedar) | No (CEL rules) | No |
| Checks sequences of steps | **Yes** (phase broker + watchdog) | Yes (session-scoped temporal rules) | Not stated | Not stated (tool-level RBAC) | Not in the draft text |
| Binds direct AWS SDK calls (not just gateway tools) | **Yes** | No (only calls through the gateway) | No (only calls through the sidecar) | No (only calls through the gateway) | No (only calls through the proxy) |
| Published measured attack evidence | **Yes** (live AWS, state-based, pre-registered) | None published | Self-reported example output only | None | None in the draft |
| Status | Research prototype; S3 only | GA (March 2026) | Early-stage (V0.1) | Open-source project | **Expired** individual Internet-Draft |
| Source | this repo | [AWS docs](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available/) | [Firma-AI/openfirma](https://github.com/Firma-AI/openfirma) | [agentgateway docs](https://agentgateway.dev/docs/standalone/latest/configuration/security/mcp-authz/) | [draft-aip-agent-identity-protocol-00](https://www.ietf.org/archive/id/draft-aip-agent-identity-protocol-00.txt) |

## Per system

### AgentCore Policy (AWS)

Per AWS's docs, Policy in Amazon Bedrock AgentCore (GA March 2026) runs a **Cedar**
engine at the AgentCore **Gateway** and evaluates every MCP tool call (default deny;
`forbid` wins). It turns natural language into Cedar at authoring time with
automated-reasoning checks, supports session-scoped temporal rules, and offers
`LOG_ONLY` and `ENFORCE` modes.

- **Shared vs. per-task.** Enforcement is at the gateway, and AWS targets are signed
  with the gateway's shared execution role (or, for Runtime targets, the caller's IAM
  identity via forward-access sessions). Agent Valet instead narrows the credential per
  task with an STS session policy.
- **Composable.** An Agent Valet session policy can *narrow* AgentCore's shared
  execution role rather than replace it — using both gives gateway-level Cedar rules and
  a credential-level ceiling.
- **The reviewer's question.** "Why not AgentCore Policy?" — because Agent Valet enforces
  at the AWS credential (so it binds direct SDK calls), checks step sequences, and
  publishes measured attack research. AgentCore Policy is GA, AWS-supported, and works
  with any gateway tool; Agent Valet is a research prototype limited to S3.

### OpenFirma

Per its own docs (labelled **V0.1**), OpenFirma is a local runtime **sidecar** that sits
between an agent and the outside world. An "Authority" issues capabilities and **Cedar**
policies to the sidecar; each outbound request is turned into an intent, checked against
the capabilities and policy, and the decision is recorded. It uses session-level
capability tokens and call-level enforcement, and the agent receives no raw credentials.

- **Same boundary, different placement.** Like Agent Valet, OpenFirma keeps a model out
  of the decision (Cedar is deterministic) and keeps credentials away from the agent. It
  enforces at the local call boundary rather than in cloud IAM, so — as with any
  proxy/sidecar — a path that does not traverse the sidecar is not covered. Its evidence
  is self-reported example output; there is no independent evaluation in its docs.

### agentgateway

Per its docs, agentgateway provides **CEL**-based, **tool-level RBAC** for MCP, and
notes that **arguments are not available to MCP authorization rules**. Scope is written
by a policy author and enforced at the gateway.

- **Coarser than argument-level.** Because authorization rules cannot see call arguments,
  agentgateway decides at the granularity of the tool, not the specific resource a call
  touches. Agent Valet's slip constrains the resource (S3 prefix) at the IAM layer, and
  its watchdog inspects argument provenance.

### AIP (Agent Identity Protocol)

This compares only against the exact draft
[`draft-aip-agent-identity-protocol-00`](https://www.ietf.org/archive/id/draft-aip-agent-identity-protocol-00.txt),
*"Agent Identity Protocol: Agentic Authentication and Authorized Policy Enforcement"*
(J. Cao and C. Arango Gutierrez, 16 March 2026). It is an **expired individual
Internet-Draft** — it expired on 17 September 2026 and has no IETF working-group
standing — and other, unrelated drafts also use the name "AIP."

Per the draft: Layer 1 (Identity) gives each agent a unique identifier and key pair
registered with an AIP Registry, and the agent **signs every outbound tool call**; Layer 2
(Enforcement) **interposes a proxy between the AI client and every tool server**, which
receives the call before it reaches the server and returns `ALLOW`, `DENY`, or `HOLD`
(queued for human approval; policy rule actions are `allow`, `ask`, `block`). The draft's
own problem statement observes there is "no infrastructure-layer enforcement point that
acts independently of the model," and proposes the tool-call boundary as the fix.

- **Complementary, not a rival.** Agent Valet *is* an infrastructure-layer enforcement
  point: it enforces in the cloud provider, so a call the AIP proxy misses still meets
  AWS's own refusal. The draft explicitly says AIP "does not replace OAuth 2.0 / mTLS"
  and that its proxy MAY use a SPIFFE SVID for mTLS to tool servers — close to the
  per-task mTLS certificates planned for Agent Valet's signing proxy (Episode 18). An
  AIP agent identity could be the identity Agent Valet mints a task slip for.
- **What AIP does not define.** The draft text defines no per-task credential, no
  sequence/phase enforcement, and reports no measured attack evaluation.

## Scope of this comparison

Agent Valet is a research prototype, evaluated on S3 only, with hand-written slips and
fixed (non-adaptive) attackers. Several of these systems ship today and cover more
services. The honest positioning is that Agent Valet is a careful, cloud-native,
*measured* instantiation of task-scoped authorization whose distinctive property is
enforcement at the AWS credential with no model in the path — not that it is the only or
the most complete option. For the measured results see the
[`experiments/`](../experiments/) findings; for limitations see the
[README](../README.md#limitations-and-corrections).
