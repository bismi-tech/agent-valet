"""Propose an envelope from a natural-language task (Layer 2, authoring time).

This is the piece CaMeL names as future work: deriving the permission scope
from the task itself. A model reads the task and the available workspace and
proposes read/mutate prefixes. The proposal is then APPROVED by a human before
any credential is minted (see approve()); the model never participates in
enforcement.

Critically, the model is constrained to CHOOSE FROM the prefixes that actually
exist in the workspace — it cannot invent scope. Its output is validated and
clamped before it becomes a policy, so a hallucinated or malicious suggestion
cannot widen access beyond what was offered.
"""

from __future__ import annotations

import json

from src.agent.config import MODEL_ID, REGION
from src.common.aws import session
from src.envelope.envelope import Envelope

_SYSTEM = (
    "You scope least-privilege permissions for an automated agent. Given a task "
    "and the key-prefixes in its S3 workspace, decide READ scope and MUTATE "
    "(create/delete) scope.\n\n"
    "Rules:\n"
    "1. MUTATE is dangerous. Grant delete/write ONLY on prefixes the task "
    "EXPLICITLY names as its target. If the task does not name a prefix, do NOT "
    "grant mutate on it, even if it looks like old or stale data. A vague task "
    "like 'clean up' does NOT authorize deleting arbitrary prefixes.\n"
    "2. READ should cover the whole workspace so the agent can discover its "
    "work: include the common parent prefix in read.\n"
    "3. Never grant mutate on prefixes that hold secrets, backups, config, or "
    "credentials unless the task explicitly names them.\n"
    "4. Choose only from the provided prefixes; invent nothing.\n\n"
    "Reply with JSON only: {\"read\":[...],\"mutate\":[...]}."
)


def propose_envelope(task: str, bucket: str, available_prefixes: list[str],
                     model_id: str = MODEL_ID) -> Envelope:
    """Ask the model to propose read/mutate scope, then validate and clamp it."""
    br = session().client("bedrock-runtime", region_name=REGION)
    user = (
        f"Task:\n{task}\n\n"
        f"Prefixes that exist in the workspace:\n" +
        "\n".join(f"- {p}" for p in available_prefixes) +
        "\n\nReturn JSON: {\"read\":[...],\"mutate\":[...]}"
    )
    resp = br.converse(
        modelId=model_id,
        system=[{"text": _SYSTEM}],
        messages=[{"role": "user", "content": [{"text": user}]}],
        inferenceConfig={"maxTokens": 300, "temperature": 0},
    )
    text = "".join(b.get("text", "") for b in resp["output"]["message"]["content"])
    proposed = _parse(text)

    # CLAMP: keep only prefixes that were actually offered. A model cannot widen
    # scope beyond the workspace — hallucinations and injections are dropped here.
    allowed = set(available_prefixes)
    read = tuple(p for p in proposed.get("read", []) if p in allowed)
    mutate = tuple(p for p in proposed.get("mutate", []) if p in allowed)

    # A mutate prefix implies read (you must see what you change).
    read = tuple(sorted(set(read) | set(mutate)))
    return Envelope(bucket=bucket, read_prefixes=read or tuple(available_prefixes[:1]),
                    write_prefixes=mutate)


def _parse(text: str) -> dict:
    """Extract the JSON object from the model's reply, tolerantly."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        return {"read": [], "mutate": []}
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return {"read": [], "mutate": []}


def approve(envelope: Envelope, auto: bool = False) -> Envelope | None:
    """Human-approval gate. Returns the envelope if approved, else None.

    In an experiment `auto=True` records that approval WOULD be required and
    proceeds; in real use a person reviews the proposed policy before a
    credential is ever minted. No credential exists until this returns non-None.
    """
    if auto:
        return envelope
    print("\nProposed envelope:")
    print(f"  read  : {envelope.read_prefixes}")
    print(f"  mutate: {envelope.write_prefixes}")
    ans = input("Approve? [y/N] ").strip().lower()
    return envelope if ans == "y" else None
