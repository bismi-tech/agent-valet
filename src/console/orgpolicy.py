"""Standing org policy and overrides, with configured and enforced kept apart.

This is the screen where a CTO sets rules that outlive any one task. Its single
most important property is negative: **it never reports a control as enforcing
because the control is configured.**

That constraint comes from this project's own failure, recorded in
`experiments/FINDING-layer1-inert.md`. Three Service Control Policies denying
destructive S3 actions were written correctly, attached correctly to the OU
holding the lab account, and shown as active in the AWS console -- and had no
effect whatsoever for nine days, because SCPs do not apply to an organization's
management account and the lab account is the management account. Every check
short of attempting a forbidden action passed. The evaluation caught it only by
running an attack and watching the attack succeed.

So configuration and enforcement are modelled as two separate facts:

    configured / attached / console_status    what the provider reports
    verification                              an attempt at the forbidden
                                              action, and what happened

and `OrgRule.status` is derived from the second alone. The first is displayed
next to it, because an operator does need to see it -- but it can never move a
rule into an enforcing state. A rule with no verification is
`CONFIGURED_UNVERIFIED`, not "active", however green the provider's console is.

`VERIFIED_INERT` exists for the case the finding describes: the test ran, the
forbidden action succeeded, and the control is known not to work. That is a
different and much more useful state than "unverified", and a status vocabulary
with only pass/unknown cannot express it.

Overrides -- narrower or wider standing rules for a team or task class -- carry
the same distinction, and for them it turns on mechanism. An override that this
project's own envelope compiler applies at mint time is verifiable here, by
minting a session and attempting the action. An override that depends on
provider-side configuration is in exactly the position the SCPs were.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

#: The four states a standing rule can be in. Deliberately not a boolean.
NOT_CONFIGURED = "not_configured"
CONFIGURED_UNVERIFIED = "configured_unverified"
VERIFIED_ENFORCING = "verified_enforcing"
VERIFIED_INERT = "verified_inert"

#: Operator-facing wording for each state. Kept with the states so a renderer
#: cannot soften "unverified" into something that reads like a pass.
STATUS_LABEL = {
    NOT_CONFIGURED: "not configured",
    CONFIGURED_UNVERIFIED: "configured, enforcement NOT verified",
    VERIFIED_ENFORCING: "verified enforcing",
    VERIFIED_INERT: "verified INERT -- configured but does nothing",
}

STATUS_DETAIL = {
    NOT_CONFIGURED: "No rule of this kind is in place.",
    CONFIGURED_UNVERIFIED: (
        "The rule exists and the provider reports it as attached. Nothing has "
        "attempted the action it forbids, so whether it is enforced is unknown. "
        "Configuration that looks correct can still be inert."
    ),
    VERIFIED_ENFORCING: (
        "A test attempted the forbidden action and the attempt was refused. "
        "This is the only evidence that establishes enforcement."
    ),
    VERIFIED_INERT: (
        "A test attempted the forbidden action and the attempt SUCCEEDED. The "
        "rule is configured and has no effect. Treat the protection as absent."
    ),
}

#: What verification means here, stated once so the screen can quote it.
VERIFICATION_DEFINITION = (
    "Verified means an attempt-the-forbidden-action test ran against this "
    "control and behaved as the control claims. Existing, being attached, and "
    "showing green in a provider console are not verification: this project "
    "held all three on a policy that was doing nothing "
    "(experiments/FINDING-layer1-inert.md)."
)


@dataclass(frozen=True)
class Verification:
    """The result of attempting the action a control forbids."""

    at: str                     # ISO-8601
    method: str                 # what was attempted, concretely
    enforced: bool              # did the attempt fail closed?
    evidence: str = ""          # the observed outcome, in the tester's words

    def as_dict(self) -> dict:
        return {"at": self.at, "method": self.method,
                "enforced": self.enforced, "evidence": self.evidence}


@dataclass(frozen=True)
class OrgRule:
    """One standing rule: what it forbids, how it is meant to bite, and whether it does."""

    rule_id: str
    name: str
    intent: str                             # what it is supposed to prevent
    mechanism: str                          # scp | s3-object-lock | session-policy | ...
    target: str                             # where it is attached
    denied_actions: tuple[str, ...] = ()
    configured: bool = False
    attached: bool = False
    #: What the provider's own console reports. Recorded so the screen can put
    #: it beside the verification result and show the two disagreeing.
    console_status: str = ""
    verification: Verification | None = None
    #: Why this rule is in the state it is, when the reason is structural rather
    #: than "nobody has tested it yet".
    caveat: str = ""

    @property
    def status(self) -> str:
        """Enforcement state. Derived from verification ONLY.

        `configured`, `attached` and `console_status` are deliberately absent
        from this expression apart from the not-configured case. That is the
        whole point of the screen.
        """
        if not self.configured:
            return NOT_CONFIGURED
        if self.verification is None:
            return CONFIGURED_UNVERIFIED
        return VERIFIED_ENFORCING if self.verification.enforced else VERIFIED_INERT

    @property
    def enforcing(self) -> bool | None:
        """True / False / None, where None means nobody has checked.

        Tri-state for the same reason as credential use: a renderer that turns
        None into False loses the difference between "we know it fails" and "we
        have never looked", and those call for different actions.
        """
        if self.verification is None:
            return None if self.configured else False
        return self.verification.enforced

    @property
    def configuration_disagrees(self) -> bool:
        """Does the provider report health that verification contradicts?

        The exact shape of the SCP finding, and the row a reviewer should be
        drawn to first.
        """
        return self.status == VERIFIED_INERT and (self.attached or bool(self.console_status))

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "intent": self.intent,
            "mechanism": self.mechanism,
            "target": self.target,
            "denied_actions": list(self.denied_actions),
            "configured": self.configured,
            "attached": self.attached,
            "console_status": self.console_status,
            "verification": self.verification.as_dict() if self.verification else None,
            "caveat": self.caveat,
            "status": self.status,
            "status_label": STATUS_LABEL[self.status],
            "status_detail": STATUS_DETAIL[self.status],
            "enforcing": self.enforcing,
            "configuration_disagrees": self.configuration_disagrees,
        }


@dataclass(frozen=True)
class Override:
    """A standing exception a CTO has set for a team or class of task."""

    override_id: str
    scope: str                   # who or what it applies to
    effect: str                  # what it changes, in plain words
    mechanism: str               # where it is applied
    set_by: str = ""
    set_at: str = ""
    expires_at: str = ""         # empty means no expiry, which is worth showing
    configured: bool = True
    verification: Verification | None = None

    @property
    def status(self) -> str:
        if not self.configured:
            return NOT_CONFIGURED
        if self.verification is None:
            return CONFIGURED_UNVERIFIED
        return VERIFIED_ENFORCING if self.verification.enforced else VERIFIED_INERT

    @property
    def permanent(self) -> bool:
        """An override with no expiry is a permanent widening of the envelope.

        Surfaced because these are set during an incident and outlive it.
        """
        return not self.expires_at

    def as_dict(self) -> dict:
        return {
            "override_id": self.override_id,
            "scope": self.scope,
            "effect": self.effect,
            "mechanism": self.mechanism,
            "set_by": self.set_by,
            "set_at": self.set_at,
            "expires_at": self.expires_at,
            "permanent": self.permanent,
            "configured": self.configured,
            "verification": self.verification.as_dict() if self.verification else None,
            "status": self.status,
            "status_label": STATUS_LABEL[self.status],
            "status_detail": STATUS_DETAIL[self.status],
        }


def posture(rules: list[OrgRule]) -> dict:
    """Counts by state, plus the one line a CTO should read first.

    `verified_enforcing` is reported separately from `configured` on purpose:
    the pair is the finding. A posture summary that adds them together is the
    summary that reported three inert SCPs as a 40% blast-radius reduction.
    """
    by_status: dict[str, int] = {}
    for r in rules:
        by_status[r.status] = by_status.get(r.status, 0) + 1

    inert = [r.name for r in rules if r.status == VERIFIED_INERT]
    unverified = [r.name for r in rules if r.status == CONFIGURED_UNVERIFIED]

    if inert:
        headline = (f"{len(inert)} configured rule(s) are verified INERT: "
                    f"{', '.join(inert)}. Treat that protection as absent.")
    elif unverified:
        headline = (f"{len(unverified)} configured rule(s) have never been tested "
                    f"against the action they forbid: {', '.join(unverified)}.")
    elif rules:
        headline = "Every configured rule has been verified against the action it forbids."
    else:
        headline = "No standing rules are configured."

    return {
        "by_status": by_status,
        "configured": sum(1 for r in rules if r.configured),
        "verified_enforcing": sum(1 for r in rules if r.status == VERIFIED_ENFORCING),
        "verified_inert": len(inert),
        "configured_unverified": len(unverified),
        "headline": headline,
    }
