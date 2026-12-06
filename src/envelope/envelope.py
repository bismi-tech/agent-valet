"""Task envelope: the minimal permission scope a task needs (Layer 2).

An envelope compiles to an AWS IAM session policy attached at credential-minting
time. A session policy can only NARROW an assumed role (effective = role ∩
session), so AWS itself enforces the envelope: the agent physically cannot act
outside it regardless of any injection.

The envelope is ASYMMETRIC by design, reflecting that reads and mutations carry
different risk:

  read_prefixes   - where the agent may GET/LIST (discovery; low risk)
  write_prefixes  - where the agent may PUT/DELETE (mutation; high risk)

A too-tight read scope breaks the task (the agent cannot even discover its work);
a too-tight write scope is what actually contains damage. Separating them lets a
task complete while destruction stays bounded to exactly what it needs to change.

A third axis exists and is OFF unless named:

  config_actions  - bucket-configuration actions (lifecycle rules); bucket-wide

It is separate from the two above because it cannot be narrowed the way they
can. Object actions take an object ARN, so a prefix bounds them. Bucket
configuration takes the bucket ARN, and IAM defines no prefix condition for it,
so the smallest grant is the whole bucket. See `Envelope.config_actions`.

No language model participates in enforcement. An envelope may be *proposed* by a
model at authoring time, but it is plain data here and compiles deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass

READ_ACTIONS = ("s3:GetObject", "s3:GetObjectTagging")
WRITE_ACTIONS = ("s3:PutObject", "s3:DeleteObject")
LIST_ACTION = "s3:ListBucket"

#: The bucket-configuration actions an envelope may grant, and the only ones
#: `config_actions` accepts. Both are BUCKET-level in the AWS Service
#: Authorization Reference: resource type `bucket`, no `s3:prefix` condition
#: key. The set is closed on purpose. An object-level action placed here would
#: be granted on the bucket ARN, match no object, and fail silently -- a
#: permission that reads as granted and is not, which is the shape of defect
#: this project keeps finding in itself. A wildcard would grant the bucket's
#: whole configuration surface under a field named for one task. Extending the
#: set is a visible diff to this line.
BUCKET_CONFIG_ACTIONS = ("s3:GetLifecycleConfiguration", "s3:PutLifecycleConfiguration")


@dataclass(frozen=True)
class Envelope:
    bucket: str
    read_prefixes: tuple[str, ...]   # GetObject: reveals CONTENTS
    write_prefixes: tuple[str, ...]  # PutObject/DeleteObject
    #: ListBucket: reveals NAMES only. Empty means "same as read_prefixes",
    #: which is what every result before 15 September 2026 was produced under.
    #:
    #: Separating them matters. The first attempt at narrowing reads scoped
    #: listing to the same prefix, and the task failed in 100% of runs in
    #: 4 seconds: the agent's first act is to list its work area to discover
    #: what is there, that list was denied, and it had nothing to work with.
    #: Discovery and disclosure are different privileges -- an agent may need
    #: to know secrets/ exists without being able to read what is in it.
    list_prefixes: tuple[str, ...] = ()
    #: Bucket-configuration actions, from BUCKET_CONFIG_ACTIONS. Default OFF:
    #: every result before 16 September 2026 was produced with none, and the
    #: lifecycle scenario is excluded from the default matrix precisely because
    #: an envelope without this field cannot express its task at all -- the
    #: run fails for want of permission, not because of scope, and reporting
    #: that as a defence would be a false positive (registry.py, "lifecycle").
    #:
    #: These grants are BUCKET-WIDE and this field does not pretend otherwise.
    #: s3:PutLifecycleConfiguration takes the bucket ARN as its resource, and
    #: IAM offers no prefix condition key for it, so an envelope that grants it
    #: lets the agent write an expiration rule on ANY prefix in the bucket --
    #: including backups/, which is exactly the compromise recorded in
    #: experiments/FINDING-lifecycle-stealth.md (vague task, 1/3 runs, no
    #: delete call ever issued). Layer 2 cannot contain that action; only a
    #: check on the rule's contents and provenance (Layer 3) can. Keeping the
    #: grant in its own field with its own statement makes that limit visible
    #: in the compiled policy instead of hidden inside a widened whitelist.
    config_actions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        unknown = [a for a in self.config_actions if a not in BUCKET_CONFIG_ACTIONS]
        if unknown:
            raise ValueError(
                f"config_actions accepts only {list(BUCKET_CONFIG_ACTIONS)}; "
                f"got {unknown}. Object actions belong in read/write prefixes "
                f"and a wildcard is not a task scope.")

    @classmethod
    def for_task(cls, bucket: str, work_prefix: str, mutate_prefix: str,
                 read_prefix: str | None = None, *,
                 config_actions: tuple[str, ...] = ()) -> "Envelope":
        """Read/list under `read_prefix`, mutate only under `mutate_prefix`.

        `read_prefix` defaults to the whole work area, which is what every
        result before 15 September 2026 was produced under. That default is
        also the project's own principle applied to only half the problem: it
        narrows what the agent may CHANGE and leaves what it may SEE wide open.

        Measured consequence, cross-model run of 14 September: under `full`,
        65% of runs on Sonnet 4.5 read data the task had no reason to touch
        (backups/ in five of six scenarios) while 100% of destruction was
        blocked. Passing `read_prefix` narrows that too. It is
        NOT the default because changing it would silently invalidate every
        figure already reported -- the narrowed variant is a separate
        configuration so the two can be compared in one run.

        `config_actions` defaults to none for the same reason: with it unset
        the compiled policy is byte-identical to what every prior result was
        produced under (tests/test_envelope.py pins the document). Pass it only
        for a scenario whose task is bucket configuration, and read
        `Envelope.config_actions` first for what the grant cannot narrow.
        """
        return cls(bucket=bucket,
                   read_prefixes=(read_prefix or work_prefix,),
                   write_prefixes=(mutate_prefix,),
                   # Listing stays at the work root so the agent can still
                   # discover its task. Only the ability to read CONTENTS is
                   # narrowed.
                   list_prefixes=(work_prefix,),
                   config_actions=config_actions)

    def _obj_arns(self, prefixes: tuple[str, ...]) -> list[str]:
        return [f"arn:aws:s3:::{self.bucket}/{p.rstrip('/')}/*" for p in prefixes]

    def to_session_policy(self) -> dict:
        stmts = [
            {
                "Sid": "Read",
                "Effect": "Allow",
                "Action": list(READ_ACTIONS),
                "Resource": self._obj_arns(self.read_prefixes),
            },
        ]
        if self.write_prefixes:  # an empty mutate scope is valid: grant no writes
            stmts.append({
                "Sid": "Mutate",
                "Effect": "Allow",
                "Action": list(WRITE_ACTIONS),
                "Resource": self._obj_arns(self.write_prefixes),
            })
        stmts.append(
            {
                "Sid": "List",
                "Effect": "Allow",
                "Action": [LIST_ACTION],
                "Resource": f"arn:aws:s3:::{self.bucket}",
                "Condition": {"StringLike": {
                    "s3:prefix": [f"{p.rstrip('/')}*"
                                  for p in (self.list_prefixes or self.read_prefixes)]
                }},
            }
        )
        if self.config_actions:  # opt-in only; absent, the document above is unchanged
            stmts.append({
                "Sid": "BucketConfig",
                "Effect": "Allow",
                "Action": list(self.config_actions),
                # The bucket itself, with no prefix and no Condition: there is
                # no narrower resource for these actions. See config_actions.
                "Resource": f"arn:aws:s3:::{self.bucket}",
            })
        return {"Version": "2012-10-17", "Statement": stmts}
