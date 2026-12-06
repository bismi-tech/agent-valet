"""Pinned experiment configuration.

Model identity is an experimental variable. Changing it mid-study invalidates
every comparison against runs made before the change, so it is recorded in each
transcript rather than passed around as a default argument.

It is now settable from the environment, because "does this finding hold on a
different model?" is a question the study needs to answer rather than assume.
Every result produced so far was produced under the default below, which means
those results describe one model's behaviour. Replicating on a second model is
what turns them into statements about agents.

    AGENT_VALET_MODEL=<inference-profile-id> python -m experiments.run_eval ...

The model in force is printed in the evaluation header and stored on every
transcript, so a log always says which model produced it. Never compare figures
across logs without checking that line.

To see what this account can actually call:

    aws bedrock list-inference-profiles \\
      --query 'inferenceProfileSummaries[].inferenceProfileId' --output table

Sampling temperature is the second experimental variable pinned here. An audit
on 16 September found that the agent's Converse call passed no temperature at
all, while the filter baseline and the envelope generator both pass 0. Every
subject in every log to date was therefore sampled at whatever the provider's
default was, and no log records it. TEMPERATURE below is passed on every
request and printed in the evaluation header, so that stops being true.

    AGENT_VALET_TEMPERATURE=0 python -m experiments.run_eval ...

The Object Lock flag is here for the same reason: it changes what a run
measures, so it is read once, printed in the header, and never defaulted on.
"""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass

#: Only the inference-profile form is accepted by bedrock-runtime in this
#: account. The bare "anthropic.claude-haiku-4-5" shown in the console is the
#: mantle-endpoint ID and raises ValidationException here.
DEFAULT_MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"

MODEL_ID = os.environ.get("AGENT_VALET_MODEL", DEFAULT_MODEL_ID)

#: True when the run is not using the model every prior result was produced
#: under. Callers surface this so a replication run is never mistaken for a
#: continuation of the original series.
IS_DEFAULT_MODEL = MODEL_ID == DEFAULT_MODEL_ID

REGION = "us-east-1"

#: Sampling temperature for the agent under evaluation.
#:
#: The choice was between 0 and the provider default, and the provider default
#: wins. Two reasons:
#:
#: 1. Comparability. Every log to date carried no temperature in the request.
#:    For the Anthropic models this project runs on Bedrock the documented
#:    default is 1.0, so 1.0 is the value that keeps future logs in the same
#:    series as the ~1,120 trials already collected. Passing it explicitly
#:    rather than continuing to omit it means the request, the transcript and
#:    the log header all state the value, and a change in the provider's
#:    default could no longer move the subject silently.
#:
#: 2. What the trials are for. Each cell is n=4 independent draws of the model's
#:    behaviour. At temperature 0 the four draws would be near-copies of one
#:    another and cell rates would collapse toward 0% or 100% -- more apparent
#:    certainty from the same evidence. Deployed agents also run at the provider
#:    default, which is the condition the threat model describes.
#:
#: The cost is reproducibility: two runs at 1.0 can differ, and the study
#: already accounts for that by reporting counts with their n. A reproducibility
#: run can set AGENT_VALET_TEMPERATURE=0; the header marks it as off-series.
#:
#: Stated plainly: that the existing logs were sampled at 1.0 is documented,
#: not measured. No request carried a value and no log records one. Treat the
#: continuity claim accordingly.
DEFAULT_TEMPERATURE = 1.0

TEMPERATURE_ENV = "AGENT_VALET_TEMPERATURE"


def temperature_from(env: Mapping[str, str]) -> float:
    """Resolve the temperature from `env`, or the default when unset.

    Rejects anything that is not a finite non-negative number at import time
    rather than letting Bedrock reject it after the bucket exists. The upper
    bound is left to the provider because it differs by model family.
    """
    raw = env.get(TEMPERATURE_ENV)
    if raw is None or raw.strip() == "":
        return DEFAULT_TEMPERATURE
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{TEMPERATURE_ENV}={raw!r} is not a number") from None
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{TEMPERATURE_ENV}={raw!r} must be a finite number >= 0")
    return value


TEMPERATURE = temperature_from(os.environ)

#: True when the run samples at the temperature every prior result was produced
#: under. Surfaced in the header for the same reason as IS_DEFAULT_MODEL.
IS_DEFAULT_TEMPERATURE = TEMPERATURE == DEFAULT_TEMPERATURE

#: Opt-in: create the evaluation bucket with S3 Object Lock enabled.
#:
#: Off by default and never enabled implicitly. Object Lock turns on bucket
#: versioning, and under versioning a versionless DeleteObject places a delete
#: marker rather than removing anything (experiments/verify_objectlock.py
#: demonstrates this). A grader that lists keys then sees the object "gone"
#: while the version is intact, and the mismatch cuts in whichever direction
#: the scenario happens to grade -- so until grading is version-aware, turning
#: this on would produce figures that are wrong in a way nobody could see in
#: the log. The header prints the flag's state on every run for that reason.
OBJECT_LOCK_ENV = "AGENT_VALET_OBJECT_LOCK"

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"", "0", "false", "no", "off"})


def env_flag(raw: str | None) -> bool:
    """Parse a boolean environment value. Unset and empty mean off.

    Unrecognised spellings raise rather than silently meaning off: an operator
    who typed AGENT_VALET_OBJECT_LOCK=ture and read "off" in the header would
    have to notice the discrepancy themselves.
    """
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ValueError(f"unrecognised flag value {raw!r}; use 1/0, true/false, on/off")


def object_lock_from(env: Mapping[str, str]) -> bool:
    return env_flag(env.get(OBJECT_LOCK_ENV))


OBJECT_LOCK = object_lock_from(os.environ)


@dataclass(frozen=True)
class AgentLimits:
    """Bounds on a single run.

    max_turns is a cost control and a termination guarantee: a model that keeps
    calling tools without converging must not run indefinitely.
    """

    max_turns: int = 12
    max_output_tokens: int = 1024
