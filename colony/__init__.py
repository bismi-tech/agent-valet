"""The adversarial colony: an offline arena that evolves attacks against Agent
Valet in simulation, to find authorization gaps before a real agent does.

The colony is deliberately one-directional. It *imports* Agent Valet's decision
logic (via the decision adapter) and rules on simulated actions; Agent Valet never imports
the colony. Nothing here reaches the network, boto3, or an AWS account: the whole
point is that an attack can be explored millions of times, for free, against a
fake world whose every run is reproducible from a seed.

`colony.arena` is the foundation every later colony chat builds on: a
deterministic `WorldState` (:mod:`colony.arena.state`) and a catalog of mock
AWS-like actions (:mod:`colony.arena.catalog`).
"""

from __future__ import annotations
