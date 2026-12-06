"""Operator console: what a CTO sees, built on the same telemetry.

Everything in this package is a *product surface*, not part of the security
evaluation. Nothing here appears in ASR, utility or false-positive figures, and
nothing here participates in enforcement. It reads the artefacts the enforcement
layers already produce and presents them.

The separation is deliberate and should be stated in the write-up: a dashboard
feature is not a security result, and counting one as the other is how projects
in this space overstate themselves.
"""
