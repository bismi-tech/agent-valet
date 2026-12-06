"""Operator entry point: type a task, check the scope it derives, then run it.

The project's claim is that authority is derived from the task. This package is
where that claim is put in front of a person: an envelope is proposed, rendered
in terms a human can actually check, and only becomes a credential after someone
approves it. The approval step is not a confirmation dialog bolted on for
comfort -- it is the point at which a derived scope is either confirmed or
corrected, before AWS is asked for anything.

Nothing here enforces anything. Enforcement is the session policy AWS applies at
mint time (`src/envelope`). This package only decides what to show and what to
mint, which is why it can run -- and be tested -- with no AWS credentials at all.
"""
