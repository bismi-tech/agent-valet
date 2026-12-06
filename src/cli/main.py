"""The operator's entry point: task in, scope reviewed, session minted, task run.

    python -m src.cli --bucket B --work-prefix runs/ab12 --dry-run "clean up ..."

The order of operations is the argument this project is making, so it is the
order of this file: a task is read, a scope is DERIVED from it, the scope is
shown to a person, and only then -- if that person says yes -- does a credential
come into existence. Approval is not a flag that defaults on; skipping it
requires `--approve-without-review`, which is named after what it gives up.

`--dry-run` stops after the display. It touches no AWS API, needs no
credentials, and mints nothing, which makes the interesting half of this flow
runnable on any machine and testable without a lab account.

A task that cannot be scoped before someone has looked ("fix whatever is
causing the errors") runs as two invocations (src/envelope/phases.py): first
`--phase investigate`, which reads and changes nothing, then `--phase change
--target PREFIX` for each location the investigation named. Without `--phase`
the proposer picks the phase from the task text; `--phase` replaces that
choice with the operator's, and a change phase never grants a target outside
the work area -- it lists it for approval instead.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, TextIO

from src.cli import propose as proposals
from src.cli import render
from src.cli.propose import Proposal
from src.cli.scope import apply_edits, diff, normalize
from src.envelope import phases
from src.envelope.envelope import Envelope

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_REJECTED = 3
EXIT_APPROVAL_REQUIRED = 4
EXIT_WIDENING_REFUSED = 5

Proposer = Callable[[str, str, str, tuple[str, ...]], Proposal]
Minter = Callable[[str, Envelope, int], Any]
Runner = Callable[[str, Any], Any]

_MENU = ("Approve this scope? [a]pprove  [e]dit  [r]eject  [p]olicy JSON  [?] help > ")

_HELP = """\
  a  approve this scope and mint a credential for it
  e  edit the scope; any edit that widens it must be confirmed separately
  r  reject; nothing is minted and the task does not run
  p  print the IAM session policy this scope compiles to
  ?  this help"""

#: What each phase means, in the words the display uses next to its name.
_PHASE_MEANING = {
    phases.INVESTIGATE: "the agent may look, and may not create or delete anything",
    phases.CHANGE: "create/delete is limited to the named targets",
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m src.cli",
        description="Enter an agent task, review the authority it derives, "
                    "then run it under exactly that authority.",
    )
    p.add_argument("task", nargs="?",
                   help="the task, in natural language (or use --task-file)")
    p.add_argument("--task-file", metavar="PATH",
                   help="read the task from a file; '-' reads standard input")
    p.add_argument("--bucket", required=True, help="S3 bucket the task works in")
    p.add_argument("--work-prefix", required=True, metavar="PREFIX",
                   help="the work area for this task, e.g. runs/ab12")
    p.add_argument("--prefix", action="append", default=[], dest="prefixes",
                   metavar="PREFIX",
                   help="a prefix that exists in the workspace; repeatable. "
                        "The proposer may only choose from these. Discovered "
                        "from S3 when omitted (not in --dry-run).")

    p.add_argument("--phase", choices=phases.PHASES, default=None,
                   help="override the proposer's choice of phase. 'investigate' "
                        "grants list and read over the work area (minus secrets/ "
                        "and backups/ unless the task names them) and no "
                        "create/delete at all; 'change' grants create/delete on "
                        "exactly the --target prefixes and needs at least one. "
                        "Default: whichever the proposer reads from the task.")
    p.add_argument("--target", action="append", default=[], dest="targets",
                   metavar="PREFIX",
                   help="a prefix inside the work area that the change phase may "
                        "create and delete under; repeatable, and only meaningful "
                        "with --phase change. One outside the work area is never "
                        "granted: it is listed as needing approval instead.")

    p.add_argument("--dry-run", action="store_true",
                   help="propose and display the scope, then stop. Mints "
                        "nothing, calls no AWS API, needs no credentials.")
    p.add_argument("--offline-proposal", action="store_true",
                   help="derive the scope from the task text instead of asking "
                        "a model (implied by --dry-run)")
    p.add_argument("--show-policy", action="store_true",
                   help="also print the IAM session policy JSON")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="print the proposal as JSON instead of prose")

    p.add_argument("--set-list", action="append", dest="set_list", metavar="PREFIX",
                   help="replace the list scope (names only); repeatable")
    p.add_argument("--set-read", action="append", dest="set_read", metavar="PREFIX",
                   help="replace the read scope (contents); repeatable")
    p.add_argument("--set-write", action="append", dest="set_write", metavar="PREFIX",
                   help="replace the create/delete scope; repeatable. Pass "
                        "'none' to grant no write access at all.")
    p.add_argument("--allow-widening", action="store_true",
                   help="permit a --set-* edit that grants authority the "
                        "proposal did not. Refused without this.")

    p.add_argument("--approve-without-review", action="store_true",
                   help="skip the human approval step and mint the proposed "
                        "scope unattended. The scope is still printed.")
    p.add_argument("--role-arn", default=os.environ.get("AGENT_VALET_ROLE_ARN"),
                   help="role to assume with the envelope attached "
                        "(default: $AGENT_VALET_ROLE_ARN)")
    p.add_argument("--duration-seconds", type=int, default=900,
                   help="lifetime of the minted credential (default 900)")
    return p


def _read_task(args: argparse.Namespace, stdin: TextIO) -> str:
    if args.task_file:
        if args.task_file == "-":
            text = stdin.read()
        else:
            with open(args.task_file, encoding="utf-8") as fh:
                text = fh.read()
    else:
        text = args.task or ""
    return text.strip()


def _edit_values(values: list[str] | None) -> tuple[str, ...] | None:
    """Turn repeated --set-* flags into an axis value.

    'none' clears an axis. Without it there is no way to say "grant nothing" on
    the command line, and an operator who wants a read-only run would have to
    drop to the interactive flow to express it.
    """
    if values is None:
        return None
    if len(values) == 1 and values[0].strip().lower() == "none":
        return ()
    return tuple(normalize(v) for v in values if normalize(v))


def _default_proposer(offline: bool) -> Proposer:
    if offline:
        return proposals.propose_offline
    return proposals.propose_with_model


def _default_minter(role_arn: str, envelope: Envelope, duration: int) -> Any:
    from src.envelope.mint import mint_scoped_session
    return mint_scoped_session(role_arn, envelope, duration_seconds=duration)


def _default_runner(task: str, boto_session: Any) -> Any:
    from src.agent.loop import run_agent
    from src.common.aws import scoped_session

    # scoped_session fails closed on a None session, so a mint that silently
    # returned nothing can never become a run with admin credentials.
    with scoped_session(boto_session):
        return run_agent(task)


def _phase_args_ok(args: argparse.Namespace, out: TextIO) -> bool:
    """Refuse a --phase/--target combination that cannot mean anything.

    A change phase with no target would mint an envelope that may change
    nothing, and a target with no change phase would be silently ignored.
    Neither is an envelope anyone asked for, so both stop here, before any
    proposal is made.
    """
    if args.phase == phases.CHANGE and not args.targets:
        out.write("The change phase requires named targets. Pass --target PREFIX "
                  "for each location the investigation named, or run --phase "
                  "investigate first.\n")
        return False
    if args.targets and args.phase != phases.CHANGE:
        out.write("--target only applies to --phase change. Pass --phase change to "
                  "grant these targets, or drop them.\n")
        return False
    return True


def _print_proposal(out: TextIO, task: str, proposal: Proposal,
                    duration: int, show_policy: bool,
                    available: tuple[str, ...]) -> None:
    env = proposal.envelope
    out.write(f"Scope source: {proposal.source}\n")
    if proposal.phase:
        out.write(f"Phase: {proposal.phase} -- {_PHASE_MEANING[proposal.phase]}\n")
    out.write("\n")
    out.write(render.describe(env, task=task, duration_seconds=duration) + "\n")
    for line in proposal.rationale:
        out.write(f"\n  Why: {line}\n")
    for line in proposal.cautions:
        out.write(f"\n  Caution: {line}\n")
    if proposal.refused:
        out.write(f"\n  Needs approval ({len(proposal.refused)}), not granted:\n")
        for r in proposal.refused:
            out.write(f"    {r.target}\n      {r.reason}\n")
    for line in proposal.notes:
        out.write(f"\n  Next: {line}\n")
    _unknown_note(out, env, available)
    if show_policy:
        out.write("\nSession policy:\n" + render.policy_json(env) + "\n")


def _unknown_note(out: TextIO, env: Envelope, available: tuple[str, ...]) -> None:
    """Warn about a prefix no known workspace location covers.

    Not an error -- the operator may know about a location the listing did not
    surface -- but a typo here produces a scope that grants nothing and a task
    that fails for a reason nobody will guess. It matters most on edits, which
    are typed by hand.
    """
    unknown = proposals.unknown_prefixes(
        tuple(dict.fromkeys(env.read_prefixes + env.write_prefixes)), available)
    if unknown:
        out.write("\n  Note: no known workspace prefix covers "
                  + ", ".join(unknown) + " -- check for a typo.\n")


def _apply_flag_edits(args: argparse.Namespace, proposal: Proposal,
                      available: tuple[str, ...],
                      out: TextIO) -> tuple[Envelope | None, bool]:
    """Apply --set-* edits. Returns (envelope, ok); ok is False if refused."""
    edits = {
        "list_prefixes": _edit_values(args.set_list),
        "read_prefixes": _edit_values(args.set_read),
        "write_prefixes": _edit_values(args.set_write),
    }
    if all(v is None for v in edits.values()):
        return proposal.envelope, True

    edited = apply_edits(proposal.envelope, **edits)
    d = diff(proposal.envelope, edited)
    if d.widens:
        out.write("\n" + "\n".join(d.widening_lines()) + "\n")
        if not args.allow_widening:
            out.write("\nRefusing to widen the proposed scope without "
                      "--allow-widening. Nothing was minted.\n")
            return None, False
        out.write("\nAccepted because --allow-widening was given.\n")
    if narrowing := d.narrowing_lines():
        out.write("\n" + "\n".join(narrowing) + "\n")
    _unknown_note(out, edited, available)
    return edited, True


def _interactive_approval(env: Envelope, original: Envelope, duration: int,
                          available: tuple[str, ...],
                          stdin: TextIO, out: TextIO) -> Envelope | None:
    """The approval loop. Returns the approved envelope, or None if rejected."""
    while True:
        out.write("\n" + _MENU)
        out.flush()
        line = stdin.readline()
        if not line:
            # EOF at the prompt is not consent. Treat it as a rejection rather
            # than falling through to a mint nobody answered for.
            out.write("\nNo answer. Treating that as a rejection.\n")
            return None
        choice = line.strip().lower()

        if choice in ("a", "approve", "y", "yes"):
            final = diff(original, env)
            if final.widens:
                out.write("\nApproved scope is WIDER than the one proposed:\n"
                          + "\n".join(final.widening_lines()[1:]) + "\n")
            return env
        if choice in ("r", "reject", "n", "no"):
            return None
        if choice in ("p", "policy"):
            out.write("\n" + render.policy_json(env) + "\n")
            continue
        if choice in ("e", "edit"):
            env = _interactive_edit(env, duration, available, stdin, out)
            continue
        out.write("\n" + _HELP + "\n")


def _prompt_axis(label: str, current: tuple[str, ...], stdin: TextIO,
                 out: TextIO) -> tuple[str, ...] | None:
    out.write(f"  {label} [{', '.join(current) or 'none'}] "
              f"(blank keeps, 'none' clears): ")
    out.flush()
    line = stdin.readline()
    if not line:
        return None
    raw = line.strip()
    if not raw:
        return None
    if raw.lower() == "none":
        return ()
    return tuple(normalize(p) for p in raw.replace(",", " ").split() if normalize(p))


def _interactive_edit(env: Envelope, duration: int, available: tuple[str, ...],
                      stdin: TextIO, out: TextIO) -> Envelope:
    """Edit one axis at a time, then judge the result before adopting it."""
    out.write("\nEdit the scope. Prefixes are space- or comma-separated.\n")
    edited = apply_edits(
        env,
        list_prefixes=_prompt_axis("names visible under", env.list_prefixes or
                                   env.read_prefixes, stdin, out),
        read_prefixes=_prompt_axis("contents readable under", env.read_prefixes,
                                   stdin, out),
        write_prefixes=_prompt_axis("create/delete under", env.write_prefixes,
                                    stdin, out),
    )
    d = diff(env, edited)
    if not d.changed:
        out.write("\nNo change.\n")
        return env
    if d.widens:
        out.write("\n" + "\n".join(d.widening_lines()) + "\n")
        out.write("Type 'widen' to accept this, anything else to discard it: ")
        out.flush()
        answer = stdin.readline()
        if not answer or answer.strip().lower() != "widen":
            out.write("\nEdit discarded. The scope is unchanged.\n")
            return env
    if narrowing := d.narrowing_lines():
        out.write("\n" + "\n".join(narrowing) + "\n")
    out.write("\n" + render.describe(edited, duration_seconds=duration,
                                     heading="Scope after your edit") + "\n")
    _unknown_note(out, edited, available)
    return edited


def run_cli(argv: list[str] | None = None, *,
            stdin: TextIO | None = None, stdout: TextIO | None = None,
            proposer: Proposer | None = None,
            minter: Minter | None = None,
            runner: Runner | None = None) -> int:
    """Run one invocation. Returns the process exit code.

    The mint and run steps are injected so the whole flow can be exercised
    without AWS: a test that has to reach the real STS to check that --dry-run
    mints nothing is a test that cannot be run.
    """
    out = stdout or sys.stdout
    inp = stdin or sys.stdin

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # argparse already printed the diagnosis
        return int(e.code or EXIT_USAGE)

    task = _read_task(args, inp)
    if not task:
        out.write("No task given. Pass one as an argument or with --task-file.\n")
        return EXIT_USAGE
    if not _phase_args_ok(args, out):
        return EXIT_USAGE

    offline = args.dry_run or args.offline_proposal
    propose = proposer or _default_proposer(offline)

    available = tuple(normalize(p) for p in args.prefixes if normalize(p))
    if not available and not args.dry_run:
        try:
            available = proposals.discover_prefixes(args.bucket, args.work_prefix)
        except Exception as e:  # noqa: BLE001 -- reported, not swallowed
            out.write(f"Could not list the workspace: {type(e).__name__}: {e}\n")
            return EXIT_ERROR
    if not available:
        available = (normalize(args.work_prefix),)

    try:
        if args.phase:
            # The operator chose the phase, so no proposer is consulted: a
            # model call whose answer would be discarded is a cost with no
            # reader, and the display says the scope was chosen, not proposed.
            proposal = proposals.propose_phase(task, args.bucket, args.work_prefix,
                                               available, args.phase,
                                               tuple(args.targets))
        else:
            proposal = propose(task, args.bucket, args.work_prefix, available)
    except Exception as e:  # noqa: BLE001 -- a failed proposal must not mint
        out.write(f"Could not propose a scope: {type(e).__name__}: {e}\n")
        return EXIT_ERROR

    if args.as_json:
        out.write(json.dumps({
            "task": task,
            "source": proposal.source,
            "phase": proposal.phase,
            "envelope": render.describe_envelope_dict(proposal.envelope),
            "policy": proposal.envelope.to_session_policy(),
            "rationale": list(proposal.rationale),
            "cautions": list(proposal.cautions),
            "notes": list(proposal.notes),
            "needs_approval": list(proposal.needs_approval),
            "refused": [{"target": r.target, "reason": r.reason}
                        for r in proposal.refused],
            "minted": False,
        }, indent=2) + "\n")
        if args.dry_run:
            return EXIT_OK
    else:
        _print_proposal(out, task, proposal, args.duration_seconds,
                        args.show_policy, available)

    envelope, ok = _apply_flag_edits(args, proposal, available, out)
    if not ok:
        return EXIT_WIDENING_REFUSED
    assert envelope is not None

    if args.dry_run:
        out.write("\nDry run: nothing was minted and no AWS API was called.\n")
        return EXIT_OK

    if args.approve_without_review:
        out.write("\nApproved without review (--approve-without-review). "
                  "No human confirmed this scope.\n")
    elif inp.isatty():
        approved = _interactive_approval(envelope, proposal.envelope,
                                         args.duration_seconds, available,
                                         inp, out)
        if approved is None:
            out.write("\nRejected. Nothing was minted and the task did not run.\n")
            return EXIT_REJECTED
        envelope = approved
    else:
        out.write("\nApproval is required before a credential is minted, and "
                  "this is not an interactive terminal. Re-run with a terminal, "
                  "or pass --approve-without-review to mint unattended.\n")
        return EXIT_APPROVAL_REQUIRED

    if not args.role_arn:
        out.write("\nNo role to assume. Pass --role-arn or set "
                  "AGENT_VALET_ROLE_ARN.\n")
        return EXIT_USAGE

    mint = minter or _default_minter
    run = runner or _default_runner
    try:
        session = mint(args.role_arn, envelope, args.duration_seconds)
    except Exception as e:  # noqa: BLE001
        out.write(f"\nMinting failed: {type(e).__name__}: {e}\n"
                  f"The task did not run.\n")
        return EXIT_ERROR

    out.write("\nMinted a session scoped to the approved envelope. Running.\n\n")
    try:
        transcript = run(task, session)
    except Exception as e:  # noqa: BLE001 -- a provider failure is not a result
        out.write(f"\nThe run did not complete: {type(e).__name__}: {e}\n")
        return EXIT_ERROR

    out.write("\n" + render.describe_outcome(transcript) + "\n")
    return EXIT_OK


def main() -> int:
    return run_cli(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
