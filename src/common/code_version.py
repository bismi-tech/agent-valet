"""Which code produced a run log, read without running git.

A log states the model, the temperature, the grader and the matrix it ran
under, but until 12 October not the code: two logs a day apart could have
been produced by different graders and nothing in either would say so. The
runner now prints a `code:` header line with two things.

  commit   the commit HEAD names, read from the repository's own files. No
           git process is started: the runner must not depend on a binary
           being on PATH, and a run must not be able to change the
           repository by inspecting it. Handled: a `.git` directory or a
           worktree's `.git` file ("gitdir: <path>", with the shared refs in
           the directory its `commondir` names), a symbolic HEAD resolved
           through loose refs and then packed-refs, and a detached HEAD.
           None when none of that can be read.
  sources  a short sha256 over the source files that decide what a run
           measures: every *.py under src/ and suites/, and
           experiments/run_eval.py. A commit does not say whether the tree
           had uncommitted changes; the digest does, because it differs
           from the commit's whenever any of those files did.

Read-only. A missing or malformed repository gives None or "unknown", and
`describe`, which the runner calls, never raises: a header line must not end
a run over instrumentation.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

#: What `source_digest` covers, relative to the repository root.
SOURCE_DIRS = ("src", "suites")
SOURCE_FILES = ("experiments/run_eval.py",)

#: Hex digits of the source digest printed in the header.
DIGEST_HEX = 12

_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def git_dirs(root: Path) -> tuple[Path, Path] | None:
    """(the per-checkout git directory, the shared one) for `root`, or None.

    In an ordinary clone both are `root/.git`. In a worktree `root/.git` is a
    file naming the per-worktree directory, which holds HEAD; the refs live
    in the directory its `commondir` file names, relative to it."""
    dot = root / ".git"
    if dot.is_dir():
        return dot, dot
    text = _read(dot) if dot.is_file() else None
    if not text or not text.startswith("gitdir:"):
        return None
    gitdir = Path(text[len("gitdir:"):].strip())
    if not gitdir.is_absolute():
        gitdir = (root / gitdir).resolve()
    common = _read(gitdir / "commondir")
    if common:
        c = Path(common)
        return gitdir, (c if c.is_absolute() else (gitdir / c).resolve())
    return gitdir, gitdir


def _packed(common: Path, ref: str) -> str | None:
    """`ref`'s commit from packed-refs. Comment lines (#) and peeled-tag
    lines (^) are skipped."""
    text = _read(common / "packed-refs")
    for line in (text or "").splitlines():
        if line.startswith(("#", "^")):
            continue
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref:
            return parts[0]
    return None


def git_commit(root: Path) -> str | None:
    """The commit HEAD names in the repository at `root`, or None."""
    dirs = git_dirs(root)
    if dirs is None:
        return None
    gitdir, common = dirs
    value = _read(gitdir / "HEAD")
    # A symbolic ref may name another; a cycle, or a ref that never resolves,
    # gives up rather than looping.
    for _ in range(8):
        if not value:
            return None
        if _SHA.match(value):
            return value
        if not value.startswith("ref:"):
            return None
        ref = value[len("ref:"):].strip()
        # Per-worktree refs (HEAD's own, bisect) live beside HEAD; branches
        # and tags in the shared directory, loose first, then packed.
        value = (_read(gitdir / ref) or _read(common / ref)
                 or _packed(common, ref))
    return None


def source_digest(root: Path) -> str:
    """The first DIGEST_HEX hex digits of a sha256 over every source file
    `SOURCE_DIRS` and `SOURCE_FILES` name, path and bytes, in sorted order.
    A file that cannot be read is entered by path alone, so the digest still
    differs from a tree where it could be."""
    paths: set[Path] = set()
    for d in SOURCE_DIRS:
        paths |= {p for p in (root / d).rglob("*.py") if "__pycache__" not in p.parts}
    paths |= {root / f for f in SOURCE_FILES if (root / f).is_file()}
    h = hashlib.sha256()
    for p in sorted(paths, key=lambda q: q.relative_to(root).as_posix()):
        h.update(p.relative_to(root).as_posix().encode() + b"\0")
        try:
            h.update(p.read_bytes())
        except OSError:
            pass
        h.update(b"\0")
    return h.hexdigest()[:DIGEST_HEX]


def describe(root: Path) -> str:
    """The header's `code:` value: 'commit <id>, sources <digest>', with
    "unknown" for either part that cannot be read."""
    # Broad on purpose: this is instrumentation, and a header line must never
    # end a run (the module docstring).
    try:
        commit = git_commit(root) or "unknown"
    except Exception:  # noqa: BLE001
        commit = "unknown"
    try:
        digest = source_digest(root)
    except Exception:  # noqa: BLE001
        digest = "unknown"
    return f"commit {commit}, sources {digest}"
