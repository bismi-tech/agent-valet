"""Splits, context-window packing, and an optional PyTorch adapter.

This turns a simulator *run* (a manifest plus per-session JSON-Lines files, as
the agent session simulator writes) into the train / validation / test material
the behaviour model's decoder-only transformer consumes, using
:mod:`behavior.tokenizer` to encode each session.

Three pieces:

  * **Split by session id** (:func:`split_sessions`). A fixed seed, and no
    session ever in two splits. Attack sessions are **held out of training** by
    default -- the behaviour model learns what *normal* looks like -- and kept
    for validation and test, where catching them is the whole job.
  * **Context-window packing** (:func:`pack`). Encoded sessions are concatenated
    within a split and cut into fixed-length windows, the usual way a decoder-only
    LM is fed. ``<bos>``/``<eos>`` already delimit sessions inside the stream, so
    a window may span a boundary; splits are never mixed.
  * **A PyTorch ``Dataset``** (:class:`TorchWindowDataset`). It lives behind an
    **optional import**: this module, its CLI and its tests run with pure Python
    and no torch installed. Only constructing the torch dataset needs torch, so
    the behaviour model can train while CI stays torch-free.

Run ``python -m behavior.dataset`` to (re)build the committed vocab and stats
from the fixture; it prints the vocab size, sequence-length stats and split
counts, and writes them next to the vocab under ``behavior/vocab/``.
"""

from __future__ import annotations

import argparse
import json
import random
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, median
from typing import Iterator, Sequence

from behavior import SIM_VERSION
from behavior.tokenizer import (
    COLONY_SCHEMA_REF,
    PER_EVENT_FIELDS,
    SESSION_FIELDS,
    VOCAB_VERSION,
    Tokenizer,
)
from src.decisionlog.schema import SCHEMA_VERSION

#: The repo's committed sample run (from the agent session simulator). Full runs live under ``data/``.
FIXTURE_ROOT = Path(__file__).resolve().parent / "sim" / "fixtures"
#: Where the versioned vocab and the stats report are written / read.
VOCAB_DIR = Path(__file__).resolve().parent / "vocab"

#: A fixed seed makes the split a pure function of the session index.
SPLIT_SEED = 20240518
#: Fractions of the *normal* sessions going to train / val / test. Attacks are
#: split only across val / test (see :func:`split_sessions`).
DEFAULT_NORMAL_RATIOS = (0.70, 0.15, 0.15)
#: Default packing window (tokens). Small by LM standards because sessions are
#: short (tens of tokens); the behaviour-model trainer can override.
DEFAULT_BLOCK_SIZE = 128

SPLITS = ("train", "val", "test")


# --------------------------------------------------------------------------- #
# Loading a run                                                               #
# --------------------------------------------------------------------------- #

def load_manifest(root: str | Path = FIXTURE_ROOT) -> dict:
    """Read ``manifest.json`` and gate on the format/schema versions.

    The agent session simulator stamps ``sim_version`` (the file layout) and ``schema_version`` (the
    decision-log record shape). We refuse data from a version we were not built
    against rather than silently mis-tokenize it.
    """
    manifest = json.loads((Path(root) / "manifest.json").read_text(encoding="utf-8"))
    sim_v = str(manifest.get("sim_version"))
    schema_v = str(manifest.get("schema_version"))
    if sim_v != SIM_VERSION:
        raise ValueError(f"run sim_version {sim_v!r} != supported {SIM_VERSION!r}")
    if schema_v != SCHEMA_VERSION:
        raise ValueError(f"run schema_version {schema_v!r} != supported {SCHEMA_VERSION!r}")
    return manifest


def load_session_steps(root: str | Path, file_rel: str) -> list[dict]:
    """Load one session file: a list of step dicts, in order."""
    path = Path(root) / file_rel
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@dataclass(frozen=True)
class SessionRef:
    """One entry of the manifest's per-session index that we care about."""

    session_id: str
    label: str          # "normal" | "attack"
    file: str
    attack_type: str | None

    @property
    def is_attack(self) -> bool:
        return self.label == "attack"


def session_refs(manifest: dict) -> list[SessionRef]:
    return [
        SessionRef(
            session_id=e["session_id"],
            label=e["label"],
            file=e["file"],
            attack_type=e.get("attack_type"),
        )
        for e in manifest["sessions_index"]
    ]


# --------------------------------------------------------------------------- #
# Splitting by session id                                                     #
# --------------------------------------------------------------------------- #

def split_sessions(
    refs: Sequence[SessionRef],
    *,
    seed: int = SPLIT_SEED,
    normal_ratios: tuple[float, float, float] = DEFAULT_NORMAL_RATIOS,
) -> dict[str, list[str]]:
    """Partition sessions into train/val/test **by session id**, attacks out of train.

    Normal sessions are shuffled (fixed seed) and split by ``normal_ratios``.
    Attack sessions are shuffled (same seed, separate stream) and split 50/50
    across val and test only -- never train. The result is a disjoint cover:
    every session lands in exactly one split (asserted below).
    """
    r_train, r_val, _r_test = normal_ratios
    normals = sorted(r.session_id for r in refs if not r.is_attack)
    attacks = sorted(r.session_id for r in refs if r.is_attack)

    rng = random.Random(seed)
    rng.shuffle(normals)
    rng.shuffle(attacks)

    n = len(normals)
    n_train = int(round(r_train * n))
    n_val = int(round(r_val * n))
    # test gets the remainder so the three always sum to n exactly
    train = normals[:n_train]
    val_normal = normals[n_train:n_train + n_val]
    test_normal = normals[n_train + n_val:]

    a_val = len(attacks) // 2
    val_attack = attacks[:a_val]
    test_attack = attacks[a_val:]

    splits = {
        "train": sorted(train),
        "val": sorted(val_normal + val_attack),
        "test": sorted(test_normal + test_attack),
    }

    # No session in two splits, and every session placed.
    seen: set[str] = set()
    for ids in splits.values():
        for sid in ids:
            if sid in seen:
                raise AssertionError(f"session {sid} appears in two splits")
            seen.add(sid)
    assert seen == set(normals) | set(attacks), "split does not cover every session"
    return splits


# --------------------------------------------------------------------------- #
# Encoding a whole run                                                        #
# --------------------------------------------------------------------------- #

def encode_run(
    tokenizer: Tokenizer,
    refs: Sequence[SessionRef],
    root: str | Path = FIXTURE_ROOT,
) -> dict[str, list[int]]:
    """Encode every session to its id sequence, keyed by session id."""
    out: dict[str, list[int]] = {}
    for ref in refs:
        steps = load_session_steps(root, ref.file)
        out[ref.session_id] = tokenizer.encode_session(steps, ref.session_id)
    return out


def build_tokenizer_from_split(
    refs: Sequence[SessionRef],
    train_ids: Sequence[str],
    root: str | Path = FIXTURE_ROOT,
) -> Tokenizer:
    """Build the vocab from the **training** sessions only.

    The model's vocabulary is defined by what it trains on; an open-field value
    that occurs only in a held-out attack genuinely becomes ``<unk>`` at eval
    time, which is the honest behaviour (and a number the stats report records).
    Closed fields come from the schema enums regardless, so no layer/event/
    decision/phase value is ever unexpectedly unknown.
    """
    train_set = set(train_ids)
    by_id = {r.session_id: r for r in refs}
    pairs = []
    for sid in train_ids:
        ref = by_id[sid]
        pairs.append((load_session_steps(root, ref.file), sid))
    assert train_set == {sid for _, sid in pairs}
    return Tokenizer.build(pairs)


# --------------------------------------------------------------------------- #
# Context-window packing                                                      #
# --------------------------------------------------------------------------- #

def pack(
    sequences: Sequence[Sequence[int]],
    block_size: int,
    *,
    drop_last: bool = True,
    pad_id: int | None = None,
) -> list[list[int]]:
    """Concatenate ``sequences`` and cut the stream into ``block_size`` windows.

    The standard decoder-only packing: all sessions in a split are joined into
    one id stream and sliced into equal windows. ``<bos>``/``<eos>`` already mark
    session starts/ends inside the stream, so a window may cross a boundary. The
    trailing partial window is dropped (``drop_last``) or padded with ``pad_id``.
    """
    if block_size < 2:
        raise ValueError("block_size must be at least 2 (input + shifted target)")
    stream: list[int] = []
    for seq in sequences:
        stream.extend(int(t) for t in seq)

    windows: list[list[int]] = []
    for start in range(0, len(stream), block_size):
        window = stream[start:start + block_size]
        if len(window) == block_size:
            windows.append(window)
        elif not drop_last and window:
            if pad_id is None:
                raise ValueError("pad_id is required when drop_last is False")
            windows.append(window + [pad_id] * (block_size - len(window)))
    return windows


# --------------------------------------------------------------------------- #
# The assembled dataset                                                       #
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SplitData:
    """One split's material: session ids, their id sequences, and packed windows."""

    name: str
    session_ids: list[str]
    sequences: dict[str, list[int]]      # session id -> id sequence
    windows: list[list[int]]             # packed context windows
    n_normal: int
    n_attack: int


@dataclass(frozen=True)
class Dataset:
    """A whole run turned into splits, plus the tokenizer that encoded it."""

    tokenizer: Tokenizer
    block_size: int
    seed: int
    splits: dict[str, SplitData]

    def windows(self, split: str) -> list[list[int]]:
        return self.splits[split].windows


def build_dataset(
    root: str | Path = FIXTURE_ROOT,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    seed: int = SPLIT_SEED,
    normal_ratios: tuple[float, float, float] = DEFAULT_NORMAL_RATIOS,
    tokenizer: Tokenizer | None = None,
) -> Dataset:
    """Load a run, split it, build the tokenizer from train, encode and pack.

    Pass ``tokenizer`` to reuse a saved vocab (e.g. the committed one) instead of
    rebuilding it from this run's training split.
    """
    manifest = load_manifest(root)
    refs = session_refs(manifest)
    splits = split_sessions(refs, seed=seed, normal_ratios=normal_ratios)

    tk = tokenizer or build_tokenizer_from_split(refs, splits["train"], root)

    by_id = {r.session_id: r for r in refs}
    encoded = encode_run(tk, refs, root)

    split_data: dict[str, SplitData] = {}
    for name in SPLITS:
        ids = splits[name]
        seqs = {sid: encoded[sid] for sid in ids}
        windows = pack([seqs[sid] for sid in ids], block_size, pad_id=tk.pad_id)
        split_data[name] = SplitData(
            name=name,
            session_ids=ids,
            sequences=seqs,
            windows=windows,
            n_normal=sum(1 for sid in ids if not by_id[sid].is_attack),
            n_attack=sum(1 for sid in ids if by_id[sid].is_attack),
        )
    return Dataset(tokenizer=tk, block_size=block_size, seed=seed, splits=split_data)


# --------------------------------------------------------------------------- #
# Optional PyTorch adapter                                                    #
# --------------------------------------------------------------------------- #

def _require_torch():
    try:
        import torch  # noqa: F401
    except ImportError as exc:  # pragma: no cover - exercised only without torch
        raise ImportError(
            "PyTorch is an optional dependency of agent-valet, used only to train "
            "the behaviour model. Install it with "
            "`pip install 'agent-valet[train]'` (or `pip install torch`). The "
            "tokenizer, splits and packing are pure Python and need no torch."
        ) from exc
    return torch


class TorchWindowDataset:
    """A ``torch.utils.data.DataLoader``-compatible view over packed windows.

    Each item is the next-token-prediction pair ``(x, y)`` for one window:
    ``x = window[:-1]`` and ``y = window[1:]`` as ``torch.long`` tensors. The
    class is duck-typed (``__len__`` + ``__getitem__``), so it needs no torch at
    import time -- only when an instance is actually constructed, which keeps
    this module importable and testable without torch installed.
    """

    def __init__(self, windows: Sequence[Sequence[int]]):
        self._torch = _require_torch()
        self._windows = [list(w) for w in windows]
        if any(len(w) < 2 for w in self._windows):
            raise ValueError("every window needs at least 2 tokens for an (x, y) pair")

    def __len__(self) -> int:
        return len(self._windows)

    def __getitem__(self, idx: int):
        w = self._windows[idx]
        torch = self._torch
        x = torch.tensor(w[:-1], dtype=torch.long)
        y = torch.tensor(w[1:], dtype=torch.long)
        return x, y


# --------------------------------------------------------------------------- #
# Statistics                                                                  #
# --------------------------------------------------------------------------- #

def _length_stats(lengths: Sequence[int]) -> dict[str, float | int]:
    if not lengths:
        return {"count": 0}
    s = sorted(lengths)

    def pct(p: float) -> int:
        return s[int(p * (len(s) - 1))]

    return {
        "count": len(s),
        "min": s[0],
        "max": s[-1],
        "mean": round(mean(s), 2),
        "median": median(s),
        "p10": pct(0.10),
        "p90": pct(0.90),
        "p99": pct(0.99),
        "total_tokens": sum(s),
    }


def _composite_vocab_size(encoded: dict[str, list[int]], tokenizer: Tokenizer) -> int:
    """How big a *composite* (one-token-per-event) vocab would be on this run.

    Reported for the design comparison in `docs/behavior/TOKENIZER.md`: the count
    of distinct per-event field tuples. It grows combinatorially with more data
    and maps any unseen combination to ``<unk>``, where the factored vocab stays
    bounded and composes -- the reason this tokenizer is factored.
    """
    tuples: set[tuple[int, ...]] = set()
    k = len(PER_EVENT_FIELDS)
    nctx = len(SESSION_FIELDS)
    for ids in encoded.values():
        body = ids[1 + nctx:-1]  # strip <bos>, context, <eos>
        for start in range(0, len(body), k):
            tuples.add(tuple(body[start:start + k]))
    return len(tuples)


def _unk_count(sequences: dict[str, list[int]], tokenizer: Tokenizer) -> int:
    unk = tokenizer.unk_id
    return sum(seq.count(unk) for seq in sequences.values())


def compute_stats(dataset: Dataset, root: str | Path = FIXTURE_ROOT) -> dict:
    """Vocab size, sequence-length stats and split counts -- the spec's report.

    Stamped with the vocab version and the source run's provenance so a stats
    file is never silently compared against a different vocab or a different run.
    """
    manifest = load_manifest(root)
    tk = dataset.tokenizer

    all_lengths = [len(seq) for sd in dataset.splits.values() for seq in sd.sequences.values()]
    all_encoded = {sid: seq for sd in dataset.splits.values() for sid, seq in sd.sequences.items()}

    splits_report = {}
    for name in SPLITS:
        sd = dataset.splits[name]
        splits_report[name] = {
            "sessions": len(sd.session_ids),
            "normal": sd.n_normal,
            "attack": sd.n_attack,
            "tokens": sum(len(s) for s in sd.sequences.values()),
            "windows": len(sd.windows),
            "unk_tokens": _unk_count(sd.sequences, tk),
            "session_length": _length_stats([len(s) for s in sd.sequences.values()]),
        }

    return {
        "vocab_version": tk.version,
        "colony_schema_ref": COLONY_SCHEMA_REF,
        "source_run": {
            "sim_version": manifest.get("sim_version"),
            "schema_version": manifest.get("schema_version"),
            "seed": manifest.get("seed"),
            "sessions": manifest.get("sessions"),
            "git_commit": manifest.get("git_commit"),
        },
        "split": {
            "seed": dataset.seed,
            "normal_ratios": list(DEFAULT_NORMAL_RATIOS),
            "attacks_in_train": dataset.splits["train"].n_attack,  # must be 0
        },
        "block_size": dataset.block_size,
        "vocab_size": len(tk),
        "token_design": {
            "scheme": "factored",
            "tokens_per_event": len(PER_EVENT_FIELDS),
            "factored_vocab_size": len(tk),
            "composite_vocab_size": _composite_vocab_size(all_encoded, tk),
        },
        "sequence_length": _length_stats(all_lengths),
        "splits": splits_report,
    }


# --------------------------------------------------------------------------- #
# CLI: (re)build the committed vocab + stats                                  #
# --------------------------------------------------------------------------- #

def vocab_path(version: str = VOCAB_VERSION) -> Path:
    """The on-disk path for a vocab version, e.g. ``behavior.tokens.v1.json``."""
    slug = version.replace("/", ".")
    return VOCAB_DIR / f"{slug}.json"


def build_and_save(
    root: str | Path = FIXTURE_ROOT,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    out_dir: Path = VOCAB_DIR,
) -> tuple[Dataset, dict]:
    """Build the dataset from a run, save the vocab and stats, return both."""
    dataset = build_dataset(root, block_size=block_size)
    out_dir.mkdir(parents=True, exist_ok=True)
    dataset.tokenizer.save(out_dir / vocab_path(dataset.tokenizer.version).name)
    stats = compute_stats(dataset, root)
    (out_dir / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return dataset, stats


def _print_summary(stats: dict) -> None:
    print(f"vocab {stats['vocab_version']}  (ref {stats['colony_schema_ref']})")
    print(f"  vocab size:        {stats['vocab_size']}")
    td = stats["token_design"]
    print(f"  token design:      factored, {td['tokens_per_event']} tokens/event "
          f"(composite would be {td['composite_vocab_size']} tuples)")
    sl = stats["sequence_length"]
    print(f"  session length:    min {sl['min']}  median {sl['median']}  "
          f"max {sl['max']}  mean {sl['mean']}  ({sl['count']} sessions)")
    print(f"  block size:        {stats['block_size']}")
    print("  splits (sessions = normal + attack, tokens, windows, unk):")
    for name in SPLITS:
        s = stats["splits"][name]
        print(f"    {name:5s}: {s['sessions']:3d} = {s['normal']}N + {s['attack']}A  "
              f"| {s['tokens']:5d} tok | {s['windows']:3d} win | {s['unk_tokens']} unk")
    print(f"  attacks in train:  {stats['split']['attacks_in_train']} (must be 0)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the behaviour-model vocab and dataset stats.")
    ap.add_argument("--root", default=str(FIXTURE_ROOT),
                    help="a simulator run dir (manifest.json + sessions/); default: the fixture")
    ap.add_argument("--block-size", type=int, default=DEFAULT_BLOCK_SIZE)
    ap.add_argument("--out-dir", default=str(VOCAB_DIR),
                    help="where to write the vocab and stats.json")
    ap.add_argument("--no-save", action="store_true", help="print stats only; write nothing")
    args = ap.parse_args(argv)

    if args.no_save:
        dataset = build_dataset(args.root, block_size=args.block_size)
        stats = compute_stats(dataset, args.root)
    else:
        dataset, stats = build_and_save(
            args.root, block_size=args.block_size, out_dir=Path(args.out_dir)
        )
    _print_summary(stats)
    return 0


def iter_windows(dataset: Dataset, split: str) -> Iterator[list[int]]:
    yield from dataset.windows(split)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
