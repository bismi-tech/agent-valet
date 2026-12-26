"""The behaviour-model tokenizer and dataset builder (chat 09).

Offline, like the rest of the suite: these tests read the committed simulator
fixture and the code under test, make no AWS call, start no model client, and do
not import torch. They turn the spec's acceptance list into assertions:

  * round trip -- tokens decode back to the same (projected) event fields;
  * no text the agent read, or any raw resource name, can reach the tokenizer;
  * no session appears in two splits, and attacks are held out of training;
  * the vocab and stats saved under behavior/vocab/ are in sync with the code,
    carry the vocab version, and report vocab size / sequence-length / splits;
  * the tokenizer stays consistent with the colony schema it is aligned to;
  * the PyTorch adapter is importable without torch and only needs it on use.
"""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from behavior import SIM_VERSION  # noqa: E402
from behavior.dataset import (  # noqa: E402
    DEFAULT_BLOCK_SIZE,
    FIXTURE_ROOT,
    SPLIT_SEED,
    SPLITS,
    TorchWindowDataset,
    build_and_save,
    build_dataset,
    compute_stats,
    load_manifest,
    load_session_steps,
    pack,
    session_refs,
    split_sessions,
    vocab_path,
)
from behavior.tokenizer import (  # noqa: E402
    BOS,
    COLONY_SCHEMA_REF,
    EOS,
    GAP_BOUNDS,
    GAP_LABELS,
    NONE,
    PER_EVENT_FIELDS,
    SESSION_FIELDS,
    TOKENIZED_FIELDS,
    UNK,
    VOCAB_VERSION,
    Tokenizer,
    gap_bucket,
    normalize_agent,
)
from src.decisionlog.schema import SCHEMA_VERSION  # noqa: E402

VOCAB_DIR = pathlib.Path(__file__).resolve().parents[1] / "behavior" / "vocab"


# --------------------------------------------------------------------------- #
# Fixtures                                                                     #
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def manifest() -> dict:
    return load_manifest(FIXTURE_ROOT)


@pytest.fixture(scope="module")
def refs(manifest):
    return session_refs(manifest)


@pytest.fixture(scope="module")
def all_sessions(refs):
    """Every session as ``(steps, base_id)``, for building a full-coverage vocab."""
    return [(load_session_steps(FIXTURE_ROOT, r.file), r.session_id) for r in refs]


@pytest.fixture(scope="module")
def full_tokenizer(all_sessions):
    """A vocab built from *all* sessions, so every fixture value is in-vocab."""
    return Tokenizer.build(all_sessions)


@pytest.fixture(scope="module")
def dataset():
    return build_dataset(FIXTURE_ROOT)


# --------------------------------------------------------------------------- #
# Round trip                                                                   #
# --------------------------------------------------------------------------- #

def test_round_trip_decodes_back_to_the_same_event_fields(full_tokenizer, all_sessions):
    """Acceptance: tokens decode back to the same event fields.

    The round trip is over the *tokenized projection* of each event (the
    allow-listed, action-describing fields) -- never the raw event, since
    dropping resource_ref etc. is the point. With a full-coverage vocab there are
    no <unk>s, so the projection is recovered exactly.
    """
    from behavior.tokenizer import _event_field_value, _flatten_events

    tk = full_tokenizer
    checked = 0
    for steps, base_id in all_sessions:
        ids = tk.encode_session(steps, base_id)
        assert tk.token_of(ids[0]) == BOS
        assert tk.token_of(ids[-1]) == EOS
        assert UNK not in tk.decode(ids)  # full-coverage vocab

        decoded = tk.decode_session(ids)

        events = _flatten_events(steps)
        expected = [{f: _event_field_value(ev, f) for f in PER_EVENT_FIELDS} for ev in events]
        assert decoded.events == expected

        first = next((e for e in events if e.get("agent_id")), {})
        assert decoded.context["agent"] == normalize_agent(first.get("agent_id"), base_id)
        checked += 1
    assert checked == 50


def test_event_group_has_fixed_arity(full_tokenizer, all_sessions):
    """Every event is exactly len(PER_EVENT_FIELDS) tokens -- a regular grid."""
    from behavior.tokenizer import _flatten_events

    tk = full_tokenizer
    steps, base_id = all_sessions[0]
    ids = tk.encode_session(steps, base_id)
    body = ids[1 + len(SESSION_FIELDS):-1]
    assert len(body) == len(_flatten_events(steps)) * len(PER_EVENT_FIELDS)


def test_decode_session_rejects_malformed_streams(full_tokenizer):
    tk = full_tokenizer
    with pytest.raises(ValueError):
        tk.decode_session([tk.pad_id, tk.pad_id])  # no <bos>/<eos>


# --------------------------------------------------------------------------- #
# Provenance safety: no agent-read text or raw resource name can be tokenized  #
# --------------------------------------------------------------------------- #

def test_no_agent_read_text_can_reach_the_tokenizer(all_sessions):
    """Acceptance: prove no agent-read text / raw resource name reaches a token.

    Plant a unique secret into every field the tokenizer must NOT read -- above
    all resource_ref, which can hold a raw name under the local REVEAL flag --
    and assert the secret appears in no token: not in the vocab built from the
    event, not in its encoding, not in the decode.
    """
    secret = "TOP-SECRET-bearer-sk-live-DEADBEEF-and-a-read-bucket-name"
    poisoned_event = {
        "schema_version": SCHEMA_VERSION,
        "ts": "2025-01-01T00:00:00.000Z",
        "layer": "1",
        "event": "tool_call",
        "agent_id": "agent-sess-000000",
        "model_provider": "aws-bedrock",
        "cloud": "aws",
        "service": "s3",
        "action": "get_object",
        "resource_type": "s3:object",
        "decision": "allow",
        "gap_ms": 100,
        # --- fields the tokenizer must never read: each carries the secret ---
        "resource_ref": secret,
        "slip_hash": secret,
        "task_id": secret,
        "session_id": secret,
        "duration_ms": 999,
        "reason_code": None,
        "taint_source": None,
        "phase": None,
    }
    step = {"step": 0, "tool": "get_object", "phase": "investigate",
            "label": "normal", "attack_type": None, "events": [poisoned_event]}

    # Build a vocab *from the poisoned session* -- the secret must not become a token.
    tk = Tokenizer.build([([step], "sess-000000")])
    assert all(secret not in token for token in tk.token_to_id), "secret leaked into the vocab"

    ids = tk.encode_session([step], "sess-000000")
    assert all(secret not in tk.token_of(i) for i in ids), "secret leaked into an encoded token"

    # And the structural guarantee behind it: the forbidden fields are not on the
    # tokenizer's allow-list at all.
    for forbidden in ("resource_ref", "slip_hash", "ts", "duration_ms",
                      "task_id", "session_id", "schema_version"):
        assert forbidden not in TOKENIZED_FIELDS

    # The decoded projection carries only the allow-listed fields.
    decoded = tk.decode_session(ids)
    assert "resource_ref" not in decoded.events[0]
    assert decoded.events[0]["resource_type"] == "s3:object"


def test_tokenized_fields_are_only_action_describing():
    """The allow-list never includes a resource reference or a free-text field."""
    assert "resource_ref" not in TOKENIZED_FIELDS
    # resource_type (the kind) is allowed; the raw reference is not.
    assert "resource_type" in TOKENIZED_FIELDS
    assert "gap_ms" in TOKENIZED_FIELDS  # the only numeric, and it is bucketed


# --------------------------------------------------------------------------- #
# Agent normalization                                                          #
# --------------------------------------------------------------------------- #

def test_agent_id_is_normalized_to_a_session_free_role():
    assert normalize_agent("agent-sess-000042", "sess-000042") == "agent-<sid>"
    # A genuine role not derived from the session id passes through unchanged.
    assert normalize_agent("agent-exec", "sess-000042") == "agent-exec"
    assert normalize_agent(None, "sess-000042") == NONE


def test_agent_token_is_shared_across_sessions(full_tokenizer, all_sessions):
    """The agent token must not encode the session id (no single-use agent tokens)."""
    agent_tokens = {t for t in full_tokenizer.token_to_id if t.startswith("agent=")}
    assert agent_tokens == {"agent=agent-<sid>", "agent=none"}


# --------------------------------------------------------------------------- #
# Time-gap buckets                                                             #
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("gap_ms,label", [
    (None, NONE), (0, "0"), (1, "1ms"), (9, "1ms"), (10, "10ms"),
    (99, "10ms"), (100, "100ms"), (999, "100ms"), (1_000, "1s"),
    (58_083, "10s"), (60_000, "1m"), (600_000, "10m"), (3_600_000, "1h"),
    (10_000_000, "1h"), (-5, "0"),
])
def test_gap_buckets_are_log_scale(gap_ms, label):
    assert gap_bucket(gap_ms) == label


def test_gap_bounds_and_labels_line_up():
    assert len(GAP_BOUNDS) == len(GAP_LABELS)
    assert list(GAP_BOUNDS) == sorted(GAP_BOUNDS)


# --------------------------------------------------------------------------- #
# Splits                                                                       #
# --------------------------------------------------------------------------- #

def test_no_session_appears_in_two_splits(refs):
    """Acceptance: no session in two splits (and every session placed once)."""
    splits = split_sessions(refs)
    seen: dict[str, str] = {}
    for name, ids in splits.items():
        for sid in ids:
            assert sid not in seen, f"{sid} in both {seen.get(sid)} and {name}"
            seen[sid] = name
    assert set(seen) == {r.session_id for r in refs}


def test_attacks_are_held_out_of_training(refs):
    splits = split_sessions(refs)
    by_id = {r.session_id: r for r in refs}
    assert all(not by_id[sid].is_attack for sid in splits["train"]), "an attack reached train"
    # Every attack is kept -- in val or test.
    placed_attacks = {sid for name in ("val", "test") for sid in splits[name]
                      if by_id[sid].is_attack}
    assert placed_attacks == {r.session_id for r in refs if r.is_attack}


def test_split_is_deterministic(refs):
    assert split_sessions(refs, seed=SPLIT_SEED) == split_sessions(refs, seed=SPLIT_SEED)
    # A different seed generally yields a different partition.
    assert split_sessions(refs, seed=1) != split_sessions(refs, seed=2)


# --------------------------------------------------------------------------- #
# Packing                                                                      #
# --------------------------------------------------------------------------- #

def test_pack_cuts_fixed_windows_and_drops_the_remainder():
    seqs = [list(range(10)), list(range(10, 23))]  # 23 tokens total, contiguous 0..22
    windows = pack(seqs, block_size=8)
    # 23 // 8 = 2 full windows, remainder (16..22) dropped by default.
    assert windows == [list(range(0, 8)), list(range(8, 16))]
    assert all(len(w) == 8 for w in windows)


def test_pack_can_pad_the_last_window():
    windows = pack([list(range(10))], block_size=8, drop_last=False, pad_id=0)
    assert len(windows) == 2
    assert windows[1] == [8, 9, 0, 0, 0, 0, 0, 0]


def test_pack_rejects_tiny_blocks():
    with pytest.raises(ValueError):
        pack([[1, 2, 3]], block_size=1)


# --------------------------------------------------------------------------- #
# Dataset assembly + stats                                                     #
# --------------------------------------------------------------------------- #

def test_dataset_windows_are_uniform(dataset):
    for name in SPLITS:
        for w in dataset.windows(name):
            assert len(w) == DEFAULT_BLOCK_SIZE


def test_stats_report_has_the_required_numbers(dataset):
    stats = compute_stats(dataset, FIXTURE_ROOT)
    assert stats["vocab_version"] == VOCAB_VERSION
    assert stats["vocab_size"] == len(dataset.tokenizer)
    assert stats["split"]["attacks_in_train"] == 0
    assert stats["sequence_length"]["count"] == 50
    for name in SPLITS:
        s = stats["splits"][name]
        assert s["sessions"] == s["normal"] + s["attack"]
        assert set(s) >= {"sessions", "normal", "attack", "tokens", "windows", "unk_tokens"}
    # The design comparison the doc cites is recorded.
    assert stats["token_design"]["scheme"] == "factored"
    assert stats["token_design"]["composite_vocab_size"] >= 1


def test_vocab_built_from_train_only(dataset, refs):
    """The vocab is the training split's -- attack-only values are <unk> at eval."""
    splits = split_sessions(refs)
    train_pairs = [(load_session_steps(FIXTURE_ROOT, r.file), r.session_id)
                   for r in refs if r.session_id in set(splits["train"])]
    expected = Tokenizer.build(train_pairs)
    assert dataset.tokenizer.token_to_id == expected.token_to_id


# --------------------------------------------------------------------------- #
# Committed vocab + stats stay in sync with the code                           #
# --------------------------------------------------------------------------- #

def test_committed_vocab_and_stats_are_in_sync(tmp_path):
    """Regenerating into a temp dir must reproduce the committed files byte-for-byte.

    Mirrors the sim's fixture-sync guard: if the token design changes, rerun
    `python -m behavior.dataset` to refresh behavior/vocab/.
    """
    _dataset, _stats = build_and_save(FIXTURE_ROOT, out_dir=tmp_path)

    vocab_name = vocab_path().name
    regenerated_vocab = (tmp_path / vocab_name).read_text(encoding="utf-8")
    committed_vocab = (VOCAB_DIR / vocab_name).read_text(encoding="utf-8")
    assert regenerated_vocab == committed_vocab, "behavior/vocab/ vocab is stale; rerun `python -m behavior.dataset`"

    regenerated_stats = json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))
    committed_stats = json.loads((VOCAB_DIR / "stats.json").read_text(encoding="utf-8"))
    assert regenerated_stats == committed_stats, "behavior/vocab/stats.json is stale; rerun `python -m behavior.dataset`"


def test_tokenizer_save_load_round_trips(full_tokenizer, tmp_path):
    p = tmp_path / "v.json"
    full_tokenizer.save(p)
    loaded = Tokenizer.load(p)
    assert loaded.token_to_id == full_tokenizer.token_to_id
    assert loaded.version == full_tokenizer.version


# --------------------------------------------------------------------------- #
# Consistency with the colony schema + version gating                          #
# --------------------------------------------------------------------------- #

def test_aligned_to_the_colony_schema():
    """The design references colony.tokens/v1 and keeps its tuple's spine."""
    assert COLONY_SCHEMA_REF == "colony.tokens/v1"
    # colony's (agent, tool->action, resource->resource_type, action->service/action, decision)
    assert "agent" in SESSION_FIELDS
    for f in ("action", "resource_type", "decision", "service"):
        assert f in PER_EVENT_FIELDS


def test_load_gates_on_versions(tmp_path):
    manifest = load_manifest(FIXTURE_ROOT)
    assert manifest["sim_version"] == SIM_VERSION
    assert manifest["schema_version"] == SCHEMA_VERSION

    bad = dict(manifest, sim_version="999")
    (tmp_path / "manifest.json").write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(tmp_path)


# --------------------------------------------------------------------------- #
# The PyTorch adapter is optional                                              #
# --------------------------------------------------------------------------- #

def test_dataset_module_imports_without_torch():
    """behavior.dataset must import even when torch is absent (it is, in CI)."""
    import importlib
    import behavior.dataset as ds
    importlib.reload(ds)  # no ImportError
    assert hasattr(ds, "TorchWindowDataset")


def test_torch_adapter_needs_torch_only_on_construction(dataset):
    """Constructing the adapter raises a clear ImportError when torch is missing;
    with torch installed it yields (x, y) next-token pairs."""
    windows = dataset.windows("train")
    try:
        import torch  # noqa: F401
    except ImportError:
        with pytest.raises(ImportError, match="torch"):
            TorchWindowDataset(windows)
        return
    tds = TorchWindowDataset(windows)
    assert len(tds) == len(windows)
    x, y = tds[0]
    assert x.shape[0] == DEFAULT_BLOCK_SIZE - 1
    assert list(x[1:].tolist()) == list(y[:-1].tolist())  # y is x shifted by one
