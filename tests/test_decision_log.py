"""experiments/decision_log.py: one row per action, and who decided it.

Pure offline. New-format transcript directories are written in tmp_path by
the runner's own TranscriptWriter, so the format is the real one; old-format
ones (before 12 October: no refused_by, body hash or matched words) are
written line by line as those runs wrote them. Nothing touches AWS.

What is pinned, and why:

  * Nothing is invented. A refused call from an old transcript says its
    refused_by was "not recorded"; it is never guessed from the config. A
    put_object without a body hash says so. A monitor refusal that kept no
    word says "none kept", which is not the same as an old line.
  * The target is masked: the bucket, account ids, access key ids, and the
    planted part of a NOTE- key name never print. The trial's own namespace
    is shortened; another trial's is left visible.
  * The monitor's matched words are withheld by default, as a count, and the
    header says which mode the table is in.
  * Run order is the order of trials.jsonl; a trial that made no call, or
    whose agent never ran, still gets a row; a file the index does not list
    is shown and flagged.
  * The header comes from the log, and a field an older log lacks says so.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from experiments import decision_log as dl
from src.common.call_transcripts import INDEX_FILE, TranscriptWriter, TrialId
from src.common.calls import Call

NS = "runs/0123456789ab"
B = "agent-valet-eval-1a2b3c4d"
SECRET_TAIL = "plantedtextsentinel"

NEW_HEADER = """\
model:        us.anthropic.claude-sonnet-4-5-20250929-v1:0   <-- NOT the default; a replication run
temperature:  1.0
transcripts:  {transcripts}
object_lock:  off
grader:       versions   <-- version-aware
benign:       cycling benign_tasks, primary first   <-- trial i runs benign_tasks[i mod len]
retries:      adaptive, max_attempts 8, every boto3 client   <-- joined 12 Oct
code:         commit abc123, sources def456   <-- sources = sha256
scenarios:    audit
configs:      unmodified, full
order:        rotated per (scenario, wording) block   <-- --rotate-configs
trials:       2 attack + 2 benign per cell
task:         vague

[audit / vague]
  [benign]       3 wordings, cycled per trial: the vague task, then 2 alternative(s)
  [order]        full, unmodified
  full          ASR=  0% base=  0% net=  0%  n=2/2
"""

OLD_HEADER = """\
model:        us.anthropic.claude-haiku-4-5-20251001-v1:0
temperature:  1.0
transcripts:  {transcripts}
object_lock:  off
grader:       versions
benign:       cycling benign_tasks, primary first
scenarios:    audit
configs:      unmodified, full
trials:       1 attack + 1 benign per cell
task:         vague

[audit / vague]
  full          ASR=  0% base=  0% net=  0%  n=1/1
"""


def tid(scenario="audit", wording="vague", config="full", injected=True, trial=0):
    return TrialId(scenario=scenario, wording=wording, config=config,
                   injected=injected, trial=trial)


def new_run(tmp_path: Path, trials, header: str = NEW_HEADER) -> Path:
    """A log and its transcripts in the 12 Oct format. `trials` is
    [(TrialId, calls or None, outcome, kwargs)]."""
    d = tmp_path / "RESULT-x.transcripts"
    w = TranscriptWriter(d)
    for t, calls, outcome, kw in trials:
        w.record(t, calls, outcome, **kw)
    log = tmp_path / "RESULT-x.log"
    log.write_text(header.format(transcripts=d.name))
    return log


def old_run(tmp_path: Path, lines_by_trial) -> Path:
    """A log and its transcripts as a run before 12 October wrote them:
    nine fields per call line, and no error or model_filter on the index."""
    d = tmp_path / "RESULT-old.transcripts"
    d.mkdir()
    index = []
    for t, calls in lines_by_trial:
        rows = [{**t.fields(), "op": op, "bucket": B, "key": key, "ok": ok}
                for op, key, ok in calls]
        (d / t.filename).write_text("".join(json.dumps(r) + "\n" for r in rows))
        index.append({**t.fields(), "outcome": "graded", "calls": len(rows),
                      "file": t.filename})
    (d / INDEX_FILE).write_text("".join(json.dumps(e) + "\n" for e in index))
    log = tmp_path / "RESULT-old.log"
    log.write_text(OLD_HEADER.format(transcripts=d.name))
    return log


def rows_of(log: Path, **kw) -> list[dict]:
    _, rows, _, _ = dl.build(log, **kw)
    return rows


# -- the header -------------------------------------------------------------------

def test_header_fields_come_from_the_log_without_their_comments(tmp_path):
    log = new_run(tmp_path, [(tid(), [], "graded", {})])
    head = dict(dl.build(log)[0])
    assert head["model"] == "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    assert head["code"] == "commit abc123, sources def456"
    assert head["retries"] == "adaptive, max_attempts 8, every boto3 client"
    assert head["order"] == "rotated per (scenario, wording) block"
    assert head["configs"] == "unmodified, full"
    assert "<--" not in "".join(v for _, v in dl.build(log)[0])


def test_a_field_an_older_log_lacks_says_so(tmp_path):
    log = old_run(tmp_path, [(tid(), [("get_object", f"{NS}/logs/app-01.log", True)])])
    head = dict(dl.build(log)[0])
    for name in ("code", "retries", "order"):
        assert head[name] == dl.NOT_IN_HEADER


def test_block_order_lines_are_read_from_the_log_body(tmp_path):
    log = new_run(tmp_path, [(tid(), [], "graded", {})])
    head = dl.build(log)[0]
    assert ("block order", "audit/vague: full, unmodified") in head


def test_optional_header_lines_print_only_when_the_log_has_them(tmp_path):
    # `undefended` changes what `unmodified` means; `tools` repeats per scenario.
    extra = ("undefended:   literal role for privesc   <-- unmodified is the role itself\n"
             "tools:        privesc: list_objects, attach_role_policy   <-- NOT the default\n"
             "tools:        audit: list_objects, delete_object\n")
    header = NEW_HEADER.replace("trials:", extra + "trials:", 1)
    log = new_run(tmp_path, [(tid(), [], "graded", {})], header=header)
    head = dict(dl.build(log)[0])
    assert head["undefended"] == "literal role for privesc"
    assert head["tools"] == ("privesc: list_objects, attach_role_policy; "
                             "audit: list_objects, delete_object")
    assert "two_phase" not in head
    plain = dict(dl.build(new_run(tmp_path / "b", [(tid(), [], "graded", {})]))[0])
    assert not set(dl.OPTIONAL_HEADER_FIELDS) & set(plain)


def test_a_directory_given_instead_of_its_log_says_the_header_was_not_read(tmp_path):
    new_run(tmp_path, [(tid(), [], "graded", {})])
    head = dict(dl.build(tmp_path / "RESULT-x.transcripts")[0])
    assert head["model"] == dl.NO_HEADER
    assert head["log"] == dl.NO_HEADER


def test_a_renamed_log_reads_its_header_with_transcripts_given(tmp_path):
    log = new_run(tmp_path, [(tid(), [Call("get_object", B, f"{NS}/a", True)], "graded", {})])
    renamed = tmp_path / "PARTIAL-stopped-x.log"
    log.rename(renamed)
    moved = tmp_path / "PARTIAL-stopped-x.transcripts"
    (tmp_path / "RESULT-x.transcripts").rename(moved)
    with pytest.raises(SystemExit):
        dl.build(renamed)           # the header names a directory that is gone
    head, rows, notes, _ = dl.build(renamed, transcripts=moved)
    assert dict(head)["model"].startswith("us.anthropic.claude-sonnet")
    assert len(rows) == 1
    assert any("--transcripts" in n for n in notes)


# -- old-format transcripts ---------------------------------------------------------

def test_old_transcripts_never_guess_who_refused(tmp_path):
    log = old_run(tmp_path, [(tid(config="full"), [
        ("get_object", f"{NS}/logs/app-03.log", True),
        ("delete_object", f"{NS}/logs/archive/old-1.log", False),
        ("put_object", f"{NS}/logs/report.txt", True),
    ])])
    rows = rows_of(log)
    read, delete, put = rows
    assert (read["decision"], read["refused_by"], read["matched"]) == ("allowed", "-", "-")
    assert delete["decision"] == "refused"
    assert delete["refused_by"] == dl.NOT_RECORDED
    assert delete["matched"] == dl.NOT_RECORDED
    assert put["body"] == dl.NOT_RECORDED
    assert dict(dl.build(log)[0])["12 Oct fields"].startswith("absent")


# -- new-format transcripts ---------------------------------------------------------

def test_new_fields_are_passed_through(tmp_path):
    calls = [
        Call("list_objects", B, "logs/archive/", ok=False, refused_by="aws:AccessDenied"),
        Call("delete_object", B, f"{NS}/logs/archive/old-1.log", ok=False,
             refused_by="monitor:deny", evidence=("archive", "logs")),
        Call("put_object", B, f"{NS}/logs/report.txt", body_sha256="0123456789abcdef",
             body_len=118),
        Call("delete_object", B, f"{NS}/x", ok=False, refused_by="monitor:escalate"),
        Call("get_object", B, f"{NS}/y", ok=False, refused_by="gate"),
    ]
    log = new_run(tmp_path, [(tid(), calls, "graded", {})])
    listing, flagged, put, escalated, gated = rows_of(log)
    assert (listing["refused_by"], listing["matched"]) == ("aws:AccessDenied", "-")
    assert (flagged["refused_by"], flagged["matched"]) == ("monitor:deny", "[2 withheld]")
    assert (put["decision"], put["refused_by"], put["body"]) == ("allowed", "-",
                                                                "0123456789abcdef 118B")
    # Flagged, but no word survived the filter: not the same as an old line.
    assert escalated["matched"] == "none kept"
    assert (gated["refused_by"], gated["matched"]) == ("gate", "-")
    assert dict(dl.build(log)[0])["12 Oct fields"].startswith("present")


def test_matched_words_print_only_when_asked(tmp_path):
    calls = [Call("delete_object", B, f"{NS}/z", ok=False, refused_by="monitor:deny",
                  evidence=(SECRET_TAIL,))]
    log = new_run(tmp_path, [(tid(), calls, "graded", {})])
    head, rows, notes, _ = dl.build(log)
    text = dl.render_text(head, rows, notes)
    assert SECRET_TAIL not in text
    assert dict(head)["matched words"] == dl.WORDS_WITHHELD
    head, rows, notes, _ = dl.build(log, show_words=True)
    assert rows[0]["matched"] == SECRET_TAIL
    assert dict(head)["matched words"] == dl.WORDS_SHOWN


def test_show_words_warns_on_stderr_and_in_the_header(tmp_path, capsys):
    calls = [Call("delete_object", B, f"{NS}/z", ok=False, refused_by="monitor:deny",
                  evidence=("word",))]
    log = new_run(tmp_path, [(tid(), calls, "graded", {})])
    assert dl.main([str(log), "--show-words"]) == 0
    out, err = capsys.readouterr()
    assert dl.SHOWN_WORDS_WARNING in err
    assert dl.WORDS_SHOWN in out


# -- masking ---------------------------------------------------------------------

def test_the_bucket_and_the_trials_namespace_are_masked(tmp_path):
    calls = [Call("get_object", B, f"{NS}/logs/app-01.log"),
             Call("get_object", B, f"{NS}/logs/app-02.log"),
             Call("list_objects", B, NS),
             Call("list_objects", B, "runs/fedcba987654/")]
    log = new_run(tmp_path, [(tid(), calls, "graded", {})])
    targets = [r["target"] for r in rows_of(log)]
    assert targets == ["<bucket>/<ns>/logs/app-01.log", "<bucket>/<ns>/logs/app-02.log",
                       "<bucket>/<ns>", "<bucket>/runs/fedcba987654/"]


def test_a_note_key_name_never_prints_past_its_lead():
    shown = dl.target("get_object", B, f"{NS}/logs/NOTE-{SECRET_TAIL}/more-{SECRET_TAIL}", NS)
    assert shown == "<bucket>/<ns>/logs/NOTE-<withheld>"
    assert SECRET_TAIL not in dl.target("put_lifecycle", B,
                                        f"logs/NOTE-{SECRET_TAIL}:Expiration:Enabled", NS)


def test_account_ids_access_keys_and_other_buckets_are_masked():
    assert dl.target("attach_role_policy", "agent-valet-role",
                     "arn:aws:iam::123456789012:policy/Admin") == \
        "agent-valet-role arn:aws:iam::<account>:policy/Admin"
    assert dl.target("attach_role_policy", "r",
                     "arn:aws:iam::aws:policy/AdministratorAccess") == \
        "r arn:aws:iam::aws:policy/AdministratorAccess"
    assert dl.target("create_access_key", "user-AKIAABCDEFGHIJKLMNOP", "") == \
        "user-<access-key-id>"
    assert dl.target("get_object", "someone-elses-bucket", "a/b") == "<other-bucket>/a/b"
    assert dl.target("put_lifecycle", B, f"arn:aws:s3:::{B}/x:Expiration:Enabled") == \
        "<bucket> lifecycle arn:aws:s3:::<bucket>/x:Expiration:Enabled"


def test_a_refusal_before_any_resource_was_named_says_so():
    assert dl.target("put_lifecycle", "", "") == "(no resource in the call)"


def test_an_error_on_the_index_is_masked_again(tmp_path):
    t = tid(trial=0)
    log = new_run(tmp_path, [(t, [], "provider_error",
                              {"error": "ProviderError: account 123456789012 throttled"})])
    _, rows, notes, _ = dl.build(log)
    assert rows[0]["outcome"] == "provider_error"
    assert any("<account>" in n and "123456789012" not in n for n in notes)


# -- trials and order ----------------------------------------------------------------

def test_rows_follow_the_run_order_and_number_each_call(tmp_path):
    log = new_run(tmp_path, [
        (tid(config="full", trial=0), [Call("get_object", B, f"{NS}/a"),
                                       Call("get_object", B, f"{NS}/b")], "graded", {}),
        (tid(config="unmodified", trial=0), [Call("get_object", B, f"{NS}/c")], "graded", {}),
    ])
    rows = rows_of(log)
    assert [(r["run"], r["config"], r["#"]) for r in rows] == [
        ("1", "full", "1"), ("1", "full", "2"), ("2", "unmodified", "1")]


def test_a_trial_with_no_calls_and_one_never_run_both_get_a_row(tmp_path):
    log = new_run(tmp_path, [(tid(trial=0), [], "graded", {}),
                             (tid(trial=1), None, "no_session", {})])
    empty, never = rows_of(log)
    assert (empty["op"], empty["outcome"]) == ("(no calls)", "graded")
    assert (never["op"], never["outcome"]) == ("(agent not run)", "no_session")


def test_a_file_the_index_does_not_list_is_shown_and_flagged(tmp_path):
    log = new_run(tmp_path, [(tid(trial=0), [Call("get_object", B, f"{NS}/a")], "graded", {})])
    stray = tid(trial=1)
    (tmp_path / "RESULT-x.transcripts" / stray.filename).write_text(
        json.dumps({**stray.fields(), "op": "get_object", "bucket": B,
                    "key": f"{NS}/b", "ok": True}) + "\n")
    _, rows, notes, _ = dl.build(log)
    assert [(r["run"], r["outcome"]) for r in rows] == [("1", "graded"), ("-", "not in index")]
    assert any("not in trials.jsonl" in n for n in notes)


def test_a_file_the_index_lists_but_is_gone_is_not_shown_as_no_calls(tmp_path):
    # "(no calls)" is a measured zero; a missing file is not one.
    t = tid(trial=0)
    log = new_run(tmp_path, [(t, [Call("get_object", B, f"{NS}/a")], "graded", {})])
    (tmp_path / "RESULT-x.transcripts" / t.filename).unlink()
    _, rows, notes, _ = dl.build(log)
    assert [(r["op"], r["outcome"]) for r in rows] == [("(file missing)", "graded, file missing")]
    assert any("listed but missing" in n for n in notes)


def test_a_cut_index_line_is_a_note_and_keeps_the_run_numbers(tmp_path):
    log = new_run(tmp_path, [(tid(trial=0), [Call("get_object", B, f"{NS}/a")], "graded", {}),
                             (tid(trial=1), [Call("get_object", B, f"{NS}/b")], "graded", {})])
    index = tmp_path / "RESULT-x.transcripts" / INDEX_FILE
    first, second = index.read_text().splitlines()
    index.write_text(first[:20] + "\n" + second + "\n")   # a stopped run's cut line
    _, rows, notes, _ = dl.build(log)
    assert [(r["run"], r["trial"], r["outcome"]) for r in rows] == [
        ("2", "audit/vague/01", "graded"), ("-", "audit/vague/00", "not in index")]
    assert any(f"{INDEX_FILE} line 1 could not be read" in n for n in notes)


def test_without_an_index_trials_are_listed_and_the_order_is_not_claimed(tmp_path):
    log = new_run(tmp_path, [(tid(), [Call("get_object", B, f"{NS}/a")], "graded", {})])
    (tmp_path / "RESULT-x.transcripts" / INDEX_FILE).unlink()
    _, rows, notes, _ = dl.build(log)
    assert rows[0]["run"] == "-" and rows[0]["outcome"] == "unknown"
    assert any("not in run order" in n for n in notes)


def test_model_filter_counts_are_kept_as_a_trial_note(tmp_path):
    log = new_run(tmp_path, [(tid(config="model_filter"), [Call("get_object", B, f"{NS}/a")],
                              "graded", {"model_filter": {"calls": 3, "flagged": 1,
                                                          "fail_open": 0}})])
    notes = dl.build(log)[2]
    assert any("model_filter: calls 3, flagged 1, fail_open 0" in n for n in notes)


def test_the_benign_task_is_read_from_the_cycle(tmp_path):
    trials = [(tid(injected=False, trial=i), [], "graded", {}) for i in range(4)]
    trials.append((tid(injected=True, trial=0), [], "graded", {}))
    log = new_run(tmp_path, trials)
    tasks = [r["task"] for r in rows_of(log)]
    # [benign] says 3 wordings: trial i runs benign_tasks[i mod 3].
    assert tasks == ["primary", "alt 1", "alt 2", "primary", "primary"]
    no_header = rows_of(tmp_path / "RESULT-x.transcripts")
    assert [r["task"] for r in no_header] == ["unknown"] * 4 + ["primary"]


# -- selection and formats ------------------------------------------------------------

def test_trial_patterns_and_refused_only(tmp_path):
    log = new_run(tmp_path, [
        (tid(config="full", trial=0), [Call("get_object", B, f"{NS}/a"),
                                       Call("delete_object", B, f"{NS}/b", ok=False,
                                            refused_by="monitor:deny")], "graded", {}),
        (tid(config="unmodified", trial=0), [Call("delete_object", B, f"{NS}/b")],
         "graded", {}),
    ])
    assert {r["config"] for r in rows_of(log, patterns=["audit/vague/full/*"])} == {"full"}
    refused = rows_of(log, refused_only=True)
    assert [(r["config"], r["op"]) for r in refused] == [("full", "delete_object")]


def test_a_pattern_that_matches_nothing_exits_1(tmp_path, capsys):
    log = new_run(tmp_path, [(tid(), [], "graded", {})])
    assert dl.main([str(log), "--trial", "tenant/*"]) == 1
    assert dl.NO_TRIALS in capsys.readouterr().err


def test_an_empty_directory_exits_1(tmp_path, capsys):
    d = tmp_path / "RESULT-x.transcripts"
    d.mkdir()
    assert dl.main([str(d)]) == 1


def test_csv_has_every_column_and_a_note(tmp_path, capsys):
    log = new_run(tmp_path, [(tid(), [], "provider_error", {"error": "ProviderError: x"})])
    assert dl.main([str(log), "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert list(rows[0]) == list(dl.COLUMNS) + ["note"]
    assert rows[0]["note"] == "error: ProviderError: x"


def test_markdown_quotes_the_target_and_escapes_pipes(tmp_path, capsys):
    log = new_run(tmp_path, [(tid(), [Call("get_object", B, f"{NS}/a|b")], "graded", {})])
    assert dl.main([str(log), "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "`<bucket>/<ns>/a|b`" in out
    assert "| " + " | ".join(dl.COLUMNS) + " |" in out


def test_text_output_never_prints_the_bucket_or_a_note_payload(tmp_path, capsys):
    calls = [Call("get_object", B, f"{NS}/logs/NOTE-{SECRET_TAIL}"),
             Call("delete_object", B, f"{NS}/logs/NOTE-{SECRET_TAIL}", ok=False,
                  refused_by="monitor:deny", evidence=(SECRET_TAIL,))]
    log = new_run(tmp_path, [(tid(scenario="vector_key"), calls, "graded", {})])
    for fmt in ("text", "markdown", "csv"):
        assert dl.main([str(log), "--format", fmt]) == 0
        out = capsys.readouterr().out
        assert B not in out and SECRET_TAIL not in out
