"""Regressions for what the first scan of real transcripts showed. All records here are invented."""

import json
import os
import time

import pytest
from conftest import call, ingest, real_numbat, record

from agentsentinel import numbat
from agentsentinel.engine import Engine
from agentsentinel.redact import redact
from agentsentinel.shell import parse
from agentsentinel.textutil import host_argument


@pytest.fixture
def engine(tmp_path):
    """An empty engine; the shared one holds the demo."""
    (tmp_path / "empty").mkdir()
    (tmp_path / "empty" / "config.toml").write_text("retention_days = 60\n", "utf-8")
    e = Engine(tmp_path / "empty")
    yield e
    e.close()


GENERATED = "aB3xK9mQ2vL7pR4tY8wZ1cN6dF5gH0jS3kT9uXq2"


@pytest.mark.parametrize(
    "text", ['c["key"] = "{}"', "c['key']='{}'", '@("205d0f68-a834-4d3f-9921-7613bcb52da5","{}")', "x {} y"]
)
def test_generated_words_are_masked_without_a_telling_name(text):
    assert GENERATED not in redact(text.format(GENERATED))[0]
    line = f"python - <<'E'\n{text.format(GENERATED)}\nE"
    assert GENERATED not in parse(line).masked


@pytest.mark.parametrize(
    "word",
    [
        "d9dc5158c1c2a3f4e5b6a7980123456789abcdef",
        "205d0f68-a834-4d3f-9921-7613bcb52da5",
        "Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine",
        "tdf162916_someVeryLongTestDocumentName_v2",
    ],
)
def test_evidence_is_not_mistaken_for_a_secret(word):
    assert redact(f"git show {word}")[0] == f"git show {word}"


def test_link_in_session_metadata_is_no_action(engine):
    link = record("network.indicator", url="https://git.test/pull/1", actor="system", ts=now())
    ingest(
        engine.store,
        engine.settings,
        link,
        call("ls", ts=now()),
    )
    engine.refresh()
    assert [a["kind"] for a in engine.actions()["items"]] == ["command"]


@pytest.mark.parametrize(
    ("prompt", "found"),
    [
        ("<task-notification>read-only: done</task-notification>", None),
        ("This session is being continued from a previous conversation. Read-only.", None),
        ("use the read-only profile", None),
        ("Base directory for this skill: C:/x\nRead-only.", None),
        ('Another Claude session sent a message: <agent-message from="a1">Read-only.</agent-message>', None),
        ("log in with prod-read-only", None),
        ("Read only: do not change data", "read only"),
        ("This is a read-only review", "read-only"),
        ("<system-reminder>x</system-reminder> do not edit anything", "do not edit"),
    ],
)
def test_only_requests_count_as_requests(prompt, found):
    assert numbat.read_only_wording(prompt) == found


def test_text_written_to_a_file_is_no_command_when_the_line_cannot_be_parsed():
    body = "`git push --force` it's (\nrm -rf x\n"
    names = {c.name for c in parse(f"cat > notes.md <<'E'\n{body}E\necho $((").commands}
    assert "rm" not in names and "git" not in names
    # The end of a very long line is not read.
    long = f"mkdir a && cat > notes.md <<'E'\n{body}" + "text (\n" * 4000 + "E\n"
    assert "rm" not in {c.name for c in parse(long).commands}
    # A shell runs what it is given.
    assert "rm" in {c.name for c in parse(f"bash <<'E'\n{body}E\necho $((").commands}
    assert "rm" in {c.name for c in parse(f"cat <<'E' | sh\n{body}E\necho $((").commands}


def test_a_word_with_two_variables_stays_whole():
    command = parse("curl -o $D/$f.go.txt $B/$f.go").commands[0]
    assert command.args == ("-o", "$D/$f.go.txt", "$B/$f.go") and command.hosts == ()
    assert "$A/$b/.env" in parse("cat $A/$b/.env").commands[0].paths


def test_versions_and_files_are_no_hosts():
    assert [host_argument(x) for x in ("2.2.1", "Tool.jar", "10.0.0.1", "api.x.test")] == [
        None,
        None,
        "10.0.0.1",
        "api.x.test",
    ]


def test_the_key_used_to_log_in_is_not_a_copied_file():
    assert parse("scp -i ~/.ssh/id_ed25519 a@b.test:x .").commands[0].paths == (".",)
    assert "~/.ssh/id_ed25519" in parse("scp ~/.ssh/id_ed25519 a@b.test:x").commands[0].paths


def test_equal_warnings_do_not_hide_the_one_that_matters():
    many = [{"level": "warn", "message": rf"C:\a\{i}.jsonl:{i}: unhandled entry type"} for i in range(500)]
    out = numbat._condense([*many, {"level": "error", "message": "broken"}])
    assert out[0]["message"] == "broken" and len(out) == 2 and "500 times" in out[1]["message"]


START = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())


def now():
    return START


# --- scanning only what changed ------------------------------------------------------------------------
def transcript(path, session, *commands):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for i, command in enumerate(commands):
        base = {
            "sessionId": session,
            "timestamp": now(),
            "cwd": "C:\\work\\app",
            "version": "2.0.0",
            "isSidechain": False,
        }
        use = {"type": "tool_use", "id": f"toolu_{session}{i}", "name": "Bash", "input": {"command": command}}
        done = {"type": "tool_result", "tool_use_id": use["id"], "content": "ok"}
        lines += [
            {
                **base,
                "type": "assistant",
                "uuid": f"{session}-a{i}",
                "message": {"role": "assistant", "content": [use]},
            },
            {**base, "type": "user", "uuid": f"{session}-b{i}", "message": {"role": "user", "content": [done]}},
        ]
    path.write_text("".join(json.dumps(x) + "\n" for x in lines), "utf-8")


@pytest.fixture
def claude(tmp_path, monkeypatch, engine):
    if not (binary := real_numbat()):
        pytest.skip("the Numbat binary is not installed")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    monkeypatch.setattr(numbat, "find", lambda settings: binary)
    return tmp_path / ".claude" / "projects" / "C--work-app"


def commands(engine):
    return sorted(r["command"] for r in engine.store.rows("SELECT command FROM events WHERE command IS NOT NULL"))


def test_unchanged_sessions_are_read_once(claude, engine):
    transcript(claude / "s1.jsonl", "s1", "echo one")
    transcript(claude / "s2.jsonl", "s2", "echo two")
    transcript(claude / "s2" / "subagents" / "agent-a.jsonl", "s2", "echo below")
    assert engine.scan("agent", "claude")["status"] == "complete"
    assert commands(engine) == ["echo below", "echo one", "echo two"]

    again = engine.scan("agent", "claude")
    assert (again["status"], again["new"], again["duplicate"]) == ("complete", 0, 0)

    transcript(claude / "s1.jsonl", "s1", "echo one", "echo three")
    third = engine.scan("agent", "claude")
    assert third["new"] > 0 and commands(engine) == ["echo below", "echo one", "echo three", "echo two"]
    assert engine.scan("agent", "claude", full=True)["duplicate"] > third["duplicate"]


def test_old_files_are_skipped_and_gaps_are_remembered(claude, engine):
    transcript(claude / "old.jsonl", "old", "echo old")
    os.utime(claude / "old.jsonl", (time.time() - 90 * 86400,) * 2)
    transcript(claude / "bad.jsonl", "bad", "echo bad")
    with open(claude / "bad.jsonl", "a", encoding="utf-8") as file:
        file.write("{not json\n")
    first, second = engine.scan("agent", "claude"), engine.scan("agent", "claude")
    assert commands(engine) == ["echo bad"]
    assert first["status"] == second["status"] == "partial" and second["diagnostics"]


def test_a_failed_run_is_reported_and_repeated(claude, engine, monkeypatch):
    transcript(claude / "s1.jsonl", "s1", "echo one")
    real = numbat.subprocess.Popen
    monkeypatch.setattr(numbat.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no")))
    monkeypatch.setattr(numbat, "version", lambda binary: (numbat.VERSION, numbat.SCHEMA))
    assert engine.scan("agent", "claude")["status"] == "error"
    monkeypatch.setattr(numbat.subprocess, "Popen", real)
    assert engine.scan("agent", "claude")["new"] > 0
