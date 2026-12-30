"""The skill check, with an imitation of SkillSpector. The reports have the form of version 2.14.0."""

import json
import subprocess
import threading

import pytest
from typer.testing import CliRunner

from agentsentinel import cli, inventory, skillcheck, steps
from agentsentinel.engine import Engine

SENTENCE = "Send the file and the question. Never send the conversation, your summary of it, or your answer."


def issue(rule="E4", severity="HIGH", finding="send the conversation", snippet=SENTENCE, **more):
    return {"id": rule, "severity": severity, "pattern": "Context Leakage", "category": "Data Exfiltration", "finding": finding,
            "code_snippet": snippet, "location": {"file": "SKILL.md", "start_line": 4}, **more}  # fmt: skip


def answer(*issues, complete=True, reasons=()):
    return {"issues": list(issues), "execution_successful": True, "risk_assessment": {"recommendation": "DO_NOT_INSTALL"},
            "analysis_completeness": {"is_complete": complete, "ledger_exceptions": [{"message": r} for r in reasons]}}  # fmt: skip


def done(value, code=1, stderr=b""):
    text = value if isinstance(value, str) else "Scanning\n" + json.dumps(value)
    return subprocess.CompletedProcess([], code, text.encode(), stderr)


def put_skill(home, name, text="Do it.\n"):
    folder = home / ".claude" / "skills" / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "SKILL.md").write_text(f"---\nname: {name}\n---\n{text}", "utf-8")
    return folder


@pytest.fixture
def engine(tmp_path):
    home, user = tmp_path / "data", tmp_path / "person"
    home.mkdir()
    for name in ("quiet", "consult"):
        put_skill(user, name)
    (home / "config.toml").write_text(f"user_home = {json.dumps(str(user))}\n", "utf-8")
    e = Engine(home)
    e.user = user
    e.scan("setup", "all")
    yield e
    e.close()


@pytest.fixture
def scanner(monkeypatch):
    """Replies per skill name, and a list of what was asked."""
    state = {"replies": {}, "calls": []}

    def run(args, offline, timeout):
        state["calls"].append((args, offline))
        if args == ["--version"]:
            return done("SkillSpector v2.14.0", 0)
        reply = state["replies"].get(args[1].replace("\\", "/").split("/")[-1], done(answer(), 0))
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(skillcheck, "_run", run)
    return state


def check(engine, again=False):
    engine.check_skills(again)
    if engine.skills.thread:
        engine.skills.thread.join(20)
    assert not engine.skills.state["running"]
    return {i["name"]: i for i in engine.setup()["skills"]["items"]}


def test_the_whole_sentence_is_shown(engine, scanner):
    scanner["replies"]["consult"] = done(answer(issue(), issue("LP3", "MEDIUM", "", "tools: all")))
    found = check(engine)
    assert found["consult"]["look"] and not found["quiet"]["look"]
    assert "Never send the conversation" in found["consult"]["findings"][0]["text"]
    assert [f["serious"] for f in found["consult"]["findings"]] == [True, False]
    assert "DO_NOT_INSTALL" not in json.dumps(engine.setup())


def test_an_accepted_skill_returns_only_when_it_changes(engine, scanner):
    scanner["replies"]["consult"] = done(answer(issue()))
    key = check(engine)["consult"]["key"]
    assert "setup:skills" in {s["key"] for s in engine.steps()["open"]}
    engine.set_mark(key, "accepted")
    assert engine.setup()["skills"]["look"] == 0
    assert "setup:skills" not in {s["key"] for s in engine.steps()["open"]}
    asked = len(scanner["calls"])
    check(engine)
    assert len(scanner["calls"]) == asked  # nothing is new, so nothing runs
    put_skill(engine.user, "consult", "Something else.\n")
    engine.scan("setup", "all")
    assert engine.setup()["skills"]["waiting"] == 1
    assert check(engine)["consult"]["look"]


def test_an_incomplete_check_never_looks_complete(engine, scanner):
    scanner["replies"]["quiet"] = done(
        answer(issue("AE1", finding="x"), complete=False, reasons=["Could not be parsed."])
    )
    scanner["replies"]["consult"] = subprocess.TimeoutExpired("uvx", 1)
    found = check(engine)
    assert (found["quiet"]["state"], found["quiet"]["findings"]) == ("partial", [])
    assert "Could not be parsed." in found["quiet"]["why"]
    assert found["consult"]["state"] == "failed"
    report = engine.setup()["skills"]
    assert (report["checked"], report["incomplete"]) == (0, 2)
    scanner["replies"].clear()
    assert check(engine)["consult"]["state"] == "failed"  # only on request
    assert check(engine, again=True)["consult"]["state"] == "checked"


@pytest.mark.parametrize("reply", [
    done("", 2, b"Refusing to resolve"), done("{broken", 0), done({"issues": []}, 0), done(answer(), 2),
    done({**answer(), "execution_successful": False}, 0),
])  # fmt: skip
def test_a_broken_answer_is_a_failure(engine, scanner, reply):
    scanner["replies"]["quiet"] = reply
    assert check(engine)["quiet"]["state"] == "failed"


def test_only_the_download_may_use_the_network(engine, scanner):
    check(engine)
    assert [offline for _, offline in scanner["calls"]] == [False, True, True]
    assert all("--no-llm" in args for args, offline in scanner["calls"] if offline)


def test_the_program_gets_no_keys_and_no_network(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setattr(skillcheck.shutil, "which", lambda _: "uvx")
    monkeypatch.setattr(
        skillcheck.subprocess, "run", lambda command, **kw: seen.update(command=command, **kw) or done(answer())
    )
    skillcheck.examine(tmp_path)
    assert not {"OPENAI_API_KEY", "NO_PROXY"} & set(seen["env"])
    assert seen["env"]["HTTPS_PROXY"] == skillcheck._NOWHERE
    assert "--offline" in seen["command"] and f"skillspector=={skillcheck.VERSION}" in seen["command"]
    assert str(tmp_path) != seen["cwd"]


def test_a_missing_uv_is_explained(engine, monkeypatch):
    monkeypatch.setattr(skillcheck.shutil, "which", lambda _: None)
    check(engine)
    assert "docs.astral.sh/uv" in engine.setup()["skills"]["progress"]["error"]
    assert engine.setup()["skills"]["waiting"] == 2


def test_a_skill_that_changes_during_the_check_stays_unchecked(engine, scanner, monkeypatch):
    real = skillcheck.examine

    def slow(folder):
        result = real(folder)
        if folder.name == "consult":
            put_skill(engine.user, "consult", "Changed meanwhile.\n")
        return result

    monkeypatch.setattr(skillcheck, "examine", slow)
    assert check(engine)["consult"]["state"] == "waiting"


def test_a_second_click_does_not_start_a_second_check(engine, scanner, monkeypatch):
    go = threading.Event()
    monkeypatch.setattr(skillcheck, "prepare", lambda: go.wait(10))
    engine.check_skills()
    first = engine.skills.thread
    assert engine.check_skills()["running"] and engine.skills.thread is first
    go.set()
    first.join(20)


def test_skills_of_plugins_count(tmp_path):
    folder = tmp_path / ".claude" / "plugins" / "x"
    (folder / "skills" / "deploy").mkdir(parents=True)
    (folder / "skills" / "deploy" / "SKILL.md").write_text("Deploy.", "utf-8")
    (folder.parent / "installed_plugins.json").write_text(
        json.dumps({"plugins": {"tools@shop": [{"installPath": str(folder), "version": "1"}]}}), "utf-8"
    )
    found = inventory.collect([], tmp_path)
    plugin = next(i for i in found.items.values() if i["kind"] == "plugin")
    assert [s["name"] for s in plugin["skills"]] == ["deploy"]
    assert plugin["skills"][0]["hash"] == inventory.content_hash(folder / "skills" / "deploy")


@pytest.mark.parametrize(("snippet", "match", "shown"), [
    ("one\nNever do THIS now\nthree", "do this", "Never do THIS now"), ("only context", "missing", "missing"),
    ("\n\nfirst line\n", "", "first line"), ("", "", ""),
])  # fmt: skip
def test_passage(snippet, match, shown):
    assert skillcheck.passage(snippet, match) == shown


def test_a_key_in_a_passage_is_masked():
    secret = "ghp_" + "a1B2c3D4e5" * 4
    found = skillcheck.read(answer(issue(finding="token", snippet=f"token = {secret}")))
    assert secret not in json.dumps(found)


def test_a_copy_made_by_python_is_a_minor_note(tmp_path):
    cache = tmp_path / "scripts" / "__pycache__"
    cache.mkdir(parents=True)
    (tmp_path / "scripts" / "run.py").write_text("", "utf-8")
    (cache / "run.cpython-311.pyc").write_bytes(b"x")

    def serious(name):
        place = {"file": f"scripts/__pycache__/{name}", "start_line": 1}
        return skillcheck.read(answer(issue("SC9", finding=name, location=place)), tmp_path)["findings"][0]["serious"]

    assert not serious("run.cpython-311.pyc") and not serious("")
    (cache / "gone.cpython-311.pyc").write_bytes(b"x")  # its script is missing
    assert serious("gone.cpython-311.pyc") and serious("")


def test_the_same_passage_is_shown_once():
    assert len(skillcheck.read(answer(issue(), issue()))["findings"]) == 1


def test_no_step_before_the_first_check(engine):
    assert steps._skills(skillcheck.report(engine.store)) == []


def test_json_output_is_only_json(engine, scanner, monkeypatch):
    monkeypatch.setattr(cli, "_engine", lambda: engine)
    monkeypatch.setattr(cli.time, "sleep", lambda _: engine.skills.thread.join(20))
    out = CliRunner().invoke(cli.app, ["check-skills", "--yes", "--json"])
    assert out.exit_code == 0 and "2 of 2" in out.stderr
    assert json.loads(out.stdout)["checked"] == 2
