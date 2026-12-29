import json
import re
import shlex
import tomllib
from pathlib import Path

import pytest

from agentsentinel import connect, live
from agentsentinel.textutil import now_ts

ALL = ["claude", "codex", "cursor", "gemini", "copilot"]


@pytest.fixture
def user(tmp_path, monkeypatch):
    home = tmp_path / "user"
    for name in ALL:
        (home / f".{name}").mkdir(parents=True)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    monkeypatch.delenv("CODEX_HOME")
    return home


def tree(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): p.read_text("utf-8")
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.suffix != ".bak"
    }


BEFORE = {
    ".codex/config.toml": '# mine\nmodel = "x"\n\n[mcp_servers.other]\ncommand = "other"\n',
    ".cursor/mcp.json": '{\n    "mcpServers": {\n        "other": {\n            "command": "other"\n        }\n    }\n}\n',
    ".gemini/settings.json": '{\n  "theme": "dark"\n}\n',
    ".claude/settings.json": '{"model": "opus"}',
}


@pytest.mark.parametrize("agent", ALL)
def test_connect_twice_then_disconnect_leaves_everything_as_it_was(user, settings, agent):
    for name, text in BEFORE.items():
        (user / name).write_text(text, "utf-8")
    connect.apply(connect.plan(settings, agent))
    assert agent in connect.connected(settings) and connect.plan(settings, agent) == []
    connect.apply(connect.plan_removal(settings, agent))
    assert connect.connected(settings) == {} and connect.plan_removal(settings, agent) == []
    assert tree(user) == BEFORE  # Copilot had no settings file before, and has none now


@pytest.mark.parametrize("agent", ALL)
def test_other_entries_stay(user, settings, agent):
    for name, text in BEFORE.items():
        (user / name).write_text(text, "utf-8")
    connect.apply(connect.plan(settings, agent))
    codex = tomllib.loads((user / ".codex/config.toml").read_text("utf-8"))
    assert codex["model"] == "x" and "other" in codex["mcp_servers"]
    assert "other" in json.loads((user / ".cursor/mcp.json").read_text("utf-8"))["mcpServers"]
    assert (user / ".claude/settings.json").read_text("utf-8") == BEFORE[".claude/settings.json"]
    if agent in ("codex", "cursor", "gemini"):
        assert len(list((user / f".{agent}").glob("*.bak"))) == 1


def test_a_file_that_cannot_be_read_is_not_changed(user, settings):
    file = user / ".cursor" / "mcp.json"
    file.write_text('{ // mine\n "mcpServers": {} }', "utf-8")
    with pytest.raises(ValueError, match="not changed"):
        connect.plan(settings, "cursor")
    assert file.read_text("utf-8").startswith("{ // mine")


def test_a_folder_with_other_files_is_not_deleted(user, settings):
    connect.apply(connect.plan(settings, "claude"))
    (user / ".claude/skills/agentsentinel/mine.txt").write_text("keep", "utf-8")
    with pytest.raises(ValueError, match="left alone"):
        connect.plan_removal(settings, "claude")


def test_agents_that_share_the_skill_folder(user, settings):
    for agent in ("codex", "gemini"):
        connect.apply(connect.plan(settings, agent))
    connect.apply(connect.plan_removal(settings, "codex"))
    assert (user / ".agents/skills/agentsentinel/SKILL.md").is_file()
    connect.apply(connect.plan_removal(settings, "gemini"))
    assert not (user / ".agents/skills/agentsentinel").exists()


def test_the_hook_waits_only_when_it_may_ask(user, settings):
    def hook():
        text = (user / ".claude/skills/agentsentinel/hooks/hooks.json").read_text("utf-8")
        return json.loads(text)["hooks"]["PreToolUse"][0]["hooks"][0]

    connect.apply(connect.plan(settings, "claude"))
    assert (
        hook()["async"] is True
        and hook()["args"][-2:] == ["witness", str(settings.home)]
        and Path(hook()["command"]).is_file()
    )
    connect.apply(connect.plan(settings, "claude", "ask"))
    assert "async" not in hook() and connect.connected(settings) == {"claude": "ask"}


def test_the_skill_follows_the_format_and_names_real_tools(engine):
    import anyio
    from mcp.client import Client

    from agentsentinel.mcp_server import build

    text = connect._packaged("skills/agentsentinel/SKILL.md")
    head = re.match(r"---\nname: (.+)\ndescription: (.+)\n---\n", text)
    assert head[1] == "agentsentinel" and len(head[2]) <= 1024

    async def talk():
        async with Client(build(engine)) as client:
            return (await client.list_tools()).tools

    tools = anyio.run(talk)
    named = set(re.findall(r"\| `([a-z_]+)` \|", text))
    assert named == {t.name for t in tools} - {"list_cases"}
    assert all(t.annotations.read_only_hint for t in tools)


def test_an_agent_can_ask_before_it_acts(engine):
    import anyio
    from mcp.client import Client

    from agentsentinel.mcp_server import build

    engine.refresh()

    async def ask(client, tool, **given):
        answer = await client.call_tool(tool, given)
        assert not answer.is_error, answer.content
        return json.loads(answer.content[0].text)

    async def talk():
        async with Client(build(engine)) as client:
            force = await ask(client, "check_action", command="git push --force origin main")
            plain = await ask(client, "check_action", command="git status")
            steps = await ask(client, "next_steps")
            sizes = {
                n: len(json.dumps(await ask(client, n)))
                for n in ("next_steps", "list_cases", "list_secrets", "list_third_parties", "get_setup", "briefing")
            }
            return force, plain, steps, sizes

    force, plain, steps, sizes = anyio.run(talk)
    assert force["verdict"] == "deny" and "Do not do this" in force["what_to_do"]
    assert plain["verdict"] == "no_rule" and "no proof" in plain["what_to_do"]
    assert steps["items"][0]["severity"] == "high" and steps["items"][0]["do"]
    assert max(sizes.values()) < 40_000, sizes


def test_a_policy_change_reaches_the_filter(engine):
    engine.refresh()
    text = (
        engine.policy()["text"]
        + '\n[[rules]]\nid = "x"\ntitle = "No moon"\neffect = "deny"\nseverity = "high"\nmatch = { command = ["moonshot*"] }\n'
    )
    engine.save_policy(text, engine.policy()["sha256"])
    assert "moonshot" in (engine.settings.home / "guard" / "filter.json").read_text("utf-8")
    assert (
        live.decide("Bash", {"command": "moonshot now"}, None, engine.settings.home)["verdict"] == "deny" and now_ts()
    )


def test_every_command_that_the_skill_names_works(engine):
    """An agent copies these lines as they are."""
    from typer.testing import CliRunner

    from agentsentinel.cli import app

    engine.refresh()
    text = connect._packaged("skills/agentsentinel/SKILL.md")
    lines = re.findall(r"`agentsentinel ([^`]+ --json)`", text)
    assert len(lines) == 8
    case = engine.cases()[0]["id"]
    for line in lines:
        words = [{"ID": case, "TEXT": "git", "...": "git push --force"}.get(w, w) for w in shlex.split(line)]
        r = CliRunner().invoke(app, ["--home", str(engine.settings.home), *words])
        assert r.exit_code == 0, (line, r.output)
        assert json.loads(r.stdout), line


def test_every_command_that_the_readme_names_exists():
    from agentsentinel.cli import app

    known = {(c.name or c.callback.__name__).replace("_", "-") for c in app.registered_commands} | {"policy"}
    text = (Path(__file__).parent.parent / "README.md").read_text("utf-8")
    named = set(re.findall(r"^(?:uv run )?agentsentinel ([a-z-]+)", text, re.MULTILINE))
    table = text.split("## Command line")[1].split("## Status")[0]
    named |= {w.split()[0] for w in re.findall(r"`([a-z][a-z-]+(?: [A-Z]+| --command[^`]*)?)`", table)}
    assert len(named) > 12 and named <= known, named - known
