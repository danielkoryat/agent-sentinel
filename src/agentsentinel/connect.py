"""Connect AgentSentinel to a coding agent, and take it out again without a trace.

Each agent gets the MCP server and the skill. Claude Code also gets the hook that keeps the ledger. For Claude Code
all of it is one folder that Claude Code loads by itself, so no settings file of the user is changed. The other agents
need one entry in a settings file. Before such a file is changed, a copy is kept next to it.

`plan` says what would be done; `apply` does it. A plan for something that is in place already is empty.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tomllib
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from .config import Settings
from .inventory import AGENTS
from .textutil import now_ts

NAME = "agentsentinel"
SHARED = ("codex", "gemini", "copilot")  # these read skills from ~/.agents/skills
_BLOCK = re.compile(r"\n*# >>> agentsentinel\n.*?# <<< agentsentinel\n?", re.DOTALL)


@dataclass
class Change:
    path: Path
    what: str
    content: str | None  # None removes the file or folder
    backup: bool = False


def _home() -> Path:
    return Path.home()


def _root(agent: str) -> Path:
    folder = {"claude": "CLAUDE_CONFIG_DIR", "codex": "CODEX_HOME"}.get(agent)
    return Path(os.environ.get(folder or "") or _home() / f".{agent}")


def installed() -> list[str]:
    """The agents that have a settings folder on this computer."""
    return [a for a in AGENTS if _root(a).is_dir()]


def _server(settings: Settings) -> dict:
    return {"command": sys.executable, "args": ["-I", "-m", "agentsentinel.cli", "--home", str(settings.home), "mcp"]}


def _hook(settings: Settings, mode: str) -> dict:
    program = str(files("agentsentinel").joinpath("guard.py"))
    entry = {
        "type": "command",
        "command": sys.executable,
        "args": ["-I", program, "claude-code", mode, str(settings.home)],
        "timeout": 20,
    }
    # In the background the agent does not wait, but then the hook cannot ask either.
    return entry if mode == "ask" else {**entry, "async": True}


def _packaged(name: str) -> str:
    return files("agentsentinel").joinpath("plugin", *name.split("/")).read_text("utf-8")


def _dump(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


# --- what should be there -------------------------------------------------------------------------------------------
def _skill_folder(agent: str) -> Path:
    return (_home() / ".agents" if agent in SHARED else _root(agent)) / "skills" / NAME


def _claude(settings: Settings, mode: str) -> dict[Path, str]:
    root = _skill_folder("claude")
    hooks = json.loads(_packaged("hooks/hooks.json"))
    hooks["hooks"]["PreToolUse"][0]["hooks"] = [_hook(settings, mode)]
    if mode == "ask":
        hooks["description"] = (
            "Asks you when a rule of high severity matches, and writes one line to a local ledger for each tool call."
        )
    return {
        root / ".claude-plugin" / "plugin.json": _packaged(".claude-plugin/plugin.json"),
        root / "hooks" / "hooks.json": _dump(hooks),
        root / ".mcp.json": _dump({"mcpServers": {NAME: _server(settings)}}),
        root / "README.md": _packaged("README.md"),
        root / "skills" / NAME / "SKILL.md": _packaged("skills/agentsentinel/SKILL.md"),
    }


def _config(agent: str) -> Path:
    name = {"codex": "config.toml", "cursor": "mcp.json", "gemini": "settings.json", "copilot": "mcp-config.json"}[
        agent
    ]
    return _root(agent) / name


def _read(path: Path) -> str:
    return path.read_text("utf-8-sig") if path.is_file() else ""


def _with_server(agent: str, text: str, server: dict | None) -> str:
    """The settings file with our entry added, or removed when `server` is None. Everything else stays as it is."""
    path = _config(agent)
    if agent == "codex":
        try:
            current = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise ValueError(f"{path} cannot be read, so it was not changed: {error}") from None
        rest = _BLOCK.sub("\n", text) if _BLOCK.search(text) else text
        if server is None:
            return rest
        if rest == text and NAME in current.get("mcp_servers", {}):
            raise ValueError(f"{path} already has an MCP server named {NAME} that was not added by this command")
        # Literal strings: a Windows path contains backslashes.
        args = ", ".join(json.dumps(a) for a in server["args"])
        block = f"# >>> agentsentinel\n[mcp_servers.{NAME}]\ncommand = {json.dumps(server['command'])}\nargs = [{args}]\n# <<< agentsentinel\n"
        return (rest.rstrip("\n") + "\n\n" if rest.strip() else "") + block
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as error:
        raise ValueError(f"{path} is not plain JSON, so it was not changed: {error}") from None
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
        raise ValueError(f"{path} has an unexpected form, so it was not changed")  # noqa: TRY004
    servers = data.get("mcpServers", {})
    if server is None:
        if NAME not in servers:
            return text
        servers.pop(NAME)
        if not servers:
            data.pop("mcpServers")
    else:
        data["mcpServers"] = {
            **servers,
            NAME: {**({"type": "local", "tools": ["*"]} if agent == "copilot" else {}), **server},
        }
    indent = re.search(r"\n([ \t]+)\"", text)
    return json.dumps(data, indent=indent.group(1) if indent else 2, ensure_ascii=False) + "\n"


# --- planning ---------------------------------------------------------------------------------------------------------
def plan(settings: Settings, agent: str, mode: str = "witness") -> list[Change]:
    if agent not in AGENTS:
        raise ValueError(f"agent must be one of {', '.join(AGENTS)}")
    if agent == "claude":
        wanted = _claude(settings, mode)
    else:
        wanted = {_skill_folder(agent) / "SKILL.md": _packaged("skills/agentsentinel/SKILL.md")}
    out = [Change(p, "create" if not p.exists() else "update", text) for p, text in wanted.items() if _read(p) != text]
    if agent != "claude":
        path = _config(agent)
        before = _read(path)
        after = _with_server(agent, before, _server(settings))
        if after != before:
            out.append(Change(path, "add the MCP server to" if before else "create", after, backup=bool(before)))
    return out


def plan_removal(settings: Settings, agent: str) -> list[Change]:
    if agent not in AGENTS:
        raise ValueError(f"agent must be one of {', '.join(AGENTS)}")
    out, folder = [], _skill_folder(agent)
    others = [a for a in SHARED if a != agent and a in connected(settings)] if agent in SHARED else []
    if _ours(folder) and not others:
        out.append(Change(folder, "remove", None))
    if agent != "claude" and (before := _read(_config(agent))):
        after = _with_server(agent, before, None)
        if after != before:
            empty = agent != "codex" and json.loads(after) == {}  # nothing in it but our entry
            out.append(
                Change(
                    _config(agent), "remove" if empty else "take the MCP server out of", None if empty else after, True
                )
            )
    return out


def _ours(folder: Path) -> bool:
    """Only a folder that this program made: every file in it is one that it writes."""
    if not folder.is_dir():
        return False
    known = {
        ".claude-plugin/plugin.json",
        "hooks/hooks.json",
        ".mcp.json",
        "README.md",
        f"skills/{NAME}/SKILL.md",
        "SKILL.md",
    }
    found = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    if found - known:
        raise ValueError(
            f"{folder} holds files that this program did not write, so it was left alone: {', '.join(sorted(found - known)[:5])}"
        )
    return True


def apply(changes: list[Change]) -> None:
    for c in changes:
        target = c.path.resolve()  # a settings file can be a link into a folder of dotfiles
        if c.backup:
            shutil.copy2(target, target.with_name(f"{target.name}.{re.sub(r'[^0-9]', '', now_ts())[:14]}.bak"))
        if c.content is None:
            shutil.rmtree(c.path) if c.path.is_dir() else target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".agentsentinel-tmp")
        temporary.write_text(c.content, "utf-8", newline="\n")
        os.replace(temporary, target)


# --- state ------------------------------------------------------------------------------------------------------------
def connected(settings: Settings) -> dict[str, str]:
    """Which agents are connected, and for Claude Code in which mode the hook runs."""
    out = {}
    for agent in AGENTS:
        if agent == "claude":
            try:
                hook = json.loads(_read(_skill_folder(agent) / "hooks" / "hooks.json"))["hooks"]["PreToolUse"][0][
                    "hooks"
                ][0]
                out[agent] = "ask" if "ask" in hook["args"] else "witness"
            except (ValueError, KeyError, IndexError, TypeError):
                continue
        else:
            text = _read(_config(agent))
            try:
                data = tomllib.loads(text) if agent == "codex" else json.loads(text or "{}")
            except ValueError:
                continue
            if NAME in (data.get("mcp_servers" if agent == "codex" else "mcpServers") or {}):
                out[agent] = "tools"
    return out
