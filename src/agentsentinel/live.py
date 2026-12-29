"""The policy for a call that has not run yet. It uses the same parser and the same rules as the review of past calls,
so what `agentsentinel policy check` predicts from history is what a live question would be."""

from __future__ import annotations

import json
from pathlib import Path

from . import guard, policy
from .actions import policy_facts
from .services import visited
from .shell import NO_FACTS, facts
from .textutil import host_of

PATHS = ("file_path", "notebook_path", "path")


def action_facts(tool: str, given: dict, cwd: str | None) -> dict:
    """Describe a call in the form that the policy judges."""
    kind, command, path, url = guard.KINDS.get(tool, "tool"), None, None, None
    server = tool.split("__")[1] if tool.startswith("mcp__") and tool.count("__") >= 2 else None
    parsed = NO_FACTS
    if kind == "command" and isinstance(given.get("command"), str) and given["command"].strip():
        command = given["command"]
        parsed = facts(command, "powershell" if tool == "PowerShell" else "bash")
    elif kind.startswith("file_"):
        path = next((given[k] for k in PATHS if isinstance(given.get(k), str)), None)
    elif kind == "network":
        url = given.get("url") if isinstance(given.get("url"), str) else None
    elif server:
        kind = "mcp"
    hosts = [host_of(url)] if url and host_of(url) else visited(given) if server else []
    return policy_facts(kind, tool, cwd, parsed, path, hosts, server)


ASK_FROM = ("high", "critical")  # the hook interrupts only for these; people stop reading questions that come often


def decide(tool: str, given: dict, cwd: str | None, home: str | Path) -> dict | None:
    loaded = policy.load(Path(home) / "policy.toml")
    decision = loaded.decide(action_facts(tool, given, cwd))
    if decision.verdict not in ("ask", "deny", "conflict"):
        return None
    rules = [
        {
            "id": x.rule.id,
            "title": x.rule.title,
            "effect": x.rule.effect,
            "severity": x.rule.severity,
            "why": x.rule.why,
        }
        for x in decision.rules
    ]
    return {"verdict": decision.verdict, "severity": decision.severity, "basis": decision.basis, "rules": rules}


def write_filter(home: str | Path, loaded: policy.Policy | None = None) -> None:
    """Keep the coarse filter in step with the policy. Written after every policy change."""
    home = Path(home)
    loaded = loaded or policy.load(home / "policy.toml")
    rules = [x.rule.model_dump() for x in loaded.rules if x.rule.severity in ASK_FROM]
    folder = home / "guard"
    folder.mkdir(exist_ok=True)
    text = json.dumps(guard.compile_filter(rules))
    temporary = folder / "filter.json.tmp"
    temporary.write_text(text, "utf-8")
    temporary.replace(folder / "filter.json")


def preflight(tool: str, given: dict, cwd: str | None, home: str | Path) -> dict:
    """For an agent that wants to know before it acts."""
    known = {c.lower(): c for c in guard.KINDS}
    found = decide(known.get(tool.lower(), tool), given, cwd, home)
    return found or {"verdict": "no_rule", "severity": None, "basis": None, "rules": []}
